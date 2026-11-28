//! New-program alerts: notice when a program uses the network for the first
//! time, show it in the UI (and the tray helper), and in strict mode block it
//! until the user allows it.
//!
//! Limitation, stated plainly: a program is noticed on its first network
//! activity (the monitor reports traffic, not connection attempts), so in
//! strict mode its very first packets may already have gone out before the
//! block is in place. Asking *before* the first connection would need a
//! kernel driver of our own.
//!
//! Persistence: watch.json in the data directory (mode, known programs,
//! open alerts). On the very first run, programs already present are learned
//! silently: from the caller's seed list and during a short learning period.
//!
//! Updates are not new programs. Many programs install each version in its
//! own folder (`…\Claude_6.6395.0.0_x64__…\claude.exe`, `…\OneDrive\26.212.1029.0005\…`),
//! so a path seen for the first time is compared by its `identity`: the path
//! with version numbers and version hashes blanked out. A match with a known
//! program is listed as an update instead, and its rule moves to the new path.
//! Programs in the Windows folder never alert: they come with Windows.

use crate::state::{app_key, file_name};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_ALERTS: usize = 200;
const MAX_UPDATES: usize = 50;

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Learn new programs silently.
    Off,
    /// List new programs and notify (tray).
    #[default]
    Notify,
    /// Also block each new program until the user allows it.
    Block,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Known {
    pub path: String,
    pub first_seen: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Alert {
    pub key: String,
    pub path: String,
    pub name: String,
    pub first_seen: u64,
    pub seq: u64,
    /// Blocked automatically because strict mode was on.
    pub auto_blocked: bool,
}

/// A known program that showed up at a new path, e.g. in a new version folder.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Update {
    pub name: String,
    pub old_path: String,
    pub path: String,
    pub at: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    mode: Mode,
    seq: u64,
    known: BTreeMap<String, Known>,
    alerts: Vec<Alert>,
    #[serde(default)]
    updates: Vec<Update>,
}

struct Inner {
    saved: Saved,
    /// identity(path) -> a known path with that identity.
    identities: HashMap<String, String>,
    /// Paths seen for the first time, waiting for `drain_new`.
    queue: VecDeque<String>,
    /// Updates seen since the last `drain_new`.
    new_updates: Vec<Update>,
    dirty: bool,
}

pub struct Watch {
    inner: Mutex<Inner>,
    file: PathBuf,
    /// Until this moment (first run only), new programs are learned silently.
    learn_until: Option<Instant>,
    pub first_run: bool,
    /// Lowercased folder of netleash.exe, ending in a backslash.
    own_dir: String,
    /// Lowercased Windows folder, ending in a backslash.
    windows_dir: String,
}

/// What came in since the last `drain_new`.
pub struct Drained {
    pub mode: Mode,
    pub alerts: Vec<Alert>,
    pub updates: Vec<Update>,
}

/// A program's identity across updates: the lowercased path with version
/// numbers ("2.1.321", "Claude_6.6395.0.0_x64") and version hashes (a
/// folder like "d020ce1b5d30") replaced by `#`, and a renamed old copy
/// ("claude.exe.old.1794282198613") counted as the program itself.
pub fn identity(path: &str) -> String {
    let lower = app_key(path);
    let mut parts: Vec<String> = lower.split('\\').map(blank_versions).collect();
    if let Some(last) = parts.last_mut()
        && let Some(i) = last.find(".exe.old")
    {
        last.truncate(i + 4);
    }
    parts.join("\\")
}

/// "claude_6.6395.0.0_x64" -> "claude_#_x64"; "9e1da79431da526b" -> "#".
fn blank_versions(seg: &str) -> String {
    let hashlike = seg.len() >= 8
        && seg.bytes().all(|b| b.is_ascii_hexdigit())
        && seg.bytes().any(|b| b.is_ascii_digit());
    if hashlike {
        return "#".into();
    }
    // A version is digits with at least one dot inside: 2.1, 157.0.4341.46.
    let b = seg.as_bytes();
    let mut out = String::with_capacity(seg.len());
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() {
            let mut j = i;
            let mut dots = 0;
            while j < b.len() && (b[j].is_ascii_digit() || (b[j] == b'.' && j + 1 < b.len() && b[j + 1].is_ascii_digit())) {
                dots += (b[j] == b'.') as usize;
                j += 1;
            }
            if dots > 0 {
                out.push('#');
            } else {
                out.push_str(&seg[i..j]);
            }
            i = j;
        } else {
            let c = seg[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

/// Clear out open alerts that older versions raised for what were really
/// updates (an earlier known program has the same identity) or for Windows'
/// own programs. Alerts strict mode blocked stay, since they hold a block the
/// user never decided on. Returns whether anything changed.
fn tidy_alerts(saved: &mut Saved, windows_dir: &str) -> bool {
    let mut earliest: HashMap<String, (u64, String)> = HashMap::new();
    for (k, v) in &saved.known {
        let e = earliest
            .entry(identity(k))
            .or_insert((v.first_seen, v.path.clone()));
        if v.first_seen < e.0 {
            *e = (v.first_seen, v.path.clone());
        }
    }
    let mut moved = Vec::new();
    let before = saved.alerts.len();
    saved.alerts.retain(|a| {
        if a.auto_blocked {
            return true;
        }
        if a.key.starts_with(windows_dir) {
            return false;
        }
        match earliest.get(&identity(&a.key)) {
            Some((t, p)) if app_key(p) != a.key && *t < a.first_seen => {
                moved.push(Update {
                    name: a.name.clone(),
                    old_path: p.clone(),
                    path: a.path.clone(),
                    at: a.first_seen,
                });
                false
            }
            _ => true,
        }
    });
    saved.updates.extend(moved);
    let excess = saved.updates.len().saturating_sub(MAX_UPDATES);
    saved.updates.drain(..excess);
    saved.alerts.len() != before
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Only real program paths: not "System", "Idle", "x.exe (pid 5, path hidden)".
fn is_program_path(path: &str) -> bool {
    path.contains('\\') && !path.contains("(pid ")
}

impl Watch {
    pub fn new(data_dir: &std::path::Path, learn_for: Duration) -> Self {
        let file = data_dir.join("watch.json");
        let existing: Option<Saved> = std::fs::read_to_string(&file)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok());
        let first_run = existing.is_none();
        let windows_dir = std::env::var("SystemRoot")
            .map(|d| app_key(&format!("{d}\\")))
            .unwrap_or_else(|_| r"c:\windows\".into());
        let mut saved = existing.unwrap_or_default();
        let identities = saved
            .known
            .iter()
            .map(|(k, v)| (identity(k), v.path.clone()))
            .collect();
        let tidied = tidy_alerts(&mut saved, &windows_dir);
        Watch {
            inner: Mutex::new(Inner {
                saved,
                identities,
                queue: VecDeque::new(),
                new_updates: Vec::new(),
                dirty: first_run || tidied,
            }),
            file,
            learn_until: first_run.then(|| Instant::now() + learn_for),
            first_run,
            own_dir: std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| app_key(&format!("{}\\", d.display()))))
                .unwrap_or_default(),
            windows_dir,
        }
    }

    fn learning(&self) -> bool {
        self.learn_until.is_some_and(|t| Instant::now() < t)
    }

    /// Mark programs as known without alerting (first-run seeding).
    pub fn seed<'a>(&self, paths: impl IntoIterator<Item = &'a str>) {
        let now = now_unix();
        let mut g = self.inner.lock().unwrap();
        for p in paths.into_iter().filter(|p| is_program_path(p)) {
            g.saved.known.entry(app_key(p)).or_insert_with(|| Known {
                path: p.to_string(),
                first_seen: now,
            });
        }
        g.dirty = true;
    }

    /// Called for every attributed traffic event; must stay cheap.
    pub fn observe(&self, path: &str) {
        if !is_program_path(path) {
            return;
        }
        let key = app_key(path);
        // NetLeash's own programs (service and tray helper) never alert.
        if !self.own_dir.is_empty() && key.starts_with(&self.own_dir) {
            return;
        }
        let mut g = self.inner.lock().unwrap();
        if g.saved.known.contains_key(&key) {
            return;
        }
        let now = now_unix();
        let id = identity(&key);
        let earlier = g.identities.insert(id, path.to_string());
        g.saved.known.insert(
            key.clone(),
            Known {
                path: path.to_string(),
                first_seen: now,
            },
        );
        g.dirty = true;
        if self.learning() || key.starts_with(&self.windows_dir) {
            return;
        }
        match earlier {
            Some(old_path) => g.new_updates.push(Update {
                name: file_name(path),
                old_path,
                path: path.to_string(),
                at: now,
            }),
            None if g.saved.mode != Mode::Off => g.queue.push_back(path.to_string()),
            None => {}
        }
    }

    /// New programs since the last call, turned into alerts, plus updates of
    /// known ones. The caller blocks new programs when the mode is `Block`.
    pub fn drain_new(&self) -> Drained {
        let mut g = self.inner.lock().unwrap();
        let mode = g.saved.mode;
        let updates = std::mem::take(&mut g.new_updates);
        if !updates.is_empty() {
            g.saved.updates.extend(updates.iter().cloned());
            let excess = g.saved.updates.len().saturating_sub(MAX_UPDATES);
            g.saved.updates.drain(..excess);
        }
        let mut out = Vec::new();
        while let Some(path) = g.queue.pop_front() {
            g.saved.seq += 1;
            let alert = Alert {
                key: app_key(&path),
                name: file_name(&path),
                path,
                first_seen: now_unix(),
                seq: g.saved.seq,
                auto_blocked: mode == Mode::Block,
            };
            g.saved.alerts.push(alert.clone());
            out.push(alert);
        }
        let excess = g.saved.alerts.len().saturating_sub(MAX_ALERTS);
        g.saved.alerts.drain(..excess);
        if !out.is_empty() || !updates.is_empty() {
            g.dirty = true;
        }
        Drained {
            mode,
            alerts: out,
            updates,
        }
    }

    /// Recognised updates, newest first.
    pub fn updates(&self) -> Vec<Update> {
        let g = self.inner.lock().unwrap();
        g.saved.updates.iter().rev().cloned().collect()
    }

    pub fn clear_updates(&self) {
        let mut g = self.inner.lock().unwrap();
        g.saved.updates.clear();
        g.dirty = true;
    }

    pub fn mode(&self) -> Mode {
        self.inner.lock().unwrap().saved.mode
    }

    pub fn set_mode(&self, mode: Mode) {
        let mut g = self.inner.lock().unwrap();
        g.saved.mode = mode;
        g.dirty = true;
    }

    /// Open alerts, newest first, and the current sequence number.
    pub fn alerts(&self) -> (Vec<Alert>, u64) {
        let g = self.inner.lock().unwrap();
        let mut a = g.saved.alerts.clone();
        a.reverse();
        (a, g.saved.seq)
    }

    /// Remove an alert (the user decided). Returns it, if it existed.
    pub fn resolve(&self, key: &str) -> Option<Alert> {
        let mut g = self.inner.lock().unwrap();
        let i = g.saved.alerts.iter().position(|a| a.key == key)?;
        g.dirty = true;
        Some(g.saved.alerts.remove(i))
    }

    pub fn clear(&self) -> Vec<Alert> {
        let mut g = self.inner.lock().unwrap();
        g.dirty = true;
        std::mem::take(&mut g.saved.alerts)
    }

    /// Write watch.json if anything changed (temp file + rename).
    pub fn flush(&self) {
        let text = {
            let mut g = self.inner.lock().unwrap();
            if !g.dirty {
                return;
            }
            g.dirty = false;
            serde_json::to_vec_pretty(&g.saved).unwrap_or_default()
        };
        let tmp = self.file.with_extension("json.tmp");
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, &self.file);
        }
    }
}

// ---- acting on alerts (needs the rules and the enforcer) ----------------------------

use crate::enforce::Enforcer;
use crate::state::{Rule, State};

/// Once a second: turn newly seen programs into alerts (in strict mode,
/// block them right away), and carry rules over to updated programs.
pub fn process(watch: &Watch, state: &State, enforcer: &Enforcer) {
    let Drained {
        mode,
        alerts: new,
        updates,
    } = watch.drain_new();
    let mut rules_changed = false;
    for u in &updates {
        // A rule for the old version moves to the new one: an update must not
        // let a blocked or limited program loose.
        let old = state.rule_for(&app_key(&u.old_path));
        match old {
            Some(r) if state.rule_for(&app_key(&u.path)).is_none() => {
                let rule = Rule {
                    path: u.path.clone(),
                    ..r
                };
                if state.set_rule(rule).is_ok() {
                    rules_changed = true;
                    state.log(format!(
                        "{} updated; its rule now applies to {}",
                        u.name, u.path
                    ));
                }
            }
            _ => state.log(format!("{} updated: {}", u.name, u.path)),
        }
    }
    for a in &new {
        if mode == Mode::Block && state.rule_for(&a.key).is_none() {
            let rule = Rule {
                path: a.path.clone(),
                block_in: true,
                block_out: true,
                ..Default::default()
            };
            if state.set_rule(rule).is_ok() {
                rules_changed = true;
                state.log(format!("new program blocked until allowed: {}", a.name));
            }
        } else {
            state.log(format!("new program on the network: {}", a.name));
        }
    }
    if rules_changed {
        enforcer.apply();
    }
    watch.flush();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Block,
    AllowAll,
}

/// The user's answer to an alert (or to all of them).
pub fn decide(
    watch: &Watch,
    state: &State,
    enforcer: &Enforcer,
    key: &str,
    d: Decision,
) -> Result<(), String> {
    let alerts = match d {
        Decision::AllowAll => watch.clear(),
        _ => vec![watch.resolve(key).ok_or("no such alert")?],
    };
    for a in alerts {
        let current = state.rule_for(&a.key);
        let rule = match d {
            Decision::Block => Rule {
                path: a.path.clone(),
                block_in: true,
                block_out: true,
                internet_only: false,
                ..current.unwrap_or_default()
            },
            // Allowing only lifts a block that strict mode added; a rule the
            // user made themselves stays as it is.
            _ if a.auto_blocked => match current {
                Some(r) => Rule {
                    block_in: false,
                    block_out: false,
                    ..r
                },
                None => continue,
            },
            _ => continue,
        };
        state.set_rule(rule).map_err(|e| e.to_string())?;
    }
    watch.flush();
    enforcer.apply();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("netleash-watch-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn first_run_learns_silently_then_alerts() {
        let d = temp_dir("learn");
        let w = Watch::new(&d, Duration::from_millis(50));
        assert!(w.first_run);
        w.seed([r"C:\Seeded\a.exe"]);
        w.observe(r"C:\During\learning.exe");
        assert!(w.drain_new().alerts.is_empty(), "nothing during learning");
        std::thread::sleep(Duration::from_millis(80));
        w.observe(r"C:\Seeded\A.EXE"); // known (seeded), any case
        w.observe(r"C:\During\learning.exe"); // learned
        w.observe("System");
        w.observe(r"x.exe (pid 5, path hidden)");
        w.observe(r"C:\New\thing.exe");
        w.observe(r"C:\New\thing.exe"); // only once
        let d = w.drain_new();
        assert_eq!(d.mode, Mode::Notify);
        assert_eq!(d.alerts.len(), 1);
        assert_eq!(d.alerts[0].name, "thing.exe");
        assert!(!d.alerts[0].auto_blocked);
    }

    #[test]
    fn identity_ignores_version_folders() {
        let same = [
            (
                r"C:\Program Files\WindowsApps\Claude_5.1231.0.0_x64__pzs8sxrjxfjjc\app\claude.exe",
                r"C:\Program Files\WindowsApps\Claude_6.6395.0.0_x64__pzs8sxrjxfjjc\app\claude.exe",
            ),
            (
                r"C:\Users\Rob\AppData\Roaming\Claude\claude-code\2.1.321\d020ce1b5d30\claude.exe",
                r"C:\Users\Rob\AppData\Roaming\Claude\claude-code\2.1.400\d0e23af87588\claude.exe",
            ),
            (
                r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\157.0.4341.46\msedgewebview2.exe",
                r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\157.0.4341.60\msedgewebview2.exe",
            ),
            (
                r"C:\Users\Rob\AppData\Local\OpenAI\Codex\bin\9e1da79431da526b\codex.exe",
                r"C:\Users\Rob\AppData\Local\OpenAI\Codex\bin\c38161ad8494f88c\codex.exe",
            ),
            (
                r"C:\Users\Rob\.local\bin\claude.exe",
                r"C:\Users\Rob\.local\bin\claude.exe.old.1795059566655.4004",
            ),
        ];
        for (a, b) in same {
            assert_eq!(identity(a), identity(b), "{a}");
        }
        // Different programs, and names that merely contain digits, stay apart.
        assert_ne!(identity(r"C:\Tools\x64\a.exe"), identity(r"C:\Tools\x86\a.exe"));
        assert_ne!(identity(r"C:\Apps\one.exe"), identity(r"C:\Apps\two.exe"));
        assert_eq!(identity(r"C:\Win32\x64.exe"), r"c:\win32\x64.exe");
    }

    #[test]
    fn updates_are_not_new_programs() {
        let d = temp_dir("updates");
        let w = Watch::new(&d, Duration::ZERO);
        w.observe(r"C:\Program Files\OneDrive\26.204.1019.0004\FileSync.exe");
        assert_eq!(w.drain_new().alerts.len(), 1, "first sighting alerts");
        w.observe(r"C:\Program Files\OneDrive\26.212.1029.0005\FileSync.exe");
        let d2 = w.drain_new();
        assert!(d2.alerts.is_empty(), "a new version is not a new program");
        assert_eq!(d2.updates.len(), 1);
        assert!(d2.updates[0].old_path.contains("26.204"));
        assert_eq!(w.updates().len(), 1);

        let sys = std::env::var("SystemRoot").unwrap_or(r"C:\Windows".into());
        w.observe(&format!(r"{sys}\System32\nslookup.exe"));
        assert!(w.drain_new().alerts.is_empty(), "Windows' own programs never alert");
    }

    #[test]
    fn old_update_alerts_are_tidied_at_start() {
        let d = temp_dir("tidy");
        let w = Watch::new(&d, Duration::ZERO);
        // As 0.2.0 did: each version alerted.
        for v in ["1.0.0", "1.1.0", "1.2.0"] {
            w.observe(&format!(r"C:\Apps\Tool\{v}\tool.exe"));
            std::thread::sleep(Duration::from_millis(1100)); // first_seen has 1 s resolution
        }
        {
            let mut g = w.inner.lock().unwrap();
            let q: Vec<String> = g.queue.drain(..).collect();
            g.new_updates.clear();
            g.queue.extend(q);
        }
        // Rebuild alerts the old way: one per path.
        {
            let mut g = w.inner.lock().unwrap();
            let known: Vec<(String, Known)> =
                g.saved.known.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            for (k, v) in known {
                g.saved.alerts.push(Alert {
                    key: k,
                    name: file_name(&v.path),
                    path: v.path,
                    first_seen: v.first_seen,
                    seq: 0,
                    auto_blocked: false,
                });
            }
            g.dirty = true;
        }
        w.flush();
        let w2 = Watch::new(&d, Duration::ZERO);
        let (alerts, _) = w2.alerts();
        assert_eq!(alerts.len(), 1, "one alert per program remains");
        assert!(alerts[0].path.contains("1.0.0"));
        assert_eq!(w2.updates().len(), 2);
    }

    #[test]
    fn modes_persist_and_resolve() {
        let d = temp_dir("persist");
        let w = Watch::new(&d, Duration::ZERO);
        w.set_mode(Mode::Block);
        w.observe(r"C:\X\new.exe");
        assert!(w.drain_new().alerts[0].auto_blocked);
        w.flush();

        let w2 = Watch::new(&d, Duration::from_secs(600));
        assert!(!w2.first_run, "second start: no learning period");
        assert_eq!(w2.mode(), Mode::Block);
        assert_eq!(w2.alerts().0.len(), 1);
        w2.observe(r"C:\Y\other.exe");
        assert_eq!(
            w2.drain_new().alerts.len(),
            1,
            "alerts right away after the first run"
        );
        assert!(w2.resolve(&app_key(r"C:\X\new.exe")).is_some());
        assert_eq!(w2.alerts().0.len(), 1);

        // NetLeash's own folder never alerts.
        let own = std::env::current_exe().unwrap();
        w2.observe(
            &own.with_file_name("netleash-tray.exe")
                .display()
                .to_string(),
        );
        assert!(w2.drain_new().alerts.is_empty(), "own programs are ignored");

        w2.set_mode(Mode::Off);
        w2.observe(r"C:\Z\quiet.exe");
        assert!(w2.drain_new().alerts.is_empty());
    }
}
