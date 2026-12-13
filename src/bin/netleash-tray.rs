//! NetLeash tray helper: an icon in the notification area with the current
//! speeds as its tooltip, and a notification when a program uses the network
//! for the first time. Left click opens NetLeash; right click shows a menu
//! with its settings.
//!
//! The NetLeash service runs as SYSTEM and can't draw on anyone's desktop, so
//! this small program runs in each user's session (started at logon by the
//! installer). It reads http://127.0.0.1:<port>/api/tray; the one thing it
//! changes there is "Start NetLeash at startup".
//!
//! It is also what the NetLeash shortcuts start (`--open`): if NetLeash isn't
//! running it starts it (Windows asks for Administrator rights, as ending it
//! did), then shows the page in a window of its own, an Edge app window, or
//! brings that window forward if it is already open.
//!
//!   netleash-tray.exe [--port 5199] [--open] [--autostart]
//!
//! `--autostart` is how Windows starts it at sign-in; it then quits at once
//! if this user turned "Show tray icon at sign-in" off.
//!
//! "Quit NetLeash" stops everything: the service (and its 5-minute restart,
//! until NetLeash is started again), what can outlive it, the window, and
//! this icon. For when the network misbehaves and NetLeash should be ruled out.

#![windows_subsystem = "windows"]

use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    BOOL, CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, POINT, WPARAM,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_DWORD, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
    RegGetValueW, RegSetKeyValueW,
};
use windows_sys::Win32::System::Threading::{CreateMutexW, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const WM_TRAY: u32 = WM_APP + 1;
const POLL_TIMER: usize = 1;
const POLL_MS: u32 = 2000;
const CMD_OPEN: usize = 1;
const CMD_EXIT: usize = 2;
const CMD_AUTOSTART: usize = 3;
const CMD_TRAY_AT_SIGNIN: usize = 4;
const CMD_POPUPS: usize = 5;
const CMD_RESTART: usize = 6;
const CMD_QUIT: usize = 7;

/// This user's tray settings (no admin needed): HKCU\Software\NetLeash.
const SETTINGS_KEY: &str = r"Software\NetLeash";
const TRAY_AT_SIGNIN: &str = "TrayAtSignIn";
const POPUPS: &str = "NewProgramPopups";

struct Tray {
    hwnd: HWND,
    icon: HICON,
    port: u16,
    /// Last alert sequence number seen; None until the first poll.
    seq: Option<u64>,
    taskbar_created: u32,
    /// "Start NetLeash at startup" as the service last reported it.
    autostart: Option<bool>,
}

thread_local! {
    static TRAY: RefCell<Option<Tray>> = const { RefCell::new(None) };
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Copy text into a fixed UTF-16 buffer, truncated and NUL-terminated.
fn fill(buf: &mut [u16], s: &str) {
    let w: Vec<u16> = s.encode_utf16().take(buf.len() - 1).collect();
    buf[..w.len()].copy_from_slice(&w);
    buf[w.len()] = 0;
}

fn fmt_rate(bytes: f64) -> String {
    let units = ["B/s", "KB/s", "MB/s", "GB/s"];
    let (mut v, mut i) = (bytes, 0);
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{v:.0} {}", units[i])
    } else if v < 10.0 {
        format!("{v:.1} {}", units[i])
    } else {
        format!("{v:.0} {}", units[i])
    }
}

/// GET /api/tray from the local service. Plain HTTP over loopback, no TLS.
fn fetch(port: u16, since: u64) -> Option<serde_json::Value> {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(800)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    write!(s, "GET /api/tray?since={since} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").ok()?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).ok()?;
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text.split_once("\r\n\r\n")?;
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return None;
    }
    serde_json::from_str(body).ok()
}

/// POST a JSON body to the local service; true on HTTP 200.
fn post(port: u16, path: &str, body: &str) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(800)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-NetLeash: 1\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut raw = Vec::new();
    s.write_all(req.as_bytes()).is_ok()
        && s.read_to_end(&mut raw).is_ok()
        && raw.starts_with(b"HTTP/1.1 200")
}

// ---- settings ---------------------------------------------------------------------

fn reg_dword(root: HKEY, key: &str, value: &str) -> Option<u32> {
    let (k, v) = (wide(key), wide(value));
    let mut data = 0u32;
    let mut size = 4u32;
    let rc = unsafe {
        RegGetValueW(
            root,
            k.as_ptr(),
            v.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast(),
            &mut size,
        )
    };
    (rc == 0).then_some(data)
}

fn reg_string(root: HKEY, key: &str, value: Option<&str>) -> Option<String> {
    let k = wide(key);
    let v = value.map(wide);
    let vp = v.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
    let mut buf = vec![0u16; 1024];
    let mut size = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegGetValueW(
            root,
            k.as_ptr(),
            vp,
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if rc != 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

/// A per-user on/off setting; on unless the user turned it off.
fn setting(name: &str) -> bool {
    reg_dword(HKEY_CURRENT_USER, SETTINGS_KEY, name) != Some(0)
}

fn set_setting(name: &str, on: bool) {
    let (k, v) = (wide(SETTINGS_KEY), wide(name));
    let data = on as u32;
    unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            k.as_ptr(),
            v.as_ptr(),
            REG_DWORD,
            (&data as *const u32).cast(),
            4,
        )
    };
}

// ---- starting NetLeash ------------------------------------------------------------

/// Run a program elevated (Windows shows the Administrator prompt) without a
/// window, and wait for it. False if the user said no or it couldn't start.
fn run_elevated(file: &str, params: &str) -> bool {
    let (verb, file, params) = (wide("runas"), wide(file), wide(params));
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = SW_HIDE;
    unsafe {
        if ShellExecuteExW(&mut info) == 0 {
            return false;
        }
        if !info.hProcess.is_null() {
            WaitForSingleObject(info.hProcess, 20_000);
            CloseHandle(info.hProcess);
        }
    }
    true
}

fn message(text: &str) {
    let (t, c) = (wide(text), wide("NetLeash"));
    unsafe { MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), MB_OK | MB_ICONWARNING) };
}

/// OK/Cancel question; true for OK.
fn confirm(text: &str) -> bool {
    let (t, c) = (wide(text), wide("NetLeash"));
    let flags = MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND;
    unsafe { MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), flags) == IDOK }
}

/// Base64 of a script as UTF-16LE, for `powershell -EncodedCommand`: no
/// quoting to get wrong on the way through ShellExecute and cmd.
fn encode_command(script: &str) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ABC[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Stop NetLeash completely, as Administrator: pause the task's 5-minute
/// restart (NetLeash turns it back on when it next starts), end the task,
/// then remove what can outlive the process: QoS upload limits, the trace
/// session and the WinDivert driver. Its WFP filters go with the process.
/// The same clean-up as uninstall.ps1, minus the uninstalling.
const QUIT_SCRIPT: &str = r"$ErrorActionPreference = 'SilentlyContinue'
$t = Get-ScheduledTask -TaskName 'NetLeash'
if ($t) {
    foreach ($g in $t.Triggers) {
        if ($g.CimClass.CimClassName -eq 'MSFT_TaskTimeTrigger') { $g.Enabled = $false }
    }
    Set-ScheduledTask -TaskName 'NetLeash' -Trigger $t.Triggers | Out-Null
    Stop-ScheduledTask -TaskName 'NetLeash'
}
Get-Process netleash | Stop-Process -Force
Start-Sleep -Milliseconds 500
logman stop NetLeash-KernelNetwork -ets 2>$null | Out-Null
Get-NetQosPolicy -PolicyStore ActiveStore |
    Where-Object { $_.Name -like 'NetLeash-*' } |
    ForEach-Object { Remove-NetQosPolicy -Name $_.Name -PolicyStore ActiveStore -Confirm:$false }
sc.exe stop WinDivert 2>$null | Out-Null
";

/// Stop NetLeash; true once it no longer answers.
fn quit_service(port: u16) -> bool {
    let params = format!(
        "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {}",
        encode_command(QUIT_SCRIPT)
    );
    if !run_elevated("powershell.exe", &params) {
        return false;
    }
    (0..20).any(|_| {
        if fetch(port, 0).is_none() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
        false
    })
}

/// (Re)start the NetLeash background task and wait until it answers.
fn start_service(port: u16, restart: bool) -> bool {
    // NetLeash runs as SYSTEM through its scheduled task, so only an
    // administrator can start it, just as only an administrator can end it.
    let cmd = if restart {
        "/c schtasks /end /tn NetLeash & schtasks /run /tn NetLeash"
    } else {
        "/c schtasks /run /tn NetLeash"
    };
    if !run_elevated("cmd.exe", cmd) {
        return false;
    }
    if restart {
        std::thread::sleep(Duration::from_secs(2));
    }
    (0..60).any(|_| {
        std::thread::sleep(Duration::from_millis(500));
        fetch(port, 0).is_some()
    })
}

/// Make sure NetLeash is running; offer to start it if not.
fn ensure_running(port: u16) -> bool {
    if fetch(port, 0).is_some() {
        return true;
    }
    if start_service(port, false) {
        return true;
    }
    message(
        "NetLeash is not running, so its firewall rules and limits are off.\n\n\
         Starting it needs Administrator rights. Open NetLeash again and choose Yes \
         when Windows asks.",
    );
    false
}

// ---- the NetLeash window --------------------------------------------------------------

/// Whether a window title is NetLeash's app window. The page sets its title
/// to "↓ 1.2 MB/s ↑ 40 KB/s — NetLeash" (just "NetLeash" while loading); an
/// ordinary browser window adds " - Microsoft Edge" and doesn't match.
fn is_netleash_title(t: &str) -> bool {
    t == "NetLeash" || t.ends_with("— NetLeash")
}

/// NetLeash's visible app window (a top-level Chromium/Edge window), if open.
fn find_window() -> Option<HWND> {
    unsafe extern "system" fn each(hwnd: HWND, lp: LPARAM) -> BOOL {
        let mut title = [0u16; 128];
        let mut class = [0u16; 64];
        unsafe {
            let n = GetWindowTextW(hwnd, title.as_mut_ptr(), 128) as usize;
            let c = GetClassNameW(hwnd, class.as_mut_ptr(), 64) as usize;
            let title = String::from_utf16_lossy(&title[..n]);
            let class = String::from_utf16_lossy(&class[..c]);
            if IsWindowVisible(hwnd) != 0
                && class.starts_with("Chrome_WidgetWin")
                && is_netleash_title(&title)
            {
                *(lp as *mut HWND) = hwnd;
                return 0; // stop
            }
        }
        1
    }
    let mut found: HWND = std::ptr::null_mut();
    unsafe { EnumWindows(Some(each), (&mut found as *mut HWND) as LPARAM) };
    (!found.is_null()).then_some(found)
}

/// Where Edge (on every Windows 10/11) or Chrome is installed.
fn app_browser() -> Option<String> {
    for exe in ["msedge.exe", "chrome.exe"] {
        let key = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe}");
        for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
            if let Some(p) = reg_string(root, &key, None)
                && std::path::Path::new(&p).exists()
            {
                return Some(p);
            }
        }
    }
    None
}

/// Show NetLeash in a window of its own: bring an open one forward, else open
/// an Edge (or Chrome) app window, else fall back to a browser tab.
fn open_ui(port: u16, anchor: &str) {
    if let Some(w) = find_window() {
        unsafe {
            if IsIconic(w) != 0 {
                ShowWindow(w, SW_RESTORE);
            }
            SetForegroundWindow(w);
        }
        return;
    }
    let url = format!("http://127.0.0.1:{port}/{anchor}");
    let (file, params) = match app_browser() {
        Some(b) => (b, format!("--app={url} --window-size=1280,860")),
        None => (url, String::new()),
    };
    let (verb, file, params) = (wide("open"), wide(&file), wide(&params));
    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
}

/// What the tray icon and the shortcuts do: start NetLeash if needed, then show it.
fn open(port: u16, anchor: &str) {
    if ensure_running(port) {
        open_ui(port, anchor);
    }
}

fn base_data(t: &Tray) -> NOTIFYICONDATAW {
    let mut d: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    d.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    d.hWnd = t.hwnd;
    d.uID = 1;
    d
}

fn add_icon(t: &Tray) {
    let mut d = base_data(t);
    d.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    d.uCallbackMessage = WM_TRAY;
    d.hIcon = t.icon;
    fill(&mut d.szTip, "NetLeash");
    unsafe {
        Shell_NotifyIconW(NIM_ADD, &d);
        d.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        Shell_NotifyIconW(NIM_SETVERSION, &d);
    }
}

fn set_tip(t: &Tray, tip: &str) {
    let mut d = base_data(t);
    d.uFlags = NIF_TIP | NIF_SHOWTIP;
    fill(&mut d.szTip, tip);
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &d) };
}

fn notify(t: &Tray, title: &str, text: &str) {
    let mut d = base_data(t);
    d.uFlags = NIF_INFO;
    d.dwInfoFlags = NIIF_USER;
    d.hBalloonIcon = t.icon;
    fill(&mut d.szInfoTitle, title);
    fill(&mut d.szInfo, text);
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &d) };
}

fn poll(t: &mut Tray) {
    let Some(v) = fetch(t.port, t.seq.unwrap_or(u64::MAX)) else {
        set_tip(t, "NetLeash is not running\nClick to start it");
        return;
    };
    t.autostart = v["autostart"].as_bool();
    let rate = |k: &str| v[k].as_f64().unwrap_or(0.0);
    let open = v["open_alerts"].as_u64().unwrap_or(0);
    let mut tip = format!(
        "NetLeash\n↓ {}   ↑ {}",
        fmt_rate(rate("down_rate")),
        fmt_rate(rate("up_rate"))
    );
    if open > 0 {
        tip += &format!(
            "\n{open} new program{} to review",
            if open == 1 { "" } else { "s" }
        );
    }
    set_tip(t, &tip);

    let seq = v["seq"].as_u64().unwrap_or(0);
    let popups = setting(POPUPS);
    match t.seq {
        // First poll after logon: one summary instead of replaying old alerts.
        None if open > 0 && popups => notify(
            t,
            "NetLeash",
            &format!(
                "{open} new program{} waiting for your decision. Click to review.",
                if open == 1 { " is" } else { "s are" }
            ),
        ),
        Some(prev) if seq > prev && popups => {
            let new = v["new"].as_array().cloned().unwrap_or_default();
            let blocked = new
                .iter()
                .any(|a| a["auto_blocked"].as_bool() == Some(true));
            let names: Vec<String> = new
                .iter()
                .filter_map(|a| a["name"].as_str().map(String::from))
                .collect();
            let what = match names.as_slice() {
                [one] => format!("{one} started using the network."),
                [] => "A new program started using the network.".into(),
                many => format!(
                    "{} and {} more started using the network.",
                    many[0],
                    many.len() - 1
                ),
            };
            let then = if blocked {
                " Blocked until you allow it. Click to review."
            } else {
                " Click to review."
            };
            notify(t, "New program on the network", &(what + then));
        }
        _ => {}
    }
    t.seq = Some(seq);
}

fn show_menu(t: &Tray) {
    let check = |on: bool| if on { MF_CHECKED } else { MF_UNCHECKED };
    let items = [
        (MF_STRING, CMD_OPEN, "Open NetLeash"),
        (MF_SEPARATOR, 0, ""),
        (
            // Grayed while NetLeash isn't running (it is what changes this).
            MF_STRING
                | check(t.autostart == Some(true))
                | if t.autostart.is_none() { MF_GRAYED } else { 0 },
            CMD_AUTOSTART,
            "Start NetLeash at startup",
        ),
        (MF_STRING | check(setting(TRAY_AT_SIGNIN)), CMD_TRAY_AT_SIGNIN, "Show this icon at sign-in"),
        (MF_STRING | check(setting(POPUPS)), CMD_POPUPS, "New-program pop-ups"),
        (MF_SEPARATOR, 0, ""),
        (MF_STRING, CMD_RESTART, "Restart NetLeash"),
        (MF_STRING, CMD_QUIT, "Quit NetLeash"),
        (MF_SEPARATOR, 0, ""),
        (MF_STRING, CMD_EXIT, "Exit tray icon"),
    ];
    unsafe {
        let menu = CreatePopupMenu();
        for (flags, id, text) in items {
            let w = wide(text);
            let text = if flags & MF_SEPARATOR != 0 { std::ptr::null() } else { w.as_ptr() };
            AppendMenuW(menu, flags, id, text);
        }
        SetMenuDefaultItem(menu, CMD_OPEN as u32, 0);
        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(t.hwnd); // so the menu closes when clicking elsewhere
        TrackPopupMenu(
            menu,
            TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            0,
            t.hwnd,
            std::ptr::null(),
        );
        DestroyMenu(menu);
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let handled = TRAY.with(|cell| {
        // The menu's own message loop can deliver a timer tick while we are
        // still inside this function: skip it rather than borrow twice.
        let Ok(mut guard) = cell.try_borrow_mut() else {
            return None;
        };
        let t = guard.as_mut()?;
        let port = t.port;
        // Anything that may wait (an Administrator prompt, NetLeash starting)
        // runs on its own thread, so the icon keeps responding.
        let later = |f: Box<dyn FnOnce() + Send>| {
            std::thread::spawn(f);
        };
        match msg {
            WM_TIMER if wp == POLL_TIMER => poll(t),
            WM_TRAY => match (lp as u32) & 0xFFFF {
                NIN_SELECT | WM_LBUTTONUP => later(Box::new(move || open(port, ""))),
                NIN_BALLOONUSERCLICK => later(Box::new(move || open(port, "#alerts"))),
                WM_CONTEXTMENU | WM_RBUTTONUP => show_menu(t),
                _ => {}
            },
            WM_COMMAND => match wp & 0xFFFF {
                CMD_OPEN => later(Box::new(move || open(port, ""))),
                CMD_AUTOSTART => {
                    let on = t.autostart != Some(true);
                    t.autostart = Some(on);
                    later(Box::new(move || {
                        if !post(port, "/api/autostart", &format!(r#"{{"on":{on}}}"#)) {
                            message("NetLeash could not change its startup setting. See netleash.log.");
                        }
                    }));
                }
                CMD_TRAY_AT_SIGNIN => set_setting(TRAY_AT_SIGNIN, !setting(TRAY_AT_SIGNIN)),
                CMD_POPUPS => set_setting(POPUPS, !setting(POPUPS)),
                CMD_RESTART => later(Box::new(move || {
                    if !start_service(port, true) {
                        message("NetLeash was not restarted. Restarting needs Administrator rights.");
                    }
                })),
                CMD_QUIT => {
                    // HWND isn't Send; the thread only posts to it.
                    let win = hwnd as isize;
                    later(Box::new(move || {
                        if !confirm(
                            "Quit NetLeash?\n\n\
                             This stops NetLeash completely: its blocks, firewall rules and \
                             bandwidth limits are switched off, and its window and this icon close.\n\n\
                             It stays off until you open NetLeash again or restart Windows.\n\n\
                             Windows will ask for Administrator rights.",
                        ) {
                            return;
                        }
                        if !quit_service(port) {
                            message(
                                "NetLeash is still running. Quitting it needs Administrator \
                                 rights: choose Yes when Windows asks.",
                            );
                            return;
                        }
                        unsafe {
                            if let Some(w) = find_window() {
                                PostMessageW(w, WM_CLOSE, 0, 0);
                            }
                            PostMessageW(win as HWND, WM_COMMAND, CMD_EXIT, 0);
                        }
                    }));
                }
                CMD_EXIT => unsafe {
                    DestroyWindow(hwnd);
                },
                _ => {}
            },
            WM_DESTROY => {
                let d = base_data(t);
                unsafe {
                    Shell_NotifyIconW(NIM_DELETE, &d);
                    PostQuitMessage(0);
                }
            }
            // Explorer restarted: the notification area forgot our icon.
            m if m == t.taskbar_created && m != 0 => add_icon(t),
            _ => return None,
        }
        Some(0)
    });
    handled.unwrap_or_else(|| unsafe { DefWindowProcW(hwnd, msg, wp, lp) })
}

fn main() {
    let mut port = 5199u16;
    let (mut open_now, mut at_signin) = (false, false);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--port" => port = args.next().and_then(|v| v.parse().ok()).unwrap_or(port),
            "--open" => open_now = true,
            "--autostart" => at_signin = true,
            _ => {}
        }
    }
    if at_signin && !setting(TRAY_AT_SIGNIN) {
        return;
    }
    if open_now {
        open(port, "");
    }
    unsafe {
        // One tray icon per user session: a shortcut click with the icon
        // already there ends here, after opening the window.
        let name = wide("Local\\NetLeashTray");
        CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        if GetLastError() == ERROR_ALREADY_EXISTS {
            return;
        }

        let hinst = GetModuleHandleW(std::ptr::null());
        let class = wide("NetLeashTrayWindow");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: hinst,
            lpszClassName: class.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );

        // netleash.ico sits next to this program; fall back to a stock icon.
        let ico = std::env::current_exe()
            .map(|p| p.with_file_name("netleash.ico"))
            .unwrap_or_default();
        let ico_w = wide(&ico.display().to_string());
        let mut icon = LoadImageW(
            std::ptr::null_mut(),
            ico_w.as_ptr(),
            IMAGE_ICON,
            GetSystemMetrics(SM_CXSMICON),
            GetSystemMetrics(SM_CYSMICON),
            LR_LOADFROMFILE,
        ) as HICON;
        if icon.is_null() {
            icon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
        }
        let taskbar_created = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());

        let tray = Tray {
            hwnd,
            icon,
            port,
            seq: None,
            taskbar_created,
            autostart: None,
        };
        add_icon(&tray);
        TRAY.with(|c| *c.borrow_mut() = Some(tray));
        TRAY.with(|c| poll(c.borrow_mut().as_mut().unwrap()));
        SetTimer(hwnd, POLL_TIMER, POLL_MS, None);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_and_text_buffers() {
        assert_eq!(fmt_rate(512.0), "512 B/s");
        assert_eq!(fmt_rate(1536.0), "1.5 KB/s");
        assert_eq!(fmt_rate(50.0 * 1024.0 * 1024.0), "50 MB/s");
        let mut buf = [0u16; 5];
        fill(&mut buf, "abcdefgh");
        assert_eq!(&buf, &[97, 98, 99, 100, 0]);
    }

    #[test]
    fn encodes_powershell_commands() {
        // Values from PowerShell: [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes(...))
        assert_eq!(encode_command("dir"), "ZABpAHIA");
        assert_eq!(encode_command("ab"), "YQBiAA==");
        assert_eq!(encode_command("abcd"), "YQBiAGMAZAA=");
    }

    #[test]
    fn finds_only_the_app_window_title() {
        assert!(is_netleash_title("NetLeash"));
        assert!(is_netleash_title("↓ 3.64 MB/s ↑ 673 KB/s — NetLeash"));
        assert!(!is_netleash_title("↓ 3.64 MB/s ↑ 673 KB/s — NetLeash - Personal - Microsoft Edge"));
        assert!(!is_netleash_title("NetLeash — Decide what may use your network"));
    }
}
