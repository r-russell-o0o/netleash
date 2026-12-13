//! "Start NetLeash at startup": the triggers of the scheduled task the
//! installer registers (at boot, plus a restart every 5 minutes if NetLeash
//! has stopped). Turning it off disables both triggers but keeps the task, so
//! the tray can still start NetLeash by hand.
//!
//! NetLeash runs as SYSTEM, so it can read and change its own task; users
//! can't read it without elevation. The tray therefore asks over the local
//! API. This uses PowerShell's ScheduledTasks module, as qos.rs does for
//! NetQosPolicy: windows-sys has no Task Scheduler COM bindings.

use std::process::Command;
use std::sync::atomic::{AtomicU8, Ordering};

const TASK: &str = "NetLeash";

/// 0 = not known (not read yet, or not installed as a task), 1 = on, 2 = off.
static STATE: AtomicU8 = AtomicU8::new(0);

/// The last known setting; `None` before `refresh` has run or without a task
/// (a NetLeash started by hand, or in demo mode).
pub fn get() -> Option<bool> {
    match STATE.load(Ordering::Relaxed) {
        1 => Some(true),
        2 => Some(false),
        _ => None,
    }
}

/// Read the task's triggers again. Takes about a second (PowerShell).
pub fn refresh() {
    let script = format!(
        "(Get-ScheduledTask -TaskName '{TASK}' -ErrorAction Stop).Triggers | ForEach-Object {{ $_.Enabled }}"
    );
    let v = match run(&script) {
        Ok(out) => parse(&out),
        Err(_) => 0,
    };
    STATE.store(v, Ordering::Relaxed);
}

/// The tray's "Quit NetLeash" turns the 5-minute trigger off, so NetLeash
/// stays stopped. When it starts again (boot, or the tray icon), turn that
/// trigger back on, unless startup is off altogether (the boot trigger too).
/// True if it was turned back on.
pub fn resume() -> bool {
    let script = format!(
        "$ErrorActionPreference = 'Stop'\n\
         $t = Get-ScheduledTask -TaskName '{TASK}'\n\
         $boot = $t.Triggers | Where-Object {{ $_.CimClass.CimClassName -eq 'MSFT_TaskBootTrigger' }}\n\
         $timer = $t.Triggers | Where-Object {{ $_.CimClass.CimClassName -eq 'MSFT_TaskTimeTrigger' }}\n\
         if ($boot.Enabled -and $timer -and -not $timer.Enabled) {{\n\
           $timer.Enabled = $true\n\
           Set-ScheduledTask -TaskName '{TASK}' -Trigger $t.Triggers | Out-Null\n\
           'resumed'\n\
         }}\n"
    );
    run(&script).is_ok_and(|out| out.contains("resumed"))
}

/// "True"/"False" per trigger: on if any trigger is enabled.
fn parse(out: &str) -> u8 {
    let lines: Vec<&str> = out.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if lines.iter().any(|l| l.eq_ignore_ascii_case("true")) {
        1
    } else if lines.iter().any(|l| l.eq_ignore_ascii_case("false")) {
        2
    } else {
        0
    }
}

/// Turn both triggers on or off, then read the result back.
pub fn set(on: bool) -> Result<(), String> {
    let flag = if on { "$true" } else { "$false" };
    let script = format!(
        "$ErrorActionPreference = 'Stop'\n\
         $t = Get-ScheduledTask -TaskName '{TASK}'\n\
         foreach ($g in $t.Triggers) {{ $g.Enabled = {flag} }}\n\
         Set-ScheduledTask -TaskName '{TASK}' -Trigger $t.Triggers | Out-Null\n"
    );
    run(&script)?;
    refresh();
    match get() {
        Some(now) if now == on => Ok(()),
        _ => Err("the startup task did not change".into()),
    }
}

fn run(script: &str) -> Result<String, String> {
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "-",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(script.as_bytes())?;
            child.wait_with_output()
        })
        .map_err(|e| format!("could not run powershell: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "startup task: {}",
            err.trim().lines().next().unwrap_or("failed")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triggers_read_as_on_off_or_unknown() {
        assert_eq!(parse("True\r\nTrue\r\n"), 1);
        assert_eq!(parse("False\r\nTrue\r\n"), 1, "any enabled trigger starts it");
        assert_eq!(parse("False\r\nFalse\r\n"), 2);
        assert_eq!(parse(""), 0);
    }
}
