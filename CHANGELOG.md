# Changelog

## 0.3.1 (2026-12-13)

Updating keeps your rules and settings: run **Install NetLeash.exe** from
the new download.

**Quit NetLeash.** The tray icon's menu has a new **Quit NetLeash** item that
stops NetLeash completely, for when the network or a VPN misbehaves and you
want to rule NetLeash out. It switches off every block, rule and limit,
closes NetLeash's window and the tray icon, and keeps NetLeash from starting
itself again. Opening NetLeash (or restarting Windows) brings it back.
Windows asks for Administrator rights, as it does for Restart.

## 0.3.0 (2026-11-28)

Updating keeps your rules and settings: run **Install NetLeash.exe** from
the new download.

**NetLeash in its own window.** The desktop and Start-menu icons open
NetLeash as a window of its own instead of a browser tab, and bring it
forward when it is already open.

**Starts NetLeash when it isn't running.** If NetLeash was ended, its icon
offers to start it again (Windows asks for Administrator rights, as ending
it did).

**Tray menu settings.** Right-click the tray icon for:
- Start NetLeash at startup
- Show this icon at sign-in
- New-program pop-ups
- Restart NetLeash

**Updates are not new programs.** Many programs install each version in a
folder of its own, so every update used to show up under New programs. An
update is now recognised as the same program: it is listed quietly under
"updates recognised", and a rule you set for the old version moves to the
new one, so an update can't slip past a block or a limit. Windows' own
programs no longer count as new either. Existing alerts that were really
updates are cleared on the first start.

**A tidier New programs box.** It shows a few programs at a time and can be
folded away, so it no longer pushes the program list off the screen.

**Blocking a browser asks first.** Blocking a web browser's outgoing
traffic explains that it cuts the browser off from websites (NetLeash's own
window keeps working) and asks you to confirm.

## 0.2.0 (2026-11-03)

Updating keeps your rules: run **Install NetLeash.exe** from the new download.

**Download limits that hold.** A 200 KB/s limit now gives 200 KB/s, also
with a browser speed test that opens dozens of connections. Before, the
same test got 20 to 70 KB/s.
- Each connection waits in its own queue and the queues take turns, so a
  busy download can't hold up a small one.
- Packets wait (up to a second) instead of being dropped. When a queue is
  full, the connection holding the most loses a packet, not one that has
  only a packet or two in flight.
- Acknowledgements are never held back, so a download limit no longer
  slows the same program's uploads.
- A busy PC no longer makes a limit undershoot: time the limiter missed is
  made up.
- `netleash.log` shows every 10 seconds what each limit let through.

**Blocking a browser no longer locks you out of NetLeash.** Connections
to the PC itself (127.0.0.1) always stay open, so the NetLeash page keeps
working in a blocked browser. If a change can't be saved, the page now
says so and shows the setting that is really in force.

**Installer.**
- The download now opens with **Install NetLeash.exe** (with the NetLeash
  icon) and README.txt; everything else is in the `files` folder.
- An update no longer fails when a NetLeash file is still in use, and a
  failed update starts NetLeash again instead of leaving the PC without
  its rules.
- The page header shows the version you run.

## 0.1.0 (2026-11-01)

First release.
