# systemd D-Bus recordings

Recorded 2026-12-02 from a development machine (Ubuntu 24.04, systemd 255) with `busctl`:

- `ListUnits` on `org.freedesktop.systemd1.Manager` (signature `a(ssssssouso)`)
- per unit: `Unit.FragmentPath`, `Service.ExecStart` (signature `a(sasbttttuii)`),
  `Service.MainPID`, `Timer.Unit`, via `busctl get-property`

`units.json` keeps 12 representative units (running and inactive services, a oneshot, a
template instance, two timers, a `not-found` unit) in a compact form: the ListUnits columns plus
those properties. Paths, PIDs and descriptions are unmodified; they contain no host-specific data.

Test marker: the `argv` of `cron.service` gained `--password=fixture-secret-must-not-appear`;
tests assert that ExecStart arguments never reach a snapshot (only executable paths are kept).

API reference: https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html
