# dpkglog fixtures

- `debian-12-upgrade.log`: an excerpt of `/var/log/dpkg.log` written by dpkg 1.21 in a throwaway
  container of the official image `debian:12.0`
  (`sha256:3d868b5eb908155f3784317b3dda2941df87bbbbaa4608f84881de66d9bb297b`) after
  `apt-get update && apt-get -y upgrade`, on 2026-12-20. The container's time zone is UTC (no
  `/etc/localtime`). Kept: every `startup` line and every line of `bash`, `libc6`, `libcap2`,
  `libsystemd0`, `libudev1`, `login` and `tzdata`; nothing else was changed. It shows that a
  package's files are replaced between its `upgrade` line and its `status unpacked <new version>`
  line (`tzdata`: 16:11:44 and 16:11:49).
- `Europe-Berlin`: the compiled time zone file `/usr/share/zoneinfo/Europe/Berlin` of the tz
  database (public domain), as `/etc/localtime` points to it on a host in that zone.
