# Root filesystem fixtures

Excerpts of real root filesystems, built 2026-12-02 in disposable containers from the official
`debian:12` and `ubuntu:24.04` images (no host data). Build steps:

- `debian-12`: `dpkg --add-architecture i386`; `apt-get update -o Acquire::GzipIndexes=false`;
  `apt-get install --no-install-recommends linux-image-6.1.0-56-amd64 linux-image-6.1.0-57-amd64
  nginx curl openssl libc6:i386`; then install and remove `cron` (leaves it in state
  `config-files`). `dpkg-query -W | wc -l` = **133**.
- `ubuntu-24.04`: `apt-get update -o Acquire::GzipIndexes=false`; `apt-get install
  --no-install-recommends linux-image-6.8.0-149-generic linux-image-6.8.0-151-generic nginx curl
  openssl`. `dpkg-query -W | wc -l` = **123**.

What was copied and how it was trimmed (to keep the repository small):

- `usr/lib/os-release`, `etc/os-release` (relative symlink as in the image), merged-/usr
  symlinks `bin`, `sbin`, `lib`, `lib64` → `usr/*` (empty target directories).
- `var/lib/dpkg/status`: complete, unmodified.
- `var/lib/dpkg/info/*.list`: all files; lists longer than 200 lines (e.g. kernel images with
  thousands of modules) keep only lines under `/boot/`, `/etc/`, `bin`/`sbin`, `lib`, shared
  objects (`*.so*`) and systemd unit files.
- `var/lib/apt/lists/*_InRelease`: header fields only; checksum lists and the PGP signature
  body removed.
- `var/lib/apt/lists/*_Packages`: only paragraphs for installed packages plus the first three
  other paragraphs of each file.

- `etc/apt/sources.list.d/debian.sources`, `etc/apt/sources.list.d/ubuntu.sources` and Ubuntu's
  `etc/apt/sources.list` (only comments since 24.04): unmodified, copied 2026-12-08 from the stock
  `debian:12` and `ubuntu:24.04` images (the `make demo` targets).

Format references: sources.list(5), deb-control(5), deb-status(5), dpkg-query(1) (manpages.debian.org, trixie).
