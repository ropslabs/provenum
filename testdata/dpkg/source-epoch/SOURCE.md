# Source versions without the binary's epoch

Five unmodified paragraphs copied from the root filesystem fixtures in `../../rootfs/`
(see `../../rootfs/SOURCE.md` for how those were built; official `debian:12` and `ubuntu:24.04`
images, no host data). They show how the `Source:` version relates to the binary `Version:`
in real dpkg status files.

| Package | Binary `Version` | `Source` | Case | Expected matcher behaviour (M3) |
|---|---|---|---|---|
| `libbpf1` (Ubuntu 24.04) | `1:1.3.0-2build2` | `libbpf (1.3.0-2build2)` | epoch of the binary package only | use Source version as-is |
| `bsdutils` (Debian 12) | `1:2.38.1-5+deb12u3` | `util-linux (2.38.1-5+deb12u3)` | epoch of the binary package only | use Source version as-is |
| `libcap2` (Debian 12) | `1:2.66-4+deb12u3+b1` | `libcap2 (1:2.66-4+deb12u3)` | binNMU, Source carries epoch | use Source version as-is |
| `linux-image-6.1.0-57-amd64` (Debian 12) | `6.1.192-3` | `linux-signed-amd64 (6.1.192+3)` | template package, versions differ, no epoch anywhere | use Source version as-is |
| `zlib1g` (Debian 12) | `1:1.2.13.dfsg-1` | `zlib` (no version) | source has the epoch; dpkg records the name only | source version = binary version, epoch included |

Rule (corrected 2026-12-07, ADR 0010): the `Source` version is compared exactly as dpkg recorded
it. The util-linux and libbpf **source** packages have no epoch (sources.debian.org lists util-linux
`2.38.1-5+deb12u3` and libbpf `1.1.2-0+deb12u1`), and the Debian Security Tracker names their fixed
versions without one; only some binary packages carry an epoch of their own. The earlier rule
("reconstruct the epoch from the binary") would have hidden every advisory of util-linux. The
binary-only epoch matters only when an apt candidate (a binary version) is turned into a source
version: the candidate must carry the same epoch, which is dropped.

When `Source` names no version (`zlib1g`), the source version is the binary version, epoch
included (deb-control(5)): the tracker names zlib's fixed versions with the epoch
(`1:1.2.13.dfsg-1+deb12u1`).

The collector records `Source` exactly as dpkg wrote it; `TestDpkgSourceEpochFixture` pins that,
and `TestSourceVersionIsUsedAsIs` in `internal/server/match` covers both directions.
