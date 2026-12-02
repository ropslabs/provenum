# Source versions without the binary's epoch

Four unmodified paragraphs copied from the root filesystem fixtures in `../../rootfs/`
(see `../../rootfs/SOURCE.md` for how those were built; official `debian:12` and `ubuntu:24.04`
images, no host data). They show how the `Source:` version relates to the binary `Version:`
in real dpkg status files.

| Package | Binary `Version` | `Source` | Case | Expected matcher behaviour (M3) |
|---|---|---|---|---|
| `libbpf1` (Ubuntu 24.04) | `1:1.3.0-2build2` | `libbpf (1.3.0-2build2)` | epoch missing in Source | reconstruct source version `1:1.3.0-2build2` |
| `bsdutils` (Debian 12) | `1:2.38.1-5+deb12u3` | `util-linux (2.38.1-5+deb12u3)` | epoch missing in Source | reconstruct source version `1:2.38.1-5+deb12u3` |
| `libcap2` (Debian 12) | `1:2.66-4+deb12u3+b1` | `libcap2 (1:2.66-4+deb12u3)` | binNMU, Source carries epoch | use Source version as-is |
| `linux-image-6.1.0-57-amd64` (Debian 12) | `6.1.192-3` | `linux-signed-amd64 (6.1.192+3)` | template package, versions differ, no epoch anywhere | use Source version as-is |

Rule (ROADMAP M3): if the Source version has no epoch, the binary version has one, and upstream
version and revision of both are identical, the epoch is taken from the binary version. If the
Source version has no epoch, the binary has one, and upstream/revision differ, the finding is
marked `unconfirmed`. No real example of that last case was found yet; M3 adds one (or a clearly
marked synthetic one) when the matcher is built.

The collector records `Source` exactly as dpkg wrote it; `TestDpkgSourceEpochFixture` pins that.
