# os-release fixtures

Byte-exact copies of `/usr/lib/os-release` from the official Docker Hub images, taken
2026-12-02 with `docker run --rm <image> cat /usr/lib/os-release`:

| File | Image |
|---|---|
| `debian-11` | `debian:11` |
| `debian-12` | `debian:12` |
| `debian-13` | `debian:13` |
| `ubuntu-22.04` | `ubuntu:22.04` |
| `ubuntu-24.04` | `ubuntu:24.04` |
| `ubuntu-26.04` | `ubuntu:26.04` |

Format reference: os-release(5), https://manpages.debian.org/trixie/systemd/os-release.5.en.html
