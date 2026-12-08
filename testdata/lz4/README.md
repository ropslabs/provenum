# LZ4 fixtures

Made 2026-12-08 in a disposable `debian:12` container (no host data). The uncompressed data is
public Debian archive metadata.

- `apt-bookworm-updates-Packages.lz4`: written by **apt** itself (`apt-get update` with the image's
  `Acquire::GzipIndexes "true"`): the `bookworm-updates/main` amd64 Packages list, unmodified.
  Linked blocks, 64 KB maximum, no checksums (FLG `0x40`, BD `0x40`). Decompressed: 32,757 bytes,
  SHA-256 `80a1f6ee524222c49f230fc5700d00f946d0a47eb5258180106dd03df126e16a`.
- Written by the reference encoder, `lz4` 1.9.4 (Debian package `lz4`), from the first 150,000
  bytes of the `bookworm-security/main` amd64 Packages list (SHA-256
  `d0233e0afdebc97908881ac1e46b394cc55ccbdb5d8ede1d22f8e300bafce83c`):
  - `linked-64k-blockcrc-size.lz4`: `lz4 -BD -B4 --content-size -BX` (linked blocks, 64 KB,
    block checksums, content size, content checksum)
  - `linked-64k-hc.lz4`: `lz4 -9 -BD -B4` (high compression, linked blocks)
  - `indep-256k-nocrc.lz4`: `lz4 -B5 --no-frame-crc` (independent blocks, 256 KB, no checksum)
- `empty.lz4`: `printf "" | lz4` (a frame with no blocks).
