# Canonical OSV fixtures (Ubuntu)

Six `UBUNTU-CVE-*` records from Canonical's OSV data, copied **unchanged** from
`osv-all.tar.xz` of 2026-12-18 (`Last-Modified: Fri, 18 Dec 2026 18:47:47 GMT`), in the
tarball's own layout (`osv/cve/<year>/<id>.json`):

| Record | Why it is here |
|---|---|
| `UBUNTU-CVE-2026-88049` | fixed only in the Pro ecosystems (`Ubuntu:Pro:20.04:LTS` … `Ubuntu:Pro:26.04:LTS`, universe package `tesseract`); an interim release (`Ubuntu:26.10`) unfixed |
| `UBUNTU-CVE-2026-5419` | fixed in `Ubuntu:24.04:LTS` and `Ubuntu:26.04:LTS`; a FIPS ecosystem and an interim release that are not imported |
| `UBUNTU-CVE-2025-37818` | a kernel variant (`linux-gcp-6.14`) and a Realtime ecosystem that is not imported |
| `UBUNTU-CVE-2011-10007` | fixed in the standard 22.04 and 24.04 ecosystems and in `Ubuntu:Pro:20.04:LTS` (Infra-only) |
| `UBUNTU-CVE-2014-1869` | Ubuntu priority `negligible`, unfixed on every release |
| `UBUNTU-CVE-2011-3712` | withdrawn (`withdrawn` set): not imported |

- Source: <https://security-metadata.canonical.com/osv/osv-all.tar.xz>, also in
  <https://github.com/canonical/ubuntu-security-notices> (`osv/`); format documented in
  <https://documentation.ubuntu.com/security/docs/security-updates/osv/> (checked on 2026-12-19)
- Copyright: Canonical Ltd., Ubuntu Security Team
- Licence: Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0),
  <https://creativecommons.org/licenses/by-sa/4.0/>. These files stay under that licence, not
  under the project's Apache 2.0 licence.
