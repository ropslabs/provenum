# ADR 0018: Alpine containers

- Status: accepted (2026-12-21)
- Date: 2026-12-21

## Context

Many upstream images are based on Alpine. Provenum finds them, their image and their base OS, but
`containerpkgs` reads only dpkg: an Alpine container is `unsupported` ("distribution "alpine" is
not supported yet"), so neither "where does it run, am I affected?" nor an alert works for it
(ADR 0015). Alpine **hosts** are rarer and stay under "Later" in the roadmap.

## Checked on real data (2026-12-21)

**Advisories (secdb).** `https://secdb.alpinelinux.org/<branch>/<repo>.json`, one file per branch
(`v3.2` … `v3.25`, `edge`) and repository (`main`, `community`).

- Format: `distroversion`, `reponame`, `packages[].pkg.{name, secfixes}`; `secfixes` maps a fixed
  version to a list of IDs. `name` is the **origin** (source) package. There is nothing else: no
  severity, no date, no description, no affected range.
- An entry of the list can hold several IDs in one string (`CVE-2023-44441 ZDI-CAN-22093`). Not
  only CVEs (XSA, GHSA, …).
- Fixed version `0` means the package is not affected (the convention of `secfixes`: 108 CVE
  entries in v3.21). The same CVE can be listed under `0` **and** under a real version of the same
  package (`postgresql17`, CVE-2026-14681).
- Unfixed CVEs are **not** in the data, and neither is a priority.
- Size: 75–190 KiB per file, served uncompressed; all branches from v3.19 to v3.25 with both
  repositories are under 2 MiB. v3.21: about 9,300 (package, CVE) pairs.
- Licence: CC BY-SA 4.0 (`https://secdb.alpinelinux.org/license.txt`).

**OSV.dev, ecosystem `Alpine:v3.x`** (`Alpine/all.zip`: 10 MiB, 50 MiB unpacked, 12,237 records)
is converted from secdb. Compared for v3.19, v3.21 and v3.23: it has no (package, CVE) pair that
secdb lacks, and the same fixed versions except the two-version cases above. It leaves out the
entries that are only `0` (73 to 179 per branch), so "not affected" is lost. It adds severity and
dates from NVD, and also has no unfixed CVEs.

**Installed packages.** `/lib/apk/db/installed`: one block per package, blocks separated by an
empty line, `key:value` lines. Used: `P` (name), `V` (version, with `-rN`), `A` (arch), `o`
(origin, on every package of the images checked). `F`/`R` list the files. Checked on the 3.21.0,
3.25.0 and edge minirootfs; the path is `/lib/apk/db` in all three.

**Release.** `/etc/alpine-release` holds `3.21.0`; os-release has `ID=alpine` and the same value
in `VERSION_ID`. An edge snapshot holds `3.25.0_alpha20261128` and names `…/edge/main` in
`/etc/apk/repositories`; the released image of 3.25 names `…/v3.25/main`.

**Version comparison.**

- `github.com/knqyf263/go-apk-version` (Apache 2.0, last commit 2020-06) orders a pre-release
  suffix after a `0` component as newer than the release: `1.0_rc1 > 1.0`, `2.0_beta1 > 2.0`,
  `18.0_rc20260919 > 18.0`. apk-tools says older. The issue is open, and secdb has such versions.
- `gitlab.alpinelinux.org/alpine/go/version` (MIT) exports tokenising and validation but no
  comparison (v0.10.1).
- apk-tools, for reference: `1.2.2_pre2-r0 < 1.2.2-r0`, `8.2.0_rc5-r0 < 8.2.0-r0`,
  `11.0.12_p7-r0 > 11.0.12-r0`, `1.2.4_git20230717-r5 > 1.2.4-r0`,
  `1.2.4_git20230717-r5 < 1.2.4_git20230717-r6`, `1.37.0-r9 < 1.37.0-r14`, `1.1.1a < 1.1.1b`.

**Reading files in a container.** `containerpkgs` opens `/proc/<pid>/root` with `os.Root` and
resolves symlinks inside that root (`internal/collect/rootfs`), with size limits and one memory
budget for all containers of a run. It is not tied to dpkg.

## Proposal

### 1. Scope: containers only

Alpine containers are inventoried and matched. Alpine hosts stay under "Later". No RHEL family.

### 2. Source: secdb is the only one

`main` and `community` of the release branches, fetched from Alpine. OSV.dev is not used for
Alpine: it is a copy that loses the `0` entries. Feed data is untrusted (ADR 0011).

secdb is under CC BY-SA 4.0 (decided 2026-12-21): the feed's attribution names Alpine's secdb and
the licence in the data sources of the UI, as for Canonical's data, and the fixtures are small
real excerpts with a README next to them naming source, date and licence.

### 3. Inventory

- `containerpkgs` gets an apk parser behind the same safe path, limits and budget. No file index:
  the use of a package inside a container is not recorded for Debian images either.
- The origin `o` is the package's source name; its source version is `V`.
- The branch comes from `/etc/alpine-release` (`3.21.10` → `v3.21`).
- **edge** (a release with a suffix such as `_alpha…`) is inventoried but not assessed, with the
  reason: it is a rolling branch, and no fixed point to compare with.
- No database at the known path: `unsupported`, never an empty package list.

### 4. Version comparison: our own

A small implementation of apk's ordering in the matcher, no new dependency. It is written from
apk's documented and observed behaviour (apk-tools is GPL-2.0; no code is copied), table-tested
and checked against `apk version -t` in a disposable container over the versions in secdb. A
version that cannot be parsed makes the finding `unconfirmed`.

### 5. Matching

- By origin and branch, over `main` and `community` together (the installed database does not say
  which repository a package came from).
- Installed older than the fix: fix published, "pull or rebuild the image". Installed at or above
  the fix: fixed. Only `0`: not affected. `0` and a real version: the real version counts.
- A CVE secdb does not list for the package is **unknown**, never "not affected".
- **Limit:** vulnerabilities without a fix do not exist in this data. An Alpine container with no
  finding has no *published fix pending*; the container and `where` views say so.
- **No priority of its own:** CISA KEV is P0, the watchlist P1, everything else follows the policy
  as for other container findings. EPSS stays a reason.
- A branch out of support on endoflife.date shows "end of life" in the container, as a Debian
  release does (decided 2026-12-21): the container's base OS and its support, decided like a
  host's. Its secdb data may miss newer fixes.
- A package from another source (`testing`, a third-party repository) is not in the data: its
  CVEs are unknown.

### 6. Actions and watchlist

Image actions as in M3b PR 7a (`image-refresh`, `image-rebuild`); a container alert where no image
fixes a KEV or watched finding. The watchlist works on the origin; a binary name is turned into
its origin with a note, as for Debian.

### 7. Work (about three PRs)

1. Collector: apk database and release in containers, fixtures, fuzz target.
2. secdb feed and apk version comparison.
3. Matching, image actions, watchlist, `where`, UI, docs.

**Acceptance:** containers from `alpine:3.19`, `3.20`, `3.21` and `3.24` (a supported branch,
added 2026-12-21) and one outdated image pinned by digest on a test host: packages and origins agree with `apk info`; the pending fixes agree with
what `apk upgrade --simulate` shows as security fixes per secdb; a KEV or watched finding raises
its alert or image action; a CVE that is not listed appears as unknown; 3.19–3.21 show "end of
life", 3.24 does not.

## Consequences

- `alpine:3.19` (support ended 2025-11-01), `3.20` (2026-04-01) and `3.21` (2026-11-01) are all
  out of support on the day of this ADR: they test matching and "end of life"; `3.24` tests a
  supported branch.
- "No findings" means less for Alpine than for Debian; the views have to say it.
- We own a version comparison and its tests. CLAUDE.md names `go-apk-version` as the later choice;
  it changes with the acceptance of this ADR.
- Paths inside a container are now resolved two ways: `os.Root` with our own symlink resolution
  (`containerpkgs`, and apk with it) and `openat2` with `RESOLVE_IN_ROOT` (ADR 0016). Merging them
  into one mechanism is under "Later" in the roadmap (decided 2026-12-21).
