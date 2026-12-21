# ADR 0016: inventory of the Java archives of running processes

- Status: accepted (2026-12-21)
- Date: 2026-12-13, revised 2026-12-21 after a measurement (below)

## Context

ADR 0015 makes "where does it run, am I affected?" the core question. For a Log4Shell-style case
the answer is a library inside an application: `log4j-core-2.14.1.jar` in a Tomcat webapp, in a
Spring Boot fat jar, or in a container image. The package manager does not know it (unless it is
Debian's `liblog4j2-java`), and image metadata (ADR 0015, section 2a) names the JVM, not the
libraries. Provenum today finds the `java` process and its image, nothing more.

Scanning whole filesystems for archives is slow, finds unused copies (backups, caches, build
directories) and is not what Provenum is for. A running JVM says where to look: it has archives
open, its command line names its class path, and an application server has a directory it deploys
from. Since JDK 9 open archives are read through file descriptors and no longer mapped into memory,
so `procmaps` does not see them.

## Measurement (2026-12-21)

The first version of this ADR read open descriptors only. A throwaway experiment in containers,
one webapp with `log4j-api` and `log4j-core` 2.17.2, listed the application's archives in
`/proc/<pid>/fd`:

| Case | after start | right after the first request | 60 s, 15 min, after a forced GC |
|---|---|---|---|
| Tomcat 9 (Java 8, 17), webapp unpacked or WAR | none | the two jars in `WEB-INF/lib` | none |
| Tomcat 10 (Java 17), webapp unpacked or WAR | none | the two jars in `WEB-INF/lib` | none |
| Tomcat 9 (Java 8, 17), WAR kept packed | none | the `.war` | none |
| Tomcat 10 (Java 17), WAR kept packed | none | none | none |
| Spring Boot 2.7 (Java 8), 3.3 (Java 17), `java -jar` | `app.jar` | `app.jar` | `app.jar` |

Tomcat's own jars and, on Java 8, the JDK's stayed open throughout; on Java 8 the open jars are
also in `maps`, for exactly as long. "After start" was measured when all containers were ready, a
few seconds after some of them. Why Tomcat 10 showed no `.war` was not established (probably
closed between answer and measurement). Not measured: constant load, Jetty, WildFly.

So a scan of a Tomcat would in practice never see a webapp's libraries through descriptors alone:
one source is not enough.

## Proposal

### Collector `javaarchives` (in `provenum-collect`, read-only, standard library only)

1. **Find JVMs:** processes whose maps contain `libjvm.so`, on the host and in containers, from
   the one pass over `/proc/<pid>` that `procmaps` makes (ADR 0017, section "one attribution"):
   the artifacts extend `collect.Process` and take its unit or container. No second attribution.
2. **Three sources** for a JVM's archives. Every finding names each source it came from:

   | Source | Meaning | Read from |
   |---|---|---|
   | `opened` | the JVM had the archive open at scan time | `/proc/<pid>/fd` |
   | `process path` | the command line names it | `-jar`, `-cp`, `-classpath`, `--class-path` |
   | `webapp directory` | it lies where this Tomcat deploys from; loaded or not | `catalina.base/webapps` |

   - **`opened`:** entries of `/proc/<pid>/fd` that point to regular files ending in `.jar`,
     `.war` or `.ear`, opened **through the descriptor link**, so it works across mount namespaces
     and for deleted files.
   - **`process path`:** as the `java` launcher reads it, from `/proc/<pid>/cmdline`, which holds
     the arguments as given (wildcards and `@` files not expanded). `-jar` replaces any class
     path. A class path element `*` or `dir/*` means all `.jar` and `.JAR` files in that
     directory, hidden ones included, subdirectories not. An `@argfile` (Java 9 and later) is
     read where the launcher reads it: before the main class or `-jar`, not after it, not after
     `--disable-@files`, and not nested; quotes and `#` comments as the launcher takes them;
     wildcards in a class path from an argument file expand too. Checked against java(1) for Java
     21 and, for the placement of `@` files, nesting and wildcards, against the launcher itself
     (Temurin 17).
   - **`webapp directory`:** for a standalone Tomcat (main class
     `org.apache.catalina.startup.Bootstrap`): `-Dcatalina.base`, else `-Dcatalina.home`, then
     `webapps/*/WEB-INF/lib/*.jar` and `webapps/*.war` (its `WEB-INF/lib`, nesting depth 1). A
     webapp's directory and its `.war` are one place. What lies there may not be deployed or
     loaded (leftovers), which is why the source is named.
3. **Resolve paths inside the process's root** (below).
4. **Read only metadata** with `archive/zip`, never classes or other contents:
   - `META-INF/maven/<group>/<artifact>/pom.properties` (`groupId`, `artifactId`, `version`); a
     shaded or "uber" jar can hold several, each is one embedded artifact;
   - `META-INF/MANIFEST.MF`: `Implementation-Title`/`-Version`, `Bundle-SymbolicName`/`-Version`
     when there is no `pom.properties`;
   - the file name (`log4j-core-2.14.1.jar`) as the last resort, marked "version from file name".
5. **Nested archives:** a fat jar (Spring Boot `BOOT-INF/lib/`) or a packed WAR keeps its
   libraries inside. Nested archives are read one level deep (they are usually stored
   uncompressed and can be read in place).
6. **Package-owned archives** (`/usr/share/java/*.jar`, by the file index of `dpkgfiles` on the
   host and of `containerpkgs` in a container, decided by the resolved path): they stay with the
   package, and Debian's data keeps deciding their fix status. Their metadata is **read all the
   same**, and they are artifacts in `where` and for watchlist entries of kind `artifact`, marked
   "owned by package liblog4j2-java · fix status from Debian". Version ranges are compared with
   the `pom.properties` version. Reason: on a Log4Shell day the operator searches for
   `org.apache.logging.log4j:log4j-core`, and a Tomcat using `liblog4j2-java` must not be missing.
   The package's jar carries `pom.properties` (checked 2026-12-21: `liblog4j2-java` 2.19.0-2 on
   Debian 12, Debian 13 and Ubuntu 24.04). The JDK's own jars (Java 8) belong to the JVM, not to
   the application.
7. **Limits** (container contents are untrusted, ADR 0011): archives per JVM (e.g. 2,000), central
   directory entries per archive (e.g. 100,000), size of a metadata entry (64 KiB), nested depth 1,
   nested archives per archive, size of an argument file (64 KiB), entries per wildcard or webapps
   directory, and one time and memory budget for the collector shared like the container budget.
   A file is opened non-blocking and must be a regular file (a FIFO or device is refused). A
   breached limit is reported with the archive or process, never silently cut. Fuzz targets for
   the metadata, command line and argument file parsing.
8. **Nothing else leaves the host.** Command lines and argument files can hold passwords
   (`-D…password=…`). Only the archive paths and `catalina.base` are used; other arguments are
   never stored, logged or quoted in errors. The process's environment is not read.

### Paths stay inside the process's root

A container decides what its paths mean: a symlink `webapps/shop/WEB-INF/lib -> /etc`, or one
into another container's files, must not make the collector (running as root on the host) read
outside that container.

- Archives of `opened` are reached through `/proc/<pid>/fd/N`; no path is resolved.
- For the other two sources the collector opens `/proc/<pid>/root` and opens every path below it
  with **`openat2(2)`, `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS`** (Linux 5.6). openat2(2):
  "Treat the directory referred to by dirfd as the root directory while resolving pathname.
  Absolute symbolic links are interpreted relative to dirfd", and `..` cannot leave it. Magic
  links are disabled by `RESOLVE_IN_ROOT` only "currently", so the second flag is set
  explicitly. `RESOLVE_NO_XDEV` is **not** set: volumes mounted in a container are part of it.
- A relative path is first joined to the working directory (`readlink` of `/proc/<pid>/cwd`) and
  then resolved the same way. proc_pid_cwd(5) does not say what that link reads for a process in
  another mount namespace: checked in the collector PR; `(deleted)` or `(unreachable)` is a gap.
- Directory listings (wildcards, `webapps`) go through the same call, entry by entry.
- `EAGAIN` (a `..` raced with a rename) is retried a few times, then a gap.
- `openat2` has no wrapper in Go's `syscall` package: a raw system call (number 437 on amd64 and
  arm64). Go's `os.Root` is not used: it refuses absolute symlinks, which are legitimate inside a
  container.
- Without `openat2` (kernel before 5.6, or blocked by seccomp) there is **no own resolution in
  its place**: the two path sources are a gap, `opened` still works. That concerns, for example,
  Debian 10 and Ubuntu 20.04 with its GA kernel (5.4); Debian 11 (5.10) has `openat2`.
- The collector PR and the acceptance include a hostile symlink (absolute and `../..`) pointing
  at a marker archive outside the container; it must not be found.

Snapshot: per JVM process group the artifacts (`group`, `artifact`, `version`, `version_source`:
`pom`, `manifest`, `filename`; `sources`: `opened`, `process path`, `webapp directory`; path of
the outer archive; nested path). Collector status and coverage as every collector: a JVM whose
descriptors cannot be read (collector not root) is a coverage gap, not "no libraries".

**Application servers with library directories of their own** that are recognised but not read,
such as WildFly (`jboss-modules.jar`) and Jetty (`start.jar`), carry the gap **"artifacts may be
incomplete: only open archives"**, also when they are started with `-jar` or `-cp`. The markers
that recognise them are checked against real installations in the collector PR. Spring Boot and
other JVMs started with `-jar` or `-cp` carry no such gap. An empty list is never shown as "no
libraries".

### Server

- Stored like container packages, journaled (an artifact version changes after a deployment).
- **Identity is `group:artifact`** (`org.apache.logging.log4j:log4j-core`) in `where`, the
  watchlist and the Assets view: `where org.apache.logging.log4j:log4j-core '<2.17.1'` (Maven
  version order). The artifact name alone finds it in every group and shows the groups. An
  artifact whose metadata gives no group (manifest or file name) matches by name and is shown as
  "group unknown".
- **Watchlist with a version range** (new entry kind `artifact`):
  `watchlist add --artifact org.apache.logging.log4j:log4j-core '<2.17.1'`; without a range, any
  version. A match raises an alert (P1) **per place found** (host, unit or container, archive),
  from all three sources, reading "… · version not confirmed by the distributor · source:
  webapp directory"; a package-owned one reads "owned by package … · fix status from Debian"
  instead. **The queue groups them:** one entry per watch entry and host ("log4j-core <2.17.1 ·
  app-01 · 3 places"), the places underneath at level 2. An artifact of unknown version matches a ranged entry as "version unknown"
  (unknown is not absent). As a container alert, it is not an action.
- Assets view: "log4j-core 2.14.1 · in tomcat9.service on app-01 (webapps/shop/WEB-INF/lib) ·
  webapp directory · version not confirmed by the distributor".
- **No vulnerability data in this step.** On a Log4Shell day the operator reads the advisory,
  asks `where` and puts the artifact with its range on the watchlist.
- A later, separate step could add advisories for Maven artifacts (OSV's Maven data, from the
  GitHub Advisory Database; licence and format to be verified, ADR 0009), limited to KEV-listed
  CVEs, so that such a case raises a P0 alert by itself. Not part of this proposal.

## Effort (estimate)

About five PRs, more than `procmaps` plus `containerpkgs`:

1. Collector: JVM detection, descriptor walk, metadata reading, nested archives, limits, fuzz
   target, tests with synthetic archives built in the test (no real third-party jars in
   `testdata/`).
2. Collector: process path and Tomcat webapps, resolution inside the root, hostile symlink test.
3. Snapshot model and schema, ingest, storage, journal.
4. `where`, watchlist entries with ranges and Assets view for artifacts; Maven version comparison
   with table tests. With the optional `--cve` (amendment below).
5. Acceptance on a test VM, host and container, each case found by `where log4j-core` with the
   right version, place and source, after at least a minute without requests, and nothing written
   on the host:
   - Tomcat with an unpacked webapp and with a WAR kept packed (`unpackWARs=false`);
   - Java 8 (a Tomcat and a Spring Boot fat jar) and a current Java;
   - an application started with a `-cp` wildcard and one with an `@argfile`;
   - a shaded jar;
   - a package-owned log4j (`liblog4j2-java`), found by the artifact search and by a watchlist
     entry, with its package and Debian's fix status;
   - several places on one host, grouped and easy to read in the queue;
   - the hostile symlink, not followed;
   - a watchlist entry with a range raises the alert;
   - a Jetty or WildFly shows the gap, a Spring Boot application does not.

## Later

- Read `server.xml` (`appBase`, `Context docBase`) and `conf/Catalina/*/*.xml`, and nothing else
  of the configuration, to find webapps deployed outside `webapps`.
- Jetty and WildFly deployment directories.

## Limits (to be stated in the docs and in the answers)

- **Only running JVMs at scan time.** A Java job run by cron or a stopped service is not seen.
  Not in use is not "not present".
- **`opened` is a matter of timing.** Tomcat closes a webapp's archives within a minute
  (measured above); an archive loaded only that way is usually missed.
- **Deployed elsewhere:** `appBase` or `docBase` outside `webapps` are not found (Later).
- **Jetty and WildFly are untested** and their library directories are not read: open archives
  and the command line only, with the gap above.
- **Other class loaders** (an application server not recognised, plugins) can load from places
  neither open nor named, without a gap. Measured complete is the Spring Boot fat jar; other
  `-jar` and `-cp` applications were not measured.
- **Not read:** the class path from `CLASSPATH`, `JDK_JAVA_OPTIONS` or `JAVA_TOOL_OPTIONS`
  (environment), a manifest's `Class-Path`, the module path.
- **A webapp directory is not proof of use:** an archive there may never be loaded.
- **A package's pom version is the upstream version.** A fix Debian backports does not change it,
  so a range can match a package Debian has fixed: the fix status shown beside it decides.
- **No metadata, no reliable version:** a jar without `pom.properties` or manifest versions gets
  its version from the file name or none. Relocated (shaded) classes without kept metadata are
  not recognised; Provenum does not look into class files.
- **Not covered:** GraalVM native images and jlink runtimes (no jars), libraries loaded from other
  sources (network class loaders, generated classes), other languages (Python, Node.js, Go
  modules: the ARCHITECTURE non-goal stays).
- **Root needed:** reading another process's descriptors needs the same rights as `procmaps`
  (root via the installed mode's sudo rule, or `SYS_PTRACE`); without them a gap.
- **No vulnerability verdict** in this step (above): Provenum says where which version runs, not
  whether it is exploitable.

## Decision (2026-12-21)

Accepted as revised after the measurement, with one addition: package-owned archives are read and
appear as artifacts (collector, point 6).

## Amendment (2026-12-21): a fix Debian lists raises no alert

A watchlist match on a package-owned archive that Debian lists as fixed raises **no P1 alert**. It
is still shown, as "range matches · fixed by Debian". Reason: the `pom.properties` version is the
upstream version, which a backported fix does not change (Limits). This narrows "A match raises an
alert (P1) per place found" under Server; other places are unchanged.

## Amendment (2026-12-21): `--cve` on an artifact entry (PR 4)

A watchlist entry of kind `artifact` takes an optional `--cve`, which is how a fix Debian lists is
found. Without a CVE the match stays P1, with the note "Debian status not checked: add the CVE to
the entry".
