# ADR 0016: inventory of the Java archives running processes have open

- Status: proposed (2026-12-13), to be decided after M4 step 2 (ADR 0015)
- Date: 2026-12-13

## Context

ADR 0015 makes "where does it run, am I affected?" the core question. For a Log4Shell-style case
the answer is a library inside an application: `log4j-core-2.14.1.jar` in a Tomcat webapp, in a
Spring Boot fat jar, or in a container image. The package manager does not know it (unless it is
Debian's `liblog4j2-java`), and image metadata (ADR 0015, section 2a) names the JVM, not the
libraries. Provenum today finds the `java` process and its image, nothing more.

Scanning whole filesystems for archives is slow, finds unused copies (backups, caches, build
directories) and is not what Provenum is for. A running JVM, however, keeps the archives it loads
classes from open; since JDK 9 they are read through file descriptors and are no longer mapped
into memory, so `procmaps` does not see them, but `/proc/<pid>/fd` does.

## Proposal

### Collector `javaarchives` (in `provenum-collect`, read-only, standard library only)

1. **Find JVMs:** processes whose maps contain `libjvm.so` (from the same pass as `procmaps`), on
   the host and in containers; attribution to unit or container as `procmaps` does it (cgroup).
2. **Open archives:** for each JVM, the entries of `/proc/<pid>/fd` that point to regular files
   ending in `.jar`, `.war` or `.ear`. The archive is opened **through the descriptor link**
   (`/proc/<pid>/fd/N`), so it works across mount namespaces (containers) and for deleted files.
   Deduplicated per run by device and inode.
3. **Read only metadata** with `archive/zip`, never classes or other contents:
   - `META-INF/maven/<group>/<artifact>/pom.properties` (`groupId`, `artifactId`, `version`); a
     shaded or "uber" jar can hold several, each is one embedded artifact;
   - `META-INF/MANIFEST.MF`: `Implementation-Title`/`-Version`, `Bundle-SymbolicName`/`-Version`
     when there is no `pom.properties`;
   - the file name (`log4j-core-2.14.1.jar`) as the last resort, marked "version from file name".
4. **Nested archives:** a fat jar (Spring Boot `BOOT-INF/lib/`, a WAR's `WEB-INF/lib/` not
   unpacked) keeps its libraries inside; the JVM has only the outer file open. Nested archives
   are read one level deep (they are usually stored uncompressed and can be read in place).
5. **Package-owned archives** (`/usr/share/java/*.jar` from `dpkgfiles`) are reported as the
   package, not as an artifact, so Debian's data keeps deciding them.
6. **Limits** (container contents are untrusted, ADR 0011): archives per JVM (e.g. 2,000), central
   directory entries per archive (e.g. 100,000), size of a metadata entry (64 KiB), nested depth 1,
   nested archives per archive, and one time and memory budget for the collector shared like the
   container budget. A breached limit is reported with the archive, never silently cut. Fuzz
   target for the metadata parsing.

Snapshot: per JVM process group the artifacts (`group`, `artifact`, `version`, `version_source`:
`pom`, `manifest`, `filename`; path of the outer archive; nested path). Collector status and
coverage as every collector: a JVM whose descriptors cannot be read (collector not root) is a
coverage gap, not "no libraries".

### Server

- Stored like container packages, journaled (an artifact version changes after a deployment).
- `provenum where log4j-core`, `where log4j-core '<2.17.1'` (Maven version order), the operator's
  watchlist (`--package log4j-core`), the Assets view: "log4j-core 2.14.1 · in
  tomcat9.service on app-01 (webapps/shop/WEB-INF/lib) · version known, not confirmed by the
  distributor".
- **No vulnerability data in this step.** The state is "version known, not confirmed by the
  distributor", as for image metadata. On a Log4Shell day the operator reads the advisory, asks
  `where log4j-core '<2.17.1'` and puts it on the watchlist.
- A later, separate step could add advisories for Maven artifacts (OSV's Maven data, from the
  GitHub Advisory Database; licence and format to be verified, ADR 0009), limited to KEV-listed
  CVEs, so that such a case raises a P0 alert by itself. Not part of this proposal.

## Effort (estimate)

About four PRs, together roughly the size of `procmaps` plus `containerpkgs`:

1. Collector: JVM detection, descriptor walk, metadata reading, nested archives, limits, fuzz
   target, tests with synthetic archives built in the test (no real third-party jars in
   `testdata/`).
2. Snapshot model and schema, ingest, storage, journal.
3. `where`, watchlist and Assets view for artifacts; Maven version comparison with table tests.
4. Acceptance on a test VM: a Tomcat with an unpacked webapp, a Spring Boot fat jar, a shaded
   jar, an application in a container, and a package-owned jar; `where log4j-core` finds each
   with the right version and place; nothing is written on the host.

## Limits (to be stated in the docs and in the answers)

- **Only running JVMs at scan time.** A Java job run by cron or a stopped service is not seen.
  Not in use is not "not present".
- **Only archives currently open.** Some application servers and class loaders close archives
  they do not use at the moment or read them once into memory; those are missed until reopened.
  To be measured with Tomcat and Spring Boot during the acceptance.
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
