#!/usr/bin/env python3
# Expected KEV cases for the M4 step 2 acceptance (ADR 0015), independent of
# Provenum's matcher: CISA KEV x Debian Security Tracker x the source packages
# installed on a host or in a container, compared with `dpkg --compare-versions`.
#
# Sources (checked 2026-12-16):
#   KEV:     https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
#            {"catalogVersion", "vulnerabilities": [{"cveID", ...}]}
#   Tracker: https://security-tracker.debian.org/tracker/data/json
#            {source: {CVE: {"releases": {release: {"status": resolved|open|undetermined,
#             "fixed_version", "urgency"}}}}}; fixed_version "0" = never affected
#
# Package lists, one file per host or container, made on the VM itself:
#   . /etc/os-release; echo "#release $VERSION_CODENAME"; echo "#kernel $(uname -v)"
#   dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n'
# (the #kernel line only on hosts: the running kernel decides for source linux).
#
# Usage: expected-kev.py kev.json tracker.json LIST... > expected-kev.tsv
# Output: target, release, source, installed, CVE, tracker status, fixed version,
# urgency, expected. Nothing of it is committed (it holds the VMs' versions).
import json
import os
import re
import subprocess
import sys

KERNEL_SOURCES = re.compile(r"^linux(-signed-[a-z0-9]+)?$")


def ge(a, b):
    return subprocess.run(["dpkg", "--compare-versions", a, "ge", b]).returncode == 0


def read_list(path):
    release, kernel, sources = None, None, {}
    with open(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#release "):
                release = line.split(" ", 1)[1]
            elif line.startswith("#kernel "):
                m = re.search(r"Debian (\S+)", line)
                kernel = m.group(1) if m else None
            elif line and not line.startswith("#"):
                _, pkg, ver, src, srcver = (line.split("\t") + [""] * 5)[:5]
                src, srcver = src or pkg, srcver or ver
                if KERNEL_SOURCES.match(src):
                    continue  # the running kernel decides, below
                sources.setdefault(src, set()).add(srcver)
    if kernel:
        sources["linux"] = {kernel}
    return release, sources


def expected(status, fixed, urgency, versions):
    if status == "undetermined":
        return "unconfirmed"
    if status == "open":
        return "no-fix"
    if status != "resolved":
        return "unknown-status"
    if fixed == "0":
        return "not-affected"
    if all(ge(v, fixed) for v in versions):
        return "fixed"
    return "P1-or-check" if urgency == "unimportant" else "P0"


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__ or "usage: expected-kev.py kev.json tracker.json LIST...")
    with open(sys.argv[1]) as f:
        kev = {v["cveID"] for v in json.load(f)["vulnerabilities"]}
    with open(sys.argv[2]) as f:
        tracker = json.load(f)
    for path in sys.argv[3:]:
        target = os.path.splitext(os.path.basename(path))[0]
        release, sources = read_list(path)
        for src in sorted(sources):
            for cve, entry in sorted(tracker.get(src, {}).items()):
                if cve not in kev:
                    continue
                rel = entry.get("releases", {}).get(release)
                if rel is None:
                    continue  # the tracker does not list the source for this release
                versions = sorted(sources[src])
                fixed = rel.get("fixed_version", "")
                urgency = rel.get("urgency", "")
                print("\t".join([target, release, src, ",".join(versions), cve,
                                 rel.get("status", ""), fixed, urgency,
                                 expected(rel.get("status"), fixed, urgency, versions)]))


if __name__ == "__main__":
    main()
