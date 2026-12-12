# A demo target for `make demo` (docs/demo.md): sshd and sudo on a Debian or
# Ubuntu image, and for the Debian targets a few server packages at an
# older state, so that the demo shows what a host shows that has not been
# upgraded for a while.
#
# SNAPSHOT (YYYYMMDD) installs PACKAGES from snapshot.debian.org at that
# date, on a base image of the same date (debian:<codename>-YYYYMMDD), so
# nothing is downgraded. Afterwards the image's own sources (the current
# Debian mirrors) are restored; demo.sh runs `apt-get update` in each
# container, so apt offers the current fixes, as on a maintained host.
ARG BASE=debian:12
FROM ${BASE}
ARG SNAPSHOT=
ARG PACKAGES=
RUN set -eu \
 && export DEBIAN_FRONTEND=noninteractive \
 && if [ -n "$SNAPSHOT" ]; then \
      . /etc/os-release \
      && mv /etc/apt/sources.list.d/debian.sources /etc/apt/debian.sources.current \
      && printf '%s\n' \
        'Types: deb' \
        "URIs: http://snapshot.debian.org/archive/debian/${SNAPSHOT}T235959Z" \
        "Suites: ${VERSION_CODENAME} ${VERSION_CODENAME}-updates" \
        'Components: main' \
        'Check-Valid-Until: no' \
        '' \
        'Types: deb' \
        "URIs: http://snapshot.debian.org/archive/debian-security/${SNAPSHOT}T235959Z" \
        "Suites: ${VERSION_CODENAME}-security" \
        'Components: main' \
        'Check-Valid-Until: no' \
        >/etc/apt/sources.list.d/snapshot.sources; \
    fi \
 && apt-get -o Acquire::Retries=5 update -qq \
 && apt-get install -y -qq --no-install-recommends openssh-server sudo ${PACKAGES} >/dev/null \
 && if [ -n "$SNAPSHOT" ]; then \
      rm /etc/apt/sources.list.d/snapshot.sources \
      && mv /etc/apt/debian.sources.current /etc/apt/sources.list.d/debian.sources; \
    fi \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/ssh/ssh_host_*
COPY target-entrypoint.sh /usr/local/sbin/target-entrypoint
ENTRYPOINT ["/usr/local/sbin/target-entrypoint"]
