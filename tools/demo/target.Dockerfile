# A demo target for `make demo` (docs/demo.md): sshd and sudo on a stock
# Debian or Ubuntu image. The entrypoint sets up the SSH user for the
# collection mode; nothing else is installed.
ARG BASE=debian:12
FROM ${BASE}
RUN export DEBIAN_FRONTEND=noninteractive \
 && apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends openssh-server sudo >/dev/null \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/ssh/ssh_host_*
COPY target-entrypoint.sh /usr/local/sbin/target-entrypoint
ENTRYPOINT ["/usr/local/sbin/target-entrypoint"]
