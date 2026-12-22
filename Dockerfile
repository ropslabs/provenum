# syntax=docker/dockerfile:1
#
# The Provenum server as a container image (docs/docker.md). Built and tested
# for linux/amd64 only. Every base image is pinned by digest; update tag and
# digest together.
#
#   make docker            # builds provenum:local with the version from git
#   docker compose build   # the same through compose.yaml (version "dev")

ARG NODE_IMAGE=node:22-trixie-slim@sha256:45721e27b64d8e502e2f73c1662ecc4ec1e21da6c750402cbff7b508b4e42298
ARG GO_IMAGE=golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50
# Distroless static, user nonroot (65532): no shell, no package manager.
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

# The web UI (ADR 0003), embedded into provenum.
FROM ${NODE_IMAGE} AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-fund --no-audit
COPY web/ ./
RUN npm run build

# provenum and the collectors for SSH temporary mode (amd64, arm64, SHA256SUMS).
FROM ${GO_IMAGE} AS build
ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist/ web/dist/
RUN make VERSION="${VERSION}" COMMIT="${COMMIT}" DATE="${DATE}" build collectors \
 && test -f web/dist/index.html \
 && mkdir -p /out/var/lib/provenum /out/etc/provenum/key /out/var/lib/provenum-cli \
 && chown 65532:65532 /out/var/lib/provenum /out/etc/provenum/key /out/var/lib/provenum-cli \
 && chmod 0700 /out/var/lib/provenum /out/etc/provenum/key /out/var/lib/provenum-cli

FROM ${RUNTIME_IMAGE}
COPY --from=build /src/bin/provenum /usr/bin/provenum
COPY --from=build /src/bin/collectors/ /usr/lib/provenum/collectors/
# The three volumes' mount points, owned by nonroot with mode 0700: Docker
# gives a new named volume the owner and mode of its mount point. Copied as
# a tree, which keeps owner and mode (COPY --chmod on a directory it creates
# differs between BuildKit versions).
COPY --from=build /out/ /

# Everything else comes from the defaults or /etc/provenum/server.yaml
# (optional, mounted read-only). The server listens on every interface of
# the container without TLS; compose.yaml publishes the port on 127.0.0.1
# only. TMPDIR: SQLite's temporary files go into the data volume, not into
# the read-only root file system or memory. XDG_CONFIG_HOME: `provenum
# login` stores the CLI's token in the cli volume (provenum/cli.yaml, 0600),
# which outlives the container; never in the image or the environment.
# PROVENUM_CLI_COMMAND: how the server and the web UI write CLI commands.
ENV PROVENUM_LISTEN=0.0.0.0:8080 \
    PROVENUM_INSECURE_HTTP=true \
    PROVENUM_DATA_DIR=/var/lib/provenum \
    PROVENUM_MASTER_KEY_FILE=/etc/provenum/key/master.key \
    PROVENUM_INIT_TERMINAL_ONLY=true \
    TMPDIR=/var/lib/provenum \
    XDG_CONFIG_HOME=/var/lib/provenum-cli \
    PROVENUM_CLI_COMMAND="docker compose exec provenum provenum" \
    GOMEMLIMIT=400MiB

USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --start-interval=2s --retries=3 \
  CMD ["/usr/bin/provenum", "healthcheck"]
ENTRYPOINT ["/usr/bin/provenum"]
CMD ["server"]
