# schild-lab: internal Fleet Server v1 (RFC-0146) and lab core (MVP-03) with
# embedded lab dashboard (MVP-10). Build context: repository root.
#
# A plain build is a release build with the embedded dashboard, the same as
# the published image ghcr.io/deutschland-schild/schild-lab:
#
#   docker build -f lab/Dockerfile --build-arg VERSION=0.1.0-alpha.1 -t schild-lab:local .
#
# Development and test lab images pass TAGS= (mise run //lab:image:build does
# that). They accept test keys and the test profile and are never published:
#
#   docker build -f lab/Dockerfile --build-arg TAGS= -t schild-lab:dev .
#
# Build arguments:
#   TAGS     release (default) or empty for a dev build
#   VERSION  what `schild-lab version` reports (the release workflow passes the tag)
#
# Targets: the default is the runtime image. `--target dist --output DIR`
# writes the files of the release tarball (the same binary as in the image).
#
# Mount /etc/schild-lab (lab.yaml, keys/, optional tls/) read-only and a
# writable volume on /var/lib/schild-lab. All base images are pinned by digest.

ARG GO_IMAGE=golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1
ARG NODE_IMAGE=node:26.13.0-alpine@sha256:8996bb5821d62a8fd9bb27c1cb07462f3fdce6e47d640c6a881ead0b064ce216
ARG RUN_IMAGE=gcr.io/distroless/static-debian13:nonroot@sha256:aafe993665bf6200db38a02c11a9351e782a84b6a45e7f33b6695638c88e3931

# The lab dashboard (dashboard/apps/lab-dashboard). Built here, so the image
# never depends on what lies in lab/internal/webui/dist on the build machine
# (lab/Dockerfile.dockerignore keeps local dist files out). Output is platform-
# independent, so the stage runs on the build platform.
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS ui
WORKDIR /ui
ENV CI=1
COPY dashboard/package.json dashboard/pnpm-lock.yaml dashboard/pnpm-workspace.yaml dashboard/.npmrc ./
COPY dashboard/apps/client-dashboard/package.json apps/client-dashboard/
COPY dashboard/apps/lab-dashboard/package.json apps/lab-dashboard/
COPY dashboard/packages/app-kit/package.json packages/app-kit/
COPY dashboard/packages/ui/package.json packages/ui/
# pnpm in the version package.json names (packageManager). Node 26 has no corepack any more.
RUN npm install -g "$(node -p 'require("./package.json").packageManager')" \
 && pnpm install --frozen-lockfile --filter '@schild/lab-dashboard...'
COPY dashboard/ ./
RUN pnpm --filter @schild/lab-dashboard build \
 && test -s apps/lab-dashboard/dist/index.html

FROM ${GO_IMAGE} AS build
ARG TAGS=release
ARG VERSION=0.0.0-dev
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=local
RUN case "${TAGS}" in release|"") ;; *) echo "TAGS must be release or empty, got: ${TAGS}" >&2; exit 1;; esac
COPY go.work.sum ./
COPY contract/ contract/
COPY relay/ relay/
COPY lab/ lab/
RUN go work init ./contract ./relay ./lab
# Embed the built lab dashboard. Without index.html, schild-lab would serve a
# placeholder page, so a missing build stops here.
COPY --from=ui /ui/apps/lab-dashboard/dist/ lab/internal/webui/dist/
RUN test -s lab/internal/webui/dist/index.html \
 || { echo "dashboard build missing: lab/internal/webui/dist/index.html" >&2; exit 1; }
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    cd lab && go build -tags "${TAGS}" -ldflags "-s -w -X main.version=${VERSION}" -o /out/schild-lab ./cmd/schild-lab \
 && /out/schild-lab version \
 && if [ "${TAGS}" = release ]; then v=$(/out/schild-lab version); case "$v" in "schild-lab ${VERSION} contracts "*" release true") ;; *) echo "release build does not report itself as a release: $v" >&2; exit 1;; esac; fi \
 && mkdir -p /out/var/lib/schild-lab /out/etc/schild-lab

# The files of the release tarball schild-lab_<version>_linux_<arch>.tar.gz
# (.github/workflows/release-lab.yml): docker build --target dist --output DIR.
FROM scratch AS dist
COPY --from=build /out/schild-lab /schild-lab
COPY docs/ops/systemd/schild-lab.service /schild-lab.service
COPY lab/deploy/release/lab.yaml /lab.yaml
COPY lab/deploy/release/README.txt /README.txt
COPY LICENSE /LICENSE

FROM ${RUN_IMAGE}
ARG VERSION=0.0.0-dev
ARG TAGS=release
LABEL org.opencontainers.image.title="schild-lab" \
      org.opencontainers.image.description="Schild Lab: internal fleet control plane and lab core with embedded dashboard" \
      org.opencontainers.image.source="https://github.com/deutschland-schild/schild" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.url="https://deutschland-schild.de" \
      org.opencontainers.image.version="${VERSION}" \
      de.deutschland-schild.build="${TAGS:-dev (TEST ONLY: test keys and test profile allowed)}"
COPY --from=build /out/schild-lab /usr/local/bin/schild-lab
COPY --from=build --chown=65532:65532 /out/var/lib/schild-lab /var/lib/schild-lab
COPY --from=build /out/etc/schild-lab /etc/schild-lab
ENV SCHILD_LAB_CONFIG=/etc/schild-lab/lab.yaml \
    SCHILD_LAB_DATA_DIR=/var/lib/schild-lab \
    SCHILD_LOG_FORMAT=json
USER 65532:65532
VOLUME ["/var/lib/schild-lab"]
EXPOSE 7443 7444 8789 9102
HEALTHCHECK --interval=15s --timeout=4s --start-period=20s --retries=3 CMD ["/usr/local/bin/schild-lab", "health"]
ENTRYPOINT ["/usr/local/bin/schild-lab"]
CMD ["run"]
