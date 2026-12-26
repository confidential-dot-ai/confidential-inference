#!/usr/bin/env bash
# Builds otelcol-contrib as the upstream release does: the collector builder
# generates distributions/otelcol-contrib/_build, and goreleaser runs go build
# there with distributions/otelcol-contrib/.goreleaser-build.yaml.
# source.lock sets every variable used here.
set -euo pipefail

build=distributions/otelcol-contrib/_build

check_generated() {
  sha256sum --check --strict <<SUMS
$BUILD_GO_MOD_SHA256  $build/go.mod
$BUILD_GO_SUM_SHA256  $build/go.sum
$BUILD_MAIN_GO_SHA256  $build/main.go
$BUILD_COMPONENTS_GO_SHA256  $build/components.go
SUMS
}

case $1 in
  fetch)
    go install -trimpath -ldflags="-s -w" "go.opentelemetry.io/collector/cmd/builder@v$OTELCOL_BUILDER_VERSION"
    # The binary records no hash for OBI, a directory replace, so pin its tarball.
    ./scripts/prepare-obi.sh otelcol-contrib
    sha256sum --check --strict <<< "$OBI_TARBALL_SHA256  .local/$OBI_TARBALL"
    ./scripts/build.sh -d otelcol-contrib -s true -b /go/bin/builder
    check_generated
    (cd "$build" && go mod download)
    ;;
  build)
    check_generated
    (cd "$build" && GOPROXY=off go build -trimpath -ldflags="$GO_LDFLAGS" -o /out/otelcol-contrib .)
    install -D -m 0644 distributions/otelcol-contrib/config.yaml /out/etc/otelcol-contrib/config.yaml
    test -z "$(git status --porcelain)"
    ;;
  *) exit 64 ;;
esac
