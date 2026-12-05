# kube-state-metrics image

This image contains kube-state-metrics v2.16.0, compiled from the upstream source commit in `source.lock`. It has the same runtime contract as the upstream image: entrypoint, ports, `PATH`, `SSL_CERT_FILE`, and uid 65534.

Two clean builds of the same repository commit give the same image digest, as long as the pinned inputs below stay available.

## What is pinned

`source.lock` and the `Dockerfile` pin every build input by commit or hash. The build fetches these inputs from Docker Hub, github.com and proxy.golang.org. If one of them is gone, a later rebuild fails instead of building something else. The pinned inputs are:

- The upstream source: [kubernetes/kube-state-metrics](https://github.com/kubernetes/kube-state-metrics) at commit `291a9628407643cc8ef134e1f877709aad012fdd` (tag v2.16.0). The build fetches that commit, checks `git rev-parse HEAD`, and applies no patches.
- The toolchain: `golang:1.24.4-bookworm` by digest, the Go release upstream used for v2.16.0. The build checks `go env GOVERSION` against `source.lock` and installs no packages.
- The Go modules: the build checks the SHA-256 of upstream's `go.sum` against `source.lock`. Go then verifies every module it downloads against `go.sum`.
- The version data: upstream's Makefile stamps the build date, build user and host from the build machine. This recipe uses the upstream version, the full commit hash, the upstream commit date and the fixed user `confidential-inference`.

The final image is `FROM scratch`. It holds only the static binary and the CA bundle from the pinned Go image.

## What remains trusted

- The `golang` image at the pinned digest: its Go toolchain, git and CA bundle.
- The upstream commit: this recipe rebuilds that source; it does not review it.
- The module dependencies that upstream's `go.sum` names.
- BuildKit at the digest in `.github/workflows/release-images.yml`.

## Rebuild the image

To rebuild the image and print its digest, run this command from a clone of this repository:

```sh
scripts/reproduce-image.sh build kube-state-metrics
```

To check a published image against a rebuild, see [Reproduce a published image](../../docs/verify-images.md).

The build needs network access to Docker Hub, github.com and proxy.golang.org.

## Move the release to this image

The release still runs the upstream image. To move it to this build:

1. Publish this image from a `main` commit with the `release-images` workflow.
2. Check the published digest with `scripts/reproduce-image.sh verify`.
3. In `release/spec.yaml`, set `images.kubeStateMetrics` to `ghcr.io/confidential-dot-ai/confidential-inference/kube-state-metrics`, without a digest. The release build takes the digest from the publication.
4. Remove the `registry.k8s.io/kube-state-metrics` entry from `release/inputs/image-config.json`.
5. Set the same image, with its digest, as `images.kubeStateMetrics` in `helm/confidential-inference/values.yaml`.

Keep the upstream reference until step 1 has run.
