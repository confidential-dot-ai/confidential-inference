# Reproduce a published image

You can rebuild a published Confidential Inference container image on your
own machine and check that it has the digest we publish. A match shows that
the image is the output of the recipe in this repository at the commit that
the image names.

## Prerequisites

You need:

- Docker with the buildx plugin. We test with Docker Engine on Linux
  x86-64. We have not tested Docker Desktop, macOS, or arm64 hosts. The build
  runs as `linux/amd64`; on an arm64 host, Docker runs an arm64 BuildKit and
  emulates the amd64 build steps.
- `git` and `python3`. The script reads the image table,
  `scripts/affected-release-images.py`, with Python. It parses the table and
  does not run it.
- Network access to the hosts that the image's build fetches from. See
  [Build inputs](#build-inputs).
- A full clone of this repository:

  ```sh
  git clone https://github.com/confidential-dot-ai/confidential-inference
  cd confidential-inference
  ```

You need no registry account or credentials: the images are public.

## Verify an image

Run the verifier with the image reference that you want to check. Pin the
reference by digest, as in a framework release or an allowlist:

```sh
scripts/reproduce-image.sh verify IMAGE_REF@sha256:DIGEST
```

- `IMAGE_REF` is the image name, for example
  `ghcr.io/confidential-dot-ai/confidential-inference/rollout-client`. A mirror
  with another name also works: the script finds the recipe by the image's
  `org.opencontainers.image.title` label.
- `DIGEST` is the published digest in hexadecimal.

The script builds with the flags of your checkout. To verify an image from
before a change to the release build flags, check out the commit in the
image's `org.opencontainers.image.revision` label first. See [Limits](#limits).

The script then:

1. Reads the source commit from the image's
   `org.opencontainers.image.revision` label.
2. Fetches the `main` branch from the public repository and checks that the
   commit is on it.
3. Checks the commit out into a temporary directory.
4. Rebuilds the image there with the same BuildKit image, flags, and labels as
   the release workflow.
5. Compares the two digests, and removes its temporary builder and checkout.

Build progress goes to standard error. On a match, the script exits with
status 0 and prints one line:

```text
reproduced: rollout-client@sha256:d83c79d4826ca0b5a5fd6522e2c4aa53f305d61e4c16847e3d9207ea9578beec from commit cca3163988817c751dbef7e3197d5034f9b8e07b
```

On a mismatch, it exits with status 1 and prints both digests:

```text
mismatch: rollout-client
  published: sha256:c5e503a29bd5a243fd905f0c5af33e41019ed031ff410a9ed7e4cfdbf50e8202
  rebuilt:   sha256:d83c79d4826ca0b5a5fd6522e2c4aa53f305d61e4c16847e3d9207ea9578beec
```

The digest is the SHA-256 of the image manifest. It covers the image
configuration, including every label, and every layer. It is the digest that
the registry serves and that releases and allowlists pin.

## Rebuild without a published image

To rebuild an image at a commit and print its digest, run:

```sh
scripts/reproduce-image.sh build IMAGE --revision COMMIT --output OCI_TAR
```

- `IMAGE` is a name from `scripts/affected-release-images.py`, for example
  `gateway`.
- `COMMIT` is the source commit. Without `--revision`, the script builds the
  current commit, and refuses a checkout with uncommitted changes. If your
  clone lacks the commit, the script fetches it and requires it to be on the
  public `main` branch.
- `OCI_TAR` is where the script writes the image as an OCI archive. Without
  `--output`, the script deletes the archive after the build.

## What runs on your machine

The build runs the commit's Dockerfile in a BuildKit container. That container
is privileged: code that escapes a build step has root access to your host.
Before it starts the build, the script checks that:

- the commit is on the public `main` branch (for `build`, a commit already in
  your clone is also accepted);
- the image's context and Dockerfile are relative paths inside the checkout;
- the BuildKit image is `moby/buildkit` pinned by digest, and the buildx
  version is an exact release.

The script runs Docker and git without your environment variables, global
git configuration, or buildx daemon configuration, so that these settings
cannot change the digest. It keeps the variables that reach the Docker daemon
and proxies: `PATH`, `HOME`, `XDG_RUNTIME_DIR`, `DOCKER_HOST`,
`DOCKER_CONTEXT`, `DOCKER_CONFIG`, `DOCKER_CERT_PATH`, `DOCKER_TLS_VERIFY`,
and the `*_PROXY` variables.

`REPRODUCE_IMAGE_REMOTE` replaces the repository that the script fetches
commits and `main` from. The script reads it before it clears the environment
and prints a warning when it is set. A match then proves the image against
that repository, not against the public one. The tests use it.

## Build inputs

Each recipe pins its inputs, and the build fetches them from the network.
A later rebuild fails if an input is gone, instead of building something else.

| Image | Fetched at build time from | Pinned by |
| --- | --- | --- |
| `rollout-client` | Docker Hub | base image digest |
| `gateway`, `maintenance-gateway` | Docker Hub, gcr.io, crates.io | base image digests, `Cargo.lock` checksums |
| `kube-state-metrics` | Docker Hub, github.com, proxy.golang.org | base image digest, upstream commit, `go.sum` hash |
| `sglang-router` | Docker Hub, Debian mirrors, PyPI, github.com, crates.io | partly; see below |

`sglang-router` is not yet reproducible over time. Its build runs
`apt-get update` against the current Debian archive and installs `maturin`
from PyPI without a hash. Two builds at the same moment match, but a rebuild
months later can differ.

## Limits

The script does not support `sglang-confidential`. Its release build labels a
content ID of its inputs instead of a commit, and it needs about 20 GB of disk.

The release workflow pins buildx `v0.36.1`. The script warns when your buildx
version differs. In our tests, buildx `v0.30.1` and `v0.36.1` give the same
digest: the pinned BuildKit image does the build and the export.

The script rebuilds with the flags of your checkout's copy of the script, and
with the BuildKit image and image table of the image's commit. If the release
workflow changes its build flags, verify older images with a checkout of that
time.

The pull request check rebuilds each changed recipe on two runner images at
the same time and compares the digests. It finds differences between
machines. It cannot find inputs that change over time.
The second runner image is `ubuntu-22.04`. When GitHub retires it, replace it
in `.github/workflows/pr.yml` with another image that differs from the first.

## What a match proves

A match proves that the published image is the output of the public recipe at
the named commit, with the inputs that the build fetched. Nobody changed the
image after the build.

A match does not prove that the inputs are safe. You still trust:

- the source code at that commit, and the upstream projects that it pins,
  such as SGLang and kube-state-metrics;
- the build base images, which each Dockerfile pins by digest;
- the dependencies, which `Cargo.lock`, `go.sum` and the Python lock files pin
  by hash, except where [Build inputs](#build-inputs) says otherwise;
- the pinned BuildKit image.

Review these inputs to extend your trust past the build.
