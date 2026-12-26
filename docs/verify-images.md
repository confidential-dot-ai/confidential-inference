# Verify a published image

You can check on your own machine that a container image of a Confidential
Inference release is what its public source produces. There are two
procedures:

- [An image this repository builds](#verify-an-image-this-repository-builds):
  you rebuild the whole image and compare its digest with the published one.
- [An upstream image](#verify-an-upstream-image): the chart also runs images
  as their upstream projects publish them, such as the OpenTelemetry Collector
  Contrib image. You rebuild the binary from upstream source and check that
  every other file in the image is pinned by this repository.

Both procedures use `scripts/reproduce-image.sh` from a clone of this
repository:

```sh
git clone https://github.com/confidential-dot-ai/confidential-inference
cd confidential-inference
```

You need no registry account: the images are public.

## Verify an image this repository builds

### Prerequisites

- Docker with the buildx plugin. We test with Docker Engine on Linux x86-64.
  We have not tested Docker Desktop, macOS, or arm64 hosts. The build runs as
  `linux/amd64`; on an arm64 host, Docker emulates the amd64 build steps.
- `git` and `python3`. The script reads the image table,
  `scripts/affected-release-images.py`, with Python. It parses the table and
  does not run it.
- Network access to the hosts that the image's build fetches from. See
  [Build inputs](#build-inputs).

### Run the check

Run the verifier with the image reference that you want to check. Pin the
reference by digest, as in a framework release or an allowlist:

```sh
scripts/reproduce-image.sh verify IMAGE_REF@sha256:DIGEST
```

- `IMAGE_REF` is the image name, for example
  `ghcr.io/confidential-dot-ai/confidential-inference/gateway`. A mirror
  with another name also works: the script finds the recipe by the image's
  `org.opencontainers.image.title` label.
- `DIGEST` is the published digest in hexadecimal: the linux/amd64 image
  manifest digest that a release pins.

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
reproduced: gateway@sha256:9a9af0c87152a89124aee958cef73cfe7c696eef057c3c27a5a550a073eed60d from commit 0d5d1e7fbad9a7e067d34c79f098fc6b16cfae42
```

On a mismatch, it exits with status 1 and prints both digests:

```text
mismatch: rollout-client
  published: sha256:8d8d4bb6ecdc38373c7bda136816de1f162257e0d6eafe3e7486e4ae44609614
  rebuilt:   sha256:b07cf49b698390dcb88c594cd8252738a23cb11986af407f1ca3e4645feae642
```

The digest is the SHA-256 of the image manifest. It covers the image
configuration, including every label, and every layer.

### Rebuild without a published image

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

### What runs on your machine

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

### Build inputs

Each recipe pins its inputs, and the build fetches them from the network.

| Image | Fetched at build time from | Pinned by |
| --- | --- | --- |
| `gateway`, `maintenance-gateway` | Docker Hub, gcr.io, crates.io | base image digests, `Cargo.lock` checksums |
| `rollout-client` | Docker Hub, Alpine package mirrors | base image digest, exact Alpine package versions |

`rollout-client` is reproducible only on the day of its build. Its `RUN apk
add` step installs `busybox`, whose install script adds the `klogd` user to
`/etc/shadow` with the current day as the last password change. A rebuild on
another UTC day differs in that one field. The image also installs Alpine
packages by exact version, not by hash; the Alpine package signatures protect
them. Alpine keeps only the newest build of a package in a branch, so a
rebuild fails once Alpine replaces a pinned version.

### Limits

The script refuses the images that an older commit's image table marks as
large, such as the SGLang engine image of earlier releases. Their release
build labels a content ID of its inputs instead of a commit, and it needs
about 20 GB of disk.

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

### What a match proves

A match proves that the published image is the output of the public recipe at
the named commit, with the inputs that the build fetched. Nobody changed the
image after the build.

A match does not prove that the inputs are safe. You still trust:

- the source code at that commit;
- the build base images, which each Dockerfile pins by digest;
- the dependencies, which `Cargo.lock` pins by hash, except where
  [Build inputs](#build-inputs) says otherwise;
- the pinned BuildKit image.

## Verify an upstream image

The chart runs some images exactly as their upstream projects publish them.
This repository does not rebuild those images. Instead, a lock file,
`upstream/NAME/source.lock`, pins what decides the result, and a recipe,
`upstream/NAME/build.sh`, rebuilds the binary from upstream source. The check
trusts the lock, not the image: it reads no build input from the image.

| Image | Lock |
| --- | --- |
| `docker.io/otel/opentelemetry-collector-contrib` 0.166.0 | [`upstream/opentelemetry-collector-contrib`](../upstream/opentelemetry-collector-contrib) |

The check covers the upstream images that a deployment runs. `release/spec.yaml`
also pins upstream images without a lock: `verify-upstream` does not verify
them, and no deployment runs them today. The test
`tests/image-workflow/test_verify_upstream.py` lists them with a reason, and
fails when a pinned image and its lock disagree, so a version bump needs a
lock update.

### Prerequisites

- Docker Engine on Linux x86-64, with the buildx plugin. We have not tested
  Docker Desktop, rootless Docker, or arm64 hosts.
- `git` and `python3`.
- Network access to the image's registry, Docker Hub, github.com and
  proxy.golang.org.
- For the OpenTelemetry Collector Contrib image: about 15 GB of free disk in
  your temporary directory (`TMPDIR`) and Docker's storage, and about 25
  CPU-minutes. Plan for 16 GB of memory. One Go process peaks at about
  7.2 GB, and a build capped at 6 GB fails. If the build log shows
  `signal: killed`, the build ran out of memory.

### Run the check

Run the verifier with the reference that `release/spec.yaml` pins:

```sh
scripts/reproduce-image.sh verify-upstream IMAGE_REF@sha256:DIGEST
```

- `IMAGE_REF` is the image name, for example
  `docker.io/otel/opentelemetry-collector-contrib`.
- `DIGEST` is the digest of the multi-platform index, as `release/spec.yaml`
  pins it, or of its linux/amd64 image manifest.

Two options change where the script reads the lock and how much memory the
build may use:

- `--revision COMMIT` reads the lock and recipe at `COMMIT`, for example a
  release tag's commit. Without it, the script reads them from your checkout,
  and warns when they have uncommitted changes.
  If your clone lacks `COMMIT`, the script fetches it and requires it to be on
  the public `main` branch.
- `--memory LIMIT`, for example `--memory 8g`, caps the memory of the build
  container. Without it, Docker sets no cap.

The script:

1. Finds the lock in `upstream/*/source.lock` that pins `DIGEST`. It fails
   when no lock pins it: the image is not the locked version.
2. Reads the index from the registry, checks that its bytes hash to `DIGEST`,
   and takes the linux/amd64 manifest that the lock pins.
3. Pulls that manifest, saves the image, and checks the hash chain from the
   manifest to the image configuration and to each layer.
4. Flattens the layers, with their whiteouts, and accounts for every file
   before it builds anything. See [What the check accounts for](#what-the-check-accounts-for).
5. Clones the upstream repository at the commit that the lock pins.
6. Runs the recipe twice in the Go toolchain image that the lock pins by
   digest: once with network access to fetch the pinned inputs, and once
   without network access to build.
7. Compares the rebuilt files with the image's files, byte for byte.
8. Removes its containers, its temporary directory, and the images that it
   pulled.

Progress goes to standard error. On success, the script exits with status 0
and prints:

```text
verified: docker.io/otel/opentelemetry-collector-contrib@sha256:3e18fe04181de50bdd72e23ad4a4d6214b54351e63d496f1c58127cc4541ad7f
  linux/amd64 manifest: sha256:3a457b435f530121ad979771bc23d11f7ddd2cc7be219d27db0e6c3751750118
  rebuilt from https://github.com/open-telemetry/opentelemetry-collector-releases at d104c3ca0d4086782b1fc6a23c34df1fe6cc2497 with upstream/opentelemetry-collector-contrib
  other platforms are not verified
```

On a failure, it exits with status 1 and prints each problem on standard
error, for example:

```text
error: /otelcol-contrib differs: image sha256:036082c2c2f777abcaa7a29d73440bf4818bf4277436303b147d63e7938a4e27, rebuilt sha256:...
```

### What the check accounts for

The check fails unless each of these holds:

- Every file in the flattened linux/amd64 image is either built by the recipe
  with identical bytes, or comes from a data layer: a layer that the lock pins
  by diff ID (the SHA-256 of the uncompressed layer) and whose paths the lock
  lists. A data layer is inspected, not rebuilt.
- No file is executable except the verified binary and the data-layer files
  that the lock lists as executable.
- No symbolic link, hard link or device file comes from outside a data layer.
- The binary has the SHA-256 that the lock pins, and the rebuilt binary has
  the same SHA-256.
- The image configuration's entrypoint, command, environment, user and working
  directory equal the lock's.
- Each image label that the lock lists, such as the version and revision, has
  the lock's value.

For the OpenTelemetry Collector Contrib image, the linux/amd64 image has three
layers:

- the CA certificate bundle `/etc/ssl/certs/ca-certificates.crt`, a data
  layer. The upstream Dockerfile copies it from the Alpine `ca-certificates`
  package at build time;
- the binary `/otelcol-contrib`, rebuilt from source;
- `/etc/otelcol-contrib/config.yaml`, compared with the file in the upstream
  repository at the pinned commit.

### What runs on your machine

The recipe runs in the pinned Go toolchain image as your user, without Linux
capabilities, with `no-new-privileges` and a read-only root file system. It
can write only to the script's temporary directory. Its build phase has no
network access. The script clones the upstream repository with git on your
host, with the same scrubbed environment and git configuration as the other
procedure.

The script runs `scripts/upstream-image.py` from your checkout to check the
lock and the image. It runs no code from the image, and with `--revision` it
runs no Python from the fetched commit. It validates every lock value that
reaches a command: digests, paths, the repository URL, and the environment.

### Lock format

A lock is a JSON object with `schema` set to
`confidential-inference.upstream-image-lock/v1` and these keys:

| Key | Holds |
| --- | --- |
| `image`, `version` | The upstream image name and version. |
| `index`, `manifest` | The multi-platform index digest that `release/spec.yaml` pins, and its linux/amd64 manifest digest. |
| `toolchain` | The Go toolchain image, pinned by digest. |
| `source` | The upstream `repository`, the `commit`, and the `directory` where the recipe builds. Paths in a binary built without `-trimpath` depend on it. |
| `env` | Every variable that the recipe runs with: Go settings, linker flags, and each value that upstream stamps at build time or that the recipe checks, such as tarball and `go.sum` hashes. |
| `binary` | The binary's path in the image and its SHA-256. |
| `config` | The image configuration values that must match: `Entrypoint`, `Cmd`, `Env`, `User` and `WorkingDir`. All five are required; use `null` for a value the image does not set. `Entrypoint` must start with the binary path. |
| `labels` | The image labels that must match. |
| `dataLayers` | For each data layer: its diff ID, what it `holds`, its `paths`, and the paths that may be `executable`, a subset of `paths`. |

To write a lock for a new upstream version, read its values from the upstream
release process and the published binary (`go version -m BINARY` shows the
Go version, build settings and module hashes). Then run the check: a lock is
done when the rebuild matches.

### Residual trust

A successful check proves that the linux/amd64 binary in the image is the
output of the pinned upstream source, built with the pinned toolchain and
inputs, and that every other file is pinned by this repository. It does not
prove that any of these inputs is safe. You still trust:

- the upstream source at the pinned commit;
- the Go toolchain image, which the lock pins by digest;
- the Go module dependencies. The lock pins the hash of the generated
  `go.sum`, which pins each module by hash; the Go checksum database vouches
  that everyone gets the same module bytes, not that they are safe;
- for the collector, the collector builder, which the recipe installs by
  version from the Go module proxy. The lock pins the hash of every file that
  it generates;
- for the collector, the OBI source tarball from its upstream release, which
  the lock pins by SHA-256. The binary records no hash for it, because the
  build uses it as a directory replacement;
- the data layers, which the lock pins by diff ID but nobody rebuilt. For the
  collector, that is the CA certificate bundle.

The check covers only linux/amd64. The index holds images for other
platforms, which the check does not verify.
