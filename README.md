# Confidential Inference

This repository contains the public confidential-inference product. It is the
source for the OCI workloads, Kubernetes chart, C8s policy tools, and release
inputs. Current releases pin a C8s TDX node image and a C8s Trust Authority guest image.

Before you contribute or create a release, read the
[developer workflow](docs/runbooks/developer-workflow.md).

Live environment configuration does not belong here. Operators keep machine
names, addresses, domains, resource sizes, secret paths, and deployment
receipts in a separate private deployment repository.

## Terms

- **Framework release**: a signed version of this repository, `vX.Y.Z`. It
  names the software: image digests, the chart, and the C8s pins.
- **Environment**: one configuration, for example `staging` or `production`.
  The deployment repository keeps it: Helm values and an allowlist policy.
- **Deployment**: an immutable snapshot of one environment at one commit. It
  has its own cluster.
- **Alias**: a name (`staging`, `candidate`, or `production`) that points to
  one deployment.

## Components

- `services/gateway`: API-key checks, request limits, and routing.
- The SGLang engine and router images come from
  [confidential-sglang](https://github.com/confidential-dot-ai/confidential-sglang),
  pinned by its release record (`release/spec.yaml` `confidentialSglang`,
  `docs/confidential-sglang-images.md`). The engine holds no model: each
  worker gets its model from a model server or a C8s model volume, and the
  chart values choose the model (DeepSeek-V4.1 in production, Qwen3.5-0.8B in
  a staging recipe). It also runs the GPU-free simulator for tests.
- `services/maintenance-gateway`: the fallback API.
- `helm/confidential-inference`: the generic Kubernetes application chart.
- `api`: public API and release schemas.

## Build and publish

Use `Release images` on `main` or the protected `release/X.Y` branch. It selects
images changed since a reviewed prior release or commit. Publication requires
clean rebuild comparisons and recorded evidence. The signed release binds
each Linux AMD64 platform digest and the selected publication record.
See [release publication](release/README.md) and
[the developer workflow](docs/runbooks/developer-workflow.md).

To rebuild a published image on your own machine and compare it, see
[Verify a published image](docs/verify-images.md). It covers the images that
this repository builds and the upstream images that the chart runs.

Local builds are for development tests. Do not use them for production or
for a deployment that the `candidate` or `production` alias will point to.

## Local development

Install a stable Rust toolchain and build the gateway:

```sh
cargo build -p confidential-gateway
```

A standalone production-style gateway needs an admin certificate and the admin that serves its API keys. A local
binary alone does not supply these dependencies.

For a local forwarding check, use the gateway integration test. It creates
the request router and an HTTP test upstream:

```sh
cargo test -p confidential-gateway --test fake_upstream \
  gateway_forwards_to_the_internal_router_without_the_caller_key
```

This test does not establish hardware attestation or production readiness.

## Review and verify the endpoint

Read [the client verification procedure](docs/verification.md). Review the
signed release and exact active allowlist bytes, then configure TEErminator to
reject an unexpected image, policy, workload, or TLS certificate before it
forwards sensitive data. Online Intel collateral checks are a separate,
explicit client setting. Direct HTTPS with periodic checks is also possible,
but does not enforce those pins on each inference connection.

Production uses an operator-managed policy. Current production and its client
configuration stay unchanged. A client of a Confidential Cloud deployment
verifies it with the signed framework release, the exact reviewed allowlist,
and an approved route digest. It needs no operator public key as input;
operator keys still admit worker nodes and write policy.
Release manifests do not pin a deployment's mesh CA. Clients must pin it.
Do not use historical static-mode instructions for a new release.

See [the threat model](docs/threat-model.md) for enforcement, update authority,
and verification limits.

## Review build evidence

Current publication requires clean rebuild comparisons before an image can
be published for the images this repository builds. The engine and router
images are pinned from confidential-sglang's own release record (not signed).
Deployment consumes the verified artifacts. It does not build application
images locally. Review the image publication record bound by the signed
release. See [release publication](release/README.md).

## Attestation trust inputs

The framework release is an independently verified release artifact. It
names every image digest, but no environment configuration. Each deployment
renders its own allowlist from it and the configuration of its environment. The active allowlist is the exact policy that the
client checks against the signed release, reviews, and pins.

The release-signing policy is a Sigstore policy under `release/trust/`.

Use [release/README.md](release/README.md) for source and publication
evidence. Release signing rules and the Sigstore trusted root are under
`release/trust/`. Historical release snapshots and C8s deployment inputs
are available in Git history. Published assets remain on GitHub Releases.

## Configuration ownership

- Put reusable behavior in this repository.
- Put non-secret live settings in the environment, in the deployment repository.
- Put secret values in a secret manager. Pass only secret names here.
- Deliver confidential application secrets through the C8s Trust Authority.
- Do not use Kubernetes Secrets for values that the Trust Authority must protect.

See the [C8s documentation](https://confidential.ai/docs/c8s) for the trust
model and application-secret flow.

## Continuous integration

`.github/workflows/pr.yml` reports one required check, `pr`, on each pull
request. It passes only when both of these pass:

- the component checks: they test and lint only changed Rust components, check
  Python syntax only after a Python change, lint only changed Helm charts, and
  parse only changed configuration;
- the image reproducibility check: when a change affects an image recipe, it
  rebuilds that image with `scripts/reproduce-image.sh` on `ubuntu-24.04` and
  `ubuntu-22.04` and requires equal digests. A change to the rebuild tooling
  rebuilds `gateway`. When no image is affected, the rebuild is skipped and the
  check passes.

The test suites in the same workflow report their own check; branch rules do
not require it. Documentation changes do not start documentation checks.

`.github/workflows/upstream-images.yml` rebuilds the binary of each upstream
image that has a lock in `upstream/`. It runs weekly and on pull requests that
change a lock, a recipe or the verifier. Branch rules do not require it.

`.github/workflows/release-images.yml` is manual. It selects affected images for
an intended release candidate. It does not run on pull requests or pushes to
`main`. `.github/workflows/release-bundle.yml` starts on a pushed tag
matching `v[0-9]*`. The `authorize-release` job must pass before signing.
It checks that `vX.Y.Z` points to the exact protected `release/X.Y` tip
and that the release policy matches `main`. Check tag protection separately.
See [how to cut a release and backport a fix](docs/runbooks/developer-workflow.md#2-branch-model).

## Project policy

- Read `SECURITY.md` before you report a security defect.
- Read `CONTRIBUTING.md` before you send a change.
- Read `CODE_OF_CONDUCT.md` for the community standards of this project.
- The source is licensed under `Apache-2.0`. See `LICENSE`.
