# Developer workflow

## 1. Overview

This repository contains the public Confidential Inference software and its
workload definitions. It produces framework releases that the private deployment
repository deploys.

Keep these concepts separate:

- A **source commit** is one version of the source code.
- An **artifact** is a built image or another fixed build output.
- A **framework release** (`vX.Y.Z`) is a signed record of the exact artifacts
  and dependencies that belong together.
- An **environment** is one configuration, for example `staging` or
  `production`. The deployment repository keeps it.
- A **deployment** is an immutable snapshot of one environment at one commit.
  It can run on a new cluster or replace a release on existing infrastructure.
- An **alias** (`staging`, `candidate`, or `production`) points to one
  deployment. Aliases are not source branches.

The public repository creates a release. It does not define which private
cluster receives that release or when that cluster receives production traffic.

## 2. Branch model

Use `main` as the only long-lived branch. Use a short-lived branch for each
change, and merge the change into `main` when it is ready.

Do not create permanent staging, candidate, or production branches. A commit on
`main` can become a release. The same release can then go into deployments
of different environments without another source branch.

## 3. Release model

A release starts from one commit on `main`. It identifies the exact application
images, workload definitions, contracts, and dependency versions for that
commit. Published artifact digests do not change.

Use semantic versions such as `v0.14.3`:

- A **major** change requires an existing client, verifier, or operator to
  change.
- A **minor** change adds compatible behavior or capability.
- A **patch** change fixes or changes behavior without breaking an existing
  interface.

Compatibility includes the HTTP API, streaming events, tool calls,
authentication, attestation evidence, release schemas, and operator interfaces.
Internal implementation changes do not require a major version when these
interfaces remain compatible.

A release tag is `vX.Y.Z`. It releases the framework: the image digests, the
chart, and the C8s and node image pins. It holds no environment value. A fix
uses a new patch version. The tag is the version: no commit changes a
version. The tag must point to a commit on `main`. After publication, the
tag must never move or be deleted. Earlier releases also used `-staging` and
`-transition` tags; the tools still read them as base releases.
The runtime release selection changes after the enforced policy changes.
The gateway reports a release only when its policy matches the evidence in
that response. Clients still verify the release and its build evidence.

C8s, TEEriminator, and other release dependencies are exact release inputs.
A production release can pin a C8s beta version. It must bind the exact
source commit, node image, measurements, and core image digests. The normal
release verification checks still apply. A
dependency update enters a cluster only through a new Confidential Inference
release. Classify its version change by its effect on clients, verifiers, and
operators, not by the dependency's own version number.

### Image build requests

`Release images` builds the exact public `main` commit selected by a dispatch.
Staging and production release tools can request these builds. A request does
not deploy a cluster, and it does not require a staging deployment first.

Each request runs independently. Do not add a shared workflow or job
concurrency group. GitHub can cancel a running request with
`cancel-in-progress: true`. A shared group with that option set to `false`
can still replace an older pending request. Staging must not stop a public
`main` build in either state.

Each audit uses isolated runners. Builder names include the run ID. Keep the
clean rebuild audit, digest checks, and publication evidence. If several
successful runs publish evidence for the same source commit, select one
explicitly with `Image-Publication-Run` in the release tag annotation.

## 4. Repository boundary

Keep product software, workload definitions, public contracts, build inputs,
and release definitions in this repository. The maintenance gateway is part of
this public product boundary.

Keep private topology, DNS state, secret references, traffic state, deployment
receipts, the admin system, and private infrastructure controls in
`confidential-inference-internal`.

The interface between the repositories is a signed framework release. The
private repository selects a release version, verifies it, supplies the
Helm values and allowlist policy of each environment, and renders the
allowlist of each deployment with `scripts/render-allowlist.py --environment
<name>`. It does not rebuild product
artifacts.

## 5. Example workflow

1. Create `feature/better-streaming` from `main`.
2. Make the change and merge it into `main`.
3. Run `release-images` on that commit, then push the tag `v0.14.3`.
4. The release workflow builds and signs the framework release.
5. `confidential-inference-internal` selects `v0.14.3` and renders the
   allowlist of each new deployment.
6. Validate the deployment that the `staging` alias points to, then the one
   that the `candidate` alias points to.
7. Move the `production` alias to a deployment of the same release.
8. If code or an artifact changes, return to `main` and increase the patch version.
