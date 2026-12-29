# Release

This directory holds the inputs of the framework release and its signing
trust files. Generated assets are published on GitHub Releases. Historical
snapshots remain in Git history.

The framework release is the software: the image digests, the Helm chart,
the C8s release with its node and Trust Authority guest images, and the tools that
render an allowlist. Its manifest holds no environment value: no allowlist, no Helm
values, no model, no hostname, no address, no mesh CA. Each environment keeps
its own values and allowlist policy in the deployment repository. Each
deployment renders its allowlist from a verified framework release and its
environment with `scripts/render-allowlist.py`. See the terms in
[README.md](../README.md#terms).

A dedicated endpoint, one gateway for one organization and the model of one
recipe, needs no render of its own when the release has
`dedicated-endpoints.json`: its allowlist and values, in a file with a
signature of its own and with placeholders for what is the endpoint's own. A
release can come without that file ("The release build" below).

The repository holds no digest of an image that it builds. The release build
takes each one from the publication evidence and base release manifest, so a
release needs no commit that pins image digests. The image source commit is
the release commit or the nearest eligible first-parent ancestor. The
build inputs must match. A build on `main` must be in the history of
`origin/main`. A build on the release line also needs unchanged image
publication controls. See the evidence checks below.

## Files

| File | Written by | Contents |
| --- | --- | --- |
| `spec.yaml` | A person, or `bump-c8s.py` for `c8s` and `images.c8sOperator` | The C8s release with its node image, Trust Authority guest image and core images, and every image that the chart can run, by chart image key. A repository image has no digest. It names no version: the tag is the version |
| `node-manifest.json` | `fetch-node-manifest.py` | The C8s `manifest.json` of the node image. It holds MRTD, RTMR1, and RTMR2 |
| `ta-manifest.json` | `fetch-node-manifest.py` | The C8s `manifest.json` of the Trust Authority guest image. The release manifest binds its SHA-256 as `taImage.manifestSha256`, and the release publishes it as an asset; a deployment's `ta-pin.json` takes its launch digest from it |
| `inputs/image-config.json` | `generate-release-allowlist.py --refresh-image-config` | The `ENV`, `ENTRYPOINT`, and `CMD` of every image in `spec.yaml` that this repository does not build, and of the C8s core images. Review the diff by hand |
| `inputs/confidential-sglang/images-<12hex>.json` | `confidential_sglang_release.py pin` or `pin --secondary` | The primary `record` supplies the engine, optional CPU engine and router. Optional `secondaryRecord` supplies a second GPU engine. The signed manifest binds both record digests, the engine references and their respective layouts (`layouts` and `secondaryLayouts`). See [SGLang images](../docs/confidential-sglang-images.md). |
| `inputs/cdi/nvidia-<driver>.json` | A person, from a reviewed record | The NVIDIA CDI environment variables and driver mounts of one driver version |
| `inputs/c8s-source-lock.json` | `bump-c8s.py` | The pinned C8s commits and source hashes. The signed manifest records its path and digest |
| `inputs/c8s-attestation-protocols/<commit>.json` | `bump-c8s.py` | The attestation protocol of each C8s commit |
| `inputs/c8s-component-sets/<commit>.json` | `bump-c8s.py` | The component set file of a pinned C8s commit: the bytes of the `component-set-tdx.json` asset of its release. The release manifest binds its SHA-256 as `c8s.componentSet.sha256` |
| `endpoint/` | A person | What `render-endpoints.py` renders a dedicated endpoint with: the settings that every endpoint has (`values.yaml`), the values that each one has of its own (`holes.json`), and the allowlist policy of its containers (`allowlist-policy.json`) |
| `trust/` | A person | The release-signing policy and the Sigstore trusted root |

## The release build

After [preflight](../docs/runbooks/developer-workflow.md#5-check-and-tag-a-release),
an authorized maintainer tags the reviewed current tip of the matching
protected `release/X.Y` branch as `vX.Y.Z`. The release workflow
(`.github/workflows/release-bundle.yml`) runs `build-release-manifest.py` at
the tag commit, signs the manifest, and attaches these files to the GitHub
release with the signature, the tag commit, and the image publication
evidence:

| Asset | Contents |
| --- | --- |
| `release-bundle.json` | The framework release manifest. The workflow signs it. It must match `api/release-manifest-v2.schema.json`. It names every image digest (`images`), the C8s release and core images (`c8s`), the node image and its measurements, the Trust Authority guest image (`taImage`), the confidential-sglang record (`confidentialSglang`), the recipes (`recipes`), the chart, and the source lock |
| `confidential-inference-X.Y.Z.tgz` | The chart package at version X.Y.Z (the tag without `v`). The manifest binds its SHA-256 as `chart.archiveSha256` and the registry reference the publish job pushes it to as `chart.reference` (`ghcr.io/confidential-dot-ai/confidential-inference/charts/confidential-inference:X.Y.Z`). `chart.sha256` is the tree hash of `helm/confidential-inference` at the tag |
| `ta-manifest.json` | The C8s `manifest.json` of the pinned Trust Authority guest image (`release/ta-manifest.json`). The manifest binds its SHA-256 as `taImage.manifestSha256` |
| `recipes.json` | Every recipe of `recipes/` with its files (`recipes/README.md`). The manifest binds its SHA-256 as `recipes.sha256` and the SHA-256 of each `recipe.yaml` |

Before it signs, the workflow asks each registry for every image digest of
the manifest with no credentials (`check-public-images.py`). It refuses to
sign a manifest that names an image a client cannot pull. To run the same
check on a downloaded release: `python3 scripts/check-public-images.py
release-bundle.json`.

The workflow then renders what a dedicated endpoint runs, for each recipe, and
adds two more assets to the release: `dedicated-endpoints.json`, with the
allowlist and the chart values of an endpoint, and its signature
`dedicated-endpoints.sigstore.json`. The top of `scripts/render-endpoints.py`
describes the file and how to use it, and `docs/verification.md` how to check
the signature. The file names the release manifest by its SHA-256, so it is
not in the manifest. When this step fails, the release stays as it is, without
the file or with only its signature; run the failed jobs again.

The tests compare the file with direct renders of every recipe, without a
cluster. So before the first endpoint is installed from it, and again when
`release/endpoint/` changes, try one recipe on a cluster like the one that
`release/endpoint/values.yaml` describes: take the steps at the top of
`scripts/render-endpoints.py`, and send a small request and one of more than
1 MiB. Nobody has done that yet.

The build takes the image digests from two sources — the publication artifact
of a `release-images` run on `main` or the matching protected `release/X.Y`
branch, and the signed manifest of its base release.

1. The image publication evidence. The workflow takes the artifact
   `release-image-publication-<commit>` of the nearest trusted commit at or
   before the tag commit that a successful `release-images` run published
   (`find-image-publication-run.py`). No image build input may change between
   that commit and the tag commit. A `main` run must come from a commit
   reachable from `origin/main`. A release line run must use the same
   image publication controls as the proposed release (`IMAGE_POLICY` in
   `scripts/release_line.py`). The publish job pushes only the digest that
   the deterministic rebuild audit proved.

   The project trusts historical, audited `main` builds as the source
   of the images already shipped in a verified release. A later change
   to the publication tools alone should not replace those digests.
   A maintenance build has a separate history, so it must also match
   the current image policy. Both paths check the run, source commit,
   artifact and intervening image inputs. Review the build evidence
   before reuse. If a change corrects an invalid audit or invalidates
   the old evidence, stop and get a new audited build.
2. The signed manifest of the base release of that image run, when its
   `base_ref` is a release tag. The image run publishes only the images that
   changed after its base, so every other image keeps the digest of the base
   release. The build downloads and verifies that release itself, requires
   that it names the base tag and commit of the evidence, and requires that
   no build input of such an image changed since the base commit. A base
   release can be of the earlier format (`release-manifest/v1`, v0.14.0 to
   v0.16.x, including `-staging` tags).

When `base_ref` is a commit, the evidence must name every repository image
in `spec.yaml`.

The build writes the chart package itself, as a function of the tagged tree
and the version alone (sorted entries, fixed file metadata, no gzip name or
time), so a rebuild gives the same bytes. `helm package` is not reproducible,
so the build does not use it.

## Order

1. Follow [the developer workflow](../docs/runbooks/developer-workflow.md#2-branch-model).
   Cut `release/X.Y` at stabilization or resume it at the last verified tag.
   First merge the release policy on `main`, then backport it to the line
   and verify parity. The shared tools must still accept the line's
   [existing inputs](../docs/runbooks/developer-workflow.md#supported-formats).
   Review the product patch separately.
2. Check for audited image evidence. Reuse an eligible run when no image
   input changed. Otherwise run `Release images` on the protected line
   with `publish` and `rebuild_audit` enabled. For a patch, start with the
   previous tag on the same line. If the evidence expired or the image
   controls changed and that base selects no images, choose an earlier
   reviewed base covering the required builds. Check the selection before
   dispatch. For a new minor, choose a reviewed tag
   on the first-parent history of the dispatch commit. If no tag applies,
   choose a reviewed ancestor commit. A commit base requires fresh evidence
   for **every** repository image. Use its full SHA for both inputs.
   Check ancestry before dispatch. For example, for a new minor,

   ```sh
   git fetch --tags origin
   head=$(git rev-parse 'origin/release/1.1^{commit}')
   git log --first-parent --decorate --oneline "$head"
   # Set base_ref to a reviewed tag or full commit from this history.
   base_ref_commit=$(git rev-parse --verify "${base_ref:?}^{commit}") &&
     git merge-base --is-ancestor "$base_ref_commit" "$head"
   ```

   Stop if either check fails or the dispatch tip changed. Check both
   clean builds agree and each published digest is public. A build on a
   maintenance line must pass the same policy checks as the release.
3. [Check and tag the exact tip](../docs/runbooks/developer-workflow.md#5-check-and-tag-a-release).
   A read-only job checks the line and policy before signing. The tag
   workflow signs and publishes the release. Use the next patch number
   for a fix. Keep all existing tags and published assets intact.

To build the release again from the tagged tree and compare it:

```sh
python3 -I -B scripts/build-release-manifest.py \
  --tag vX.Y.Z \
  --source-commit "$(git rev-parse vX.Y.Z^{commit})" \
  --image-publication image-publication-manifest.json \
  --output-dir /tmp/release \
  --check
```

With `--check`, each file in `--output-dir` must equal a new build.
Downloading the base release needs no token; the build sends `GH_TOKEN` to
GitHub when it is set. Verifying the base release needs `cosign`. The build
also takes the C8s seed images from the signed release of the pinned C8s
commit, so it needs `gh` signed in to GitHub and `cosign`.

## Render a deployment allowlist

The operator runs this for each deployment, from a checkout at the framework
release's source commit. It needs `helm`, `cosign`, `crane` with read access
to the registry, `gh` signed in to GitHub (it downloads the signed statement
and the allowlist seed of the pinned C8s release), and a C8s CLI built from
the pinned C8s commit:

```sh
python3 scripts/render-allowlist.py \
  --release release-bundle.json --signature release-bundle.sigstore.json \
  --environment staging --values values.yaml --policy allowlist-policy.json \
  [--accepted-findings accepted-lint-findings.json] \
  --c8s /path/to/pinned/c8s --output-dir out
```

It verifies the release signature and that the checkout is the release
source. `--environment` is required: the environment name, for example
`staging` or `production` (lowercase letters, digits, and hyphens, at most 63
characters). The render sets the chart value `environment` to it. The gateway
gets it as `DEPLOYMENT_ENVIRONMENT`, and the chart permits
`stagingValidation` only when it is `staging`.

It refuses environment values files that set `images` or
`frameworkRelease`, because the framework release supplies them. It refuses
values files that set `environment`, because the render sets it from the
environment name. The gateway
pins `frameworkRelease` as exact environment values, so the live allowlist
names the framework release and its bundle digest.
It renders the chart, refuses an image that the framework release does not
name, generates the allowlist with the component set of the pinned C8s
release, and runs `c8s allowlist lint --strict`. It
writes `allowlist.json`, `release-values.yaml` (the image digests, the
framework release, and the environment name; apply it after the environment
values files), and `render.json` (the environment name and the SHA-256 of
each input).

These checks help the operator. A client does not rely on them: it reads the
live allowlist and checks it against the signed framework release
([docs/verification.md](../docs/verification.md)).

The allowlist policy of an environment lists its workloads (name and
controller), the chart release name, namespace, and Kubernetes version, the
`kubernetes` Service address, the CDI record, egress, and secret reads.
`tests/fixtures/deployments/` holds two example environments (`staging` and
`production`) with example addresses for the tests.

## Change the C8s release

```sh
scripts/bump-c8s.py --tag vX.Y.Z --c8s-repo <clean c8s checkout at the tag>
```

For a signed beta, add `--allow-beta`. The signature check still requires the
exact beta workflow and source commit.

It needs `crane`, `gh`, `cosign`, and first on `PATH` the Helm version that the
worker image build pins (`HELM_VERSION` in its `mkosi.sync`; v3.14.4 at C8s
v0.124.3). It uses only the C8s CLI that the signed release statement names for
the host, after it checks the SHA-256 (or `--c8s` for another CLI of the tag);
it never builds the CLI from source, and a release without a signed CLI for the
host stops the bump. It changes the C8s pins in `spec.yaml`, the source lock,
the component set file, the node and Trust Authority manifests, the image
config, and the allowlist test fixture, and then runs the release checks.
The script stops when the attestation
protocol files move or change; do those steps by hand. When the NVIDIA inputs
of the node image change, it leaves the old CDI record alone if a committed
record carries the new inputs, and stops otherwise: add that record before the
bump and the first node image after it, as `inputs/cdi/README.md` describes.
Review the full diff before you commit.

## Move a deployment from a release before C8s v0.99.29

A release that pins C8s v0.99.29 or later runs only on workers of the
pinned C8s release with the Trust Authority on its own VM. `c8s.release` in
`spec.yaml` names the C8s release this source pins.
From v0.99.38 each GPU worker runs the NVIDIA device plugin and
dcgm-exporter as static pods (C8s #1700). The old cluster's Trust Authority state does
not carry over: a new Trust Authority keeps its secrets in process memory, starts empty,
and mints a new mesh CA (C8s `docs/secrets.md`, `docs/ta-ha.md`). Keep the
old cluster, its Trust Authority and its release serving until the new deployment passes
every acceptance check.

The manifest's `taImage` and the `ta-manifest.json` asset keep the Trust
Authority's earlier name, CDS.

The deployment has two kinds of input. Launch files never change while a VM
lives: `ta-config.yaml` for the Trust Authority and `worker.yaml` for each worker, which
embeds the Trust Authority pin and so the exact bytes of `ta-config.yaml`. The worker
documents the Trust Authority admits are not in either file: operator-signed `nodes`
entries on the Trust Authority's chain carry them, and a later `nodes` entry replaces the set
(C8s `docs/ta-ha.md`, `docs/launch-configuration.md`). Bring a deployment
of workers up in this order. Each `c8s ta ha` command below takes
`--endpoints TA_HOST:PORT`, `--ta-image-policy-file ta-pin.json` and
`--operator-key`:

1. Write `ta-config.yaml` and `ta-pin.json` with `c8s ta config new
   --cluster-id CLUSTER_ID --ha-endpoint TA_HOST:PORT --node-pins empty-nodes.json`, where
   `empty-nodes.json` is `{"schema_version":"1","tee":"tdx","measurements":[]}`,
   so the launch file names no nodes. `TA_HOST` is the Trust Authority VM's DNS
   name or IPv4 address. Name exactly one endpoint, since the deployment
   writes secrets to it. A Trust Authority without `--ha-endpoint` cannot
   admit a worker document that embeds its own configuration.
2. Boot the Trust Authority VM from the release's `taImage` and that file.
3. Post the chain store credential with `c8s ta ha store-credential --file
   c8s-cds-store.kubeconfig`, the file `c8s worker control-plane credentials`
   writes.
4. Sign the chain's entry 0 with `c8s ta ha genesis --cluster CLUSTER_ID
   --version C8S_RELEASE`, where `C8S_RELEASE` is `c8s.release` of
   `spec.yaml`. It prints the genesis hash.
5. Write `worker.yaml` with `c8s worker new` against the deployment's
   `ta-pin.json`, with `--cds-chain 0:GENESIS_HASH`.
6. Admit it with `c8s ta ha accept-node --worker-document worker.yaml
   --worker-image worker-image.json`, where `worker-image.json` holds the
   measurements of the release's node image.
7. Write the deployment's allowlist to the Trust Authority with `c8s allowlist
   upload` before a worker starts a pod. The allowlist carries the C8s
   component set, and a worker refuses every injected sidecar, the router and
   volumed until that set is in force. A pod refused before then stays
   refused: delete it, and its replacement starts.
8. Admit every later or changed `worker.yaml` with `c8s ta ha accept-node`.

Hand traffic over only when all of these hold:

- The Trust Authority VM runs the `taImage` that the release manifest pins, and its
  `ta-pin.json` launch digest comes from the release's `ta-manifest.json`
  asset, whose SHA-256 equals `taImage.manifestSha256` of the verified
  release manifest.
- Every client that verifies the deployment pins the worker's launch file
  besides the release's node image, as
  [verification.md](../docs/verification.md#3-pin-the-workers-launch-file) describes.
  Worker admission alone does not show that clients enforce the Trust Authority image and
  configuration.
- The operator keys in its `ta-config.yaml` are the deployment's operator
  keys.
- Every application secret is written to the new Trust Authority.
- Every encrypted volume key is written back from its escrow file with
  `c8s secrets put` (C8s `docs/volumes.md`). From C8s v0.101.10 the key blob
  must carry the volume's name: to a copy of an escrow file written before
  that, add `"name"` with the name given to `c8s volume create --name`. A
  volume without an escrow file, or with a name longer than 12 characters,
  cannot move; provision it again.
- Every inference worker gets its model. From C8s v0.99.29 the worker mounts its
  models disk read-only, so the plain model cache cannot work. A deployment
  downloads the model at each start to the worker's encrypted scratch disk
  (`inference.model.download`), or reads a C8s model volume. A download needs
  a model source at fixed addresses, and the allowlist policy must declare
  `"egress": {"port": <port>}` for each inference workload: 443 for an HTTPS
  model server, 80 for a plain HTTP one (the chart README, "Model download"
  and "Plain HTTP model server").
- Every worker VM has a disk with serial `confai-containerd` that holds the
  deployment's images (C8s `images/node-guest/README.md`). A worker
  without that disk keeps its images in a 32G RAM filesystem, which is too
  small for the engine image.
- The worker's control plane is rendered with `c8s worker control-plane
  render --volumed-image-digest` set to the digest of the
  `ghcr.io/confidential-dot-ai/volumed` image in the release's
  `c8s.coreImages`.
- Every client and gateway that pins a mesh CA pins the new Trust Authority's mesh CA.
  Leaves issued under the old mesh CA are not trusted by the new deployment.

Accept the new deployment only after these checks pass on it:

1. A confidential workload starts, and its injected `c8s-cert` client gets a
   certificate from the Trust Authority.
2. The Trust Authority admits each worker over TCP 1019, and the workers' pods start under
   the release allowlist.
3. A credential client whose `ta-pin.json` names another Trust Authority launch digest
   is refused.
4. A worker launched with a `worker.yaml` that no `nodes` entry in force
   binds is refused admission and gets no credentials. Read the set in force
   from the Trust Authority's `GET /measurements`, not from `ta-config.yaml`.
5. The public attestation route verifies against the new release manifest
   and the RTMR[3] seed of the deployment's `worker.yaml`.
6. The same check with the seed of another `worker.yaml`, for example one
   that names another Trust Authority configuration, fails.

Releases on C8s v0.99.0 and later carry `taImage`, which the release
manifest schema of earlier source commits refuses. Verify such a release with
`scripts/verify-release-bundle-signature.py` and
`api/release-manifest-v2.schema.json` from its own source commit or a later one.
Move every verifier, including deployment readiness checks, to that source
before you publish the release.

Roll back to the previous release and cluster when any check fails before
handover. After handover, rolling back needs the old Trust Authority still running with
its secrets: once it stops, its secrets and mesh CA are gone, and a rollback is
a new deployment of the old release.

## The allowlist

Every application container gets exact environment and mount rules. The
generator combines five pinned sources: the image configuration, the chart
pod specification, the `kubernetes` Service variables and `HOSTNAME`, the
mounts that the C8s webhook adds, and the NVIDIA CDI record for GPU
containers. `c8s allowlist derive` of the pinned C8s release writes each
entry. The C8s core entries mirror the seed byte for byte: the Trust Authority serves the
uploaded allowlist as it is, so it must carry the seed. C8s publishes the seed as the `allowlist-seed-tdx.json` release asset from
v0.102.0, and the signed release statement names its SHA-256
(`allowlistSeeds.tdx`, added in C8s #1070). Only a C8s release whose signed
statement names `allowlistSeeds.tdx` can be pinned; any pin whose statement
lacks it (including a dev or pseudo-version build) stops the manifest build and
allowlist render. The repository holds no copy of the seed. The generator,
`build-release-manifest.py` and `render-allowlist.py` download the statement
and the seed of the pinned C8s release with `gh`, and use the seed only when
`cosign` verifies the statement against the C8s release workflow, the statement
names the pinned tag and source commit, and the seed has the SHA-256 that it
names (`scripts/c8s_release.py`). Otherwise they stop. The framework manifest
names the seed's images (`c8s.seedImages`). `tools/c8s-allowlist-canonical`,
built against the pinned C8s module, writes the canonical bytes. `c8s allowlist lint --strict` must pass,
except for the findings that the deployment accepts. The generator fails on
any other finding, and on an accepted finding that no longer appears. A
deployment without accepted findings accepts no finding.

The allowlist also carries one component set, the set of the pinned C8s
release. Its entries admit the injected sidecars, the router and volumed, and
grant them their platform roles; the volumed entry holds host privilege.
`bump-c8s.py` renders the set file with `c8s node-image render` of the pinned
CLI, with the kubelet and Helm versions of the worker image build,
requires the SHA-256 that the signed C8s release statement names for
`component-set-tdx.json`, and records those bytes in
`inputs/c8s-component-sets/<source commit>.json`. The framework manifest
names that SHA-256 (`c8s.componentSet`). `render-allowlist.py` fails
unless the file has the SHA-256 that the signed statement names, and fails
unless the allowlist holds the schema, the workloads and that set, and no
other section. A workload that has the name of a set entry must equal that
entry, as the seed's router and volumed entries do.

No tool accepts an unsigned seed or component set. If the signed statement's
SHA-256 differs from the committed `inputs/c8s-component-sets/<commit>.json`,
the pin is out of sync and `bump-c8s.py` must be re-run against the C8s
release. If a downloaded C8s release asset no longer matches its signed
statement, stop and escalate to the release authority rather than editing any
committed file.

From C8s v0.137.0 a node gives a container its pod's service-account volume
only when the container's mounts policy declares it with `serviceAccount`
(C8s #2118). The generator sets it on each container of a pod that mounts the
volume: the pod's `automountServiceAccountToken`, else its ServiceAccount's,
else on. An injected container keeps `any`, which takes no `serviceAccount`.
`c8s allowlist derive` never adds the member itself. Readers before C8s
v0.136.0 (C8s #2125) refuse a document that carries it, so the Trust
Authority, every worker and the `c8s` CLI of a deployment must run a release
that reads it before the deployment takes an allowlist that has it. A
deployment on an older C8s moves through such a release first, or starts
again on the new one.

The allowlist pins the `kubernetes` Service address that its policy names
(`kubernetes.serviceHost`): `10.53.0.1`, and `10.95.0.1` for a dedicated
endpoint (`endpoint/allowlist-policy.json`). From C8s
v0.99.29 the control plane runs outside the TEE and the worker's launch file
sets the Service range (`kubernetes.serviceCIDR`). Both must give the
`kubernetes` Service the same address. The chart's staging validation assumes
`10.53.0.1`, and an endpoint doesn't have it.
