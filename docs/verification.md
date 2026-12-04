# Verify Confidential Inference

## What verification proves

TEErminator checks the server before your request leaves your machine. It
checks that the endpoint runs the exact node image of a framework release
that we signed and published, inside an Intel TDX confidential VM with
current Intel security updates. It checks that the server only runs images
of that release, under the policy and route that you reviewed and pinned.
If a check fails, TEErminator blocks the request.

Client verification uses a signed framework release, an exact reviewed
allowlist, the worker's launch file, the front-door workload, an approved
route digest, and Intel TCB status. It does not require an operator public
key.

## Inputs from the deployment owner

Get these values from the deployment owner through a channel you already
trust:

- the endpoint URL, for example `https://inference.example.invalid/`;
- the framework release name;
- the front-door workload name in the deployment's policy;
- the approved route digest: the SHA-256 of the reviewed route manifest,
  64 lowercase hexadecimal characters without `sha256:`;
- the deployment's `worker.yaml` and `ta-config.yaml` (or `ta-pin.json`, which embeds `ta-config.yaml` as `launch_file`; earlier docs called this `cds-config.yaml`).

Review the route configuration before you accept its digest. Do not copy a
digest from an unverified live endpoint and treat it as approved. The signed
framework release does not approve deployment-specific routes. Stop until the
deployment owner supplies these values.

```sh
: "${ENDPOINT:?Set the endpoint URL from the deployment owner}"
: "${RELEASE:?Set the framework release name from the deployment owner}"
: "${FRONT_DOOR_WORKLOAD:?Set the workload from the reviewed deployment policy}"
: "${APPROVED_ROUTE_DIGEST:?Set the independently approved route digest first}"
```

## 1. Install TEErminator

Download TEErminator `v0.0.4` and check it against the published checksums.

macOS (Apple silicon; for Intel Macs use `darwin_amd64`):

```sh
curl -fsSL --remote-name-all https://github.com/confidential-dot-ai/TEErminator/releases/download/v0.0.4/{checksums.txt,teerminator_0.0.4_darwin_arm64.tar.gz}
shasum -a 256 -c --ignore-missing checksums.txt && tar -xzf teerminator_0.0.4_darwin_arm64.tar.gz teerminator
```

Linux (x86-64; for ARM use `linux_arm64`):

```sh
curl -fsSL --remote-name-all https://github.com/confidential-dot-ai/TEErminator/releases/download/v0.0.4/{checksums.txt,teerminator_0.0.4_linux_amd64.tar.gz}
sha256sum -c --ignore-missing checksums.txt && tar -xzf teerminator_0.0.4_linux_amd64.tar.gz teerminator
```

The checksum line must print `OK`. `checksums.txt` is not signed, so it only
catches a damaged download. It does not independently prove who built the
executable.

## 2. Verify the framework release

Releases after `v0.16.9` are framework releases: their `release-bundle.json`
has the schema `confidential.ai/release-manifest/v2`. It names every image
digest, the C8s core images, and the C8s node seed images, but no
allowlist: each deployment renders its own allowlist from the framework
release and its environment. The release has no `allowlist.json` asset.

Use [Cosign v3](https://github.com/sigstore/cosign) to verify the release
workflow identity before you use the manifest:

```sh
curl -fsSL --remote-name-all "https://github.com/confidential-dot-ai/confidential-inference/releases/download/$RELEASE/"{release-bundle.json,release-bundle.sigstore.json}
cosign verify-blob --bundle release-bundle.sigstore.json \
  --certificate-identity "https://github.com/confidential-dot-ai/confidential-inference/.github/workflows/release-bundle.yml@refs/tags/$RELEASE" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com release-bundle.json
jq -r '.schema, .release.name, .c8s.release' release-bundle.json
sha256sum release-bundle.json
```

Require `Verified OK` from Cosign. `jq` must print
`confidential.ai/release-manifest/v2`, the release name that you set, and
the C8s release that the framework release pins. Keep the `sha256sum` value
for step 5. Review the source commits and image digests that the bundle
names; start with [release/README.md](../release/README.md).

## 3. Pin the worker's launch file

This step applies to every release that pins C8s v0.99.29 or later. The release's MRTD,
RTMR1, and RTMR2 pin the worker image only. The worker's launch file,
`worker.yaml`, selects the Trust Authority image and configuration, the Trust Authority address, and
the Kubernetes API server. Pin that file too: without it, an endpoint that
runs the pinned worker image under another Trust Authority passes.

1. Use the deployment's `worker.yaml` and `ta-config.yaml` (or `ta-pin.json`) from the
   deployment owner.
2. Download the release's `ta-manifest.json` asset, the manifest.json of
   the Trust Authority guest image. Its SHA-256 must equal `taImage.manifestSha256` of
   the release manifest you verified:

   ```sh
   curl -fsSLO "https://github.com/confidential-dot-ai/confidential-inference/releases/download/$RELEASE/ta-manifest.json"
   test "sha256:$(sha256sum < ta-manifest.json | cut -d' ' -f1)" = "$(jq -r .taImage.manifestSha256 release-bundle.json)"
   ```

3. Review `worker.yaml`. Each `cds.measurements` entry must carry the MRTD,
   RTMR1, and RTMR2 of that `ta-manifest.json`, and embed the exact bytes of
   `ta-config.yaml` as `launch_file` (also present in `ta-pin.json`). A worker refuses an entry that carries
   only `launch_file_digest`; that form binds the worker documents in a
   `nodes` entry on the Trust Authority's chain, not the Trust Authority pin.
4. Review the operator keys and node ranges in `ta-config.yaml`. The
   operator keys are the deployment's C8s update authority. They are not a
   client trust anchor in this procedure.
5. Compute the worker's RTMR[3] seed, `SHA-384(0x00 * 48 ‖ SHA-384(worker.yaml))`:

   ```sh
   RTMR3_SEED=$(python3 -c 'import hashlib, sys; print(hashlib.sha384(bytes(48) + hashlib.sha384(open(sys.argv[1], "rb").read()).digest()).hexdigest())' worker.yaml)
   echo "$RTMR3_SEED"
   ```

6. In step 5, pass the seed as `--expected-rtmr3`, beside `--image-manifest
   release-bundle.json`.
7. Repeat the check in step 5 with the seed of a `worker.yaml` that differs
   by one byte. It must fail.

The worker extends RTMR[3] from this seed with each allowlist policy it
applies (C8s `docs/measurements.md`), and TEErminator replays that history.
TEErminator `v0.0.4` has not yet been run against a v0.99.29 endpoint.
`c8s verify` of the pinned C8s release takes the same pins as
`--image-manifest` and `--rtmr 3=<SEED>`.

## 4. Review the route

The route manifest says which workload receives the traffic for a host name.
The allowlist says what each workload is. Pin both: then your requests go only
to the reviewed gateway image.

Download the live route to read it, and check it against the approved digest:

```sh
curl -fsSL "${ENDPOINT%/}/.well-known/c8s/routes" | jq -r .manifest | base64 -d > routes.json
cat routes.json
test "$(sha256sum routes.json | cut -d' ' -f1)" = "$APPROVED_ROUTE_DIGEST"
```

The endpoint's host name must have one route, path `/`, to workload
`gateway`. If the digest differs, stop and ask the deployment owner. The
download is not an approval: in step 5, TEErminator requires the attested
route digest to equal the approved digest.

## 5. Verify the endpoint and the live allowlist

Configure the image, launch, route, and Intel status pins. Then fetch and pin
the live allowlist:

```sh
./teerminator remote add 127.0.0.1:8080 "$ENDPOINT" \
  --mode attest-lb --image-manifest release-bundle.json \
  --workload "$FRONT_DOOR_WORKLOAD" \
  --expected-rtmr3 "$RTMR3_SEED" \
  --route-digest "$APPROVED_ROUTE_DIGEST" \
  --tdx-tcb-status UpToDate
./teerminator allowlist fetch 127.0.0.1:8080 --output allowlist-live.json --pin
./teerminator status
```

Require `Verified`, `tdx tcb status UpToDate`, and route check `pinned`.
`teerminator status` exits with 0 even when a check fails, so read the
output. Do not drop a pin or accept more TCB statuses just to get
`Verified`.

The live allowlist names its framework release. Read the release name and
the digest of its bundle from the gateway:

```sh
jq -r '.workloads.gateway.containers[0].env.values | .CI_FRAMEWORK_RELEASE, .CI_FRAMEWORK_RELEASE_BUNDLE_SHA256' allowlist-live.json
```

The release name must equal `$RELEASE`. The digest must be `sha256:`
followed by the `sha256sum` value of `release-bundle.json` from step 2.

The live allowlist has three sections: `schema`, `workloads`, and
`components`. `components` must hold the component set of the pinned C8s
release and nothing else. A component set admits the containers that C8s
runs in every pod and on every worker, and grants them their platform roles;
its volumed entry holds host privilege. Download the set from the C8s
release and check it against the release manifest:

```sh
C8S_RELEASE=$(jq -r .c8s.release release-bundle.json)
SET=$(jq -r .c8s.componentSet.asset release-bundle.json)
curl -fsSLO "https://github.com/confidential-dot-ai/confidential-kubernetes/releases/download/$C8S_RELEASE/$SET"
test "sha256:$(sha256sum < "$SET" | cut -d' ' -f1)" = "$(jq -r .c8s.componentSet.sha256 release-bundle.json)"
jq -n -e '[inputs] | length == 1 and (.[0] | type == "object" and keys == ["components", "schema", "workloads"])' allowlist-live.json
jq -n -e --slurpfile live allowlist-live.json --slurpfile set "$SET" '$live[0].components == $set[0].components'
jq -n -e --slurpfile live allowlist-live.json '$live[0] | .workloads as $workloads | [.components[].entries | to_entries[] | select($workloads[.key] != null) | $workloads[.key] == (.value | del(.nodeService))] | all'
```

`test` must succeed and each `jq` must print `true`. The last command checks
each workload that has the name of a set entry: C8s matches the two as one
entry, so the workload must equal the set entry without its `nodeService`
mark. That mark names a node service, and only a set entry carries it.

Then check that the workloads run only images of that release:

```sh
jq -r '[.images[], .c8s.coreImages[], .c8s.seedImages[]] | map(split("@")[1]) | unique[]' release-bundle.json > release-digests.txt
jq -r '[.workloads[] | ((.initContainers // []) + (.containers // []))[] | .digest] | unique[]' allowlist-live.json > live-digests.txt
comm -13 release-digests.txt live-digests.txt
```

`comm` must print nothing. Then review the rest of each workload in
`allowlist-live.json`: commands, arguments, environment, mounts, secret
reads, and egress. These come from the deployment's environment. They can
change what the approved code does within its own limits. A release
signature does not cover them. If a check in this step fails, stop: do not
start the proxy.

## 6. Send requests through TEErminator

Start the proxy with `./teerminator start` and point your OpenAI client at it:

```python
client = OpenAI(base_url="http://127.0.0.1:8080/v1", api_key=YOUR_API_KEY)
```

TEErminator checks the server again for new connections and blocks requests
that fail. Direct HTTPS does not enforce these client pins.

## What TEErminator checks

TEErminator obtains fresh nonce-bound C8s evidence and binds it to the exact
public TLS certificate. It verifies the node image measurements (MRTD, RTMR1,
RTMR2) and RTMR3, that the front door runs the named workload under the
pinned policy, and that the attested route digest equals your pin. With
`--tdx-tcb-status`, it also fetches Intel's TCB information, QE identity, and
revocation lists, and rejects revoked credentials and statuses that you did
not accept. A mismatched pin blocks requests.

The policy lists every workload that the cluster may run. Read it before you
trust it: images, commands, arguments, environment, mounts, and secret grants.
An authorized operator can change the live policy; TEErminator then fails
until you review and pin the new policy.

## Scope and updates

The client approves exact policy and route bytes instead of trusting future
updates signed by an operator. A route change makes the check fail until you
review the new route and pin its digest. An approved set of digests can cover
a planned transition. Remove old digests when that transition ends. This mode
does not track signed route revisions; it permits any route digest that
remains in the approved set.

This procedure does not prove that every policy enforced since boot was
approved. That includes an earlier component set. A C8s operator key writes a
component set, and a set can give a container host privilege on a worker;
step 5 of this procedure checks the set of the policy that you pin, and no
earlier one. TEErminator caches a passing verdict for one minute, bounded by the
serving certificate's expiry and exact certificate identity. A workload stamp
states the policy used at certificate issuance. Fresh connection evidence does
not turn that stamp into an instantaneous read of the current Trust Authority policy.
Do not claim that an allowlist write immediately closes all existing streams.

Review changes before replacing your local policy file. Do not automatically
replace a local policy with live endpoint data. If you use direct HTTPS and
periodic checks instead, you accept the interval between checks.

C8s still uses operator keys to authorize policy updates and credential
release. This procedure changes client trust inputs, not C8s update
authority. Existing client configurations keep their checks until their
owners change them.

The front-door proof is not a census of all workers. The approved C8s and
application code must enforce admission and the protected internal request
path. An allowlisted image with a permissive entry deserves separate review.

## GPU verification

The pinned node image runs a measured NVIDIA Confidential Computing (CC) boot
gate inside the TDX guest. Every passed-through GPU must pass attestation
before the node's Kubernetes runtime can start (`containerd` on C8s v0.99.29
and later workers; RKE2 on earlier releases). A failed check prevents node
admission and powers off the node. GPU driver and firmware files (mounted as
`nodeRootFile`) are part of the measured read-only root filesystem
(`RTMR1`/`RTMR2`). Review the gate, systemd dependency, and source lock at the
release's C8s commit.

Clients do not verify raw per-GPU NVIDIA attestation reports on each request:
in a multi-node, multi-GPU inference cluster with dynamic replicas, shipping
and verifying raw GPU quotes per connection does not scale and tightly couples
clients to ephemeral backend topology. Instead, this contract verifies the
measured enforcement boundary through the node measurements, and the endpoint
does not return raw GPU reports. TEErminator does not claim to be a separate
NVIDIA verifier; the serving workers must remain inside that measured
enforcement boundary.

## Interpreting the Evidence

When you inspect a deployment's `ta-pin.json`, `worker.yaml`, `allowlist.json`,
and `component-set-tdx.json`, the following notes explain the fields that most
often raise questions during a security review.

### Trust Authority boot config (`ta-pin.json` and `nodes.measurements: []`)

`ta-pin.json` embeds `ta-config.yaml` as `launch_file`. That boot config is
immutable for the lifetime of the Trust Authority VM and is measured into its
TDX `RTMR[3]`. Seeing `nodes: {"schema_version":"1","tee":"tdx","measurements":[]}`
inside `launch_file` means **deny-all at boot**, not "admit any node". Active
worker measurements are admitted after boot via operator-signed `nodes` entries
on the Trust Authority's chain, which you can inspect via the Trust Authority's
`GET /measurements` endpoint or the router's `/.well-known/c8s/log` endpoint.

### Operator key and policy history

`ta-config.yaml` lists the deployment's `operatorPublicKeys` (ECDSA P-256).
Confidential AI holds the operator private key and provides the public key to
customers. The operator key signs all Trust Authority chain mutations
(`genesis`, `policy`, `routes`, `accepted`, `operator-keys`, `member`, `nodes`,
`secret`). The chain is an **append-only, never-pruned hash chain** linked from
`genesis` (see C8s [`docs/ta-ha.md`](https://github.com/confidential-dot-ai/confidential-kubernetes/blob/main/docs/ta-ha.md)
for chain mechanics). Clients auditing the chain from genesis verify every link
and reject any chain that fails to extend a previously observed head, so
post-boot allowlist, node, or route changes cannot occur silently or be erased
from history.

### Hostnames and deployment identifiers

Production deployments use the following hostnames and identifiers:

- **Public API:** `api.confidential.ai` (pre-promotion candidate alias:
  `candidate.api.confidential.ai`).
- **Per-deployment router:** `<uuid>.deployments.api.confidential.ai`.
- **Trust Authority replica:** `<uuid>.cds.deployments.api.confidential.ai`.
- **Telemetry and gateway admin relay:** `telemetry.confidential.ai`
  (`172.173.67.102:443`).
- **`clusterID` vs. `deployment_name`:** `clusterID` is the VM cluster UUID
  bound into the Trust Authority configuration, whereas `deployment_name` (for
  example `production-<commit>`) identifies the immutable deployment snapshot
  rendered for that environment.

### External egress

Only two workloads in the chart have external egress:

- **`gateway`** — connects to the admin service via `telemetry.confidential.ai`
  (`172.173.67.102:443`) to pull API key snapshots and send billing usage
  events.
- **`telemetry-collector`** — exports metrics (Azure Monitor managed
  Prometheus) and filtered logs (Loki) through `telemetry.confidential.ai`
  (`172.173.67.102:443`).

Inference workers, `sglang-router`, and `node-log-agent` have no external
egress. See [telemetry-egress.md](telemetry-egress.md) for the exact
field-by-field inventory and privacy enforcement layers.

### `sglang-router` Kubernetes API egress (`:6443`)

`sglang-router` has an allowlisted egress rule to the cluster Kubernetes API
(`:6443`) solely for `pd-router` pod discovery on port `8040`
(`--service-discovery`). Even though the Kubernetes control plane runs outside
the TEE and is treated as untrusted, it cannot exfiltrate prompts through this
path: `sglang-router` has no external egress, only dials port `8040` on
discovered endpoints, and C8s `armtls-mesh` enforces hardware-attested mTLS on
all pod-to-pod traffic.

### `GATEWAY_ALLOW_DIRECT_INFERENCE_URL=true` (`v0.20.2`)

In `v0.20.2` allowlists, `gateway` carries
`GATEWAY_ALLOW_DIRECT_INFERENCE_URL=true`. This is a legacy guard from
pre-C8s-mesh loopback-proxy deployments; `GATEWAY_INFERENCE_URL` is exact-pinned
to `http://sglang-router:30000` and C8s `armtls-mesh` encrypts and attests the
hop. The flag is being removed in
[PR #395](https://github.com/confidential-dot-ai/confidential-inference/pull/395).

### `--trust-remote-code` and model integrity

Inference workers may pass `--trust-remote-code` to SGLang so model-bundled
Python modules load from the local model directory. Three layers ensure no
unreviewed or tampered code can execute:

1. **Authenticated read-only mount:** C8s mounts the persistent model volume as
   an EROFS filesystem protected by `dm-verity`.
2. **Pre-start byte verification:** Before SGLang starts, `wait-for-model`
   verifies that the mount is a `dm-verity` EROFS volume, checks
   `.model-lock-local-manifest.json` against the exact SHA-256 pinned in
   `allowlist.json` (which matches `recipes.json` in the signed framework
   release), and hashes every model file — including every `.py` file — against
   that manifest.
3. **Offline execution with zero egress:** Workers run with `HF_HUB_OFFLINE=1`
   and have no external egress, so nothing can be fetched from the network at
   runtime.

### C8s infrastructure entries and `component-set-tdx.json`

Allowlist entries for `c8s-operator`, `c8s-router`, `c8s-volumed`,
`armtls-mesh`, and `component-set-tdx.json` (including permissive `args`/`env`
rules on C8s helper containers and `c8s-volumed`'s host mounts) come verbatim
from the pinned C8s release's signed `allowlist-seed-tdx.json` and
`component-set-tdx.json` assets. Step 5 verifies that your live allowlist's
`components` section matches the pinned C8s release byte-for-byte. See the
[Confidential Kubernetes documentation](https://github.com/confidential-dot-ai/confidential-kubernetes/tree/main/docs)
for platform-layer details.

## Configuration negative tests

At the exact C8s commit pinned by your selected release, inspect:

- `internal/cmds/nri-image-policy/env_test.go`: final environment admission.
- `internal/cmds/nri-image-policy/mount_phase_test.go`: final mount admission.
- `pkg/allowlist/mountenv_test.go`,
  `TestMountPolicyRefusesAnUndeclaredDestination`: a bind over an undeclared
  image executable path is rejected without changing the image digest.
- `internal/cmds/ta/attest_matchedworkload_test.go`: workload stamps require
  matching environment and mount evidence.

These checks run at different layers. A policy must declare the restrictions
for those checks to reject changes. A launch input outside the permitted
policy needs a reviewed policy change. Settings in approved runtime files
can change within the limits enforced by the approved application code.
Runtime application admin routes are separate from launch configuration.
