# Verify Confidential Inference

## Confidential Cloud deployments

This procedure is for a client of a Confidential Cloud deployment. Do not
apply it to current production or change existing client configurations.
The current deployment keeps its existing verification policy (a client of
current production verifies the endpoint under that earlier policy, not the
Confidential Cloud procedure below). Its instructions remain available at
[the current deployment's source commit](https://github.com/confidential-dot-ai/confidential-inference/blob/f127c4747dda30c60e0ebe26fd6b7d0fdd5936c3/docs/verification.md).

## What verification proves

TEErminator checks the server before your request leaves your machine. It
checks that the endpoint runs the exact node image of a framework release
that we signed and published, inside an Intel TDX confidential VM with
current Intel security updates. It checks that the node that answers runs
only images of that release, under the policy and route that you reviewed
and pinned. Other nodes are admitted by the Trust Authority; see
[Scope and updates](#scope-and-updates). If a check fails, TEErminator
blocks the request.

Client verification uses a signed framework release, an exact reviewed
allowlist, the worker's launch file, the front-door workload, an approved
route digest, the deployment's mesh CA, and Intel TCB status. It needs no
operator public key as input. Operator keys still admit worker nodes and
write policy.

## Inputs from the deployment owner

Get these values from the deployment owner through a channel you already
trust:

- the endpoint URL, for example `https://inference.example.invalid/`;
- the framework release name;
- the front-door workload name in the deployment's policy;
- the approved route digest: the SHA-256 of the reviewed route manifest,
  64 lowercase hexadecimal characters without `sha256:`;
- the deployment's `worker.yaml` and `cds-config.yaml`;
- the deployment's mesh CA certificate, `mesh-ca.pem`.

Review the route configuration before you accept its digest. Do not copy a
digest or a mesh CA certificate from an unverified live endpoint and treat it
as approved. The signed framework release does not approve
deployment-specific routes. Stop until the deployment owner supplies these
values.

```sh
: "${ENDPOINT:?Set the endpoint URL from the deployment owner}"
: "${RELEASE:?Set the framework release name from the deployment owner}"
: "${FRONT_DOOR_WORKLOAD:?Set the workload from the reviewed deployment policy}"
: "${APPROVED_ROUTE_DIGEST:?Set the independently approved route digest first}"
```

## 1. Install TEErminator

Download TEErminator `v0.0.6` and check it against the published checksums.

macOS (Apple silicon; for Intel Macs use `darwin_amd64`):

```sh
curl -fsSL --remote-name-all https://github.com/confidential-dot-ai/TEErminator/releases/download/v0.0.6/{checksums.txt,teerminator_0.0.6_darwin_arm64.tar.gz}
shasum -a 256 -c --ignore-missing checksums.txt && tar -xzf teerminator_0.0.6_darwin_arm64.tar.gz teerminator
```

Linux (x86-64; for ARM use `linux_arm64`):

```sh
curl -fsSL --remote-name-all https://github.com/confidential-dot-ai/TEErminator/releases/download/v0.0.6/{checksums.txt,teerminator_0.0.6_linux_amd64.tar.gz}
sha256sum -c --ignore-missing checksums.txt && tar -xzf teerminator_0.0.6_linux_amd64.tar.gz teerminator
```

The checksum line must print `OK`. `checksums.txt` is not signed, so it only
catches a damaged download. It does not independently prove who built the
executable.

## 2. Verify the framework release

Releases after `v0.16.9` are framework releases: their `release-bundle.json`
has the schema `confidential.ai/release-manifest/v2`. It names every image
digest, the C8s core images, and the C8s node seed images (the images of
the signed `allowlist-seed-tdx.json` asset of the pinned C8s release), but no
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
names; start with [release/README.md](../release/README.md). If you also
re-render a deployment allowlist with `scripts/render-allowlist.py`, you need
`gh` signed in to GitHub (it downloads the pinned C8s release statement and its
allowlist seed) in addition to `cosign`; the render stops without both.

A release can also have `dedicated-endpoints.json`: for each
recipe, the allowlist and the chart values of a dedicated endpoint. The same
workflow signs it:

```sh
curl -fsSL --remote-name-all "https://github.com/confidential-dot-ai/confidential-inference/releases/download/$RELEASE/"{dedicated-endpoints.json,dedicated-endpoints.sigstore.json}
cosign verify-blob --bundle dedicated-endpoints.sigstore.json \
  --certificate-identity "https://github.com/confidential-dot-ai/confidential-inference/.github/workflows/release-bundle.yml@refs/tags/$RELEASE" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com dedicated-endpoints.json
test "$(jq -r .release.bundleSha256 dedicated-endpoints.json)" = "sha256:$(sha256sum release-bundle.json | cut -d' ' -f1)" && echo "same release"
diff <(jq -r '.recipes | keys[]' dedicated-endpoints.json) <(jq -r '.recipes.recipes | keys[]' release-bundle.json) && echo "same recipes"
```

Require `Verified OK`, `same release` and `same recipes`. The top of
[scripts/render-endpoints.py](../scripts/render-endpoints.py) says how to fill
in a recipe.

## 3. Pin the worker's launch file

This step applies to every release that pins C8s v0.99.29 or later. The release's MRTD,
RTMR1, and RTMR2 pin the worker image only. The worker's launch file,
`worker.yaml`, selects the Trust Authority image and configuration, the Trust Authority address, and
the Kubernetes API server. Pin that file too: without it, an endpoint that
runs the pinned worker image under another Trust Authority passes.

1. Use the deployment's `worker.yaml` and `cds-config.yaml` from the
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
   `cds-config.yaml` as `launch_file`. A worker refuses an entry that carries
   only `launch_file_digest`; that form binds the worker documents in a
   `nodes` entry on the Trust Authority's chain, not the Trust Authority pin.
4. Review the operator keys in `cds-config.yaml`. It names no worker:
   admitted worker documents are operator-signed `nodes` entries
   ([release/README.md](../release/README.md)), which this procedure does not
   read. The operator keys are the deployment's C8s update authority. They are
   not a client trust anchor in this procedure.
5. Compute the worker's RTMR[3] seed, `SHA-384(0x00 * 48 ‖ SHA-384(worker.yaml))`:

   ```sh
   RTMR3_SEED=$(python3 -c 'import hashlib, sys; print(hashlib.sha384(bytes(48) + hashlib.sha384(open(sys.argv[1], "rb").read()).digest()).hexdigest())' worker.yaml)
   echo "$RTMR3_SEED"
   ```

6. In step 5, pass the seed as `--expected-rtmr3` in both `remote add`
   commands, beside `--image-manifest release-bundle.json`.
7. Repeat step 5 with the seed of a `worker.yaml` that differs by one byte.
   The first `teerminator status` must report `Failed`, not `Partial`.

The worker extends RTMR[3] from this seed with each allowlist policy it
applies (C8s `docs/measurements.md`), and TEErminator replays that history.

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

The endpoint's host name must have one route, path `/`, to the gateway
workload named in the reviewed policy (`gateway` or `gateway-<slot>`). If the
digest differs, stop and ask the deployment owner. The download is not an
approval: in step 5, TEErminator requires the attested route digest to equal
the approved digest.

## 5. Verify the endpoint and the live allowlist

Pin the mesh CA. Then configure the image, workload, launch, route, and
Intel status pins. You add the policy pins after you review the measured
policies:

```sh
./teerminator certs add mesh-ca.pem
./teerminator remote add 127.0.0.1:8080 "$ENDPOINT" \
  --mode attest-lb --image-manifest release-bundle.json \
  --workload "$FRONT_DOOR_WORKLOAD" \
  --expected-rtmr3 "$RTMR3_SEED" \
  --route-digest "$APPROVED_ROUTE_DIGEST" \
  --tdx-tcb-status UpToDate
./teerminator status > status.txt || true
grep -w Partial status.txt
```

`status.txt` must report `Partial`, so `teerminator status` exits with a
non-zero status here. The worker measured each policy it applied since boot
into RTMR[3]. TEErminator replayed them from the seed and lists them in
`status.txt` as `measured policies sha256:<digest> sha256:<digest>`, but you
have approved none yet. Download each one:

```sh
DIGESTS=$(grep -o 'measured policies\( sha256:[0-9a-f]\{64\}\)*' status.txt | grep -o 'sha256:[0-9a-f]\{64\}')
test -n "$DIGESTS"
POLICIES=
while IFS= read -r digest; do
  file="policy-${digest#sha256:}.json"
  curl -fsSL "${ENDPOINT%/}/allowlist/objects/sha256/${digest#sha256:}" -o "$file"
  test "$(sha256sum < "$file" | cut -d' ' -f1)" = "${digest#sha256:}"
  POLICIES="${POLICIES:+$POLICIES,}$file"
done <<EOF
$DIGESTS
EOF
echo "$POLICIES"
```

Each `test` must succeed: the list is not empty, and the SHA-256 of each file
equals the digest in its name. `POLICIES` names one file for each digest in
`status.txt`. If a download fails, stop.

### Review each measured policy

The last policy in the list is the live allowlist. An earlier policy counts
too, because its component set can give a container host privilege on the
worker. Run the checks in this section once for each file in `POLICIES`.
Set `POLICY` to the file; replace `POLICY_FILE` with its name:

```sh
POLICY=POLICY_FILE
```

The policy names its framework release. Set `GATEWAY_WORKLOAD` to the gateway
workload named in `routes.json` (`gateway` or `gateway-<slot>`), then read the
release name and the digest of its bundle from that workload:

```sh
GATEWAY_WORKLOAD="${GATEWAY_WORKLOAD:-gateway}"
jq -r --arg gw "$GATEWAY_WORKLOAD" '.workloads[$gw].containers[0].env.values | .CI_FRAMEWORK_RELEASE, .CI_FRAMEWORK_RELEASE_BUNDLE_SHA256' "$POLICY"
```

The release name must equal `$RELEASE`. The digest must be `sha256:`
followed by the `sha256sum` value of `release-bundle.json` from step 2. An
earlier policy can name an earlier release. Verify that release as in step 2,
in another directory so that you keep this release's `release-bundle.json`,
and run the checks for that policy with the earlier bundle. If you do not
approve a policy, stop: the node ran under it, and its history starts again
only when the node restarts.

A deployment whose gateway checks keys at Confidential Cloud names it in the
gateway's settings; read which orgs it serves and where it checks keys (the
other markers of the mode are in the chart README, "Confidential Cloud keys"):

```sh
jq -r '.workloads.gateway.containers[0].env.values.GATEWAY_RUNTIME_CONFIG | fromjson | .cloudKeys // "admin"' "$POLICY"
```

`admin` means the settings carry no `cloudKeys` (or `null`): the deployment
takes its keys from its own admin. An object means cloud mode.

A policy has three sections: `schema`, `workloads`, and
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
jq -n -e '[inputs] | length == 1 and (.[0] | type == "object" and keys == ["components", "schema", "workloads"])' "$POLICY"
jq -n -e --slurpfile live "$POLICY" --slurpfile set "$SET" '$live[0].components == $set[0].components'
jq -n -e --slurpfile live "$POLICY" '$live[0] | .workloads as $workloads | [.components[].entries | to_entries[] | select($workloads[.key] != null) | $workloads[.key] == (.value | del(.nodeService))] | all'
```

`test` must succeed and each `jq` must print `true`. The last command checks
each workload that has the name of a set entry: C8s matches the two as one
entry, so the workload must equal the set entry without its `nodeService`
mark. That mark names a node service, and only a set entry carries it.

Then check that the workloads run only images of that release, and that the
routed gateway workload runs the bundle's gateway image:

```sh
jq -r '[.images[], .c8s.coreImages[], .c8s.seedImages[]] | map(split("@")[1]) | unique[]' release-bundle.json > release-digests.txt
jq -r '[.workloads[] | ((.initContainers // []) + (.containers // []))[] | .digest] | unique[]' "$POLICY" > live-digests.txt
comm -13 release-digests.txt live-digests.txt
jq -n -e --arg gw "$GATEWAY_WORKLOAD" --slurpfile live "$POLICY" --slurpfile bundle release-bundle.json \
  '$live[0].workloads[$gw].containers | length == 1 and .[0].digest == ($bundle[0].images.gateway | split("@")[1])'
```

`comm` must print nothing and `jq` must print `true`. Then review the rest of
each workload in the policy: commands, arguments, environment, mounts, secret
reads, and egress. These come from the deployment's environment. They can
change what the approved code does within its own limits. A release signature
does not cover them.

Two arguments admit code that the release signature does not cover: a
kernel-cache seed (`--manifest-sha256` with `.kernel-cache-manifest.json`) and
`--trust-remote-code`, which runs the Python files of the pinned model
manifest. Accept them only if you trust who made those bytes.

### Pin the reviewed policies

Replace the remote with one that pins the reviewed files. Keep every flag of
the first `remote add`. Then fetch and pin the live allowlist:

```sh
./teerminator remote rm 127.0.0.1:8080
./teerminator remote add 127.0.0.1:8080 "$ENDPOINT" \
  --mode attest-lb --image-manifest release-bundle.json \
  --workload "$FRONT_DOOR_WORKLOAD" \
  --expected-rtmr3 "$RTMR3_SEED" \
  --pin-policy "$POLICIES" \
  --route-digest "$APPROVED_ROUTE_DIGEST" \
  --tdx-tcb-status UpToDate
./teerminator allowlist fetch 127.0.0.1:8080 --output allowlist-live.json --pin
cmp allowlist-live.json "${POLICIES##*,}"
./teerminator status
```

`cmp` must print nothing: the live allowlist is the last policy that you
reviewed. Require `Verified`, `policy history pinned`, `tdx tcb status
UpToDate`, and the route digest marked `(pinned)`. `teerminator status` exits
with a non-zero status when a remote is `Failed` or `Partial`. Do not drop a
pin, accept more TCB statuses, or pass `--allow-partial` to get requests
through. If a check in this step fails, stop: do not start the proxy.

> **macOS:** if the TCB check times out (`unable to receive tcbInfo: ...
> context deadline exceeded`), your system may be missing the Sectigo R46
> intermediate certificate that Intel's PCS uses. Add it to your login
> keychain, then check again:
>
> ```sh
> curl -fsSLO http://crt.sectigo.com/SectigoPublicServerAuthenticationRootR46_AAA.crt
> openssl x509 -inform DER -in SectigoPublicServerAuthenticationRootR46_AAA.crt -noout -fingerprint -sha256
> security add-certificates -k ~/Library/Keychains/login.keychain-db SectigoPublicServerAuthenticationRootR46_AAA.crt
> ```
>
> The fingerprint must be
> `CE:75:58:0B:C6:79:6D:3B:3E:A2:C3:E7:42:59:D0:D4:03:07:24:08:E9:60:C7:71:39:C2:FB:5A:3D:94:19:E4`.
> This adds an intermediate certificate only; it changes no trust setting.

## 6. Send requests through TEErminator

Start the proxy with `./teerminator start` and point your OpenAI client at it:

```python
client = OpenAI(base_url="http://127.0.0.1:8080/v1", api_key=YOUR_API_KEY)
```

TEErminator checks the serving certificate on each new connection, fetches
fresh evidence at most once a minute, and blocks requests that fail. Direct
HTTPS does not enforce these client pins.

## Verify from a Worker

Browsers, Node services, and Cloudflare Workers cannot inspect custom X.509
extensions on a raw TLS socket. Instead of TEErminator, use a pinned, reviewed
release of [`@confidential.ai/c8s-verify`](https://github.com/confidential-dot-ai/c8s-verify-js)
(`c8s-verify-js`, compatible with the C8s `attest-pq` v2 record layer — pin the
exact version and lockfile `integrity` / commit before use, as it is the
client-side verification trust anchor), which verifies the C8s router over
`attest-pq` and seals application traffic through a post-quantum over-encrypted
tunnel (X-Wing: X25519 + ML-KEM-768, with AES-256-GCM record framing). Do not
rely on `attestLB()` behind a certificate-blind `fetch()` in a Worker: without
peer-certificate pinning, traffic goes over plain Web PKI.

### Mapping verification pins to `c8s-verify-js`

With `createPinnedClient(...)`, each verification pin from
[What verification proves](#what-verification-proves) maps to an explicit
option:

| Verification pin | `c8s-verify-js` option | Notes |
| --- | --- | --- |
| Signed framework release node image (`MRTD`, `RTMR1`, `RTMR2`) | `platform: "tdx"`, `tdxImage: parseImageManifest(bundleBytes)` | Pass the verified `release-bundle.json` (or `node-manifest.json`) bytes; MRTD alone does not identify kernel or rootfs |
| Worker launch file (`worker.yaml`) | `expectedRtmr3` | The `RTMR3_SEED` computed in [step 3](#3-pin-the-workers-launch-file) |
| Reviewed allowlist and measured policy history | `allowlist`, `pinPolicies` | Pass exact canonical allowlist bytes (never re-serialize JSON) and every reviewed measured policy |
| Front-door workload | `workloadName` | Requires the router leaf's matched-workload stamp to match the named front-door workload |
| Approved route digest | `routeDigests` | Pinning `routeDigests` proves TEE-only routing to the reviewed gateway workload; omitting it leaves routes unverified |
| Deployment mesh CA | `meshCaPem` | Binds verification to your specific cluster |
| Intel TCB status and revocation collateral | `tdxTcbStatuses: ["UpToDate"]`, `tdxCollateral` | `"UpToDate"` is the TDX default; refresh Intel PCS v4 collateral before `nextUpdate` |

### Multi-Worker patterns: router-key mode and session mode

Cloudflare Workers isolates typically avoid running full WASM quote
verification on every request. Two multi-Worker patterns split verification
from request forwarding:

- **Router-key mode (primary multi-Worker pattern):** an out-of-band verifier
  trusted by the client attests the router with all pins above and writes a
  **public** record to KV carrying the router's attested X-Wing public
  encapsulation key together with the router's route and allowlist digests.
  Each Worker reads that public KV record, checks the record's digests against
  **client-side out-of-band pins** (from your reviewed route manifest and
  release — never trust expected digests read from KV itself, and reject any
  record whose digests differ), and performs a fresh per-request X-Wing
  encapsulation directly to the router. Because KV holds no symmetric session
  secret, a KV read or one compromised Worker cannot decrypt another Worker's
  requests, and each request gets a fresh encapsulation. Always pin both route
  and router digests on every request and enforce a client-side expiry of at
  most 1 hour (`<= 1 h`) on the cached router-key record, re-fetching and
  re-validating before sending further requests once expired.
- **Shared session mode (`@confidential.ai/c8s-verify/holder`):** an
  out-of-band verifier calls `client.connect({ shareable: true })` and writes
  the exported session record (`session.share()`) to KV, and Workers send
  through `openHolder(shared, { baseUrl })` with zero WASM or ML-KEM in the
  request path. Treat the shared record as a secret (any holder can read and
  forge all traffic on that session), refresh it before expiry, and remember
  that a holder performs no route-manifest admission on its own.

### Tunnel limits and published-mode trust

- **8 MiB tunnel cap:** the over-encrypted tunnel carries at most 8 MiB per
  sealed request (requests over 8 MiB fail before sending). The provider
  models feed's `maxContextTokens` (`/v1/provider/models`) is sized for the
  plain HTTPS body limit ([request-body-limit.md](request-body-limit.md)), not
  for the 8 MiB tunnel cap.
- **Published mode trusts the operator key (outside the pinned-client
  procedure):** `createPublishedClient({ taImages, operatorKeys, tdxCollateral
  })` verifies the router's published Trust Authority chain and derives the
  node image, allowlist, and routes from it without pinning the deployment mesh
  CA or independent routes. It therefore rests on trusting the operator key
  that signed the chain and does not satisfy the operator-key-free Confidential
  Cloud pinned-client procedure above. To enforce your own pins independently of
  the operator key and guarantee TEE-only routing to a specific reviewed
  gateway, use `createPinnedClient` and pin `routeDigests` and `meshCaPem`
  alongside the other pins above.

## What TEErminator checks

TEErminator obtains fresh nonce-bound C8s evidence and binds it to the exact
public TLS certificate. It verifies the node image measurements (MRTD, RTMR1,
RTMR2) and RTMR3, that the front door runs the named workload under the
pinned policy, and that the attested route digest equals your pin. It replays
the policies that the node measured into RTMR[3] since boot and requires each
one to be a policy that you pinned. The mesh CA vouches for the workload's
policy stamp, so TEErminator requires the CA to be the one that you pinned. With
`--tdx-tcb-status`, it also fetches Intel's TCB information, QE identity, and
revocation lists, and rejects revoked credentials and statuses that you did
not accept. A mismatched pin blocks requests.

The policy lists every workload that the cluster may run. Read it before you
trust it: images, commands, arguments, environment, mounts, and secret grants.
An authorized operator can change the live policy; TEErminator then fails
until you review and pin the new policy, after the cached verdict and the
workload certificate expire (see [Scope and updates](#scope-and-updates)).

## Scope and updates

The client approves exact policy and route bytes instead of trusting future
updates signed by an operator. A route change makes the check fail until you
review the new route and pin its digest. An approved set of digests can cover
a planned transition. Remove old digests when that transition ends. This mode
does not track signed route revisions; it permits any route digest that
remains in the approved set.

The worker measures each policy it applies into RTMR[3]. TEErminator replays
that history from the launch seed and fails unless you pinned every policy in
it. Review the component set of each one: a C8s operator key writes a
component set, and a set can give a container host privilege on a worker. The
history is that of the node that serves the front door. TEErminator caches a
passing verdict for one minute, bounded by the serving certificate's expiry
and exact certificate identity. A workload stamp states the policy used at
certificate issuance. Fresh connection evidence does not turn that stamp
into an instantaneous read of the current Trust Authority policy.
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

The pinned node image runs a measured GPU confidential-computing boot gate.
It verifies the passed-through NVIDIA GPUs before the node's Kubernetes
runtime can start: containerd on the C8s v0.99.29 and later worker, RKE2 on
the node images of earlier releases. A failed check prevents node admission
and powers off the node. Review the gate, systemd dependency, and source lock
at the release's C8s commit.

This contract verifies the enforcement code through the node measurements.
It does not require clients to verify raw GPU reports, and the endpoint does
not return those reports. TEErminator does not claim to be a separate NVIDIA
verifier. The serving workers must remain inside that measured enforcement
boundary.

GPU evidence stays in the node by design, so that verifying a deployment does
not grow with its number of GPUs. A deployment runs several GPUs per
worker and replaces workers over time, while a client talks to one front
door. A client that verified GPU reports itself would need a fresh report for
every GPU and a way to know which GPU serves its request. The node makes that
check once, at boot, where the GPU and the confidential VM that drives it are
both present, and the worker image measurement covers the gate. A client does
not attest each worker: it reaches that measurement through the Trust
Authority, which certifies only the node images in its current
operator-signed node set.

The gate runs once per boot. Its attestation service calls the NVIDIA Remote
Attestation Service from inside the node, so a GPU worker needs egress to
that service when it starts. C8s documents the checks and their limits in
[GPU attestation](https://github.com/confidential-dot-ai/confidential-kubernetes/blob/main/docs/gpu-attestation.md).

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
