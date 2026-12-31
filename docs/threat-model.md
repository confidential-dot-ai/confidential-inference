# Threat model

This document describes the client-verification contract for a Confidential
Cloud deployment. Current production and existing client configurations stay
unchanged. For exact commands and the link to the current production
instructions, read [verification.md](verification.md).
Historical release snapshots in Git history do not describe the current
serving cluster.

## Request path and trust boundary

Public TLS terminates inside the measured confidential environment. C8s's
`attest-lb` proof binds the exact public TLS certificate to accepted node
measurements and the mesh identity. The gateway authenticates API keys and
forwards inference to the router and workers. It does not forward the API key
to the inference engine. When it can identify a conversation from the opening
text, the gateway derives its own opaque `X-SMG-Routing-Key` (an HMAC under a
secret drawn at gateway start) and ignores any caller-supplied routing header,
so the router cannot recover the API key or prompt text from it. That header
is read by any PD router whose launch plan sets `--prefill-policy manual` (in
the pinned release, `dsv41-b300-4x-ced`, `dsv41-b200-1m`, `dsv41-b300-1m`, and
`dsv41-b300-1m-ced`); the aggregated `sglang-router` (`cache_aware`) and plans
without `--prefill-policy manual` do not use it.

The gateway sets a per-API-key cache salt on every inference request, refined
by `prompt_cache_key` (Chat Completions, Completions, and Responses) or
`metadata.user_id` (Messages) when supplied as a non-empty string of at most
256 bytes; empty, non-string, or longer values are ignored and silently fall
back to the API key's shared salt. The worker
keys its prefix cache by the salt, so prefix-cache isolation is per API key,
and per `prompt_cache_key` (`metadata.user_id` on Messages) when the caller
sets a valid bounded identifier. End users sharing one API key without supplying that field (for
example, customers behind a reseller or model router) share one cache
namespace and can confirm each other's prompt prefixes from `cached_tokens` or
response timing. Responses report cache hits:
`usage.prompt_tokens_details.cached_tokens` (Chat Completions and
Completions), `usage.input_tokens_details.cached_tokens` (Responses) and
`usage.cache_read_input_tokens` (Messages, where `input_tokens` leaves the
cache reads out). A worker reports them with `--enable-cache-report`; the
chart sets it on the aggregated worker, and a pair's launch plan must set it.

The aggregated `sglang-router` (`--policy=cache_aware`) holds raw prompt text
in a prefix tree in TEE memory to pick a worker. That tree is not partitioned
by API key or `cache_salt`, and it retains prompt text until entries are
displaced by `--max-tree-size` (67,108,864 characters, i.e., 64M chars, in the
chart) or the router restarts; `--eviction-interval-secs=60` is only the
interval between eviction checks, not a 60-second retention bound.

Trust the CPU and GPU hardware security mechanisms, their vendor attestation
chains, the accepted measured node image, and the software and policies that
you review. From C8s v0.99.29, the Trust Authority runs as its own confidential VM outside
the cluster, from the Trust Authority guest image that the release pins. Its launch binds
the exact bytes of its per-deployment `cds-config.yaml`, and the worker's
launch file pins that Trust Authority image and configuration. Host management and
Kubernetes declarations are not proof of approved execution. Measured
admission and connection controls must enforce those declarations.

Release-signing and policy-update authority remain part of the review.
A signature identifies an authorized release; it does not prove that its code
has no defects or that every signed future release is acceptable to you.

## Connection verification

TEErminator obtains fresh C8s evidence from the front door. With the full
image tuple, exact reviewed allowlist, workload, and TLS name configured, it
rejects a connection that does not meet those pins before forwarding
application data. The internal request path must remain protected by the
reviewed C8s and application controls. Front-door verification alone is not a
receipt from every serving worker.

The allowlist states what each workload may run. The route manifest states
which workload receives the traffic for a host name. The front-door evidence
binds the SHA-256 of the route manifest in use. A client that pins that digest
rejects a changed route, for example a route from `api.confidential.ai` to an
allowlisted workload other than the gateway.

From C8s v0.99.29, the image tuple does not identify the Trust Authority. Pin the RTMR[3]
seed of the worker's reviewed launch file too: the launch file selects the Trust Authority
image and configuration that admit workers and issue their identities.

The inference hop is HTTP carried by the attested mesh; its key exchange is
the mesh's. Inner hops authenticate any member of the deployment's mesh, not a
named workload. The control plane chooses which mesh member receives a
connection; the Trust Authority decides who is a member. The post-quantum
claim applies to the client-to-router tunnel and to the gateway's outbound TLS
clients.

The gateway's outbound TLS clients (admin, inference and, with
`gateway.keySource: cloud`, the Confidential Cloud key check) offer an
X25519MLKEM768 key share first; they still accept a peer without it. The
rustls `aws-lc-rs` provider with the `prefer-post-quantum` feature gives them
this order. The gateway and the maintenance gateway must not enable the rustls
`ring` provider: it has no post-quantum group, and with both providers enabled
rustls cannot pick a process default. The `ring` crate itself is allowed, for
admin signatures. `services/gateway/tests/post_quantum_tls.rs` tests the
admin and inference clients; the cloud key check uses the same process-wide
provider. The `pr.yml` rustls step requires `aws-lc-rs` and no `ring` for both
binaries, and `prefer-post-quantum` for the gateway. The feature names are
those of rustls 0.23: recheck them when rustls changes. The maintenance
gateway has no TLS of its own; the C8s TLS-LB terminates its connections.

## Policy and configuration protection

Production retains an operator-managed allowlist and Kubernetes update rights.
It does not promise an immutable static policy, zero RTMR3, or zero API writes.
Clients can reject that authority model, or approve and pin a policy.

Application policies constrain image digests, commands, arguments, environment,
mounts, and secret grants. C8s checks the final launch specification and uses
admitted inventory when issuing workload identity. The release source lock
pins that implementation. Review core entries too: an application restriction
does not make an unrestricted core entry restrictive.

The active policy can contain multiple release definitions during an update.
The release signature covers the software: every image digest that a policy
may name. The deployment renders the policy from that release and its
environment, so a signature does not cover the policy itself. The client checks
each digest in the live policy against the signed framework release and
reviews the rest of the policy. Keep your approved bytes until you explicitly
accept an update.

A workload certificate records a policy decision at issuance. A new connection
proof does not establish that the Trust Authority has not changed the policy since issuance.
TEErminator caches verdicts and checks certificate identity and expiry. Do not
claim immediate disconnection of every stream after a policy update.

Launch restrictions do not disable runtime logging or model-administration
APIs by themselves. Review those application routes and their access controls
in the exact approved worker source.

## Hardware and storage

The node measurements identify the firmware, kernel, boot configuration, and
verified root filesystem. Pin MRTD, RTMR1, and RTMR2 together; MRTD alone does
not identify the full TDX guest image.

The accepted GPU node image uses a measured confidential-computing boot gate.
Every passed-through GPU must satisfy that gate before the node's Kubernetes
runtime starts: containerd on the worker from C8s v0.99.29, RKE2 on the node
images of earlier releases. Failure
blocks node admission and powers off the node. This is the supported GPU
verification contract, not a public raw-GPU-evidence collection.

Current C8s node storage uses encrypted scratch state with a per-boot key held
inside the guest, and encrypted application volumes supplied through the Trust Authority.
The historical plain control-plane state disk is not a current production
requirement. For a selected release, review its exact node image and storage
implementation. Encryption alone does not imply authenticated disk contents;
model integrity uses the release's verified model-volume checks. With the
chart's `mountVerification.check: root`, wait-for-model does not hash every
byte of the C8s model volume at each start: it checks that the volume's
verity mapping has the release-pinned root hash, and every read is checked by
dm-verity against that root hash. The file list and sizes are still checked
against the byte manifest, but the bytes are bound to the release by the root
hash, so the release must pin the root hash of the volume built from that
manifest.

A deployment can instead download the model at each start
(`inference.model.download`, in the chart README). The worker writes it to an
`emptyDir` on the encrypted scratch disk. Before SGLang starts, `fetch-model`
and `wait-for-model` check every byte against the byte manifest that the
release pins. The model source is untrusted: a changed byte stops the start.
The scratch disk has no integrity protection, so after the start the host can
replace a block with random data or with an earlier content of that block.
That can corrupt output or stop the worker. It cannot put chosen bytes in the
model, and it cannot read the model. The C8s model volume checks every read
with dm-verity.

Hardware memory protection excludes host reads of guest and GPU memory. It
does not stop approved application code from deliberately exposing data.
TLS and the internal mesh protect transport; peer selection and application
egress policy remain security-sensitive configuration.

## Client pins

The release-signing identity, the mesh CA, and the Kubernetes client CA have
different roles. New manifests do not require one fixed deployment mesh CA.
The mesh CA vouches for the policy stamp in a workload certificate, so
TEErminator reports `Partial` for a pinned stamp until the client pins the
deployment's mesh CA. A client can choose additional pins and must understand
their scope.

## Operator authority and client policy

C8s uses operator keys to authorize policy updates and credential release.
For a Confidential Cloud deployment, the client procedure does not use those
keys as trust anchors. It checks a signed framework release, an exact
reviewed allowlist, and an approved route digest. The gateway does not serve
an operator-key verification API.

A route digest must come from a reviewed deployment configuration through a
channel the client already trusts. A live endpoint's own digest is not an
independent approval. A release signature does not approve a deployment's
routes. The deployment owner must supply the reviewed route digest.

This procedure does not check operator signatures on route manifests. It
requires every policy that the front-door node measured since boot to be one
that the client pinned. It checks the policy recorded in the serving workload
certificate under the pinned mesh CA. Route changes require explicit
approval of a new digest. This does not provide the revision tracking of the
operator-signature verification mode.

## Restricted Kubernetes credentials

Permission to update Trust Authority policy is separate from Kubernetes permissions. Before
C8s v0.99.29, the C8s operator authentication key also authorized credential
release. The `c8s-operator` workload is a different component.

The C8s node image pinned by the `v0.14.29` example issues Kubernetes user
`operator` in group `c8s:node-operators`, rather than `system:masters`.
The measured [role and binding](https://github.com/confidential-dot-ai/confidential-kubernetes/blob/deca64d1f5bf6c70e00c1a42ad0638bdf654efbc/node-guest-image/c8s/mkosi.extra/var/lib/rancher/rke2/server/manifests/cred-release-rbac.yaml)
permit application management and restrict access to the security controls.
Measured admission guards deny exec, attach, port-forward, and ephemeral
containers. They also protect system namespaces and prevent operator changes
to the guards and cluster-wide permissions. Credential release waits for its
measured readiness checks before serving credentials. Review these controls
at the C8s commit in your selected release; group names alone grant no rights.

From C8s v0.99.29, the Kubernetes control plane runs outside every TEE and
issues the Kubernetes credentials; a measured node releases none. Treat the
control plane as untrusted. The measured worker's kubelet serves no exec,
attach, or port-forward handler, and its runtime wrapper `c8s-runc` refuses
the `exec` verb.

The operator role can read Kubernetes Secrets and ConfigMaps. From C8s
v0.99.29 the worker's kubelet serves no log handler. Protect request data and
confidential keys from those readable resources.
The gateway's admin credentials are Kubernetes Secrets: the admin signer
certificate (`gateway-admin-mtls`) and the SHA-256 of each admin API key
(`gateway-admin-api-key`). Reading the hashes does not give a usable key, but
whoever can write either Secret and restart the gateway holds the gateway
admin channel. The gateway refuses an API-key snapshot with
a lower revision than the one it holds, so that channel cannot roll the key
set back through the snapshot route; it can still remove keys, which is a
denial of service, not a loss of confidentiality.
The gateway keeps its keys in memory only. It pulls them from the admin over
HTTPS: the admin URL is pinned environment, the gateway's admin token is a
Trust Authority application secret (so only the attested gateway reads it),
and the gateway trusts public roots for the admin host unless
`GATEWAY_ADMIN_CA_PEM` is set. A restarted gateway holds no revision, so it
accepts the admin's current snapshot at any revision; the admin that owns the
registry is trusted for the key set either way. To bound how long a revoked
key can remain accepted when key-snapshot pulls fail, the gateway stops
serving inference once the held snapshot exceeds
`GATEWAY_KEY_SNAPSHOT_MAX_AGE_SECONDS`; as a trade-off, an admin outage longer
than that bound stops inference for every key.
With `gateway.keySource: cloud` there is no admin channel and no key
snapshot: Confidential Cloud is trusted for the key set. The gateway sends
a string of an inference key's form (`ci_` and 43 characters), as the bearer
token of `GET /inference/whoami` (any other bearer is refused `401` at the
gateway and never sent), to the pinned Cloud address over TLS
checked against the image's public roots (the address is pinned in the
allowlist, the certificate is not). Every presented bearer of that form is
sent, also one Cloud will refuse, name another org for, or answer with
something malformed; the gateway learns that only from the answer. A gateway
that serves only `gateway.cloud.allowedOrgs` and has no usage URL also sends
`checkCredits=false`, so Cloud does not look at credits; its signed settings
decide that, never the request. Nothing
else about the request leaves for the key check (with `gateway.usage.enabled`,
the usage reports below carry each request's key record ID, model, location,
times and token counts). An unknown key, a refused key and a live
key of an org outside `gateway.cloud.allowedOrgs` (without `allOrgs`) all get the same `401
invalid_api_key`, so a caller cannot learn whether a key belongs to another
org. A check with no answer gets `503 key_registry_not_ready`, not `401`,
since the key may be valid. A key revoked at Confidential Cloud can still be
served until the gateway's kept answer ages out: up to a minute normally, or up
to `gateway.cloud.staleTtlSeconds` (default `600` seconds; `60` to `604800`, or
`0` to disable the age cap) while Cloud does not answer (not after a `429`,
which a caller can cause by sending unknown keys); the `expiresAt` that whoami
returns is the only tighter bound (an `expiresAt` at or before the gateway's
clock refuses the key with `401`, so clock skew shows as `401`). Setting
`gateway.cloud.staleTtlSeconds: 0` is an explicit operator opt-in for outage
continuity and carries a revocation trade-off: any previously cached key
without `expiresAt` remains usable during a later Cloud outage, even if revoked
earlier, until Cloud recovers and answers or the gateway pods recycle (still
bounded by `expiresAt` and `429` handling). Any failure other than a `429` (a `5xx`, including
one caused by load, or no answer) counts as Cloud not answering; a `429`
makes every live answer from a check that started before the gateway saw the `429` ineligible for the stale window, so no later failure serves such a key stale (a fresh answer, under a minute old, is still served, and a kept refusal still answers `401`). The answer cache is filled per presented key string, so a sustained spray of well-formed unknown keys paced below Cloud's `429` can fill it and trigger clears, each a short burst of `503`s for new keys (an accepted risk). The expiry is checked when the key is checked, not
again before the request is sent to the model, so a request admitted just
before `expiresAt` can still be served after it, within the body and queue
timeouts (`gateway.protection`). This window is an accepted risk of the mode. Cloud is the authority on liveness: a key that Cloud keeps answering
`200` for, even intermittently, is served; a newer `401` is kept a minute and
an older `200` cannot undo it. With `gateway.cloud.allOrgs` (the shared
endpoint, only with `gateway.usage.enabled`) it serves every org's live keys,
each org billed for its own; a key Cloud places in no org is still refused,
unless it is a listed monitoring key. Besides the keys of `allowedOrgs`, the gateway serves the keys
listed by record ID in `gateway.cloud.monitoringKeyIds` (the operator's
monitoring keys), whatever their org; the list is pinned in the allowlist, so
a verifier sees which operator keys can reach the deployment. A monitoring key is trusted by
identity, not by org: moving it to another org does not change its access,
and rotating it means editing `monitoringKeyIds` and moving to a new gateway slot. In cloud mode the gateway keeps per-organization state (rate buckets, pruned at
100,000 when refilled; concurrency slots, not pruned) keyed by `orgId` (with a
fallback to `keyId` only for an org-less monitoring key), so all API keys of
one organization share a single RPM token bucket and a single concurrency pool
on each replica. This prevents an organization from multiplying its rate or
concurrency limit by minting multiple API keys, and bounds limiter state by the
number of active organizations (and up to 16 pinned `monitoringKeyIds`) rather
than the number of individual keys, resetting with the pod. Optional `limits`
returned by `whoami` are trusted to override `gateway.cloud.keyDefaults` per
field (`rateLimit`, `concurrency`) for that organization while cached, within
validated maxima (`requestsPerMinute` and `burst` up to `1_000_000`,
`concurrency` up to `65_536`; out-of-range values are treated as no answer).
Without `gateway.cloud.keyDefaults.rateLimit` (and when `whoami` returns no
`rateLimit` for the organization), an organization has no request rate limit of
its own (its concurrency is `gateway.protection.perKeyConcurrency` unless
`keyDefaults.concurrency` or a `whoami` `concurrency` limit replaces it), so
one organization used from many addresses can take the shared capacity;
production sets `keyDefaults.rateLimit`. With `allOrgs` it is required (the
chart and the gateway refuse it without); a deployment of listed orgs may
accept the risk for trusted orgs. The whoami
contract is in [api/README.md](../api/README.md#confidential-cloud-whoami).
Trust Authority application secrets are distinct from Kubernetes Secrets. Launch checks
do not establish that approved application code never writes sensitive data
to a log or exposes it through an API.

Confidential Cloud usage reports (`gateway.usage.enabled` with cloud keys).
The gateway sends Confidential Cloud a usage report per request (key ID,
model, location, times and token counts, never content) over TLS, with the
same server trust as the whoami (pinned address, public roots, certificate
not pinned) and a client certificate of its reporter key. The key is derived
from the operator-written Trust Authority secret
`/confidential-inference/gateway/usage-reporter`
(`gateway.c8sSecrets.usageReporter`;
[api/product-usage.md](../api/product-usage.md#confidential-cloud-usage-reports)).
Confidential Cloud's reporter binding is not scoped to orgs, so whoever holds
that secret (the operators who write it, or anyone who obtains it from
Infisical or the Trust Authority input) can post usage for any org's keys.
Usage reports are billed, so this is a billing risk: a holder of the secret
can charge any org with a live key. The shared endpoint (`gateway.cloud.allOrgs`)
serves every org, so a binding scoped to orgs would not narrow it there. A
secret the Trust Authority generates would keep it from operators, but a Trust
Authority of more than one replica keeps only operator-written secrets (C8s
docs/secrets.md), so the secret is operator-written and held like the pepper
and the admin token: by the same operators, in the same store. Cloud records
a request only for a key it knows, under that key's org, and keeps the
reporter's name on each request, so forged usage is attributable to the
binding that sent it. The secret is released through the allowlist
like the pepper (its name and path are pinned there), so adding it or
changing its name or path is an allowlist change; a gateway slot started before the
allowlist releases it leaves every replica of that slot refusing to start. Bind only a public key read through an
attested connection or derived from the secret on a trusted host: a key read
over plain TLS from the public name could be an attacker's. The unauthenticated
`/usage-reporter-key` route shares the public request limits; sustained
traffic to it after binding is not expected.

RTMR3 binds the launch configuration. It does not define Kubernetes
permissions. In releases before C8s v0.99.29, the permissions and guards are
part of the measured node implementation. From C8s v0.99.29, RTMR3 starts
from the digest of the worker's launch file. A measured worker takes the
operator keys from the Trust Authority configuration that this file pins, and the guards
are the measured worker's admission and runtime controls.

## Cluster objects a workload reads at start

The Kubernetes control plane is outside the TEE, so anyone who can write a
ConfigMap or Secret of the namespace can change what these workloads read.
The chart's workloads read these objects (`helm/confidential-inference/templates`):

| Object | Read by | Pinned by | A writer gains |
| --- | --- | --- | --- |
| ConfigMap `kube-root-ca.crt`, key `ca.crt` | `sglang-router` (projected volume, `CI_ROUTER_KUBE_CA_FILE`); `kube-state-metrics` and, in staging, `gateway-update-agent` (the default service account mount) | Nothing | The CA these clients accept for the API server. Whoever then answers at the API address gets the client's service account token and chooses the pods the router discovers, the object metrics, or the staging tasks. The control plane can already choose all three. |
| ConfigMap `model-manifest` (`inference.model.download`) | `inference-worker`, `inference-pair`: `fetch-model` before SGLang starts | Its SHA-256 in the pinned command (`--manifest-sha256`) | A changed manifest fails the check: the worker does not start. |
| ConfigMap `kernel-cache-manifest` (`inference.pair.kernelCache.seed`) | `inference-pair`: `fetch-model` in the model gate | Its SHA-256 in the pinned `--config-json` argument | A changed manifest fails the check: the workers compile their own kernels, so the start is slower. |
| Secret `gateway-admin-mtls` (`gateway.secrets.adminSigner`, `gateway.keySource: admin` only) | `gateway`, at start | Nothing | After a gateway restart, the admin channel (see Restricted Kubernetes credentials). |
| Secret `gateway-admin-api-key` (`gateway.secrets.adminApiKey`, `gateway.keySource: admin` only, optional) | `gateway`, at start | Nothing | After a gateway restart, the admin channel, with an admin API key whose hash they wrote. |
| Secret `telemetry-relay` (`telemetry.secretName`) | `telemetry-collector`: the Loki password and the Entra client secret, or, with `telemetry.metrics.ingest`, the client certificate and key of the metrics endpoint | Nothing | A failed login, so telemetry stops. A valid client certificate of another deployment also stops metrics: its CN differs from the pinned `deployment_name`, so the receiver refuses the series. The Secret cannot change which deployment the metrics count for. The relay and ingest addresses, the client ID and the user name are in the pinned configuration argument, so the Secret cannot send telemetry elsewhere. |
| Secret `gateway-update-task` (staging only, `stagingValidation.enabled`) | `gateway-update-agent`, which polls it through the API | Nothing | Tasks of up to 32 requests from the agent's fixed list of hosts, ports, paths and methods, with headers and bodies of their choice. The results go to the agent's output. |

The router builds its Kubernetes client from four pinned environment values
(`CI_ROUTER_KUBE_API_SERVER`, `CI_ROUTER_KUBE_TLS_SERVER_NAME`,
`CI_ROUTER_KUBE_CA_FILE`, `CI_ROUTER_KUBE_TOKEN_FILE`), never from a
kubeconfig (confidential-sglang `confidential/router/README.md`). The first
value names the host `kubernetes-api`, which `hostAliases` maps to
`router.discovery.apiServer.address`, and the mesh lets the router reach only
the exits of its allowlist entry. The router's setup script still writes a
kubeconfig from its pinned arguments; the router does not read it.

The gateway's API-key pepper and admin token are Trust Authority application
secrets, not Kubernetes objects. The kubelet, not a workload, reads the image
pull Secret (`imagePullSecret.name`).

The invariant: no object in this table can change the command a workload
runs, its arguments or environment, or where it sends data. The allowlist pins
the command, arguments, environment and exits. An object supplies only data
that the workload checks against a pin (a SHA-256 or a fixed list of
destinations), or a CA, certificate or credential.

## Request media

The gateway rejects non-text content parts (images, audio, video and files) and
non-text output modalities with HTTP `400` (`unsupported_modality`,
`unsupported_messages_content` for other unsupported Messages content blocks,
or `unsupported_responses_content` for other unsupported Responses content
blocks) across `/v1/chat/completions`, `/v1/messages` and `/v1/responses` before
requests reach the inference router or workers. As defense-in-depth, the worker
also accepts request images, audio and video only as inline data and refuses
media URLs, `file://` URLs and paths before any network or file access; Pillow
decodes only JPEG, PNG, WEBP and GIF, and FFmpeg receives only bytes that start
with an allowlisted binary container and contain no playlist or manifest marker.

## Worker listeners

A single-node worker listens off loopback only on its HTTP serving port and
the metrics port. A pair pod also serves each worker port and the supervisor
status port off loopback. The image binds the `torch.distributed` store, Gloo and
NCCL bootstrap sockets, the prefill/decode KV bootstrap server and other
internal SGLang listeners to `127.0.0.1`, and the launcher refuses
multi-node and other options that open further rendezvous, control or
publisher listeners. Decode workers contact the KV bootstrap server on
`127.0.0.1` only, whatever host a request names.

## Verification limits

- Quote signatures alone do not establish current revocation or accepted TCB
  status. Enable TEErminator's online Intel collateral policy explicitly.
- A vendor TCB status that your policy rejects must stop acceptance. Do not
  silently fall back to offline verification.
- Public discovery and `/health` do not prove model correctness, availability,
  or absence of software defects.
- Kubernetes update rights remain. A blocked interactive execution path is
  useful, but is not proof that every possible operator path is closed.
- Public source and build evidence support independent review. Customers
  select the releases, policy, and update authority that they accept.

The exact current verification procedure and dated deployment findings are in
[verification.md](verification.md).
