# Confidential Inference chart

This chart installs the gateway, router, inference workers, and optional
metrics components in a C8s Kubernetes cluster.

Set `c8s.ta.cidrs` to the Trust Authority addresses and `c8s.ta.port` to its TCP port (default 8443).
The default values form a small GPU-free simulator deployment. An operator
must supply an external values file for a real environment. The file must pin
every image by its Linux AMD64 digest. `scripts/render-allowlist.py` sets
`environment` from its `--environment` argument; an environment values file
must not set it.

```sh
helm lint helm/confidential-inference
helm template example helm/confidential-inference \
  --namespace example \
  --values /path/to/environment-values.yaml
```

A framework release publishes this chart as a package,
`ghcr.io/confidential-dot-ai/confidential-inference/charts/confidential-inference:X.Y.Z`.
The signed release manifest binds it by digest (`chart.archiveSha256`). It
has no values files: each environment keeps its own
([release/README.md](../../release/README.md)).

The gateway uses one internal HTTP service behind the C8s router. Public inference
requests and signed admin requests use that same entry path. The gateway reads
its API-key pepper (and, with `gateway.keySource: admin`, its admin client
configuration) from C8s application-secret memory. It keeps no state on disk. With
`gateway.keySource: admin` (the default), it pulls the API keys from the admin
(`gateway.admin` is its egress), is Ready only once it holds them (and, with an
inference endpoint's catalog, once it accepted one; the admin's price feed is
not waited for), and sends usage events back to the admin
(`gateway.usage.enabled`).

The gateway no longer serves `/attestation` (clients verify the front door with
TEErminator; see [client verification](../../docs/verification.md)). The chart
renders nothing from its former attestation inputs (`attestationReceipts`
except `evidenceEgressCidrs`, `runtimeConfig.releaseBundle`). It
still accepts them, because `bin/deploy` sets them for every release it
deploys; they go once production runs a release built from this chart.

The gateway also pins `CI_FRAMEWORK_RELEASE` and
`CI_FRAMEWORK_RELEASE_BUNDLE_SHA256` from `frameworkRelease`, so the live
allowlist names the framework release. Only `scripts/render-allowlist.py`
sets `frameworkRelease`.

The chart has no operator-key values. Clients pin the reviewed policy and
route digest instead.

The gateway's settings are one environment variable, `GATEWAY_RUNTIME_CONFIG`,
so the exact allowlist pins them. With `gateway.keySource: admin` the gateway
mounts only the admin signer certificate and the admin API key hashes, which
differ per deployment; with `cloud` it mounts neither.

The chart does not own public addresses, DNS, secret-manager paths, machine
names, or resource sizes. Keep those values in the operator repository.

## Confidential Cloud keys (`gateway.keySource: cloud`)

With `gateway.keySource: cloud`, Confidential Cloud keeps the keys instead
(`services/gateway/src/cloud_keys.rs`). The gateway checks each new key at
`gateway.cloud.url` and serves only keys of `gateway.cloud.allowedOrgs`, or of
every org with `gateway.cloud.allOrgs: true` (the shared endpoint: never with a
non-empty `allowedOrgs`, though the pinned settings still carry
`allowedOrgs: []`, and only with `gateway.usage.enabled`, which the chart and
the gateway require so that each org is billed for its own keys' requests), plus the monitoring keys of `gateway.cloud.monitoringKeyIds`. What
each whoami answer means (`401 invalid_api_key`, `503
key_registry_not_ready`) is in
[api/README.md](../../api/README.md#confidential-cloud-whoami), the one
reference for that contract.

### What the chart renders

- Cloud mode is selected only by `cloudKeys` in the pinned
  `GATEWAY_RUNTIME_CONFIG` (origin, allowed orgs or `allOrgs`, optional
  `deploymentId` and `staleTtlSeconds`, key defaults).
  `gateway.admin.*` is then not read, pinned or checked, and no allowlist
  input; switching back to `admin` checks it again.
- `gateway.cloud.deploymentId` (optional, never with `allOrgs`) sends
  `?deployment=<id>` to `/inference/whoami` for a dedicated deployment. A
  shared gateway (`allOrgs: true`) sends `?scope=public`.
- `gateway.cloud.staleTtlSeconds` (optional, default `600`) bounds how long a
  kept live key stays live while Cloud gives no answer (not a `429`). Set `0`
  for unbounded stale serving during a Cloud outage, or `60` to `604800`
  seconds. The gateway still honors `expiresAt` and still refreshes every
  45 to 60 seconds when Cloud is healthy.
- `gateway.cloud.monitoringKeyIds` lists the operator's monitoring keys by
  Cloud record ID (`ik-...`, up to 16). Such a key is served whatever its org,
  with the same caching, expiry, revocation and `keyDefaults`; any other key
  of the operator's org is refused. The list is in `cloudKeys`, so the
  allowlist shows it. Its traffic carries its key ID in the per-key metrics
  and logs like any key, and with usage events its requests are reported
  like any key's: every Cloud key belongs to an org, so Cloud records them
  under the monitoring key's own org, and they are not refused. A monitoring
  key is trusted by identity, not by org:
  moving it to another org does not change its access; rotating it means
  editing `monitoringKeyIds` and moving to a new gateway slot.
- `gateway.cloud.url` is a bare `https://` origin (the schema refuses a path);
  the gateway always uses `/inference/whoami` on it. `gateway.cloud.address`
  must be Cloud's routable IPv4 address: the chart refuses the example url and
  address and `0.0.0.0`. It must be a stable address that Cloud publishes for
  the API origin (one that does not change without an operator action): a
  moved address makes every new key `503` until the value is updated and the
  gateway moved to a new gateway slot (`docs/runbooks/cloud-key-source.md`,
  "Cloud's address changes").
- `hostAliases` pins the origin's host to `gateway.cloud.address`; the
  `gateway-to-router` NetworkPolicy and the allowlist allow that one /32 on
  TCP 443. There are no `GATEWAY_ADMIN_*` environment variables or admin
  volumes (`hostname: gateway` and `enableServiceLinks: false` as in admin
  mode). A verifier reads the mode from these.
- The `confidential.ai/c8s-secrets` annotation releases only the pepper, the
  catalog token when `gateway.providerFeed.pricingUrl` and
  `gateway.c8sSecrets.catalogToken` are set, and the usage reporter secret with
  usage events on: the secrets grant that C8s enforces.
- The pod reads only those secrets (the catalog token through
  `GATEWAY_CATALOG_TOKEN_FILE`). What leaves it: each new presented key of the
  inference-key form (also one Cloud then refuses or places in another org), as
  the bearer token of one whoami over TLS checked against the image's public
  roots (the address is pinned, the certificate is not), no prompt, and with
  usage events on the usage reports below, which carry each request's Cloud key
  record ID (`ik-...`). With usage on, the pod also serves the reporter's
  public key at `/usage-reporter-key` without a credential.

### Limits

- Rate limits and concurrency are enforced **per organization (`orgId`)**,
  shared across all API keys belonging to the same organization, per gateway
  replica (a monitoring key with no `orgId` falls back to its `keyId`). Each
  organization starts with `gateway.cloud.keyDefaults` (`rateLimit`,
  `concurrency`; no token budget, with or without usage events). If
  `/inference/whoami` returns optional `limits` (`rateLimit`, `concurrency`),
  each present field overrides `keyDefaults` for that organization while
  cached; omitted fields fall back to `keyDefaults`. Effective `concurrency`
  replaces `gateway.protection.perKeyConcurrency` when set.
- With `keyDefaults: {}` (the default) an organization has no request rate
  limit of its own, only `gateway.protection`: one organization from many
  addresses can use the whole shared capacity. Set at least
  `rateLimit.requestsPerMinute` for production. With `allOrgs` it is required
  (the chart and the gateway refuse it without), since every org's keys are
  served; leaving it out is an accepted risk only for a deployment of listed,
  trusted orgs. Because the rate and concurrency limits are shared per
  organization, creating multiple API keys in the same organization does not
  multiply its limit.
- A check holds the request's global and per-address permits for at most
  10 s, so a Cloud outage or a spray of new keys is bounded by
  `gateway.protection`. Each request with a key that has no kept answer makes
  one check (concurrent requests with one new key each make their own).
- Answers are kept a minute, up to 100,000; a full cache is cleared, and a
  live answer from a check that started before the clear is no answer, since
  the clear may have dropped a newer refusal of its key.
- Every new string of the inference-key form costs one whoami call. Cloud
  limits only refusals, by the gateway's address, so after a spray of unknown
  keys it answers `429`; then new keys get `503` and kept live keys are
  served only while their answer is under a minute old (an accepted risk).

### Usage reports (`gateway.usage.enabled`)

- `gateway.cloud.allOrgs` needs them: the chart and the gateway refuse
  `allOrgs` without `gateway.usage.enabled`.
- The usage events go to `/inference/usage` on `gateway.cloud.usageUrl` (a
  bare `https://` origin) as Confidential Cloud usage reports
  (`services/gateway/src/cloud_usage.rs`): key ID, model,
  `gateway.cloud.location`, times and token counts. The report format is in
  [api/product-usage.md](../../api/product-usage.md#confidential-cloud-usage-reports).
- `gateway.cloud.usageUrl`, `gateway.cloud.location` and a non-empty `gateway.usage.models`
  (every requested model; another is refused `usage_capacity`) are required.
  Each `served_model` must be the model the backend serves, as upstream names
  it (and the catalog's `backendModel` with an endpoint catalog), as with the
  admin; it and `model_revision` (required, non-empty, in both modes) are not
  sent to Cloud, and `model_revision` is not in the admin event either. Cloud
  decides which regions and models it prices: a wrong `location` or an
  unpriced model is refused for good in a `2xx` answer
  (`gateway_usage_events_rejected_total{status="200"}`), not at startup.
  `location` is one value, and every usage report names it, so one
  deployment reports one region: a gateway serving another region is a
  deployment of its own, with its own `location` and reporter.
  The chart refuses the example usage url. `hostAliases` pins the usage host to
  `gateway.cloud.address` with the API host, so the gateway keeps one exit;
  Cloud must serve the usage host there.
- The gateway signs in with a TLS client certificate of an Ed25519 key derived
  from the operator-written secret `gateway.c8sSecrets.usageReporter` (at
  least 32 bytes from a cryptographically secure random generator, such as
  `openssl rand -hex 32`; a guessable one could be found offline from the
  public key). It serves the public key at `/usage-reporter-key`; bind it only after reading
  it through an attested connection or deriving it from the secret on a trusted
  host (see the runbook). Cloud's
  seed binds the key (not the certificate) to a reporter. Until then Cloud
  answers `401` and the events wait in the usage queue.
- The queue holds 100,000 events (about 25 MiB) per pod: enough for an outage
  of 100,000 requests per replica if delivery (batches of 500, after up to
  60 s of backoff) then catches up faster than new traffic arrives, and only
  within Cloud's window: Cloud accepts a request until shortly after its hour
  ends (the hour plus its grace, 15 minutes today) and refuses it for good after
  (`closed_hour`), so bind the reporter key before a gateway that reports starts. Usage is lost when it overflows
  (`gateway_usage_events_dropped_total`), when a `2xx` answer cannot be read
  (`gateway_usage_send_failed_total{reason="unreadable_answer"}`), and when a pod stops with events still
  queued (the log line "usage events were not delivered before shutdown"; the
  pod's `gateway_usage_events_pending` goes with it). Alert on the pending
  count, on dropped events and on that log line, and on
  `gateway_usage_send_failed_total{reason}` rising (`unauthorized` for an
  unbound key).

### Live catalog (`gateway.providerFeed.pricingUrl`)

- Optional. Set it to Cloud's endpoint catalog,
  `GET /v1/inference-endpoints/{id}/catalog` on the `gateway.cloud.url` host,
  with `gateway.c8sSecrets.catalogToken`, a Cloud API key that may read that
  endpoint's deployments (the chart requires both). Each item names its
  deployment, public and backend model, state, traffic and price, and the
  gateway routes and prices by it.
- Cloud's `GET /v1/models` is a price list without deployments: the catalog
  refuses it (`missing_deployment_id`), so a gateway pointed at it never gets
  a catalog and serves no model.
- With usage events, each catalog `backendModel` must be its model's
  `served_model` in `gateway.usage.models`; one item that is not refuses the
  whole catalog (see below).
- A refused catalog, like a failed poll, leaves the last good one serving,
  with no age limit, and counts in
  `gateway_pricing_fetch_failed_total{reason}`; a gateway that never had a
  good one stays not ready (`/ready` `503` `catalog_not_ready`), so a new
  pod or gateway slot takes no traffic. Alert on that counter rising.
- Requests served from the last good catalog are billed as usual: Cloud bills
  each request at its own price for the model, not at the catalog's. A model
  with no Cloud price, one priced only by its deployment in the endpoint's
  record, is listed and served, but Cloud refuses every report of it for good,
  so it is never billed, whichever catalog serves it. Alert on
  `gateway_usage_events_rejected_total{status="200"}` above zero.
- Cloud leaves out a deployment without a usable price, with no error, so its
  catalog can be empty. An empty catalog is refused (`empty_catalog`): it
  would serve no model. So removing the endpoint's last deployment, or its
  price, leaves its model callable at the last good catalog. Removing a
  deployment while another priced one is left gives a catalog that is
  accepted, and the removed model answers `404` from the next poll, with
  requests still running on it. To take a model out of
  service on purpose, the last one included, set its deployment to
  `draining` with `trafficPercent: 0` in the endpoint's record while it still
  has its price: the catalog is accepted and the model, with its aliases, is
  neither advertised nor callable (`404 model_not_found`); the gateway stays
  ready. Or stop the router serving its backend model, which the health
  check drops within a poll. Only then remove the deployment. To stop the
  whole gateway, scale it down or remove it; an empty catalog never does.
  With usage on, every catalog item, its requested model with its backend
  model, must be a pair of `gateway.usage.models`: one unbound item makes
  the gateway refuse the whole catalog
  (`backend_model_mismatch_with_usage_binding`), so a serving gateway keeps
  its last good one and a new or replaced pod never becomes ready. Add the
  pair (a new gateway slot) before the deployment joins the endpoint's
  record, and remove it only after the deployment left. A pair the catalog
  does not list is only not advertised, so before pointing a gateway at an
  endpoint, also check that its catalog lists every model in
  `gateway.usage.models`.

### Revocation

A key revoked at Confidential Cloud is served for at most a minute, extended
up to `gateway.cloud.staleTtlSeconds` (default ten minutes, or unbounded when
`0`) only while Cloud gives no answer for a reason other than a `429` (which a
caller can cause), and never past the `expiresAt` that whoami returned. A key
whose whoami gives no `expiresAt` (or `null`) has no expiry bound at the
gateway: only those windows apply.

### Operations

`/ready` does not follow the key checks in this mode (only a live catalog never loaded makes it `503`). A Cloud outage or `429`, a wrong
`gateway.cloud.address` or `url` host, or a TLS failure shows only as requests
refused `503 key_registry_not_ready`; alert on
`gateway_rejections{reason="key_registry_not_ready"}`, which is normally zero
in this mode. A clear of the full answer cache gives a short burst of 503s in
the same counter, indistinguishable from a brief outage (an accepted risk):
give the alert a `for` duration of a few minutes. The cache is filled per
presented key string, so a sustained spray of well-formed unknown keys can
also cause clears, independent of Cloud's `429`. A key of a served org that gets `401 invalid_api_key` can mean
the pinned `cloudKeys.allowedOrgs` does not list that org, without `allOrgs` (the chart checks
only the form `org-[A-Za-z0-9_-]{1,64}`). Runbook:
[cloud key source](../../docs/runbooks/cloud-key-source.md).

## Upgrade and rollback

A change to the pod template during `helm upgrade` or `helm rollback`
rolls the affected gateway or router (`RollingUpdate`, one extra pod each). The router Deployment (`sglang-router`)
and the gateway's router Service (`router-headless`) keep their names across
releases, so the old router serves until the new one is Ready. The old
router then keeps serving for `router.endpointDrainSeconds` (35, a preStop
sleep; Kubernetes 1.30 or later) while the gateway moves to the new one, and
lets running requests finish for `router.shutdownGraceSeconds` (900, raised to at
least `gateway.protection.upstreamTimeoutSeconds`). A node
drain or scale-down still ends a request longer than both. A settings
or routes change changes the gateway's or the router's pod template, so it
rolls that pod. The gateway also pins the framework version and bundle
digest. A new release normally changes both fields and rolls the gateway
even when the image stays the same. Check the rendered environment for
stale overrides. Under C8s a rolled gateway is an outage: move it with a
gateway slot instead (below).

The inference workers use `updateStrategy: OnDelete`. One StatefulSet,
`inference-worker`, runs every worker: pods `inference-worker-0` to
`inference-worker-<replicas - 1>`. Helm updates the StatefulSet, but a worker
keeps its old pod until you delete it. Roll the workers one at a time, so
that the others keep serving:

```sh
revision=$(kubectl -n "$NS" get statefulset inference-worker -o jsonpath='{.status.updateRevision}')
for index in $(seq 0 $(( $(kubectl -n "$NS" get statefulset inference-worker -o jsonpath='{.spec.replicas}') - 1 ))); do
  pod="inference-worker-$index"
  kubectl -n "$NS" delete pod "$pod"
  # The new pod starts after the old one frees its GPUs; a large model takes
  # about 35 minutes to load and tune.
  until [ "$(kubectl -n "$NS" get pod "$pod" \
      -o jsonpath='{.metadata.labels.controller-revision-hash}')" = "$revision" ]; do sleep 10; done
  kubectl -n "$NS" wait --for=condition=Ready "pod/$pod" --timeout=60m
  # Send one chat completion through the router before the next worker.
done
```

### Gateway slots

An in-place gateway change is an outage under C8s. The gateway's allowlist
entry pins its image and its environment, settings included. A write of the
changed entry makes the C8s front door refuse the serving pod within about
10 seconds, and the new pod can start only after the node delay (90 s), when
the node also stops the old pod.

A slot gives the new version its own entry and Deployment, so both run until
the route moves. `gateway.slot: b` names the Deployment and its entry
`gateway-b` (no slot: `gateway`) and adds the pod label
`confidential.ai/gateway-slot: b`. `gateway.previousDeployment` keeps the
serving Deployment (`gateway` or `gateway-<slot>`) exactly as it runs: Helm
reads it from the cluster, so its pod template, and its entry, stay the same.
An upgrade fails when it does not run. `helm template` leaves it out, so
`scripts/render-allowlist.py` renders the new slot's entry alone; the policy
keeps naming `gateway` and `Deployment/gateway`.

To move from the serving Deployment `gateway` (or `gateway-a`) to slot `b`:

1. Render the allowlist with `gateway.slot: b` and add the entry `gateway-b`.
   Keep the serving entry. Wait for the node delay (90 s).
2. `helm upgrade` with `gateway.slot=b` and `gateway.previousDeployment=gateway`.
   Wait until `gateway-b` is Ready: with `gateway.keySource: admin` it has its
   key snapshot, and with a live catalog it has accepted one. With
   `gateway.keySource: cloud`, Ready says nothing of the key checks, so right
   after step 3 send a request with a known key of each kind, and move the
   route back if one is refused, before step 4.
3. Publish the new route digest before moving the gateway slot, then move the
   route: `c8s routes add --host <host> --path / --workload gateway-b
   --address c8s-gateway-b.<namespace>.svc.cluster.local:9443`.
   To roll back, move the route back to the serving Deployment.
4. `helm upgrade` without `gateway.previousDeployment`. Helm deletes the old
   Deployment and its pod drains (`gateway.terminationGracePeriodSeconds`).
5. Remove the old entry after the old pod is gone. Removing the entry of a
   running pod stops it.

Two entries with the same content are refused, so a slot must differ from the
serving one in image or settings. Workload overrides of `Deployment/gateway`
apply to every slot.

### Router slots

An in-place `sglang-router` change is also an outage under C8s: overwriting
the single `sglang-router` allowlist entry stops the running pod after the
node delay (90 s) before the replacement is Ready.

`router.slot: b` names the router Deployment and its allowlist entry
`sglang-router-b` (no slot: `sglang-router`) and adds the pod label
`confidential.ai/router-slot: b`. Both slots stay behind the unchanged
`sglang-router` and `router-headless` Services. `router.previousDeployment`
keeps the serving Deployment (`sglang-router` or `sglang-router-<slot>`)
exactly as it runs until the new slot is Ready:

1. Render the allowlist with `router.slot: b` and add the entry
   `sglang-router-b`. Keep the serving entry. Wait for the node delay (90 s).
2. `helm upgrade` with `router.slot=b` and
   `router.previousDeployment=sglang-router`. Wait until `sglang-router-b` is
   Ready.
3. `helm upgrade` without `router.previousDeployment`. Helm deletes the old
   Deployment; Kubernetes removes it from Service Endpoints and its pod drains
   (`router.endpointDrainSeconds` + `router.shutdownGraceSeconds`).
4. Remove the old allowlist entry after the old pod is gone.

Workload overrides of `Deployment/sglang-router` apply to every slot.

## Gateway placement

By default the gateway, the telemetry collector and the staging validation
client share one node-name pin, `scheduling.gatewayNodeName`. With
`scheduling.gatewayNodeSelector` set, the scheduler places each of the three
on any node with those labels instead, for example a managed node pool's
`cloud.confidential.ai/node-pool: gateway`, so they can move when the pool
replaces a node. Nothing needs them on one node: they reach each other
through Services, so the selector may spread them over the pool.
`gatewayNodeName` stays required by the schema and is not used then.

Every node the selector matches must be able to run the gateway: the C8s
node image and mesh. Together the matched nodes need room for
`gateway.replicas` gateway pods plus one surge pod during a roll (both
gateway Deployments during a slot change), the telemetry collector, the
staging validation client, and the PD routers when
`scheduling.pdRouterNodeSelector` puts them on the same nodes (each requests
`inference.pair.pdRouter.resources`, one surge pod per roll, and with
`pdRouterSpread` no node may take more than one more of a pool's PD routers
than another). A selector that
matches no node leaves the pods Pending; after setting it, check that
`kubectl get nodes -l <selector>` lists a node and that the pods are Ready.
The router has its own placement: `scheduling.routerNodeName` (or
`inferenceNodeName`) by name, or `scheduling.routerNodeSelector` by node
labels (see workers and the router).

## Workers and the router

All worker pods are one C8s workload: the `confidential.ai/cw` annotation
names the allowlist entry `inference.attestedWorkload` (default
`inference-worker`), and every pod claims it. The pods differ only in their
name, and the chart sets `HOSTNAME` to `inference-worker` in each, so the
entry names an exact value for every variable. C8s requires that of an
entry that declares egress. This is so for every value of
`inference.replicas`, 1 included: a scale of the StatefulSet at runtime (for
example from 1 to 2 pods) needs no new allowlist. The deployment's allowlist policy
has one item for them: `{"name": "inference-worker", "controller":
"StatefulSet/inference-worker"}`.

The scheduler places a worker that downloads its model
(`inference.model.download`): on a node with free GPUs and, when it is set,
with the labels of `scheduling.inferenceNodeSelector`. A worker that reads a
C8s model volume runs only on the nodes of `scheduling.inferenceNodeNames`
(or on `scheduling.inferenceNodeName`), because the volume is node-local;
`scheduling.inferencePoolSelector` below replaces that pin.
Every worker uses the first name of `inference.model.volumeNames`.

`inference.servedModelName` is the name the workers serve the model under
(`--served-model-name`), and `inference.model.name` when it is empty. Callers
use `inference.model.name` either way: the gateway settings then map it to
the served name, unless `runtimeConfig.modelRoutes` gives other routes.

`scheduling.inferencePoolSelector` places the prefill/decode pairs by node
labels instead, for example `cloud.confidential.ai/node-pool: gpu`: it
replaces `inferenceNodeName`, `inferenceNodeNames` and
`inferenceNodeSelector` for the pairs, so a pair can move within a managed
node pool. Use it with a model download, or with a C8s model volume that
every node of the pool holds. It places an `inference-worker` that reads a C8s
model volume in the same way. `inferenceNodeName` stays required by the
schema and is not used for the pairs then. The pair StatefulSet rolls
`OnDelete`: a running pair does not move to a newly matching node by itself.
After setting or changing the selector, delete each `inference-pair-<i>` pod
in turn and wait for it to be Ready before the next (each costs a full pair
reload); a pair that is evicted or deleted later is placed by the selector. `scheduling.routerNodeSelector` places the
cache-aware router by node labels instead of `routerNodeName`.

The cluster-level router uses `router.policy` (default `cache_aware`). `cache_aware` favors prefix reuse; `random` spreads requests randomly without affinity; `round_robin` spreads request counts, not work, without affinity; `power_of_two` favors lower inflight load without prefix affinity; `prefix_hash` assigns prefixes by hash; `manual` routes by the gateway's `X-SMG-Routing-Key`, with unkeyed requests going to a random worker. Random and round-robin routing give up conversation affinity for prefix-cache reuse. The gateway emits its own key for chat completions and Responses, not completions, and ignores caller-supplied keys (see `services/gateway/src/routing_key.rs`); policies that do not consume this header leave it unused. These six names were checked against `sgl-model-gateway/src/main.rs` at the pinned confidential-sglang source `945d1e37d3ae`; recheck the CLI choices when updating that image.

Recipes remain `cache_aware`-only: `routing.policy` records the chart default, not an enforced deployment setting. `router.policy`, `router.cacheThreshold`, `router.balanceAbsThreshold`, and `router.balanceRelThreshold` are direct chart overrides, not recipe fields. Changing them affects the cluster router, not the per-pair PD routers, which retain their launch plan's arguments.

With `cache_aware`, `router.cacheThreshold` (default `0.3`, range 0–1) is the prefix-match fraction above which cache affinity applies. Raising it requires a stronger match; unmatched requests favor lower load. `router.balanceAbsThreshold` (default `64`, integer 0–65536) and `router.balanceRelThreshold` (default `1.5`, at least 1) override affinity only when **both** `max - min > balanceAbsThreshold` and `max > min * balanceRelThreshold`, where load is inflight requests, not KV usage. Lower balance thresholds favor even load sooner but may reduce cache reuse and duplicate cached prefixes; higher thresholds preserve affinity longer but can skew traffic under shared-prefix workloads. These three thresholds tune `cache_aware`, not the other policies. Defaults preserve the existing router arguments and allowlist; changing them requires re-rendering and signing the deployment allowlist and rolling the router.

The router finds the workers with Kubernetes service discovery. It watches
the pods of its namespace with the labels
`app.kubernetes.io/component=inference-worker` and
`confidential.ai/traffic-eligible=true`. It adds each pod that is Running and
Ready (readiness is a 1-token generation, `/health_generate`) at
`<pod IP>:<inference.port>`, and removes a pod when it is deleted. Its own
health checks (`/health_generate`, 3 failures) stop traffic to a listed
worker whose scheduler does not answer, until it answers again.

A C8s mesh member cannot reach the API server through the `kubernetes`
Service: the Service address is in a cluster range, so the mesh captures the
connection. The router dials the API server's own address,
`router.discovery.apiServer.address` (default: a documentation address that
reaches no API server). That address is the router's one allowlist exit, so
the deployment's allowlist policy must declare `"egress": {"port": <port>}`
for `Deployment/sglang-router`, with `router.discovery.apiServer.port`.

An environment that sets the address at deploy time (after the release
render of the allowlist, for example when the control plane is made with the
cluster) sets `router.discovery.apiServer.cidrs` instead: a list of the IPv4
ranges the address can be in, for example `["10.48.64.0/18"]`. Each range is
`a.b.c.d/n` with `n` from 16 to 32 (C8s refuses an exit broader than /16),
with no host bits, at most 8. Each range is then one allowlist exit on the
port, in place of the exact address; the chart writes the list to the
Deployment annotation `inference.confidential.ai/egress-cidrs`, which the
allowlist generator reads. The pod still dials
`router.discovery.apiServer.address` (its `hostAliases` entry and
kubeconfig), which the deploy sets. The chart refuses an address outside
every range, except a documentation address (192.0.2.0/24, the default),
which means "not known yet". The router's node must not be in a range, and
neither must the cluster's pod and Service ranges: C8s refuses an exit to the
node's own address or into the cluster. With an empty list (the default) the
exit is the exact address. The `router-paths` NetworkPolicy names only the
port in both cases: the API server is a host identity to Cilium, and C8s
limits the address.

The router reads its service account token and the cluster CA from one
projected volume below `/mnt/c8s-data/kubernetes`, and checks the API server
certificate for `router.discovery.apiServer.serverName`
(`kubernetes.default.svc`). The pinned confidential-sglang router takes the
API server and these two files from its environment, without a kubeconfig
(confidential-sglang `confidential/router/README.md`). The engine image's
router, used when no router image is set, reads the kubeconfig
that `files/router-kubeconfig.py` writes to a private `/tmp` directory before
it starts the router. The Role `sglang-router-pods` lets it get, list and
watch pods in its namespace only.

The API server is outside the trust boundary, as DNS is: it only selects
the worker addresses. The mesh authenticates every worker connection.

## Model download

No model is in an image. A worker gets its model in one of two ways:

- The C8s model volume (the default): an encrypted volume that the Trust Authority opens for
  the pod (`inference.model.c8sVolumeSource`, the `confidential.ai/c8s-volumes`
  annotation).
- A download at each start from a model server
  (`inference.model.download.enabled`).

The plain model cache (`inference.model.cache`) is refused. From C8s v0.99.29 the
worker mounts its models disk (`/var/lib/models`) read-only, so `fetch-model`
cannot fill it.

With `inference.model.download`, the worker downloads the model at each start
to its writable `data` disk. That is the encrypted scratch disk of the
Confidential Cloud `c8s-worker` image (serial `confai-scratch`, at least 64
GiB). The guest encrypts it with a key for each boot, so it is empty after
each boot. The chart does this:

1. The pod gets a default-medium `emptyDir`, `model-download`. The kubelet
   places it under `/var/lib/kubelet`, on the scratch disk. The C8s node
   classifies the mount as encrypted storage, so an `emptyDir` allowlist rule
   admits it.
2. The container that verifies the model (`sglang`) runs `fetch-model` first. It writes to
   `/mnt/c8s-data/model-download`. It checks each file against the byte
   manifest (`inference.model.download.manifest`, from the `model-manifest`
   ConfigMap). The argv pins the SHA-256 of the manifest. That SHA-256 must be
   the `mountVerification` pin of `revisionMetadata`, or the render fails.
3. Then `wait-for-model --plain-cache` checks every file again on a read-only
   mount of the same volume, at the model path
   (`volumeDirectory/<volume name>`). The serving container keeps a writable
   mount of the same volume; the read-only mount protects against the engine's
   own writes to the model path only. Then it starts SGLang. The model path is
   the same as with the C8s model volume, so the worker argv does not change.

From C8s v0.99.29 a worker drops all outbound traffic of a pod, except to the
exits of its allowlist entry. The node gives a pod its exits only when all
its main containers run. Thus the download runs in a main container, not in
an init container. Each `inference.model.download.hosts` entry is one exit on
the model server port (443 by default; see "Plain HTTP model server"). Its
address goes into `hostAliases`, so no DNS answer can move it.
The first host is the endpoint. The other hosts are the hosts that it
redirects to. C8s accepts at most 8 exits, each a fixed address. The CDN of
Hugging Face has no fixed addresses, so use a model mirror at a fixed address.
With `https`, its TLS certificate must chain to a CA in the image. The
deployment's allowlist policy must declare `"egress": {"port": <port>}` for
each inference workload. `scripts/render-allowlist.py` refuses a pod with
`hostAliases` and no declared egress. The `inference-worker-model-download` NetworkPolicy
admits the same addresses.

Limits:

- Each start downloads the whole model. A container restart keeps the
  `emptyDir`, and `fetch-model` keeps the files that match. A new pod or a
  reboot downloads all files again. The startup probe must include the
  download time.
- `sizeLimit` (512Gi by default) must hold the model. The kubelet evicts the
  pod above it. The scratch disk must hold the model and the other node state.
- The scratch disk encryption has no integrity protection. The checks before
  the start find a changed byte. After the start, the host can change blocks
  to random data without detection. With the C8s model volume, dm-verity
  checks every read.

## Plain HTTP model server

`inference.model.download.scheme` is `https` (the default) or `http`.
`inference.model.download.port` is the port of the model server; 0 (the
default) means 443 for `https` and 80 for `http`. The port is also the port
of the `inference-worker-model-download` NetworkPolicy and of the allowlist
exits, so the allowlist policy must declare `"egress": {"port": <port>}` for
each inference workload.

Plain HTTP on an internal address is safe for the model bytes:

- `fetch-model` checks every downloaded file against the byte manifest. The
  release pins the SHA-256 of the manifest (`mountVerification`), and the
  render fails if the manifest does not match the pin.
- `wait-for-model --plain-cache` checks every file again, on a read-only
  mount, before the server starts. A changed, missing or extra byte stops the
  worker.
- The weights are public, so plain HTTP discloses nothing secret. An observer
  on the path can see which model the workers download.

TLS adds no integrity that the manifest does not give. Without TLS, a
network attacker can still stop the download (as with TLS), but cannot make
a worker serve other bytes.

## Worker image

Every worker runs the confidential-sglang engine image,
`images.confidentialSglangEngine` (`docs/confidential-sglang-images.md`), in
both modes: `inference.mode=simulator` runs its CPU simulator. The router runs
`images.confidentialSglangRouter`. The image holds no model. The values choose the model, its parsers and its source. A model is a
recipe in values only, for example:

- `tests/fixtures/deployments/production-values.yaml`: DeepSeek-V4.1 on a C8s
  model volume.
- `tests/fixtures/deployments/qwen35-staging-values.yaml`: Qwen3.5-0.8B,
  two workers with one GPU each, downloaded over plain HTTP from a model
  server, pinned by its byte manifest
  (`tests/fixtures/deployments/qwen35-0.8b-model-manifest.json`), with the
  Qwen parsers.

`inference.workerImage`, `inference.model.source` and
`inference.model.imagePath` were removed; the render fails if they are set.

## Prefill/decode pairs (`inference.layout: pair`)

A pair recipe (`recipes/README.md`) sets `inference.layout: pair` and
`inference.pair`. Each replica is then two pods:

- `inference-pair-<i>`, a pod of the StatefulSet `inference-pair` (headless
  Service `inference-pairs`). Its one container runs `sglang-pair` from the
  engine image: the model gate (fetch-model when `inference.model.download`
  is on, wait-for-model, then the Engram holder, which locks about 198 GiB of
  host memory), then the prefill workers and the decode worker of the
  recipe's launch plan, each with the cold-path warmup (together, or one
  after the other with `inference.pair.parallelStart: false`). A plan has one
  prefill (`inference.pair.prefill`) or several (`inference.pair.prefills`, in
  launch order: `dsv41-b300-4x-ced` runs two TP1 prefills on GPUs 0 and 1 and
  a TP2 decode on GPUs 2-3). A prefill writes KV into decode's GPU memory over
  NVLink. CUDA IPC needs one process namespace that sees every worker's GPUs;
  C8s gives that only inside one container. The startup, readiness and
  liveness probes read sglang-pair's status port.
  Every pair pod claims one allowlist entry (`inference.pair.attestedWorkload`).
- `pd-router-<i>`, a Deployment of one router pod (router image). It sends
  each request to one of `inference-pair-<i>`'s prefills and its decode by
  their headless-Service names, with the plan's router arguments (with
  several prefills, the plan's prefill policy picks one). Decode reaches a
  prefill's KV bootstrap server on loopback inside the pair, whatever address
  the router names. The PD routers differ in the pair they reach, so each has
  its own allowlist entry, `<inference.pair.pdRouter.attestedWorkloadPrefix>-<i>`:
  the deployment's allowlist policy lists one per replica. A PD router has no
  exit and no Kubernetes API access.

The cache-aware router (`sglang-router`) discovers the Ready PD router pods
(label `app.kubernetes.io/component=pd-router`) and routes between them; a PD
router is Ready while its pair's prefill and decode are. Only that router
talks to the Kubernetes API, at the deploy-time address of
`router.discovery.apiServer`.

The PD routers of every pool run where `scheduling.inferenceNodeSelector`
places them, which is any node when it is empty. `scheduling.pdRouterNodeSelector`
places them by other node labels instead, for example the CPU pool of the
gateway (`cloud.confidential.ai/node-pool: gateway`), so a PD router does not
share a GPU node with a pair or add a hop through a remote GPU site.
`scheduling.pdRouterSpread: true` adds a topology spread constraint: a node
takes at most one more of a pool's PD routers than any other node it may use
(cordoned and unreachable nodes do not count). It is checked only when a pod
is scheduled, so after a roll of several PD routers at once check
`kubectl get pods -l app.kubernetes.io/component=pd-router -o wide`. Both
settings change only the PD router Deployments, which roll one pod each with
`maxUnavailable: 0`. Changing these two settings changes no allowlist entry:
an entry pins the containers, their environment and mounts, not the node. A
chart release that adds them still changes the framework bundle digest, so
render and sign its allowlist as for every release. On a shared pool, size it
as "Gateway placement" says.

The environment sets `inference.replicas`, `inference.pair.resources` (the
defaults are conservative, not measured), the model source, and the router's
API server.

### Pair sets: one model on several node pools

An `inference.additionalPairPools` entry serves one model. Its `pairSets`
split it into sets that differ in where they run, for example nodes with
another guest NVIDIA driver. Each set renders what a pool renders, named after
the set: the StatefulSet `inference-pair-<set>`, the headless Service
`inference-pairs-<set>`, the PD routers `pd-router-<set>-<i>`, the
NetworkPolicies `pair-ingress-<set>` and `pd-router-paths-<set>` (and the
seed's), all labelled `confidential.ai/pair-pool: <set>`. The cache-aware
router discovers the PD routers of every set and balances the model over all
of them. The model routes, the gateway settings and the usage binding name the
model once, so adding or removing a set of a pool that already serves does not
change the router or the gateway. The first active set of a new pool (a new
model) adds its route and model name, as a new pool does.

A set takes the pool's `model`, `servedModelName` and `engineImage`, and the
pool's `pair` merged with its own `pair`. It has its own `name` and
`replicas`, and optionally its own placement and driver; else it takes the
pool's. A set that sets `poolSelector` or `nodePools` takes neither from the
pool.

- `nodePools`: Cloud node pool names. The pairs run on any node of one of them
  (node affinity `cloud.confidential.ai/node-pool In [...]`). Like
  `inferencePoolSelector`, they replace `scheduling.inferencePoolSelector`,
  `inferenceNodeName(s)` and `inferenceNodeSelector` for the pairs. Only a
  `poolSelector` of the set or pool (a nodeSelector) combines with them.
- `nvidiaDriver`: the guest driver of those nodes. The StatefulSet carries it
  as the annotation `confidential.ai/nvidia-driver`, and the allowlist
  generator takes that driver's CDI record for the set's entry. A kernel cache
  seed of the set may be keyed by it.
- `pair.attestedWorkload`: each set's pair has its own allowlist entry. A set
  without one gets `<inference.pair.attestedWorkload>-<set>`, or the pool's
  when the pool names one. The chart refuses two sets with one entry.

A pool without `pairSets` is one set with the pool's name. To split such a pool
without touching its running pairs, give its first set the pool's name and the
pool's placement: the objects of that set keep their names, labels and
selectors. The StatefulSets update `OnDelete`, so a change to a set's pod
template (a new seed, placement or entry) applies to the pairs that are
created after it.

The telemetry collector scrapes every set (`inference-pair-<set>-*` by DNS SRV
of `inference-pairs-<set>`), and the node log agent reads its pods, including
sets at 0 replicas. A new set, even at `replicas: 0`, changes the arguments
of both, and so their allowlist entries, once; scaling a set changes neither.
Declare a set at `replicas: 0` ahead of time to keep both unchanged when it is
scaled up.

### The pair on a C8s model volume

With `inference.model.download.enabled: false`, the pair reads its weights
from the C8s volume of the first `inference.model.volumeNames` entry, as a
worker does. For example, the GPU worker's `persistent` disk, opened from the
Trust Authority path `/confidential-inference/volumes/persistent`:

```yaml
inference:
  model:
    c8sVolumeSource: /confidential-inference/volumes/persistent
    volumeNames: [persistent]
    download:
      enabled: false
scheduling:
  inferenceNodeNames: [<the node that holds the disk>]
```

- The pair pod carries `confidential.ai/c8s-volumes:
  persistent=/confidential-inference/volumes/persistent` and
  `confidential.ai/c8s-volume-dir: /mnt/c8s-data/models`. C8s opens the volume
  at `/mnt/c8s-data/models/persistent` once the pod's main container runs:
  read-only erofs under dm-verity.
- The pod is pinned to `scheduling.inferenceNodeNames` (or
  `scheduling.inferenceNodeName`) unless `scheduling.inferencePoolSelector`
  is set, which replaces that pin: set it only when every node it selects
  holds the volume. `scheduling.inferenceNodeSelector` is not
  used, because the disk is on one node.
- The model gate is `wait-for-model` without `--plain-cache`: it waits for the
  dm-verity mount (`c8s-verity-<pod>-persistent`), probes that it refuses
  writes, then checks the revision metadata
  (`mountVerification.revisionMetadata`, pinned by `mountVerification`) and
  every file against it, as it does after a download. The volume holds the
  manifest's files and the revision metadata file at its root, and nothing
  else: an extra file stops the pair. No byte is downloaded.
- With `mountVerification.check: root` (default `bytes`; set in the
  deployment values, the recipe only pins the hash), the gate gets
  `--expected-verity-root=<mountVerification.verityRootHash>` (the recipe's
  `model.verityRootHash`). It requires that the mount's device is a C8s
  verity mapping whose dm UUID carries that root hash, then checks the
  revision metadata, the file list and the sizes, but does not hash every
  byte: every read is checked by dm-verity against the release-pinned root
  hash, and a changed block fails as an I/O error at load. The argv is in
  the allowlist entry, so the pin is attested. `root` with
  `inference.model.download` or without a hash does not render. It needs an
  engine image whose wait-for-model has `--expected-verity-root`. The bytes
  are then bound to the release by the root hash, not by the per-file
  SHA-256 values of the manifest: the hash must be the root hash of the
  volume built from that same manifest.
- The release allowlist (`scripts/render-allowlist.py`) gives the pair's
  entry a `data` mount rule at `/mnt/c8s-data/models/persistent` and a
  `secrets` grant for `/confidential-inference/volumes/persistent`, from the
  annotations (C8s `docs/volumes.md`, "The mount policy"). The policy item
  needs no `secretReads` for it.
- With no download and no kernel cache seed, the pair has no exit: its policy
  item declares no `egress`. With a seed, it has the seed's exits (below). `inference.pd.enabled` stays in the schema so that existing
environment values still render; only `false` is accepted.

### Kernel cache seed

A pair compiles its kernels into the plan's cache tree,
`paths.kernel_cache_dir` of the launch plan (`/tmp/dsv41/kernel-cache` for
dsv41-262k). The plan's worker env puts every compiler cache under it:
`SGLANG_CACHE_DIR` is the root, and `CUDA_CACHE_PATH` (`nv`),
`FLASHINFER_WORKSPACE_BASE` (`flashinfer`), `TORCHINDUCTOR_CACHE_DIR`
(`inductor`) and `TRITON_CACHE_DIR` (`triton`) are below it. The tree lives in
the pod's `/tmp` emptyDir, so every new pod starts cold: dsv41-262k on a 4x
B200 takes about 26 minutes to `/readyz` cold and about 9 minutes warm. The
warm tree is about 145 MB.

With `inference.pair.kernelCache.seed.enabled`, the pair fetches a warm tree
from a model server before the model gate. fetch-model reads each file at
`<repository>/resolve/<revision>/<path>` from the seed's hosts in order:
`inference.pair.kernelCache.seed.hosts`, or the `inference.model.download`
hosts when that list is empty. With the C8s model volume (no download),
`seed.hosts` is required. A seed host is a download host (`serverName`,
`address`, optional `scheme` and `port`), https on 443 unless it sets its
own. Each seed address goes into the pair's `hostAliases`, so it is one
allowlist exit on its port: the pair's policy item declares `"egress":
{"port": <port>}` (or `ports`). The NetworkPolicy
`inference-pair-kernel-cache-seed` admits the same addresses and ports. It checks every file's SHA-256 and size against the seed
manifest, whose own SHA-256 is in the pair's argv and so in its allowlist
entry. A file that does not match is not written. When the whole seed is in
place, fetch-model also removes every file under the directory that the
manifest does not list (after a container restart, what the last run compiled
beyond the seed). If no host gives the whole seed, the gate goes on with the
files it verified and the workers compile the rest, as without a seed.
Each host's fetch is bounded by `seed.timeoutSeconds` (900 by default, with
coreutils `timeout`). fetch-model has no total deadline of its own, so a
host whose packets are dropped would otherwise hold the gate for hours, up to
`startupTimeoutSeconds`. At the deadline the host counts as failed and the
next one is tried; after the last host the pair starts cold.

The seed is the whole tree. `inference.pair.kernelCache.planDirectory` is
rendered by `scripts/recipe-values.py` from the plan's `paths.kernel_cache_dir`.
With the seed on, the chart refuses to render if `planDirectory` is not the
workers' `SGLANG_CACHE_DIR`, or if one of the cache variables above points
outside it. Make the seed from the whole tree: a seed with only some of the
subdirectories (for example only `triton`) still fetches and verifies, but
the other caches start cold and the warmup takes nearly as long as without a
seed. The tree includes FlashInfer's run-time `cubins` download
(`flashinfer/.cache/flashinfer/cubins`); the seed carries it under the same
pin.

#### What the seed is trusted for

Seeded kernels are compiled outside the TEE, on a bring-up host. They are
code: Triton cubins, Inductor modules and shared objects, CUDA binaries.
Nothing measures how they were built. They are trusted only because their
exact bytes are pinned. The manifest lists every file's SHA-256 and size, and
the manifest's own SHA-256 is in the pair's argv, so in its C8s allowlist entry
(the attested workload). That is the same trust as the model weights: the
release pins the bytes, not where they came from. A verifier who accepts the
allowlist entry accepts those bytes, and so trusts whoever made the seed. The
release signature and the TEE measurements do not cover the seed; the
manifest pin does.

A host or mirror that changes a seed byte cannot make the pair run it:
fetch-model refuses the file, and the worker compiles that kernel itself. A
host that withholds the seed only makes the start cold. A seed whose manifest
names another image or plan is refused at render time by the revision check
below, not at run time.

Without the seed, the workers compile at start inside the TEE with the
compilers of the measured image; those kernels are not pinned either, but they
come from the measured code. The seed trades that for pinned bytes made
outside.

`jit_compile` keeps its meaning. In a pair it comes from the workers' Triton
compile listener (confidential-sglang `python/sglang/srt/utils/triton_load_watch.py`
and `pair_progress.compile_event`): one event per Triton compile that is not
a cache hit, forwarded by sglang-pair once that worker is ready. It is not a
scan of the cache directory against a baseline (the CompileWatcher of
confidential-sglang `confidential/helpers/wait_for_model.py` is the worker layout's; the
pair does not forward the gate's `jit_compile`). So:

- a seeded kernel is a cache hit: it is part of the pinned startup state and
  is never reported as a run-time compile, before or after `worker_ready`;
- a kernel that the seed lacks, or one recompiled over a seeded file after
  `worker_ready`, is a compile and is reported as before.

The seed's own fetch shows in the pair's events: the first
`model_fetch_started` (role `pair`) is the seed's, with its file count and
size, then its `model_fetch_complete` (files downloaded and kept) or
`model_fetch_failed`, before the model's fetch. A `model_fetch_failed` before the model's fetch is a cold start, not a
failed pair.

#### Platform, owner and lifetime

A seed is tied to one engine image, one plan and one GPU model, and to one
driver when it holds the CUDA driver cache (`nv/`). CUDA, Triton and
FlashInfer binaries are built for the bring-up host's GPU architecture. The
manifest's revision is `sha256-<engine image digest>-<plan>`, or
`sha256-<engine image digest>-<plan>-nvidia-<driver>` for a seed with `nv/`,
and the chart refuses to render a seed of another engine image, plan or
driver. The plan fixes the GPU model
(its layout's `target.gpu_models`, B200 for dsv41-262k), so make the seed on
that GPU.

The CUDA driver's own cache (`CUDA_CACHE_PATH`, `nv/`: PTX compiled to the
GPU's code by the driver) is keyed by the driver version, and the driver drops
its entries on a mismatch. A seed that holds `nv/` is therefore keyed by the
driver too: make its manifest with `--nvidia-driver <version>`, which gives the
revision `sha256-<engine image digest>-<plan>-nvidia-<version>`, and set
`nvidiaDriver` on the pair (`inference.pair.nvidiaDriver`, or a pool's or pair
set's `nvidiaDriver`) to the guest driver of its nodes. The chart renders such
a seed only for pairs of that driver, and refuses a seed with `nv/` whose
revision names no driver. A seed without `nv/` keeps the revision without the
driver and renders for any driver: its Triton and Inductor binaries load as
they were built, and only the driver's PTX cache starts cold. Make the seed on
the driver of the nodes the pairs run on, and make a new one when that driver
changes. Pair sets on different drivers (`pairSets`, below) each name their
own seed.

A new engine image starts cold: its seed is refused at render time, so turn
the seed off or make a new one in the same release change. The engineer who
pins the engine image (the release PR) makes the seed, when one of these
changes:

- the engine image digest (a confidential-sglang release record);
- the launch plan, or its target GPU;
- the node image's NVIDIA driver (a C8s pin change), for a seed that holds
  `nv/`. A seed without `nv/` keeps working; only the driver's PTX cache
  starts cold.

Retire a seed when its image or plan leaves the release; remove its files from
the mirror once no deployed release names its revision. After a deploy,
check the seed: the pair's first `model_fetch_started` has the seed's file
count, the `model_fetch_complete` after it counts them downloaded or kept, and
the pair reaches `/readyz` in about the warm time. The seed
does not change `jit_compile` after `worker_ready`, so compare that count with
a cold start of the same image: it should not grow.

To make a seed:

1. Run a pair of the release's engine image and plan to `/readyz`, outside the
   TEE (a bring-up host with the target GPU and driver), and send it the
   warmup. Copy its whole `paths.kernel_cache_dir` (`/tmp/dsv41/kernel-cache`).
2. `scripts/kernel-cache-manifest.py <copy> --repository <owner>/<name>
   --engine-image <engine image@sha256:...> --plan <plan>
   [--nvidia-driver <version>] > manifest.json`. Pass `--nvidia-driver` (the
   capture host's driver, `nvidia-smi`) when the copy holds `nv/`; the tool
   refuses such a copy without it. Or delete `nv/` from the copy for a seed
   that renders for any driver.
   It leaves out the cache's run-time state: lock files (a file named `lock`,
   `*.lock`, `locks/`), partial writes (`*.partial`, `*.tmp`, Triton's `tmp.*`
   directories), run logs (`*.log`) and pid files. They are not cache: a
   seeded `torch_extensions/<name>/lock` makes torch wait forever, and
   fetch-model deletes every file the manifest does not list. fetch-model writes
   files read-only; the seed gate then makes the cache writable, because
   FlashInfer, ninja and the compilers write into it. DeepGEMM's `.committed`
   markers and ninja's `.ninja_log` and `.ninja_deps` are kept. Regenerate and
   republish a seed whose manifest still lists a lock or a log: its revision
   does not change (with `nv/`, make it with `--nvidia-driver`, which gives
   the driver-keyed revision).
3. Serve each listed file on the seed host at
   `<repository>/resolve/<immutable_revision>/<path>`:
   `sha256-<digest>-<plan>`, or `sha256-<digest>-<plan>-nvidia-<version>`.
4. In the environment values, set `kernelCache.seed.enabled: true` and
   `kernelCache.seed.manifest` to the manifest text (on `inference.pair`, a
   pool's `pair` or a pair set's `pair`). With a driver-keyed seed, also set
   `nvidiaDriver` to `<version>` on the same pair, pool or set.

The chart does not keep the cache on the node. The pinned C8s (v0.124.3)
refuses every tenant `hostPath` (its `deny-host-namespaces` policy) and has no
StorageClass on its node image (C8s #1129 removed local-path). The node's
writable disk is dm-crypt with a per-boot key and no integrity, so the host
could also corrupt or roll back a cache kept there. A C8s mutable volume
persists but has no integrity either, and a host rollback of it goes
undetected (C8s `docs/volumes.md`). The seed's bytes are pinned instead.

### Drain one pair

Enable `replicaControl.enabled` only with the pair layout and one discovery
router. The chart adds a PodTemplate and three NetworkPolicies. It starts no
server. The operator runs [scripts/ci](../../scripts/ci) with a kubeconfig.
Even `status` creates a short-lived Job. The client has no service account
token. It uses the router's internal
[`/workers/{worker_id}/drain` API](https://github.com/confidential-dot-ai/confidential-sglang/blob/945d1e37d3ae6e851f7e4d1f8da7708653beaaeb/sgl-model-gateway/src/server.rs#L1066-L1069).
No public admin endpoint is needed.

Include the exact `replica-control` workload in the signed C8s policy. Check
the allowed model and replica list after a scale or a pool change. Before
installing over a manual control, check its Helm ownership and rollback
plan. Grant Job creation and PD router pod label changes only to trusted operators.

For example, set `CTX` and `NS` for the reviewed cluster and namespace.
Replica `0` is the primary pool's first pair. For a named pool `blue`, use
`blue-0`. Use a separate command for each decision.

```sh
scripts/ci replica status blue-0 --context "$CTX" -n "$NS"
scripts/ci replica status blue-1 --context "$CTX" -n "$NS"
```

Check that another replica of the same model can carry the load. Stop if
another operation holds `Job/replica-drain`. The control probes a peer,
asks the router to stop new requests to the selected pair, disables its
discovery label and waits for active requests to finish. Set the drain
timeout above the deployment's `router.requestTimeoutSeconds` (14460 by
default, so 15000 below). The CLI's own default of 300 seconds is below
normal production timeouts.

```sh
scripts/ci replica drain blue-0 --context "$CTX" -n "$NS" --timeout 15000
scripts/ci replica status blue-0 --context "$CTX" -n "$NS"
```

Only `drained` with zero active requests and a healthy peer permits planned
maintenance. The command never deletes a worker. Keep the PD router pod and the
discovery router stable. Keep the signed C8s allowlist entries for both
the old and the replacement worker templates through the rollback window.
Each must authorize its own image digest and process arguments. Keep the
pool's `pair-ingress` and `pd-router-paths` NetworkPolicies in place
(append `-<pool>` for an additional pool). After the worker is Ready,
or to cancel a completed drain, run

```sh
scripts/ci replica resume blue-0 --context "$CTX" -n "$NS"
scripts/ci replica status blue-0 --context "$CTX" -n "$NS"
```

The client verifies the pair before restoring traffic. Confirm `serving`,
ordinary and streaming requests, logs and metrics before any other drain.
On a timeout or incomplete drain, keep the worker up. Inspect status and
the retained Job. It preserves the worker ID and excludes another drain.
If the router or PD router identity has changed, stop and reconcile the live
registration and eligibility label. Never clear a stale Job just to retry.

Before a planned Helm upgrade or rollback, finish or resume every drain. A
rollback can remove the PodTemplate while a live PD router pod still has
`confidential.ai/traffic-eligible=false`. In that case the CLI cannot
launch its resume Job. Check that the retained Job is absent and every
PD router pod is eligible. Stop on any error.

```bash
set -euo pipefail
k=(kubectl --context "$CTX" -n "$NS")
hold=$("${k[@]}" get job replica-drain --ignore-not-found -o name)
test -z "$hold"
"${k[@]}" get pod -l app.kubernetes.io/component=pd-router -o json |
  jq -e '(.items | length) > 0 and all(.items[];
    .metadata.labels["confidential.ai/traffic-eligible"] == "true")'
```

If a replacement fails while drained, keep the hold and the healthy peer.
For this recovery only, use a reviewed forward Helm upgrade that restores
just the previous approved worker template. Verify the diff first. Keep
the `OnDelete` strategy, both worker allowlist entries, the replica control
template and its allowlist entry, all NetworkPolicies, the gateway,
the PD routers and the discovery router unchanged. Never roll back to a
revision that removes the control. Replace only the failed pod after
checking its UID. Once it is Ready, use `resume` to test it and restore
traffic. Confirm `serving` and repeat the check above.

If the check fails, keep the current control and its signed policy.
Read the saved target, pod UIDs and router process ID. Compare them with
the live pods. These commands do not change discovery.

```bash
"${k[@]}" get job replica-drain -o json |
  jq -er '.spec.template.metadata.annotations["confidential.ai/replica-request"] |
          fromjson | {replica,worker,pd_uid,router_uid,router_start}'
"${k[@]}" get pods -l 'app.kubernetes.io/component in (pd-router,sglang-router)' -o json |
  jq '.items[] | {name:.metadata.name,uid:.metadata.uid,
      eligible:.metadata.labels["confidential.ai/traffic-eligible"],
      processes:[.status.containerStatuses[] | {name,containerID,ready}]}'
```

With matching identities, use `status` and then `resume` as shown above.
If the template was removed, restore the reviewed control and policy
before using those commands. If identities differ, the old registration
cannot establish the state of a new process. Verify the current router
registry and the target's readiness under the incident procedure before
any manual change. Do not delete the hold or force eligibility to make
the preflight pass.

## C8s front door load balancer

`c8s.frontDoorLoadBalancer.enabled` renders a Service of type LoadBalancer,
`<release>-front-door`, in `c8s.frontDoorNamespace`. It selects the front
door pod by `app.kubernetes.io/name: <c8s.frontDoorPodLabelName>` and
`app.kubernetes.io/instance: c8s`, and forwards TCP 443 to the router's TLS
listener 8443 and TCP 80 to its ACME listener 8080, which serves only the
HTTP challenge and no inference. The Service publishes the router pod while
it is not ready (`publishNotReadyAddresses`): a router with public hostnames
is ready only once it holds their ACME certificate, which it gets over port
80 of this Service, so without it the challenge never reaches the router.
This was checked live with `externalTrafficPolicy: Cluster`. It assumes one
router pod: with more than one matching pod, a not-ready copy would also get
port 443 traffic, a trade-off the chart accepts to keep the ACME listener
reachable. On a managed cluster it stands in for the
outer public Service of `docs/network-ports.yaml` (`managedPublicEntry`), with
the router pod, not a guest host port, as its target: it forwards TCP unchanged
and TLS still ends in the attested router. Use it where C8s runs the router
with only a ClusterIP Service, as on a managed cluster (C8s v0.143.0, the
pinned release: namespace `c8s-router`, name `router`), with
`c8s.frontDoorNamespace` and `c8s.frontDoorPodLabelName` set for that pin
(the chart's defaults are for older pins). C8s creates that namespace; the
chart does not.
Leave it off where the cluster already exposes the front door. The cluster's
cloud controller assigns the address; DNS is outside the chart. After the
install, the Service must have endpoints:
`kubectl -n <namespace> get endpoints <release>-front-door`. That shows only
that the selector still matches the router pod: with
`publishNotReadyAddresses` the pod is an endpoint before it is ready. The
front door works once the router pod is Ready
(`kubectl -n <namespace> get pods -l app.kubernetes.io/instance=c8s`), which
means it holds its certificate, and a TLS handshake to the assigned address
with the deployment's hostname succeeds. The three
selector constants (namespace, name label, `instance: c8s`) and the ports
change together with the C8s pin; for a new pin, compare them with the
router's own Service (`kubectl -n <namespace> get service -o wide`).

The load balancer rewrites no headers and applies none of the router's
limits, but a cloud TCP load balancer closes a connection that carries no
bytes for its idle timeout (often a few minutes). A non-streaming request
sends nothing until its answer is ready, so the idle timeout must exceed
`gateway.protection.nonStreamTimeoutSeconds` (3500 s by default) for long
non-streaming requests. Streams send a keep-alive every 15 s while they wait
for headers (`streamHeaderWaitSeconds` above 0) and for tokens. Set the
provider's idle timeout with `c8s.frontDoorLoadBalancer.annotations` (string
values, for example `"3600"`). Where the provider caps it lower, the chart
requires `nonStreamTimeoutSeconds` to be at least `firstTokenTimeoutSeconds`,
so lower both under the cap (a shorter wait for a queued request's first
token), or accept that long requests must stream. The router still
ends TLS, applies the outer forwarder limits and writes `X-Forwarded-For` and
`X-Real-IP` from the address it observes (`docs/network-ports.yaml`,
`publicProtection`). `c8s.frontDoorLoadBalancer.externalTrafficPolicy` sets
the Service's policy. With `Cluster` (the default) a node may source-NAT the
connection: the router then sees a node's address, so its per-address limits
(32 connections, 10 new connections a second) and the gateway's become one
budget for all clients behind that node, and logs record the node. `Local`
keeps the client's address; the cloud load balancer then sends traffic only
to the node that runs the router pod. Check it once per cluster: send a
request from a known address and check that the router sees that address,
not a node's (for example in the router's access log). End to end, verify the assigned address with the deployment's
hostname as a client does ([client verification](../../docs/verification.md)).
With the load balancer on, the cloud's load balancer is the public edge.

## Gateway admission

The gateway admits at most `gateway.protection.inferenceConcurrency`
inference requests, holds up to `gateway.protection.inferenceQueue` more for
`queueTimeoutSeconds`, and answers the rest with 429 `inference_capacity` at
once. The chart default is 48 with no queue.
`perKeyConcurrency` (128 by default) still bounds one API key. A key row of
the admin snapshot may set its own `concurrency` in its place
(`api/README.md`).

## Provider models feed

With `gateway.providerFeed.models` set, the gateway publishes those models,
their limits and their prices on `GET /v1/provider/models` as V2 model
documents, to anyone and without an API key, like `/v1/models`. Without
models the route answers 404. `isReady` is the operator's statement in the
values, not a live readiness check: publish a model with `isReady: false`
until its workers are rolled out and serve traffic. The values comment of
`gateway.providerFeed` lists the fields.

## Long requests

For 1M-token requests, size the gateway, the router and the workers from the
GPU capacity with [docs/long-context-sizing.md](../../docs/long-context-sizing.md):

- `gateway.protection.bodyMemoryBytes` bounds the memory of all request
  bodies together (`docs/request-body-limit.md`).
- `gateway.protection.firstTokenTimeoutSeconds` (default 1800) is the wait
  from the router's response headers to the first chunk of a stream: the
  worker's queue and the prefill. It must be below
  `c8s.frontDoorIdleTimeoutSeconds` (3600, the C8s front door's limit for a
  request with no data); the chart refuses a value at or above it. A
  non-streaming response is bounded by `nonStreamTimeoutSeconds` (default
  3500, also below the front door's limit; the gateway answers 504
  `upstream_timeout`), not by this value. A stream gets an SSE comment
  (`: keep-alive`) after each `streamKeepAliveSeconds` (default 15) of
  silence, and a stream that fails ends with an error event. When the
  router's response headers do not come within `streamHeaderWaitSeconds`
  (default 5, 0 = off), the gateway answers 200 itself and sends keep-alives
  until they do; a refusal after that is the API's error event, not an HTTP
  status, and is not billed. With 0, no byte can reach the client before the
  router's headers, and the router's queue counts against
  `c8s.frontDoorIdleTimeoutSeconds` and `upstreamTimeoutSeconds`.
  `c8s.frontDoorIdleTimeoutSeconds` must equal the deployed C8s front door's
  limit: raise both in the same release.
  The default was 3600. A
  deployment that queues long prompts (context near 1M tokens, or many more
  requests than run at once) must set it from section 6 of
  `docs/long-context-sizing.md` before it upgrades, or its streams end after
  30 minutes without a first chunk.
  `upstreamTimeoutSeconds` (default 14400) is the whole request.
- `router.requestTimeoutSeconds` (default 14460) must be at least
  `upstreamTimeoutSeconds`.
- `router.maxConcurrentRequests` (default 0, off) must be at least
  `inference.replicas` x the worker's `--max-running-requests`.
- `inference.contextLength` and `inference.maxRunningRequests` (default 0:
  the model's own value) set the worker flags.

A request whose `model` the deployment does not serve gets 404
`model_not_found` (before: 401 `model_not_authorized`). The served models are
the same for every API key.

The gateway sets a per-API-key cache salt on every inference request. The
worker keys its prefix cache by the salt, so a request can only hit the cache
of the same key's earlier requests. Responses therefore report cache hits:
`usage.prompt_tokens_details.cached_tokens` (Chat Completions and
Completions), `usage.input_tokens_details.cached_tokens` (Responses) and
`usage.cache_read_input_tokens` (Messages, where `input_tokens` leaves the
cache reads out). A worker reports them with `--enable-cache-report`; the
chart sets it on the aggregated worker, and a pair's launch plan must set it.

The gateway derives its own `X-SMG-Routing-Key` when it can identify a
conversation and ignores the caller's routing header. When `router.policy` is
`cache_aware` (the default), the aggregated router picks a worker by prefix
match and load.
