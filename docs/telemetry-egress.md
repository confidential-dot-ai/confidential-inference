# Telemetry egress

This document lists all the telemetry that leaves a Confidential Inference
cluster. For each destination, it gives each field, the reason for the field,
and the retention if we know it.

Terms:

- **OTLP**: OpenTelemetry Protocol. The protocol that sends logs, metrics
  and spans to the collector.
- **Collector**: the stock OpenTelemetry Collector pod `telemetry-collector`.
  It is the only pod of the chart with an exit for telemetry. Its full
  configuration is one argument, and the allowlist pins that argument.
- **Node log agent**: the DaemonSet `node-log-agent`, one pod on each node,
  of the same pinned collector image. It reads the container output that the
  kubelet writes under `/var/log/pods` (a read-only host mount) and sends
  only reviewed records to the collector over the C8s mesh. It has no exit,
  no secret, and no Kubernetes API access. Its configuration is one argument
  too. With `telemetry.nodeAgent.kernelLog` it also reads, through a second
  read-only host mount, `/var/log/c8s-kernel/kernel.log`: the guest kernel's
  warnings and NVIDIA driver lines (NVRM, Xid, NVLink) that the C8s worker
  image's `kernel-log-export.service` selects. They leave as the
  `node-kernel` text source, with no namespace, pod or container.
- **Log policy**: `helm/confidential-inference/templates/_log-policy.tpl`.
  The list of the records and fields that may leave, for each source. The
  agent and the collector both apply it.
- **Relay**: the host `telemetry.relay.serverName`, at the fixed address
  `telemetry.relay.address`. The collector sends all telemetry to this host
  over TLS (Transport Layer Security), except metrics when
  `telemetry.metrics.ingest` is set: those go to that endpoint (section 3.1).
- **Pseudonym**: a keyed hash (HMAC-SHA256, Hash-based Message
  Authentication Code with SHA-256) of an identifier. Only a holder of the key
  can link the pseudonym to the identifier from the pseudonym alone; usage
  events sent to the admin service carry the raw `key_id` for billing (§3.3).
- **GDPR**: the EU General Data Protection Regulation.

## Discovery and identity

Each configured pair pool supplies its own worker, GPU and log sources.
The collector reads the named ports of the headless Services through DNS
SRV records. It accepts only the expected pod name, service, namespace
and port. The discovery job stays fixed as replicas change. The pod name
is the `replica` label. The exported `job` keeps its per-replica name.
A series continues only if its full label set stays the same. Adding
`model_name` to a GPU gauge or `up` creates a new series if the label
was absent. During overlap use the most recent sample per target.

The chart sets `model_name` from the configured served model on worker
and GPU targets. The collector template includes it in `labelkeep`
and `keep_keys` even when the deployment overrides the label lists.
The GPU hardware label stays `modelName`.
A pool with zero replicas has no active targets. Removing a pool removes
its discovery rules. A new model or port needs a new signed render.

The collector adds these labels and log fields. Empty identity overrides
inherit the chart's `environment` and `deployment`, respectively.

| Value | Metric label | Log resource attribute | Log body field |
| --- | --- | --- | --- |
| `telemetry.identity.environment` | `environment` | `deployment.environment` | `environment` |
| `telemetry.identity.deploymentName` | `deployment_name` | `k8s.cluster.name` | `deployment` |
| `telemetry.deployment` | `cluster` | `service.namespace` | None |

Keep both identities stable during an upgrade. Override
`telemetry.identity.environment` only to preserve the intended telemetry
identity when the chart environment differs. The relay dashboards,
recording rules and alerts can group by `environment` alone. Scope:

- A deployment that replaces another after the old one stops keeps the
  old identity, so history and selectors continue.
- Deployments that run at the same time against the same relay rules need
  distinct `environment` values. Reusing one combines their series. For
  example, a candidate next to production uses `candidate` while both run.
  When it takes over, either keep `candidate` and update the selectors, or
  move it to `production` after the old deployment stops (that splits the
  candidate's history at the switch).

Select one deployment with `deployment_name`. For direct ingest, the
certificate also binds that name. Workload settings stay unchanged.
The gateway's `DEPLOYMENT_ENVIRONMENT` and emitted `env` label use
`gateway.deploymentEnvironment`, or the chart environment when it is empty. Changing the collector identity changes its
arguments. Render and sign the new C8s allowlist before rollout. Keep
the generated arguments intact.

## 1. Rules

1. No request body, response body, path parameters, or query leaves the cluster
   (subject to the remaining gaps in section 8). This includes prompts,
   completions, tool arguments, error texts that quote a request, and panic
   messages.
2. No client address leaves the cluster (subject to the pattern-based scrubbing
   limits and remaining gaps in section 8). This includes the TCP (Transmission
   Control Protocol) peer address, `X-Forwarded-For`, `X-Real-IP`, and
   `Forwarded`.
3. No HTTP header leaves the cluster (subject to section 8). This includes
   `Authorization`, the caller `x-request-id`, and `User-Agent`. The one
   exception: with `gateway.keySource: cloud`, the caller's API key goes to
   Confidential Cloud as the bearer of the key check (section 3.4).
4. Gateway audit log records and Prometheus metrics name an API key only by its
   pseudonym (`kp_...`). Usage events sent to the admin service carry the raw
   `key_id` for billing (section 3.3), and Confidential Cloud usage reports
   carry the Cloud key record ID (`ik-...`) for billing (section 3.4).
5. No log record, metric label, trace attribute, or usage event holds a
   request's path parameters, query, header value, or body; a `c8s` message
   leaves only if it is on the reviewed list (`c8sMessages`).

Under GDPR, a key record ID, a pseudonym, a timestamp, and an IP address are
personal data, also without content. Thus each field below has a reason.

## 2. How the rules are enforced

Each container writes JSON events to its standard output. The node log
agent keeps only the records of the log policy and drops the rest. The
collector is a second gate. It does not trust the agents or the senders,
except for the forged records of section 8.

The SGLang workers and the SGLang router do not write their own output.
Each runs under a supervisor that keeps the output in memory, never on
stdout or disk, and writes only fixed events (`wait-for-model` in
confidential-sglang `confidential/helpers/wait_for_model.py`, the router
launcher in confidential-sglang `confidential/router/private_router.py`).
`tests/images/engine-contract` checks the pinned engine's `wait-for-model`
output against the worker log policy.

| Layer | Control | Source |
|---|---|---|
| Gateway | Writes one JSON object per line to stdout. Each log message is fixed text. A test fails when a message is not on the log policy list. | `services/gateway/src/log_privacy.rs`, `services/gateway/tests/log_privacy.rs` |
| Gateway | `RUST_LOG` cannot open the debug output of the HTTP libraries (hyper, h2, axum, tower, reqwest, rustls). These libraries log only at `warn` and `error`. | `log_privacy::log_filter`, `main.rs` |
| Gateway | The panic hook logs the code location. It does not log the panic message. | `log_privacy::install_panic_hook` |
| Gateway | The gateway does not read, log, or forward the body of a non-success upstream answer. The caller gets the status code and a fixed error body. | `lib.rs`, `upstream_error` |
| Gateway | An invalid request gets a fixed error code. The error does not quote the request. | `lib.rs`, `client_error` |
| Gateway | Audit records and Prometheus metrics hold a key pseudonym (`kp_...`), not the raw key record ID. | `TracingAuditSink`, `GatewayMetrics`, `KeyPseudonyms` |
| Gateway | The client address is used in memory for rate limits only. No log, metric, or event holds it. | `protection.rs` |
| Maintenance gateway | The same HTTP library filter and panic hook. It sends no telemetry. | `services/maintenance-gateway/src/main.rs` |
| Worker | `wait-for-model` keeps SGLang's output in memory and writes only `worker_ready`, `request_failed`, `gpu_oom`, `cuda_error`, `nccl_error`, `worker_error`, `worker_exit` and `jit_compile`, and before the server starts its model gate's `model_verified` and `model_prefetched`. A traceback becomes the exception type and one SGLang code location; the message is dropped. An unknown error is `unclassified`. | confidential-sglang `confidential/helpers/wait_for_model.py`, `confidential/tests/helpers/test_server_output.py`; `tests/images/engine-contract` |
| Router | The launcher keeps the router's output in memory and writes only the reviewed events. | confidential-sglang `confidential/router/private_router.py`, `confidential/tests/router/test_private_router.py` |
| Node log agent | Reads `/var/log/pods` read-only, and with `kernelLog` also `/var/log/c8s-kernel/kernel.log` read-only (one JSON object per line: `time`, `priority`, `msg`). Takes namespace, pod and container from the file path. Anchors the slog text parser to `^time=\S+ level=[A-Z]+ msg=`. Keeps a record only when the log policy lists its source and event (for `c8s`, its level and a message on `c8sMessages`; for `telemetry-collector` and `node-log-agent`, its level and message). Keeps only the listed fields and drops the others, checking each listed field against its pattern (including the c8s `backend`, `error_class` and `status`); collector and agent `msg` values are bounded by the next row (pattern-based token, header and address replacement and the 256-character cut). A statement that fails is skipped without a log line (`error_mode: silent`); a record leaves only with a listed event or message. | `templates/node-log-agent.yaml`, `transform/classify` |
| Node log agent | In a `node-kernel` message, first writes a PCI address (`PCI:<domain>:<bus>:<dev>` or `<domain>:<bus>:<dev>.<fn>`) with dashes so the address replacement keeps it. In a message of a text source, applies pattern-based replacement for Bearer tokens, `Authorization`, `User-Agent` and `X-Api-Key` values, and IPv4 and IPv6 addresses (including compressed forms such as `::1`, `::ffff:...` and `2001:db8::`), and cuts it to 256 characters. | `transform/classify` |
| Node log agent | Counts every record it reads, kept or dropped, by source: `node_log_agent.records{source, kept}`. With `kernelLog`, also counts the kept kernel lines of a GPU fault (an Xid or SXid, or a GPU that fell off the bus): `node_log_agent.kernel_gpu_faults`. | `count` connector |
| Collector | Takes logs and agent metrics only on the OTLP/HTTP port, and traces only on the OTLP/gRPC port, which it opens only with `telemetry.traces.enabled`. A sender on the trace port reaches no log or metric pipeline. | receivers `otlp/agents` and `otlp/traces` |
| Collector | Removes all log attributes, scope attributes, and resource attributes except `service.name` and the pod identity. A `service.name` that is no log source becomes `unlisted`. A namespace that the agents read no source from is removed, and so is a pod or container that is no Kubernetes name. | `transform/logs` |
| Collector | Clears every field of a record outside its time and body: severity, trace and span IDs, flags, event name, scope name and version, and schema URLs. | `transform/logs` |
| Collector | Replaces a body that is not a JSON object of a listed source with a listed event (for `c8s`, a message on `c8sMessages`; for `telemetry-collector` and `node-log-agent`, a `msg` up to 256 characters), removes the fields that the log policy does not list for that source, and removes a listed field that fails its pattern. A statement that fails is skipped without a log line (`error_mode: silent`); a record leaves only with a listed event or message. | `transform/logs` |
| Collector | Removes a `level` that is no level code and a `node` that is no Kubernetes name. Sets `service` in every body from `service.name`, and `namespace`, `pod` and `container` from the checked `k8s.namespace.name`, `k8s.pod.name` and `k8s.container.name`. A `node` stays the name that the sender wrote. Adds `environment`, `deployment` and `framework_release`. | `transform/logs` |
| Collector | Applies pattern-based replacement for Bearer tokens, `Authorization`, `User-Agent` and `X-Api-Key` header values, and IPv4 and IPv6 addresses (including `::1`, `::ffff:...` and `2001:db8::`) in all log bodies. | `transform/logs` |
| Collector | Cuts log record times (`log.time` and `log.observed_time`) to whole seconds. Router `timestamp` and pair `*_ns` fields keep their precision. | `transform/logs` |
| Collector | Keeps only the listed metric labels (Prometheus `labelkeep` and `keep_keys`; router `path` and `endpoint` leave only for the fixed inference and health routes that `metric_relabel_configs` keeps, section 3.1). | `telemetry.commonLabels` and `telemetry.labels` in `values.yaml`, plus the fixed discovery label `model_name` in `templates/telemetry-collector.yaml` |
| Collector | Sends spans only as span metrics. Span attributes are cut to `telemetry.spanAttributes` and span event attributes are removed; span metrics carry no span attribute (`dimensions: []`). | `transform/traces` |
| Tests | Run the real agent and collector with the rendered configuration on log files with a canary marker, a client address, a user agent and a Bearer token, and check the output. | `tests/telemetry/test_node_log_agent.py`, `tests/telemetry/test_collector.py`, `tests/helm/test_render.py` |

## 3. Destinations

The collector has two exporters and no others (it is the only workload with a
telemetry exit). The gateway also has exits to the admin service (key
snapshots and usage events), or with `gateway.keySource: cloud` to
Confidential Cloud (3.4); to the live catalog endpoint when
`gateway.providerFeed.pricingUrl` is set (Confidential Cloud's catalog, 3.4,
when `gateway.c8sSecrets.catalogToken` is also set, with either key source); to
`attestationReceipts.evidenceEgressCidrs` on TCP 443 when configured; and to
the C8s front door on TCP 443. The maintenance gateway has no application
exit; like every pod it reaches DNS and the Trust Authority.

### 3.1 Metrics to the relay (Prometheus remote write)

- **Sender**: the collector, `prometheusremotewrite` exporter.
- **Destination** (without `telemetry.metrics.ingest`): `https://<relay>/prometheus/dataCollectionRules/<DCR>/streams/Microsoft-PrometheusMetrics/api/v1/write`.
  DCR is the Azure Monitor Data Collection Rule. The relay passes the samples
  to Azure Monitor managed Prometheus.
- **Authentication** (without `telemetry.metrics.ingest`): Microsoft Entra
  OAuth 2.0 client credentials, through the relay.
- **With `telemetry.metrics.ingest`**: the destination is instead
  `https://<telemetry.metrics.ingest.serverName>/api/v1/write`, a Prometheus
  remote-write endpoint at its own fixed address (a second exit) on port 443
  (there is no port setting) that authenticates the collector by client
  certificate (Secret keys `ingest-tls.crt`, `ingest-tls.key`, TLS 1.3). Its
  host name must differ from the relay's. Logs still go to the relay.
  Both modes use the same label lists and fixed discovery label
  described in the table below. The receiver must accept at least
  the series the acceptance checks read (`gateway_requests`,
  `node_log_agent_records` and `otelcol_process_memory_rss`;
  docs/plans/logging-acceptance.md and this section); it may drop only
  names that no check reads. On each series it keeps it keeps every label
  of the table below, since the dashboards, per-key views and deploy
  checks read them;
  its store, retention and per-key views are the receiver's,
  not those of the relay rows of section 5. The collector's
  argument differs only in the exporter's endpoint and `tls` block and the
  absence of `oauth2client`; the external labels are the same. The
  receiver's store replaces the workspace: no series reach the workspace,
  so its recording rules, alerts, dashboards and per-key views see nothing.
  The deployment's operator points those at the receiver's store; this
  repository ships none for it (a non-goal). The recording rules of
  `docs/observability-metrics.yaml` are for the relay path and group by
  `environment`; at the receiver, every recording rule, alert and deploy
  check groups or selects by `deployment_name`, never by `environment` or
  `cluster` alone. Separately, the receiver's
  operator owns the accepted names, which are part of the deploy contract:
  a release that adds a name needs the receiver to accept it first, and the
  deployment's own checks confirm the series arrive.
  The deploy contract also binds identity: each deployment has its own
  client certificate, which the receiver's operator issues under its CA
  with the deployment name (the chart value `deployment`) as the subject
  CN, and the receiver accepts from a certificate only series whose
  `deployment_name` (unique per deployment, unlike `cluster`) is that CN. Ingest mode thus
  needs `deployment` (the render fails without it). The receiver does not
  bind `environment` or `cluster`: in ingest mode, dashboards, recording
  rules, alerts and the acceptance checks select a deployment by
  `deployment_name`, and `environment` and `cluster` are informational.
  Metrics go to exactly one destination per render; dual delivery or a
  runtime fallback to the relay is a non-goal, and going back is a new
  render. The deployment's operator requests the client certificate from the
  receiver's operator and installs and rotates it in the same Secret as
  `loki-password`. Both keys must be in the Secret before
  the render is applied: the collector reads them at start, and a missing or
  malformed key stops the collector from starting, so logs stop too (the
  start error is on the collector's stderr). The collector does not reload
  the files, so after a rotation restart it
  (`kubectl rollout restart deployment/telemetry-collector`). The endpoint's
  server certificate must
  match `serverName`, and a new endpoint address needs a new render, since
  the address is the exit. A deploy in ingest mode is accepted when the
  collector's `otelcol_exporter_sent_metric_points` for
  `prometheusremotewrite` rises, `otelcol_exporter_send_failed_metric_points`
  does not, and the deployment's `gateway_requests` series at the receiver,
  selected by `deployment_name`, carry the labels of the table below. Read
  the two `otelcol_exporter_*` counters on the collector pod itself, at its
  loopback metrics endpoint (`127.0.0.1:<telemetry.metricsPort>/metrics`,
  through `kubectl port-forward`), not at the receiver: when sends fail,
  they never reach it. When sends fail, the collector's export warnings tell a refused
  client certificate (TLS alert), a server name mismatch and an unreachable
  address apart. Read those causes on the collector pod's stderr
  (`kubectl logs`): the node log agent keeps only the level and message of
  collector records, so Loki shows the warning without its cause. The
  receiver's operator owns its accepted names: it accepts a new name before
  the framework release that sends it ships (section 7). The
  collector checks the endpoint's server certificate against the image's
  system roots, as for the relay.

| Field | Example | Reason |
|---|---|---|
| Metric name | `gateway_requests` | The metric contract (`docs/observability-metrics.yaml`). |
| Value and sample time | `3`, scrape time | Counts and latencies for operations and alerts. |
| `environment`, `cluster` | `production` | Collector environment and cluster. In ingest mode use `deployment_name` for selection. |
| `env` | `candidate` | Workload environment. This can differ from the collector environment. |
| `deployment_name` | `staging-0123456789ab` | The telemetry deployment name selects one deployment when two share `telemetry.deployment`. |
| `job`, `component`, `replica` | `gateway` | Select the workload. |
| `instance` | `10.52.1.7:9090` | The address of the scraped pod in the cluster. It is a server address, not a client address. It tells two replicas apart. |
| `model` | `deepseek-ai/...` | Usage and latency for each model. |
| `model_name` | `deepseek-ai/...` | The configured served model groups worker and GPU metrics by model. The collector sets it on the target before scraping. It also labels `up`. It comes from the signed configuration, independently of request fields. |
| `key_id` | `kp_0123...` | The keyed pseudonym of the API key record (`kp_` + the first 96 bits / 24 hex digits of `HMAC-SHA256(HMAC-SHA256(pepper, "confidential.ai/gateway-log-key-pseudonym/v1"), key_id)`, matching `key_ref` in audit logs). The raw key record ID does not leave in metrics. Only a holder of the API key pepper can link the pseudonym back to a key record; dashboards and admin queries filtering by `key_id` must compute this pseudonym rather than matching raw key record IDs. |
| `status`, `reason`, `type`, `cache_status`, `event`, `router`, `le`, `quantile`, `api` | `200`, `stop` | Fixed values from the gateway code. `api` is the `Api::metric_label` enum (`completions`, `chat_completions`, `responses`, `messages`); `reason` is a fixed enum (`gateway_stopping`, `upstream_error`, `interrupted`, `upstream_failed`, `timeout`, `upstream_unreachable`, `upstream_refused`, `key_revoked`). |
| Metric name | `gateway_stream_errors` | 200 responses that failed after the gateway sent its 200 — a pre-relay refusal, or a mid-stream or body-rewrite error — labelled `api` and `reason` (above). The same request is also counted in `gateway_requests` with its 200 status, so do not sum the two. It is a raw counter queried directly by the alert (`confidential-inference-internal#1147`); it has no recording rule, so it is not in `docs/observability-metrics.yaml`. |
| Metric name | `gateway_usage_model_mismatch_total` | Requests whose upstream response named a model other than the approved served model of the usage configuration. Their usage events carry no token counts (`api/product-usage.md`). Labels: `env` only. It is a raw counter for an alert: any increase means the router serves an unapproved model. It has no recording rule, so it is not in `docs/observability-metrics.yaml`. |
| Metric name | `gateway_streams_read_after_close` | A gauge: the streams the gateway reads on now after their client closed them (`api/product-usage.md`, "Cancelled streams"). Each read leaves it when it ends, for any of the reasons listed there. Labels: `env` only. It has no recording rule, so it is not in `docs/observability-metrics.yaml`. |
| Router, worker, GPU, collector, and kube-state-metrics labels | `tp_rank`, `gpu` | The lists in `telemetry.commonLabels` and `telemetry.labels` plus the fixed `model_name` described above. They name code paths, ranks, GPUs, workers in the cluster, and Kubernetes objects. On router scrapes, `path` and `endpoint` are restricted by `metric_relabel_configs` to fixed inference and health routes before `labelkeep` so arbitrary request targets never leave while distinct fixed routes do not collide. They hold no client address and no request data. |
| Span metrics | `traces.span.metrics.duration` | SGLang latency histograms. Labels: `service.name`, span name, span kind, and status code. |

### 3.2 Logs to the relay (OTLP/HTTP)

- **Sender**: the collector, `otlphttp/loki` exporter.
- **Destination**: `https://<relay>/otlp/v1/logs`. The relay passes the logs
  to Loki.
- **Authentication**: HTTP basic authentication, user `telemetry.logs.username`.
- **Log sources in the cluster**: every container writes to its stdout. The
  node log agent on each node reads them and keeps the records of these
  sources (`service.name`): `gateway`, `sglang-router` (the cache-aware router
  and every PD router), `inference-worker` and `inference-pair` (the pairs of
  every pool). It selects the records by pod name: `inference-pair-<i>` and
  `pd-router-<i>`, and for each configured additional pool
  `inference-pair-<pool>-<i>` and `pd-router-<pool>-<i>`. The agent matches
  only configured pool names and router prefixes. Query one replica or pool by
  `k8s.pod.name`, not by source. It also reads `c8s` (the
  containers C8s injects into a pod, and the pods in `c8s-router` and
  `c8s-system`), `telemetry-collector` and `node-log-agent`. It drops the
  records of every other container (for example kube-system pods) and counts
  them.

The CPU simulator without a model mount uses the image's existing private
output supervisor. It reports `worker_ready` after the local health endpoint
returns 200. Its fixture files ship in the engine image, so `model_revision`
is the image's source revision. A simulator with a mounted model keeps the
model verification path. The same worker event and field rules apply to both.

Labels of each stream (Loki index labels):

| Label | Example | Reason |
|---|---|---|
| `service.name` | `inference-worker` | The source. |
| `deployment.environment` | `production` | The environment. |
| `k8s.cluster.name` | `production-fedcba987654` | The telemetry deployment name. |
| `service.namespace` | `production` | `telemetry.deployment`, the `cluster` label of the metrics. |
| `k8s.namespace.name`, `k8s.pod.name`, `k8s.container.name` | `inference-worker-0` | The container. From the log file path. |

Fields of each record:

| Field | Example | Reason |
|---|---|---|
| Time and observed time | `2026-11-13T10:00:01Z` | Order the events of an incident. Cut to whole seconds. |
| Body | see below | The event, a JSON object. |

Each body holds the event fields of its source and these identity fields:
`service`, `namespace`, `pod`, `container`, `node` (the node name, from
`spec.nodeName`), `environment`, `deployment` and `framework_release`. Loki
keeps no structured metadata, so the identity is in the body too.
`node-kernel` bodies (with `telemetry.nodeAgent.kernelLog`) are `level` and
`msg` with `service`, `node` and the deployment identity, and no `namespace`,
`pod` or `container`: the line is the guest kernel's, not a container's. Their
`level` comes from the syslog priority (0-3 `error`, 4 `warn`, 5-7 `info`).

Gateway bodies. The log policy lets only these leave:

- One of the fixed messages of the log policy, as `{"event": "<message>",
  "level": "info"}`, for example `the key snapshot pull failed`.
- The audit record `gateway_request_completed`. The gateway writes it in
  the handlers of `/v1/models` and `/v1/provider/models` and at the upstream
  stage of an inference request (`proxy_inference` in
  `services/gateway/src/lib.rs`), so it writes one for:
  - each `/v1/models` request, and each `/v1/provider/models` request while
    the provider feed is on;
  - each inference request that reaches the router: the router answered, the
    connection failed or timed out, or a stream got its early 200 while the
    router had not answered yet.

  It writes none for a request refused before the upstream stage (a missing,
  invalid or revoked API key, a request or memory limit, a body or parameter error, an
  unknown model, a full inference queue, `usage_capacity`, a key registry
  that is not ready), for `/health` and `/ready`, for `/v1/provider/models`
  while the feed is off, and for an admin request.

  The log policy lets a record leave only for `/v1/models`,
  `/v1/provider/models`, `/v1/chat/completions`, `/v1/completions`,
  `/v1/responses` and `/v1/messages` (`auditRecord` in
  `helm/confidential-inference/templates/_log-policy.tpl`).
  The node log agent drops the records of any other route, and counts them under
  `node_log_agent.records{kept="false"}`. A record looks like this:

  ```json
  {"event":"gateway_request_completed","key_ref":"kp_0123456789abcdef01234567",
   "request_id":"c0ffee00-cafe-4000-8000-deadbeef0002","route":"/v1/chat/completions","status":400}
  ```

| Audit field | Reason |
|---|---|
| `event` | Fixed text. |
| `route` | One of six fixed routes (`/v1/models`, `/v1/provider/models`, `/v1/chat/completions`, `/v1/completions`, `/v1/responses`, `/v1/messages`). Error rates for each route. |
| `status` | The HTTP status code when the gateway starts the response. A stream that fails after its 200 keeps 200. A non-stream `/v1/responses` or `/v1/messages` answer that the gateway cannot complete becomes a 502 after the record. |
| `request_id` | A UUID (Universally Unique Identifier) that the gateway makes for each request. The caller gets it in `x-ci-request-id`. A customer can give it to support, and support can find the record. It is never the caller's own `x-request-id`. |
| `key_ref` | The pseudonym of the API key record: `kp_` and the first 96 bits of HMAC-SHA256. The key is derived from the API key pepper, a secret of each environment that only the gateway and the admin hold. It lets support find the requests of one key. A log reader without the pepper cannot find the key. `null` for routes without a key. |

Router bodies: the fixed events of confidential-sglang
`confidential/router/README.md` with the
fields `event`, `role`, `status`, `code`, `timestamp` and `source_revision`.

Worker bodies (confidential-sglang `confidential/helpers/wait_for_model.py`):

| Event | Fields | Reason |
|---|---|---|
| `worker_ready` | `model_revision`, `gpus`, `load_seconds` | The worker serves, with the model revision and the start time. |
| `request_failed` | `error_class`, `http_status`, `phase`, `input_tokens_bucket`, `duration_ms`, `exception`, `location` | Error rates by class. `input_tokens_bucket` is a size class, not a count. `duration_ms` is null: SGLang's output does not give it. |
| `gpu_oom`, `cuda_error`, `nccl_error` | `code`, `location` | GPU faults by a fixed code. |
| `worker_error` | `error_class`, `exception`, `location` | An error that no request owns. Unknown errors are `unclassified`. |
| `worker_exit` | `exit_code`, `signal` | The server stopped. |
| `jit_compile` | `cache`, `files`, `kernels` | A kernel compiled after `worker_ready`. `cache` is a fixed compiler name, never a path; `files` is a count; `kernels` names the Triton kernels by their function names in code (at most 8, comma-joined; empty for other caches). A run-time compile stalls the worker and is not part of the measured image. |
| `model_verified`, `model_prefetched` | `files`, `size_bytes`, `duration_ms` | The model gate before the server starts: the manifest's file count and total bytes, and how long the check took, then (with a pinned dm-verity root) how long reading every model file into the page cache took. |

`exception` is a Python type name and `location` is a frame of SGLang code
(`sglang/<path>.py:<line>`). Both are checked against a pattern; neither can
hold a message.

Pair bodies (`inference.layout: pair`, the `sglang-pair` container of
`inference-pair-<i>`, or `inference-pair-<pool>-<i>` in an additional pool;
confidential-sglang `confidential/helpers/pair_supervisor.py`).
The supervisor discards the workers' and the model gate's own output and
writes only records that pass its schema. The policy keeps its fixed event
names and these fields:

| Fields | Reason |
|---|---|
| `timestamp_ns`, `run_id`, `source_revision` | When, which supervisor run (random per start), which source build. |
| `role`, `rank` | Which worker failed: `pair`, `prefill` or `decode`, and its rank. |
| `code` | A fixed numeric code: a child's exit status, the kind of a rank failure. |
| `duration_ms`, `age_ms`, `gpu_pending_ms`, `step_age_ms`, `last_step_ms`, `timeout_ms` | How long a rank was stale, a GPU step pending, a stage running; an NCCL timeout. |
| `thread`, `frame`, `location`, `line` | A stack frame of a hung rank: indices, a file of the image's code (`sglang/`, `torch/`, `uvicorn/`, `zmq/` or `python/` and a path, checked against a pattern) and its line. Never the frame's text. |
| `stage_code`, `batch_size`, `queue_depth` | Where the scheduler was (a fixed stage code) and how many requests its batch held. |
| `op`, `state`, `sequence`, `group_id`, `created_ns`, `started_ns`, `completed_ns` | Which NCCL collective a rank waits on: its kind, state, sequence number and process group, and when. |
| `rejected`, `exported`, `dropped`, `pending`, `failures` | Delivery counters of the snapshots and diagnostics. |
| `gpus`, `load_seconds` (`worker_ready`) | A worker answers after its warmup: its GPUs and the seconds since the supervisor started. |
| `kernel` (`jit_compile`, with `duration_ms`) | A Triton kernel compiled after its worker was ready: the kernel's function name in code (an identifier) and the compile time. |
| `file`, `host`, `attempt`, `error_class`, `http_status` (`model_fetch_*`, `model_check_failed`) | The model gate: which file of the pinned manifest failed (never a name read from disk; a segment is never `.` or `..`), from which model server host (an allowlist exit), on which attempt, a fixed error class and the HTTP status. |
| `expected_size`, `got_size`, `expected_sha256`, `got_sha256` | A model file's size and SHA-256 that the manifest pins, and what the gate found. Model bytes, not request data. |
| `files`, `size_bytes`, `downloaded`, `kept` (`model_fetch_*`, `model_verified`, `model_prefetched`) | How many model files and bytes the gate fetched, kept, checked and, with a pinned dm-verity root, read into the page cache. |

The events of the model gate, `worker_ready` and `jit_compile` come from
confidential-sglang's `sglang-pair` (#31): it forwards the gate's
(`fetch-model`, `wait-for-model`) fixed events, re-checked, as role `pair`.

Left out on purpose: `count` and `bytes` (an NCCL collective's tensor size, a
KV transfer's size) and `input_tokens` / `output_tokens` (a batch's token
totals). With one request in a batch, each gives that request's length.

C8s, collector and agent bodies: `level` and `msg`. These components write no
request content in `msg`. For `c8s`, the slog text parser is anchored to
`^time=\S+ level=[A-Z]+ msg=` and only messages on the reviewed allowlist
(`c8sMessages` in `templates/_log-policy.tpl`) leave. For `telemetry-collector`
and `node-log-agent`, the agent and collector apply pattern-based replacement
for tokens, header values and IPv4/IPv6 addresses in `msg` and cut it to 256
characters.

The c8s source also carries the router's backend-failure diagnostic fields
(confidential-kubernetes#2115), so the cause of a 502 `backend unavailable` is
readable. The two shipped fields carry no raw client byte — only a fixed code
and a manifest/discovery address; the raw client-controlled error text is
parsed in the agent for classification only and never leaves:

- `backend`: the matched route's upstream address (`route.Backend.Address`,
  from the route manifest or agent discovery). It is client-independent because
  the router writes it from the route, not the request, and the node agent
  captures `backend` only after the slog-quoted `host` and `path` groups, so
  client bytes in those fields cannot resync into the `backend` capture; the
  checked `host[:port]` shape is a second gate. The collector's generic IP
  replacement runs over the whole body, so an IP-literal upstream ships as
  `backend=[ip]:443` (still attributable by port and `error_class`); a DNS-name
  upstream (e.g. `agent.c8s.svc:8443`) is unaffected.
- `error_class`: a fixed code (`connection_refused`, `connection_reset`,
  `timeout`, `dns`, `tls`, `eof`, `protocol`, `response_too_large`, `canceled`,
  else `unknown`). The router's raw error text can carry client-controlled
  strings (such as an invalid method, header name, or outbound URL), so the raw
  error never leaves. When a C8s component emits `error_class` directly, the
  node agent and collector check it against the fixed enum; when a component
  emits a raw `error` string, the node agent matches the text to a code and
  ships only the code; the matched text never reaches the body. Classification
  is best-effort: the patterns are substring matches on the raw error text, so
  an ambiguous error resolves to the first matching code in the order listed in
  `errorClasses` (`templates/_log-policy.tpl`).

The c8s source also carries integer `status` codes (100–599) on reviewed lines — including
the front door's access log line `{"level":"info","msg":"front door
response","status":502}` (confidential-kubernetes#2318, included from the
pinned C8s v0.143.0 release) and router/proxy error and request lines. The node
agent parses `^[1-5][0-9][0-9]$` text tokens to integers, and both the node
agent and the collector reject non-integers, fractional numbers, and values
outside 100–599. Operators can count front-door 429/5xx responses
and router HTTP status codes without exposing client paths, queries, or hosts.
nginx's error log is not JSON, does not match the anchored slog prefix
`^time=\S+ level=[A-Z]+ msg=`, and is dropped by the `c8sMessages` allowlist.

Left out on purpose: the request path, the Host header (a client controls
both) and the raw error string.

### 3.2a Node log agent metrics (OTLP to the collector, then 3.1)

The agents send `node_log_agent.records{source, kept, node}`,
`node_log_agent.kernel_gpu_faults{node}` (with `kernelLog`) and their own
`otelcol_process_*` and export counters. The collector keeps only these
names and these labels.

### 3.3 Usage events, key snapshots, and pricing polls to the admin service

- **Sender**: the gateway, directly. It is not telemetry, but it leaves the
  cluster, so it is listed here.
- **Destination**: `GATEWAY_ADMIN_ENDPOINT` (`gateway.admin.url`, an external
  admin service endpoint outside the TEE unless deployed in-TEE), over TLS
  with a bearer token from the Trust Authority secret `product-usage`. When
  `gateway.providerFeed.pricingUrl` (`GATEWAY_PRICING_URL`) is set without
  `gateway.c8sSecrets.catalogToken`, the gateway also polls that endpoint for
  live model pricing. With the catalog token it polls Confidential Cloud's
  catalog instead, also with this key source (3.4).
- **Data in**: the API key snapshot (key record IDs and key hashes — HMAC under
  the pepper, or plain SHA-256 rows) and, when enabled, the pricing feed.
- **Data out** (only with `gateway.usage.enabled`): one event for each
  inference request that gets past the request checks, including one refused
  with `inference_capacity` by a full inference queue, with the limits that
  `api/product-usage.md` gives.
  Note: the admin chooses each `key_id` in the key snapshot; the gateway does
  not check its form.

| Field | Reason |
|---|---|
| `request_id` | A new random UUID for each event. The admin stores each event once. |
| `key_id` | Billing for each API key. |
| `requested_model` | Billing for each model. |
| `outcome` | `completed`, `failed`, `cancelled`, or `interrupted`. Billing and support. |
| `input_tokens`, `output_tokens`, `cached_input_tokens`, `reasoning_tokens`, `final_usage` | Billing. |
| `ended_at_ms` | Billing period. Millisecond time is needed to order and bill the events. |
| `producer_instance` | A random name for each gateway process. Deduplication. |

### 3.4 Key checks and usage reports to Confidential Cloud

- **Sender**: the gateway, directly: the key checks and usage reports with
  `gateway.keySource: cloud`, and the catalog poll whenever
  `gateway.providerFeed.pricingUrl` and `gateway.c8sSecrets.catalogToken` are
  set, with either key source.
- **Destination**: `cloudKeys.origin` (`gateway.cloud.url`) at
  `/inference/whoami` and, with `gateway.usage.enabled`,
  `gateway.cloud.usageUrl` (a bare origin) at `/inference/usage`, and with
  `gateway.providerFeed.pricingUrl` and `gateway.c8sSecrets.catalogToken` set,
  the catalog poll at that URL (Cloud's
  `/v1/inference-endpoints/{id}/catalog`), every 30 s, with the catalog token
  as its bearer (it receives the endpoint's deployments, models and prices). The pod's `hostAliases` pin
  those hosts to `gateway.cloud.address`, TCP 443, the one exit with this key
  source; with `gateway.keySource: admin` the catalog poll is the one exit
  beside the admin's (3.3).
- **Key checks, data out**: the caller's API key, only of the inference-key
  form (also one Cloud then refuses or places in another org), as the bearer
  token, over TLS checked against the image's public
  roots. Reason: key validation; Confidential Cloud owns the key set. At most
  one check per new key per answer time (60 s), plus retries while Cloud gives
  no answer. A gateway of listed orgs with no usage URL adds
  `checkCredits=false`, from its settings. No prompt or client address leaves.
- **Key checks, data in**: `keyId` (Cloud's opaque key record ID, used like
  an admin record ID: logs and metrics carry only its pseudonym `kp_...`,
  and the raw ID leaves only in usage reports),
  `orgId`, `expiresAt`; any other field is ignored, not stored, logged or
  sent on.
- **Usage reports**: `POST /inference/usage` over TLS with the same server
  certificate trust as the key checks (address pinned, image public roots,
  certificate not pinned) and a client certificate of the reporter key, an Ed25519 key derived from the
  operator-written Trust Authority secret `usage-reporter`. The gateway serves
  that key's public half, unauthenticated, at `GET /usage-reporter-key`
  ([api/product-usage.md](../api/product-usage.md#confidential-cloud-usage-reports)).
- **Source**: the gateway CVM's egress address, to TCP 443 at `gateway.cloud.address`.
- **Usage host**: only with `gateway.usage.enabled` does the chart add the
  usage host to `hostAliases`, pinned to `gateway.cloud.address`; the operator
  must make sure Cloud serves it there. Reports always go to that address; if
  the server there does not serve the usage name, the TLS name check fails (or
  the path is not Cloud's), so reports fail or are counted as
  `unreadable_answer`, then queue and drop (`gateway_usage_send_failed_total`,
  `gateway_usage_events_dropped_total`); requests are still served and nothing
  goes to another address.
- **Retention**: at Confidential Cloud, not known.

| Usage report field | Reason |
|---|---|
| `id` | The event's random `request_id`. Cloud stores each request once. |
| `key` | Usage for each API key (Cloud's key record ID). |
| `model` | Usage for each model. |
| `location` | Where it ran (`gateway.cloud.location`). |
| `startedAt`, `finishedAt` | The request's start and finish, RFC 3339 in UTC with exactly three fraction digits (`2026-11-13T12:00:00.000Z`); Cloud sums them into hours. For a request cut off by a disconnect or shutdown, `finishedAt` is when the gateway stopped observing it. |
| `inputTokens`, `cachedInputTokens`, `outputTokens` | Usage. `inputTokens` excludes the cached tokens, so the three sum to the observed total. |

Events with no tokens are not sent. The gateway builds each report from these fields only; Cloud should ignore fields it does not know and deduplicate by `id` alone.

Cloud's answer, as the gateway reads it: any `2xx` accepts the batch, with a `{"refused": [{"id", "reason"}]}` body (empty only for a `204`; any other body is counted as `unreadable_answer`); `400`, `413` and `422` refuse the batch because of the requests in it (the gateway halves it); `401` means the reporter key is not bound. `id` is a random UUID v4 per request; `model` is the requested model name; nothing in a report names an org (Cloud maps `key` to its org); which hour a request counts in is Cloud's decision. Unlike the admin events (3.3), the reports carry no `outcome` or `final_usage`.

## 4. What does not leave

- Request bodies, response bodies, and error texts (the router's raw transport
  error can carry client-controlled strings; only its fixed `error_class`
  leaves, never the text).
- Prompts, completions, tool calls, and model output. (The `user` request
  parameter, when in the upstream parameter allowlist, is forwarded only inside
  the TEE to the inference engine and does not leave in logs, metrics, traces,
  or usage events.)
- HTTP headers, API keys (except the key check of section 3.4), and the
  caller `x-request-id`.
- Client IP addresses and forwarding headers.
- Kubernetes pod addresses of clients. The collector and the agent add no
  Kubernetes attributes from the API and keep no OTLP client metadata.
- SGLang's own output: prompts in debug lines, exception messages, and
  access-log paths and client addresses.
- Span attributes and span events (SGLang request IDs and stop strings).

## 5. Retention

The public repository does not set retention. The table covers the relay
path; with `telemetry.metrics.ingest`, the receiver's store takes the place of
the two Prometheus rows. These values come from the
private repository `confidential-inference-internal` on 2026-11-13:

| Store | Retention | Source |
|---|---|---|
| Loki on the admin VM | 7 days (`retention_period: 168h`) | `admin/infra/azure-vm/loki/loki.yaml` |
| Prometheus on the admin VM | 90 days | `admin/observability/scripts/start-prometheus-receiver.sh` |
| Azure Monitor managed Prometheus | Not set in the repositories. The Azure default is 18 months. | Azure documentation |
| Admin usage events | Not set in this repository; retained in the admin database outside the TEE | Admin database |
| The `telemetry.metrics.ingest` receiver's store | Not known; the receiver's operator sets it | The receiver |

The relay configuration that maps `/otlp/v1/logs` and `/prometheus/...` to
these stores is not in either repository. Thus we cannot confirm from the
repositories which store receives the data of each deployment.

## 6. Timestamps

Operations need timestamps to order the events of an incident and to compute
rates. The collector cuts log times to whole seconds. Metric samples keep the
scrape time. A scrape each 15 s does not show the time of one request. Usage
events keep millisecond time for billing.

## 7. Change rules

- A new gateway log message must be added to the list in
  `templates/_log-policy.tpl`. Else the agent and the collector drop it. The
  gateway log privacy test shows the missing message.
- A log message must be fixed text. Put values in fields. The agent removes
  all gateway fields.
- A new worker or router event or field must be added to the log policy, to
  the writer's schema, and to this document.
- Staging and production use the same log policy. The log pipelines of two
  deployments differ only in the identity labels (`tests/helm/test_render.py`);
  the metrics exporter also differs when one of them sets
  `telemetry.metrics.ingest`.
- Add new exporter labels to `telemetry.labels` and explain each one
  in this document. Audit `telemetry.commonLabels` separately. The fixed
  worker and GPU discovery label `model_name` is the exception. The worker
  defaults also list it. The GPU defaults list `modelName` for hardware.
- A new metric name must be documented in §3.1. If it has no recording rule
  (an alert queries the raw counter), say so there; otherwise add it to
  `docs/observability-metrics.yaml` (relay-path rules; the receiver's
  copies group by `deployment_name`, §3.1). A receiver of
  `telemetry.metrics.ingest` may keep only a list of names; the receiver's
  operator adds a new or renamed name to that list before a framework release
  that sends it ships, so the change that adds the name says so in its pull
  request. After a deploy, check that the series shows at the receiver.
- Do not log a request, a response, a header, an error from `serde_json` on
  request data, or a value with `{:?}` that holds request data.

## 8. Not yet covered

- The Trust Authority VM: it is not a pod, so no agent reads its output.
- C8s services that are host units on a worker (the NRI admission plugin,
  the attestation API, the kubelet and containerd): they log to the journal,
  and the stock collector image has no `journalctl`. A refusal of an
  unlisted pod is in the NRI plugin's journal and the kubelet event, not in
  Loki. Follow-up: a journal reader for these units.
- kube-system pods (Cilium, CoreDNS, kube-proxy): dropped and counted as
  `unlisted`.
- A forged text record. `c8s` records are now restricted to the reviewed
  `c8sMessages` allowlist at both the node log agent and the collector. A
  sender that reaches the collector's OTLP/HTTP port can still name itself
  `telemetry-collector` or `node-log-agent` and send 256 characters of free
  text as `msg` (subject to pattern-based scrubbing), or a pod, container or
  node name of its choice. A NetworkPolicy admits only the node log agents to
  that port, and the Kubernetes control plane, which is outside the TEE, holds
  that policy. Follow-up: an exact list of the messages of the remaining text
  sources.
- Telemetry relay credentials (`telemetry.secretName`, holding
  `entra-client-secret` and `loki-password`): mounted from a Kubernetes Secret
  rather than a Trust Authority `confidential.ai/c8s-secrets` mount, so the
  Kubernetes control plane can read those credentials and write to the
  telemetry stores. Follow-up: deliver relay credentials through
  `confidential.ai/c8s-secrets`.
- A forged agent metric. The same sender can post a `node_log_agent.records`
  or `otelcol_process_*` metric with free text in the `source`, `kept`,
  `receiver` or `exporter` label, or in the rest of an `otelcol_process_*`
  name. In the `node` label, the collector only replaces the characters
  outside `a-z`, `0-9`, `.` and `-`. Follow-up: value patterns for these
  labels and an exact name list.
