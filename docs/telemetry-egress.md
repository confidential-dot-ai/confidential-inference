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
  can link the pseudonym to the identifier.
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
recording rules and alerts can group by `environment` alone. Use a
distinct value for each deployment that shares those rules. Reusing
one can combine unrelated series. Changing it splits history and can
exclude the deployment from existing selectors.

Select one deployment with `deployment_name`. For direct ingest, the
certificate also binds that name. Workload settings stay unchanged.
The gateway's `DEPLOYMENT_ENVIRONMENT` and emitted `env` label still use
the chart environment. Changing the collector identity changes its
arguments. Render and sign the new C8s allowlist before rollout. Keep
the generated arguments intact.

## 1. Rules

1. No request body or response body leaves the cluster. This includes
   prompts, completions, tool arguments, error texts that quote a request,
   and panic messages.
2. No client address leaves the cluster. This includes the TCP (Transmission
   Control Protocol) peer address, `X-Forwarded-For`, `X-Real-IP`, and
   `Forwarded`.
3. No HTTP header leaves the cluster. This includes `Authorization`, the
   caller `x-request-id`, and `User-Agent`. The one exception: with
   `gateway.keySource: cloud`, the caller's API key goes to Confidential
   Cloud as the bearer of the key check (section 3.4).
4. A gateway log record names an API key only by its pseudonym. Section 3
   gives the reason that metrics keep the key record ID.

Under GDPR, a key record ID, a pseudonym, a timestamp, and an IP address are
personal data, also without content. Thus each field below has a reason.

## 2. How the rules are enforced

Each container writes JSON events to its standard output. The node log
agent keeps only the records of the log policy and drops the rest. The
collector is a second gate. It does not trust the agents or the senders.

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
| Gateway | The audit record holds a key pseudonym, not the key record ID. | `TracingAuditSink`, `KeyPseudonyms` |
| Gateway | The client address is used in memory for rate limits only. No log, metric, or event holds it. | `protection.rs` |
| Maintenance gateway | The same HTTP library filter and panic hook. It sends no telemetry. | `services/maintenance-gateway/src/main.rs` |
| Worker | `wait-for-model` keeps SGLang's output in memory and writes only `worker_ready`, `request_failed`, `gpu_oom`, `cuda_error`, `nccl_error`, `worker_error`, `worker_exit` and `jit_compile`, and before the server starts its model gate's `model_verified` and `model_prefetched`. A traceback becomes the exception type and one SGLang code location; the message is dropped. An unknown error is `unclassified`. | confidential-sglang `confidential/helpers/wait_for_model.py`, `confidential/tests/helpers/test_server_output.py`; `tests/images/engine-contract` |
| Router | The launcher keeps the router's output in memory and writes only the reviewed events. | confidential-sglang `confidential/router/private_router.py`, `confidential/tests/router/test_private_router.py` |
<<<<<<< ours
| Node log agent | Reads `/var/log/pods` read-only. Takes namespace, pod and container from the file path. Keeps a record only when the log policy lists its source and event (or, for a C8s or collector source, its level and message). Keeps only the listed fields and drops the others, checking each listed field against its pattern (including the c8s `backend`, `error_class` and `status`); `msg` is instead bounded by the next row (token and address replacement and the 256-character cut). A statement that fails does not log (`error_mode: silent`) and the record is dropped. | `templates/node-log-agent.yaml`, `transform/classify` |
| Node log agent | In a message of a text source, replaces Bearer tokens, `Authorization`, `User-Agent` and `X-Api-Key` values, and IPv4 and IPv6 addresses, and cuts it to 256 characters. | `transform/classify` |
=======
| Node log agent | Reads `/var/log/pods` read-only, and with `kernelLog` also `/var/log/c8s-kernel/kernel.log` read-only (one JSON object per line: `time`, `priority`, `msg`). Takes namespace, pod and container from the file path. Anchors the slog text parser to `^time=\S+ level=[A-Z]+ msg=`. Keeps a record only when the log policy lists its source and event (for `c8s`, its level and a message on `c8sMessages`; for `telemetry-collector` and `node-log-agent`, its level and message). Keeps only the listed fields and drops the others, checking each listed field against its pattern (including the c8s `backend`, `error_class` and `status`); collector and agent `msg` values are bounded by the next row (pattern-based token, header and address replacement and the 256-character cut). A statement that fails is skipped without a log line (`error_mode: silent`); a record leaves only with a listed event or message. | `templates/node-log-agent.yaml`, `transform/classify` |
| Node log agent | In a `node-kernel` message, first writes a PCI address (`PCI:<domain>:<bus>:<dev>` or `<domain>:<bus>:<dev>.<fn>`) with dashes so the address replacement keeps it. In a message of a text source, applies pattern-based replacement for Bearer tokens, `Authorization`, `User-Agent` and `X-Api-Key` values, and IPv4 and IPv6 addresses (including compressed forms such as `::1`, `::ffff:...` and `2001:db8::`), and cuts it to 256 characters. | `transform/classify` |
>>>>>>> theirs
| Node log agent | Counts every record it reads, kept or dropped, by source: `node_log_agent.records{source, kept}`. With `kernelLog`, also counts the kept kernel lines of a GPU fault (an Xid or SXid, or a GPU that fell off the bus): `node_log_agent.kernel_gpu_faults`. | `count` connector |
| Collector | Takes logs and agent metrics only on the OTLP/HTTP port, and traces only on the OTLP/gRPC port, which it opens only with `telemetry.traces.enabled`. A sender on the trace port reaches no log or metric pipeline. | receivers `otlp/agents` and `otlp/traces` |
| Collector | Removes all log attributes, scope attributes, and resource attributes except `service.name` and the pod identity. A `service.name` that is no log source becomes `unlisted`. A namespace that the agents read no source from is removed, and so is a pod or container that is no Kubernetes name. | `transform/logs` |
| Collector | Clears every field of a record outside its time and body: severity, trace and span IDs, flags, event name, scope name and version, and schema URLs. | `transform/logs` |
| Collector | Replaces a body that is not a JSON object of a listed source with a listed event (or a text source's message), removes the fields that the log policy does not list for that source, and removes a listed field that fails its pattern. If a statement fails, the body is replaced. | `transform/logs` |
| Collector | Removes a `level` that is no level code and a `node` that is no Kubernetes name. Sets `service` in every body from `service.name`, and `namespace`, `pod` and `container` from the checked `k8s.namespace.name`, `k8s.pod.name` and `k8s.container.name`. A `node` stays the name that the sender wrote. Adds `environment`, `deployment` and `framework_release`. | `transform/logs` |
| Collector | Replaces Bearer tokens and IPv4 and IPv6 addresses in all log bodies. | `transform/logs` |
| Collector | Cuts log times to whole seconds. | `transform/logs` |
| Collector | Keeps only the listed metric labels (Prometheus `labelkeep` and `keep_keys`). | `telemetry.commonLabels` and `telemetry.labels` in `values.yaml`, plus the fixed discovery label `model_name` in `templates/telemetry-collector.yaml` |
| Collector | Sends spans only as span metrics. Span attributes and span event attributes are removed first. | `transform/traces` |
| Tests | Run the real agent and collector with the rendered configuration on log files with a canary marker, a client address, a user agent and a Bearer token, and check the output. | `tests/telemetry/test_node_log_agent.py`, `tests/telemetry/test_collector.py`, `tests/helm/test_render.py` |

## 3. Destinations

The collector has two exporters and no others. The gateway has one more
exit: the admin service, or with `gateway.keySource: cloud` Confidential
Cloud (3.4). The maintenance gateway has no exit.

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
| `key_id` | `key_fa83...` | The opaque record ID of an API key (no name, no email). The admin console shows each customer the metrics of its own keys, and the deploy checks read one key's counter. See the open item below. |
| `status`, `reason`, `type`, `cache_status`, `event`, `router`, `le`, `quantile`, `api` | `200`, `stop` | Fixed values from the gateway code. `api` is the `Api::metric_label` enum (`completions`, `chat_completions`, `responses`, `messages`); `reason` is a fixed enum (`gateway_stopping`, `upstream_error`, `interrupted`, `upstream_failed`, `timeout`, `upstream_unreachable`, `upstream_refused`). |
| Metric name | `gateway_stream_errors` | 200 responses that failed after the gateway sent its 200 — a pre-relay refusal, or a mid-stream or body-rewrite error — labelled `api` and `reason` (above). The same request is also counted in `gateway_requests` with its 200 status, so do not sum the two. It is a raw counter queried directly by the alert (`confidential-inference-internal#1147`); it has no recording rule, so it is not in `docs/observability-metrics.yaml`. |
| Router, worker, GPU, collector, and kube-state-metrics labels | `tp_rank`, `gpu` | The lists in `telemetry.commonLabels` and `telemetry.labels` plus the fixed `model_name` described above. They name code paths, ranks, GPUs, workers in the cluster, and Kubernetes objects. They hold no client address and no request data. |
| Span metrics | `traces.span.metrics.duration` | SGLang latency histograms. Labels: `service.name`, span name, span kind, and status code. |

Open item: `key_id` is kept as is. To use a pseudonym in metrics, the admin
console must compute the same pseudonym for the keys of a customer.

### 3.2 Logs to the relay (OTLP/HTTP)

- **Sender**: the collector, `otlphttp/loki` exporter.
- **Destination**: `https://<relay>/otlp/v1/logs`. The relay passes the logs
  to Loki.
- **Authentication**: HTTP basic authentication, user `telemetry.logs.username`.
- **Log sources in the cluster**: every container writes to its stdout. The
  node log agent on each node reads them and keeps the records of these
  sources: `gateway`, `sglang-router`, `inference-worker`, `inference-pair-<i>`
  and `pd-router-<i>`. Each configured additional pool contributes
  `inference-pair-<pool>-<i>` and `pd-router-<pool>-<i>`. The agent matches
  only configured pool names and router prefixes. It also reads `c8s` (the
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
- The audit record, one for each request:

  ```json
  {"event":"gateway_request_completed","key_ref":"kp_0123456789abcdef01234567",
   "request_id":"c0ffee00-cafe-4000-8000-deadbeef0002","route":"/v1/chat/completions","status":400}
  ```

| Audit field | Reason |
|---|---|
| `event` | Fixed text. |
| `route` | One of four fixed routes. Error rates for each route. |
| `status` | The HTTP status code that the caller got. |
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

C8s, collector and agent bodies: `level` and `msg`. These components do not
read request content. The agent replaces tokens, header values and addresses
in `msg` and cuts it to 256 characters.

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
  `timeout`, `dns`, `tls`, `eof`, `protocol`, `response_too_large`, else
  `unknown`). The router's error is a net/http `*url.Error` that embeds the
  outbound URL, i.e. the client's path AND query, so the raw error is
  client-controlled and never leaves. The node agent matches the error text to
  a code and ships only the code; the matched text never reaches the body.
  Classification is best-effort: the patterns are substring matches on the raw
  error text (which can embed client path/query bytes), so an ambiguous error
  resolves to the first matching code in the order listed in `errorClasses`
  (`templates/_log-policy.tpl`).

The c8s source also carries `status` on the front door's access log line,
`{"level":"info","msg":"front door response","status":502}`
(confidential-kubernetes#2318): the router's nginx writes one per response
with status 429 or 5xx and names nothing of the request, in batches about once
a minute. The line exists from C8s v0.143.0, the release that
`release/spec.yaml` pins, which includes #2318. `status` is
kept only on that message, by the node agent and again by the collector, and
only as an unquoted JSON number; a quoted status is dropped. Operators can
count the front door's 429, 502, 503 and 504 responses from it. Other
refusals, such as a 400, a 413 or a failed TLS handshake, have no line. nginx's error log is not JSON
and does not leave.

Left out on purpose: the request path, the Host header (a client controls
both) and the raw error string.

### 3.2a Node log agent metrics (OTLP to the collector, then 3.1)

The agents send `node_log_agent.records{source, kept, node}`,
`node_log_agent.kernel_gpu_faults{node}` (with `kernelLog`) and their own
`otelcol_process_*` and export counters. The collector keeps only these
names and these labels.

### 3.3 Usage events and key snapshots to the admin service

- **Sender**: the gateway, directly. It is not telemetry, but it leaves the
  cluster, so it is listed here.
- **Destination**: `GATEWAY_ADMIN_ENDPOINT` (`gateway.admin.url`), over TLS
  with a bearer token from the Trust Authority secret
  `product-usage`.
- **Data in**: the API key snapshot (key record IDs and peppered key hashes).
- **Data out** (only with `gateway.usage.enabled`): one event for each
  inference request.

| Field | Reason |
|---|---|
| `request_id` | A new random UUID for each event. The admin stores each event once. |
| `key_id` | Billing for each API key. |
| `requested_model` | Billing for each model. |
| `outcome` | `completed`, `failed`, `cancelled`, or `interrupted`. Billing and support. |
| `input_tokens`, `output_tokens`, `cached_input_tokens`, `reasoning_tokens`, `final_usage` | Billing. |
| `ended_at_ms` | Billing period. Millisecond time is needed to order and bill the events. |
| `producer_instance` | A random name for each gateway process. Deduplication. |

### 3.4 Key checks to Confidential Cloud

- **Sender**: the gateway, directly, with `gateway.keySource: cloud`.
- **Destination**: `cloudKeys.origin` (`gateway.cloud.url`) at
  `/inference/whoami`, pinned to `gateway.cloud.address`, TCP 443, TLS
  checked against the image's public roots.
- **Data out**: the caller's API key, only of the inference-key form (also
  one Cloud then refuses or places in another org), as the bearer token. Reason: key validation; Confidential Cloud owns the key set.
  One check for each request whose key has no kept answer (concurrent
  requests with one new key each make their own); an answer is kept a
  minute. No prompt, usage or client address leaves.
- **Data in**: `keyId` (Cloud's opaque key record ID, which becomes the key ID
  in logs and metrics like an admin record ID), `orgId`, `expiresAt`; any
  other field is ignored, not stored, logged or sent on.
- **Retention**: at Confidential Cloud, not known.

## 4. What does not leave

- Request bodies, response bodies, and error texts (the router's transport
  error is a `*url.Error` carrying the client path and query; only its fixed
  `error_class` leaves, never the text).
- Prompts, completions, tool calls, and model output.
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
| Admin usage events | Not known | Admin database |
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
- A forged text record. A sender that reaches the collector's OTLP/HTTP port
  can name itself a text source (`c8s`, `telemetry-collector`,
  `node-log-agent`) and send 256 characters of free text as `msg`, or a pod,
  container or node name of its choice. A NetworkPolicy admits only the node
  log agents to that port, and the Kubernetes control plane, which is outside
  the TEE, holds that policy. Follow-up: an exact list of the messages of the
  text sources.
- A forged agent metric. The same sender can post a `node_log_agent.records`
  or `otelcol_process_*` metric with free text in the `source`, `kept`,
  `receiver` or `exporter` label, or in the rest of an `otelcol_process_*`
  name. In the `node` label, the collector only replaces the characters
  outside `a-z`, `0-9`, `.` and `-`. Follow-up: value patterns for these
  labels and an exact name list.
