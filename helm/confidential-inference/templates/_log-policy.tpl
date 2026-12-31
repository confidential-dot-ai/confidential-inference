{{- /*
The log policy: the only records that leave the cluster. The node log agent
(templates/node-log-agent.yaml) applies it to every container's output, and
the telemetry collector (templates/telemetry-collector.yaml) applies it again
to what the agents send. docs/telemetry-egress.md explains it.

Each source is one container kind, told apart by namespace, pod and
container name from the log file path (no Kubernetes API access):

- gateway: the gateway's JSON lines. Only the `message` leaves, and only when
  it is one of gatewayMessages, or the audit record (auditRecord), which
  leaves as its own fields. services/gateway/tests/log_privacy.rs fails when
  a gateway message is not on this list.
- sglang-router, inference-worker, inference-pair: JSON events of fixed names. Only the listed
  fields leave, each checked: a string field against its pattern, an
  integer field as a number. confidential-sglang confidential/router/README.md
  and confidential/helpers/wait_for_model.py give the events.
- text sources (c8s, telemetry-collector, node-log-agent): the level and the
  message of a JSON or slog text line, with Bearer tokens, addresses and user
  agents replaced and the message cut to 256 characters. These components
  write no request content in `msg`. For `c8s`, the slog text parser is
  anchored (`^time=\S+ level=[A-Z]+ msg=`) and only the reviewed messages in
  c8sMessages leave; the c8s source additionally keeps the router's
  backend (the upstream host[:port], pattern-checked by c8sTextFields) and
  error_class (a fixed code either emitted by c8s or derived from the raw error
  via errorClasses; the raw error text never leaves), and the integer HTTP
  status of reviewed router, proxy, and front-door lines — see errorClasses,
  c8sTextFields and c8sMessages below.
- node-kernel (telemetry.nodeAgent.kernelLog): a text source read from the
  C8s worker's /var/log/c8s-kernel/kernel.log, not from a container: the
  guest kernel's warnings and errors and the NVIDIA driver's lines (NVRM, Xid,
  NVLink), which the worker image selects. The kernel never sees request
  content; its lines name devices, drivers and process names. The level comes
  from the line's syslog priority. With the option off, the agent and the
  collector drop it from textSources, and they render as without it.

Every other record, and every other field, is dropped and counted
(node_log_agent.records{kept="false"}).
*/ -}}
{{- define "confidential-inference.logPolicy" -}}
gatewayMessages:
  - "gateway configuration validated"
  - "no admin API key file; admin requests need the v1 signature"
  - "the metrics listener stopped"
  - "the gateway is ready"
  - "the gateway started endpoint drain"
  - "the gateway started graceful shutdown"
  - "the gateway panicked; the panic message is not logged"
  - "no routing key secret: the router routes requests at random"
  - "refused the pulled key snapshot"
  - "the key snapshot pull failed"
  - "refused the pulled pricing feed"
  - "the pricing feed pull failed"
  - "refused the pulled model catalog"
  - "the model catalog pull failed"
  - "upstream models health poll failed"
  - "applied a key registry snapshot"
  - "refused a key registry snapshot: the pepper does not match"
  - "usage model identity did not match its approved binding"
  - "the usage queue is full; dropped the oldest event"
  - "the admin refused a usage event; dropped it"
  - "usage delivery delayed"
  - "the usage reports had refused requests"
  - "the usage report answer was unreadable"
  - "usage events were not delivered before shutdown"
auditRecord: '^[{]"event":"gateway_request_completed","key_ref":("kp_[0-9a-f]{24}"|null),"request_id":"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}","route":"/v1/(models|provider/models|chat/completions|completions|responses|messages)","status":[1-5][0-9][0-9][}]$'
auditFields:
  request_id: {string: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'}
  route: {string: '^/v1/(models|provider/models|chat/completions|completions|responses|messages)$'}
  status: {int: true}
  key_ref: {string: '^kp_[0-9a-f]{24}$'}
structured:
  sglang-router:
    events: [worker_response_read_failed, worker_proxy_failed, pair_selection_failed, request_serialization_failed,
             worker_error_body_invalid_json, worker_request_prepare_failed, paired_decode_cancelled, worker_http_error,
             worker_request_failed, response_serialization_failed, router_config_rejected, router_exit, router_failed,
             router_started]
    fields:
      timestamp: {string: '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$'}
      source_revision: {string: '^([0-9a-f]{40}|unknown)$'}
      role: {string: '^(router|prefill|decode)$'}
      status: {int: true}
      code: {int: true}
  inference-worker:
    # model_verified: the engine image's model gate (wait-for-model) once
    # every model file matches the manifest: a file count, the bytes, the time.
    # model_prefetched: with a pinned dm-verity root, the gate then read every
    # model file once into the page cache: the same three fields.
    events: [worker_ready, request_failed, gpu_oom, cuda_error, nccl_error, worker_error, worker_exit, jit_compile,
             model_verified, model_prefetched]
    fields:
      model_revision: {string: '^[0-9a-f]{40}$'}
      gpus: {int: true}
      load_seconds: {int: true}
      error_class: {string: '^(invalid_request|not_found|request_too_large|overloaded|unavailable|timeout|client_error|connection_error|aborted|internal_assertion|unclassified)$'}
      http_status: {int: true}
      phase: {string: '^(http|tokenize|schedule|model|unknown)$'}
      input_tokens_bucket: {string: '^(unknown|lt_1k|1k_8k|8k_32k|32k_128k|128k_512k|ge_512k)$'}
      duration_ms: {int: true}
      # A type name of code: dotted identifiers ending in Error, Exception, ...
      exception: {string: '^([A-Za-z_][A-Za-z0-9_]{0,40}[.]){0,6}[A-Za-z_][A-Za-z0-9_]{0,40}(Error|Exception|Interrupt|Exit|Warning|Iteration|Failure|Timeout)$'}
      # A frame of SGLang code: sglang/<path>.py:<line>.
      location: {string: '^sglang(_simulator)?/[A-Za-z0-9_/.-]{1,150}[.]py:[0-9]{1,7}$'}
      code: {string: '^(cudaError[A-Za-z]{1,40}|nccl[A-Za-z]{1,40}|timeout|unknown)$'}
      exit_code: {int: true}
      signal: {string: '^SIG[A-Z0-9]{1,12}$'}
      # jit_compile: a kernel compiled after worker_ready. The cache is a
      # fixed name, never a path; files is a count.
      cache: {string: '^(flashinfer|triton|inductor|deep_gemm|sglang_jit|cuda|tilelang|cute_dsl|tvm_ffi|other)$'}
      files: {int: true}
      # The Triton kernels that compiled: their function names in code (file
      # stems of the Triton cache), at most 8, comma-joined; empty otherwise.
      kernels: {string: '^([A-Za-z_][A-Za-z0-9_]{0,63}(,[A-Za-z_][A-Za-z0-9_]{0,63}){0,7})?$'}
      # model_verified, model_prefetched: the model's total bytes (the recipe's manifest).
      size_bytes: {int: true}
  # sglang-pair (inference.layout pair): the supervisor's error records,
  # confidential-sglang confidential/helpers/pair_supervisor.py EVENTS. The
  # supervisor discards the workers' and the model gate's own output and
  # writes only records that pass its schema (reviewed_event); the workers
  # send it error events and, on a failure, stack and NCCL snapshots
  # (sglang/srt/utils/pair_progress.py). Every field is a fixed name, a
  # code path of the image, or a number. Left out on purpose: count and
  # bytes (an NCCL collective's tensor size, a KV transfer's size) and
  # input_tokens / output_tokens (a batch's token totals): with one request
  # in a batch, each gives that request's prompt or output length.
  inference-pair:
    events: [rank_failed, watchdog_timeout, communicator_abort_timeout, child_exit, progress_stale,
             startup_timeout, shutdown_timeout, supervisor_failed, cuda_error, nccl_error, diagnostic_failed,
             kv_transfer_failed, status_request_failed, rank_progress_failed, stack_frame, stack_dump_complete,
             stack_dump_unavailable, communicator_abort_started, communicator_abort_finished,
             communicator_abort_failed, fatal_exit_deadline, nccl_collective, nccl_snapshot,
             nccl_snapshot_unavailable, scheduler_snapshot, scheduler_snapshot_unavailable,
             gpu_event_query_failed, diagnostic_delivery_failed,
             # Readiness and late compiles, and the model gate's own events
             # (confidential-sglang #31: fetch-model, wait-for-model).
             worker_ready, jit_compile, model_fetch_started, model_fetch_retry, model_fetch_complete,
             model_fetch_failed, model_verified, model_prefetched, model_check_failed]
    fields:
      # The supervisor's own: when, which supervisor run (random per start),
      # which source build.
      timestamp_ns: {int: true}
      run_id: {string: '^[0-9a-f]{32}$'}
      source_revision: {string: '^([0-9a-f]{40}|unknown)$'}
      # Which worker: the pair itself, prefill or decode, and the rank.
      role: {string: '^(pair|prefill|decode)$'}
      rank: {int: true}
      # A fixed numeric code of the event (child exit status, failure kind).
      code: {int: true}
      # Times: of the failure, since the last progress, of a pending GPU
      # step, of the scheduler's stage and last step, an NCCL timeout.
      duration_ms: {int: true}
      age_ms: {int: true}
      gpu_pending_ms: {int: true}
      step_age_ms: {int: true}
      last_step_ms: {int: true}
      timeout_ms: {int: true}
      # A stack frame: a thread and frame index, a file of the image's code
      # (sglang, torch, uvicorn, zmq or the Python library; never a frame's
      # text) and its line.
      thread: {int: true}
      frame: {int: true}
      location: {string: '^(sglang|torch|uvicorn|zmq|python)/[A-Za-z0-9_/.-]{1,200}[.]py$'}
      line: {int: true}
      # A scheduler snapshot: its stage (a fixed code) and how many requests
      # its batch holds.
      stage_code: {int: true}
      batch_size: {int: true}
      queue_depth: {int: true}
      # An NCCL collective: its kind, state, sequence number, process group
      # number and times.
      op: {string: '^(all_reduce|broadcast|reduce|all_gather|reduce_scatter|all_to_all|send|recv|barrier)$'}
      state: {string: '^(scheduled|started|completed)$'}
      sequence: {int: true}
      group_id: {int: true}
      created_ns: {int: true}
      started_ns: {int: true}
      completed_ns: {int: true}
      # Delivery counters of the snapshot and of the diagnostics.
      rejected: {int: true}
      exported: {int: true}
      dropped: {int: true}
      pending: {int: true}
      failures: {int: true}
      # worker_ready: the worker's GPUs and seconds since the supervisor started.
      gpus: {int: true}
      load_seconds: {int: true}
      # jit_compile after worker_ready: the Triton kernel's function name in
      # code and its compile time (duration_ms above).
      kernel: {string: '^[A-Za-z_][A-Za-z0-9_]{0,63}$'}
      # The model gate: a file of the pinned model manifest (never a name read
      # from disk), the model server's host name (an allowlist exit), the
      # attempt, a fixed error class and HTTP status, sizes and SHA-256 digests
      # of model bytes, and file and byte counts.
      # A segment may start with a dot (.gitattributes) but is never . or ..;
      # the source caps each segment at 128 characters (RE2 refuses a nested
      # repeat count here).
      file: {string: '^([A-Za-z0-9_-][A-Za-z0-9_.-]*|[.][A-Za-z0-9_-][A-Za-z0-9_.-]*)(/([A-Za-z0-9_-][A-Za-z0-9_.-]*|[.][A-Za-z0-9_-][A-Za-z0-9_.-]*)){0,8}$'}
      host: {string: '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$'}
      attempt: {int: true}
      error_class: {string: '^(http_error|connection|timeout|size_mismatch|digest_mismatch|io|manifest_digest|manifest_invalid|unsafe_path|unavailable|writable|missing|extra|unexpected_file|index_invalid|root|root_mismatch|range_unsupported)$'}
      http_status: {int: true}
      expected_size: {int: true}
      got_size: {int: true}
      expected_sha256: {string: '^[0-9a-f]{64}$'}
      got_sha256: {string: '^[0-9a-f]{64}$'}
      files: {int: true}
      size_bytes: {int: true}
      downloaded: {int: true}
      kept: {int: true}
# c8s router diagnostic fields (confidential-kubernetes#2115, #2318). The
# router's `backend request failed` warn (internal/routing/proxy.go) names which
# upstream failed and why, and its nginx's access log line names the status of
# a front-door refusal, but the text path kept only level and msg, so neither
# was readable in Loki. These fields leave for the c8s source only, and each is
# safe by construction:
# - backend: the matched route's upstream address (route.Backend.Address, from
#   the route manifest or agent discovery). A client cannot set it, and the
#   host[:port] pattern drops anything with a path, query, space or quote.
# - error_class: a fixed code. The router's raw error text can carry
#   client-controlled strings (such as an invalid method, header name, or
#   outbound URL), so the raw error must NOT leave. The node agent instead
#   matches the error text to one of these codes and ships only the code; the
#   matched text never reaches the body.
# - status: the HTTP status code on reviewed c8s lines (such as the router
#   nginx's `{"level":"info","msg":"front door response","status":<code>}` and
#   router/proxy error or request lines). Kept only as an integer by the node
#   agent and again by the collector; any non-integer value is dropped.
# Left out on purpose: the request path and the Host header (a client controls
# both) and the raw error string.
errorClasses:
  # Ordered list of {code, pattern}. First match wins: the rendered OTTL
  # sets error_class in this order while it is still nil, so a list is
  # required (text/template sorts map keys, which would silently reorder
  # precedence). pattern is an RE2 pattern matched (case-insensitive)
  # against the raw error text. Classification is best-effort: the patterns
  # are substring matches on the raw *url.Error text (which can embed client
  # path/query bytes), so an ambiguous error resolves to the first matching
  # code in this listed order; an error that matches none ships as
  # "unknown". Only the fixed code leaves; the matched text never does.
  - {code: connection_refused, pattern: 'connection refused'}
  - {code: connection_reset, pattern: 'connection reset|broken pipe'}
  - {code: timeout, pattern: 'timeout|timed out|deadline exceeded'}
  - {code: dns, pattern: 'no such host|server misbehaving|lookup '}
  - {code: tls, pattern: 'tls:|handshake|x509|certificate'}
  - {code: eof, pattern: '\bEOF\b'}
  - {code: protocol, pattern: 'switched protocols'}
  - {code: response_too_large, pattern: 'response exceeds'}
  - {code: canceled, pattern: 'context cancel(?:ed|led)|cancel(?:ed|led)'}
c8sTextFields:
  backend: {string: '^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?$'}
  status: {int: true, min: 100, max: 599}
  error_class: {string: '^(connection_refused|connection_reset|timeout|dns|tls|eof|protocol|response_too_large|canceled|unknown)$'}
# Reviewed fixed messages of the c8s source (ta-attest, router nginx,
# allowlist-proxy, acme, c8s-cert, c8s-secret, c8s-volume, c8s-mesh). A c8s
# record leaves only when its `msg` is on this list.
c8sMessages:
  - "front door response"
  - "backend request failed"
  - "backend request failed: cancelled"
  - "backend request failed: credential"
  - "backend request failed: dial"
  - "backend request failed: exchange"
  - "backend request failed: handshake"
  - "backend request failed: idle"
  - "backend request refused"
  - "bound request refused"
  - "backend forward failed"
  - "backend response body failed"
  - "backend response head cannot be sealed"
  - "LB browser-facing endpoints listening"
  - "Trust Authority endpoint resolved"
  - "agent discovery"
  - "agent discovery off: not running in a Kubernetes cluster"
  - "attest-lb binding unavailable"
  - "attest-lb serving leaf rejected"
  - "evidence provider failed"
  - "mesh identity binding unavailable"
  - "readiness gate withholding traffic"
  - "relay failed"
  - "relay listener listening"
  - "relay owner is not a replica of this router"
  - "relay peer did not give its tag"
  - "relay peer is not a replica of this router"
  - "relay peer lookup failed; keeping the previous peer set"
  - "relay peer lookup names more addresses than are queried"
  - "relay peer unreachable"
  - "route manifest applied"
  - "route manifest operator keys from file"
  - "route manifest operator keys from the launch configuration"
  - "route manifest operator keys loaded"
  - "route manifest poll failed; keeping the applied manifest"
  - "route manifest staged until its notBefore"
  - "router credential unavailable"
  - "router credential unreadable; refusing the handshake"
  - "router digest differs from the attested mesh leaf's; refusing the handshake"
  - "router stamp damaged"
  - "routing listener listening"
  - "session id collision"
  - "tunnel budget"
  - "tunnel request refused"
  - "tunnel response error"
  - "tunnel refusal not sent"
  - "start tunnel response"
  - "request"
  - "http server panic"
  - "http server accept error"
  - "reverse proxy error"
  - "reverse proxy copy error"
  - "starting get-cert"
  - "P-256 key generated"
  - "CSR created"
  - "certificate obtained"
  - "certificate request failed, retrying"
  - "certificate request failed, still nothing published"
  - "certificate renewal failed, retrying"
  - "initial certificate request failed, will keep retrying"
  - "initial Pod credential request failed; renewal will retry"
  - "credential generation published"
  - "credential generation withdrawn"
  - "credential volume validated"
  - "adopted the published generation"
  - "allowlist policy check failed"
  - "mesh CA check failed"
  - "pod bound to the Trust Authority CA key"
  - "published generation is no longer usable, withdrawing it"
  - "the published generation cannot be read, withdrawing it"
  - "the Trust Authority refused to renew the published generation, withdrawing it"
  - "the Trust Authority renewed the bound mesh CA certificate, renewing now"
  - "the Trust Authority serves a newer allowlist policy than the leaf names, renewing"
  - "the Trust Authority serves different allowlist bytes at the version the stamp names, renewing"
  - "the Trust Authority's clock is back in sync with this node's"
  - "the Trust Authority's clock is off this node's; check the time sync of both"
  - "entering renewal loop"
  - "watching the Trust Authority for changes"
  - "shutting down cert renewer"
  - "workload instance asserted"
  - "discovery metadata written"
  - "secrets written"
  - "volumes opened"
  - "volumes released"
  - "volumes not released; the node reaper will collect them"
  - "starting the pod mesh endpoint"
  - "credential generation adopted"
  - "credential generation withdrawn; refusing new connections"
  - "published credential generation rejected"
  - "reading the published generation failed"
  - "armTLS dial failed"
  - "peer authentication failed"
  - "local delivery failed"
  - "a forwarded probe failed"
  - "building a forwarded probe failed"
  - "refusing a captured connection"
  - "refusing a captured connection: no original destination"
  - "refusing a captured connection: no usable credentials"
  - "refusing a mesh connection"
  - "refusing a mesh connection: no original destination"
  - "refusing a mesh connection: no usable credentials"
  - "refusing to deliver: the credentials went away during the handshake"
  - "refusing to forward: the credentials went away during the handshake"
  - "drain timeout exceeded, closing with connections in flight"
  - "reporting unready"
  - "router allowlist proxy listening"
  - "router allowlist proxy verifying Trust Authority"
  - "allowlist proxy request failed"
  - "acme sidecar running"
  - "certificate issued"
  - "certificate issuance failed"
  - "bootstrap certificate failed"
  - "wrote self-signed bootstrap certificate"
  - "no ACME domain: standing by while nginx serves the mesh leaf"
  - "no configured hostname reaches this router's public HTTP challenge path"
  - "applied route manifest not read; keeping the current certificate names"
  - "more names reach this router than one certificate holds"
  - "shutting down"
textSources: [c8s, telemetry-collector, node-log-agent, node-kernel]
# The containers C8s injects into a member pod (C8s pkg/workloadclaims at the
# pinned release). The front door's namespace (c8s.frontDoorNamespace) and
# c8s-system are C8s sources too.
c8sContainers: [c8s-cert, c8s-cert-wait, c8s-secret, c8s-volume, c8s-mesh, ta-attest]
# The keys that every kept record carries, set by the agent and the collector.
identity: [service, namespace, pod, container, node, environment, deployment, framework_release]
# The sender of a record names its level and where it was read. The collector
# takes neither on trust: a level is one of these codes, and a namespace, pod,
# container or node is a Kubernetes name.
level: '^(trace|debug|info|warn|warning|error|dpanic|panic|fatal)$'
names:
  namespace: '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$'
  pod: '^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$'
  container: '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$'
  node: '^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$'
{{- end -}}

{{- /* The keys a kept record of one source may carry: the policy and identity keys. */ -}}
{{- define "confidential-inference.logPolicy.keys" -}}
{{- $p := .policy -}}
{{- $keys := list -}}
{{- if eq .source "gateway" -}}
{{- $keys = concat (list "event" "level") (keys $p.auditFields) -}}
{{- else if hasKey $p.structured .source -}}
{{- $keys = concat (list "event") (keys (get $p.structured .source).fields) -}}
{{- else if eq .source "c8s" -}}
{{- $keys = concat (list "level" "msg") (keys $p.c8sTextFields) -}}
{{- else -}}
{{- $keys = list "level" "msg" -}}
{{- end -}}
{{- concat $keys $p.identity | uniq | sortAlpha | toJson -}}
{{- end -}}

{{- /* OTTL statements that check the fields of a parsed record at `.path`
for one source: a string field must match its pattern, an integer field must
be a number (it becomes an integer). A field that fails is deleted. `.when`
is the source condition. */ -}}
{{- define "confidential-inference.logPolicy.fieldChecks" -}}
{{- $path := .path -}}
{{- $when := .when -}}
{{- range $name, $rule := .fields }}
{{- $value := printf "%s[%s]" $path (toJson $name) }}
{{- if $rule.int }}
- {{ printf "delete_key(%s, %s) where %s and %s != nil and not IsInt(%s) and not IsDouble(%s)" $path (toJson $name) $when $value $value $value | toJson }}
- {{ printf "delete_key(%s, %s) where %s and IsDouble(%s) and Double(Int(%s)) != %s" $path (toJson $name) $when $value $value $value | toJson }}
- {{ printf "set(%s, Int(%s)) where %s and IsDouble(%s)" $value $value $when $value | toJson }}
{{- if hasKey $rule "min" }}
- {{ printf "delete_key(%s, %s) where %s and IsInt(%s) and %s < %d" $path (toJson $name) $when $value $value (int $rule.min) | toJson }}
{{- end }}
{{- if hasKey $rule "max" }}
- {{ printf "delete_key(%s, %s) where %s and IsInt(%s) and %s > %d" $path (toJson $name) $when $value $value (int $rule.max) | toJson }}
{{- end }}
{{- else }}
- {{ printf "delete_key(%s, %s) where %s and %s != nil and not IsString(%s)" $path (toJson $name) $when $value $value | toJson }}
- {{ printf "delete_key(%s, %s) where %s and IsString(%s) and not IsMatch(%s, %s)" $path (toJson $name) $when $value $value (toJson $rule.string) | toJson }}
{{- end }}
{{- end }}
{{- end -}}

{{- /* OTTL statements (node agent) that add the c8s router diagnostic fields
to the record at `.out` from the parsed record at `.record`, when `.when`.
backend is the upstream address, copied and then pattern-checked by the caller.
error_class is derived here from the raw error text (a net/http *url.Error that
embeds the client path and query, so the raw text must never leave): the text
is matched against errorClasses and only the fixed code is set; a non-empty
error that matches none becomes "unknown". The raw error is never written to
the body. */ -}}
{{- define "confidential-inference.logPolicy.c8sTextFields.classify" -}}
{{- $out := .out -}}
{{- $rec := .record -}}
{{- $when := .when -}}
{{- $p := .policy -}}
{{- $ec := printf "%s[\"error_class\"]" $out -}}
{{- $err := printf "%s[\"error\"]" $rec -}}
- {{ printf "set(%s[\"backend\"], %s[\"backend\"]) where %s and IsString(%s[\"backend\"]) and %s[\"backend\"] != \"\"" $out $rec $when $rec $rec | toJson }}
- {{ printf "set(%s[\"status\"], %s[\"status\"]) where %s and (IsInt(%s[\"status\"]) or IsDouble(%s[\"status\"]))" $out $rec $when $rec $rec | toJson }}
- {{ printf "set(%s[\"status\"], Int(%s[\"status\"])) where %s and IsString(%s[\"status\"]) and IsMatch(%s[\"status\"], \"^[1-5][0-9][0-9]$\")" $out $rec $when $rec $rec | toJson }}
- {{ printf "set(%s, %s[\"error_class\"]) where %s and IsString(%s[\"error_class\"]) and %s[\"error_class\"] != \"\"" $ec $rec $when $rec $rec | toJson }}
{{- range $entry := $p.errorClasses }}
- {{ printf "set(%s, %s) where %s and %s == nil and IsString(%s) and IsMatch(%s, %s)" $ec (toJson $entry.code) $when $ec $err $err (toJson (printf "(?i)%s" $entry.pattern)) | toJson }}
{{- end }}
- {{ printf "set(%s, \"unknown\") where %s and %s == nil and IsString(%s) and %s != \"\"" $ec $when $ec $err $err | toJson }}
{{- end -}}
