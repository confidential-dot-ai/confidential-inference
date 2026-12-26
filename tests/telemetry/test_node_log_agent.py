#!/usr/bin/env python3
"""Run the node log agent and the telemetry collector with the rendered pipelines.

The test writes container log files in the kubelet layout
(/var/log/pods/<namespace>_<pod>_<uid>/<container>/0.log, CRI lines) for every
source: gateway, router, worker, C8s, the collector and an unlisted pod. The
lines carry a canary marker in prompts, messages, unreviewed fields and
pattern-failing values, plus a client address, a user agent and a Bearer
token. The agent reads them and sends to a local collector, whose relay
exporters are replaced by file exporters (tests/telemetry/test_collector.py).

It also writes the C8s worker's kernel log (/var/log/c8s-kernel/kernel.log,
telemetry.nodeAgent.kernelLog) and checks that its lines leave as the
node-kernel source, with addresses replaced and PCI addresses kept.

It checks that the reviewed events of every source leave with their identity,
that the marker, the address, the user agent and the token leave nowhere
(logs or metric labels), and that dropped records are counted.

Needs a container runtime (CONTAINER_RUNTIME, default docker) and the pinned
image.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_collector as collector  # noqa: E402

RUNTIME = collector.RUNTIME
NAMESPACE = "default"
MARK = "CANARY-9d7e1c"
CLIENT = "198.51.100.77"
AGENT = "Mozilla/5.0 (CanaryBrowser)"
TOKEN = "sk-canary-token-77"
REVISION = "0123456789abcdef0123456789abcdef01234567"


# The chart values of both pipelines: the test's, with the kernel log on.
VALUES = {**collector.VALUES, "telemetry.nodeAgent.kernelLog": "true"}


def agent_config() -> tuple[str, dict]:
    documents = collector.rendered_documents(VALUES)
    agent = next(item for item in documents if item["kind"] == "DaemonSet"
                 and item["metadata"]["name"] == "node-log-agent")
    container = agent["spec"]["template"]["spec"]["containers"][0]
    (argument,) = container["args"]
    return container["image"], json.loads(argument.removeprefix("--config=yaml:"))


def local_agent(config: dict) -> dict:
    config = json.loads(json.dumps(config))
    config["exporters"]["otlphttp/collector"]["endpoint"] = "http://127.0.0.1:14318"
    config["extensions"]["health_check"]["endpoint"] = "127.0.0.1:14134"
    config["service"]["telemetry"]["metrics"]["readers"][0]["pull"]["exporter"]["prometheus"]["port"] = 18889
    job = config["receivers"]["prometheus/self"]["config"]["scrape_configs"][0]
    job["static_configs"][0]["targets"] = ["127.0.0.1:18889"]
    job["scrape_interval"] = "1s"
    return config


def cri(stream: str, line: str) -> str:
    return f"2026-11-16T10:00:00.123456789Z {stream} F {line}\n"


def j(**fields) -> str:
    return json.dumps(fields, separators=(",", ":"))


def sq(value: str) -> str:
    """Quote a string value the way slog's TextHandler does (escape \\ and ")."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"' 


# A pod UID, as the kubelet writes it in the path (the container parser requires one).
UID = "0b5f3c9e-7a1d-4e2b-9c8f-00000000000"
AUDIT = ('{"event":"gateway_request_completed","key_ref":null,'
         '"request_id":"c0ffee00-cafe-4000-8000-deadbeef0009","route":"/v1/chat/completions","status":200}')
AUDIT_MESSAGES = ('{"event":"gateway_request_completed","key_ref":"kp_0123456789abcdef01234567",'
                  '"request_id":"c0ffee00-cafe-4000-8000-deadbeef0010","route":"/v1/messages","status":200}')
AUDIT_PROVIDER_MODELS = ('{"event":"gateway_request_completed","key_ref":null,'
                         '"request_id":"c0ffee00-cafe-4000-8000-deadbeef0011","route":"/v1/provider/models","status":200}')
FILES = {
    (f"{NAMESPACE}_gateway-6d8f-abcde_{UID}1", "gateway"): [
        j(timestamp="t", level="INFO", message="the gateway is ready", listen="0.0.0.0:9443"),
        j(timestamp="t", level="INFO", message=AUDIT),
        j(timestamp="t", level="INFO", message=AUDIT_MESSAGES),
        j(timestamp="t", level="INFO", message=AUDIT_PROVIDER_MODELS),
        j(timestamp="t", level="INFO", message=AUDIT.replace("null", f'"{MARK}"')),
        j(timestamp="t", level="ERROR", message=f"upstream said {MARK}"),
        j(level="INFO", message="the gateway is ready", client=CLIENT, user_agent=AGENT),
        f"plain text {MARK} from {CLIENT}",
    ],
    (f"{NAMESPACE}_sglang-router-7c9-xyz12_{UID}2", "sglang-router"): [
        j(timestamp="2026-11-16T10:00:00+00:00", source_revision="unknown", event="router_started", role="router"),
        j(event="worker_http_error", role="router", status=502, url=f"http://x/{MARK}", request_id=MARK),
        j(event=f"router_{MARK}", role="router"),
    ],
    # A replica's PD router: the router's reviewed events, nothing else.
    (f"{NAMESPACE}_pd-router-0-5d4c-k9j8h_{UID}7", "pd-router"): [
        j(event="paired_decode_cancelled", role="decode", status=503, url=f"http://x/{MARK}"),
        j(event=f"pair_{MARK}", role="prefill"),
    ],
    # A pair's sglang-pair supervisor (inference.layout pair): reviewed records only, and no size field.
    (f"{NAMESPACE}_inference-pair-0_{UID}8", "sglang-pair"): [
        j(timestamp_ns=1795279754000000000, run_id="0123456789abcdef0123456789abcdef", source_revision=REVISION,
          event="rank_progress_failed", role="decode", rank=1, code=2, age_ms=92000),
        j(timestamp_ns=1, run_id="0" * 32, source_revision="unknown", event="stack_frame", role="decode", rank=1,
          thread=0, frame=3, location="sglang/srt/managers/scheduler.py", line=1234),
        j(event="stack_frame", role="decode", rank=1, thread=0, frame=4, location=f"/tmp/{MARK}.py", line=1),
        j(event="nccl_collective", role="prefill", rank=0, op="all_reduce", state="started", sequence=88,
          count=7340032, bytes=14680064, group_id=0, started_ns=5, timeout_ms=600000),
        j(event="scheduler_snapshot", role="prefill", rank=0, stage_code=4, batch_size=1, input_tokens=131072,
          output_tokens=17, last_step_ms=12, step_age_ms=91000),
        j(event="kv_transfer_failed", role="prefill", rank=0, bytes=123456789, code=3),
        j(event="child_exit", role="pair", code=1, prompt=MARK),
        # confidential-sglang #31: readiness, a late compile, and the model gate's events.
        j(event="worker_ready", role="prefill", gpus=2, load_seconds=907),
        j(event="jit_compile", role="decode", rank=1, kernel="_fwd_kernel", duration_ms=1234),
        j(event="jit_compile", role="decode", rank=1, kernel=f"/tmp/{MARK}.cubin", duration_ms=1),
        j(event="model_fetch_retry", role="pair", host="models.example.invalid",
          file="model-00003-of-00046.safetensors", attempt=1, error_class="http_error", http_status=503),
        j(event="model_fetch_failed", role="pair", host=f"http://{MARK}", file="../" + MARK, attempt=3,
          error_class="size_mismatch", expected_size=7, got_size=8, expected_sha256="a" * 64,
          got_sha256="b" * 64, url=f"http://{MARK}/x"),
        j(event="model_check_failed", role="pair", error_class=f"x {MARK}", file=".gitattributes",
          expected_sha256="c" * 64, got_sha256=MARK),
        j(event="model_fetch_complete", role="pair", host="models.example.invalid", downloaded=83, kept=0,
          size_bytes=510299999999, duration_ms=900000),
        j(event="model_verified", role="pair", files=83, size_bytes=510299999999, duration_ms=120000),
        # confidential-sglang #110: the root-mode prefetch, and a root hash mismatch.
        j(event="model_prefetched", role="pair", files=83, size_bytes=510299999999, duration_ms=215000),
        j(event="model_check_failed", role="pair", error_class="root_mismatch"),
        j(event=f"pair_{MARK}", role="pair"),
        f"Traceback (most recent call last): {MARK}",
    ],
    (f"{NAMESPACE}_inference-worker-0_{UID}3", "sglang"): [
        j(event="worker_ready", model_revision=REVISION, gpus=1, load_seconds=42),
        j(event="request_failed", error_class="invalid_request", http_status=400, phase="http",
          input_tokens_bucket="unknown", duration_ms=None, exception=None, location=None),
        j(event="worker_error", error_class="unclassified", exception="KeyError",
          location="sglang/srt/managers/scheduler.py:1234"),
        j(event="worker_error", error_class=f"x {MARK}", exception=f"{MARK} Error", location=f"{MARK}:1"),
        j(event="worker_exit", exit_code=None, signal="SIGKILL", prompt=MARK),
        j(event="jit_compile", cache="flashinfer", files=2),
        j(event="jit_compile", cache=f"/tmp/.cache/{MARK}", files=1, path=f"/tmp/{MARK}.so"),
        j(event="jit_compile", cache="triton", files=3, kernels="_fwd_kernel,fused_gdn_gating"),
        j(event="jit_compile", cache="triton", files=1, kernels=f"/tmp/{MARK}/x.cubin"),
        j(event="model_prefetched", files=83, size_bytes=510299999999, duration_ms=215000),
        f"[2026-11-16 10:00:00 TP0] Prefill batch. prompt={MARK} Authorization: Bearer {TOKEN}",
    ],
    (f"{NAMESPACE}_inference-worker-0_{UID}3", "c8s-cert"): [
        # Unlisted c8s message: dropped by c8sMessages allowlist.
        f'time=2026-11-16T10:00:00Z level=INFO msg="certificate issued to {CLIENT}" workload={MARK}',
        # Reviewed c8s message: kept without extra fields.
        f'time=2026-11-16T10:00:00Z level=INFO msg="certificate issued" workload={MARK}',
    ],
    (f"c8s-router_c8s-router-5f6-ta_{UID}7", "ta-attest"): [
        # The router backend-failure warn (confidential-kubernetes#2115): backend
        # and a fixed error_class leave. The Host header, the request path and
        # the raw error (a *url.Error embedding the client path and query, here
        # carrying the marker) do NOT leave. error values are slog-quoted (sq),
        # so the parser sees the escaped quotes a real TextHandler writes.
        (f'time=2026-11-16T10:00:00Z level=WARN msg="backend request failed" '
         f'host={MARK}.model.example.com path=/v1/chat/completions?q={MARK} '
         f'backend=agent.c8s.svc:8443 error='
         + sq(f'Get "https://agent.c8s.svc:8443/v1/chat/completions?q={MARK}": '
              f'dial tcp {CLIENT}:8443: connect: connection refused')),
        # slog quotes a path with spaces (a percent-decoded path can hold them),
        # so the host/path groups must consume the whole quoted value. The real
        # backend and a non-first error_class (timeout) still ship; the marker in
        # the quoted path does not leave.
        (f'time=2026-11-16T10:00:00Z level=WARN msg="backend request failed" '
         f'host=agent.c8s.svc path=' + sq(f'/v1/chat/completions foo {MARK}')
         + f' backend=agent.c8s.svc:8443 error='
         + sq(f'Get "https://agent.c8s.svc:8443/v1/chat/completions foo": '
              f'dial tcp {CLIENT}:8443: i/o timeout')),
        # A crafted quoted path embedding backend=/error= bytes: the whole quoted
        # value is consumed, so the real backend and error_class (connection_reset)
        # ship and the marker never leaks into backend or spoofs error_class as tls.
        (f'time=2026-11-16T10:00:00Z level=WARN msg="backend request failed" '
         f'host=agent.c8s.svc path=' + sq(f'/a backend={MARK}.example.com:443 error=tls: b')
         + f' backend=agent.c8s.svc:8443 error='
         + sq(f'Get "https://agent.c8s.svc:8443/a": '
              f'read tcp {CLIENT}:8443: read: connection reset by peer')),
        # A slog-quoted path truncated before its closing quote (filelog
        # max_log_size, or a containerd line split) must not fall back to the
        # unquoted branch: the embedded backend=/error= bytes stay in the
        # dropped path, so no backend/error_class is emitted and the marker
        # never leaves.
        (f'time=2026-11-16T10:00:00Z level=WARN msg="backend request failed" '
         f'host=agent.c8s.svc '
         f'path="/a backend={MARK}.example.com:443 error=tls: ' + "x" * 64),
        # Client-controlled host/path bytes cannot resync the optional groups
        # onto a later backend=/error=: slog quotes any value with a space or
        # '=', so these embeds arrive quoted and are consumed whole. net/http
        # keeps the Host header's literal %20 (no decode) but slog still quotes
        # it for the '='; a percent-decoded path's space forces quoting too.
        # The real backend and error_class ship; the marker never leaves.
        (f'time=2026-11-16T10:00:00Z level=WARN msg="backend request failed" '
         f'host=' + sq(f'x%20backend={MARK}.example.com:443')
         + f' path=/v1/chat/completions backend=agent.c8s.svc:8443 error='
         + sq(f'Get "https://agent.c8s.svc:8443/v1/chat/completions": '
              f'dial tcp {CLIENT}:8443: connect: connection refused')),
        (f'time=2026-11-16T10:00:00Z level=WARN msg="backend request failed" '
         f'host=agent.c8s.svc path=' + sq(f'/v1/x error=tls: {MARK}')
         + f' backend=agent.c8s.svc:8443 error='
         + sq(f'Get "https://agent.c8s.svc:8443/v1/x": '
              f'dial tcp {CLIENT}:8443: i/o timeout')),
        # An error that matches no code ships as unknown.
        (f'time=2026-11-16T10:00:00Z level=WARN msg="backend request failed" '
         f'host=agent.c8s.svc path=/v1/chat/completions '
         f'backend=agent.c8s.svc:8443 error='
         + sq(f'Get "https://agent.c8s.svc:8443/v1/chat/completions": '
              f'net/http: transport connection anomaly')),
        # Staged backend failure message from C8s routing proxy.
        (f'time=2026-11-16T10:00:00Z level=WARN msg="backend request failed: dial" '
         f'host=agent.c8s.svc path=/v1/chat/completions '
         f'backend=agent.c8s.svc:8443 error='
         + sq(f'dial tcp {CLIENT}:8443: connect: connection refused')),
        # Legacy raw context-canceled error classifies to canceled.
        (f'time=2026-11-16T10:00:00Z level=WARN msg="backend request failed" '
         f'host=agent.c8s.svc path=/v1/chat/completions '
         f'backend=agent.c8s.svc:8443 error='
         + sq(f'Post "https://agent.c8s.svc:8443/v1/chat/completions": context canceled')),
        # Pre-classified router error/request lines keep integer status, backend, and error_class.
        ('time=2026-11-16T10:00:00Z level=WARN msg="backend forward failed" '
         'status=502 backend=agent.c8s.svc:8443 stage=exchange error_class=canceled'),
        ('time=2026-11-16T10:00:00Z level=WARN msg="tunnel response error" '
         'status=502 code=routes_stale stage=forward error_class=timeout'),
        ('time=2026-11-16T10:00:00Z level=INFO msg=request route=unmatched status=404 duration=1.2ms'),
        ('time=2026-11-16T10:00:00Z level=WARN msg="allowlist proxy request failed" '
         'status=502 error_class=connection_refused'),
        # Unanchored slog-like text inside a Go default-logger request line:
        # anchored ^time=\S+ parser and c8sMessages allowlist both drop it.
        f'2026/11/16 10:00:00 INFO request method=GET path="/.well-known/c8s/level=INFO msg={TOKEN}" status=404',
        f'2026/11/16 10:00:00 INFO request method=GET path="/.well-known/c8s/level=INFO%20msg={TOKEN}" status=404',
        'time=2026-11-16T10:00:00Z level=INFO msg="certificate obtained"',
    ],
    (f"c8s-router_router-5f6-q1w2e_{UID}4", "router"): [
        # Unlisted c8s JSON message: dropped by c8sMessages allowlist.
        j(time="t", level="WARN", msg=f"upstream {CLIENT} slow; Authorization: Bearer {TOKEN}", path=f"/{MARK}"),
        f'{CLIENT} - - [16/Nov/2026:10:00:00 +0000] "POST /v1/chat/completions?q={MARK} HTTP/1.1" 200 5 "-" "{AGENT}"',
    ],
    # The front door nginx: its access log line (a 429 or 5xx, the status
    # alone) leaves with the status; an added field and its error log do not,
    # even when client-chosen request or referrer values carry level=/msg=.
    (f"c8s-router_c8s-router-5f6-ta_{UID}7", "nginx"): [
        j(level="info", msg="front door response", status=502),
        j(level="info", msg="front door response", status=429, uri=f"/{MARK}"),
        j(level="info", msg="front door response", status=f"x {MARK}"),
        (f'2026/11/16 10:00:00 [error] 29#29: *7 limiting requests, excess: 40.5 by zone "allowlist_read_per_client", '
         f'client: {CLIENT}, server: _, request: "GET /allowlist?q={MARK} HTTP/1.1", host: "{MARK}.example.com"'),
        (f'2026/11/16 10:00:00 [warn] 29#29: *8 a client request body is buffered to a temporary file, '
         f'client: {CLIENT}, server: _, request: "POST /level=INFO msg={TOKEN} HTTP/1.1", '
         f'host: "example.com", referrer: "level=INFO msg={TOKEN}"'),
    ],
    (f"{NAMESPACE}_telemetry-collector-5b7-abc12_{UID}5", "otelcol"): [
        j(level="warn", ts=1.0, caller="x.go:1", msg="Exporting failed. Will retry the request after interval.",
          error=f"Post {MARK}"),
        j(level="warn", ts=1.0, caller="x.go:1",
          msg=f"peer {CLIENT} and ::1 and ::ffff:{CLIENT} and 2001:db8:: failed; Authorization: Bearer {TOKEN}"),
        j(level="warn", ts=1.0, caller="x.go:1",
          msg=f"header User-Agent: {AGENT}"),
    ],
    (f"kube-system_coredns-n-1-2-3-4_{UID}6", "coredns"): [
        f"[INFO] {CLIENT}:53 - 1 \"A IN {MARK}.example. udp\" NOERROR",
    ],
}
# The C8s worker's kernel log: kernel-log-export.service's {time, priority, msg} lines.
KERNEL = [
    j(time=1798326658, priority=3,
      msg="NVRM: Xid (PCI:0000:1b:00): 79, pid=1234, name=python3, GPU has fallen off the bus."),
    j(time=1798326659, priority=4, msg=f"e1000: link to {CLIENT} lost", comm=MARK),
    j(time=1798326660, priority=6, msg="NVRM: loading NVIDIA UNIX Open Kernel Module for x86_64  595.71.05"),
    f"not a record {MARK}",
]
# The events that must leave, by source.
EXPECTED = {
    "gateway": [{"event": "the gateway is ready", "level": "info"},
                {**json.loads(AUDIT), "level": "info"},
                {**json.loads(AUDIT_MESSAGES), "level": "info"},
                {**json.loads(AUDIT_PROVIDER_MODELS), "level": "info"},
                {"event": "the gateway is ready", "level": "info"}],
    "sglang-router": [{"event": "router_started", "role": "router", "source_revision": "unknown",
                       "timestamp": "2026-11-16T10:00:00+00:00"},
                      {"event": "worker_http_error", "role": "router", "status": 502},
                      {"event": "paired_decode_cancelled", "role": "decode", "status": 503}],
    "inference-worker": [{"event": "worker_ready", "model_revision": REVISION, "gpus": 1, "load_seconds": 42},
                         {"event": "request_failed", "error_class": "invalid_request", "http_status": 400,
                          "phase": "http", "input_tokens_bucket": "unknown", "duration_ms": None,
                          "exception": None, "location": None},
                         {"event": "worker_error", "error_class": "unclassified", "exception": "KeyError",
                          "location": "sglang/srt/managers/scheduler.py:1234"},
                         {"event": "worker_error"},
                         {"event": "worker_exit", "exit_code": None, "signal": "SIGKILL"},
                         {"event": "jit_compile", "cache": "flashinfer", "files": 2},
                         {"event": "jit_compile", "files": 1},
                         # Kernel names are identifiers; anything else (a path) is dropped.
                         {"event": "jit_compile", "cache": "triton", "files": 3,
                          "kernels": "_fwd_kernel,fused_gdn_gating"},
                         {"event": "jit_compile", "cache": "triton", "files": 1},
                         {"event": "model_prefetched", "files": 83, "size_bytes": 510299999999,
                          "duration_ms": 215000}],
    "inference-pair": [
        {"timestamp_ns": 1795279754000000000, "run_id": "0123456789abcdef0123456789abcdef",
         "source_revision": REVISION, "event": "rank_progress_failed", "role": "decode", "rank": 1, "code": 2,
         "age_ms": 92000},
        {"timestamp_ns": 1, "run_id": "0" * 32, "source_revision": "unknown", "event": "stack_frame",
         "role": "decode", "rank": 1, "thread": 0, "frame": 3, "location": "sglang/srt/managers/scheduler.py",
         "line": 1234},
        # A location that is not a file of the image's code is dropped; the frame stays.
        {"event": "stack_frame", "role": "decode", "rank": 1, "thread": 0, "frame": 4, "line": 1},
        # No tensor size (count, bytes) and no token totals leave.
        {"event": "nccl_collective", "role": "prefill", "rank": 0, "op": "all_reduce", "state": "started",
         "sequence": 88, "group_id": 0, "started_ns": 5, "timeout_ms": 600000},
        {"event": "scheduler_snapshot", "role": "prefill", "rank": 0, "stage_code": 4, "batch_size": 1,
         "last_step_ms": 12, "step_age_ms": 91000},
        {"event": "kv_transfer_failed", "role": "prefill", "rank": 0, "code": 3},
        {"event": "child_exit", "role": "pair", "code": 1},
        {"event": "worker_ready", "role": "prefill", "gpus": 2, "load_seconds": 907},
        {"event": "jit_compile", "role": "decode", "rank": 1, "kernel": "_fwd_kernel", "duration_ms": 1234},
        # A kernel that is not an identifier (a path) is dropped; the event stays.
        {"event": "jit_compile", "role": "decode", "rank": 1, "duration_ms": 1},
        {"event": "model_fetch_retry", "role": "pair", "host": "models.example.invalid",
         "file": "model-00003-of-00046.safetensors", "attempt": 1, "error_class": "http_error",
         "http_status": 503},
        # A URL as the host, a path with .. and an unlisted url field are dropped.
        {"event": "model_fetch_failed", "role": "pair", "attempt": 3, "error_class": "size_mismatch",
         "expected_size": 7, "got_size": 8, "expected_sha256": "a" * 64, "got_sha256": "b" * 64},
        # An error class outside the list and a digest that is not one are dropped.
        {"event": "model_check_failed", "role": "pair", "file": ".gitattributes", "expected_sha256": "c" * 64},
        {"event": "model_fetch_complete", "role": "pair", "host": "models.example.invalid", "downloaded": 83,
         "kept": 0, "size_bytes": 510299999999, "duration_ms": 900000},
        {"event": "model_verified", "role": "pair", "files": 83, "size_bytes": 510299999999,
         "duration_ms": 120000},
        {"event": "model_prefetched", "role": "pair", "files": 83, "size_bytes": 510299999999,
         "duration_ms": 215000},
        {"event": "model_check_failed", "role": "pair", "error_class": "root_mismatch"},
    ],
    "c8s": [{"msg": "certificate issued", "level": "info"},
            {"msg": "backend request failed", "level": "warn",
             "backend": "agent.c8s.svc:8443", "error_class": "connection_refused"},
            {"msg": "backend request failed", "level": "warn",
             "backend": "agent.c8s.svc:8443", "error_class": "timeout"},
            {"msg": "backend request failed", "level": "warn",
             "backend": "agent.c8s.svc:8443", "error_class": "connection_reset"},
            {"msg": "backend request failed", "level": "warn",
             "backend": "agent.c8s.svc:8443", "error_class": "unknown"},
            # host/path embeds arrive quoted (slog), so the real backend/error_class ship.
            {"msg": "backend request failed", "level": "warn",
             "backend": "agent.c8s.svc:8443", "error_class": "connection_refused"},
            {"msg": "backend request failed", "level": "warn",
             "backend": "agent.c8s.svc:8443", "error_class": "timeout"},
            # truncated unclosed quoted path: no backend/error_class, marker dropped.
            {"msg": "backend request failed", "level": "warn"},
            {"msg": "backend request failed: dial", "level": "warn",
             "backend": "agent.c8s.svc:8443", "error_class": "connection_refused"},
            {"msg": "backend request failed", "level": "warn",
             "backend": "agent.c8s.svc:8443", "error_class": "canceled"},
            {"msg": "backend forward failed", "level": "warn",
             "status": 502, "backend": "agent.c8s.svc:8443", "error_class": "canceled"},
            {"msg": "tunnel response error", "level": "warn",
             "status": 502, "error_class": "timeout"},
            {"msg": "request", "level": "info", "status": 404},
            {"msg": "allowlist proxy request failed", "level": "warn",
             "status": 502, "error_class": "connection_refused"},
            {"msg": "certificate obtained", "level": "info"},
            {"msg": "front door response", "level": "info", "status": 502},
            {"msg": "front door response", "level": "info", "status": 429},
            {"msg": "front door response", "level": "info"}],
    "node-kernel": [
        {"msg": "NVRM: Xid (PCI:0000-1b-00): 79, pid=1234, name=python3, GPU has fallen off the bus.",
         "level": "error"},
        {"msg": "e1000: link to [ip] lost", "level": "warn"},
        {"msg": "NVRM: loading NVIDIA UNIX Open Kernel Module for x86_64  595.71.05", "level": "info"},
    ],
    "telemetry-collector": [
        {"msg": "Exporting failed. Will retry the request after interval.", "level": "warn"},
        {"msg": "peer [ip] and [ip] and [ip] and [ip] failed; Authorization=[REDACTED]", "level": "warn"},
        {"msg": "header User-Agent=[REDACTED]", "level": "warn"},
    ],
}
IDENTITY = {"environment": "example", "deployment": "staging-0123456789ab", "framework_release": "v0.0.0",
            "node": "n-10-0-0-5"}


class NodeLogAgentTests(unittest.TestCase):
    def test_only_reviewed_events_leave_and_the_rest_is_counted(self) -> None:
        collector_image, collector_config = collector.render(VALUES)
        image, config = agent_config()
        self.assertEqual(image, collector_image)
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            pods, state, secrets, out = base / "pods", base / "state", base / "secrets", base / "out"
            kernel = base / "kernel"
            for path in (pods, state, secrets, out, kernel):
                path.mkdir()
            (kernel / "kernel.log").write_text("".join(line + "\n" for line in KERNEL))
            state.chmod(0o777)
            out.chmod(0o777)
            for name in ("entra-client-secret", "loki-password"):
                (secrets / name).write_text("test")
            for (pod, container), lines in FILES.items():
                folder = pods / pod / container
                folder.mkdir(parents=True)
                stream = "stderr" if container == "otelcol" else "stdout"
                (folder / "0.log").write_text("".join(cri(stream, line) for line in lines))
            names = [f"node-log-agent-test-{os.getpid()}", f"node-log-collector-test-{os.getpid()}"]
            mounts = ["-v", f"{secrets}:/mnt/c8s-data/telemetry-relay:ro", "-v", f"{out}:/out"]
            local = collector.local_pipeline(collector_config, "127.0.0.1:1")
            subprocess.run([RUNTIME, "run", "-d", "--name", names[1], "--network", "host", *mounts, image,
                            "--config=yaml:" + json.dumps(local)], check=True, capture_output=True)
            try:
                for _ in range(60):
                    try:
                        urllib.request.urlopen("http://127.0.0.1:14133/", timeout=1)
                        break
                    except OSError:
                        time.sleep(0.5)
                subprocess.run([RUNTIME, "run", "-d", "--name", names[0], "--network", "host",
                                "-e", "NODE_NAME=n-10-0-0-5", "-v", f"{pods}:/var/log/pods:ro", "-v", f"{kernel}:/var/log/c8s-kernel:ro",
                                "-v", f"{state}:/var/lib/node-log-agent", image,
                                "--config=yaml:" + json.dumps(local_agent(config))],
                               check=True, capture_output=True)
                time.sleep(12)
            finally:
                logs = "".join(subprocess.run([RUNTIME, "logs", name], text=True, capture_output=True).stderr
                               for name in names)
                for name in names:
                    subprocess.run([RUNTIME, "rm", "-f", name], capture_output=True)
            outputs = {path.name: path.read_text() for path in out.iterdir()}
            self.assertIn("logs.json", outputs, logs)
            for name, text in outputs.items():
                for value in (MARK, CLIENT, AGENT, TOKEN, "::1", "::ffff:", "2001:db8::"):
                    self.assertNotIn(value, text, f"{name} carries {value}")
            self.check_logs(outputs["logs.json"])
            self.check_counts(outputs.get("metrics.json", ""))

    def check_logs(self, text: str) -> None:
        bodies: dict[str, list[dict]] = {}
        for line in text.splitlines():
            for resource in json.loads(line)["resourceLogs"]:
                attributes = {item["key"]: item["value"]["stringValue"]
                              for item in resource["resource"]["attributes"]}
                self.assertEqual(attributes["k8s.cluster.name"], "staging-0123456789ab")
                self.assertEqual(attributes["deployment.environment"], "example")
                for scope in resource["scopeLogs"]:
                    for record in scope["logRecords"]:
                        self.assertFalse(record.get("attributes"), record)
                        body = json.loads(record["body"]["stringValue"])
                        bodies.setdefault(attributes["service.name"], []).append(body)
        self.assertEqual(set(bodies), set(EXPECTED))
        for source, events in EXPECTED.items():
            got = bodies[source]
            for body in got:
                self.assertLessEqual(IDENTITY.items(), body.items(), body)
                self.assertEqual(body["service"], source)
                # A kernel line is read from no container.
                for key in ("namespace", "pod", "container"):
                    if source == "node-kernel":
                        self.assertNotIn(key, body)
                    else:
                        self.assertIn(key, body)
            identity_keys = set(IDENTITY) | {"service", "namespace", "pod", "container"}
            stripped = [{key: value for key, value in body.items() if key not in identity_keys} for body in got]
            # Records of one file keep their order; files are read in any order.
            order = lambda body: json.dumps(body, sort_keys=True)  # noqa: E731
            self.assertEqual(sorted(stripped, key=order), sorted(events, key=order), source)

    def check_counts(self, text: str) -> None:
        counts: dict[tuple[str, bool], int] = {}
        faults = 0
        for line in text.splitlines():
            try:
                document = json.loads(line)
            except json.JSONDecodeError:  # the last line, cut when the collector stops
                continue
            for resource in document.get("resourceMetrics", []):
                for scope in resource["scopeMetrics"]:
                    for metric in scope["metrics"]:
                        if metric["name"] == "node_log_agent.kernel_gpu_faults":
                            for point in metric["sum"]["dataPoints"]:
                                faults = max(faults, int(point["asInt"]))
                        if metric["name"] != "node_log_agent.records":
                            continue
                        for point in metric["sum"]["dataPoints"]:
                            labels = {item["key"]: next(iter(item["value"].values()))
                                      for item in point["attributes"]}
                            self.assertLessEqual(set(labels), {"source", "kept", "node"})
                            key = (labels["source"], labels["kept"])
                            counts[key] = max(counts.get(key, 0), int(point["asInt"]))
        self.assertGreaterEqual(counts.get(("unlisted", False), 0), 1, counts)
        self.assertGreaterEqual(counts.get(("gateway", False), 0), 3, counts)
        self.assertGreaterEqual(counts.get(("gateway", True), 0), 3, counts)
        self.assertGreaterEqual(counts.get(("node-kernel", True), 0), 3, counts)
        # The Xid line, and only it, is a GPU fault.
        self.assertEqual(faults, 1)


if __name__ == "__main__":
    unittest.main()
