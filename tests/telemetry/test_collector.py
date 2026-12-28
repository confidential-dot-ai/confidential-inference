#!/usr/bin/env python3
"""Run the stock telemetry collector with the rendered pipeline and check what leaves.

The test renders the chart, validates the exact collector argument with the
pinned image, then runs the same pipeline with the two relay exporters
replaced by file exporters. A local target serves metrics with an extra label;
OTLP inputs carry a prompt attribute, a request id, a span event, and a
Bearer token. Forged records carry text in every field a sender names. None
of them may reach the output.

Needs a container runtime (CONTAINER_RUNTIME, default docker) and network
access to pull the pinned image.
"""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "helm/confidential-inference"
RUNTIME = os.environ.get("CONTAINER_RUNTIME", "docker")
VALUES = {
    "inference.mode": "simulator",
    "telemetry.enabled": "true",
    "telemetry.traces.enabled": "true",
    "telemetry.kubeStateMetrics.target": "192.0.2.5:30809",
    "telemetry.deployment": "test-deployment",
    "deployment": "staging-0123456789ab",
    "telemetry.relay.serverName": "relay.example.com",
    "telemetry.relay.address": "203.0.113.7",
    "telemetry.metrics.tenantId": "00000000-0000-0000-0000-000000000001",
    "telemetry.metrics.clientId": "00000000-0000-0000-0000-000000000002",
    "telemetry.metrics.dataCollectionRule": "dcr-" + "0" * 32,
}
SECRET = "do-not-leak-7f3a"
CLIENT_ADDRESS = "198.51.100.77"
IDENTITY = ',"deployment":"staging-0123456789ab","environment":"example","framework_release":"v0.0.0"'
# What the node log agents send for the gateway: the audit record and fixed
# messages, as JSON bodies. They leave, with the identity of the deployment.
GATEWAY_SENT = [
    '{"event":"gateway_request_completed","key_ref":"kp_0123456789abcdef01234567",'
    '"request_id":"c0ffee00-cafe-4000-8000-deadbeef0002","route":"/v1/chat/completions","status":400}',
    '{"event":"gateway_request_completed","key_ref":null,"request_id":"c0ffee00-cafe-4000-8000-deadbeef0003",'
    '"route":"/v1/responses","status":200}',
    '{"event":"gateway_request_completed","key_ref":"kp_0123456789abcdef01234567",'
    '"request_id":"c0ffee00-cafe-4000-8000-deadbeef0004","route":"/v1/messages","status":200}',
    '{"event":"gateway_request_completed","key_ref":null,"request_id":"c0ffee00-cafe-4000-8000-deadbeef0005",'
    '"route":"/v1/provider/models","status":200}',
    '{"event":"the key snapshot pull failed","level":"warn"}',
]
GATEWAY_KEPT = [
    '{"event":"gateway_request_completed"%s,"key_ref":"kp_0123456789abcdef01234567",'
    '"request_id":"c0ffee00-cafe-4000-8000-deadbeef0002","route":"/v1/chat/completions","status":400}' % IDENTITY,
    '{"event":"gateway_request_completed"%s,"key_ref":null,"request_id":"c0ffee00-cafe-4000-8000-deadbeef0003",'
    '"route":"/v1/responses","status":200}' % IDENTITY,
    '{"event":"gateway_request_completed"%s,"key_ref":"kp_0123456789abcdef01234567",'
    '"request_id":"c0ffee00-cafe-4000-8000-deadbeef0004","route":"/v1/messages","status":200}' % IDENTITY,
    '{"event":"gateway_request_completed"%s,"key_ref":null,"request_id":"c0ffee00-cafe-4000-8000-deadbeef0005",'
    '"route":"/v1/provider/models","status":200}' % IDENTITY,
    '{"event":"the key snapshot pull failed"%s,"level":"warn"}' % IDENTITY,
]
# Gateway bodies that are not reviewed records. The collector drops them, or
# drops the fields that are not reviewed.
GATEWAY_DROPPED = [
    '{"event":"x","request":{"messages":[{"content":"%s"}]}}' % SECRET,
    'invalid request: {"messages":[{"role":"user","content":"%s"}]}' % SECRET,
    "upstream answered 400: %s at line 1" % SECRET.replace("-", " "),
    "client %s sent a request" % CLIENT_ADDRESS,
    '{"event":"%s"}' % SECRET,
]
GATEWAY_STRIPPED = ('{"event":"gateway_request_completed","prompt":"%s","route":"/v1/%s","status":200}'
                    % (SECRET, SECRET))
GATEWAY_BODIES = GATEWAY_SENT + GATEWAY_DROPPED + [GATEWAY_STRIPPED]
# Bodies of other services: a reviewed router record with an ISO time is
# unchanged; an address in a text source is replaced; anything else goes.
ROUTER_RECORD = ('{"event":"worker_request_failed","role":"router","source_revision":"unknown",'
                 '"status":502,"timestamp":"2026-11-13T10:00:00.123456+00:00"}')
OTHER_BODIES = [
    # Text source (telemetry-collector): IPv4, full/compressed IPv6 (including
    # ::1, ::ffff:..., and trailing ::), Bearer tokens, and sensitive headers
    # are redacted.
    ("telemetry-collector", {"stringValue": '{"msg":"peer %s and 2001:db8::1 and fe80::1:2 and ::1 and ::ffff:%s and 2001:db8:: failed"}' % (CLIENT_ADDRESS, CLIENT_ADDRESS)}),
    ("telemetry-collector", {"stringValue": '{"msg":"auth Bearer %s done"}' % SECRET}),
    ("telemetry-collector", {"stringValue": '{"msg":"hdr Authorization: %s"}' % SECRET}),
    ("telemetry-collector", {"stringValue": '{"msg":"hdr User-Agent: %s"}' % SECRET}),
    ("telemetry-collector", {"stringValue": '{"msg":"hdr X-Api-Key=%s"}' % SECRET}),
    # Unlisted c8s messages (and non-string bodies) are dropped by c8sMessages.
    ("c8s", {"stringValue": '{"msg":"unlisted message %s"}' % SECRET}),
    ("c8s", {"kvlistValue": {"values": [{"key": "prompt", "value": {"stringValue": SECRET}}]}}),
    ("sglang-router", {"stringValue": ROUTER_RECORD}),
    ("sglang-router", {"stringValue": '{"event":"worker_request_failed","role":"router","url":"%s"}' % SECRET}),
    ("inference-worker", {"stringValue": '{"event":"worker_ready","prompt":"%s"}' % SECRET}),
    # The router backend-failure record (confidential-kubernetes#2115): backend
    # and the fixed error_class are kept; an address in backend is replaced; an
    # error_class outside the enum is dropped.
    ("c8s", {"stringValue": '{"msg":"backend request failed","level":"warn",'
             '"backend":"10.48.1.9:443","error_class":"connection_refused"}'}),
    ("c8s", {"stringValue": '{"msg":"backend request failed","level":"warn",'
             '"backend":"agent.c8s.svc:8443","error_class":"not a class %s"}' % SECRET}),
    # A backend that fails the host[:port] shape (a path and query carrying the
    # marker) is dropped by the collector's second c8sTextFields check.
    ("c8s", {"stringValue": '{"msg":"backend request failed","level":"warn",'
             '"backend":"agent.c8s.svc:8443/x?q=%s","error_class":"timeout"}' % SECRET}),
    # Integer status is kept on any reviewed c8s line; a non-integer status goes.
    ("c8s", {"stringValue": '{"msg":"front door response","level":"info","status":502}'}),
    ("c8s", {"stringValue": '{"msg":"front door response","level":"info","status":"%s"}' % SECRET}),
    ("c8s", {"stringValue": '{"msg":"backend request failed","level":"warn","status":502,"error_class":"canceled"}'}),
    ("c8s", {"stringValue": '{"msg":"tunnel response error","level":"warn","status":502,"error_class":"timeout"}'}),
    ("c8s", {"stringValue": '{"msg":"request","level":"info","status":404}'}),
]
AGENT_NAMES = [{"key": f"k8s.{key}.name", "value": {"stringValue": value}} for key, value in
               (("namespace", "default"), ("pod", "node-log-agent-abc12"), ("container", "otelcol"))]
AGENT_RECORD = ('{"msg":"exporting failed","level":"warn","service":"node-log-agent","namespace":"default",'
                '"pod":"node-log-agent-abc12","container":"otelcol","node":"node-1.example"}')
METRICS = (
    "# TYPE gateway_requests counter\n"
    'gateway_requests{model="m",key_id="kp_0123456789abcdef01234567",status="200",prompt="%s"} 3\n' % SECRET
    + "# TYPE sgl_router_requests_total counter\n"
    'sgl_router_requests_total{model="m",path="/v1/chat/completions",endpoint="chat",status_code="200"} 2\n'
    'sgl_router_requests_total{model="m",path="/v1/completions",endpoint="completions",status_code="200"} 3\n'
    'sgl_router_requests_total{model="m",path="/v1/%s",endpoint="/v1/%s",status_code="200"} 1\n' % (SECRET, SECRET)
    + "# TYPE kube_pod_owner gauge\n"
    'kube_pod_owner{namespace="n",pod="p",uid="%s",owner_kind="ReplicaSet",owner_name="r",owner_is_controller="true"} 1\n' % SECRET
)


def rendered_documents(values: dict = VALUES) -> list[dict]:
    arguments = [item for key, value in values.items() for item in ("--set", f"{key}={value}")]
    output = subprocess.run(["helm", "template", "example", str(CHART), *arguments],
                            check=True, text=True, capture_output=True).stdout
    return [item for item in yaml.safe_load_all(output) if item]


def render(values: dict = VALUES) -> tuple[str, dict]:
    collector = next(item for item in rendered_documents(values)
                     if item["kind"] == "Deployment" and item["metadata"]["name"] == "telemetry-collector")
    container = collector["spec"]["template"]["spec"]["containers"][0]
    (argument,) = container["args"]
    return container["image"], json.loads(argument.removeprefix("--config=yaml:"))


def local_pipeline(config: dict, target: str) -> dict:
    """The rendered pipeline with local targets and file exporters instead of the relay."""
    config = json.loads(json.dumps(config))
    for job in config["receivers"]["prometheus"]["config"]["scrape_configs"]:
        job.pop("dns_sd_configs", None)
        labels = (job.get("static_configs") or [{}])[0].get("labels", {})
        own = job["job_name"] == "otelcol"
        job["static_configs"] = [{"targets": ["127.0.0.1:18888" if own else target], "labels": labels}]
        job["scrape_interval"] = "1s"
    config["service"]["telemetry"]["metrics"]["readers"][0]["pull"]["exporter"]["prometheus"]["port"] = 18888
    config["receivers"]["otlp/agents"]["protocols"] = {"http": {"endpoint": "127.0.0.1:14318"}}
    # The workers send traces over gRPC; the test posts them over HTTP.
    config["receivers"]["otlp/traces"]["protocols"] = {"http": {"endpoint": "127.0.0.1:14319"}}
    config["extensions"]["health_check"]["endpoint"] = "127.0.0.1:14133"
    for name in ("oauth2client", "basicauth/loki"):
        config["extensions"].pop(name)
    config["service"]["extensions"] = ["health_check"]
    config["connectors"]["spanmetrics"]["metrics_flush_interval"] = "1s"
    config["exporters"] = {
        "file/metrics": {"path": "/out/metrics.json"},
        "file/logs": {"path": "/out/logs.json"},
        "file/spans": {"path": "/out/spans.json"},
    }
    pipelines = config["service"]["pipelines"]
    pipelines["metrics"]["exporters"] = ["file/metrics"]
    pipelines["metrics/spans"]["exporters"] = ["file/metrics"]
    pipelines["logs"]["exporters"] = ["file/logs"]
    pipelines["metrics/agents"]["exporters"] = ["file/metrics"]
    pipelines["traces"]["exporters"] = ["spanmetrics", "file/spans"]
    for pipeline in pipelines.values():
        pipeline["processors"] = [item for item in pipeline["processors"] if item != "batch"]
    return config


class Target(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = METRICS.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args) -> None:
        pass


def post(path: str, document: dict, port: int = 14318) -> None:
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=json.dumps(document).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=5) as response:
        assert response.status == 200, response.status


def attribute(key: str, value: str) -> dict:
    return {"key": key, "value": {"stringValue": value}}


def forged(now: str) -> list[dict]:
    """Records of a sender that is no node log agent: text in every field it names."""
    text = f"the prompt was {SECRET}"
    names = [attribute("k8s.namespace.name", "other"), attribute("k8s.pod.name", text),
             attribute("k8s.container.name", text)]
    claimed = {key: text for key in ("level", "service", "namespace", "pod", "container", "node")}
    return [
        {"resource": {"attributes": [attribute("service.name", "gateway"), *names]}, "schemaUrl": text,
         "scopeLogs": [{"scope": {"name": text, "version": text}, "schemaUrl": text, "logRecords": [{
             "timeUnixNano": now, "severityText": text, "severityNumber": 9, "eventName": text, "flags": 1,
             "traceId": "ab" * 16, "spanId": "cd" * 8,
             "body": {"stringValue": json.dumps({"event": "the gateway is ready", **claimed})}}]}]},
        {"resource": {"attributes": [attribute("service.name", text)]},
         "scopeLogs": [{"logRecords": [{"timeUnixNano": now, "body": {"stringValue": '{"msg":"ok"}'}}]}]},
        {"resource": {"attributes": [attribute("service.name", "c8s")]},
         "scopeLogs": [{"logRecords": [{"timeUnixNano": now, "body": {"stringValue": json.dumps(
             {"msg": "certificate obtained", "level": {"text": text}, "node": 7, "pod": [text]})}}]}]},
        # What a node log agent sends: its names pass.
        {"resource": {"attributes": [attribute("service.name", "node-log-agent"), *AGENT_NAMES]},
         "scopeLogs": [{"logRecords": [{"timeUnixNano": now, "body": {"stringValue": AGENT_RECORD}}]}]},
    ]


class CollectorTests(unittest.TestCase):
    def test_the_ingest_exporter_is_valid(self) -> None:
        image, config = render({**VALUES, "telemetry.metrics.ingest.serverName": "ingest.example.com",
                                "telemetry.metrics.ingest.address": "203.0.113.9"})
        with tempfile.TemporaryDirectory() as directory:
            secrets = Path(directory) / "secrets"
            secrets.mkdir()
            for name in ("ingest-tls.crt", "ingest-tls.key", "loki-password"):
                (secrets / name).write_text("test")
            subprocess.run([RUNTIME, "run", "--rm", "-v", f"{secrets}:/mnt/c8s-data/telemetry-relay:ro", image,
                            "validate", "--config=yaml:" + json.dumps(config)], check=True)

            # Metrics alone, without a relay: the log password isn't read.
            (secrets / "loki-password").unlink()
            metrics_only = {key: value for key, value in VALUES.items()
                            if not key.startswith(("telemetry.relay.", "telemetry.metrics."))}
            image, config = render({**metrics_only, "telemetry.metrics.ingest.serverName": "ingest.example.com",
                                    "telemetry.metrics.ingest.address": "203.0.113.9"})
            subprocess.run([RUNTIME, "run", "--rm", "-v", f"{secrets}:/mnt/c8s-data/telemetry-relay:ro", image,
                            "validate", "--config=yaml:" + json.dumps(config)], check=True)

    def test_only_the_pinned_labels_and_attributes_leave(self) -> None:
        image, config = render()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            secrets, out = base / "secrets", base / "out"
            secrets.mkdir()
            out.mkdir()
            out.chmod(0o777)
            for name in ("entra-client-secret", "loki-password"):
                (secrets / name).write_text("test")
            mounts = ["-v", f"{secrets}:/mnt/c8s-data/telemetry-relay:ro", "-v", f"{out}:/out"]
            subprocess.run([RUNTIME, "run", "--rm", "--network", "host", *mounts, image, "validate",
                            "--config=yaml:" + json.dumps(config)], check=True)

            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            local = local_pipeline(config, f"127.0.0.1:{server.server_port}")
            name = f"telemetry-collector-test-{os.getpid()}"
            subprocess.run([RUNTIME, "run", "-d", "--name", name, "--network", "host", *mounts, image,
                            "--config=yaml:" + json.dumps(local)], check=True, capture_output=True)
            try:
                for _ in range(60):
                    try:
                        urllib.request.urlopen("http://127.0.0.1:14133/", timeout=1)
                        break
                    except OSError:
                        time.sleep(0.5)
                now = str(time.time_ns())
                resource = {"attributes": [attribute("service.name", "sglang"), attribute("host.name", SECRET)]}
                spans = {"resourceSpans": [{"resource": resource, "scopeSpans": [{"spans": [{
                    "traceId": "0" * 31 + "1", "spanId": "0" * 15 + "1", "name": "request",
                    "startTimeUnixNano": now, "endTimeUnixNano": now,
                    "attributes": [attribute("prompt", SECRET), attribute("gen_ai.request.id", SECRET),
                                   {"key": "gen_ai.usage.prompt_tokens", "value": {"intValue": "7"}}],
                    "events": [{"timeUnixNano": now, "name": "abort", "attributes": [attribute("matched", SECRET)]}],
                }]}]}]}
                post("/v1/traces", spans, port=14319)
                # The workers' port takes traces only.
                with self.assertRaises(urllib.error.HTTPError):
                    post("/v1/logs", {"resourceLogs": forged(now)}, port=14319)
                post("/v1/logs", {"resourceLogs": [{"resource": resource, "scopeLogs": [{"logRecords": [{
                    "timeUnixNano": now, "severityText": "INFO",
                    "body": {"stringValue": '{"msg":"auth Bearer %s done"}' % SECRET},
                    "attributes": [attribute("prompt", SECRET)],
                }]}]}, *[{"resource": {"attributes": [attribute("service.name", service)]},
                          "scopeLogs": [{"logRecords": [{"timeUnixNano": now, "body": body}]}]}
                         for service, body in OTHER_BODIES], {
                    "resource": {"attributes": [attribute("service.name", "gateway"),
                                                attribute("k8s.pod.ip", CLIENT_ADDRESS)]},
                    "scopeLogs": [{"scope": {"name": "gateway", "attributes": [attribute("client", SECRET)]},
                                   "logRecords": [{
                        "timeUnixNano": now, "observedTimeUnixNano": now, "severityText": "INFO",
                        "body": {"stringValue": body},
                        "attributes": [attribute("client.address", CLIENT_ADDRESS),
                                       attribute("http.request.body", SECRET)],
                    } for body in GATEWAY_BODIES]}]}]})
                post("/v1/logs", {"resourceLogs": forged(now)})
                time.sleep(8)
            finally:
                logs = subprocess.run([RUNTIME, "logs", name], text=True, capture_output=True)
                subprocess.run([RUNTIME, "rm", "-f", name], capture_output=True)
                server.shutdown()
                server.server_close()
            outputs = {path.name: path.read_text() for path in out.iterdir()}
            self.assertEqual(set(outputs), {"metrics.json", "logs.json", "spans.json"}, logs.stdout + logs.stderr)
            for name, text in outputs.items():
                self.assertFalse(SECRET in text, f"{name} carries the secret: {text}")
                self.assertFalse(CLIENT_ADDRESS in text, f"{name} carries a client address")
                for ipv6 in ("::1", "::ffff:", "2001:db8::"):
                    self.assertFalse(ipv6 in text, f"{name} carries {ipv6}")
            self.check_logs(outputs["logs.json"])
            for name, expected in (("metrics.json", "gateway_requests"), ("metrics.json", '"key_id"'),
                                   ("metrics.json", "sgl_router_requests_total"),
                                   ("metrics.json", "/v1/chat/completions"),
                                   ("metrics.json", "/v1/completions"),
                                   ("metrics.json", '"owner_kind"'),
                                   ("metrics.json", "otelcol_receiver_accepted_metric_points"),
                                   ("metrics.json", '"otel.signal"'),
                                   ("metrics.json", "traces.span.metrics.duration"),
                                   ("spans.json", "gen_ai.usage.prompt_tokens"), ("logs.json", "Bearer [REDACTED]")):
                self.assertTrue(expected in outputs[name], f"{expected} missing from {name}")


    def check_logs(self, text: str) -> None:
        """Gateway logs keep only reviewed records; times are whole seconds; no attribute leaves."""
        bodies: dict[str, list[str]] = {}
        for line in text.splitlines():
            for resource in json.loads(line)["resourceLogs"]:
                self.assertLessEqual(set(resource), {"resource", "scopeLogs"}, resource)
                self.assertLessEqual(set(resource["resource"]), {"attributes"}, resource)
                attributes = {item["key"] for item in resource["resource"].get("attributes", [])}
                self.assertLessEqual(attributes, {"service.name", "deployment.environment", "service.namespace",
                                                  "k8s.cluster.name", "k8s.namespace.name", "k8s.pod.name",
                                                  "k8s.container.name"})
                service = next(item["value"]["stringValue"] for item in resource["resource"]["attributes"]
                               if item["key"] == "service.name")
                for scope in resource["scopeLogs"]:
                    self.assertLessEqual(set(scope), {"scope", "logRecords"}, scope)
                    self.assertFalse(scope.get("scope"), scope)
                    for record in scope["logRecords"]:
                        self.assertLessEqual(set(record), {"timeUnixNano", "observedTimeUnixNano", "body"}, record)
                        for field in ("timeUnixNano", "observedTimeUnixNano"):
                            if record.get(field):
                                self.assertEqual(int(record[field]) % 1_000_000_000, 0, record)
                        bodies.setdefault(service, []).append(record["body"].get("stringValue"))
        dropped = "[body dropped: not a reviewed record]"
        identity = json.loads("{" + IDENTITY.lstrip(",") + "}")

        def parsed(values: list[str]) -> list:
            return [value if value == dropped else json.loads(value) for value in values]

        def kept(service: str, body: str) -> dict:
            return {**json.loads(body), **identity, "service": service}

        for values in bodies.values():
            for value in values:
                if value != dropped:
                    self.assertEqual(value, json.dumps(json.loads(value), sort_keys=True, separators=(",", ":")))
        gateway = parsed(bodies["gateway"])
        self.assertEqual(gateway[:len(GATEWAY_KEPT)], [kept("gateway", value) for value in GATEWAY_KEPT])
        self.assertEqual(gateway[len(GATEWAY_KEPT):-2], [dropped] * len(GATEWAY_DROPPED))
        # An unreviewed field and a value that fails its pattern go; the record stays.
        self.assertEqual(gateway[-2], kept("gateway", '{"event":"gateway_request_completed","status":200}'))
        # A forged record keeps its reviewed event and nothing its sender named.
        self.assertEqual(gateway[-1], kept("gateway", '{"event":"the gateway is ready"}'))
        # A service.name that is no reviewed source, sglang or free text.
        self.assertEqual(bodies["unlisted"], [dropped, dropped])
        self.assertEqual(set(bodies), {"gateway", "unlisted", "c8s", "sglang-router", "inference-worker",
                                       "node-log-agent", "telemetry-collector"})
        self.assertFalse('"other"' in text, "a namespace the agents read no source from left")
        tc = lambda body: kept("telemetry-collector", body)
        self.assertEqual(parsed(bodies["telemetry-collector"]), [
            tc('{"msg":"peer [ip] and [ip] and [ip] and [ip] and [ip] and [ip] failed"}'),
            tc('{"msg":"auth Bearer [REDACTED] done"}'),
            tc('{"msg":"hdr Authorization=[REDACTED]"}'),
            tc('{"msg":"hdr User-Agent=[REDACTED]"}'),
            tc('{"msg":"hdr X-Api-Key=[REDACTED]"}'),
        ])
        c8s = lambda body: kept("c8s", body)
        self.assertEqual(parsed(bodies["c8s"]), [dropped, dropped,
                                                 c8s('{"msg":"backend request failed","level":"warn",'
                                                     '"backend":"[ip]:443","error_class":"connection_refused"}'),
                                                 c8s('{"msg":"backend request failed","level":"warn",'
                                                     '"backend":"agent.c8s.svc:8443"}'),
                                                 c8s('{"msg":"backend request failed","level":"warn",'
                                                     '"error_class":"timeout"}'),
                                                 c8s('{"msg":"front door response","level":"info","status":502}'),
                                                 c8s('{"msg":"front door response","level":"info"}'),
                                                 c8s('{"msg":"backend request failed","level":"warn","status":502,"error_class":"canceled"}'),
                                                 c8s('{"msg":"tunnel response error","level":"warn","status":502,"error_class":"timeout"}'),
                                                 c8s('{"msg":"request","level":"info","status":404}'),
                                                 c8s('{"msg":"certificate obtained"}')])
        self.assertEqual(parsed(bodies["sglang-router"]), [kept("sglang-router", ROUTER_RECORD), kept(
            "sglang-router", '{"event":"worker_request_failed","role":"router"}')])
        self.assertEqual(parsed(bodies["inference-worker"]), [kept("inference-worker", '{"event":"worker_ready"}')])
        self.assertEqual(parsed(bodies["node-log-agent"]), [kept("node-log-agent", AGENT_RECORD)])


if __name__ == "__main__":
    unittest.main()
