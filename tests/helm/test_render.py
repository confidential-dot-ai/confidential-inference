#!/usr/bin/env python3
"""Verify the neutral Helm chart defaults and safety rules."""

from __future__ import annotations

import re
import runpy
import subprocess
import tempfile
from unittest.mock import patch
from pathlib import Path

import json
import yaml


ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "helm/confidential-inference"
PINNED = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")
# The chart has no default for inference.mode. Every render must state the
# mode. This constant marks a render that only needs a chart to succeed, not
# a specific mode, so it picks the GPU-free simulator backend.
NEUTRAL_MODE = ("--set", "inference.mode=simulator")


def environment_args(arguments: tuple[str, ...]) -> tuple[str, ...]:
    """The environment name that scripts/render-allowlist.py sets for an example environment.

    The example values files do not set `environment`: the render sets it
    from its --environment argument, after the values files.
    """
    files = [arg for arg in arguments if "tests/fixtures/deployments/" in arg]
    if not files:
        return ()
    name = "staging" if any(arg.endswith("staging-values.yaml") for arg in files) else "production"
    return ("--set", f"environment={name}")


def helm(*arguments: str, success: bool = True) -> str:
    result = subprocess.run(
        ["helm", *arguments, *environment_args(arguments)], cwd=ROOT, text=True, capture_output=True, check=False
    )
    if (result.returncode == 0) != success:
        raise AssertionError(result.stderr or result.stdout)
    return result.stdout


def render(*arguments: str) -> list[dict]:
    """The documents of `helm template example CHART` with the neutral mode and arguments."""
    mode = () if any(arg.endswith(("tests/fixtures/deployments/production-values.yaml", "tests/api/values-sglang.yaml")) for arg in arguments) else NEUTRAL_MODE
    output = helm("template", "example", str(CHART), *mode, *arguments)
    return [item for item in yaml.safe_load_all(output) if item]


class Gateway:
    """The gateway Deployment of rendered documents, its container, env and settings."""

    def __init__(self, documents: list[dict]) -> None:
        self.deployment = next(
            item for item in documents
            if item["kind"] == "Deployment" and item["metadata"]["name"] == "gateway"
        )
        self.container = next(
            item for item in self.deployment["spec"]["template"]["spec"]["containers"]
            if item["name"] == "gateway"
        )
        self.env = {item["name"]: item["value"] for item in self.container["env"]}
        self.settings = json.loads(self.env["GATEWAY_RUNTIME_CONFIG"])


def check_override_replaces_strategy() -> None:
    """A Recreate override drops the chart's rollingUpdate, which the API server refuses with Recreate."""
    with tempfile.TemporaryDirectory() as directory:
        values = Path(directory) / "values.yaml"
        values.write_text(yaml.safe_dump({"workloadOverridesEnabled": True, "workloadOverrides": {
            "Deployment/sglang-router": {"spec": {"strategy": {"type": "Recreate"}}}}}))
        router = next(item for item in render("-f", str(values))
                      if item["kind"] == "Deployment" and item["metadata"]["name"] == "sglang-router")
    assert router["spec"]["strategy"] == {"type": "Recreate"}


def check_front_door_load_balancer() -> None:
    """The chart's LoadBalancer for the C8s front door is off by default and selects the router pod when on."""
    assert not any(item["kind"] == "Service" and (item["spec"].get("type") == "LoadBalancer"
                   or item["metadata"].get("namespace") == "c8s-system") for item in render())
    (default,) = [item for item in render("--set", "c8s.frontDoorLoadBalancer.enabled=true")
                  if item["kind"] == "Service" and item["spec"].get("type") == "LoadBalancer"]
    assert default["metadata"]["namespace"] == "c8s-system"
    assert default["spec"]["selector"] == {"app.kubernetes.io/name": "tls-lb", "app.kubernetes.io/instance": "c8s"}
    (service,) = [item for item in render("--set", "c8s.frontDoorLoadBalancer.enabled=true",
                                          "--set", "c8s.frontDoorNamespace=c8s-router",
                                          "--set", "c8s.frontDoorPodLabelName=router")
                  if item["kind"] == "Service" and item["spec"].get("type") == "LoadBalancer"]
    assert service["metadata"]["namespace"] == "c8s-router"
    assert service["spec"]["selector"] == {"app.kubernetes.io/name": "router", "app.kubernetes.io/instance": "c8s"}
    assert [(port["port"], port["targetPort"]) for port in service["spec"]["ports"]] == [(443, 8443), (80, 8080)]
    assert service["spec"]["externalTrafficPolicy"] == "Cluster"
    assert service["spec"]["publishNotReadyAddresses"] is True
    (local,) = [item for item in render("--set", "c8s.frontDoorLoadBalancer.enabled=true",
                                        "--set", "c8s.frontDoorLoadBalancer.externalTrafficPolicy=Local")
                if item["kind"] == "Service" and item["spec"].get("type") == "LoadBalancer"]
    assert local["spec"]["externalTrafficPolicy"] == "Local"
    assert "annotations" not in local["metadata"]
    (annotated,) = [item for item in render("--set", "c8s.frontDoorLoadBalancer.enabled=true", "--set-json",
                                            'c8s.frontDoorLoadBalancer.annotations={"example.com/idle-timeout": "3600"}')
                    if item["kind"] == "Service" and item["spec"].get("type") == "LoadBalancer"]
    assert annotated["metadata"]["annotations"] == {"example.com/idle-timeout": "3600"}


def check_gateway_slot() -> None:
    """A slot names the gateway Deployment and its allowlist entry, and keeps overrides of Deployment/gateway."""
    with tempfile.TemporaryDirectory() as directory:
        values = Path(directory) / "values.yaml"
        values.write_text(yaml.safe_dump({"gateway": {"slot": "b"}, "workloadOverridesEnabled": True, "workloadOverrides": {
            "Deployment/gateway": {"spec": {"template": {"metadata": {"annotations": {"example": "kept"}}}}}}}))
        documents = render("-f", str(values))
    deployments = {item["metadata"]["name"]: item for item in documents if item["kind"] == "Deployment"}
    assert "gateway" not in deployments
    slot = deployments["gateway-b"]
    assert slot["spec"]["selector"]["matchLabels"]["confidential.ai/gateway-slot"] == "b"
    assert slot["spec"]["template"]["metadata"]["labels"]["confidential.ai/gateway-slot"] == "b"
    assert slot["spec"]["template"]["metadata"]["annotations"]["confidential.ai/cw"] == "gateway-b"
    assert slot["spec"]["template"]["metadata"]["annotations"]["example"] == "kept"
    # Outside a cluster (helm template, scripts/render-allowlist.py) the kept
    # Deployment is not rendered; an upgrade fails when it does not run.
    kept = ("--set", "gateway.slot=b", "--set", "gateway.previousDeployment=gateway")
    assert [item["metadata"]["name"] for item in render(*kept) if item["kind"] == "Deployment" and
            item["metadata"]["name"].startswith("gateway")] == ["gateway-b"]
    live_ips = ("--set", "c8s.ta.cidrs={10.48.80.134/32}", "--set", "router.discovery.apiServer.address=10.48.80.136")
    for arguments, error in ((("--is-upgrade", *live_ips), "does not run"),
                             (("--set", "gateway.previousDeployment=gateway-b"), "names the Deployment of gateway.slot"),
                             (("--is-upgrade",), "router.discovery.apiServer.address"),
                             (("--is-upgrade", "--set", "router.discovery.apiServer.address=10.48.80.136"), "c8s.ta.cidrs still contains")):
        result = subprocess.run(["helm", "template", "example", str(CHART), *NEUTRAL_MODE, *kept, *arguments],
                                cwd=ROOT, text=True, capture_output=True, check=False)
        assert result.returncode and error in result.stderr, result.stderr


def check_router_slot() -> None:
    """router.slot names a second sglang-router Deployment and C8s entry next
    to the serving one; router.previousDeployment keeps the serving one during
    upgrade."""
    with tempfile.TemporaryDirectory() as directory:
        values = Path(directory) / "values.yaml"
        values.write_text(json.dumps({"router": {"slot": "b"}, "workloadOverridesEnabled": True, "workloadOverrides": {
            "Deployment/sglang-router": {"spec": {"template": {"metadata": {"annotations": {"example": "kept"}}}}}}}))
        documents = render("-f", str(values))
    deployments = {item["metadata"]["name"]: item for item in documents if item["kind"] == "Deployment"}
    assert "sglang-router" not in deployments
    slot = deployments["sglang-router-b"]
    assert slot["spec"]["selector"]["matchLabels"]["confidential.ai/router-slot"] == "b"
    assert slot["spec"]["template"]["metadata"]["labels"]["confidential.ai/router-slot"] == "b"
    assert slot["spec"]["template"]["metadata"]["annotations"]["confidential.ai/cw"] == "sglang-router-b"
    assert slot["spec"]["template"]["metadata"]["annotations"]["example"] == "kept"
    # Services keep selecting both slots (no router-slot label in Service selector).
    services = {item["metadata"]["name"]: item for item in documents if item["kind"] == "Service"}
    for svc_name in ("sglang-router", "router-headless"):
        assert "confidential.ai/router-slot" not in services[svc_name]["spec"]["selector"]
    # Outside a cluster (helm template, scripts/render-allowlist.py) the kept
    # Deployment is not rendered; an upgrade fails when it does not run.
    kept = ("--set", "router.slot=b", "--set", "router.previousDeployment=sglang-router")
    assert [item["metadata"]["name"] for item in render(*kept) if item["kind"] == "Deployment" and
            item["metadata"]["name"].startswith("sglang-router")] == ["sglang-router-b"]
    live_ips = ("--set", "c8s.ta.cidrs={10.48.80.134/32}", "--set", "router.discovery.apiServer.address=10.48.80.136")
    for arguments, error in ((("--is-upgrade", *live_ips), "does not run"),
                             (("--set", "router.previousDeployment=sglang-router-b"), "names the Deployment of router.slot")):
        result = subprocess.run(["helm", "template", "example", str(CHART), *NEUTRAL_MODE, *kept, *arguments],
                                cwd=ROOT, text=True, capture_output=True, check=False)
        assert result.returncode and error in result.stderr, result.stderr


def check_plain_http_behind_the_mesh() -> None:
    """c8s >= v0.64 (C8s #809): the per-pod mesh carries every pod-to-pod hop
    over mutual TLS and refuses its cert directory in app containers. The
    gateway serves plain HTTP on 9443 only, and no app container uses
    /etc/c8s/certs."""
    documents = render()
    gateway = Gateway(documents)
    assert gateway.env["GATEWAY_LISTEN"] == "0.0.0.0:9443"
    assert "GATEWAY_TLS_LISTEN" not in gateway.env
    assert "GATEWAY_C8S_RECEIPT_TARGETS" not in gateway.env
    policy = next(item for item in documents if item["kind"] == "NetworkPolicy"
                  and item["metadata"]["name"] == "gateway-ingress")
    assert [port["port"] for port in policy["spec"]["ingress"][0]["ports"]] == [9443]
    for document in documents:
        if document["kind"] not in {"Deployment", "StatefulSet", "DaemonSet"}:
            continue
        for container in document["spec"]["template"]["spec"]["containers"]:
            assert container["name"] not in {"ta-attest", "router-workload-proxy", "gateway-workload-proxy"}
            assert "/etc/c8s/certs" not in json.dumps(container), (document["metadata"]["name"], container["name"])
            # The mesh forwards only HTTP probes.
            for probe in ("startupProbe", "readinessProbe", "livenessProbe"):
                assert not {"tcpSocket", "grpc"} & set(container.get(probe, {})), (document["metadata"]["name"], probe)

def g7_violations(documents: list[dict], secret_reads: dict[str, list[str]]) -> list[str]:
    """Controllers that mount a hostPath volume and read c8s secrets.

    c8s allowlist rule G7 refuses a secrets grant on an entry with a host
    mount. An entry reads secrets through the c8s-volumes or c8s-secrets
    annotation, or through secretReads in its workload policy.
    """
    found = []
    for item in documents:
        if item["kind"] not in {"Deployment", "StatefulSet", "DaemonSet"}:
            continue
        controller = f"{item['kind']}/{item['metadata']['name']}"
        template = item["spec"]["template"]
        pod = template["spec"]
        host = {volume["name"] for volume in pod.get("volumes", []) if "hostPath" in volume}
        mounted = any(mount["name"] in host for field in ("initContainers", "containers")
                      for container in pod.get(field, []) for mount in container.get("volumeMounts", []))
        annotations = template.get("metadata", {}).get("annotations", {})
        reads = (secret_reads.get(controller) or "confidential.ai/c8s-volumes" in annotations
                 or "confidential.ai/c8s-secrets" in annotations)
        if mounted and reads:
            found.append(controller)
    return found


def check_model_cache() -> None:
    """From C8s v0.99.29 the worker mounts the plain models disk read-only, so the chart refuses the plain cache."""
    for name, cache, error in (
            ("enabled", {"enabled": True}, "inference.model.cache is unsupported"),
            ("old cache setting", {"enabled": False, "hostPath": "/var/lib/models/model"}, "hostPath")):
        result = subprocess.run(["helm", "template", "example", str(CHART), *NEUTRAL_MODE,
                                 "--set-json", f"inference.model.cache={json.dumps(cache)}"],
                                cwd=ROOT, text=True, capture_output=True, check=False)
        assert result.returncode != 0 and error in result.stderr, (name, result.stderr)
    templates = "".join(path.read_text() for path in (CHART / "templates").glob("*.yaml"))
    for stale in ("cache.hostPath", "$cache.hostPath", "model-cache"):
        assert stale not in templates, stale


MANIFEST = '{"schema":"confidential-benchmark/local-model-byte-manifest/v1"}\n'
DOWNLOAD_HOSTS = [{"serverName": "models.example.invalid", "address": "192.0.2.20"},
                  {"serverName": "cdn.example.invalid", "address": "192.0.2.21"}]


def download_values(**download) -> dict:
    """Values that turn on inference.model.download, with the manifest pinned by its SHA-256."""
    import hashlib
    return {"inference": {"replicas": 1, "simulator": {"validateModelMount": True}, "model": {
        "volumeNames": ["model"],
        "mountVerification": {"expectedFiles": {
            ".model-lock-local-manifest.json": hashlib.sha256(MANIFEST.encode()).hexdigest()}},
        "download": {"enabled": True, "hosts": DOWNLOAD_HOSTS, "manifest": MANIFEST, **download}}}}


def render_values(values: dict, *arguments: str, success: bool = True):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "values.yaml"
        path.write_text(yaml.safe_dump(values))
        if success:
            return render("-f", str(path), *arguments)
        result = subprocess.run(["helm", "template", "example", str(CHART), *NEUTRAL_MODE, "-f", str(path), *arguments],
                                cwd=ROOT, text=True, capture_output=True, check=False)
        assert result.returncode != 0, "the render unexpectedly succeeded"
        return result.stderr


def check_model_download() -> None:
    """inference.model.download: the worker downloads the model at each start into an emptyDir
    on its encrypted scratch disk, verifies it read-only, and reaches only the pinned source."""
    import hashlib
    admission = runpy.run_path(str(ROOT / "scripts/check-c8s-admission.py"))
    pin = hashlib.sha256(MANIFEST.encode()).hexdigest()
    for mode in ("simulator", "model"):
        documents = render_values(download_values(), "--set", f"inference.mode={mode}",
                                  "--set", "inference.gpusPerReplica=1", "--set", "inference.gpuArchitectures={BLACKWELL}")
        worker = next(item for item in documents if item["kind"] == "StatefulSet"
                      and item["metadata"]["name"] == "inference-worker")
        template = worker["spec"]["template"]
        pod = template["spec"]
        assert "confidential.ai/c8s-volumes" not in template["metadata"]["annotations"], mode
        assert pod["hostAliases"] == [{"ip": host["address"], "hostnames": [host["serverName"]]}
                                      for host in DOWNLOAD_HOSTS], mode
        assert "initContainers" not in pod, "the C8s worker grants the exits only to running main containers"
        container = pod["containers"][0]
        shell, flag, script, name = container["command"]
        assert (shell, flag, name) == ("/bin/sh", "-c", "sh")
        # Two sources: fetch-model tries each in order until one gives every byte.
        assert script.startswith("trap 'kill $f 2>/dev/null; wait $f; exit 143' TERM INT; "
                                 "for e in https://models.example.invalid https://cdn.example.invalid; do "), script
        assert ("/usr/local/bin/fetch-model --endpoint=$e fetch "
                f"--path=/mnt/c8s-data/model-download --manifest=/mnt/c8s-data/model-manifest/manifest.json "
                f"--manifest-sha256={pin} --revision-metadata=.model-lock-local-manifest.json &") in script
        assert '[ -z "$f" ] || exit 1; trap - TERM INT; exec "$@"' in script
        assert script.endswith('exec "$@"')
        assert container["args"][:3] == ["/usr/local/bin/wait-for-model", "--path=/mnt/c8s-data/models/model",
                                         "--plain-cache"], container["args"][:3]
        assert container["volumeMounts"][1:] == [
            {"name": "model-download", "mountPath": "/mnt/c8s-data/model-download"},
            {"name": "model-download", "mountPath": "/mnt/c8s-data/models/model", "readOnly": True},
            {"name": "model-manifest", "mountPath": "/mnt/c8s-data/model-manifest", "readOnly": True}]
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        # A default-medium emptyDir: the worker places it on its encrypted scratch disk.
        assert volumes["model-download"] == {"name": "model-download", "emptyDir": {"sizeLimit": "512Gi"}}
        assert volumes["model-manifest"]["configMap"] == {"name": "model-manifest"}
        manifest = next(item for item in documents if item["kind"] == "ConfigMap"
                        and item["metadata"]["name"] == "model-manifest")
        assert manifest["data"] == {"manifest.json": MANIFEST}
        policy = next(item for item in documents if item["kind"] == "NetworkPolicy"
                      and item["metadata"]["name"] == "inference-worker-model-download")["spec"]
        assert policy["egress"] == [{"to": [{"ipBlock": {"cidr": "192.0.2.20/32"}}, {"ipBlock": {"cidr": "192.0.2.21/32"}}],
                                     "ports": [{"protocol": "TCP", "port": 443}]}]
        assert admission["refusals"](documents) == [], mode
    # Off by default: no download object renders.
    plain = render()
    assert not any(item["metadata"]["name"] in {"model-manifest", "inference-worker-model-download"} for item in plain)
    for name, values, error in (
            ("manifest pin", download_values(manifest=MANIFEST + " "), "does not match the pinned SHA-256"),
            ("no source", download_values(hosts=[]), "hosts"),
            ("no manifest", download_values(manifest=""), "manifest"),
            ("too many exits", download_values(hosts=[{"serverName": f"h{i}.example.invalid", "address": f"192.0.2.{i}"}
                                                      for i in range(9)]), "hosts"),
            ("not an address", download_values(hosts=[{"serverName": "models.example.invalid", "address": "models"}]), "address"),
            ("size", download_values(sizeLimit="512G"), "sizeLimit")):
        assert error in render_values(values, success=False), name


def check_model_download_sources() -> None:
    """One source keeps the one fetch-model command; distinct sources are tried in order, each with its own
    scheme on the one exit port. The same server name twice is one source."""
    import hashlib
    pin = hashlib.sha256(MANIFEST.encode()).hexdigest()
    single = [{"serverName": "models.example.invalid", "address": "192.0.2.20"}]
    for hosts, download, expected in (
            (single, {}, None),
            (single + [{"serverName": "models.example.invalid", "address": "192.0.2.21"}], {}, None),
            ([{"serverName": "model-cache.example.invalid", "address": "10.95.0.80", "scheme": "http"}] + single, {},
             "http://model-cache.example.invalid https://models.example.invalid"),
            ([{"serverName": "mirror.example.invalid", "address": "10.48.176.17", "scheme": "http", "port": 8080}]
             + single, {}, "http://mirror.example.invalid:8080 https://models.example.invalid"),
            ([{"serverName": "model-cache.example.invalid", "address": "10.95.0.80"}] + single, {"scheme": "http"},
             "http://model-cache.example.invalid http://models.example.invalid")):
        documents = render_values(download_values(hosts=hosts, **download), "--set", "inference.mode=model",
                                  "--set", "inference.gpusPerReplica=1", "--set", "inference.gpuArchitectures={BLACKWELL}")
        worker = next(item for item in documents if item["kind"] == "StatefulSet"
                      and item["metadata"]["name"] == "inference-worker")
        script = worker["spec"]["template"]["spec"]["containers"][0]["command"][2]
        if expected is None:
            scheme = download.get("scheme", "https")
            assert script == ("trap 'kill $f 2>/dev/null; wait $f; exit 143' TERM INT; /usr/local/bin/fetch-model "
                              f"--endpoint={scheme}://models.example.invalid fetch --path=/mnt/c8s-data/model-download "
                              "--manifest=/mnt/c8s-data/model-manifest/manifest.json "
                              f"--manifest-sha256={pin} --revision-metadata=.model-lock-local-manifest.json & f=$!; "
                              'wait $f || exit $?; trap - TERM INT; exec "$@"'), script
        else:
            assert f"for e in {expected}; do " in script, script
    hosts = [{"serverName": "c.example.invalid", "address": "10.95.0.80", "scheme": "ftp"}]
    assert "scheme" in render_values(download_values(hosts=hosts), success=False)
    # Each host's port: one NetworkPolicy rule per port, with the addresses of that port.
    hosts = [{"serverName": "mirror.example.invalid", "address": "10.48.176.17", "scheme": "http"}] + single
    documents = render_values(download_values(hosts=hosts), "--set", "inference.mode=model",
                              "--set", "inference.gpusPerReplica=1", "--set", "inference.gpuArchitectures={BLACKWELL}")
    policy = next(item for item in documents if item["kind"] == "NetworkPolicy"
                  and item["metadata"]["name"] == "inference-worker-model-download")["spec"]
    assert policy["egress"] == [
        {"to": [{"ipBlock": {"cidr": "10.48.176.17/32"}}], "ports": [{"protocol": "TCP", "port": 80}]},
        {"to": [{"ipBlock": {"cidr": "192.0.2.20/32"}}], "ports": [{"protocol": "TCP", "port": 443}]}], policy
    check_model_download_fallback_runs()


def check_model_download_fallback_runs() -> None:
    """Run the rendered two-source command with a fetch-model stub: the sources go in order, the first
    success stops the loop and starts the check, all failures exit 1 without the check, and TERM stops
    the running fetch at once without trying the next source."""
    import os
    import signal
    import time
    hosts = [{"serverName": "cache.example.invalid", "address": "10.95.0.80", "scheme": "http"},
             {"serverName": "models.example.invalid", "address": "192.0.2.20"}]
    documents = render_values(download_values(hosts=hosts), "--set", "inference.mode=model",
                              "--set", "inference.gpusPerReplica=1", "--set", "inference.gpuArchitectures={BLACKWELL}")
    worker = next(item for item in documents if item["kind"] == "StatefulSet"
                  and item["metadata"]["name"] == "inference-worker")
    script = worker["spec"]["template"]["spec"]["containers"][0]["command"][2]
    with tempfile.TemporaryDirectory() as directory:
        log = Path(directory) / "log"
        stub = Path(directory) / "fetch-model"
        stub.write_text('#!/bin/sh\nendpoint=${1#--endpoint=}\necho "fetch $endpoint" >> "$LOG"\n'
                        'case " $FAIL " in *" $endpoint "*) exit 7;; esac\n'
                        '[ -n "$SLEEP" ] && exec sleep "$SLEEP"\nexit 0\n')
        stub.chmod(0o755)
        runnable = script.replace("/usr/local/bin/fetch-model", str(stub))
        cache, server = "http://cache.example.invalid", "https://models.example.invalid"

        def run(fail: str = "", sleep: str = "") -> tuple[int, list[str]]:
            log.write_text("")
            env = {**os.environ, "LOG": str(log), "FAIL": fail, "SLEEP": sleep}
            done = subprocess.run(["/bin/sh", "-c", runnable, "sh", "sh", "-c", f'echo check >> "{log}"'],
                                  env=env, capture_output=True, text=True, timeout=30)
            return done.returncode, log.read_text().split("\n")[:-1]

        assert run() == (0, [f"fetch {cache}", "check"])
        assert run(fail=cache) == (0, [f"fetch {cache}", f"fetch {server}", "check"])
        assert run(fail=f"{cache} {server}") == (1, [f"fetch {cache}", f"fetch {server}"])
        log.write_text("")
        process = subprocess.Popen(["/bin/sh", "-c", runnable, "sh", "sh", "-c", f'echo check >> "{log}"'],
                                   env={**os.environ, "LOG": str(log), "FAIL": "", "SLEEP": "30"})
        for _ in range(100):
            if log.read_text():
                break
            time.sleep(0.05)
        time.sleep(0.2)
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=10) == 143
        assert log.read_text().split("\n")[:-1] == [f"fetch {cache}"], log.read_text()


def check_model_download_scheme() -> None:
    """A plain HTTP model server: the byte manifest, not TLS, pins the model bytes.

    The scheme and port set the fetch-model endpoint and the port of the
    model-download NetworkPolicy (the allowlist exit port)."""
    for download, endpoint, port in (
            ({}, "https://models.example.invalid", 443),
            ({"scheme": "https", "port": 8443}, "https://models.example.invalid:8443", 8443),
            ({"scheme": "http"}, "http://models.example.invalid", 80),
            ({"scheme": "http", "port": 80}, "http://models.example.invalid", 80),
            ({"scheme": "http", "port": 8080}, "http://models.example.invalid:8080", 8080)):
        documents = render_values(download_values(hosts=DOWNLOAD_HOSTS[:1], **download), "--set", "inference.mode=model",
                                  "--set", "inference.gpusPerReplica=1", "--set", "inference.gpuArchitectures={BLACKWELL}")
        worker = next(item for item in documents if item["kind"] == "StatefulSet"
                      and item["metadata"]["name"] == "inference-worker")
        container = worker["spec"]["template"]["spec"]["containers"][0]
        script = container["command"][2]
        assert f"/usr/local/bin/fetch-model --endpoint={endpoint} fetch " in script, (download, script)
        # The manifest pin and the second byte check stay whatever the scheme.
        assert "--manifest-sha256=" in script
        assert "--plain-cache" in container["args"]
        policy = next(item for item in documents if item["kind"] == "NetworkPolicy"
                      and item["metadata"]["name"] == "inference-worker-model-download")["spec"]
        assert policy["egress"][0]["ports"] == [{"protocol": "TCP", "port": port}], download
    for name, download, error in (
            ("scheme", {"scheme": "ftp"}, "scheme"),
            ("port", {"port": 70000}, "port")):
        assert error in render_values(download_values(**download), success=False), name


def check_model_verity_root() -> None:
    """mountVerification.check root: wait-for-model checks the pinned verity root hash of the C8s volume."""
    root = "c" * 64
    model = ("--set", "inference.mode=model", "--set", "inference.gpusPerReplica=1",
             "--set", "inference.gpuArchitectures={BLACKWELL}")

    def gate(check: str) -> list[str]:
        values = {"inference": {"replicas": 1, "model": {"mountVerification": {"check": check, "verityRootHash": root}}}}
        (worker,) = [item for item in render_values(values, *model) if item["kind"] == "StatefulSet"]
        return worker["spec"]["template"]["spec"]["containers"][0]["args"]

    assert not any(arg.startswith("--expected-verity-root") for arg in gate("bytes"))
    args = gate("root")
    assert f"--expected-verity-root={root}" in args[:args.index("--")], args
    no_hash = {"inference": {"replicas": 1, "model": {"mountVerification": {"check": "root"}}}}
    assert "needs verityRootHash" in render_values(no_hash, *model, success=False)
    download = download_values()
    download["inference"]["model"]["mountVerification"].update({"check": "root", "verityRootHash": root})
    assert "not inference.model.download" in render_values(download, *model, success=False)
    assert "check" in render_values({"inference": {"model": {"mountVerification": {"check": "none"}}}}, *model,
                                    success=False)


def check_front_door_namespace() -> None:
    # From c8s v0.66.0 the router runs in its own namespace, c8s-router.
    documents = [item for item in yaml.safe_load_all(helm('template', 'confidential-inference', str(CHART),
        '--namespace', 'confidential-inference', '-f', str(ROOT/'tests/fixtures/deployments/production-values.yaml'),
        '-f', str(ROOT/'tests/release-v1/fixtures/release-values.yaml'),
        '--set', 'frameworkRelease.name=v0.14.18', '--set', 'c8s.frontDoorNamespace=c8s-router')) if item]
    policies = {d['metadata']['name']: d for d in documents if d['kind'] == 'NetworkPolicy'}
    peer = policies['gateway-ingress']['spec']['ingress'][0]['from'][0]
    assert peer['namespaceSelector']['matchLabels'] == {'kubernetes.io/metadata.name': 'c8s-router'}
    assert any(peer.get('namespaceSelector', {}).get('matchLabels') == {'kubernetes.io/metadata.name': 'c8s-router'}
               for rule in policies['gateway-to-router']['spec']['egress'] for peer in rule.get('to', []))


def check_c8s_admission() -> None:
    """Every example deployment renders pods C8s worker admission accepts (scripts/check-c8s-admission.py)."""
    admission = runpy.run_path(str(ROOT / "scripts/check-c8s-admission.py"))
    release = ("--namespace", "confidential-inference", "-f", "tests/fixtures/deployments/production-values.yaml",
               "-f", "tests/release-v1/fixtures/release-values.yaml",
               "--set", "frameworkRelease.name=v0.14.18")
    for profile in ((), release, (*release, "-f", "tests/fixtures/deployments/staging-values.yaml"),
                    ("--values", "tests/api/values-sglang.yaml"),
                    ("--set", "nodeExporter.enabled=true", "--set", "c8s.ta.cidrs={198.51.100.4/32}")):
        found = admission["refusals"](render(*profile))
        assert found == [], (profile, found)

    def pod(container: dict, spec: dict | None = None) -> dict:
        return {"kind": "Pod", "metadata": {"name": "p", "annotations": {"confidential.ai/cw": "p"}},
                "spec": {**(spec or {}), "containers": [{"name": "app", **container}]}}

    user = {"securityContext": {"runAsUser": 1001}}
    tests = {
        # The refusals of 2026-10-22 staging.
        "tcpSocket probe": (pod({**user, "readinessProbe": {"tcpSocket": {"port": 1}}}), ["tcpSocket"]),
        "slow probe": (pod({**user, "livenessProbe": {"httpGet": {"port": 8080, "path": "/health"},
                                                     "timeoutSeconds": 10}}), ["timeoutSeconds 10"]),
        "credential mount": (pod({**user, "volumeMounts": [{"name": "certs", "mountPath": "/etc/c8s/certs"}]}),
                             ["/etc/c8s/certs"]),
        "privileged": (pod({"securityContext": {"runAsUser": 1001, "privileged": True}}), ["privileged: true"]),
        "privilege escalation": (pod({"securityContext": {"runAsUser": 1001, "allowPrivilegeEscalation": True}}),
                                 ["allowPrivilegeEscalation: true"]),
        "undeclarable capability": (pod({"securityContext": {"runAsUser": 1001, "capabilities": {"add": ["net_raw"]}}}),
                                    ["capability net_raw"]),
        "declarable capability": (pod({"securityContext": {"runAsUser": 1001, "capabilities": {"add": ["SYS_ADMIN"]}}}),
                                  []),
        "container root": (pod({"securityContext": {"runAsUser": 0}}), ["runAsUser: 0"]),
        "pod root": (pod({}, {"securityContext": {"runAsUser": 0}}), ["runAsUser: 0"]),
        "container overrides pod root": (pod(user, {"securityContext": {"runAsUser": 0}}), []),
        "no user": (pod({}), ["sets no runAsUser"]),
        "reserved gid": (pod({"securityContext": {"runAsUser": 1001, "runAsGroup": 1338}}), ["runAsGroup 1338"]),
        "reserved pod uid": (pod({}, {"securityContext": {"runAsUser": 1337}}), ["runAsUser 1337"]),
        "container overrides reserved pod ids": (
            pod({"securityContext": {"runAsUser": 1001, "runAsGroup": 1001}},
                {"securityContext": {"runAsUser": 1337, "runAsGroup": 1338}}), []),
        "reserved fsGroup":(pod(user, {"securityContext": {"fsGroup": 1337}}), ["fsGroup 1337"]),
        "exec probe": (pod({**user, "readinessProbe": {"exec": {"command": ["true"]}}}), ["exec probes"]),
        "exec hook": (pod({**user, "lifecycle": {"preStop": {"exec": {"command": ["true"]}}}}), ["exec lifecycle hook"]),
        "terminal": (pod({**user, "tty": True}), ["tty: true"]),
        "stdin": (pod({**user, "stdin": True, "stdinOnce": True}), ["stdin: true"]),
        "init container stdin": (pod(user, {"initContainers": [{"name": "init", **user, "stdin": True}]}),
                                 ["container init: sets stdin: true"]),
        "terminal and stdin off": (pod({**user, "tty": False, "stdin": False}), []),
    }
    for name, (document, expected) in tests.items():
        found = admission["refusals"]([document])
        assert len(found) == len(expected) and all(want in line for want, line in zip(expected, found)), (name, found)

    deny = {"kind": "NetworkPolicy", "metadata": {"name": "deny"},
            "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{"ports": [{"port": 443}]}]}}
    ta = {"kind": "NetworkPolicy", "metadata": {"name": "cds"},
           "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": [
               {"to": [{"ipBlock": {"cidr": "198.51.100.4/32"}}], "ports": [{"protocol": "TCP", "port": 8443}]}]}}
    restricted = pod(user)
    found = admission["refusals"]([restricted, deny])
    assert len(found) == 1 and "Trust Authority on TCP 8443" in found[0], found
    assert admission["refusals"]([restricted, deny, ta]) == []
    assert len(admission["refusals"]([restricted, deny, ta], 9443)) == 1

TELEMETRY = (
    "--set", "telemetry.enabled=true",
    "--set", "telemetry.deployment=test-deployment",
    "--set", "telemetry.relay.serverName=relay.example.com",
    "--set", "telemetry.relay.address=203.0.113.7",
    "--set", "telemetry.metrics.tenantId=00000000-0000-0000-0000-000000000001",
    "--set", "telemetry.metrics.clientId=00000000-0000-0000-0000-000000000002",
    "--set", "telemetry.metrics.dataCollectionRule=dcr-" + "0" * 32,
)


def collector_config(documents: list[dict]) -> dict:
    """The telemetry collector's pipeline, which is its one argument."""
    collector = next(item for item in documents
                     if item["kind"] == "Deployment" and item["metadata"]["name"] == "telemetry-collector")
    (argument,) = collector["spec"]["template"]["spec"]["containers"][0]["args"]
    assert argument.startswith("--config=yaml:")
    return json.loads(argument.removeprefix("--config=yaml:"))


def check_log_privacy(config: dict) -> None:
    """Logs leave with no attribute, no body that is not a reviewed record, no address, and whole-second times.

    tests/telemetry/test_collector.py runs the same statements in the pinned
    collector; this check needs no container.
    """
    statements = config["processors"]["transform/logs"]["log_statements"]
    expected = [
        'keep_keys(resource.attributes, ["service.name", "k8s.namespace.name", "k8s.pod.name", "k8s.container.name"])',
        "keep_keys(log.attributes, [])",
        "keep_keys(instrumentation_scope.attributes, [])",
        'set(log.cache["b"], ParseJSON(log.body)) where IsString(log.body) and IsMatch(log.body, "^[{]")',
    ]
    assert statements[0] == expected[0] and all(item in statements for item in expected), statements
    # A sender names its source and its pod: neither is taken on trust.
    assert statements[1].startswith('set(resource.attributes["service.name"], "unlisted") where not ('), statements[1]
    namespaces = [item for item in statements if item.startswith('delete_key(resource.attributes, "k8s.namespace.name")')]
    assert any(item.endswith('"^(default|c8s-system|c8s-router)$")') for item in namespaces), namespaces
    # A record keeps its time and its body: every other field is cleared.
    for path in ("log.severity_text", "log.severity_number", "log.trace_id", "log.span_id", "log.flags",
                 "log.event_name", "instrumentation_scope.name", "instrumentation_scope.version",
                 "instrumentation_scope.schema_url", "resource.schema_url"):
        assert any(item.startswith(f"set({path}, ") and " where " not in item for item in statements), path
    assert config["processors"]["transform/logs"]["error_mode"] == "silent"
    # A body leaves only when a source's keep rule marks it; every other body is replaced.
    keeps = [item for item in statements if item.startswith('set(log.cache["keep"], true) where ')]
    sources = [re.match(r'.*?resource\.attributes\["service\.name"\] == "([a-z0-9-]+)"', item).group(1) for item in keeps]
    assert sources == ["gateway", "inference-pair", "inference-worker", "sglang-router", "c8s",
                       "telemetry-collector", "node-log-agent"], sources
    keep_body = 'set(log.body, String(log.cache["b"])) where log.cache["keep"] == true'
    drop_body = 'set(log.body, "[body dropped: not a reviewed record]") where log.cache["keep"] != true'
    assert statements.index(keep_body) < statements.index(drop_body)
    # Each source keeps only its listed keys.
    trims = [item for item in statements if item.startswith('keep_keys(log.cache["b"], ')]
    assert len(trims) == len(sources)
    for item in trims:
        keys = json.loads(item.split(", ", 1)[1].split("]", 1)[0] + "]")
        assert not set(keys) & {"prompt", "message", "messages", "client", "user_agent", "authorization", "url",
                                "request", "body", "error", "path", "key_id"}, keys
    gateway = keeps[0].split(" and (", 1)[1].removesuffix(")").split(" or ")
    assert all(re.fullmatch(r'log\.cache\["b"\]\["event"\] == "[a-z_][A-Za-z0-9 ,;:_]*"', item) for item in gateway), gateway
    assert "key_id" not in keeps[0] and "prompt" not in keeps[0]
    assert any(item.startswith('replace_pattern(log.body, "(?i)bearer') for item in statements)
    assert sum(item.endswith('"[ip]")') for item in statements) == 2
    assert statements[-2:] == ['set(log.time, TruncateTime(log.time, Duration("1s")))',
                               'set(log.observed_time, TruncateTime(log.observed_time, Duration("1s")))']
    logs = config["service"]["pipelines"]["logs"]
    assert logs["receivers"] == ["otlp/agents"] and logs["exporters"] == ["otlphttp/loki"]
    assert logs["processors"].index("transform/logs") < logs["processors"].index("batch")
    assert "resource/logs" in logs["processors"]
    agents = config["service"]["pipelines"]["metrics/agents"]
    assert agents["receivers"] == ["otlp/agents"]
    # The agents' port takes OTLP/HTTP only; the workers' gRPC port feeds the traces pipeline only.
    assert set(config["receivers"]["otlp/agents"]["protocols"]) == {"http"}
    traces = config["service"]["pipelines"].get("traces")
    assert ("otlp/traces" in config["receivers"]) == (traces is not None)
    if traces:
        assert traces["receivers"] == ["otlp/traces"]
        assert set(config["receivers"]["otlp/traces"]["protocols"]) == {"grpc"}
    assert "otlp" not in config["receivers"]
    assert agents["processors"][1:3] == ["filter/agent-metrics", "transform/agent-metrics"]
    # No processor adds Kubernetes or peer attributes, and the receiver keeps no client metadata.
    assert not any(name.startswith(("k8sattributes", "resourcedetection")) for name in config["processors"])
    assert "include_metadata" not in json.dumps(config["receivers"])
    assert config["connectors"]["spanmetrics"]["dimensions"] == []
    # No metric label that names an address or a client leaves.
    labels = config["processors"]["transform/metrics"]["metric_statements"][0]
    assert not re.search(r'"[^"]*(addr|address|client|peer|_ip|ip_|forwarded)[^"]*"', labels, re.I), labels


def node_log_agent(documents: list[dict]) -> tuple[dict, dict]:
    """The node log agent's DaemonSet and its pipeline, which is its one argument."""
    agent = next(item for item in documents
                 if item["kind"] == "DaemonSet" and item["metadata"]["name"] == "node-log-agent")
    (argument,) = agent["spec"]["template"]["spec"]["containers"][0]["args"]
    assert argument.startswith("--config=yaml:")
    return agent, json.loads(argument.removeprefix("--config=yaml:"))


def check_node_log_agent() -> None:
    """The agent reads the pod logs read-only, has no exit, no secret and no API token, and sends only to the collector.

    Acceptance criteria 6 and 7 of docs/plans/logging-acceptance.md, as far
    as a render shows them. tests/telemetry/test_node_log_agent.py runs the
    pipeline in the pinned collector.
    """
    assert not any(item["kind"] == "DaemonSet" for item in render())
    documents = render(*TELEMETRY, "--set", "deployment=staging-0123456789ab")
    agent, config = node_log_agent(documents)
    template = agent["spec"]["template"]
    pod = template["spec"]
    assert template["metadata"]["annotations"] == {"confidential.ai/cw": "node-log-agent"}
    assert pod["automountServiceAccountToken"] is False and pod["enableServiceLinks"] is False
    assert pod["hostname"] == "node-log-agent"
    assert not pod.get("hostAliases") and not pod.get("hostNetwork") and not pod.get("hostPID")
    assert pod["securityContext"]["runAsNonRoot"] is True and pod["securityContext"]["runAsUser"] != 0
    assert pod["securityContext"]["supplementalGroups"] == [0]
    (container,) = pod["containers"]
    collector = next(item for item in documents
                     if item["kind"] == "Deployment" and item["metadata"]["name"] == "telemetry-collector")
    assert container["image"] == collector["spec"]["template"]["spec"]["containers"][0]["image"]
    assert PINNED.match(container["image"])
    assert container["env"] == [{"name": "NODE_NAME", "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}}}]
    assert container["securityContext"]["readOnlyRootFilesystem"] is True
    assert container["securityContext"]["capabilities"] == {"drop": ["ALL"]}
    assert all("hostPort" not in port for port in container.get("ports", []))
    volumes = {volume["name"]: volume for volume in pod["volumes"]}
    assert set(volumes) == {"pod-logs", "state"}, "no secret, configMap or other host path"
    assert volumes["pod-logs"]["hostPath"] == {"path": "/var/log/pods", "type": "Directory"}
    assert volumes["state"]["emptyDir"]["medium"] == "Memory"
    mounts = {mount["name"]: mount for mount in container["volumeMounts"]}
    assert mounts["pod-logs"] == {"name": "pod-logs", "mountPath": "/var/log/pods", "readOnly": True}
    # One exporter, to the collector over the mesh.
    assert set(config["exporters"]) == {"otlphttp/collector"}
    assert (config["exporters"]["otlphttp/collector"]["endpoint"]
            == "http://telemetry-collector.default.svc.cluster.local:4318")
    assert set(config["receivers"]) == {"filelog", "prometheus/self"}
    assert config["receivers"]["filelog"]["include"] == ["/var/log/pods/*/*/*.log"]
    assert config["processors"]["transform/classify"]["error_mode"] == "silent"
    # The ordered errorClasses render as first-match OTTL set statements in the
    # declared precedence, each with a valid RE2 pattern, then the unknown
    # fallback. A container is not needed to pin this (and `error_mode: silent`
    # would otherwise drop a mistyped pattern without failing a test).
    classify = config["processors"]["transform/classify"]["log_statements"]
    error_sets = [s for s in classify
                  if 'set(log.cache["out"]["error_class"]' in s and "IsMatch" in s]
    codes = [re.search(r'"error_class"\], "([a-z_]+)"', s).group(1) for s in error_sets]
    assert codes == ["connection_refused", "connection_reset", "timeout", "dns",
                     "tls", "eof", "protocol", "response_too_large", "canceled"], codes
    for statement in error_sets:
        pattern = re.search(r'IsMatch\(log\.cache\["r"\]\["error"\], (".*")\)\s*$', statement)
        re.compile(json.loads(pattern.group(1)))  # raises on an invalid RE2 pattern
    unknown = [s for s in classify
               if 'set(log.cache["out"]["error_class"], "unknown")' in s]
    assert len(unknown) == 1 and "IsMatch" not in unknown[0], unknown
    assert classify.index(unknown[0]) > classify.index(error_sets[-1])
    pipelines = config["service"]["pipelines"]
    assert pipelines["logs"]["processors"][:2] == ["filter/unreviewed", "transform/egress"]
    assert pipelines["logs/read"]["exporters"] == ["count", "forward/kept"]
    assert "keep_keys(log.attributes, [])" in config["processors"]["transform/egress"]["log_statements"]
    # Network: egress only to the collector's OTLP port; the collector takes OTLP/HTTP only from the agents.
    policies = {item["metadata"]["name"]: item["spec"] for item in documents if item["kind"] == "NetworkPolicy"}
    paths = policies["node-log-agent-paths"]
    assert "ingress" not in paths and paths["policyTypes"] == ["Ingress", "Egress"]
    assert paths["egress"] == [{"to": [{"podSelector": {"matchLabels": {
        "app.kubernetes.io/component": "telemetry-collector"}}}], "ports": [{"protocol": "TCP", "port": 4318}]}]
    otlp = [rule for rule in policies["telemetry-collector-paths"]["ingress"]
            if {"protocol": "TCP", "port": 4318} in rule["ports"]]
    assert otlp == [{"from": [{"podSelector": {"matchLabels": {"app.kubernetes.io/component": "node-log-agent"}}}],
                     "ports": [{"protocol": "TCP", "port": 4318}]}], otlp
    # The gateway no longer sends logs itself.
    gateway = next(item for item in documents if item["kind"] == "Deployment" and item["metadata"]["name"] == "gateway")
    assert not any(env["name"].startswith("OTEL_")
                   for env in gateway["spec"]["template"]["spec"]["containers"][0].get("env", []))
    # telemetry.nodeAgent.kernelLog adds one read-only host path, the C8s
    # worker's kernel-log directory, and one receiver of its one file.
    kernel_agent, kernel_config = node_log_agent(render(*TELEMETRY, "--set", "deployment=staging-0123456789ab",
                                                        "--set", "telemetry.nodeAgent.kernelLog=true"))
    kernel_pod = kernel_agent["spec"]["template"]["spec"]
    kernel_volumes = {volume["name"]: volume for volume in kernel_pod["volumes"]}
    assert set(kernel_volumes) == {"pod-logs", "state", "kernel-log"}
    assert kernel_volumes["kernel-log"]["hostPath"] == {"path": "/var/log/c8s-kernel", "type": "DirectoryOrCreate"}
    assert {"name": "kernel-log", "mountPath": "/var/log/c8s-kernel", "readOnly": True} in (
        kernel_pod["containers"][0]["volumeMounts"])
    assert kernel_config["receivers"]["filelog/kernel"]["include"] == ["/var/log/c8s-kernel/kernel.log"]
    assert kernel_config["service"]["pipelines"]["logs/read"]["receivers"] == ["filelog", "filelog/kernel"]
    assert set(kernel_config["exporters"]) == {"otlphttp/collector"}
    # Staging and production log alike: the pipelines differ only in the identity labels.
    other = render(*TELEMETRY, "--set", "deployment=production-fedcba987654", "--set", "environment=production")
    assert node_log_agent(other)[1] == config

    def neutral(text: str) -> str:
        for old, new in (("production-fedcba987654", "D"), ("staging-0123456789ab", "D"),
                         ('\\"production\\"', '\\"E\\"'), ('\\"example\\"', '\\"E\\"')):
            text = text.replace(old, new)
        return text

    logs = json.dumps(collector_config(documents)["processors"]["transform/logs"])
    assert neutral(logs) == neutral(json.dumps(collector_config(other)["processors"]["transform/logs"]))


def check_telemetry_collector() -> None:
    """One stock collector is the only pod with an exit, and its argument pins what leaves."""
    assert not any(item["metadata"]["name"].startswith("telemetry-") for item in render())
    helm("template", "example", str(CHART), *NEUTRAL_MODE, "--set", "telemetry.enabled=true", success=False)

    documents = render(*TELEMETRY, "--set", "telemetry.traces.enabled=true")
    pods = {item["metadata"]["name"]: item["spec"]["template"]["spec"] for item in documents
            if item["kind"] in {"Deployment", "StatefulSet"}}
    # The collector, (stateless, #223) the gateway and the router (the API
    # server, for service discovery) are the only pods with an exit; each
    # exit is a hostAliases address. The collector's and the gateway's have
    # their one ipBlock; the router's API server is a node, so its rule names
    # only the port. The Trust Authority rule on TCP 8443 is the only other ipBlock.
    exits = {name for name, pod in pods.items() if pod.get("hostAliases")}
    assert "telemetry-collector" in exits and exits <= {"telemetry-collector", "gateway", "sglang-router"}, exits
    collector = pods["telemetry-collector"]
    assert collector["hostAliases"] == [{"ip": "203.0.113.7", "hostnames": ["relay.example.com"]}]
    assert PINNED.match(collector["containers"][0]["image"])
    assert "env" not in collector["containers"][0]
    assert collector["automountServiceAccountToken"] is False
    # C8s #1049: an entry with egress has no host mount and a fixed argv.
    assert not any("hostPath" in volume for volume in collector.get("volumes", []))
    assert all("args" in container for container in collector["containers"])
    for pod in (collector, pods["gateway"]):
        # Per-pod mesh: no app container mounts the c8s certificate volume.
        assert not any(mount["mountPath"] == "/etc/c8s/certs"
                       for container in pod["containers"] for mount in container.get("volumeMounts", []))
    policies = {item["metadata"]["name"]: item for item in documents if item["kind"] == "NetworkPolicy"}
    blocks = [peer["ipBlock"]["cidr"] for policy in policies.values()
              for rule in policy["spec"].get("egress", []) if {"protocol": "TCP", "port": 8443} not in rule.get("ports", [])
              for peer in rule.get("to", []) if "ipBlock" in peer]
    addresses = {alias["ip"] + "/32" for name in exits - {"sglang-router"} for alias in pods[name]["hostAliases"]}
    assert sorted(blocks) == sorted(addresses) and "203.0.113.7/32" in blocks, blocks

    config = collector_config(documents)
    relay = "https://relay.example.com/"
    assert config["exporters"]["prometheusremotewrite"]["endpoint"].startswith(relay + "prometheus/")
    assert config["exporters"]["otlphttp/loki"]["logs_endpoint"] == relay + "otlp/v1/logs"
    assert config["extensions"]["oauth2client"]["token_url"].startswith(relay + "entra/")
    jobs = config["receivers"]["prometheus"]["config"]["scrape_configs"]
    assert [job["job_name"] for job in jobs] == ["gateway", "sglang-router", "inference-worker", "otelcol"]
    assert jobs[2]["relabel_configs"][-1] == {"source_labels": ["replica"], "target_label": "job"}
    assert jobs[2]["dns_sd_configs"] == [
        {"names": ["_inference._tcp.inference-workers.default.svc.cluster.local"], "type": "SRV"}]
    more = render(*TELEMETRY, "--set", "telemetry.traces.enabled=true", "--set", "inference.replicas=5")
    assert collector_config(more) == config
    # The collector scrapes its own otelcol_* metrics on loopback; every
    # series carries `cluster` (kube-state-metrics has its own `deployment`).
    assert jobs[-1]["static_configs"][0]["targets"] == ["127.0.0.1:8888"]
    assert config["service"]["telemetry"]["metrics"]["readers"][0]["pull"]["exporter"]["prometheus"] == {
        "host": "127.0.0.1", "port": 8888}
    labels = config["exporters"]["prometheusremotewrite"]["external_labels"]
    assert labels["cluster"] == "test-deployment" and "deployment" not in labels
    # Without a deployment value (this render) there is no deployment_name; the render tool sets it.
    assert "deployment_name" not in labels
    named = collector_config(render(*TELEMETRY, "--set", "deployment=staging-0123456789ab"))
    assert named["exporters"]["prometheusremotewrite"]["external_labels"]["deployment_name"] == "staging-0123456789ab"
    override = render(*TELEMETRY, "--set", "environment=candidate,deployment=candidate-a",
                      "--set", "telemetry.identity.environment=production,telemetry.identity.deploymentName=prod-a")
    expected = render(*TELEMETRY, "--set", "environment=production,deployment=prod-a")
    assert collector_config(override) == collector_config(expected)
    identity = collector_config(override)["exporters"]["prometheusremotewrite"]["external_labels"]
    assert identity["environment"] == "production" and identity["deployment_name"] == "prod-a"
    assert identity["cluster"] == "test-deployment"
    assert Gateway(override).env["DEPLOYMENT_ENVIRONMENT"] == "candidate"
    assert node_log_agent(override)[1] == node_log_agent(expected)[1]
    assert Gateway(override).env == Gateway(render(*TELEMETRY, "--set", "environment=candidate,deployment=candidate-a")).env
    # gateway.deploymentEnvironment changes the gateway's environment alone: no pod label of another workload.
    labelled = render(*TELEMETRY, "--set", "environment=candidate,deployment=candidate-a,gateway.deploymentEnvironment=production")
    assert Gateway(labelled).env["DEPLOYMENT_ENVIRONMENT"] == "production"
    plain = render(*TELEMETRY, "--set", "environment=candidate,deployment=candidate-a")
    changed = [(a["kind"], a["metadata"]["name"]) for a, b in zip(plain, labelled) if a != b]
    assert changed == [("Deployment", "gateway")], changed
    for bad in ("telemetry.identity.environment=bad/name", "telemetry.identity.deploymentName=UPPER",
                "telemetry.metrics.ingest.serverName=e-test.ingest.example.com,telemetry.metrics.ingest.address=203.0.113.9,"
                "deployment=real,telemetry.identity.deploymentName=other"):
        helm("template", "example", str(CHART), *NEUTRAL_MODE, *TELEMETRY, "--set", bad, success=False)
    for job in jobs:
        relabels = job["metric_relabel_configs"]
        if job["job_name"] in ("sglang-router", "pd-router"):
            assert len(relabels) == 5 and relabels[-1]["action"] == "labelkeep"
            assert relabels[0]["source_labels"] == ["path"] and relabels[2]["source_labels"] == ["endpoint"]
            keep = relabels[-1]
        else:
            (keep,) = relabels
            assert keep["action"] == "labelkeep"
        assert "__name__" in keep["regex"] and "prompt" not in keep["regex"]
    targets = [target for job in jobs[:-1] for static in job.get("static_configs", []) for target in static["targets"]]
    targets += [name for job in jobs for sd in job.get("dns_sd_configs", []) for name in sd["names"]]
    services = {item["metadata"]["name"]: item for item in documents if item["kind"] == "Service"}
    # The mesh connects pods: every target is a pod address of a headless Service.
    for target in targets:
        host = target.split(":")[0].split(".")
        service = services[host[2] if host[0].startswith("_") else host[0]]
        assert service["spec"]["clusterIP"] == "None", target
    processors = config["processors"]
    assert "keep_keys(spanevent.attributes, [])" in processors["transform/traces"]["trace_statements"]
    assert not any("gen_ai.request.id" in statement for statement in processors["transform/traces"]["trace_statements"])
    check_log_privacy(config)
    assert config["service"]["pipelines"]["traces"]["exporters"] == ["spanmetrics"]

    # C8s's platform kube-state-metrics: off without a target, then one job
    # with a name filter and a port-only egress rule, no hostAliases exit.
    assert "kube-state-metrics" not in [job["job_name"] for job in jobs]
    with_ksm = render(*TELEMETRY, "--set", "telemetry.kubeStateMetrics.target=192.0.2.5:30809")
    (ksm,) = [job for job in collector_config(with_ksm)["receivers"]["prometheus"]["config"]["scrape_configs"]
              if job["job_name"] == "kube-state-metrics"]
    assert ksm["static_configs"][0]["targets"] == ["192.0.2.5:30809"]
    assert ksm["metric_relabel_configs"][0]["action"] == "keep"
    assert "owner_kind" in ksm["metric_relabel_configs"][-1]["regex"] and "uid" not in ksm["metric_relabel_configs"][-1]["regex"]
    egress = next(item for item in with_ksm if item["kind"] == "NetworkPolicy"
                  and item["metadata"]["name"] == "telemetry-collector-paths")["spec"]["egress"]
    assert {"ports": [{"protocol": "TCP", "port": 30809}]} in egress
    assert not next(item for item in with_ksm if item["kind"] == "Deployment"
                    and item["metadata"]["name"] == "telemetry-collector")["spec"]["template"]["spec"]["hostAliases"][1:]

    # A client-certificate metrics endpoint: metrics go there with the client
    # certificate, logs still to the relay, and its address is a second exit.
    ingest_base = (*TELEMETRY[:8], "--set", "deployment=staging-0123456789ab")
    ingest = render(*ingest_base, "--set", "telemetry.metrics.ingest.serverName=e-test.ingest.example.com",
                    "--set", "telemetry.metrics.ingest.address=203.0.113.9")
    config = collector_config(ingest)
    exporter = config["exporters"]["prometheusremotewrite"]
    assert exporter["endpoint"] == "https://e-test.ingest.example.com/api/v1/write" and "auth" not in exporter
    assert exporter["tls"] == {"cert_file": "/mnt/c8s-data/telemetry-relay/ingest-tls.crt",
                               "key_file": "/mnt/c8s-data/telemetry-relay/ingest-tls.key", "min_version": "1.3"}
    assert "oauth2client" not in config["extensions"] and "oauth2client" not in config["service"]["extensions"]
    # The receiver binds deployment_name to the certificate, so ingest mode needs `deployment`.
    assert exporter["external_labels"]["deployment_name"] == "staging-0123456789ab"
    # So a swapped certificate cannot reattribute metrics, and the threat model must say so.
    relay_row = next(line for line in (ROOT / "docs/threat-model.md").read_text().splitlines()
                     if line.startswith("| Secret `telemetry-relay`"))
    assert "receiver refuses the series" in relay_row and "stored under" not in relay_row, relay_row
    assert config["exporters"]["otlphttp/loki"]["logs_endpoint"] == "https://relay.example.com/otlp/v1/logs"
    pod = next(item for item in ingest if item["kind"] == "Deployment"
               and item["metadata"]["name"] == "telemetry-collector")["spec"]["template"]["spec"]
    assert pod["hostAliases"] == [{"ip": "203.0.113.7", "hostnames": ["relay.example.com"]},
                                  {"ip": "203.0.113.9", "hostnames": ["e-test.ingest.example.com"]}]
    blocks = [peer["ipBlock"]["cidr"] for item in ingest if item["kind"] == "NetworkPolicy"
              for rule in item["spec"].get("egress", []) if {"protocol": "TCP", "port": 8443} not in rule.get("ports", [])
              for peer in rule.get("to", []) if "ipBlock" in peer]
    assert {"203.0.113.7/32", "203.0.113.9/32"} <= set(blocks), blocks
    helm("template", "example", str(CHART), *NEUTRAL_MODE, *TELEMETRY[:8],
         "--set", "telemetry.metrics.ingest.serverName=e-test.ingest.example.com", success=False)
    helm("template", "example", str(CHART), *NEUTRAL_MODE, *TELEMETRY, "--set", "telemetry.metrics.ingest.address=203.0.113.9",
         success=False)
    helm("template", "example", str(CHART), *NEUTRAL_MODE, *ingest_base, "--set", "telemetry.metrics.ingest.serverName=e-test.ingest.example.com",
         "--set", "telemetry.metrics.ingest.address=203.0.113.7", success=False)
    # One host name for both exits would let /etc/hosts send either stream to either address.
    helm("template", "example", str(CHART), *NEUTRAL_MODE, *ingest_base, "--set", "telemetry.metrics.ingest.serverName=RELAY.example.com",
         "--set", "telemetry.metrics.ingest.address=203.0.113.9", success=False)
    # Without `deployment`, no series would carry deployment_name.
    helm("template", "example", str(CHART), *NEUTRAL_MODE, *TELEMETRY[:8], "--set", "telemetry.metrics.ingest.serverName=e-test.ingest.example.com",
         "--set", "telemetry.metrics.ingest.address=203.0.113.9", success=False)
    gateway = Gateway(documents)
    # The gateway writes its records to stdout; the node log agent ships them.
    assert not any(name.startswith("OTEL_") for name in gateway.env)
    assert "RUST_LOG" not in gateway.env
    model = [item for item in yaml.safe_load_all(helm(
        "template", "example", str(CHART), "--values", str(ROOT / "tests/api/values-sglang.yaml"),
        *TELEMETRY, "--set", "telemetry.traces.enabled=true")) if item]
    # GPU metrics: dcgm-exporter in the worker image (wait-for-model --gpu-metrics-port).
    gpu_jobs = [job["job_name"] for job in collector_config(model)["receivers"]["prometheus"]["config"]["scrape_configs"]
                if job["job_name"].startswith("inference-gpu")]
    assert gpu_jobs == ["inference-gpu"], gpu_jobs
    worker = next(item for item in model if item["kind"] == "StatefulSet")["spec"]["template"]["spec"]["containers"][0]
    assert "--enable-trace" in worker["args"] and "--otlp-traces-endpoint=telemetry-collector.default.svc.cluster.local:4317" in worker["args"]
    assert not any(arg.startswith("--log-requests") for arg in worker["args"])


def main() -> None:
    # The production release must route to a real Service.
    production = [item for item in yaml.safe_load_all(helm('template', 'confidential-inference', str(CHART),
        '--namespace', 'confidential-inference', '-f', str(ROOT/'tests/fixtures/deployments/production-values.yaml'),
        '-f', str(ROOT/'tests/release-v1/fixtures/release-values.yaml'),
        '--set', 'frameworkRelease.name=v0.14.18')) if item]
    # The gateway keeps no state: it rolls with one extra pod, and c8s gives
    # it the pepper and the admin client configuration, no volume.
    gateway = next(d for d in production if d['kind'] == 'Deployment' and d['metadata']['name'] == 'gateway')
    assert gateway['spec']['strategy'] == {'type': 'RollingUpdate', 'rollingUpdate': {'maxUnavailable': 0, 'maxSurge': 1}}
    gateway_annotations = gateway['spec']['template']['metadata']['annotations']
    assert gateway_annotations['confidential.ai/cw'] == 'gateway'
    assert gateway_annotations['confidential.ai/c8s-secrets'] == (
        'GATEWAY_API_KEY_PEPPER=/confidential-inference/gateway/api-key-pepper,'
        'product-usage=/confidential-inference/gateway/product-usage')
    assert not any(name.startswith('confidential.ai/c8s-volume') for name in gateway_annotations)
    main_container = next(c for c in gateway['spec']['template']['spec']['containers'] if c['name'] == 'gateway')
    gateway_environment = {item['name']: item['value'] for item in main_container['env']}
    # The gateway reads no ConfigMap: its settings are pinned environment, and
    # only the per-deployment admin Secrets are mounted.
    gateway_volumes = gateway['spec']['template']['spec']['volumes']
    assert not any('configMap' in volume for volume in gateway_volumes)
    assert {mount['mountPath'] for mount in main_container['volumeMounts']} == {
        '/mnt/c8s-data/admin-auth', '/mnt/c8s-data/admin-api-key', '/run/confidential-gateway', '/tmp'}
    assert not any(name.startswith(('GATEWAY_C8S_', 'GATEWAY_RELEASE_')) for name in gateway_environment)
    production_settings = json.loads(gateway_environment['GATEWAY_RUNTIME_CONFIG'])
    assert production_settings['maximumBodyBytes'] == 2097152
    # No unsupported parameter by default: the settings keep their earlier keys.
    assert 'supportedParameters' not in production_settings
    # No provider feed by default either.
    assert 'providerFeed' not in production_settings
    # Refuse a chart value that the published gateway cannot start with: the
    # gateway accepts 1024 to 67108864 bytes (64 MiB).
    def render_body_limit(value):
        return subprocess.run(['helm', 'template', 'body-limit-test', str(CHART),
            '--set', 'inference.mode=simulator',
            '--set', f'gateway.protection.maximumBodyBytes={value}'],
            capture_output=True, text=True)
    for value in (1023, 67108865):
        rejected = render_body_limit(value)
        assert rejected.returncode != 0 and 'maximumBodyBytes' in rejected.stderr, value
    # The 1M-token context value (32 MiB) and the ceiling render as set,
    # with a body memory budget that holds one request of the limit.
    for value in (33554432, 67108864):
        accepted = Gateway(render('--set', f'gateway.protection.maximumBodyBytes={value}',
                                  '--set', 'gateway.protection.bodyMemoryBytes=1073741824'))
        assert accepted.settings['maximumBodyBytes'] == value
        assert accepted.settings['bodyMemoryBytes'] == 1073741824
    # The gateway refuses a budget below 5 x the body limit + 64 KiB
    # (request_body::minimum_budget); the chart refuses it first.
    small_budget = subprocess.run(['helm', 'template', 'body-limit-test', str(CHART),
        '--set', 'inference.mode=simulator',
        '--set', 'gateway.protection.maximumBodyBytes=67108864'],
        capture_output=True, text=True)
    assert small_budget.returncode != 0 and 'bodyMemoryBytes' in small_budget.stderr
    assert production_settings['bodyTimeoutSeconds'] == 10
    assert production_settings['bodyMemoryBytes'] == 268435456
    assert production_settings['upstreamTimeoutSeconds'] == 14400
    assert production_settings['firstTokenTimeoutSeconds'] == 1800
    assert production_settings['streamIdleTimeoutSeconds'] == 60
    check_long_request_limits(production)
    check_provider_feed()
    check_gateway_concurrency_caps()
    check_flashinfer_disable_jit(production)
    check_cold_path_warmup(production)
    check_worker_probes(production)
    production_workers = [item for item in production if item['kind'] == 'StatefulSet'
                          and item['metadata']['name'] == 'inference-worker']
    assert len(production_workers) == 1 and production_workers[0]['spec']['replicas'] == 2
    # A worker roll lets the longest gateway request (14400 s) finish.
    assert production_workers[0]['spec']['template']['spec']['terminationGracePeriodSeconds'] == 14460
    for worker in production_workers:
        container = worker['spec']['template']['spec']['containers'][0]
        context_args = [arg for arg in container['args'] if arg.startswith('--context-length')]
        assert context_args == ['--context-length=131072'], context_args
        sampling_args = [arg for arg in container['args'] if arg.startswith('--sampling-backend')]
        assert sampling_args == ['--sampling-backend=pytorch'], sampling_args
    model = 'deepseek-ai/DeepSeek-V4.1-Flash-1017'
    public_models = [model]
    assert production_settings['catalogModelIds'] == public_models
    assert production_settings['inferenceModelIds'] == public_models
    production_values = yaml.safe_load((ROOT / 'tests/fixtures/deployments/production-values.yaml').read_text())
    assert production_values['runtimeConfig']['modelRoutes'] == {
        model: [model]}
    bindings = production_values['gateway']['usage']['models']
    assert set(bindings) == set(public_models)
    assert bindings[model] == {
        'served_model': model,
        'model_revision': '1bae0e1088993b9b82de08f59de5be5a34e42170'}
    # Values that bin/deploy sets per deployment do not reach the pod.
    deployed = [item for item in yaml.safe_load_all(helm('template', 'confidential-inference', str(CHART),
        '--namespace', 'confidential-inference', '-f', str(ROOT/'tests/fixtures/deployments/production-values.yaml'),
        '-f', str(ROOT/'tests/release-v1/fixtures/release-values.yaml'),
        '--set', 'frameworkRelease.name=v0.14.18',
        '--set', 'attestationReceipts.evidenceBaseUrl=https://candidate.example.test',
        '--set', 'attestationReceipts.evidenceConnectHost=c8s-router.c8s-router.svc.cluster.local',
        '--set', 'runtimeConfig.releaseBundle={}')) if item]
    deployed_gateway = next(item for item in deployed if item['kind'] == 'Deployment'
                            and item['metadata']['name'] == 'gateway')
    assert deployed_gateway['spec']['template'] == gateway['spec']['template']
    assert not any(item['kind'] == 'ConfigMap' and item['metadata']['name'].startswith('gateway-')
                   for item in deployed)
    assert gateway_environment['GATEWAY_ADMIN_CONFIG_FILE'] == '/run/c8s/secrets/product-usage'
    assert not any(name.startswith('GATEWAY_STATE_') for name in gateway_environment)
    assert gateway_environment['GATEWAY_INFERENCE_URL'] == 'http://sglang-router:30000'
    # The router Deployment and Service keep their names across releases, so
    # an upgrade rolls the router behind the same address. Its c8s workload is
    # per release: the old and the new pod each match their own allowlist entry.
    service = next(d for d in production if d['kind'] == 'Service' and d['metadata']['name'] == 'router-headless')
    router = next(d for d in production if d['kind'] == 'Deployment' and d['metadata']['name'] == 'sglang-router')
    assert all(router['spec']['template']['metadata']['labels'].get(k) == v for k, v in service['spec']['selector'].items())
    router_container = next(c for c in router['spec']['template']['spec']['containers']
                            if c['name'] == 'sglang-router')
    router_env = {item['name']: item['value'] for item in router_container['env']}
    assert json.loads(router_env['CI_ROUTER_MODEL_ROUTES']) == {
        'schemaVersion': 1, 'routes': {model: [model]}}
    assert router['spec']['selector']['matchLabels'] == {'app.kubernetes.io/part-of': 'confidential-inference',
                                                         'app.kubernetes.io/component': 'sglang-router'}
    assert router['spec']['strategy']['rollingUpdate'] == {'maxUnavailable': 0, 'maxSurge': 1}
    # A roll drains the old router: it stays in service for the preStop sleep,
    # then running requests get the shutdown grace before the kubelet kills it.
    assert router_container['lifecycle'] == {'preStop': {'sleep': {'seconds': 35}}}
    # The grace is at least the gateway's request cap (14400 s).
    assert '--shutdown-grace-period-secs=14400' in router_container['args']
    assert router['spec']['template']['spec']['terminationGracePeriodSeconds'] == 14450
    assert router['spec']['template']['metadata']['annotations']['confidential.ai/cw'] == 'sglang-router'
    # One model definition produces both views, each in its pod's pinned
    # environment: the gateway settings and the router routes.
    routes_json = 'runtimeConfig.modelRoutes={"public-a":["backend-a"],"public-b":["backend-b"]}'
    runtime_documents = render("--set", "frameworkRelease.name=v0.14.17",
        "--set-json", routes_json)
    runtime_gateway = Gateway(runtime_documents)
    settings = runtime_gateway.settings
    runtime_router = next(item for item in runtime_documents if item['kind'] == 'Deployment'
                          and item['metadata']['name'] == 'sglang-router')
    router_container = next(item for item in runtime_router['spec']['template']['spec']['containers']
                            if item['name'] == 'sglang-router')
    assert [item['name'] for item in router_container['env']] == [
        'CI_ROUTER_MODEL_ROUTES', 'CI_ROUTER_KUBE_API_SERVER', 'CI_ROUTER_KUBE_TLS_SERVER_NAME',
        'CI_ROUTER_KUBE_CA_FILE', 'CI_ROUTER_KUBE_TOKEN_FILE']
    routes = json.loads(router_container['env'][0]['value'])
    assert routes == {'schemaVersion': 1, 'routes': {'public-a': ['backend-a'], 'public-b': ['backend-b']}}
    assert settings['catalogModelIds'] == settings['inferenceModelIds'] == sorted(routes['routes'])
    assert settings['routerService'] == 'router-headless'
    router_slot = next(item for item in runtime_documents if item['kind'] == 'Service' and item['metadata']['name'] == settings['routerService'])
    assert router_slot['spec']['clusterIP'] == 'None'
    assert not any(item['kind'] == 'ConfigMap' for item in runtime_documents)
    assert [mount['mountPath'] for mount in router_container['volumeMounts']] == ['/mnt/c8s-data/kubernetes']
    for removed in ('GATEWAY_MODEL', 'GATEWAY_INFERENCE_CONCURRENCY',
                    'GATEWAY_MAXIMUM_BODY_BYTES', 'GATEWAY_UPSTREAM_TIMEOUT_SECONDS'):
        assert removed not in runtime_gateway.env
    assert not any('subPath' in mount for mount in runtime_gateway.container['volumeMounts'])
    final_documents = render("--set", "frameworkRelease.name=v0.14.18", "--set-json", routes_json)
    private_router = next(item for item in runtime_documents if item['kind'] == 'Service'
                          and item['metadata']['name'] == 'router-headless')
    assert private_router['spec']['clusterIP'] == 'None'
    assert all(runtime_router['spec']['template']['metadata']['labels'].get(key) == value
               for key, value in private_router['spec']['selector'].items())
    final_private_router = next(item for item in final_documents if item['kind'] == 'Service'
                                and item['metadata']['name'] == 'router-headless')
    assert private_router == final_private_router
    helm("lint", str(CHART), *NEUTRAL_MODE)
    documents = render("--namespace", "inference")
    workloads = [
        item for item in documents
        if item["kind"] in {"Deployment", "StatefulSet", "DaemonSet"}
    ]
    names = {item["metadata"]["name"] for item in workloads}
    assert {"gateway", "sglang-router", "inference-worker"}.issubset(names)
    assert not any(item["kind"] == "PersistentVolume" for item in documents)
    assert not any(container["name"] == "ta-attest" for workload in workloads
                   for container in workload["spec"]["template"]["spec"]["containers"])
    assert not any(
        item["kind"] == "Service"
        and item["spec"].get("type", "ClusterIP") in {"LoadBalancer", "NodePort"}
        for item in documents
    )
    gateway = Gateway(documents)
    assert gateway.env["GATEWAY_ENDPOINT_DRAIN_SECONDS"] == "35"
    # Deployment-time attestation values reach no pod.
    local_documents = render(
        "--set", "attestationReceipts.evidenceBaseUrl=https://api.example.test",
        "--set", "attestationReceipts.evidenceConnectHost=c8s-router.c8s-system.svc.cluster.local",
        "--set", "attestationReceipts.cds.url=https://198.51.100.4:8443",
    )
    assert Gateway(local_documents).deployment == Gateway(render()).deployment
    assert gateway.container["readinessProbe"]["httpGet"]["path"] == "/ready"
    assert gateway.container["livenessProbe"]["httpGet"]["path"] == "/health"
    # The gateway drains for at least its request cap (14400 s), like the routers.
    assert gateway.env["GATEWAY_SHUTDOWN_GRACE_SECONDS"] == "14400"
    assert gateway.deployment["spec"]["template"]["spec"]["terminationGracePeriodSeconds"] == 14460
    # A larger termination grace than the chart's floor stays.
    raised = Gateway(render("--set", "gateway.terminationGracePeriodSeconds=20000"))
    assert raised.deployment["spec"]["template"]["spec"]["terminationGracePeriodSeconds"] == 20000
    # A shutdown grace above the request cap is the one used.
    longer = Gateway(render("--set", "gateway.shutdownGraceSeconds=20000",
                            "--set", "gateway.terminationGracePeriodSeconds=20100",
                            "--set", "gateway.protection.upstreamTimeoutSeconds=1000",
                            "--set", "gateway.protection.firstTokenTimeoutSeconds=900"))
    assert longer.env["GATEWAY_SHUTDOWN_GRACE_SECONDS"] == "20000"
    assert longer.deployment["spec"]["template"]["spec"]["terminationGracePeriodSeconds"] >= 35 + 20000 + 25
    for workload in workloads:
        for container in workload["spec"]["template"]["spec"]["containers"]:
            assert PINNED.fullmatch(container["image"]), container["image"]
            security = container["securityContext"]
            assert security["allowPrivilegeEscalation"] is False
            assert "ALL" in security["capabilities"]["drop"]
    rendered = yaml.safe_dump_all(documents)
    assert "nvidia.com/gpu" not in rendered

    # The gateway reaches the admin only at its pinned address (also its
    # allowlist exit), and what it sends is environment, so allowlist input.
    with_admin = render("--namespace", "inference", "--set", "gateway.usage.enabled=true",
                        "--set", "gateway.admin.url=https://relay.example.com/api/usage/ingest",
                        "--set", "gateway.admin.address=203.0.113.7",
                        "--set", "gateway.usage.models.m.served_model=m",
                        "--set", "gateway.usage.models.m.model_revision=r1")
    admin = Gateway(with_admin)
    assert admin.env["GATEWAY_USAGE_ENABLED"] == "true"
    assert admin.env["GATEWAY_ADMIN_ENDPOINT"] == "https://relay.example.com/api/usage/ingest"
    assert json.loads(admin.env["GATEWAY_USAGE_MODELS"]) == {"m": {"served_model": "m", "model_revision": "r1"}}
    assert admin.deployment["spec"]["template"]["spec"]["hostAliases"] == [
        {"ip": "203.0.113.7", "hostnames": ["relay.example.com"]}]
    # C8s #1049: an entry with egress has no host mount and no open argv
    # (the gateway runs its image entrypoint with no args: args deny).
    gateway_pod = admin.deployment["spec"]["template"]["spec"]
    assert not any("hostPath" in volume for volume in gateway_pod.get("volumes", []))
    assert not any(container.get("args") for container in gateway_pod["containers"])
    # Per-pod mesh: the gateway does not mount the c8s certificate volume.
    assert not any(mount["mountPath"] == "/etc/c8s/certs"
                   for container in gateway_pod["containers"] for mount in container.get("volumeMounts", []))
    egress = next(item for item in with_admin if item["kind"] == "NetworkPolicy"
                  and item["metadata"]["name"] == "gateway-to-router")["spec"]["egress"]
    blocks = [peer["ipBlock"]["cidr"] for rule in egress for peer in rule.get("to", []) if "ipBlock" in peer]
    assert blocks == ["203.0.113.7/32"], blocks
    assert "GATEWAY_USAGE_ENABLED" not in Gateway(render("--namespace", "inference")).env
    assert "GATEWAY_KEY_SNAPSHOT_MAX_AGE_SECONDS" not in admin.env
    assert "GATEWAY_ADMIN_CA_PEM" not in admin.env
    with_admin_opts = Gateway(render(
        "--namespace", "inference",
        "--set", "gateway.admin.keySnapshotMaxAgeSeconds=180",
        "--set-string", "gateway.admin.caPem=-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----",
    ))
    assert with_admin_opts.env["GATEWAY_KEY_SNAPSHOT_MAX_AGE_SECONDS"] == "180"
    assert "BEGIN CERTIFICATE" in with_admin_opts.env["GATEWAY_ADMIN_CA_PEM"]
    for bad_age in ("59", "86401"):
        helm("template", "example", str(CHART), *NEUTRAL_MODE,
             "--set", f"gateway.admin.keySnapshotMaxAgeSeconds={bad_age}", success=False)
    helm("template", "example", str(CHART), *NEUTRAL_MODE,
         "--set", "gateway.admin.url=http://relay.example.com/x", success=False)
    # Confidential Cloud keys: the orgs and default limits are settings (so
    # allowlist input), Cloud's address is the one exit, only the pepper.
    cloud_args = ("--namespace", "inference", "--set", "gateway.keySource=cloud",
                  "--set", "gateway.cloud.url=https://api.example.com",
                  "--set", "gateway.cloud.address=203.0.113.8",
                  "--set", "gateway.cloud.allowedOrgs[0]=org-tenant",
                  "--set", "gateway.cloud.keyDefaults.concurrency=8")
    with_cloud = render(*cloud_args)
    cloud = Gateway(with_cloud)
    assert json.loads(cloud.env["GATEWAY_RUNTIME_CONFIG"])["cloudKeys"] == {
        "origin": "https://api.example.com", "allowedOrgs": ["org-tenant"], "monitoringKeyIds": [],
        "concurrency": 8}
    monitored = Gateway(render(*cloud_args, "--set", "gateway.cloud.monitoringKeyIds[0]=ik-monitor"))
    assert json.loads(monitored.env["GATEWAY_RUNTIME_CONFIG"])["cloudKeys"]["monitoringKeyIds"] == ["ik-monitor"]
    helm("template", "example", str(CHART), *NEUTRAL_MODE, *cloud_args,
         "--set", "gateway.cloud.monitoringKeyIds[0]=key-monitor", success=False)
    assert not [name for name in cloud.env if name.startswith("GATEWAY_ADMIN_")], cloud.env
    cloud_pod = cloud.deployment["spec"]["template"]["spec"]
    assert cloud_pod["hostAliases"] == [{"ip": "203.0.113.8", "hostnames": ["api.example.com"]}]
    assert not any(volume["name"].startswith("admin-") for volume in cloud_pod["volumes"])
    assert cloud.deployment["spec"]["template"]["metadata"]["annotations"]["confidential.ai/c8s-secrets"] == (
        "GATEWAY_API_KEY_PEPPER=/confidential-inference/gateway/api-key-pepper")
    egress = next(item for item in with_cloud if item["kind"] == "NetworkPolicy"
                  and item["metadata"]["name"] == "gateway-to-router")["spec"]["egress"]
    blocks = [peer["ipBlock"]["cidr"] for rule in egress for peer in rule.get("to", []) if "ipBlock" in peer]
    assert blocks == ["203.0.113.8/32"], blocks
    assert "cloudKeys" not in json.loads(Gateway(render("--namespace", "inference")).env["GATEWAY_RUNTIME_CONFIG"])
    cloud_catalog = Gateway(render(
        *cloud_args,
        "--set", "gateway.providerFeed.pricingUrl=https://api.example.com/v1/inference-endpoints/ep-1/catalog",
        "--set", "gateway.c8sSecrets.catalogToken.name=GATEWAY_CATALOG_TOKEN",
        "--set", "gateway.c8sSecrets.catalogToken.sourcePath=/confidential-inference/gateway/catalog-token",
    ))
    assert cloud_catalog.env["GATEWAY_PRICING_URL"] == "https://api.example.com/v1/inference-endpoints/ep-1/catalog"
    assert cloud_catalog.env["GATEWAY_CATALOG_TOKEN_FILE"] == "/run/c8s/secrets/GATEWAY_CATALOG_TOKEN"
    assert cloud_catalog.deployment["spec"]["template"]["metadata"]["annotations"]["confidential.ai/c8s-secrets"] == (
        "GATEWAY_API_KEY_PEPPER=/confidential-inference/gateway/api-key-pepper,"
        "GATEWAY_CATALOG_TOKEN=/confidential-inference/gateway/catalog-token"
    )
    # Usage events: reports to Cloud, the reporter secret, both names at the one address.
    usage = Gateway(render(*cloud_args, "--set", "gateway.usage.enabled=true", "--set-json", 'gateway.usage.models={"m":{"served_model":"m","model_revision":"r"}}',
                           "--set", "gateway.cloud.usageUrl=https://usage.example.com",
                           "--set", "gateway.cloud.location=us-southwest-1"))
    settings = json.loads(usage.env["GATEWAY_RUNTIME_CONFIG"])["cloudKeys"]
    assert (settings["usageUrl"], settings["location"]) == ("https://usage.example.com", "us-southwest-1")
    assert usage.env["GATEWAY_USAGE_ENABLED"] == "true"
    # The secret the annotation releases is the file the gateway reads.
    assert usage.env["GATEWAY_USAGE_REPORTER_FILE"] == "/run/c8s/secrets/GATEWAY_USAGE_REPORTER"
    assert usage.deployment["spec"]["template"]["metadata"]["annotations"]["confidential.ai/c8s-secrets"] == (
        "GATEWAY_API_KEY_PEPPER=/confidential-inference/gateway/api-key-pepper,"
        "GATEWAY_USAGE_REPORTER=/confidential-inference/gateway/usage-reporter")
    assert usage.deployment["spec"]["template"]["spec"]["hostAliases"] == [
        {"ip": "203.0.113.8", "hostnames": ["api.example.com", "usage.example.com"]}]
    # No org, a bad org ID, or usage events without a location: refused.
    for extra in (("--set", "gateway.cloud.allowedOrgs={}"), ("--set", "gateway.cloud.allowedOrgs[0]=tenant"),
                  ("--set", "gateway.providerFeed.pricingUrl=https://pricing.example.com/v1/inference-models"),
                  ("--set", "gateway.cloud.address=192.0.2.10"), ("--set", "gateway.cloud.address=0.0.0.0"), ("--set", "gateway.cloud.url=https://api.example.invalid"),
                  ("--set", "gateway.usage.enabled=true"),
                  ("--set", "gateway.usage.enabled=true", "--set", "gateway.cloud.location=us-southwest-1")):
        helm("template", "example", str(CHART), *NEUTRAL_MODE, *cloud_args, *extra, success=False)
    # Every org's keys (the shared endpoint): allOrgs, never with allowedOrgs,
    # and only with usage events, so each org is billed for its own.
    org_at = cloud_args.index("gateway.cloud.allowedOrgs[0]=org-tenant")
    all_orgs_args = cloud_args[:org_at - 1] + cloud_args[org_at + 1:]
    billed = ("--set", "gateway.usage.enabled=true", "--set-json", 'gateway.usage.models={"m":{"served_model":"m","model_revision":"r"}}',
              "--set", "gateway.cloud.usageUrl=https://usage.example.com", "--set", "gateway.cloud.location=us-southwest-1")
    limited = ("--set", "gateway.cloud.keyDefaults.rateLimit.requestsPerMinute=600")
    shared = json.loads(Gateway(render(*all_orgs_args, "--set", "gateway.cloud.allOrgs=true", *billed, *limited)).env["GATEWAY_RUNTIME_CONFIG"])["cloudKeys"]
    assert (shared["allOrgs"], shared["allowedOrgs"], shared["rateLimit"]) == (True, [], {"requestsPerMinute": 600}), shared
    helm("template", "example", str(CHART), *NEUTRAL_MODE, *all_orgs_args, "--set", "gateway.cloud.allOrgs=true", *limited, success=False)
    # Every org's keys need a limit per key, so no one key takes the shared capacity.
    helm("template", "example", str(CHART), *NEUTRAL_MODE, *all_orgs_args, "--set", "gateway.cloud.allOrgs=true", *billed, success=False)
    assert "allOrgs" not in json.loads(cloud.env["GATEWAY_RUNTIME_CONFIG"])["cloudKeys"]
    assert "deploymentId" not in json.loads(cloud.env["GATEWAY_RUNTIME_CONFIG"])["cloudKeys"]
    assert "staleTtlSeconds" not in json.loads(cloud.env["GATEWAY_RUNTIME_CONFIG"])["cloudKeys"]
    # Dedicated deploymentId and configurable staleTtlSeconds (0 = unbounded, or 60..=604800).
    scoped = json.loads(Gateway(render(
        *cloud_args,
        "--set", "gateway.cloud.deploymentId=dep-dedicated-1",
        "--set", "gateway.cloud.staleTtlSeconds=0",
    )).env["GATEWAY_RUNTIME_CONFIG"])["cloudKeys"]
    assert (scoped["deploymentId"], scoped["staleTtlSeconds"]) == ("dep-dedicated-1", 0), scoped
    bounded_stale = json.loads(Gateway(render(
        *all_orgs_args, "--set", "gateway.cloud.allOrgs=true", *billed, *limited,
        "--set", "gateway.cloud.staleTtlSeconds=3600",
    )).env["GATEWAY_RUNTIME_CONFIG"])["cloudKeys"]
    assert bounded_stale["staleTtlSeconds"] == 3600, bounded_stale
    unbounded_shared = json.loads(Gateway(render(
        *all_orgs_args, "--set", "gateway.cloud.allOrgs=true", *billed, *limited,
        "--set", "gateway.cloud.staleTtlSeconds=0",
    )).env["GATEWAY_RUNTIME_CONFIG"])["cloudKeys"]
    assert unbounded_shared["staleTtlSeconds"] == 0, unbounded_shared
    # deploymentId with allOrgs, invalid deploymentId, or out-of-range staleTtlSeconds: refused.
    helm("template", "example", str(CHART), *NEUTRAL_MODE, *all_orgs_args,
         "--set", "gateway.cloud.allOrgs=true", "--set", "gateway.cloud.deploymentId=dep-1",
         *billed, *limited, success=False)
    for bad in (
        ("--set", "gateway.cloud.deploymentId=bad/id"),
        ("--set", "gateway.cloud.staleTtlSeconds=1"),
        ("--set", "gateway.cloud.staleTtlSeconds=59"),
        ("--set", "gateway.cloud.staleTtlSeconds=604801"),
        ("--set", "gateway.cloud.staleTtlSeconds=-1"),
    ):
        helm("template", "example", str(CHART), *NEUTRAL_MODE, *cloud_args, *bad, success=False)
    helm("template", "example", str(CHART), *NEUTRAL_MODE, *cloud_args, "--set", "gateway.cloud.allOrgs=true", success=False)
    helm("template", "example", str(CHART), *NEUTRAL_MODE, *all_orgs_args, success=False)
    # Usage events with no models would refuse every request: refused at render.
    helm("template", "example", str(CHART), *NEUTRAL_MODE, *cloud_args, "--set", "gateway.usage.enabled=true",
         "--set", "gateway.cloud.usageUrl=https://usage.example.com",
         "--set", "gateway.cloud.location=us-southwest-1", success=False)
    # One host for both: one hostAliases name.
    same = Gateway(render(*cloud_args, "--set", "gateway.usage.enabled=true", "--set-json", 'gateway.usage.models={"m":{"served_model":"m","model_revision":"r"}}',
                          "--set", "gateway.cloud.usageUrl=https://api.example.com",
                          "--set", "gateway.cloud.location=us-southwest-1"))
    assert same.deployment["spec"]["template"]["spec"]["hostAliases"] == [
        {"ip": "203.0.113.8", "hostnames": ["api.example.com"]}]
    helm(
        "lint", str(CHART), *NEUTRAL_MODE, "--set-string",
        "images.gateway=example.invalid/gateway:latest", success=False,
    )
    helm(
        "lint", str(CHART), *NEUTRAL_MODE, "--set", "gateway.service.type=LoadBalancer",
        success=False,
    )
    helm(
        "template", "example", str(CHART), "--namespace", "inference", *NEUTRAL_MODE,
        "--set", "gateway.terminationGracePeriodSeconds=935",
        success=False,
    )
    helm(
        "template", "example", str(CHART), "--namespace", "inference", *NEUTRAL_MODE,
        "--set", "inference.replicas=1",
        "--set", "inference.gpusPerReplica=1",
        "--set", "inference.gpuArchitectures=[]",
        success=False,
    )

    inference_documents = [
        item for item in yaml.safe_load_all(
            helm(
                "template", "example", str(CHART), "--namespace", "inference",
                "--values", str(ROOT / "tests/api/values-sglang.yaml"),
            )
        ) if item
    ]
    router = next(
        item for item in inference_documents
        if item["kind"] == "Deployment" and item["metadata"]["name"] == "sglang-router"
    )
    router_args = next(
        container["args"]
        for container in router["spec"]["template"]["spec"]["containers"]
        if container["name"] == "sglang-router"
    )
    check_router_policy()
    check_router_discovery(inference_documents)
    assert router["spec"]["strategy"]["rollingUpdate"] == {
        "maxUnavailable": 0,
        "maxSurge": 1,
    }
    router_service = next(
        item for item in inference_documents
        if item["kind"] == "Service" and item["metadata"]["name"] == "sglang-router"
    )
    assert "publishNotReadyAddresses" not in router_service["spec"]

    # No rendered pod carries the removed GPU verifier annotations; GPU models
    # are enforced by the node launch file (nvidiaGPUModels).
    worker = next(
        item for item in inference_documents
        if item["metadata"]["name"] == "inference-worker"
        and item["kind"] in {"Deployment", "StatefulSet"}
    )
    worker_annotations = worker["spec"]["template"]["metadata"]["annotations"]
    assert "confidential.ai/gpu-architectures" not in worker_annotations
    assert "confidential.ai/attested-gpu-count" not in worker_annotations
    override_documents = [
        item for item in yaml.safe_load_all(
            helm(
                "template", "example", str(CHART), "--namespace", "inference",
                "--values", str(ROOT / "tests/api/values-sglang.yaml"),
                "--set", "inference.attestedGpuCount=8",
            )
        ) if item
    ]
    override_worker = next(
        item for item in override_documents
        if item["metadata"]["name"] == "inference-worker"
        and item["kind"] in {"Deployment", "StatefulSet"}
    )
    override_annotations = override_worker["spec"]["template"]["metadata"]["annotations"]
    assert "confidential.ai/gpu-architectures" not in override_annotations
    assert "confidential.ai/attested-gpu-count" not in override_annotations
    router_network_policy = next(
        item for item in inference_documents
        if item["kind"] == "NetworkPolicy" and item["metadata"]["name"] == "router-paths"
    )
    router_egress_ports = {
        port["port"]
        for rule in router_network_policy["spec"]["egress"]
        for port in rule.get("ports", [])
    }
    assert router_egress_ports == {30000, 6443}

    workers = [
        item for item in inference_documents
        if item["kind"] == "StatefulSet"
        and item["metadata"]["name"] == "inference-worker"
    ]
    assert len(workers) == 1 and workers[0]["spec"]["replicas"] == 2
    for worker in workers:
        worker_pod = worker["spec"]["template"]
        sglang_args = next(
            container["args"]
            for container in worker_pod["spec"]["containers"]
            if container["name"] == "sglang"
        )
        assert sglang_args.count("--tool-call-parser=deepseekv4") == 1
        assert worker["spec"]["template"]["metadata"]["annotations"]["confidential.ai/cw"] == "inference-worker"

    simulator_documents = [
        item for item in yaml.safe_load_all(
            helm(
                "template", "example", str(CHART), "--namespace", "inference",
                "--values", str(ROOT / "tests/api/values-sglang-simulator.yaml"),
            )
        ) if item
    ]
    simulator_workers = [
        item for item in simulator_documents
        if item["kind"] == "StatefulSet"
        and item["metadata"]["name"] == "inference-worker"
    ]
    assert len(simulator_workers) == 1 and simulator_workers[0]["spec"]["replicas"] == 2
    for worker in simulator_workers:
        pod = worker["spec"]["template"]
        assert "confidential.ai/c8s-volumes" not in pod["metadata"]["annotations"]
        container = next(
            item for item in pod["spec"]["containers"] if item["name"] == "sglang"
        )
        assert container["command"] == ["python3"]
        assert container["args"][:3] == ["-I", "-B", "-c"]
        assert 'runpy.run_path("/usr/local/bin/wait-for-model")["run_server"]' in container["args"][3]
        assert "worker_ready" not in container["args"][3]
        assert container["args"][4:6] == ["-m", "sglang_simulator.simulation.sglang.launch_server"]
        assert "--chat-template=chatml" in container["args"]
        assert "--random-seed=0" in container["args"]
        assert "nvidia.com/gpu" not in container["resources"].get("requests", {})
        assert "nvidia.com/gpu" not in container["resources"].get("limits", {})
        environment = {item["name"]: item["value"] for item in container["env"]}
        assert environment["CUDA_VISIBLE_DEVICES"] == ""
        assert environment["SGLANG_USE_CPU_ENGINE"] == "1"

    # The chart has no default for inference.mode, so a values file that
    # omits the field must fail the render, not silently pick a backend.
    with tempfile.NamedTemporaryFile("w", suffix=".yaml") as mode_absent_values:
        yaml.safe_dump({"inference": {"enabled": True}}, mode_absent_values)
        mode_absent_values.flush()
        result = subprocess.run(
            [
                "helm", "template", "example", str(CHART), "--namespace", "inference",
                "--values", mode_absent_values.name,
            ],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )
    assert result.returncode != 0, "a render with no inference.mode must fail"
    assert "inference" in result.stderr
    assert "mode" in result.stderr

    # Each deployment must state its own mode, since
    # the chart will not choose one for it.
    production_values = yaml.safe_load(
        (ROOT / "tests/fixtures/deployments/production-values.yaml").read_text()
    )
    assert production_values["inference"]["mode"] == "model"
    staging_values = yaml.safe_load(
        (ROOT / "tests/fixtures/deployments/staging-values.yaml").read_text()
    )
    assert staging_values["inference"]["mode"] == "simulator"

    # The staging layer clears production model routes and loads live files.
    staging_documents = render("--values", "tests/fixtures/deployments/production-values.yaml", "--values",
                               "tests/fixtures/deployments/staging-values.yaml", "--values",
                               "tests/release-v1/fixtures/release-values.yaml")
    model = "hf-internal-testing/tiny-random-LlamaForCausalLM"
    settings = Gateway(staging_documents).settings
    staging_router = next(item for item in staging_documents if item["kind"] == "Deployment"
                          and item["metadata"]["name"] == "sglang-router")
    routes = json.loads(staging_router["spec"]["template"]["spec"]["containers"][0]["env"][0]["value"])
    assert settings["catalogModelIds"] == [model]
    assert settings["inferenceModelIds"] == [model]
    router_slot = next(item for item in staging_documents if item["kind"] == "Service" and item["metadata"]["name"] == settings["routerService"])
    assert router_slot["spec"]["clusterIP"] == "None"
    assert routes["routes"] == {model: [model]}
    # The byte manifest of the staging model download is the only ConfigMap.
    assert [item["metadata"]["name"] for item in staging_documents if item["kind"] == "ConfigMap"] == [
        "model-manifest"]
    assert not any(container["name"] == "ta-attest" for document in staging_documents
                   if document["kind"] in {"Deployment", "StatefulSet"}
                   for container in document["spec"]["template"]["spec"]["containers"])
    agent = next(item for item in staging_documents if item["kind"] == "Deployment"
                 and item["metadata"]["name"] == "gateway-update-agent")
    assert agent["spec"]["replicas"] == 1 and agent["spec"]["strategy"]["type"] == "Recreate"
    client = agent["spec"]["template"]["spec"]["containers"][0]
    assert client["image"] == yaml.safe_load((ROOT / "tests/release-v1/fixtures/release-values.yaml").read_text())["images"]["rolloutClient"]
    assert client["args"] == ["-u", "-c", (CHART / "files/staging-validation-agent.py").read_text()]
    client_env = {item["name"]: item.get("value") for item in client["env"]}
    assert json.loads(client_env["UPDATE_ROUTER_HOSTS"]) == [settings["routerService"] + ".default.svc.cluster.local"]
    assert client["securityContext"]["runAsNonRoot"] is True
    assert client["securityContext"]["readOnlyRootFilesystem"] is True
    assert agent["spec"]["template"]["spec"]["serviceAccountName"] == "gateway-update-agent"
    role = next(item for item in staging_documents if item["kind"] == "Role"
                and item["metadata"]["name"] == "gateway-update-agent")
    assert role["rules"] == [{"apiGroups": [""], "resources": ["secrets"],
                              "resourceNames": ["gateway-update-task"], "verbs": ["get"]}]
    assert not any(item["kind"] == "Deployment" and item["metadata"]["name"] == "gateway-update-agent"
                   for item in production)
    helm("template", "example", str(CHART), *NEUTRAL_MODE,
         "--set", "stagingValidation.enabled=true", success=False)

    check_plain_http_behind_the_mesh()
    check_override_replaces_strategy()
    check_gateway_slot()
    check_router_slot()
    check_front_door_load_balancer()
    check_model_cache()
    check_model_download()
    check_model_download_scheme()
    check_model_download_sources()
    check_model_verity_root()
    check_worker_placement()
    check_served_model_name()
    check_gateway_placement()
    check_router_exit_ranges()
    check_front_door_namespace()
    check_c8s_admission()
    check_telemetry_collector()
    check_node_log_agent()
    print("Helm neutral-default and safety tests passed.")


def check_long_request_limits(production: list[dict]) -> None:
    """The router outlasts the gateway, and its admission never sits below
    the workers (docs/long-context-sizing.md)."""
    def router_args(documents):
        router = next(item for item in documents if item['kind'] == 'Deployment'
                      and item['metadata']['name'] == 'sglang-router')
        return router['spec']['template']['spec']['containers'][0]['args']
    args = router_args(production)
    assert '--request-timeout-secs=14460' in args, args
    assert not any(arg.startswith(('--max-concurrent-requests', '--queue-size', '--queue-timeout-secs'))
                   for arg in args), args
    # More than one worker: keep the breaker but make a single request unable
    # to open it. The failure threshold must stay strictly above the retry
    # count so a request's own retries cannot self-trip a breaker and cascade.
    assert '--retry-max-retries=2' in args, args
    assert '--cb-failure-threshold=5' in args, args
    assert '--cb-timeout-duration-secs=5' in args, args
    assert '--disable-circuit-breaker' not in args, args
    cb = int(next(a.split('=')[1] for a in args if a.startswith('--cb-failure-threshold=')))
    retries = int(next(a.split('=')[1] for a in args if a.startswith('--retry-max-retries=')))
    assert cb > retries, (cb, retries, args)
    production_files = ('-f', str(ROOT / 'tests/fixtures/deployments/production-values.yaml'),
                        '-f', str(ROOT / 'tests/release-v1/fixtures/release-values.yaml'))

    def attempt(*arguments):
        return subprocess.run(['helm', 'template', 'confidential-inference', str(CHART),
                               '--namespace', 'confidential-inference', *production_files, *arguments],
                              capture_output=True, text=True)
    # A router timeout below the gateway's total time.
    rejected = attempt('--set', 'router.requestTimeoutSeconds=14399')
    assert rejected.returncode != 0 and 'router.requestTimeoutSeconds' in rejected.stderr
    # The production workers run 16 requests each (workerExtraArgs), so a
    # router ceiling below 2 x 16 would hold requests they could run.
    rejected = attempt('--set', 'router.maxConcurrentRequests=31')
    assert rejected.returncode != 0 and 'router.maxConcurrentRequests' in rejected.stderr
    accepted = attempt('--set', 'router.maxConcurrentRequests=32', '--set', 'router.queueSize=64')
    assert accepted.returncode == 0, accepted.stderr
    args = router_args([item for item in yaml.safe_load_all(accepted.stdout) if item])
    assert {'--max-concurrent-requests=32', '--queue-size=64', '--queue-timeout-secs=60'} <= set(args), args
    # One worker: no circuit breaker, which would only refuse every client.
    accepted = attempt('--set', 'inference.replicas=1')
    assert accepted.returncode == 0, accepted.stderr
    args = router_args([item for item in yaml.safe_load_all(accepted.stdout) if item])
    assert '--disable-circuit-breaker' in args and not any(
        a.startswith('--cb-failure-threshold=') for a in args), args
    # The first token cannot wait longer than the whole request.
    rejected = attempt('--set', 'gateway.protection.firstTokenTimeoutSeconds=14401',
                       '--set', 'router.requestTimeoutSeconds=86400',
                       '--set', 'gateway.protection.upstreamTimeoutSeconds=14400')
    assert rejected.returncode != 0
    # The gateway's first-token timeout comes before the front door's 504.
    rejected = attempt('--set', 'gateway.protection.firstTokenTimeoutSeconds=3600')
    assert rejected.returncode != 0 and 'frontDoorIdleTimeoutSeconds' in rejected.stderr
    rejected = attempt('--set', 'gateway.protection.nonStreamTimeoutSeconds=3600')
    assert rejected.returncode != 0 and 'nonStreamTimeoutSeconds' in rejected.stderr
    rejected = attempt('--set', 'gateway.protection.nonStreamTimeoutSeconds=1000')
    assert rejected.returncode != 0 and 'at least gateway.protection.firstTokenTimeoutSeconds' in rejected.stderr
    # The chart's worker values, and their conflict with workerExtraArgs.
    rejected = attempt('--set', 'inference.contextLength=1048576',
                       '--set-json', 'inference.workerExtraArgs=["--context-length=131072"]')
    assert rejected.returncode != 0 and '--context-length' in rejected.stderr
    accepted = attempt('--set', 'inference.contextLength=1048576', '--set', 'inference.maxRunningRequests=8',
                       '--set-json', 'inference.workerExtraArgs=["--sampling-backend=pytorch"]')
    assert accepted.returncode == 0, accepted.stderr
    workers = [item for item in yaml.safe_load_all(accepted.stdout) if item and item['kind'] == 'StatefulSet'
               and item['metadata']['name'] == 'inference-worker']
    assert workers
    for worker in workers:
        container_args = worker['spec']['template']['spec']['containers'][0]['args']
        assert [arg for arg in container_args if arg.startswith('--context-length')] == ['--context-length=1048576']
        assert [arg for arg in container_args if arg.startswith('--max-running-requests')] == [
            '--max-running-requests=8']


def check_provider_feed() -> None:
    """gateway.providerFeed: the chart fills the model's Hugging Face ID and
    context from the deployment, and refuses a feed the deployment cannot
    serve: a context that a body limit on the path cannot carry, or an output
    longer than the context."""
    feed_fixtures = ROOT / "tests/api/provider-feed"
    # The settings the gateway test turns into the V2 document that
    # tests/api/test_provider_feed.py checks against the schema.
    rendered = Gateway(render("-f", str(feed_fixtures / "values.yaml"))).settings["providerFeed"]
    assert rendered == json.loads((feed_fixtures / "settings.json").read_text()), rendered
    model = {"id": "example/model", "name": "Example", "maxOutputTokens": 4096, "isReady": True,
             "quantization": "fp8", "pricingUsdPerMillionTokens": {"prompt": "0.14", "completion": "0.28"}}
    feed = {"frontDoorMaxRequestBodyBytes": 1048576, "models": [model]}
    values = {"inference": {"contextLength": 131072}, "gateway": {"providerFeed": feed}}
    [rendered] = Gateway(render_values(values)).settings["providerFeed"]["models"]
    assert rendered == {**model, "huggingFaceId": "example/model", "maxContextTokens": 131072}, rendered
    # Explicit values win.
    explicit = {**model, "huggingFaceId": "org/weights", "maxContextTokens": 65536}
    values["gateway"]["providerFeed"] = {**feed, "models": [explicit]}
    assert Gateway(render_values(values)).settings["providerFeed"]["models"] == [explicit]
    # No context to take.
    assert "set maxContextTokens" in render_values(
        {"inference": {"mode": "simulator", "contextLength": 0}, "gateway": {"providerFeed": feed}}, success=False)
    # The front door's limit must be stated.
    values = {"inference": {"contextLength": 131072}, "gateway": {"providerFeed": {"models": [model]}}}
    assert "frontDoorMaxRequestBodyBytes" in render_values(values, success=False)
    # 1M tokens fit neither the 2 MiB gateway default nor the 1 MiB front door default.
    big_gateway = {"maximumBodyBytes": 33554432, "bodyMemoryBytes": 4294967296}
    values = {"inference": {"contextLength": 1048576}, "gateway": {"providerFeed": feed}}
    assert "maximumBodyBytes" in render_values(values, success=False)
    values["gateway"]["protection"] = big_gateway
    assert "frontDoorMaxRequestBodyBytes" in render_values(values, success=False)
    values["gateway"]["providerFeed"] = {**feed, "frontDoorMaxRequestBodyBytes": 34603008}
    assert Gateway(render_values(values)).settings["providerFeed"]["models"][0]["maxContextTokens"] == 1048576
    # The output cannot be longer than the context.
    values["gateway"]["providerFeed"] = {**feed, "frontDoorMaxRequestBodyBytes": 34603008,
                                         "models": [{**model, "maxContextTokens": 65536, "maxOutputTokens": 100000}]}
    assert "maxOutputTokens" in render_values(values, success=False)
    # A price must be a quoted decimal string, and an integer bound an integer.
    values["gateway"]["providerFeed"] = {**feed, "models": [
        {**model, "pricingUsdPerMillionTokens": {"prompt": 0.14, "completion": "0.28"}}]}
    values["inference"]["contextLength"] = 131072
    assert "prompt" in render_values(values, success=False)
    values["gateway"]["providerFeed"] = {**feed, "supportedParameters": {"top_k": {"type": "integer", "min": 1.5}}}
    assert "min" in render_values(values, success=False)


def check_gateway_concurrency_caps() -> None:
    """The chart schema accepts per-key and per-address concurrency up to 1024,
    matching the gateway's validate_args, and rejects anything above it."""
    render_values({"gateway": {"protection": {"perKeyConcurrency": 1024, "perAddressConcurrency": 1024}}})
    assert "perKeyConcurrency" in render_values(
        {"gateway": {"protection": {"perKeyConcurrency": 1025}}}, success=False)
    assert "perAddressConcurrency" in render_values(
        {"gateway": {"protection": {"perAddressConcurrency": 1025}}}, success=False)


def check_cold_path_warmup(production: list[dict]) -> None:
    """Every confidential-sglang engine worker runs --warmups=confidential_cold_path,
    before the server listens (staging-39086210fdc6 compiled 20 kernels after
    ready without it). Only the chart may set --warmups."""
    def worker_args(documents):
        workers = [item for item in documents if item['kind'] == 'StatefulSet'
                   and item['metadata']['name'] == 'inference-worker']
        assert workers
        return [worker['spec']['template']['spec']['containers'][0]['args'] for worker in workers]
    production_files = ('-f', str(ROOT / 'tests/fixtures/deployments/production-values.yaml'),
                        '-f', str(ROOT / 'tests/release-v1/fixtures/release-values.yaml'))
    for args in worker_args(production):
        assert [a for a in args if a.startswith('--warmups')] == ['--warmups=confidential_cold_path'], args
    engine_set = ('--set', 'inference.engineImage=confidentialSglangEngine',
                  '--set', 'images.confidentialSglangEngine=ghcr.io/confidential-dot-ai/confidential-sglang/engine@sha256:' + '0' * 64)
    sized = (*engine_set, '--set-json', 'inference.workerExtraArgs=[]', '--set', 'inference.contextLength=65536')
    engine = render(*production_files, *sized)
    for args in worker_args(engine):
        assert [a for a in args if a.startswith('--warmups')] == ['--warmups=confidential_cold_path'], args
    refused = subprocess.run(['helm', 'template', 'warmup-test', str(CHART), *production_files, *sized,
                              '--set', 'inference.workerExtraArgs[0]=--warmups=other'],
                             capture_output=True, text=True)
    assert refused.returncode != 0 and 'sets --warmups' in refused.stderr, refused.stderr
    # argparse takes a unique prefix: --warmup would replace the chart's --warmups.
    abbreviated = subprocess.run(['helm', 'template', 'warmup-test', str(CHART), *production_files, *sized,
                                  '--set', 'inference.workerExtraArgs[0]=--warmup=other'], capture_output=True, text=True)
    assert abbreviated.returncode != 0 and 'sets --warmups' in abbreviated.stderr, abbreviated.stderr
    # The warmup's longest prompt is 32,768 tokens; a shorter context length would fail at startup.
    short = subprocess.run(['helm', 'template', 'warmup-test', str(CHART), *production_files, *engine_set,
                            '--set-json', 'inference.workerExtraArgs=[]', '--set', 'inference.contextLength=8192'], capture_output=True, text=True)
    assert short.returncode != 0 and 'at least 32,770' in short.stderr, short.stderr
    assert render(*production_files, *engine_set, '--set-json', 'inference.workerExtraArgs=[]', '--set', 'inference.contextLength=65536')
    # The context length may not come from workerExtraArgs or the model's default.
    unset = subprocess.run(['helm', 'template', 'warmup-test', str(CHART), *production_files, *engine_set,
                            '--set-json', 'inference.workerExtraArgs=["--context-length=8192"]',
                            '--set', 'inference.contextLength=0'], capture_output=True, text=True)
    assert unset.returncode != 0 and 'contextLength is required' in unset.stderr, unset.stderr
    given = subprocess.run(['helm', 'template', 'warmup-test', str(CHART), *production_files, *engine_set,
                            '--set-json', 'inference.workerExtraArgs=["--context=8192"]',
                            '--set', 'inference.contextLength=65536'], capture_output=True, text=True)
    assert given.returncode != 0 and 'sets --context-length' in given.stderr, given.stderr


def check_flashinfer_disable_jit(production: list[dict]) -> None:
    """inference.flashinferDisableJit sets FLASHINFER_DISABLE_JIT=1 on the model worker only.

    A FlashInfer compile at run time stalls the SGLang scheduler; on
    2026-11-19 one let the liveness probe kill both staging workers. The
    default stays false: today's worker image carries no prebuilt FlashInfer
    JIT cache, so the flag would fail its first sampling request. The default
    render must not change, because the C8s allowlist pins the worker env.
    """
    def worker_env(documents):
        workers = [item for item in documents if item['kind'] == 'StatefulSet'
                   and item['metadata']['name'] == 'inference-worker']
        assert workers
        return [{item['name']: item.get('value') for item in worker['spec']['template']['spec']['containers'][0]['env']}
                for worker in workers]
    assert all('FLASHINFER_DISABLE_JIT' not in env for env in worker_env(production))
    production_files = ('-f', str(ROOT / 'tests/fixtures/deployments/production-values.yaml'),
                        '-f', str(ROOT / 'tests/release-v1/fixtures/release-values.yaml'))
    enabled = render(*production_files, '--set', 'inference.flashinferDisableJit=true')
    assert all(env.get('FLASHINFER_DISABLE_JIT') == '1' for env in worker_env(enabled))
    # The CPU simulator has no FlashInfer: the flag renders nothing there.
    simulator = render('--set', 'inference.flashinferDisableJit=true')
    assert all('FLASHINFER_DISABLE_JIT' not in env for env in worker_env(simulator))
    rejected = subprocess.run(['helm', 'template', 'flag-test', str(CHART), *NEUTRAL_MODE,
                               '--set-string', 'inference.flashinferDisableJit=yes'],
                              capture_output=True, text=True)
    assert rejected.returncode != 0 and 'flashinferDisableJit' in rejected.stderr, rejected.stderr


def check_router_policy() -> None:
    """Routing knobs reach the cluster router; invalid types and ranges fail early."""
    router = next(item for item in render("--set", "router.policy=power_of_two",
                                        "--set-json", 'router.cacheThreshold=0.6',
                                        "--set", "router.balanceAbsThreshold=8",
                                        "--set-json", 'router.balanceRelThreshold=1.2')
                  if item["kind"] == "Deployment" and item["metadata"]["name"] == "sglang-router")
    args = router["spec"]["template"]["spec"]["containers"][0]["args"]
    for flag in ("--policy=power_of_two", "--cache-threshold=0.6",
                 "--balance-abs-threshold=8", "--balance-rel-threshold=1.2"):
        assert flag in args, args
    for key, values in {
        "policy": ('"unknown"', '0', 'null'),
        "cacheThreshold": ('-0.1', '1.1', '"0.3"', 'null'),
        "balanceAbsThreshold": ('-1', '1.5', '"8"', 'null', '65537', '1000000'),
        "balanceRelThreshold": ('0.9', '"1.5"', 'null'),
    }.items():
        for value in values:
            helm("template", "example", str(CHART), *NEUTRAL_MODE,
                 "--set-json", f"router.{key}={value}", success=False)


def check_router_discovery(documents: list[dict]) -> None:
    """The router finds the workers with Kubernetes service discovery.

    One StatefulSet runs every worker under one C8s entry. The router watches
    its pods through the API server's own address (its allowlist exit), with
    a projected token and a Role that reads pods only. The confidential-sglang
    router takes its client settings from CI_ROUTER_KUBE_*; the engine image's
    router reads the kubeconfig that the setup script writes.
    """
    def one(kind, name):
        (item,) = [item for item in documents if item["kind"] == kind and item["metadata"]["name"] == name]
        return item
    router = one("Deployment", "sglang-router")
    pod = router["spec"]["template"]["spec"]
    container = pod["containers"][0]
    flags = container["args"]
    assert container["command"] == ["python3"]
    assert flags[:2] == ["-I", "-c"]
    setup, server, server_name, configured_namespace, credentials, *args = flags[2:]
    assert setup == (CHART / "files/router-kubeconfig.py").read_text()
    assert server == "https://kubernetes-api:6443"
    assert server_name == "kubernetes.default.svc"
    assert credentials == "/mnt/c8s-data/kubernetes"
    assert not any(arg.startswith("--worker-urls") or "inference-worker-0" in arg for arg in args), args
    namespace = next(arg for arg in args if arg.startswith("--service-discovery-namespace=")).partition("=")[2]
    assert args[:5] == ["--service-discovery", f"--service-discovery-namespace={namespace}",
                        "--service-discovery-port=30000", "--selector=app.kubernetes.io/component=inference-worker",
                        "--selector=confidential.ai/traffic-eligible=true"], args
    assert pod["hostAliases"] == [{"ip": "192.0.2.30", "hostnames": ["kubernetes-api"]}]
    assert pod["serviceAccountName"] == "sglang-router"
    assert namespace == configured_namespace
    env = {item["name"]: item["value"] for item in container["env"]}
    assert "KUBECONFIG" not in env
    assert env["CI_ROUTER_KUBE_API_SERVER"] == server
    assert env["CI_ROUTER_KUBE_TLS_SERVER_NAME"] == server_name
    assert env["CI_ROUTER_KUBE_CA_FILE"] == f"{credentials}/ca.crt"
    assert env["CI_ROUTER_KUBE_TOKEN_FILE"] == f"{credentials}/token"
    assert container["volumeMounts"] == [{"name": "kubernetes", "mountPath": "/mnt/c8s-data/kubernetes", "readOnly": True}]
    (volume,) = pod["volumes"]
    sources = volume["projected"]["sources"]
    assert sources[0] == {"serviceAccountToken": {"path": "token", "expirationSeconds": 3600}}
    assert sources[1:] == [{"configMap": {"name": "kube-root-ca.crt", "items": [
        {"key": "ca.crt", "path": "ca.crt"}]}}]
    assert not any(item["kind"] == "ConfigMap" and item["metadata"]["name"] == "sglang-router-kubeconfig"
                   for item in documents)

    script = {"__name__": "router_setup"}
    exec(setup, script)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "kubeconfig"
        with patch("sys.argv", ["-c", *flags[3:]]), patch("os.execv") as launch, \
                patch("tempfile.mkdtemp", return_value=directory), patch.dict("os.environ", {"KUBECONFIG": "/ignored"}):
            script["main"]()
            assert script["os"].environ["KUBECONFIG"] == str(path)
        launch.assert_called_once_with(script["sys"].executable,
                                       [script["sys"].executable, "/usr/local/bin/ci-sglang-router", *args])
        config = json.loads(path.read_text())
        assert config["clusters"][0]["cluster"] == {
            "server": server, "certificate-authority": f"{credentials}/ca.crt", "tls-server-name": server_name}
        assert config["users"][0]["user"] == {"tokenFile": f"{credentials}/token"}
        assert config["contexts"][0]["context"]["namespace"] == namespace
        assert config["current-context"] == "discovery"
        for forbidden in ("exec", "auth-provider"):
            config["users"][0]["user"][forbidden] = {}
            rejected_path = Path(directory) / forbidden
            try:
                script["write_kubeconfig"](config, rejected_path)
            except ValueError as error:
                assert "refuses exec and auth-provider" in str(error)
            else:
                raise AssertionError(f"accepted {forbidden} in the router kubeconfig")
            assert not rejected_path.exists()
            del config["users"][0]["user"][forbidden]
    # The service account mounts no token of its own; the Role reads pods only.
    account = one("ServiceAccount", "sglang-router")
    assert account["automountServiceAccountToken"] is False
    assert one("Role", "sglang-router-pods")["rules"] == [
        {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch"]}]
    binding = one("RoleBinding", "sglang-router-pods")
    assert binding["roleRef"]["name"] == "sglang-router-pods"
    assert binding["subjects"] == [{"kind": "ServiceAccount", "name": "sglang-router", "namespace": namespace}]
    # The workers: one StatefulSet, one entry, and the label the router selects.
    (worker,) = [item for item in documents if item["kind"] == "StatefulSet"]
    assert worker["metadata"]["name"] == "inference-worker"
    assert worker["spec"]["podManagementPolicy"] == "Parallel"
    template = worker["spec"]["template"]
    assert template["metadata"]["annotations"]["confidential.ai/cw"] == "inference-worker"
    assert template["metadata"]["labels"]["confidential.ai/traffic-eligible"] == "true"
    assert template["metadata"]["labels"]["app.kubernetes.io/component"] == "inference-worker"


def check_router_exit_ranges() -> None:
    """router.discovery.apiServer.cidrs: the allowlist exit ranges of an address set at deploy time.

    The release render of the allowlist knows only the ranges; the deploy
    sets the address. The ranges go on the router Deployment (not its pod),
    the pod dials the address, and a known address must be in a range.
    """
    def router(*arguments):
        documents = render(*arguments)
        (item,) = [item for item in documents if item["kind"] == "Deployment"
                   and item["metadata"]["name"] == "sglang-router"]
        (policy,) = [item for item in documents if item["kind"] == "NetworkPolicy"
                     and item["metadata"]["name"] == "router-paths"]
        return item, policy
    annotation = "inference.confidential.ai/egress-cidrs"
    default, default_policy = router()
    assert annotation not in default["metadata"].get("annotations", {})
    # The release render: ranges, and the documentation address (not known yet).
    ranges = ("--set-json", 'router.discovery.apiServer.cidrs=["10.48.64.0/18","10.50.0.0/16"]')
    rendered, policy = router(*ranges)
    assert rendered["metadata"]["annotations"] == {annotation: "10.48.64.0/18,10.50.0.0/16"}
    assert rendered["spec"]["template"] == default["spec"]["template"], "the ranges must not change the pod"
    # The NetworkPolicy names only the port: the API server is a host identity
    # to Cilium, and C8s limits the address to the exit ranges.
    assert policy == default_policy
    assert {"ports": [{"protocol": "TCP", "port": 6443}]} in policy["spec"]["egress"]
    # The deploy: the address in a range.
    for address in ("10.48.64.0", "10.48.100.7", "10.48.127.255", "10.50.255.1"):
        rendered, _ = router(*ranges, "--set", f"router.discovery.apiServer.address={address}")
        assert rendered["spec"]["template"]["spec"]["hostAliases"] == [{"ip": address, "hostnames": ["kubernetes-api"]}]
        assert rendered["metadata"]["annotations"] == {annotation: "10.48.64.0/18,10.50.0.0/16"}
        assert rendered["spec"]["template"]["spec"]["containers"] == default["spec"]["template"]["spec"]["containers"]
    # An address outside every range: C8s would drop the connection.
    for address in ("10.48.128.1", "10.48.63.255", "10.51.0.1"):
        error = render_values({"router": {"discovery": {"apiServer": {
            "address": address, "cidrs": ["10.48.64.0/18", "10.50.0.0/16"]}}}}, success=False)
        assert "is in no range of router.discovery.apiServer.cidrs" in error, error
    single, _ = router("--set-json", 'router.discovery.apiServer.cidrs=["203.0.113.9/32"]',
                       "--set", "router.discovery.apiServer.address=203.0.113.9")
    assert single["metadata"]["annotations"] == {annotation: "203.0.113.9/32"}
    # C8s refuses an exit broader than /16, and more than 8 exits.
    for cidrs in (["10.0.0.0/8"], ["10.48.0.0/15"], ["10.48.64.0"], ["10.48.64.0/18", "10.48.64.0/18"],
                  [f"10.{i}.0.0/16" for i in range(9)]):
        error = render_values({"router": {"discovery": {"apiServer": {"cidrs": cidrs}}}}, success=False)
        assert "cidrs" in error, error


def check_gateway_placement() -> None:
    """The gateway's pods run on scheduling.gatewayNodeName, or on any node with the gatewayNodeSelector labels."""
    staging = ("--values", "tests/fixtures/deployments/production-values.yaml",
               "--values", "tests/fixtures/deployments/staging-values.yaml",
               "--values", "tests/release-v1/fixtures/release-values.yaml")
    def selectors(*arguments):
        found = {}
        for profile, names in ((TELEMETRY, {"gateway", "telemetry-collector"}), (staging, {"gateway-update-agent"})):
            for item in render(*profile, *arguments):
                if item["kind"] == "Deployment" and item["metadata"]["name"] in names:
                    found[item["metadata"]["name"]] = item["spec"]["template"]["spec"]["nodeSelector"]
        assert set(found) == {"gateway", "telemetry-collector", "gateway-update-agent"}, found
        return found
    default = selectors()
    assert default["gateway"] == default["telemetry-collector"] == {"kubernetes.io/hostname": "gateway-node"}
    assert default["gateway-update-agent"] == {"kubernetes.io/hostname": "gateway-node-1"}
    for pool in ({"cloud.confidential.ai/node-pool": "gateway"},
                 {"cloud.confidential.ai/node-pool": "gateway", "kubernetes.io/os": "linux"}):
        assert all(selector == pool for selector in
                   selectors("--set-json", f"scheduling.gatewayNodeSelector={json.dumps(pool)}").values())


def check_worker_placement() -> None:
    """A downloading worker is placed by the scheduler; a C8s volume worker stays on its nodes."""
    def worker_pod(*arguments, values=None):
        if values is not None:
            documents = render_values(values, *arguments)
        else:
            documents = render(*arguments)
        (worker,) = [item for item in documents if item["kind"] == "StatefulSet"]
        return worker["spec"]["template"]["spec"]
    # The default: every worker on scheduling.inferenceNodeName.
    assert worker_pod()["nodeSelector"] == {"kubernetes.io/hostname": "inference-node"}
    # C8s model volumes: the listed nodes.
    pod = worker_pod("--set-json", 'scheduling.inferenceNodeNames=["node-a","node-b"]')
    assert "nodeSelector" not in pod
    (term,) = pod["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
    assert term == {"matchExpressions": [{"key": "kubernetes.io/hostname", "operator": "In",
                                           "values": ["node-a", "node-b"]}]}
    # A pool of nodes that all have the volume: by its label, not by name.
    pool = {"cloud.confidential.ai/node-pool": "gpu"}
    pod = worker_pod("--set-json", 'scheduling.inferenceNodeNames=["node-a"]',
                     "--set-json", f"scheduling.inferencePoolSelector={json.dumps(pool)}")
    assert pod["nodeSelector"] == pool and "affinity" not in pod
    # Model download: no hostname, only the optional node labels.
    download = download_values()
    pod = worker_pod(values=download)
    assert "nodeSelector" not in pod and "affinity" not in pod
    download["scheduling"] = {"inferenceNodeNames": ["node-a"],
                              "inferenceNodeSelector": {"inference.confidential.ai/role": "gpu"}}
    pod = worker_pod(values=download)
    assert pod["nodeSelector"] == {"inference.confidential.ai/role": "gpu"} and "affinity" not in pod


def check_served_model_name() -> None:
    """The gateway sends the model's requests to the name its workers serve it under."""
    def rendered(*arguments):
        documents = render(*arguments)
        worker = next(item for item in documents if item["kind"] == "StatefulSet")["spec"]["template"]["spec"]["containers"][0]
        (served,) = [arg.split("=", 1)[1] for arg in worker["args"] if arg.startswith("--served-model-name=")]
        return served, json.loads(Gateway(documents).env["GATEWAY_RUNTIME_CONFIG"])
    model, settings = rendered()
    assert settings["inferenceModelIds"] == [model] and "modelRoutes" not in settings
    served, settings = rendered("--set", "inference.servedModelName=deployment-1")
    assert served == "deployment-1" and settings["inferenceModelIds"] == [model]
    assert settings["modelRoutes"] == {model: [served], served: [served]}
    # The collector labels the workers' series with the served name.
    production = str(ROOT / "tests/fixtures/deployments/production-values.yaml")
    collector = next(item for item in render("-f", production, "--set", "gateway.usage.enabled=false", "--set", "inference.servedModelName=deployment-1")
                     if item["kind"] == "Deployment" and item["metadata"]["name"] == "telemetry-collector")
    config = collector["spec"]["template"]["spec"]["containers"][0]["args"][0]
    assert '"replacement":"deployment-1","target_label":"model_name"' in config.replace(" ", ""), config[:400]
    # With usage on, the served name must be an approved served model of the public one.
    usage = ["--set", "gateway.usage.enabled=true", "--set-json",
             f'gateway.usage.models={{"{model}": {{"served_model": "{model}", "model_revision": "r"}}}}']
    refused = subprocess.run(["helm", "template", "example", str(CHART), *NEUTRAL_MODE, *usage,
                              "--set", "inference.servedModelName=deployment-1"], capture_output=True, text=True)
    assert refused.returncode != 0 and "approved served models must include inference.servedModelName" in refused.stderr, refused.stderr


def check_worker_probes(production: list[dict]) -> None:
    """Liveness does not generate; startup, readiness and the router do.

    On 2026-11-19 a 67 s FlashInfer JIT compile stalled each staging worker's
    scheduler. /health then ran a generation, so the liveness probe killed
    both workers mid-compile. With SGLANG_ENABLE_HEALTH_ENDPOINT_GENERATION
    false, /health answers without the scheduler and /health_generate still
    generates one token (SGLang http_server.py health_generate).
    """
    for documents in (production, render()):
        workers = [item for item in documents if item['kind'] == 'StatefulSet'
                   and item['metadata']['name'].startswith('inference-worker')]
        assert workers
        for worker in workers:
            container = worker['spec']['template']['spec']['containers'][0]
            env = {item['name']: item.get('value') for item in container['env']}
            assert env['SGLANG_ENABLE_HEALTH_ENDPOINT_GENERATION'] == 'false'
            paths = {probe: container[probe]['httpGet']['path']
                     for probe in ('startupProbe', 'readinessProbe', 'livenessProbe')}
            assert paths == {'startupProbe': '/health_generate', 'readinessProbe': '/health_generate',
                             'livenessProbe': '/health'}, paths
        router = next(item for item in documents if item['kind'] == 'Deployment'
                      and item['metadata']['name'] == 'sglang-router')
        args = router['spec']['template']['spec']['containers'][0]['args']
        assert [arg for arg in args if arg.startswith('--health-check-endpoint')] == [
            '--health-check-endpoint=/health_generate'], args


if __name__ == "__main__":
    main()
