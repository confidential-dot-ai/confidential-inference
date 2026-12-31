"""inference.layout pair: the recipe deepseek-v41-flash-262k-4xb200 on the chart.

Each replica is one pair pod (inference-pair-<i>: prefill and decode of the
engine image's launch plan dsv41-262k in one sglang-pair container) and one
PD router pod (pd-router-<i>). The cache-aware router routes between the PD
routers. The values are the recipe's (scripts/recipe-values.py), then the
environment's (tests/fixtures/deployments/dsv41-pair-environment-values.yaml),
then the release's, the order a deployment applies them.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "helm/confidential-inference"
RECIPE = ROOT / "recipes/deepseek-v41-flash-262k-4xb200/recipe.yaml"
ENVIRONMENT = ROOT / "tests/fixtures/deployments/dsv41-pair-environment-values.yaml"
RELEASE_VALUES = ROOT / "tests/release-v1/fixtures/release-values.yaml"
NAMESPACE = "confidential-inference"
ENGINE = "ghcr.io/confidential-dot-ai/confidential-sglang/engine@sha256:" + "e" * 64
ROUTER = "ghcr.io/confidential-dot-ai/confidential-sglang/router@sha256:" + "f" * 64
MODEL = "deepseek-ai/DeepSeek-V4.1-Flash-1017"
MODEL_PATH = "/mnt/c8s-data/models/dsv41"
# The C8s model volume of a deployment without a download: the GPU worker's
# `persistent` disk, opened from this CDS path.
VOLUME_SOURCE = "/confidential-inference/volumes/persistent"
VOLUME = ("--set", "inference.model.download.enabled=false", "--set-string",
          f"inference.model.c8sVolumeSource={VOLUME_SOURCE}", "--set-json", 'inference.model.volumeNames=["persistent"]',
          "--set-json", 'scheduling.inferenceNodeNames=["gpu-0"]')
SEED_HOST = {"serverName": "models-seed.example.invalid", "address": "198.51.100.7"}


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


RV = load("recipe_values_pair", ROOT / "scripts/recipe-values.py")
KCM = runpy.run_path(str(ROOT / "scripts/kernel-cache-manifest.py"))


def recipe_values() -> dict:
    return RV.recipe_values(RV.load(RECIPE), RV.release_image_keys(None))


def render(*extra: str, values: dict | None = None, check: bool = True) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory() as temporary:
        recipe = Path(temporary) / "recipe-values.yaml"
        recipe.write_text(RV.dump(values or recipe_values()))
        images = Path(temporary) / "images.yaml"
        images.write_text(yaml.safe_dump({"images": {"confidentialSglangEngine": ENGINE,
                                                     "confidentialSglangRouter": ROUTER}}))
        return subprocess.run(["helm", "template", "example", str(CHART), "--namespace", NAMESPACE,
                               "--values", str(recipe), "--values", str(ENVIRONMENT),
                               "--values", str(RELEASE_VALUES), "--values", str(images), *extra],
                              text=True, capture_output=True, check=check)


def documents(result: subprocess.CompletedProcess) -> list[dict]:
    return [item for item in yaml.safe_load_all(result.stdout) if item]


def named(found: list[dict], kind: str, name: str) -> dict:
    return next(item for item in found if item["kind"] == kind and item["metadata"]["name"] == name)


def worker_layout() -> list[dict]:
    """The chart rendered without inference.layout, from the production example values."""
    return documents(subprocess.run(
        ["helm", "template", "example", str(CHART), "--namespace", NAMESPACE,
         "--values", str(ROOT / "tests/fixtures/deployments/production-values.yaml"),
         "--values", str(RELEASE_VALUES)], text=True, capture_output=True, check=True))


def hostname_variable(statefulset: dict) -> str:
    """The HOSTNAME that the StatefulSet's one container sets."""
    [container] = statefulset["spec"]["template"]["spec"]["containers"]
    [hostname] = [item["value"] for item in container["env"] if item["name"] == "HOSTNAME"]
    return hostname


def pair_config(found: list[dict]) -> dict:
    container = named(found, "StatefulSet", "inference-pair")["spec"]["template"]["spec"]["containers"][0]
    args = container["args"]
    return json.loads(args[args.index("--config-json") + 1])


class PairLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.values = recipe_values()
        cls.documents = documents(render())
        cls.two = documents(render("--set", "inference.replicas=2"))

    def test_cluster_routing_overrides_leave_pd_router_args_unchanged(self):
        changed = documents(render("--set", "router.policy=power_of_two",
                                   "--set-json", "router.cacheThreshold=0.6",
                                   "--set-json", "router.balanceAbsThreshold=65536",
                                   "--set-json", "router.balanceRelThreshold=1.2"))
        def args(found, name):
            return named(found, "Deployment", name)["spec"]["template"]["spec"]["containers"][0]["args"]
        pd_names = [item["metadata"]["name"] for item in self.documents
                    if item["kind"] == "Deployment" and item["metadata"]["name"].startswith("pd-router-")]
        self.assertTrue(pd_names)
        for name in pd_names:
            self.assertEqual(args(changed, name), args(self.documents, name))
        for flag in ("--policy=power_of_two", "--cache-threshold=0.6",
                     "--balance-abs-threshold=65536", "--balance-rel-threshold=1.2"):
            self.assertIn(flag, args(changed, "sglang-router"))

    def test_cluster_and_pd_routers_share_the_pair_startup_budget(self):
        for budget in (10800, 21600):
            with self.subTest(budget=budget):
                found = documents(render("--set", f"inference.pair.startupTimeoutSeconds={budget}",
                                         "--set", "inference.replicas=2"))
                self.assertEqual(pair_config(found)["startupTimeoutSeconds"], budget)
                for name in ("sglang-router", "pd-router-0", "pd-router-1"):
                    container = named(found, "Deployment", name)["spec"]["template"]["spec"]["containers"][0]
                    self.assertIn(f"--worker-startup-timeout-secs={budget}", container["args"])

    def test_one_statefulset_of_identical_pairs_and_no_worker(self):
        for found, replicas in ((self.documents, 1), (self.two, 2)):
            pairs = named(found, "StatefulSet", "inference-pair")
            self.assertEqual(pairs["spec"]["replicas"], replicas)
            self.assertFalse([item for item in found if item["metadata"]["name"] == "inference-worker"])
            routers = sorted(item["metadata"]["name"] for item in found
                             if item["kind"] == "Deployment" and item["metadata"]["name"].startswith("pd-router-"))
            self.assertEqual(routers, [f"pd-router-{index}" for index in range(replicas)])

    def test_the_pair_and_the_worker_set_a_fixed_hostname_variable(self):
        pair = named(self.two, "StatefulSet", "inference-pair")
        worker = named(worker_layout(), "StatefulSet", "inference-worker")
        self.assertEqual(hostname_variable(pair), "inference-pair")
        self.assertEqual(hostname_variable(worker), "inference-worker")

    def test_the_pair_pod_runs_one_container_with_four_gpus(self):
        template = named(self.documents, "StatefulSet", "inference-pair")["spec"]["template"]
        containers = template["spec"]["containers"]
        self.assertEqual([c["name"] for c in containers], ["sglang-pair"])
        self.assertNotIn("initContainers", template["spec"])
        container = containers[0]
        self.assertEqual(container["image"], ENGINE)
        self.assertEqual(container["command"], ["/opt/dsv41/bin/python", "/usr/local/bin/sglang-pair"])
        self.assertEqual(container["resources"]["limits"]["nvidia.com/gpu"], 4)
        self.assertEqual(container["resources"]["requests"]["nvidia.com/gpu"], 4)
        # The environment's requests, not the chart's.
        self.assertEqual((container["resources"]["requests"]["cpu"], container["resources"]["requests"]["memory"]),
                         ("32", "400Gi"))
        annotations = template["metadata"]["annotations"]
        self.assertEqual(annotations["confidential.ai/cw"], "inference-pair")
        self.assertNotIn("confidential.ai/attested-gpu-count", annotations)
        self.assertNotIn("confidential.ai/gpu-architectures", annotations)
        self.assertNotIn("confidential.ai/c8s-volumes", annotations)
        # The model download: one emptyDir and the manifest, no per-pair model disk.
        volumes = {volume["name"]: volume for volume in template["spec"]["volumes"]}
        self.assertEqual(sorted(volumes), ["model-download", "model-manifest", "scratch", "shm"])
        self.assertIn("emptyDir", volumes["model-download"])
        self.assertEqual(template["spec"]["hostAliases"], [{"ip": "192.0.2.20", "hostnames": ["models.example.invalid"]}])
        probes = {kind: container[kind]["httpGet"]["path"] for kind in ("startupProbe", "readinessProbe", "livenessProbe")}
        self.assertEqual(probes, {"startupProbe": "/startupz", "readinessProbe": "/readyz", "livenessProbe": "/livez"})

    def test_the_model_gate_downloads_checks_and_holds_the_engram(self):
        gate = pair_config(self.documents)["modelGate"]
        self.assertEqual(gate[:2], ["/bin/sh", "-c"])
        self.assertIn("/usr/local/bin/fetch-model --endpoint=http://models.example.invalid:8080 fetch", gate[2])
        self.assertIn("--manifest-sha256=eb73a3749d5c99994b018a6063068c2ca28871900415fc364fbbfe1b07300629", gate[2])
        check = gate[gate.index("/usr/local/bin/wait-for-model"):]
        self.assertIn(f"--path={MODEL_PATH}", check)
        self.assertIn(f"--expected-repository={MODEL}", check)
        self.assertIn("--expected-revision=1bae0e1088993b9b82de08f59de5be5a34e42170", check)
        self.assertIn("--expected-file=model.safetensors.index.json="
                      "74b0686a3d2891980d5e303251b075a3bccae2c2ff650747db2620a649b98fa8", check)
        self.assertEqual(check[check.index("--") + 1:], [
            "/opt/dsv41/bin/python", "/opt/sglang/recipes/deepseek-v41/launcher/hold_engram_cache.py",
            "--model", MODEL_PATH, "--ready-file", "/run/dsv41/engram.ready"])

    def test_the_gateway_settings_carry_the_supported_parameters(self):
        container = named(self.documents, "Deployment", "gateway")["spec"]["template"]["spec"]["containers"][0]
        env = {item["name"]: item.get("value") for item in container["env"]}
        settings = json.loads(env["GATEWAY_RUNTIME_CONFIG"])
        by_name = {item["name"]: item for item in settings["supportedParameters"]}
        self.assertIn("model", by_name)
        self.assertIn("messages", by_name)
        self.assertNotIn("chat_template", by_name)
        self.assertEqual(by_name["n"], {"name": "n", "allowed": [1]})
        self.assertEqual(by_name["best_of"], {"name": "best_of", "allowed": [1]})
        self.assertEqual(by_name["min_p"], {"name": "min_p", "allowed": [0]})
        self.assertEqual(by_name["logprobs"], {"name": "logprobs", "allowed": [False]})
        self.assertEqual(by_name["top_logprobs"], {"name": "top_logprobs", "allowed": [0]})
        # The chart schema checks the shape.
        bad = {**self.values, "gateway": {"supportedParameters": [{"name": "n", "when": 2}]}}
        result = render(values=bad, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("supportedParameters", result.stderr)

    def test_flashinfer_jit_is_off_only_when_the_values_say_so(self):
        values = {**self.values, "inference": {**self.values["inference"], "flashinferDisableJit": False}}
        for worker in pair_config(documents(render(values=values)))["workers"]:
            self.assertNotIn("FLASHINFER_DISABLE_JIT", worker["env"])

    def test_parallel_start_is_on_by_default_and_absent_when_off(self):
        self.assertIs(True, pair_config(self.documents)["parallelStart"])
        self.assertNotIn("parallelStart", pair_config(documents(render("--set", "inference.pair.parallelStart=false"))))

    def test_both_workers_run_the_plan_with_the_chart_flags_and_the_warmup(self):
        config = pair_config(self.documents)
        self.assertEqual(set(config), {"workers", "modelGate", "statusPort", "progressTimeoutSeconds",
                                       "startupTimeoutSeconds", "shutdownTimeoutSeconds", "parallelStart"})
        workers = config["workers"]
        self.assertEqual([w["role"] for w in workers], ["prefill", "decode"])
        for worker in workers:
            plan = self.values["inference"]["pair"][worker["role"]]
            self.assertEqual((worker["gpus"], worker["ranks"], worker["port"]), (2, 2, plan["port"]))
            self.assertEqual(worker["command"], [
                "/opt/dsv41/bin/python", "-m", "sglang.launch_server", f"--model-path={MODEL_PATH}",
                f"--served-model-name={MODEL}", "--host=0.0.0.0", "--warmups=confidential_cold_path", *plan["args"]])
            # The recipe's engine.flashinferDisableJit: true.
            self.assertEqual(worker["env"], {**plan["env"], "HF_HUB_OFFLINE": "1",
                                             "SGLANG_ENABLE_HEALTH_ENDPOINT_GENERATION": "false",
                                             "FLASHINFER_DISABLE_JIT": "1"})
            self.assertIn("MC_INTRANODE_NVLINK", worker["env"])
            self.assertNotIn("CUDA_VISIBLE_DEVICES", worker["env"])

    def test_the_workers_serve_the_model_under_the_name_the_values_give(self):
        for worker in pair_config(documents(render("--set", "inference.servedModelName=deployment-1")))["workers"]:
            self.assertIn("--served-model-name=deployment-1", worker["command"])

    def test_each_pd_router_reaches_only_its_own_pair(self):
        router = self.values["inference"]["pair"]["router"]
        for index in range(2):
            deployment = named(self.two, "Deployment", f"pd-router-{index}")
            template = deployment["spec"]["template"]
            self.assertEqual(template["metadata"]["annotations"]["confidential.ai/cw"], f"pd-router-{index}")
            self.assertEqual(template["metadata"]["labels"]["app.kubernetes.io/component"], "pd-router")
            self.assertEqual(template["spec"]["hostname"], f"pd-router-{index}")
            self.assertNotIn("hostAliases", template["spec"])
            container = template["spec"]["containers"][0]
            self.assertEqual(container["image"], ROUTER)
            host = f"inference-pair-{index}.inference-pairs.{NAMESPACE}.svc.cluster.local"
            self.assertEqual(container["args"][:6], ["--pd-disaggregation", "--prefill", f"http://{host}:8041", "8999",
                                                     "--decode", f"http://{host}:8042"])
            self.assertEqual(container["args"][6:6 + len(router["args"])], router["args"])
            self.assertIn("--port=8040", container["args"])
            # A roll drains the PD router like the cluster router, for at
            # least the gateway's request cap.
            gateway = named(self.two, "Deployment", "gateway")["spec"]["template"]["spec"]["containers"][0]
            settings = next(item["value"] for item in gateway["env"] if item["name"] == "GATEWAY_RUNTIME_CONFIG")
            grace = max(900, json.loads(settings)["upstreamTimeoutSeconds"])
            self.assertIn(f"--shutdown-grace-period-secs={grace}", container["args"])
            self.assertEqual(container["lifecycle"], {"preStop": {"sleep": {"seconds": 35}}})
            self.assertEqual(template["spec"]["terminationGracePeriodSeconds"], 35 + grace + 15)

    def test_the_pair_drains_for_the_longest_gateway_request(self):
        gateway = named(self.documents, "Deployment", "gateway")["spec"]["template"]["spec"]["containers"][0]
        settings = next(item["value"] for item in gateway["env"] if item["name"] == "GATEWAY_RUNTIME_CONFIG")
        upstream = json.loads(settings)["upstreamTimeoutSeconds"]
        config = pair_config(self.documents)
        self.assertGreaterEqual(config["shutdownTimeoutSeconds"], upstream)
        pair = next(item for item in self.documents if item["kind"] == "StatefulSet"
                    and item["metadata"]["name"] == "inference-pair")
        self.assertEqual(pair["spec"]["template"]["spec"]["terminationGracePeriodSeconds"],
                         config["shutdownTimeoutSeconds"] + 15)

    def test_pool_selectors_place_the_pairs_and_the_router_by_node_labels(self):
        pair = named(self.two, "StatefulSet", "inference-pair")["spec"]["template"]["spec"]
        router = named(self.two, "Deployment", "sglang-router")["spec"]["template"]["spec"]
        self.assertNotIn("nodeSelector", pair)
        self.assertEqual(list(router["nodeSelector"]), ["kubernetes.io/hostname"])
        gpu, cpu = {"cloud.confidential.ai/node-pool": "gpu"}, {"cloud.confidential.ai/node-pool": "cpu"}
        found = documents(render("--set", "inference.replicas=2",
                                 "--set-json", f"scheduling.inferencePoolSelector={json.dumps(gpu)}",
                                 "--set-json", f"scheduling.routerNodeSelector={json.dumps(cpu)}"))
        pair = named(found, "StatefulSet", "inference-pair")["spec"]["template"]["spec"]
        self.assertEqual(pair["nodeSelector"], gpu)
        self.assertNotIn("affinity", pair)
        self.assertEqual(named(found, "Deployment", "sglang-router")["spec"]["template"]["spec"]["nodeSelector"], cpu)
        # The pool selector replaces the volume's node pin and inferenceNodeSelector.
        for extra in (VOLUME, ("--set-json", 'scheduling.inferenceNodeSelector={"role": "other"}')):
            pair = named(documents(render(*extra, "--set-json", f"scheduling.inferencePoolSelector={json.dumps(gpu)}")),
                         "StatefulSet", "inference-pair")["spec"]["template"]["spec"]
            self.assertEqual(pair["nodeSelector"], gpu)
            self.assertNotIn("affinity", pair)

    def test_pd_router_selector_and_spread_place_only_the_pd_routers(self):
        gateway, gpu = {"cloud.confidential.ai/node-pool": "gateway"}, {"inference.confidential.ai/role": "gpu"}
        pool = [{"name": "b", "replicas": 2, "servedModelName": "example-b"}]
        base = ("--set", "inference.replicas=2", "--set-json", f"inference.additionalPairPools={json.dumps(pool)}",
                "--set-json", f"scheduling.inferenceNodeSelector={json.dumps(gpu)}")
        before = documents(render(*base))
        after = documents(render(*base, "--set-json", f"scheduling.pdRouterNodeSelector={json.dumps(gateway)}",
                                 "--set", "scheduling.pdRouterSpread=true"))
        key = lambda item: (item["kind"], item["metadata"]["name"])
        changed = sorted(key(item) for item, other in zip(before, after) if item != other)
        self.assertEqual([key(item) for item in before], [key(item) for item in after])
        routers = ["pd-router-0", "pd-router-1", "pd-router-b-0", "pd-router-b-1"]
        self.assertEqual(changed, [("Deployment", name) for name in routers])
        for name in routers:
            old = named(before, "Deployment", name)["spec"]["template"]["spec"]
            new = named(after, "Deployment", name)["spec"]["template"]["spec"]
            self.assertEqual(old["nodeSelector"], gpu)
            self.assertNotIn("topologySpreadConstraints", old)
            self.assertEqual(new["nodeSelector"], gateway)
            (spread,) = new.pop("topologySpreadConstraints")
            self.assertEqual({**old, "nodeSelector": gateway}, new)
            self.assertEqual((spread["maxSkew"], spread["topologyKey"], spread["whenUnsatisfiable"], spread["nodeTaintsPolicy"]),
                             (1, "kubernetes.io/hostname", "DoNotSchedule", "Honor"))
            selector = spread["labelSelector"]
            self.assertEqual(selector["matchLabels"]["app.kubernetes.io/component"], "pd-router")
            if name.startswith("pd-router-b-"):
                self.assertEqual(selector["matchLabels"]["confidential.ai/pair-pool"], "b")
                self.assertNotIn("matchExpressions", selector)
            else:
                self.assertNotIn("confidential.ai/pair-pool", selector["matchLabels"])
                self.assertEqual(selector["matchExpressions"],
                                 [{"key": "confidential.ai/pair-pool", "operator": "DoesNotExist"}])
            labels = named(after, "Deployment", name)["spec"]["template"]["metadata"]["labels"]
            self.assertTrue(all(labels.get(k) == v for k, v in selector["matchLabels"].items()))

    def test_the_cache_aware_router_routes_between_the_pd_routers(self):
        container = named(self.two, "Deployment", "sglang-router")["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(container["image"], ROUTER)
        args = container["args"]
        self.assertIn("--policy=cache_aware", args)
        self.assertIn("--selector=app.kubernetes.io/component=pd-router", args)
        self.assertIn("--service-discovery-port=8040", args)
        self.assertNotIn("--selector=app.kubernetes.io/component=inference-worker", args)

    def test_no_control_plane_address_is_in_the_chart_or_the_recipe(self):
        """The router's API server address is a deploy-time value: the render uses the one it is given."""
        router = named(documents(render("--set", "router.discovery.apiServer.address=192.0.2.77")),
                       "Deployment", "sglang-router")["spec"]["template"]["spec"]
        self.assertEqual(router["hostAliases"], [{"ip": "192.0.2.77", "hostnames": ["kubernetes-api"]}])
        self.assertIn("https://kubernetes-api:6443", router["containers"][0]["args"])
        default = yaml.safe_load((CHART / "values.yaml").read_text())["router"]["discovery"]["apiServer"]["address"]
        self.assertTrue(default.startswith("192.0.2."), "the chart default must be a documentation address")
        # No IPv4 address in the pair template or the recipe.
        for path in (RECIPE, CHART / "templates/inference-pairs.yaml"):
            self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", path.read_text().replace("0.0.0.0", "")), path)
        self.assertNotIn("apiServer", json.dumps(self.values))
        # Only the cache-aware router talks to the API server; the pairs and PD routers do not.
        for item in self.two:
            if item["kind"] in ("Deployment", "StatefulSet") and item["metadata"]["name"] != "sglang-router":
                self.assertNotIn("kubernetes-api", json.dumps(item))

    def test_network_policies_open_only_the_pair_paths(self):
        policies = {item["metadata"]["name"]: item["spec"] for item in self.documents if item["kind"] == "NetworkPolicy"}
        ports = lambda rule: sorted(port["port"] for port in rule["ports"])  # noqa: E731
        router = policies["router-paths"]["egress"][0]
        self.assertEqual(router["to"][0]["podSelector"]["matchLabels"], {"app.kubernetes.io/component": "pd-router"})
        self.assertEqual(ports(router), [8040])
        self.assertEqual(ports(policies["pd-router-paths"]["egress"][0]), [8041, 8042])
        self.assertEqual(ports(policies["pd-router-paths"]["ingress"][0]), [8040])
        self.assertEqual(ports(policies["pair-ingress"]["ingress"][0]), [8041, 8042])
        # The KV bootstrap port stays inside the pod (loopback).
        self.assertNotIn(8999, [port["port"] for spec in policies.values()
                                for rule in spec.get("ingress", []) + spec.get("egress", [])
                                for port in rule.get("ports", [])])
        download = policies["inference-worker-model-download"]
        self.assertIn("inference-pair", download["podSelector"]["matchExpressions"][0]["values"])
        cds = policies["workloads-to-c8s-ta"]["podSelector"]["matchExpressions"][0]["values"]
        self.assertTrue({"inference-pair", "pd-router"} <= set(cds))

    def test_c8s_admission_accepts_every_pod(self):
        admission = runpy.run_path(str(ROOT / "scripts/check-c8s-admission.py"))
        for found in (render(), render("--set", "inference.replicas=2", "--set", "telemetry.enabled=false")):
            self.assertEqual(admission["refusals"](documents(found)), [])

    def test_the_chart_refuses_a_pair_it_cannot_run(self):
        values = recipe_values()
        cases = {
            "--host, which the chart sets": lambda v: v["inference"]["pair"]["prefill"]["args"].append("--host=1.2.3.4"),
            "--warmups, which the chart sets": lambda v: v["inference"]["pair"]["decode"]["args"].append("--warmup"),
            "which sglang-pair sets": lambda v: v["inference"]["pair"]["decode"]["env"].update(CUDA_VISIBLE_DEVICES="0"),
            "not the pair's 4 GPUs": lambda v: v["inference"].update(gpusPerReplica=8),
            "needs inference.pair.plan": lambda v: v["inference"]["pair"].update(prefill={}),
            "ports must differ": lambda v: v["inference"]["pair"]["decode"].update(port=8041),
        }
        for message, edit in cases.items():
            with self.subTest(message=message):
                changed = json.loads(json.dumps(values))
                edit(changed)
                result = render(values=changed, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

    def test_node_loss_tolerations_default_to_kubernetes_and_follow_the_environment(self):
        """The routers and pairs tolerate an unreachable or not-ready node for
        scheduling.nodeLossTolerationSeconds: 300 by default, as Kubernetes would."""
        def tolerations(found: list[dict]) -> dict[str, list]:
            names = ["inference-pair", "sglang-router", "pd-router-0", "pd-router-1"]
            return {item["metadata"]["name"]: item["spec"]["template"]["spec"].get("tolerations")
                    for item in found if item["kind"] in ("StatefulSet", "Deployment")
                    and item["metadata"]["name"] in names}

        def expected(seconds: int) -> list[dict]:
            return [{"key": key, "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": seconds}
                    for key in ("node.kubernetes.io/unreachable", "node.kubernetes.io/not-ready")]
        found = tolerations(self.two)
        self.assertEqual(sorted(found), ["inference-pair", "pd-router-0", "pd-router-1", "sglang-router"])
        self.assertEqual(found, {name: expected(300) for name in found})
        longer = tolerations(documents(render("--set", "inference.replicas=2",
                                              "--set", "scheduling.nodeLossTolerationSeconds=1800")))
        self.assertEqual(longer, {name: expected(1800) for name in found})
        # The aggregated workers (inference.layout worker) too.
        for seconds in (300, 1800):
            result = subprocess.run(["helm", "template", "example", str(CHART), "--namespace", NAMESPACE,
                                     "--values", str(ROOT / "tests/fixtures/deployments/production-values.yaml"),
                                     "--values", str(RELEASE_VALUES),
                                     "--set", f"scheduling.nodeLossTolerationSeconds={seconds}"],
                                    text=True, capture_output=True, check=True)
            workers = named(documents(result), "StatefulSet", "inference-worker")
            self.assertEqual(workers["spec"]["template"]["spec"]["tolerations"], expected(seconds))
        for bad in ("-1", "86401"):
            with self.subTest(value=bad):
                result = render("--set", f"scheduling.nodeLossTolerationSeconds={bad}", check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("nodeLossTolerationSeconds", result.stderr)

    def test_the_router_memory_gauges_leave_from_both_router_jobs(self):
        """confidential-sglang#29: the router launcher adds ci_router_memory_{current,peak}_bytes, unlabeled,
        to the cache-aware router's and each PD router's metrics. No name filter and no label filter of
        the collector may drop them."""
        telemetry = ("--set", "telemetry.enabled=true", "--set", "telemetry.deployment=test-deployment",
                     "--set", "telemetry.relay.serverName=relay.example.com",
                     "--set", "telemetry.relay.address=203.0.113.7",
                     "--set", "telemetry.metrics.tenantId=00000000-0000-0000-0000-000000000001",
                     "--set", "telemetry.metrics.clientId=00000000-0000-0000-0000-000000000002",
                     "--set", "telemetry.metrics.dataCollectionRule=dcr-" + "0" * 32)
        collector = named(documents(render(*telemetry)), "Deployment", "telemetry-collector")
        (argument,) = collector["spec"]["template"]["spec"]["containers"][0]["args"]
        config = json.loads(argument.removeprefix("--config=yaml:"))
        jobs = {job["job_name"]: job for job in
                config["receivers"]["prometheus"]["config"]["scrape_configs"]}
        for name in ("sglang-router", "pd-router"):
            job = jobs[name]
            relabels = job.get("metric_relabel_configs", [])
            # No rule filters by metric name; path/endpoint filters accept empty labels
            # so unlabeled router memory gauges always leave, followed by labelkeep.
            for rule in relabels[:-1]:
                self.assertNotIn("__name__", rule.get("source_labels", []), (name, rule))
                if rule.get("source_labels") in (["path"], ["endpoint"]):
                    self.assertRegex("", rule["regex"], (name, rule))
            keep = relabels[-1]
            self.assertEqual(keep["action"], "labelkeep", (name, keep))
            for label in ("__name__", "job", "instance", "component"):
                self.assertRegex(label, f"^(?:{keep['regex']})$", (name, keep))
        # The second gate keeps labels only; it never removes a series.
        statements = config["processors"]["transform/metrics"]["metric_statements"]
        self.assertTrue(all(item.startswith("keep_keys(datapoint.attributes, ") for item in statements), statements)
        contract = yaml.safe_load((ROOT / "docs/observability-metrics.yaml").read_text())
        sources = {rule["source"] for rule in contract["recordingRules"]}
        self.assertTrue({"ci_router_memory_peak_bytes", "ci_router_memory_current_bytes"} <= sources)

    def seed_values(self, *, image: str = ENGINE, plan: str = "dsv41-262k", repository: str = "confidential-ai/kernel-cache",
                    files: list | None = None) -> dict:
        with tempfile.TemporaryDirectory() as temporary:
            cache = Path(temporary)
            (cache / "triton/abc").mkdir(parents=True)
            (cache / "triton/abc/kernel.cubin").write_bytes(b"cubin")
            (cache / "inductor/locks").mkdir(parents=True)
            (cache / "inductor/locks/a.lock").write_bytes(b"")
            manifest = KCM["manifest"](cache, repository, image, plan).decode()
        if files is not None:
            changed = json.loads(manifest)
            changed["files"] = files
            manifest = json.dumps(changed)
        values = recipe_values()
        values["inference"]["pair"]["kernelCache"]["seed"] = {"enabled": True, "manifest": manifest}
        return values

    def seed_gate(self, *extra: str) -> list[str]:
        return pair_config(documents(render(*extra, values=self.seed_values())))["modelGate"]

    def test_the_kernel_cache_seed_is_off_by_default(self):
        found = self.documents
        self.assertFalse([item for item in found if item["metadata"]["name"] == "kernel-cache-manifest"])
        template = named(found, "StatefulSet", "inference-pair")["spec"]["template"]["spec"]
        self.assertNotIn("kernel-cache-manifest", [volume["name"] for volume in template["volumes"]])
        self.assertNotIn("kernel-cache-manifest", json.dumps(pair_config(found)["modelGate"]))
        self.assertNotIn("volumeClaimTemplates", named(found, "StatefulSet", "inference-pair")["spec"])

    def test_the_kernel_cache_seed_fills_the_plan_cache_before_the_model_gate(self):
        values = self.seed_values()
        manifest = values["inference"]["pair"]["kernelCache"]["seed"]["manifest"]
        found = documents(render(values=values))
        self.assertEqual(named(found, "ConfigMap", "kernel-cache-manifest")["data"]["manifest.json"], manifest)
        self.assertEqual(json.loads(manifest)["immutable_revision"], "sha256-" + "e" * 64 + "-dsv41-262k")
        self.assertEqual([item["path"] for item in json.loads(manifest)["files"]], ["triton/abc/kernel.cubin"])
        gate = pair_config(found)["modelGate"]
        self.assertEqual(gate[:2], ["/bin/sh", "-c"])
        self.assertEqual(gate[3], "sh")
        self.assertIn("for e in http://models.example.invalid:8080; do (ulimit -n \"`ulimit -Hn`\" 2>/dev/null; exec timeout 900 /usr/local/bin/fetch-model --endpoint=$e fetch "
                      "--path=/tmp/dsv41/kernel-cache --manifest=/mnt/c8s-data/kernel-cache-manifest/manifest.json "
                      f"--manifest-sha256={hashlib.sha256(manifest.encode()).hexdigest()} "
                      "--revision-metadata=.kernel-cache-manifest.json", gate[2])
        self.assertTrue(gate[2].endswith('exec "$@"'))
        # Then the model gate, unchanged.
        self.assertEqual(gate[4:], pair_config(self.documents)["modelGate"])
        pod = named(found, "StatefulSet", "inference-pair")["spec"]["template"]["spec"]
        self.assertIn({"name": "kernel-cache-manifest", "configMap": {"name": "kernel-cache-manifest"}}, pod["volumes"])
        self.assertIn({"name": "kernel-cache-manifest", "mountPath": "/mnt/c8s-data/kernel-cache-manifest", "readOnly": True},
                      pod["containers"][0]["volumeMounts"])
        # The workers keep the plan's cache paths: the seed lands where they look.
        for worker in pair_config(found)["workers"]:
            self.assertEqual(worker["env"]["TRITON_CACHE_DIR"], "/tmp/dsv41/kernel-cache/triton")
        admission = runpy.run_path(str(ROOT / "scripts/check-c8s-admission.py"))
        self.assertEqual(admission["refusals"](found), [])

    def test_the_recipe_renders_the_plan_kernel_cache_directory(self):
        self.assertEqual(recipe_values()["inference"]["pair"]["kernelCache"], {"planDirectory": "/tmp/dsv41/kernel-cache"})
        layout = RV.release_layout("dsv41-262k", None)
        for directory in ("kernel-cache", "/var/cache/kernels", "/tmp/../etc"):
            with self.subTest(directory=directory):
                changed = json.loads(json.dumps(layout))
                changed["paths"]["kernel_cache_dir"] = directory
                with self.assertRaisesRegex(RV.RecipeError, "kernel_cache_dir"):
                    RV.values(RV.load(RECIPE), RV.release_image_keys(None), changed)

    def test_the_kernel_cache_seed_is_the_plan_whole_cache_tree(self):
        """planDirectory must be the workers' SGLANG_CACHE_DIR, and every compiler cache must be below it."""
        cases = {}
        for directory in ("/tmp/dsv41/kernel-cache/triton", "/tmp/dsv41/other"):
            values = self.seed_values()
            values["inference"]["pair"]["kernelCache"]["planDirectory"] = directory
            cases[directory] = (values, "is not the prefill worker's SGLANG_CACHE_DIR")
        values = self.seed_values()
        values["inference"]["pair"]["decode"]["env"]["TRITON_CACHE_DIR"] = "/tmp/triton"
        cases["decode triton"] = (values, "inference.pair.decode.env TRITON_CACHE_DIR /tmp/triton is not below")
        values = self.seed_values()
        values["inference"]["pair"]["prefill"]["env"]["CUDA_CACHE_PATH"] = "/tmp/dsv41/kernel-cache-nv"
        cases["sibling prefix"] = (values, "inference.pair.prefill.env CUDA_CACHE_PATH")
        values = self.seed_values()
        del values["inference"]["pair"]["prefill"]["env"]["SGLANG_CACHE_DIR"]
        cases["unset"] = (values, "SGLANG_CACHE_DIR (unset)")
        for name, (values, message) in cases.items():
            with self.subTest(case=name):
                result = render(values=values, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
        # A trailing slash is the same directory.
        values = self.seed_values()
        values["inference"]["pair"]["kernelCache"]["planDirectory"] = "/tmp/dsv41/kernel-cache/"
        self.assertIn("--path=/tmp/dsv41/kernel-cache ", pair_config(documents(render(values=values)))["modelGate"][2])

    def test_the_kernel_cache_seed_tries_each_download_host_in_order(self):
        hosts = [{"serverName": "cache.example.invalid", "address": "10.95.0.80"},
                 {"serverName": "models.example.invalid", "address": "192.0.2.20"}]
        script = self.seed_gate("--set-json", f"inference.model.download.hosts={json.dumps(hosts)}")[2]
        self.assertIn("for e in http://cache.example.invalid:8080 http://models.example.invalid:8080; do "
                      "(ulimit -n \"`ulimit -Hn`\" 2>/dev/null; exec timeout 900 /usr/local/bin/fetch-model --endpoint=$e fetch ", script)
        self.assertIn('if wait $f; then f=; break; fi; echo "kernel cache seed: $e failed" >&2; done; '
                      '[ -z "$f" ] || echo ', script)
        self.assertIn('[ ! -d /tmp/dsv41/kernel-cache ] || chmod -R u+w /tmp/dsv41/kernel-cache; ', script)
        self.assertTrue(script.endswith('trap - TERM INT; exec "$@"'))
        self.assertNotRegex(script, r"exit 1(?![0-9])")

    def test_the_rendered_kernel_cache_seed_raises_only_fetch_models_open_file_limit(self):
        """An engine image's fetch-model before confidential-sglang #123 opens every seed file at once:
        the seed gate raises its soft open-file limit to the hard limit, and leaves the model gate's alone."""
        with tempfile.TemporaryDirectory() as temporary:
            log = Path(temporary) / "log"
            stub = Path(temporary) / "fetch-model"
            stub.write_text(f'#!/bin/sh\necho "fetch $(ulimit -Sn) $(ulimit -Hn)" >> "{log}"\n')
            stub.chmod(0o755)
            script = self.seed_gate()[2].replace("/usr/local/bin/fetch-model", str(stub))
            limited = ["python3", "-c", "import os, resource, sys; resource.setrlimit(resource.RLIMIT_NOFILE, "
                       "(256, 4096)); os.execvp(sys.argv[1], sys.argv[1:])"]
            done = subprocess.run([*limited, "/bin/sh", "-c", script, "sh", "sh", "-c",
                                   f'echo "gate $(ulimit -Sn) $(ulimit -Hn)" >> "{log}"'],
                                  capture_output=True, text=True, timeout=30)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(log.read_text().split("\n")[:-1], ["fetch 4096 4096", "gate 256 4096"])

    def test_the_rendered_kernel_cache_seed_makes_the_cache_writable(self):
        """fetch-model leaves 0444 files; the seed gate's chmod -R u+w makes them writable before the
        model gate runs, because FlashInfer and ninja write into the cache."""
        one = self.seed_gate()
        with tempfile.TemporaryDirectory() as temporary:
            cache_dir = Path(temporary) / "kernel-cache"
            readonly_stub = Path(temporary) / "fetch-model-ro"
            readonly_stub.write_text(
                f'#!/bin/sh\nmkdir -p "{cache_dir}/flashinfer"\n'
                f'printf "log" > "{cache_dir}/flashinfer/flashinfer_jit.log"\n'
                f'chmod 0444 "{cache_dir}/flashinfer/flashinfer_jit.log"\nexit 0\n'
            )
            readonly_stub.chmod(0o755)
            ro_script = one[2].replace("/usr/local/bin/fetch-model", str(readonly_stub)).replace(
                "/tmp/dsv41/kernel-cache", str(cache_dir)
            )
            ro_done = subprocess.run(
                ["/bin/sh", "-c", ro_script, "sh", "sh", "-c", f'test -w "{cache_dir}/flashinfer/flashinfer_jit.log"'],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(ro_done.returncode, 0, ro_done.stderr)

    def test_the_rendered_kernel_cache_seed_runs_failover_and_goes_on_cold(self):
        """Run the rendered seed shell with a fetch-model stub: the hosts go in order, the first success
        stops the loop, and when every host fails the model gate still runs (a cold cache, not a failed
        pair). TERM stops the running fetch at once, without the next host or the model gate."""
        import os
        import signal
        import time
        hosts = [{"serverName": "cache.example.invalid", "address": "10.95.0.80"},
                 {"serverName": "models.example.invalid", "address": "192.0.2.20"}]
        two = self.seed_gate("--set-json", f"inference.model.download.hosts={json.dumps(hosts)}")
        one = self.seed_gate()
        cache, server = "http://cache.example.invalid:8080", "http://models.example.invalid:8080"
        with tempfile.TemporaryDirectory() as temporary:
            log = Path(temporary) / "log"
            stub = Path(temporary) / "fetch-model"
            stub.write_text('#!/bin/sh\nendpoint=${1#--endpoint=}\necho "fetch $endpoint $3" >> "$LOG"\n'
                            'case " $FAIL " in *" $endpoint "*) exit 7;; esac\n'
                            '[ -n "$SLEEP" ] && exec sleep "$SLEEP"\nexit 0\n')
            stub.chmod(0o755)
            gate = ["sh", "-c", f'echo "gate $*" >> "{log}"', "sh", "--model-gate-arg"]

            def command(rendered: list[str], model_gate: list[str] = gate) -> list[str]:
                self.assertEqual(rendered[:2], ["/bin/sh", "-c"])
                return ["/bin/sh", "-c", rendered[2].replace("/usr/local/bin/fetch-model", str(stub)), rendered[3],
                        *model_gate]

            def run(rendered: list[str], fail: str = "") -> tuple[int, list[str], str]:
                log.write_text("")
                done = subprocess.run(command(rendered), env={**os.environ, "LOG": str(log), "FAIL": fail, "SLEEP": ""},
                                      capture_output=True, text=True, timeout=30)
                return done.returncode, log.read_text().split("\n")[:-1], done.stderr

            path = "--path=/tmp/dsv41/kernel-cache"
            self.assertEqual(run(two)[:2], (0, [f"fetch {cache} {path}", "gate --model-gate-arg"]))
            code, lines, stderr = run(two, fail=cache)
            self.assertEqual((code, lines), (0, [f"fetch {cache} {path}", f"fetch {server} {path}", "gate --model-gate-arg"]))
            self.assertIn(f"kernel cache seed: {cache} failed", stderr)
            self.assertNotIn("no source gave it", stderr)
            code, lines, stderr = run(two, fail=f"{cache} {server}")
            self.assertEqual((code, lines), (0, [f"fetch {cache} {path}", f"fetch {server} {path}", "gate --model-gate-arg"]))
            self.assertIn("kernel cache seed: no source gave it; the workers compile their kernels", stderr)
            # One host: the loop runs once and the pair goes on cold (the model download would exit 1).
            code, lines, stderr = run(one, fail=server)
            self.assertEqual((code, lines), (0, [f"fetch {server} {path}", "gate --model-gate-arg"]))
            self.assertIn("no source gave it", stderr)
            # The model gate's own exit code is the gate's.
            log.write_text("")
            failing = command(two, ["sh", "-c", "exit 3", "sh"])
            self.assertEqual(subprocess.run(failing, env={**os.environ, "LOG": str(log), "FAIL": "", "SLEEP": ""},
                                            capture_output=True, timeout=30).returncode, 3)
            # TERM during a fetch: 143 at once, no next host, no model gate.
            log.write_text("")
            process = subprocess.Popen(command(two), env={**os.environ, "LOG": str(log), "FAIL": "", "SLEEP": "30"},
                                       stderr=subprocess.DEVNULL)
            for _ in range(200):
                if log.read_text():
                    break
                time.sleep(0.05)
            time.sleep(0.2)
            process.send_signal(signal.SIGTERM)
            self.assertEqual(process.wait(timeout=10), 143)
            self.assertEqual(log.read_text().split("\n")[:-1], [f"fetch {cache} {path}"])
            # A host that hangs counts as failed at the timeout, and the next one is tried.
            log.write_text("")
            hung = command(two)
            hung[2] = hung[2].replace("exec timeout 900 ", "exec timeout 1 ")
            done = subprocess.run(hung, env={**os.environ, "LOG": str(log), "FAIL": "", "SLEEP": "30"},
                                  capture_output=True, text=True, timeout=30)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(log.read_text().split("\n")[:-1],
                             [f"fetch {cache} {path}", f"fetch {server} {path}", "gate --model-gate-arg"])
            self.assertIn("no source gave it", done.stderr)

    def test_the_chart_refuses_a_kernel_cache_seed_of_another_image_or_plan(self):
        other = "ghcr.io/confidential-dot-ai/confidential-sglang/engine@sha256:" + "d" * 64
        cases = {
            "not of this engine image and plan": self.seed_values(image=other),
            "not of this engine image and plan ": self.seed_values(plan="dsv41"),
            "names no repository or no file": self.seed_values(files=[]),
        }
        not_json = self.seed_values()
        not_json["inference"]["pair"]["kernelCache"]["seed"]["manifest"] = "not a manifest"
        cases["is not a fetch-model byte manifest"] = not_json
        empty = self.seed_values()
        empty["inference"]["pair"]["kernelCache"]["seed"]["manifest"] = ""
        cases["seed.manifest is required"] = empty
        for message, values in cases.items():
            with self.subTest(message=message):
                result = render(values=values, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message.strip(), result.stderr)
        # The environment's model download comes last; turn it off there. Without
        # it the seed needs its own hosts.
        result = render(*VOLUME, values=self.seed_values(), check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("needs seed.hosts, or inference.model.download", result.stderr)

    def volume_seed_values(self) -> dict:
        values = self.seed_values()
        values["inference"]["pair"]["kernelCache"]["seed"]["hosts"] = [SEED_HOST]
        return values

    def test_the_pair_reads_the_c8s_model_volume(self):
        """Download off: the pair reads the C8s volume `persistent`, checked in place, and nothing is fetched."""
        found = documents(render(*VOLUME))
        template = named(found, "StatefulSet", "inference-pair")["spec"]["template"]
        annotations = template["metadata"]["annotations"]
        self.assertEqual(annotations["confidential.ai/c8s-volumes"], f"persistent={VOLUME_SOURCE}")
        self.assertEqual(annotations["confidential.ai/c8s-volume-dir"], "/mnt/c8s-data/models")
        spec = template["spec"]
        # Pinned to the node that holds the disk, no exit, no download objects.
        self.assertEqual(spec["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
                         ["nodeSelectorTerms"][0]["matchExpressions"][0]["values"], ["gpu-0"])
        self.assertNotIn("nodeSelector", spec)
        self.assertNotIn("hostAliases", spec)
        self.assertEqual(sorted(volume["name"] for volume in spec["volumes"]), ["scratch", "shm"])
        names = {item["metadata"]["name"] for item in found}
        self.assertFalse({"model-manifest", "inference-worker-model-download", "inference-pair-kernel-cache-seed"} & names)
        gate = pair_config(found)["modelGate"]
        self.assertEqual(gate[0], "/usr/local/bin/wait-for-model")
        self.assertIn("--path=/mnt/c8s-data/models/persistent", gate)
        # The dm-verity mount, not a plain cache, and no fetch-model.
        self.assertNotIn("--plain-cache", gate)
        self.assertNotIn("fetch-model", json.dumps(gate))
        self.assertIn("--revision-metadata=.model-lock-local-manifest.json", gate)
        for worker in pair_config(found)["workers"]:
            self.assertIn("--model-path=/mnt/c8s-data/models/persistent", worker["command"])
        admission = runpy.run_path(str(ROOT / "scripts/check-c8s-admission.py"))
        self.assertEqual(admission["refusals"](found), [])

    def test_the_gate_checks_the_pinned_verity_root_only_with_check_root(self):
        root = "c" * 64
        pin = ("--set-string", f"inference.model.mountVerification.verityRootHash={root}")
        gate = pair_config(documents(render(*VOLUME, *pin)))["modelGate"]
        self.assertFalse([arg for arg in gate if arg.startswith("--expected-verity-root")])
        gate = pair_config(documents(render(*VOLUME, *pin, "--set", "inference.model.mountVerification.check=root")))[
            "modelGate"]
        self.assertIn(f"--expected-verity-root={root}", gate[:gate.index("--")])
        result = render(*VOLUME, "--set", "inference.model.mountVerification.check=root", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("needs verityRootHash", result.stderr)
        # The environment turns the download on.
        result = render(*pin, "--set", "inference.model.mountVerification.check=root", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not inference.model.download", result.stderr)

    def test_the_volume_consumer_allowlist_rules(self):
        """The allowlist generator gives the pair the volume's `data` mount rule and `secrets` grant,
        and one exit per seed address (C8s v0.101.9 docs/volumes.md "The mount policy")."""
        gen = load("generate_release_allowlist_pair", ROOT / "scripts/generate-release-allowlist.py")
        found = documents(render(*VOLUME, values=self.volume_seed_values()))
        pair = named(found, "StatefulSet", "inference-pair")
        container = pair["spec"]["template"]["spec"]["containers"][0]
        rules = gen.container_mounts(pair, container, {"mounts": []}, c8s_release="v0.101.9")
        self.assertIn({"destination": "/mnt/c8s-data/models/persistent", "kind": "data"}, rules)
        self.assertFalse([rule for rule in rules if rule["kind"] == "host"])
        self.assertEqual(gen.volume_reads(pair), [VOLUME_SOURCE])
        # The seed gate's argv must reach the node unchanged (the kubelet rewrites $( and $$).
        gen.refuse_kubelet_expansion(container)
        exits = gen.declared_egress(pair, {"controller": "StatefulSet/inference-pair", "egress": {"port": 443}})
        self.assertEqual(exits, [{"cidr": f"{SEED_HOST['address']}/32", "port": 443}])

    def test_the_kernel_cache_seed_comes_from_its_own_hosts_with_the_model_volume(self):
        found = documents(render(*VOLUME, values=self.volume_seed_values()))
        spec = named(found, "StatefulSet", "inference-pair")["spec"]["template"]["spec"]
        self.assertEqual(spec["hostAliases"], [{"ip": SEED_HOST["address"], "hostnames": [SEED_HOST["serverName"]]}])
        self.assertIn("kernel-cache-manifest", [volume["name"] for volume in spec["volumes"]])
        gate = pair_config(found)["modelGate"]
        self.assertEqual(gate[:2], ["/bin/sh", "-c"])
        # https on 443 by default, not the download's http on 8080.
        self.assertIn(f"for e in https://{SEED_HOST['serverName']}; do (ulimit -n \"`ulimit -Hn`\" 2>/dev/null; exec timeout 900 /usr/local/bin/fetch-model", gate[2])
        self.assertEqual(gate[4], "/usr/local/bin/wait-for-model")
        self.assertNotIn("--plain-cache", gate)
        policy = named(found, "NetworkPolicy", "inference-pair-kernel-cache-seed")["spec"]
        self.assertEqual(policy["podSelector"], {"matchLabels": {"app.kubernetes.io/component": "inference-pair"}})
        self.assertEqual(policy["egress"], [{"to": [{"ipBlock": {"cidr": f"{SEED_HOST['address']}/32"}}],
                                             "ports": [{"protocol": "TCP", "port": 443}]}])
        self.assertNotIn("inference-worker-model-download", {item["metadata"]["name"] for item in found})
        admission = runpy.run_path(str(ROOT / "scripts/check-c8s-admission.py"))
        self.assertEqual(admission["refusals"](found), [])

    def test_seed_hosts_add_to_the_download_hosts(self):
        """With the download on, seed.hosts are extra sources: both are aliases, the seed tries only its own."""
        found = documents(render(values=self.volume_seed_values()))
        spec = named(found, "StatefulSet", "inference-pair")["spec"]["template"]["spec"]
        self.assertEqual(spec["hostAliases"], [{"ip": "192.0.2.20", "hostnames": ["models.example.invalid"]},
                                               {"ip": SEED_HOST["address"], "hostnames": [SEED_HOST["serverName"]]}])
        gate = pair_config(found)["modelGate"]
        self.assertIn(f"for e in https://{SEED_HOST['serverName']}; do", gate[2])
        self.assertNotIn("models.example.invalid", gate[2])
        # A seed host that is also a download host is one alias.
        values = self.seed_values()
        values["inference"]["pair"]["kernelCache"]["seed"]["hosts"] = [
            {"serverName": "models.example.invalid", "address": "192.0.2.20", "scheme": "http", "port": 8080}]
        spec = named(documents(render(values=values)), "StatefulSet", "inference-pair")["spec"]["template"]["spec"]
        self.assertEqual(spec["hostAliases"], [{"ip": "192.0.2.20", "hostnames": ["models.example.invalid"]}])

    def test_the_kernel_cache_seed_key_names_the_driver_with_the_cuda_driver_cache(self):
        """nv/ (CUDA_CACHE_PATH) is keyed by the driver: a seed with it must name the pair's nvidiaDriver;
        a seed without it renders for any driver."""
        base = json.loads(self.seed_values()["inference"]["pair"]["kernelCache"]["seed"]["manifest"])
        revision = base["immutable_revision"]
        nv = [{"content_sha256": "0" * 64, "path": "nv/ComputeCache/index", "size": 1}]

        def values(revision: str, files: list | None = None, driver: str | None = None) -> dict:
            manifest = {**base, "immutable_revision": revision, "files": files or base["files"]}
            result = self.seed_values()
            result["inference"]["pair"]["kernelCache"]["seed"]["manifest"] = json.dumps(manifest)
            if driver:
                result["inference"]["pair"]["nvidiaDriver"] = driver
            return result

        self.assertEqual(values(revision)["inference"]["pair"]["decode"]["env"]["CUDA_CACHE_PATH"], "/tmp/dsv41/kernel-cache/nv")
        accepted = {"no nv/, no driver": values(revision), "no nv/, a driver": values(revision, driver="595.112.13"),
                    "nv/ and its driver": values(f"{revision}-nvidia-595.112.13", base["files"] + nv, "595.112.13")}
        for name, given in accepted.items():
            with self.subTest(case=name):
                self.assertEqual(render(values=given, check=False).returncode, 0, name)
        refused = {"holds the CUDA driver cache (nv/)": values(revision, base["files"] + nv, "595.112.13"),
                   f"not of this engine image and plan ({revision}-nvidia-595.71.05)":
                       values(f"{revision}-nvidia-595.112.13", base["files"] + nv, "595.71.05"),
                   f"not of this engine image and plan ({revision})": values(f"{revision}-nvidia-595.112.13", base["files"] + nv)}
        for message, given in refused.items():
            with self.subTest(case=message):
                result = render(values=given, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

    def test_the_kernel_cache_manifest_tool(self):
        with tempfile.TemporaryDirectory() as temporary:
            cache = Path(temporary)
            (cache / "nv").mkdir()
            (cache / "nv/index").write_bytes(b"index")
            (cache / "x.partial").write_bytes(b"")
            (cache / ".kernel-cache-manifest.json").write_bytes(b"{}")
            # nv/ is the CUDA driver cache: keyed by the driver, so the revision must name it.
            with self.assertRaisesRegex(KCM["ManifestError"], "pass --nvidia-driver"):
                KCM["manifest"](cache, "confidential-ai/kernel-cache", ENGINE, "dsv41-262k")
            with self.assertRaisesRegex(KCM["ManifestError"], "not a version"):
                KCM["manifest"](cache, "confidential-ai/kernel-cache", ENGINE, "dsv41-262k", "latest")
            manifest = json.loads(KCM["manifest"](cache, "confidential-ai/kernel-cache", ENGINE, "dsv41-262k", "595.112.13"))
            self.assertEqual(manifest["immutable_revision"], f"sha256-{ENGINE.split(':')[-1]}-dsv41-262k-nvidia-595.112.13")
            self.assertEqual(manifest["files"], [{"path": "nv/index", "size": 5,
                                                  "content_sha256": hashlib.sha256(b"index").hexdigest()}])
            self.assertEqual(manifest["schema"], "confidential-benchmark/local-model-byte-manifest/v1")
            self.assertEqual(manifest["repository"], "confidential-ai/kernel-cache")
            (cache / "link").symlink_to(cache / "nv/index")
            with self.assertRaisesRegex(KCM["ManifestError"], "symbolic link"):
                KCM["manifest"](cache, "confidential-ai/kernel-cache", ENGINE, "dsv41-262k", "595.112.13")
            (cache / "link").unlink()
            with self.assertRaisesRegex(KCM["ManifestError"], "digest-pinned"):
                KCM["manifest"](cache, "confidential-ai/kernel-cache", "engine:latest", "dsv41-262k")

    def test_the_kernel_cache_manifest_leaves_out_run_time_state(self):
        """Locks, logs and pid files of a warm cache are not seeded; commit markers and ninja's state are."""
        kept = ["deep_gemm/cache/sm100_fp8_gemm_1d1d.1b87/.committed", "triton/RVEY/_kernel.cubin",
                "torch_extensions/flashinfer_globaltimer/.ninja_log",
                "torch_extensions/flashinfer_globaltimer/.ninja_deps"]
        left_out = ["torch_extensions/flashinfer_globaltimer/lock", "flashinfer/.cache/flashinfer/0.7.3/103a/flashinfer_jit.log",
                    "inductor/locks/a.lock", "triton/RVEY/kernel.json.tmp", "worker.pid",
                    "triton/tmp.pid_12_ab/_kernel.cubin"]
        with tempfile.TemporaryDirectory() as temporary:
            cache = Path(temporary)
            for name in kept + left_out:
                (cache / name).parent.mkdir(parents=True, exist_ok=True)
                (cache / name).write_bytes(b"")
            manifest = json.loads(KCM["manifest"](cache, "confidential-ai/kernel-cache", ENGINE, "dsv41-262k"))
            self.assertEqual(sorted(kept), [item["path"] for item in manifest["files"]])

    def test_the_worker_layout_renders_as_before(self):
        """Without inference.layout, no pair object renders and the router finds the workers."""
        found = worker_layout()
        names = {item["metadata"]["name"] for item in found}
        self.assertIn("inference-worker", names)
        self.assertFalse({"inference-pair", "pd-router-0", "pd-router-paths", "pair-ingress"} & names)
        router = named(found, "Deployment", "sglang-router")["spec"]["template"]["spec"]["containers"][0]
        self.assertIn("--selector=app.kubernetes.io/component=inference-worker", router["args"])


class CedPairLayoutTests(unittest.TestCase):
    """The recipe deepseek-v41-flash-1m-4xb200 on the chart: the plan dsv41-1m-ced of the
    test record (its prefill is a CED encoder with no speculative algorithm), on the C8s model volume."""

    def test_the_ced_pair_renders_one_encoder_prefill_and_one_dspark_decode(self):
        csr = sys.modules["confidential_sglang_release"]
        fixtures = ROOT / "tests/release-v1/fixtures/confidential-sglang"
        layout = csr.read_layout("images-0123456789ab", "dsv41-1m-ced", fixtures)
        recipe = RV.load(ROOT / "recipes/deepseek-v41-flash-1m-4xb200/recipe.yaml")
        values = RV.values(recipe, RV.release_image_keys(None), layout)
        found = documents(render(*VOLUME, values=values))
        workers = {worker["role"]: worker for worker in pair_config(found)["workers"]}
        prefill, decode = workers["prefill"]["command"], workers["decode"]["command"]
        self.assertEqual((workers["prefill"]["gpus"], workers["decode"]["gpus"]), (2, 2))
        self.assertEqual(prefill[prefill.index("--pp-size") + 1], "2")
        self.assertNotIn("--speculative-algorithm", prefill)
        self.assertEqual(decode[decode.index("--speculative-algorithm") + 1], "DSPARK")
        for command in (prefill, decode):
            self.assertEqual(command[command.index("--context-length") + 1], "1048576")
            self.assertIn("--model-path=/mnt/c8s-data/models/persistent", command)
        self.assertEqual(workers["prefill"]["env"]["SGLANG_OPT_DSV41_CED_SPLIT"], "1")
        container = named(found, "StatefulSet", "inference-pair")["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(container["resources"]["limits"]["nvidia.com/gpu"], 4)
        admission = runpy.run_path(str(ROOT / "scripts/check-c8s-admission.py"))
        self.assertEqual(admission["refusals"](found), [])


B300_RECIPE = ROOT / "recipes/deepseek-v41-flash-1m-4xb300/recipe.yaml"
TELEMETRY = ("--set", "telemetry.enabled=true", "--set", "telemetry.deployment=test-deployment",
             "--set", "telemetry.relay.serverName=relay.example.com", "--set", "telemetry.relay.address=203.0.113.7",
             "--set", "telemetry.metrics.tenantId=00000000-0000-0000-0000-000000000001",
             "--set", "telemetry.metrics.clientId=00000000-0000-0000-0000-000000000002",
             "--set", "telemetry.metrics.dataCollectionRule=dcr-" + "0" * 32)


class TwoPrefillPairLayoutTests(unittest.TestCase):
    """The recipe deepseek-v41-flash-1m-4xb300 on the chart: the plan dsv41-b300-4x-ced of the pinned
    release, two TP1 CED encoder prefills (GPUs 0 and 1) and one TP2 DSpark decode (GPUs 2-3) in one
    sglang-pair container, and a PD router that sends each request to one of the two prefills."""

    @classmethod
    def setUpClass(cls):
        cls.values = RV.recipe_values(RV.load(B300_RECIPE), RV.release_image_keys(None))
        cls.documents = documents(render(values=cls.values))
        cls.two = documents(render("--set", "inference.replicas=2", *TELEMETRY, values=cls.values))

    def test_the_recipe_renders_the_prefills_as_a_list(self):
        pair = self.values["inference"]["pair"]
        self.assertNotIn("prefill", pair)
        self.assertEqual([(p["gpus"], p["port"], p["bootstrapPort"]) for p in pair["prefills"]],
                         [(1, 8041, 8999), (1, 8042, 9000)])
        self.assertEqual((pair["decode"]["gpus"], pair["decode"]["port"]), (2, 8043))
        self.assertEqual(pair["plan"], "dsv41-b300-4x-ced")

    def test_sglang_pair_runs_two_prefills_then_the_decode(self):
        workers = pair_config(self.documents)["workers"]
        self.assertEqual([(w["role"], w["gpus"], w["ranks"], w["port"]) for w in workers],
                         [("prefill", 1, 1, 8041), ("prefill", 1, 1, 8042), ("decode", 2, 2, 8043)])
        plans = [*self.values["inference"]["pair"]["prefills"], self.values["inference"]["pair"]["decode"]]
        for worker, plan in zip(workers, plans):
            self.assertEqual(worker["command"], [
                "/opt/dsv41/bin/python", "-m", "sglang.launch_server", f"--model-path={MODEL_PATH}",
                f"--served-model-name={MODEL}", "--host=0.0.0.0", "--warmups=confidential_cold_path", *plan["args"]])
            self.assertNotIn("CUDA_VISIBLE_DEVICES", worker["env"])
            self.assertEqual(worker["env"]["SGLANG_OPT_DSV41_CED_SPLIT"], "1")
        first, second, decode = (w["command"] for w in workers)
        for prefill, bootstrap in ((first, "8999"), (second, "9000")):
            self.assertNotIn("--speculative-algorithm", prefill)
            self.assertEqual(prefill[prefill.index("--disaggregation-bootstrap-port") + 1], bootstrap)
        self.assertEqual(decode[decode.index("--speculative-algorithm") + 1], "DSPARK")
        container = named(self.documents, "StatefulSet", "inference-pair")["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(container["resources"]["limits"]["nvidia.com/gpu"], 4)
        self.assertEqual([(p["name"], p["containerPort"]) for p in container["ports"]][:3],
                         [("prefill0", 8041), ("prefill1", 8042), ("decode", 8043)])
        service = named(self.documents, "Service", "inference-pairs")
        self.assertEqual([(p["name"], p["port"]) for p in service["spec"]["ports"]],
                         [("prefill0", 8041), ("prefill1", 8042), ("decode", 8043), ("gpu-metrics", 29000)])

    def test_each_pd_router_sends_to_both_prefills_of_its_own_pair(self):
        router = self.values["inference"]["pair"]["router"]
        for index in range(2):
            container = named(self.two, "Deployment", f"pd-router-{index}")["spec"]["template"]["spec"]["containers"][0]
            host = f"inference-pair-{index}.inference-pairs.{NAMESPACE}.svc.cluster.local"
            self.assertEqual(container["args"][:9], [
                "--pd-disaggregation", "--prefill", f"http://{host}:8041", "8999", "--prefill", f"http://{host}:8042",
                "9000", "--decode", f"http://{host}:8043"])
            self.assertEqual(container["args"][9:9 + len(router["args"])], router["args"])
            self.assertIn("--prefill-policy", router["args"])

    def test_network_policies_and_scrapes_cover_every_worker(self):
        policies = {item["metadata"]["name"]: item["spec"] for item in self.documents if item["kind"] == "NetworkPolicy"}
        ports = lambda rule: sorted(port["port"] for port in rule["ports"])  # noqa: E731
        self.assertEqual(ports(policies["pd-router-paths"]["egress"][0]), [8041, 8042, 8043])
        self.assertEqual(ports(policies["pair-ingress"]["ingress"][0]), [8041, 8042, 8043])
        # The KV bootstrap ports stay inside the pod (loopback).
        opened = {port["port"] for spec in policies.values() for rule in spec.get("ingress", []) + spec.get("egress", [])
                  for port in rule.get("ports", [])}
        self.assertFalse({8999, 9000} & opened)
        collector = named(self.two, "Deployment", "telemetry-collector")
        (argument,) = collector["spec"]["template"]["spec"]["containers"][0]["args"]
        config = json.loads(argument.removeprefix("--config=yaml:"))
        jobs = {job["job_name"]: job for job in config["receivers"]["prometheus"]["config"]["scrape_configs"]}
        for name in ("prefill0", "prefill1", "decode"):
            self.assertEqual(jobs[f"inference-pair-{name}"]["dns_sd_configs"], [
                {"type": "SRV", "names": [f"_{name}._tcp.inference-pairs.{NAMESPACE}.svc.cluster.local"]}])
        collector_policies = {item["metadata"]["name"]: item["spec"] for item in self.two if item["kind"] == "NetworkPolicy"}
        egress = {port["port"] for rule in collector_policies["telemetry-collector-paths"]["egress"]
                  for port in rule.get("ports", [])}
        self.assertTrue({8041, 8042, 8043} <= egress)

    def test_c8s_admission_accepts_every_pod(self):
        admission = runpy.run_path(str(ROOT / "scripts/check-c8s-admission.py"))
        self.assertEqual(admission["refusals"](self.documents), [])
        self.assertEqual(admission["refusals"](self.two), [])

    def test_the_chart_refuses_two_prefills_it_cannot_run(self):
        single = recipe_values()["inference"]["pair"]["prefill"]
        cases = {
            "sets both prefill and prefills": lambda pair: pair.update(prefill=single),
            "ports must differ": lambda pair: pair["prefills"][1].update(port=8041),
            "inference.pair.prefills[1].env sets CUDA_VISIBLE_DEVICES, which sglang-pair sets":
                lambda pair: pair["prefills"][1]["env"].update(CUDA_VISIBLE_DEVICES="1"),
            "inference.pair.prefills[0].args sets --host, which the chart sets":
                lambda pair: pair["prefills"][0]["args"].append("--host=1.2.3.4"),
            "not the pair's 5 GPUs": lambda pair: pair["prefills"][1].update(gpus=2),
        }
        for message, edit in cases.items():
            with self.subTest(message=message):
                changed = json.loads(json.dumps(self.values))
                edit(changed["inference"]["pair"])
                result = render(values=changed, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

    def test_additional_pair_pool_renders_1214_alongside_1017(self):
        engine_1214 = "ghcr.io/confidential-dot-ai/confidential-sglang/engine@sha256:38c3234404d6fcd62b7d8708f2b43e10741bbc7d082260e9330876d0f110c1a9"
        extra_pool = [{
            "name": "1214",
            "replicas": 2,
            "poolSelector": {"cloud.confidential.ai/node-pool": "gpu-1214"},
            "engineImage": "confidentialSglangEngineSecondary",
            "servedModelName": "deepseek-ai/DeepSeek-V4.1-Flash-1214-v2",
            "model": {
                "name": "deepseek-ai/DeepSeek-V4.1-Flash-1214",
                "revision": "8108c1f477ea07125394e8be834696f6f9b13cfe",
            },
            "pair": {
                "plan": "dsv41-b300-4x-ced-1214",
                "decode": {"port": 8044},
            },
        }]
        res = render(
            *VOLUME,
            "--set", f"images.confidentialSglangEngineSecondary={engine_1214}",
            "--set-json", 'scheduling.inferencePoolSelector={"cloud.confidential.ai/node-pool":"gpu"}',
            "--set-json", f"inference.additionalPairPools={json.dumps(extra_pool)}",
            "--set", "router.maxConcurrentRequests=1024",
            values=self.values,
        )
        found = documents(res)
        primary_sts = named(found, "StatefulSet", "inference-pair")
        pool_sts = named(found, "StatefulSet", "inference-pair-1214")
        self.assertEqual(
            primary_sts["spec"]["template"]["spec"]["nodeSelector"],
            {"cloud.confidential.ai/node-pool": "gpu"},
        )
        self.assertEqual(
            pool_sts["spec"]["template"]["spec"]["nodeSelector"],
            {"cloud.confidential.ai/node-pool": "gpu-1214"},
        )
        self.assertEqual(
            pool_sts["spec"]["template"]["spec"]["containers"][0]["image"],
            engine_1214,
        )
        self.assertEqual(pool_sts["spec"]["replicas"], 2)
        self.assertEqual(
            pool_sts["spec"]["template"]["metadata"]["annotations"]["confidential.ai/cw"],
            "inference-pair-1214",
        )
        # Both primary and 1214 PD routers carry sglang-router discovery labels,
        # and additional pool replica labels are disjoint from primary.
        for pd_name, expected_replica in (
            ("pd-router-0", "0"),
            ("pd-router-1214-0", "1214-0"),
            ("pd-router-1214-1", "1214-1"),
        ):
            dep = named(found, "Deployment", pd_name)
            labels = dep["spec"]["template"]["metadata"]["labels"]
            self.assertEqual(labels["app.kubernetes.io/component"], "pd-router")
            self.assertEqual(labels["confidential.ai/traffic-eligible"], "true")
            self.assertEqual(labels["confidential.ai/replica"], expected_replica)
        # Per-pool NetworkPolicies allow the 1214 pool's decode port 8044.
        pool_pd_np = named(found, "NetworkPolicy", "pd-router-paths-1214")
        pool_pair_np = named(found, "NetworkPolicy", "pair-ingress-1214")
        pd_ports = {p["port"] for rule in pool_pd_np["spec"]["egress"] for p in rule["ports"]}
        pair_ports = {p["port"] for p in pool_pair_np["spec"]["ingress"][0]["ports"]}
        self.assertIn(8044, pd_ports)
        self.assertIn(8044, pair_ports)
        # Both primary and additional pool models are wired into gateway & router routes.
        gw = named(found, "Deployment", "gateway")
        gw_env = {e["name"]: e["value"] for e in gw["spec"]["template"]["spec"]["containers"][0]["env"]}
        gw_cfg = json.loads(gw_env["GATEWAY_RUNTIME_CONFIG"])
        self.assertIn("deepseek-ai/DeepSeek-V4.1-Flash-1214", gw_cfg["catalogModelIds"])
        self.assertIn(self.values["inference"]["model"]["name"], gw_cfg["catalogModelIds"])

    def test_pair_sets_split_one_pool_without_touching_its_first_set(self):
        """A pool's pairSets: the set named after the pool renders the pool's objects unchanged; another
        set adds its own StatefulSet, Service, PD routers and NetworkPolicies, and the model routes, the
        cache-aware router and the gateway stay the same."""
        pool = {"name": "b", "servedModelName": "example-b", "poolSelector": {"cloud.confidential.ai/node-pool": "gpu-b"},
                "pair": {"attestedWorkload": "inference-pair-b"}}
        plain = documents(render(*VOLUME, "--set-json", f"inference.additionalPairPools={json.dumps([{**pool, 'replicas': 2}])}",
                                 values=self.values))
        sets = [{"name": "b", "replicas": 2},
                {"name": "c", "replicas": 1, "nodePools": ["gpu-c1", "gpu-c2"], "nvidiaDriver": "595.112.13",
                 "pair": {"attestedWorkload": "inference-pair-c"}}]
        split = documents(render(*VOLUME, "--set-json", f"inference.additionalPairPools={json.dumps([{**pool, 'pairSets': sets}])}",
                                 values=self.values))
        key = lambda item: (item["kind"], item["metadata"]["name"])
        before, after = {key(item): item for item in plain}, {key(item): item for item in split}
        self.assertEqual(sorted(set(after) - set(before)), [
            ("Deployment", "pd-router-c-0"), ("NetworkPolicy", "pair-ingress-c"), ("NetworkPolicy", "pd-router-paths-c"),
            ("Service", "inference-pairs-c"), ("StatefulSet", "inference-pair-c")])
        self.assertEqual(set(before) - set(after), set())
        # Only the collector (it scrapes the new set) and the log agent (it reads it) may change.
        self.assertLessEqual({k for k in before if before[k] != after[k]},
                             {("DaemonSet", "node-log-agent"), ("Deployment", "telemetry-collector")})
        statefulset = after[("StatefulSet", "inference-pair-c")]
        self.assertEqual(statefulset["metadata"]["annotations"], {"confidential.ai/nvidia-driver": "595.112.13"})
        self.assertNotIn("annotations", after[("StatefulSet", "inference-pair-b")]["metadata"])
        pod = statefulset["spec"]["template"]
        self.assertEqual(pod["metadata"]["annotations"]["confidential.ai/cw"], "inference-pair-c")
        self.assertEqual(pod["metadata"]["labels"]["confidential.ai/pair-pool"], "c")
        self.assertNotIn("nodeSelector", pod["spec"])
        self.assertEqual(pod["spec"]["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"],
                         {"nodeSelectorTerms": [{"matchExpressions": [
                             {"key": "cloud.confidential.ai/node-pool", "operator": "In", "values": ["gpu-c1", "gpu-c2"]}]}]})
        router = after[("Deployment", "pd-router-c-0")]["spec"]["template"]
        self.assertEqual(router["metadata"]["annotations"]["confidential.ai/cw"], "pd-router-c-0")
        self.assertIn("http://inference-pair-c-0.inference-pairs-c.", json.dumps(router["spec"]["containers"][0]["args"]))
        if ("Deployment", "telemetry-collector") in after:
            collector = after[("Deployment", "telemetry-collector")]["spec"]["template"]["spec"]["containers"][0]["args"][0]
            self.assertIn("_gpu-metrics._tcp.inference-pairs-c.", collector)
        # A set's own placement may combine a selector and node pools.
        both = [{"name": "b", "replicas": 1, "nodePools": ["gpu-b2"], "poolSelector": {"cloud.confidential.ai/node-pool": "gpu-b"}}]
        found = documents(render(*VOLUME, "--set-json", f"inference.additionalPairPools={json.dumps([{**pool, 'pairSets': both}])}",
                                 values=self.values))
        spec = named(found, "StatefulSet", "inference-pair-b")["spec"]["template"]["spec"]
        self.assertEqual(spec["nodeSelector"], {"cloud.confidential.ai/node-pool": "gpu-b"})
        self.assertEqual(spec["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
                         [0]["matchExpressions"][0]["values"], ["gpu-b2"])

    def test_pair_sets_qualify_a_pool_pd_router_prefix(self):
        """A PD router prefix the pool names stays the pool's set's; another set gets it with its name."""
        pool = {"name": "b", "servedModelName": "example-b",
                "pair": {"attestedWorkload": "inference-pair-b", "pdRouter": {"attestedWorkloadPrefix": "router-own"}},
                "pairSets": [{"name": "b", "replicas": 1},
                             {"name": "c", "replicas": 1, "pair": {"attestedWorkload": "inference-pair-c"}},
                             {"name": "d", "replicas": 1, "pair": {"attestedWorkload": "inference-pair-d",
                                                                  "pdRouter": {"attestedWorkloadPrefix": "router-d"}}}]}
        found = documents(render(*VOLUME, "--set-json", f"inference.additionalPairPools={json.dumps([pool])}", values=self.values))
        routers = sorted(item["metadata"]["name"] for item in found
                         if item["kind"] == "Deployment" and item["metadata"]["name"].startswith("router-"))
        self.assertEqual(routers, ["router-d-0", "router-own-0", "router-own-c-0"])

    def test_a_pair_set_prefill_replaces_the_pools_prefills(self):
        prefills = self.values["inference"]["pair"].get("prefills") or [self.values["inference"]["pair"]["prefill"]]
        pool = {"name": "b", "servedModelName": "example-b", "pair": {"attestedWorkload": "inference-pair-b", "prefills": prefills},
                "pairSets": [{"name": "b", "replicas": 1},
                             {"name": "c", "replicas": 1, "pair": {"attestedWorkload": "inference-pair-c",
                                                                  "prefill": {**prefills[0], "gpus": sum(int(p["gpus"]) for p in prefills)}}}]}
        found = documents(render(*VOLUME, "--set-json", f"inference.additionalPairPools={json.dumps([pool])}", values=self.values))
        ports = {item["metadata"]["name"]: [port["name"] for port in item["spec"]["ports"]]
                 for item in found if item["kind"] == "Service" and item["metadata"]["name"].startswith("inference-pairs-")}
        self.assertEqual(ports["inference-pairs-c"][0], "prefill")
        self.assertEqual(len(ports["inference-pairs-b"]) - len(ports["inference-pairs-c"]), len(prefills) - 1)

    def test_a_pair_set_runs_its_own_engine_image_and_model_addon(self):
        """A set may name another engine image of the pool's model and fetch a model add-on into
        guest memory; the pool's first set and its pair are unchanged."""
        secondary = "ghcr.io/confidential-dot-ai/confidential-sglang/engine@sha256:" + "d" * 64
        manifest = json.dumps({"schema": "confidential-benchmark/local-model-byte-manifest/v1", "repository": "example/addon",
                               "immutable_revision": "r1", "files": [{"path": "t.safetensors", "size": 4, "content_sha256": "a" * 64}]})
        addon = {"name": "tables", "directory": "/mnt/c8s-data/model-addons/tables", "manifest": manifest,
                 "hosts": [SEED_HOST], "sizeLimit": "8Gi"}
        pool = {"name": "b", "servedModelName": "example-b", "pair": {"attestedWorkload": "inference-pair-b"}}
        sets = [{"name": "b", "replicas": 1},
                {"name": "c", "replicas": 1, "engineImage": "confidentialSglangEngineSecondary",
                 "pair": {"attestedWorkload": "inference-pair-c", "modelAddons": [addon]}}]
        found = documents(render(*VOLUME, "--set-string", f"images.confidentialSglangEngineSecondary={secondary}",
                                 "--set-json", f"inference.additionalPairPools={json.dumps([{**pool, 'pairSets': sets}])}",
                                 values=self.values))
        first = named(found, "StatefulSet", "inference-pair-b")["spec"]["template"]["spec"]
        canary = named(found, "StatefulSet", "inference-pair-c")["spec"]["template"]
        self.assertEqual(first["containers"][0]["image"], ENGINE)
        self.assertEqual(canary["spec"]["containers"][0]["image"], secondary)
        self.assertNotIn("model-addon-tables", [volume["name"] for volume in first["volumes"]])
        volumes = {volume["name"]: volume for volume in canary["spec"]["volumes"]}
        self.assertEqual(volumes["model-addon-tables"]["emptyDir"], {"medium": "Memory", "sizeLimit": "8Gi"})
        self.assertEqual(volumes["model-addon-manifest-tables"]["configMap"]["name"], "model-addon-tables-c")
        mounts = {mount["mountPath"] for mount in canary["spec"]["containers"][0]["volumeMounts"]}
        self.assertLessEqual({"/mnt/c8s-data/model-addons/tables", "/mnt/c8s-data/model-addon-manifests/tables"}, mounts)
        self.assertIn({"ip": SEED_HOST["address"], "hostnames": [SEED_HOST["serverName"]]}, canary["spec"]["hostAliases"])
        self.assertEqual(named(found, "ConfigMap", "model-addon-tables-c")["data"]["manifest.json"], manifest)
        policy = named(found, "NetworkPolicy", "inference-pair-model-addon-tables-c")["spec"]
        self.assertEqual(policy["egress"], [{"to": [{"ipBlock": {"cidr": f"{SEED_HOST['address']}/32"}}],
                                             "ports": [{"protocol": "TCP", "port": 443}]}])
        config = json.loads(canary["spec"]["containers"][0]["args"][canary["spec"]["containers"][0]["args"].index("--config-json") + 1])
        gate = config["modelGate"]
        self.assertEqual(gate[:2], ["/bin/sh", "-c"])
        self.assertIn(f"--manifest-sha256={hashlib.sha256(manifest.encode()).hexdigest()}", gate[2])
        self.assertIn("exit 1", gate[2])
        gen = load("generate_release_allowlist_addon", ROOT / "scripts/generate-release-allowlist.py")
        gen.refuse_kubelet_expansion(canary["spec"]["containers"][0])
        bad = render(*VOLUME, "--set-json", "inference.additionalPairPools=" + json.dumps([{**pool, "pairSets": [
            {"name": "b", "replicas": 1, "pair": {"modelAddons": [{**addon, "directory": "/tmp/tables"}]}}]}]),
            values=self.values, check=False)
        self.assertNotEqual(bad.returncode, 0)

    def addon(self, **changes) -> dict:
        manifest = {"schema": "confidential-benchmark/local-model-byte-manifest/v1", "repository": "example/addon",
                    "immutable_revision": "r1", "files": [{"path": "t.safetensors", "size": 4, "content_sha256": "a" * 64}]}
        return {"name": "tables", "directory": "/mnt/c8s-data/model-addons/tables", "manifest": json.dumps(manifest),
                "hosts": [SEED_HOST], "sizeLimit": "8Gi", **changes}

    def render_set_addons(self, addons: list[dict], check: bool = True):
        pool = {"name": "b", "servedModelName": "example-b", "pair": {"attestedWorkload": "inference-pair-b"},
                "pairSets": [{"name": "b", "replicas": 1},
                             {"name": "c", "replicas": 1, "pair": {"attestedWorkload": "inference-pair-c", "modelAddons": addons}}]}
        return render(*VOLUME, "--set-json", f"inference.additionalPairPools={json.dumps([pool])}", values=self.values, check=check)

    def test_model_addon_refusals(self):
        """An add-on fetch-model could not fetch, or two add-ons in one directory, fail the render."""
        base = json.loads(self.addon()["manifest"])
        cases = {
            "names no repository": [self.addon(manifest=json.dumps({k: v for k, v in base.items() if k != "repository"}))],
            "no immutable_revision": [self.addon(manifest=json.dumps({**base, "immutable_revision": ""}))],
            "is not a fetch-model byte manifest": [self.addon(manifest="{not json")],
            "share the directory /mnt/c8s-data/model-addons/tables": [self.addon(), self.addon(name="other")],
        }
        for message, addons in cases.items():
            with self.subTest(case=message):
                result = self.render_set_addons(addons, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
        self.render_set_addons([self.addon(), self.addon(name="other", directory="/mnt/c8s-data/model-addons/other")])
        hostless = self.addon(hosts=[{"serverName": "models.example.invalid"}])
        result = render(*VOLUME, "--set-json", f"inference.pair.modelAddons={json.dumps([hostless])}", values=self.values, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("address", result.stderr)

    def test_the_primary_model_addon_policy_selects_only_the_primary_pairs(self):
        """Egress policies add up, so the primary pool's add-on hosts must not open for another pool's
        pairs; a pool that inherits the add-on gets its own policy."""
        pool = {"name": "b", "servedModelName": "example-b", "replicas": 1, "pair": {"attestedWorkload": "inference-pair-b"}}
        found = documents(render(*VOLUME, "--set-json", f"inference.pair.modelAddons={json.dumps([self.addon()])}",
                                 "--set-json", f"inference.additionalPairPools={json.dumps([pool])}", values=self.values))
        primary = named(found, "NetworkPolicy", "inference-pair-model-addon-tables")["spec"]["podSelector"]
        self.assertEqual(primary, {"matchLabels": {"app.kubernetes.io/component": "inference-pair"},
                                   "matchExpressions": [{"key": "confidential.ai/pair-pool", "operator": "DoesNotExist"}]})
        inherited = named(found, "NetworkPolicy", "inference-pair-model-addon-tables-b")["spec"]["podSelector"]
        self.assertEqual(inherited["matchLabels"]["confidential.ai/pair-pool"], "b")

    def test_the_rendered_model_addon_gate_needs_a_host(self):
        """Run the rendered add-on shell with a fetch-model stub: the first host that gives the add-on
        stops the loop; when every host fails the pair exits non-zero without the inner gate; TERM
        stops it at once with 143."""
        import os
        import signal
        import time
        second = {"serverName": "models.example.invalid", "address": "192.0.2.20"}
        canary = named(documents(self.render_set_addons([self.addon(hosts=[SEED_HOST, second])])),
                       "StatefulSet", "inference-pair-c")["spec"]["template"]["spec"]["containers"][0]["args"]
        rendered = json.loads(canary[canary.index("--config-json") + 1])["modelGate"][:4]
        self.assertEqual(rendered[:2], ["/bin/sh", "-c"])
        first, other = (f"https://{host['serverName']}" for host in (SEED_HOST, second))
        with tempfile.TemporaryDirectory() as temporary:
            log = Path(temporary) / "log"
            stub = Path(temporary) / "fetch-model"
            stub.write_text('#!/bin/sh\nendpoint=${1#--endpoint=}\necho "fetch $endpoint" >> "$LOG"\n'
                            'case " $FAIL " in *" $endpoint "*) exit 7;; esac\n'
                            '[ -n "$SLEEP" ] && exec sleep "$SLEEP"\nexit 0\n')
            stub.chmod(0o755)
            command = ["/bin/sh", "-c", rendered[2].replace("/usr/local/bin/fetch-model", str(stub)), rendered[3],
                       "sh", "-c", f'echo gate >> "{log}"', "sh"]

            def run(fail: str = "", sleep: str = "") -> tuple[int, list[str], str]:
                log.write_text("")
                done = subprocess.run(command, env={**os.environ, "LOG": str(log), "FAIL": fail, "SLEEP": sleep},
                                      capture_output=True, text=True, timeout=30)
                return done.returncode, log.read_text().split("\n")[:-1], done.stderr

            self.assertEqual(run()[:2], (0, [f"fetch {first}", "gate"]))
            self.assertEqual(run(fail=first)[:2], (0, [f"fetch {first}", f"fetch {other}", "gate"]))
            code, lines, stderr = run(fail=f"{first} {other}")
            self.assertEqual((code, lines), (1, [f"fetch {first}", f"fetch {other}"]))
            self.assertIn("model add-on tables: no source gave it", stderr)
            log.write_text("")
            process = subprocess.Popen(command, env={**os.environ, "LOG": str(log), "FAIL": "", "SLEEP": "30"},
                                       stderr=subprocess.DEVNULL)
            for _ in range(200):
                if log.read_text():
                    break
                time.sleep(0.05)
            time.sleep(0.2)
            process.send_signal(signal.SIGTERM)
            self.assertEqual(process.wait(timeout=10), 143)
            self.assertEqual(log.read_text().split("\n")[:-1], [f"fetch {first}"])

    def test_a_pair_set_model_merges_over_the_pools_model(self):
        """A set's model overrides the pool's fields it names (here the revision its gate expects);
        the pool's first set keeps the pool's model."""
        pool = {"name": "b", "servedModelName": "example-b", "pair": {"attestedWorkload": "inference-pair-b"},
                "pairSets": [{"name": "b", "replicas": 1},
                             {"name": "c", "replicas": 1, "model": {"revision": "f" * 40},
                              "pair": {"attestedWorkload": "inference-pair-c"}}]}
        found = documents(render(*VOLUME, "--set-json", f"inference.additionalPairPools={json.dumps([pool])}", values=self.values))
        gates = {name: json.dumps(named(found, "StatefulSet", f"inference-pair-{name}")["spec"]["template"]["spec"]["containers"][0]["args"])
                 for name in ("b", "c")}
        self.assertIn(f"--expected-revision={'f' * 40}", gates["c"])
        self.assertIn(f"--expected-revision={self.values['inference']['model']['revision']}", gates["b"])
        self.assertNotIn("f" * 40, gates["b"])

    def test_pair_sets_refusals(self):
        pool = {"name": "b", "servedModelName": "example-b", "pair": {"attestedWorkload": "inference-pair-b"}}
        cases = {
            "duplicate attestedWorkload": [{**pool, "pairSets": [{"name": "b", "replicas": 1}, {"name": "c", "replicas": 1}]}],
            "collides with another active pool": [{**pool, "replicas": 1},
                                                  {**pool, "name": "c", "replicas": 1, "pair": {"attestedWorkload": "x"}}],
            "duplicate inference.additionalPairPools entry name": [
                {**pool, "pairSets": [{"name": "b", "replicas": 1}, {"name": "b", "replicas": 1, "pair": {"attestedWorkload": "y"}}]}],
            "values don't meet the specifications": [{**pool, "replicas": 1, "pairSets": [{"name": "b", "replicas": 1}]}],
            # Two pool entries of one name do not become sets of one pool.
            "duplicate inference.additionalPairPools entry name \"b\"": [
                {**pool, "pairSets": [{"name": "x", "replicas": 1}]},
                {**pool, "pairSets": [{"name": "y", "replicas": 1, "pair": {"attestedWorkload": "y"}}]}],
            "duplicate pdRouter.attestedWorkloadPrefix": [
                {**pool, "replicas": 1, "pair": {"attestedWorkload": "p", "pdRouter": {"attestedWorkloadPrefix": "router-own"}}},
                {**pool, "name": "c", "servedModelName": "example-c", "replicas": 1,
                 "pair": {"attestedWorkload": "q", "pdRouter": {"attestedWorkloadPrefix": "router-own"}}}],
        }
        for message, pools in cases.items():
            with self.subTest(case=message):
                result = render(*VOLUME, "--set-json", f"inference.additionalPairPools={json.dumps(pools)}",
                                values=self.values, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

    def test_additional_pair_pool_usage_rejects_ambiguous_admin_engine_ramp(self):
        primary_model = self.values["inference"]["model"]["name"]
        engine_v2 = "ghcr.io/confidential-dot-ai/confidential-sglang/engine@sha256:38c3234404d6fcd62b7d8708f2b43e10741bbc7d082260e9330876d0f110c1a9"
        extra_pool = [{
            "name": "v2",
            "replicas": 1,
            "engineImage": "confidentialSglangEngineSecondary",
            "servedModelName": f"{primary_model}-v2",
        }]
        usage_models = {
            primary_model: {
                "served_model": primary_model,
                "model_revision": self.values["inference"]["model"]["revision"],
            }
        }
        # Legacy admin usage mode rejects same-public-model servedModelName ramp
        # so unbilled usage mismatch cannot occur.
        bad = render(
            *VOLUME,
            "--set", f"images.confidentialSglangEngineSecondary={engine_v2}",
            "--set", "gateway.usage.enabled=true",
            "--set-json", f"gateway.usage.models={json.dumps(usage_models)}",
            "--set-json", f"inference.additionalPairPools={json.dumps(extra_pool)}",
            values=self.values,
            check=False,
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("must include active additionalPairPools entry", bad.stderr)

        # Listing both backend names in served_models allows the same-model engine ramp.
        usage_models_multi = {
            primary_model: {
                "served_model": primary_model,
                "served_models": [primary_model, f"{primary_model}-v2"],
                "model_revision": self.values["inference"]["model"]["revision"],
            }
        }
        render(
            *VOLUME,
            "--set", f"images.confidentialSglangEngineSecondary={engine_v2}",
            "--set", "gateway.usage.enabled=true",
            "--set-json", f"gateway.usage.models={json.dumps(usage_models_multi)}",
            "--set-json", f"inference.additionalPairPools={json.dumps(extra_pool)}",
            values=self.values,
        )

        # Omitting servedModelName on a same-model additional pool collides with primary.
        colliding = render(
            *VOLUME,
            "--set", f"images.confidentialSglangEngineSecondary={engine_v2}",
            "--set-json", f"inference.additionalPairPools={json.dumps([{'name': 'v2', 'replicas': 1, 'engineImage': 'confidentialSglangEngineSecondary'}])}",
            values=self.values,
            check=False,
        )
        self.assertNotEqual(colliding.returncode, 0)
        self.assertIn("collides with another active pool", colliding.stderr)

        # Duplicate pool names fail fast.
        dup = render(
            *VOLUME,
            "--set", f"images.confidentialSglangEngineSecondary={engine_v2}",
            "--set-json", f"inference.additionalPairPools={json.dumps([extra_pool[0], extra_pool[0]])}",
            values=self.values,
            check=False,
        )
        self.assertNotEqual(dup.returncode, 0)
        self.assertIn("duplicate inference.additionalPairPools entry name", dup.stderr)

        # Router routes map each pool's backend 1-to-1 (never expanding P -> [P, P-v2])
        # and mount CI_ROUTER_MODEL_ROUTES_FILE so the pinned sglang-router isolates pools.
        res = render(
            *VOLUME,
            "--set", f"images.confidentialSglangEngineSecondary={engine_v2}",
            "--set-json", f"inference.additionalPairPools={json.dumps(extra_pool)}",
            values=self.values,
        )
        found = documents(res)
        routes_cm = next(
            d for d in found
            if d.get("kind") == "ConfigMap" and d.get("metadata", {}).get("name") == "sglang-router-model-routes"
        )
        routes_doc = json.loads(routes_cm["data"]["routes.json"])
        self.assertEqual(routes_doc["schemaVersion"], 1)
        self.assertEqual(routes_doc["routes"][primary_model], [primary_model])
        self.assertEqual(routes_doc["routes"][f"{primary_model}-v2"], [f"{primary_model}-v2"])
        router_dep = next(
            d for d in found
            if d.get("kind") == "Deployment" and d.get("metadata", {}).get("name") == "sglang-router"
        )
        router_env = {e["name"]: e.get("value") for e in router_dep["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual(router_env.get("CI_ROUTER_MODEL_ROUTES_FILE"), "/mnt/c8s-data/model-routes/routes.json")
        router_dep = named(found, "Deployment", "sglang-router")
        router_env = {e["name"]: e["value"] for e in router_dep["spec"]["template"]["spec"]["containers"][0]["env"]}
        routes = json.loads(router_env["CI_ROUTER_MODEL_ROUTES"])["routes"]
        self.assertEqual(routes[f"{primary_model}-v2"], [f"{primary_model}-v2"])
        for k, backends in routes.items():
            if k != f"{primary_model}-v2":
                self.assertNotIn(f"{primary_model}-v2", backends)


class AdditionalPairPoolTelemetryTests(unittest.TestCase):
    """The collector scrapes, and the node log agent reads, every pool of inference.additionalPairPools."""

    @classmethod
    def setUpClass(cls):
        cls.values = RV.recipe_values(RV.load(B300_RECIPE), RV.release_image_keys(None))
        single = recipe_values()["inference"]["pair"]
        cls.canary = {"name": "canary", "replicas": 2, "servedModelName": "canary", "pair": {"decode": {"port": 8044}}}
        cls.single = {"name": "single-prefill", "replicas": 1, "servedModelName": "single",
                      "pair": {"prefill": {**single["prefill"], "port": 8051}, "decode": {**single["decode"], "port": 8053}}}
        cls.idle = {"name": "idle", "replicas": 0, "servedModelName": "idle", "pair": {"decode": {"port": 8063}}}
        cls.prefixed = {"name": "prefixed", "replicas": 1, "servedModelName": "prefixed",
                        "pair": {"pdRouter": {"attestedWorkloadPrefix": "router-own"}}}

    def render_pools(self, *pools: dict) -> list[dict]:
        return documents(render(*VOLUME, *TELEMETRY, "--set", "router.maxConcurrentRequests=4096",
                                "--set-json", f"inference.additionalPairPools={json.dumps(pools)}", values=self.values))

    @staticmethod
    def pipeline(found: list[dict], kind: str, name: str) -> dict:
        (argument,) = named(found, kind, name)["spec"]["template"]["spec"]["containers"][0]["args"]
        return json.loads(argument.removeprefix("--config=yaml:"))

    def test_c8s_can_pin_collector_args_in_both_gpu_layouts(self):
        # The signed simulator fixture has no GPU job. Exercise the same
        # kubelet expansion guard as a real GPU deployment before signing.
        generator = runpy.run_path(str(ROOT / "scripts/generate-release-allowlist.py"))
        configs = json.loads((ROOT / "release/inputs/image-config.json").read_text())
        for layout, found in (("pair", self.render_pools(self.canary)), ("worker", worker_layout())):
            with self.subTest(layout=layout):
                collector = named(found, "Deployment", "telemetry-collector")
                container, = collector["spec"]["template"]["spec"]["containers"]
                self.assertIn("inference-gpu", container["args"][0])
                process = generator["effective_process"](container, configs[container["image"]])
                self.assertEqual(process["args"], container["args"])

    def test_each_service_port_maps_to_one_job_and_only_its_own_pods(self):
        found = self.render_pools(self.canary, self.single, self.idle)
        pipeline = self.pipeline(found, "Deployment", "telemetry-collector")
        jobs = pipeline["receivers"]["prometheus"]["config"]["scrape_configs"]
        self.assertEqual(len({job["job_name"] for job in jobs}), len(jobs))
        srv = {sd["names"][0]: job for job in jobs for sd in job.get("dns_sd_configs", []) if sd["type"] == "SRV"}
        policies = {item["metadata"]["name"]: item["spec"] for item in found if item["kind"] == "NetworkPolicy"}
        egress = {port["port"] for rule in policies["telemetry-collector-paths"]["egress"]
                  if "inference-pair" in json.dumps(rule.get("to")) for port in rule["ports"]}
        models = {"": self.values["inference"]["model"]["name"], "-canary": "canary", "-single-prefill": "single"}
        for suffix, model in models.items():
            service = "inference-pairs" + suffix
            pod = "inference-pair" + suffix
            spec = named(found, "Service", service)["spec"]
            self.assertEqual(spec["clusterIP"], "None")
            ingress = {port["port"] for rule in policies["pair-ingress" + suffix]["ingress"]
                       if "collector" in json.dumps(rule["from"]) for port in rule["ports"]}
            container = named(found, "StatefulSet", pod)["spec"]["template"]["spec"]["containers"][0]
            ports = {p["name"]: p["containerPort"] for p in container["ports"] if p["name"] != "pair-status"}
            self.assertEqual(ports, {p["name"]: p["port"] for p in spec["ports"]})
            for name, number in ports.items():
                self.assertIn(number, egress & ingress)
                domain = f"{service}.{NAMESPACE}.svc.cluster.local"
                job = srv.pop(f"_{name}._tcp.{domain}")
                keep, replica, role, served, job_label = job["relabel_configs"]
                self.assertEqual(keep["source_labels"], ["__address__"])
                self.assertEqual(keep["action"], "keep")
                self.assertEqual(replica, {"source_labels": ["__address__"], "regex": keep["regex"],
                                           "target_label": "replica"})
                pattern = re.compile(keep["regex"])
                self.assertEqual(pattern.fullmatch(f"{pod}-13.{domain}:{number}")[1], f"{pod}-13")
                for bad in (f"{pod}-extra-0.{domain}:{number}", f"{pod}-0.other:{number}",
                            f"{pod}-0.{domain}:1", f"10-0-0-1.{domain}:{number}"):
                    self.assertIsNone(pattern.fullmatch(bad))
                component = "gpu" if name == "gpu-metrics" else name.rstrip("0123456789")
                self.assertEqual(role, {"target_label": "component", "replacement": "inference-" + component})
                self.assertEqual(served, {"target_label": "model_name", "replacement": model})
                self.assertEqual(job_label["source_labels"], ["replica"])
                self.assertEqual(job_label["target_label"], "job")
                group = re.fullmatch(job_label.get("regex", "(.*)"), f"{pod}-13")[1]
                exported = job_label["replacement"].replace("$1", group)
                expected = f"inference-gpu{suffix}-13" if component == "gpu" else f"{pod}-13-{name}"
                self.assertEqual(exported, expected)
                for label in ("replica", "component", "model_name"):
                    self.assertIsNotNone(re.fullmatch(job["metric_relabel_configs"][0]["regex"], label))
        self.assertTrue(all(".inference-pairs-idle." in key for key in srv))
        self.assertNotIn(8063, egress)

    def test_model_discovery_survives_older_exporter_label_lists(self):
        found = documents(render(*VOLUME, *TELEMETRY, "--set-json", 'telemetry.labels.worker=["tp_rank"]',
                                 "--set-json", 'telemetry.labels.gpu=["gpu","modelName"]', values=self.values))
        pipeline = self.pipeline(found, "Deployment", "telemetry-collector")
        jobs = pipeline["receivers"]["prometheus"]["config"]["scrape_configs"]
        sources = set()
        for job in jobs:
            if not any(sd["type"] == "SRV" for sd in job.get("dns_sd_configs", [])):
                continue
            sources.add("gpu" if job["job_name"].startswith("inference-gpu") else "worker")
            labels = job["metric_relabel_configs"][0]["regex"]
            self.assertRegex("model_name", f"^{labels}$")
            self.assertIsNone(re.fullmatch(labels, "prompt"))
        self.assertEqual(sources, {"worker", "gpu"})
        keep, = pipeline["processors"]["transform/metrics"]["metric_statements"]
        self.assertIn('"model_name"', keep)

    def test_scaling_does_not_change_either_signed_pipeline(self):
        baseline = self.render_pools(self.canary)
        for replicas in (0, 1, 3):
            scaled = self.render_pools(dict(self.canary, replicas=replicas))
            for kind, name in (("Deployment", "telemetry-collector"), ("DaemonSet", "node-log-agent")):
                self.assertEqual(self.pipeline(scaled, kind, name), self.pipeline(baseline, kind, name))
        self.assertNotIn("inference-pairs-canary", json.dumps(self.pipeline(
            self.render_pools(), "Deployment", "telemetry-collector")))

    def test_the_log_agent_reads_only_the_configured_pools(self):
        def sources(*pools: dict) -> dict[str, re.Pattern]:
            statements = self.pipeline(self.render_pools(*pools), "DaemonSet", "node-log-agent")[
                "processors"]["transform/classify"]["log_statements"]
            found = [re.search(r'== "(pd-router|sglang-pair)" and IsMatch\(.*, "(.*)"\)$', line) for line in statements]
            return {match[1]: re.compile(match[2]) for match in found if match}

        self.assertEqual({name: pattern.pattern for name, pattern in sources().items()},
                         {"pd-router": "^pd-router-[0-9]+-[a-z0-9]{1,10}-[a-z0-9]{5}$", "sglang-pair": "^inference-pair-[0-9]+$"})
        patterns = sources(self.canary, self.single, self.idle, self.prefixed)
        for item in self.render_pools(self.canary, self.single, self.idle, self.prefixed):
            name = item["metadata"]["name"]
            component = item["metadata"].get("labels", {}).get("app.kubernetes.io/component")
            if item["kind"] == "StatefulSet":
                self.assertRegex(f"{name}-0", patterns["sglang-pair"])
            elif item["kind"] == "Deployment" and component == "pd-router":
                self.assertRegex(f"{name}-5d4c-k9j8h", patterns["pd-router"])
        self.assertRegex("router-own-0-5d4c-k9j8h", patterns["pd-router"])
        self.assertNotRegex("pd-router-prefixed-0-5d4c-k9j8h", patterns["pd-router"])
        for infix in ("", "canary-", "single-prefill-", "idle-"):
            self.assertRegex(f"inference-pair-{infix}10", patterns["sglang-pair"])
            self.assertRegex(f"pd-router-{infix}10-5d4c-k9j8h", patterns["pd-router"])
        for infix in ("other-", "canary2-", "canary-idle-", "xcanary-", "canary", "single-", "-", "()-"):
            self.assertNotRegex(f"inference-pair-{infix}0", patterns["sglang-pair"])
            self.assertNotRegex(f"pd-router-{infix}0-5d4c-k9j8h", patterns["pd-router"])
        for pod in ("pd-router-canary-0-", "pd-router-canary-0-extra-5d4c-k9j8h", "pd-router-canary-0-5d4c-k9j8h-copy"):
            self.assertNotRegex(pod, patterns["pd-router"])
        for pod in ("inference-pair-canary-", "inference-pair-canary-2-0", "inference-pair-canary-0-x", "x-inference-pair-canary-0", "inference-pair-canary-x"):
            self.assertNotRegex(pod, patterns["sglang-pair"])


if __name__ == "__main__":
    unittest.main()
