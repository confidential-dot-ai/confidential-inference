"""additionalModels: a second model behind the same gateway and cluster router.

The primary model is the recipe deepseek-v41-flash-1m-4xb300 (DeepSeek-V4.1-Flash-1017),
the additional model the recipe deepseek-v41-flash-1214-1m-4xb300 under the key 1214,
on the example pair environment.
"""
from __future__ import annotations

import json
import runpy
import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/helm"))
import test_golden_renders as golden  # noqa: E402

GEN = runpy.run_path(str(ROOT / "scripts/generate-release-allowlist.py"))
PRIMARY = "deepseek-ai/DeepSeek-V4.1-Flash-1017"
SECOND = "deepseek-ai/DeepSeek-V4.1-Flash-1214"
ROUTES = {PRIMARY: [PRIMARY], SECOND: [SECOND]}
SECOND_VOLUME = "/confidential-inference/volumes/dsv41-1214"


def second_model(**changes) -> dict:
    inference = golden.recipe_values("deepseek-v41-flash-1214-1m-4xb300")["inference"]
    inference["model"]["download"] = {"enabled": False}
    inference["model"]["c8sVolumeSource"] = SECOND_VOLUME
    inference["model"]["volumeNames"] = ["dsv41-1214"]
    return {"key": "1214", "inference": inference, **changes}


def values(models: list[dict] | None = None, routes: dict | None = None) -> dict:
    found: dict = {"additionalModels": [second_model()] if models is None else models}
    if routes is not False:
        found["runtimeConfig"] = {"modelRoutes": ROUTES if routes is None else routes}
    return found


def render(extra: dict | None, check: bool = True, *arguments: str):
    primary = golden.recipe_values("deepseek-v41-flash-1m-4xb300")
    helm = ["-f", str(golden.PAIR_ENVIRONMENT), "-f", str(golden.RELEASE_VALUES), *golden.TELEMETRY, *arguments]
    try:
        if extra is None:
            output = golden.render(helm, primary)
        else:
            output = golden.render([*helm, "-f", "{extra}"], primary, extra)
    except AssertionError as error:
        if check:
            raise
        return str(error)
    return [item for item in yaml.safe_load_all(output) if isinstance(item, dict)]


def named(documents, kind: str, name: str) -> dict:
    (found,) = [item for item in documents if item["kind"] == kind and item["metadata"]["name"] == name]
    return found


def env(container: dict) -> dict:
    return {item["name"]: item.get("value") for item in container.get("env", [])}


class AdditionalModels(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.single = render(values(models=[], routes={PRIMARY: [PRIMARY]}))
        cls.found = render(values())

    def test_the_second_model_has_its_own_pairs_and_pd_routers(self):
        pair = named(self.found, "StatefulSet", "inference-pair-1214")
        self.assertEqual(pair["spec"]["serviceName"], "inference-pairs-1214")
        selector = pair["spec"]["selector"]["matchLabels"]
        self.assertEqual(selector["confidential.ai/model"], "1214")
        annotations = pair["spec"]["template"]["metadata"]["annotations"]
        self.assertEqual(annotations["confidential.ai/cw"], "inference-pair-1214")
        self.assertEqual(annotations["confidential.ai/c8s-volumes"], f"dsv41-1214={SECOND_VOLUME}")
        self.assertEqual(GEN["volume_reads"](pair), [SECOND_VOLUME])
        config = json.loads(pair["spec"]["template"]["spec"]["containers"][0]["args"][2])
        decode = config["workers"][-1]["command"]
        self.assertIn(f"--served-model-name={SECOND}", decode)
        self.assertIn("--model-path=/mnt/c8s-data/models/dsv41-1214", decode)
        self.assertEqual(named(self.found, "Service", "inference-pairs-1214")["spec"]["selector"]["confidential.ai/model"], "1214")
        router = named(self.found, "Deployment", "pd-router-1214-0")
        template = router["spec"]["template"]
        self.assertEqual(template["metadata"]["annotations"]["confidential.ai/cw"], "pd-router-1214-0")
        self.assertEqual(template["metadata"]["labels"]["confidential.ai/replica"], "1214-0")
        self.assertEqual(template["metadata"]["labels"]["app.kubernetes.io/component"], "pd-router")
        self.assertEqual(template["spec"]["hostname"], "pd-router-1214-0")
        args = template["spec"]["containers"][0]["args"]
        self.assertIn("http://inference-pair-1214-0.inference-pairs-1214.confidential-inference.svc.cluster.local:8043", args)

    def test_the_primary_model_does_not_change(self):
        for kind, name in (("StatefulSet", "inference-pair"), ("Service", "inference-pairs"), ("Deployment", "pd-router-0")):
            with self.subTest(name):
                self.assertEqual(named(self.found, kind, name), named(self.single, kind, name))

    def test_one_cluster_router_routes_each_model_to_its_served_name(self):
        router = named(self.found, "Deployment", "sglang-router")
        container = router["spec"]["template"]["spec"]["containers"][0]
        self.assertIn("--selector=app.kubernetes.io/component=pd-router", container["args"])
        self.assertEqual(json.loads(env(container)["CI_ROUTER_MODEL_ROUTES"])["routes"], ROUTES)
        gateway = named(self.found, "Deployment", "gateway")
        settings = json.loads(env(gateway["spec"]["template"]["spec"]["containers"][0])["GATEWAY_RUNTIME_CONFIG"])
        self.assertEqual(settings["inferenceModelIds"], sorted(ROUTES))
        self.assertEqual(settings["routerService"], "router-headless")

    def test_every_pod_claims_its_own_allowlist_entry(self):
        controllers = GEN["controllers"](self.found)
        entries = [item["spec"]["template"]["metadata"].get("annotations", {}).get("confidential.ai/cw")
                   for item in controllers.values()]
        entries = [entry for entry in entries if entry]
        self.assertEqual(len(entries), len(set(entries)))
        self.assertIn("inference-pair-1214", entries)
        self.assertIn("pd-router-1214-0", entries)

    def test_telemetry_scrapes_and_logs_the_second_model(self):
        collector = json.dumps(named(self.found, "Deployment", "telemetry-collector"))
        self.assertIn("inference-pair-1214-0.inference-pairs-1214.confidential-inference.svc.cluster.local:8043", collector)
        self.assertIn("inference-gpu-1214-0", collector)
        agent = json.dumps(named(self.found, "DaemonSet", "node-log-agent"))
        self.assertIn("^pd-router-(?:(?:1214)-)?[0-9]+-", agent)
        self.assertIn("^inference-pair-(?:(?:1214)-)?[0-9]+$", agent)

    def test_refused_values(self):
        cases = {
            "bad key": (values(models=[second_model(key="Bad_Key")]), "key"),
            "twice": (values(models=[second_model(), second_model()]), "used twice"),
            "same name": (values(models=[second_model(inference={**second_model()["inference"], "model": {"name": PRIMARY}})]),
                          "already served"),
            "no routes": (values(routes=False), "needs runtimeConfig.modelRoutes"),
            "unknown backend": (values(routes={**ROUTES, "other": ["nobody/model"]}), "which no model serves"),
            "unrouted model": (values(routes={PRIMARY: [PRIMARY]}), "no route to"),
        }
        ports = second_model()
        ports["inference"]["pair"]["decode"] = {**ports["inference"]["pair"]["decode"], "port": 9999}
        cases["ports"] = (values(models=[ports]), "ports must be the primary model's")
        for name, (extra, error) in cases.items():
            with self.subTest(name):
                self.assertIn(error, render(extra, check=False))


if __name__ == "__main__":
    unittest.main()
