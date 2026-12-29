"""Tests of scripts/render-endpoints.py: what a dedicated endpoint runs, for each recipe.

They render the real chart with the settings in release/endpoint/. Like the
other release tests they use no network and no c8s binary: a stand-in for the
CLI's `allowlist derive` keeps of each container what the chart gives it.
"""

from __future__ import annotations

import contextlib
import copy
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_release_tools as release  # noqa: E402

ENDPOINTS = release.load("render_endpoints", "scripts/render-endpoints.py")
GENERATOR = ENDPOINTS.RENDER["ALLOWLIST_GENERATOR"]
BUNDLE_SHA256 = "sha256:" + "e" * 64
WORKER, PAIR = "qwen35-0.8b-1xb200", "deepseek-v41-flash-1m-4xb300"
# A node image of each NVIDIA driver. Right after a C8s bump the pinned image can be in no record yet.
NODE_IMAGES = {record["driverVersion"]: record["nodeImages"][-1]
               for path in sorted((release.ROOT / "release/inputs/cdi").glob("*.json"))
               for record in [json.loads(path.read_text())] if record["nodeImages"]}
OWN = {
    "endpoint": "ep-3f9k2m", "deployment": "dep-7h1q", "organization": "org-acme",
    "cloudHost": "api.example.org", "cloudAddress": "198.51.100.7",
    "kubernetesHost": "cluster-7.example.org", "kubernetesAddress": "203.0.113.200",
    "metricsHost": "in.example.org", "metricsAddress": "10.1.2.3",
}


def setUpModule():
    release.setUpModule()


def derive(_executable, _name, controller, env_policies, mount_policies, secret_reads):
    """An entry with everything the CLI is given: each container's process, and the policies."""
    pod = controller["spec"]["template"]["spec"]
    return {
        "containers": [{
            "digest": container["image"].rsplit("@", 1)[1],
            "command": {"policy": "exact", "argv": container["command"]},
            "args": {"policy": "exact", "argv": container.get("args", [])},
            "env": env_policies.get(container["name"]), "mounts": mount_policies.get(container["name"]),
        } for container in pod.get("initContainers", []) + pod.get("containers", [])],
        "secrets": secret_reads,
    }


@contextlib.contextmanager
def without_a_cli():
    """The allowlist generator without the c8s CLI and the signed C8s release."""
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.dict(GENERATOR["generate"].__globals__, {
            "derive": derive, "verify_c8s_binary": lambda *_args: None, "lint": lambda *_args: None,
            "canonicalize": lambda document, _tool: json.dumps(document, sort_keys=True).encode(),
        }))
        stack.enter_context(mock.patch.dict(GENERATOR, {
            "verify_component_set": lambda *_args: None, "image_config": release.REPOSITORY_CONFIGS.__getitem__}))
        stack.enter_context(mock.patch.object(release.MAN.confidential_sglang_release, "INPUTS", release.SGLANG_INPUTS))
        yield


def filled(value, own=OWN):
    """The value with an endpoint's own values in the holes."""
    text = json.dumps(value)
    for name, hole in ENDPOINTS.read_holes().items():
        text = text.replace(hole["placeholder"], own[name])
    return json.loads(text)


def of_release(recipe: str, node_image: str = next(iter(NODE_IMAGES.values()))) -> tuple:
    """What endpoint() and render() take of the release, for one of its recipes."""
    spec = ENDPOINTS.RENDER["MAN"]["read_spec"]()
    spec["c8s"]["nodeImage"]["reference"], spec["c8s"]["nodeImage"]["digest"] = node_image.split("@")
    return release.ROOT / "recipes" / recipe, release.framework_manifest(), spec, Path("c8s"), None, BUNDLE_SHA256


def endpoint(recipe: str, settings: dict, holes: dict, **of) -> dict:
    with without_a_cli():
        return ENDPOINTS.endpoint(*of_release(recipe, **of), settings, holes)


class EndpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.settings = yaml.safe_load((ENDPOINTS.SETTINGS / "values.yaml").read_text())
        cls.holes = ENDPOINTS.read_holes()
        # Every recipe, so a change that the release couldn't render fails here first.
        cls.found = {recipe.parent.name: endpoint(recipe.parent.name, cls.settings, cls.holes)
                     for recipe in sorted((release.ROOT / "recipes").glob("*/recipe.yaml"))}

    def test_a_filled_recipe_is_what_a_render_with_the_endpoints_own_values_gives(self):
        for recipe, found in self.found.items():
            own = filled(found)
            for replicas in (1, 3, 12):
                with self.subTest(recipe=recipe, replicas=replicas), without_a_cli():
                    allowlist, values = ENDPOINTS.render(*of_release(recipe), filled(self.settings), replicas)
                    self.assertEqual(ENDPOINTS.with_replicas(own["allowlist"], own["perReplica"], replicas), allowlist)
                    self.assertEqual(ENDPOINTS.merged(own["values"], {"inference": {"replicas": replicas}}), values)

    def test_each_exit_is_one_address_of_the_endpoints_own(self):
        for recipe, found in self.found.items():
            with self.subTest(recipe=recipe):
                exits = {name: entry["egress"] for name, entry in filled(found)["allowlist"]["workloads"].items()
                         if entry.get("egress")}
                self.assertEqual(exits, {
                    "gateway": [{"cidr": "198.51.100.7/32", "port": 443}],
                    "sglang-router": [{"cidr": "203.0.113.200/32", "port": 443}],
                    "telemetry-collector": [{"cidr": "10.1.2.3/32", "port": 443}]})

    def test_the_gateway_serves_one_organization_and_only_reads_its_own_secrets(self):
        gateway = filled(self.found[PAIR])["allowlist"]["workloads"]["gateway"]
        env = ENDPOINTS.RENDER["pinned_env"](gateway["containers"][-1])
        settings = json.loads(env["GATEWAY_RUNTIME_CONFIG"])
        self.assertEqual(settings["cloudKeys"]["allowedOrgs"], ["org-acme"])
        [model] = settings["inferenceModelIds"]
        self.assertEqual(settings["modelRoutes"][model], ["dep-7h1q"])
        self.assertEqual(env["GATEWAY_PRICING_URL"], "https://api.example.org/v1/inference-endpoints/ep-3f9k2m/catalog")
        self.assertEqual(env["CI_FRAMEWORK_RELEASE_BUNDLE_SHA256"], BUNDLE_SHA256)
        self.assertEqual(gateway["secrets"], ["/confidential-inference/gateway/api-key-pepper",
                                              "/confidential-inference/gateway/catalog-token"])

    def test_the_workers_serve_the_deployments_id_and_run_alone_on_its_nodes(self):
        chart = json.loads((ENDPOINTS.SETTINGS / "allowlist-policy.json").read_text())["chart"]
        for recipe, found in self.found.items():
            with self.subTest(recipe=recipe), tempfile.TemporaryDirectory() as directory:
                values = Path(directory) / "values.yaml"
                values.write_text(json.dumps(filled(found)["values"]))
                own = ENDPOINTS.release_spec.Deployment((values,), ENDPOINTS.SETTINGS / "allowlist-policy.json")
                documents = ENDPOINTS.RENDER["render_chart"](release.ROOT / "helm/confidential-inference", own, chart, values)
                pods = {document["metadata"]["name"]: document["spec"]["template"]["spec"]
                        for document in documents if "template" in document.get("spec", {})}
                models = {name: pod for name, pod in pods.items() if "nvidia.com/gpu" in json.dumps(pod["containers"])}
                self.assertTrue(models)
                for name, pod in pods.items():
                    pool = "dep-7h1q" if name in models else "front"
                    self.assertEqual(pod.get("nodeSelector"), {"cloud.confidential.ai/node-pool": pool}, name)
                for name, pod in models.items():
                    names = re.findall(r"--served-model-name\W+([-\w./]+)", json.dumps(pod["containers"]))
                    self.assertEqual(set(names), {"dep-7h1q"}, name)

    def test_a_replica_has_an_entry_of_its_own_only_where_its_number_is_in_it(self):
        self.assertEqual(self.found[WORKER]["perReplica"], {})
        found = self.found[PAIR]
        self.assertEqual(found["perReplica"], {"pd-router-0": ["pd-router-0", "inference-pair-0"]})
        self.assertIn("pd-router-0", found["allowlist"]["workloads"])
        self.assertNotIn("pd-router-1", found["allowlist"]["workloads"])

    def test_the_model_gets_the_nvidia_driver_of_the_releases_node_image(self):
        self.assertGreater(len(NODE_IMAGES), 1)
        for driver, node_image in NODE_IMAGES.items():
            with self.subTest(driver=driver):
                entries = endpoint(WORKER, self.settings, self.holes, node_image=node_image)["allowlist"]["workloads"]
                mounts = json.dumps([container["mounts"] for container in entries["inference-worker"]["containers"]])
                self.assertEqual(set(re.findall(r"libcuda[.]so[.]([0-9.]+[0-9])", mounts)), {driver})
        with self.assertRaisesRegex(ENDPOINTS.ManifestError, "0 NVIDIA CDI records list the node image example/node@sha256:1"):
            endpoint(WORKER, self.settings, self.holes, node_image="example/node@sha256:1")

    def test_entries_that_do_not_follow_from_one_replica_are_refused(self):
        # The router without a circuit breaker for one replica, as the chart has it by itself.
        settings = copy.deepcopy(self.settings)
        settings["router"]["circuitBreaker"] = "auto"
        for recipe in (WORKER, PAIR):
            with self.subTest(recipe=recipe), self.assertRaisesRegex(ENDPOINTS.ManifestError, "don't follow from those of one"):
                endpoint(recipe, settings, self.holes)

    def test_only_the_recipes_of_the_signed_release_are_rendered(self):
        manifest, spec = release.framework_manifest(), ENDPOINTS.RENDER["MAN"]["read_spec"]()
        recipes = release.ROOT / "recipes"
        with without_a_cli(), tempfile.TemporaryDirectory() as directory:
            _data, manifest["recipes"] = ENDPOINTS.RENDER["MAN"]["recipes_file"](
                manifest["images"], manifest["confidentialSglang"], recipes)
            with mock.patch.dict(ENDPOINTS.endpoints.__globals__, {"endpoint": lambda recipe, *_args: recipe.name}):
                document = json.loads(ENDPOINTS.endpoints(manifest, BUNDLE_SHA256, spec, Path("c8s")))
                self.assertEqual(list(document["recipes"].values()), sorted(self.found))
                changed, more = Path(directory) / "changed", Path(directory) / "more"
                shutil.copytree(recipes, changed)
                with (changed / WORKER / "recipe.yaml").open("a") as file:
                    file.write("# changed\n")
                shutil.copytree(recipes, more)
                shutil.copytree(recipes / WORKER, more / "another-model")
                recipe = more / "another-model/recipe.yaml"
                recipe.write_text(recipe.read_text().replace(f"name: {WORKER}", "name: another-model"))
                for others in (changed, more):
                    with self.subTest(others.name), self.assertRaisesRegex(
                            ENDPOINTS.ManifestError, "differ from those of the framework release"):
                        ENDPOINTS.endpoints(manifest, BUNDLE_SHA256, spec, Path("c8s"), recipes=others)

    def test_the_holes_take_what_the_chart_takes(self):
        def takes(hole, value):
            return re.fullmatch(self.holes[hole]["pattern"], value) is not None
        for value, good in (("org-Acme_1", True), ("org-" + "a" * 64, True), ("org-", False), ("org-" + "a" * 65, False),
                            ("org-a b", False), ('org-a"', False)):
            self.assertEqual(takes("organization", value), good, value)
        label = "a" * 63
        for hole in ("cloudHost", "kubernetesHost", "metricsHost"):
            for value, good in (("api", True), ("api.example.com", True), ("a-1.b", True), (f"{label}.{label}", True),
                                ("", False), (label + "a", False), ("-api.example.com", False), ("api-.example.com", False),
                                ("api..com", False), ("api.example.com.", False), ("API.example.com", False), ("api/x", False)):
                self.assertEqual(takes(hole, value), good, value)
        for hole in ("cloudAddress", "kubernetesAddress", "metricsAddress"):
            for value, good in (("0.0.0.0", True), ("255.249.199.9", True), ("256.1.1.1", False), ("999.999.999.999", False),
                                ("192.168.001.1", False), ("1.2.3", False), ("1.2.3.4.5", False)):
                self.assertEqual(takes(hole, value), good, value)

    def test_a_hole_without_a_place_is_refused(self):
        settings = copy.deepcopy(self.settings)
        settings["gateway"]["cloud"]["allowedOrgs"] = ["org-of-everybody"]
        with self.assertRaisesRegex(ENDPOINTS.ManifestError, "no place for organization"):
            endpoint(WORKER, settings, self.holes)

    def test_values_merge_as_helm_merges_them(self):
        self.assertEqual(ENDPOINTS.merged({"a": {"b": 1, "c": [1, 2]}, "d": 1}, {"a": {"c": [3]}, "e": 2}),
                         {"a": {"b": 1, "c": [3]}, "d": 1, "e": 2})


if __name__ == "__main__":
    unittest.main()
