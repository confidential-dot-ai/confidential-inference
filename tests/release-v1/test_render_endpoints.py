"""Tests of scripts/render-endpoints.py: what a dedicated endpoint runs, for each recipe.

They render the real chart with the settings in release/endpoint/. Like the
other release tests they use no network and no c8s binary: a stand-in for the
CLI's `allowlist derive` keeps of each container what the chart gives it.
"""

from __future__ import annotations

import contextlib
import copy
import json
import sys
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


def render(recipe: str, settings: dict, holes: dict) -> dict:
    with without_a_cli():
        return ENDPOINTS.endpoint(release.ROOT / "recipes" / recipe, release.framework_manifest(),
                                  ENDPOINTS.RENDER["MAN"]["read_spec"](), Path("c8s"), None, BUNDLE_SHA256, settings, holes)


class EndpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.settings = yaml.safe_load((ENDPOINTS.SETTINGS / "values.yaml").read_text())
        cls.holes = ENDPOINTS.read_holes()
        # Every recipe, so a change that the release couldn't render fails here first.
        cls.found = {recipe.parent.name: render(recipe.parent.name, cls.settings, cls.holes)
                     for recipe in sorted((release.ROOT / "recipes").glob("*/recipe.yaml"))}

    def test_a_filled_recipe_is_what_a_render_with_the_endpoints_own_values_gives(self):
        holes = {name: {**hole, "placeholder": OWN[name]} for name, hole in self.holes.items()}
        for recipe, found in self.found.items():
            with self.subTest(recipe=recipe):
                self.assertEqual(filled(found), render(recipe, filled(self.settings), holes))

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

    def test_a_replica_has_an_entry_of_its_own_only_where_its_number_is_in_it(self):
        self.assertEqual(self.found[WORKER]["perReplica"], {})
        found = self.found[PAIR]
        self.assertEqual(found["perReplica"], {"pd-router-0": ["pd-router-0", "inference-pair-0"]})
        self.assertIn("pd-router-0", found["allowlist"]["workloads"])
        self.assertNotIn("pd-router-1", found["allowlist"]["workloads"])

    def test_an_entry_of_a_replica_that_differs_in_more_is_refused(self):
        entry = {"containers": [{"args": ["--prefill", "http://inference-pair-0.pairs:8041"]}]}
        second = json.loads(json.dumps(entry).replace("pair-0", "pair-1"))
        allowlist = {"workloads": {"pd-router-0": entry, "pd-router-1": second}}
        self.assertEqual(list(ENDPOINTS.per_replica(copy.deepcopy(allowlist))), ["pd-router-0"])
        second["containers"][0]["args"].append("--more")
        with self.assertRaisesRegex(ENDPOINTS.ManifestError, "in more than its number"):
            ENDPOINTS.per_replica(allowlist)

    def test_a_hole_without_a_place_is_refused(self):
        settings = copy.deepcopy(self.settings)
        settings["gateway"]["cloud"]["allowedOrgs"] = ["org-of-everybody"]
        with self.assertRaisesRegex(ENDPOINTS.ManifestError, "no place for organization"):
            render(WORKER, settings, self.holes)

    def test_values_merge_as_helm_merges_them(self):
        self.assertEqual(ENDPOINTS.merged({"a": {"b": 1, "c": [1, 2]}, "d": 1}, {"a": {"c": [3]}, "e": 2}),
                         {"a": {"b": 1, "c": [3]}, "d": 1, "e": 2})


if __name__ == "__main__":
    unittest.main()
