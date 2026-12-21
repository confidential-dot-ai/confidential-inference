"""Every existing fixture renders byte for byte as recorded.

tests/helm/golden-renders.json holds the SHA-256 of `helm template` for each
case below. A chart change that alters a render fails here; when the change
is intended, record the new hashes:

    python3 tests/helm/test_golden_renders.py --update
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "helm/confidential-inference"
GOLDEN = Path(__file__).with_name("golden-renders.json")
DEPLOYMENTS = ROOT / "tests/fixtures/deployments"
RELEASE_VALUES = ROOT / "tests/release-v1/fixtures/release-values.yaml"
PAIR_ENVIRONMENT = DEPLOYMENTS / "dsv41-pair-environment-values.yaml"
TELEMETRY = ["--set", "telemetry.enabled=true", "--set", "telemetry.relay.serverName=relay.example.invalid",
             "--set", "telemetry.relay.address=192.0.2.40", "--set", "telemetry.deployment=golden",
             "--set", "telemetry.metrics.tenantId=00000000-0000-4000-8000-000000000001",
             "--set", "telemetry.metrics.clientId=00000000-0000-4000-8000-000000000002",
             "--set", "telemetry.metrics.dataCollectionRule=dcr-00000000000000000000000000000000"]
PAIR_RECIPES = sorted(path.parent.name for path in (ROOT / "recipes").glob("deepseek-v41-*/recipe.yaml"))
SEED_MANIFEST = json.dumps({"schema": "confidential-benchmark/local-model-byte-manifest/v1",
                            "repository": "kernel-cache/dsv41",
                            "immutable_revision": "sha256-" + "e" * 64 + "-{plan}",
                            "files": [{"path": "triton/a", "sha256": "0" * 64, "size": 1}]})


def load_recipe_values():
    spec = importlib.util.spec_from_file_location("recipe_values_golden", ROOT / "scripts/recipe-values.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RV = load_recipe_values()


def recipe_values(recipe: str) -> dict:
    return RV.recipe_values(RV.load(ROOT / "recipes" / recipe / "recipe.yaml"), RV.release_image_keys(None))


def cases() -> dict[str, tuple]:
    """name: (helm arguments, recipe values or None[, values that "{extra}" names])."""
    production = ["-f", str(DEPLOYMENTS / "production-values.yaml"), "--set", "environment=production"]
    staging = ["-f", str(DEPLOYMENTS / "production-values.yaml"), "-f", str(DEPLOYMENTS / "staging-values.yaml"),
               "-f", str(RELEASE_VALUES), "--set", "environment=staging"]
    found: dict[str, tuple] = {
        "defaults-simulator": (["--set", "inference.mode=simulator"], None),
        "production": (production, None),
        "staging": (staging, None),
        "staging-gateway-slot": ([*staging, "--set", "gateway.slot=b"], None),
        "qwen35-staging": ([*staging, "-f", str(DEPLOYMENTS / "qwen35-staging-values.yaml")], None),
        "vanilla-v41": (["-f", str(ROOT / "tests/helm/fixtures/vanilla-v41-values.yaml")], None),
    }
    pair = ["-f", str(PAIR_ENVIRONMENT), "-f", str(RELEASE_VALUES)]
    for recipe in PAIR_RECIPES:
        values = recipe_values(recipe)
        found[f"pair-{recipe}"] = (pair, values)
        found[f"pair-{recipe}-telemetry"] = ([*pair, *TELEMETRY], values)
        plan = values["inference"]["pair"]["plan"]
        found[f"pair-{recipe}-volume-seed"] = ([*pair, "-f", "{extra}"], values, {
            "scheduling": {"inferenceNodeNames": ["gpu-0"]},
            "inference": {"model": {"download": {"enabled": False},
                                    "c8sVolumeSource": "/confidential-inference/volumes/persistent",
                                    "volumeNames": ["persistent"]},
                          "pair": {"kernelCache": {"seed": {
                              "enabled": True, "manifest": SEED_MANIFEST.replace("{plan}", plan),
                              "hosts": [{"serverName": "seed.example.invalid", "address": "198.51.100.7"}]}}}}})
    return found


def render(arguments: list[str], values: dict | None, extra: dict | None = None) -> str:
    with tempfile.TemporaryDirectory() as directory:
        recipe = []
        if values is not None:
            path = Path(directory) / "recipe-values.yaml"
            path.write_text(RV.dump(values))
            recipe = ["-f", str(path)]
        if extra is not None:
            path = Path(directory) / "extra-values.yaml"
            path.write_text(RV.dump(extra))
            arguments = [str(path) if argument == "{extra}" else argument for argument in arguments]
        result = subprocess.run(["helm", "template", "example", str(CHART), "--namespace", "confidential-inference",
                                 *recipe, *arguments], cwd=ROOT, text=True, capture_output=True, check=False)
    if result.returncode:
        raise AssertionError(result.stderr)
    return result.stdout


def digests() -> dict[str, str]:
    return {name: hashlib.sha256(render(*case).encode()).hexdigest() for name, case in sorted(cases().items())}


class GoldenRenders(unittest.TestCase):
    def test_every_fixture_renders_as_recorded(self):
        recorded = json.loads(GOLDEN.read_text())
        found = digests()
        self.assertEqual(sorted(found), sorted(recorded), "the cases changed: run with --update")
        for name, digest in found.items():
            with self.subTest(name):
                self.assertEqual(digest, recorded[name], f"{name} renders differently")


if __name__ == "__main__":
    if sys.argv[1:] == ["--update"]:
        GOLDEN.write_text(json.dumps(digests(), indent=2) + "\n")
    else:
        unittest.main()
