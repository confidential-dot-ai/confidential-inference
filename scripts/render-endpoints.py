#!/usr/bin/env python3
"""Render what a dedicated endpoint runs, for each recipe of a signed framework release.

A dedicated endpoint is one gateway for one organization and the model of one
recipe on a C8s cluster. Whoever holds the cluster's operator key signs its
allowlist. They need helm, crane and this checkout to render that themselves
(scripts/render-allowlist.py). This tool renders it for every recipe once, in
the release workflow, which signs the result as it signs the release:

    python3 scripts/render-endpoints.py \\
      --release release-bundle.json --signature release-bundle.sigstore.json \\
      --output dedicated-endpoints.json

Run it from a checkout of the release's source commit. It has the same
requirements as scripts/render-allowlist.py, whose checks all apply, and
downloads the c8s CLI that the signed C8s release names.

release/endpoint/ holds the settings that every endpoint has. What differs
between endpoints is a hole (release/endpoint/holes.json): a placeholder
that stands in the output wherever the endpoint's own value goes. The output:

    {
      "schema": "confidential.ai/dedicated-endpoints/v1",
      "release": {"name", "sourceCommit", "bundleSha256"},
      "holes": {<name>: {"placeholder", "pattern", "description"}},
      "recipes": {<name>: {
        "allowlist": the C8s allowlist,
        "perReplica": {<entry>: <the text in it that has the replica's number>},
        "values": the chart values
      }}
    }

To use a recipe, check the file's signature, refuse a value that doesn't
match its hole's whole pattern, and replace every placeholder with its value
in `allowlist` and in `values`. Nothing else is to be filled in: the result
is what scripts/render-allowlist.py writes for these values.

An entry of `perReplica` is the one of replica 0. Another replica's is the
same with its number in the place of the 0 in each of the listed texts, the
entry's name among them. Every other entry fits any number of replicas. The
values have two, so whoever installs the chart sets inference.replicas.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import runpy
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import c8s_release
import release_spec

ROOT = Path(__file__).resolve().parents[1]
SETTINGS = ROOT / "release/endpoint"
RENDER = runpy.run_path(str(ROOT / "scripts/render-allowlist.py"))
RECIPES = RENDER["MAN"]["RECIPES"]
ManifestError = RENDER["ManifestError"]
require = RENDER["require"]
SCHEMA = "confidential.ai/dedicated-endpoints/v1"
# The chart's environment value: every endpoint is one of this kind.
ENVIRONMENT = "dedicated"
# Two show which entries are one replica's own.
REPLICAS = 2
# The controllers that run the model in each layout, named as their entries.
WORKERS = {
    "worker": {"inference-worker": "StatefulSet/inference-worker"},
    "pair": {"inference-pair": "StatefulSet/inference-pair",
             **{f"pd-router-{replica}": f"Deployment/pd-router-{replica}" for replica in range(REPLICAS)}},
}
# What names a replica in the entry of its PD router: itself and its pair.
REPLICA_TEXTS = ("pd-router-0", "inference-pair-0")


def read_holes(directory: Path = SETTINGS) -> dict[str, dict[str, str]]:
    holes = json.loads((directory / "holes.json").read_text(encoding="utf-8"))
    placeholders = [hole["placeholder"] for hole in holes.values()]
    for name, hole in holes.items():
        require(set(hole) == {"placeholder", "pattern", "description"}, f"the hole {name} is incomplete")
        require(re.fullmatch(hole["pattern"], hole["placeholder"]) is not None,
                f"the placeholder of the hole {name} doesn't match its pattern")
        require(sum(hole["placeholder"] in other for other in placeholders) == 1,
                f"the placeholder of the hole {name} is in another one")
    return holes


def merged(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    """The two values files as Helm merges them: mappings by key, anything else from the later one."""
    result = copy.deepcopy(base)
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = merged(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def per_replica(allowlist: dict[str, Any]) -> dict[str, list[str]]:
    """Take the entries of the replicas after 0 out of the allowlist, and return those of replica 0
    with the texts that have its number. Each one taken out must follow from them."""
    workloads = allowlist["workloads"]
    if "pd-router-0" not in workloads:
        return {}
    first = json.dumps(workloads["pd-router-0"])
    for replica in range(1, REPLICAS):
        text = first
        for name in REPLICA_TEXTS:
            text = text.replace(name, f"{name[:-1]}{replica}")
        require(json.loads(text) == workloads.pop(f"pd-router-{replica}"),
                f"the entry of replica {replica} differs from the one of replica 0 in more than its number")
    return {"pd-router-0": list(REPLICA_TEXTS)}


def endpoint(recipe: Path, manifest: dict[str, Any], spec: dict[str, Any], c8s: Path, canonical_tool: Path | None,
             bundle_sha256: str, settings: dict[str, Any], holes: dict[str, dict[str, str]]) -> dict[str, Any]:
    """The recipe's part of the output. `settings` are the values of every endpoint."""
    try:
        values = RECIPES["recipe_values"](RECIPES["load"](recipe / "recipe.yaml"), manifest["images"], manifest)
    except RECIPES["RecipeError"] as error:
        raise ManifestError(f"recipe {recipe.name}: {error}") from error
    layout = values["inference"]["layout"]
    values = merged(merged(values, settings), {"inference": {"replicas": REPLICAS}})
    policy = json.loads((SETTINGS / "allowlist-policy.json").read_text(encoding="utf-8"))
    policy["workloads"] += [{"name": name, "controller": controller} for name, controller in WORKERS[layout].items()]
    with tempfile.TemporaryDirectory(prefix="render-endpoints-") as directory:
        values_file, policy_file = Path(directory) / "values.yaml", Path(directory) / "policy.json"
        # As JSON, which Helm reads as the YAML it is: a YAML dump leaves the string n, a request
        # parameter, bare, and Helm reads that as false.
        values_file.write_text(json.dumps(values), encoding="utf-8")
        policy_file.write_text(json.dumps(policy), encoding="utf-8")
        try:
            files = RENDER["render"](manifest, spec, release_spec.Deployment((values_file,), policy_file), c8s,
                                     canonical_tool, bundle_sha256, ENVIRONMENT, settings["telemetry"]["deployment"])
        except ManifestError as error:
            raise ManifestError(f"recipe {recipe.name}: {error}") from error
    allowlist = json.loads(files["allowlist.json"])
    values = merged(values, yaml.safe_load(files["release-values.yaml"]))
    for name, hole in holes.items():
        for what, value in (("allowlist", allowlist), ("values", values)):
            require(hole["placeholder"] in json.dumps(value), f"recipe {recipe.name}: the {what} has no place for {name}")
    return {"allowlist": allowlist, "perReplica": per_replica(allowlist), "values": values}


def endpoints(manifest: dict[str, Any], bundle_sha256: str, spec: dict[str, Any], c8s: Path,
              canonical_tool: Path | None = None, recipes: Path = RECIPES["RECIPES"]) -> bytes:
    """The file for the release `manifest`, whose bytes have the SHA-256 `bundle_sha256`."""
    settings = yaml.safe_load((SETTINGS / "values.yaml").read_text(encoding="utf-8"))
    holes = read_holes()
    document = {
        "schema": SCHEMA,
        "release": {"name": manifest["release"]["name"], "sourceCommit": manifest["source"]["commit"],
                    "bundleSha256": bundle_sha256},
        "holes": holes,
        "recipes": {recipe.name: endpoint(recipe, manifest, spec, c8s, canonical_tool, bundle_sha256, settings, holes)
                    for recipe in sorted(path for path in recipes.iterdir() if path.is_dir())},
    }
    return (json.dumps(document, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()


def signed_c8s(spec: dict[str, Any], directory: Path) -> Path:
    """The c8s CLI for this host that the signed statement of the pinned C8s release names."""
    release = spec["c8s"]["release"]
    _entry, binary = c8s_release.signed_cli(release, spec["c8s"]["sourceCommit"], directory,
                                            allow_beta="-beta." in release, download=True)
    return binary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--release", type=Path, required=True, help="the framework release-bundle.json")
    parser.add_argument("--signature", type=Path, required=True, help="its release-bundle.sigstore.json")
    parser.add_argument("--c8s", type=Path,
                        help="the c8s CLI of the C8s release that the framework release pins (default: download it)")
    parser.add_argument("--canonical-tool", type=Path, help="a built tools/c8s-allowlist-canonical binary")
    parser.add_argument("--cosign", type=Path, help="the Cosign verifier (default: cosign on PATH)")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        cosign = args.cosign or (Path(found) if (found := shutil.which("cosign")) else None)
        require(cosign is not None, "verifying the framework release needs cosign")
        manifest, bundle = RENDER["verify_release"](args.release, args.signature, cosign.resolve())
        spec = RENDER["require_checkout"](manifest)
        with tempfile.TemporaryDirectory(prefix="render-endpoints-") as directory:
            c8s = args.c8s.resolve() if args.c8s else signed_c8s(spec, Path(directory))
            data = endpoints(manifest, RENDER["sha256"](bundle), spec, c8s,
                             args.canonical_tool.resolve() if args.canonical_tool else None)
        args.output.write_bytes(data)
    except (ManifestError, c8s_release.ReleaseError, OSError, KeyError, json.JSONDecodeError, yaml.YAMLError) as error:
        print(f"render-endpoints: {error}", file=sys.stderr)
        return 1
    print(json.dumps({args.output.name: RENDER["sha256"](data)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
