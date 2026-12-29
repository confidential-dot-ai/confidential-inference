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
        "perReplica": {<entry>: [<each text in it that has the replica's number>]},
        "values": the chart values
      }}
    }

To use a recipe:

1. Check the file's signature (docs/verification.md).
2. For each hole, take the endpoint's own value, refuse one that doesn't match
   the hole's whole pattern, and put it in the place of the hole's placeholder
   everywhere in `allowlist` and in `values`. Do all of them in one pass, so
   that a value is never taken for the placeholder of another hole.
3. The allowlist and the values are now those of one replica. For more, set
   inference.replicas in the values. For each entry of `perReplica`, which is
   replica 0's, add one for each other replica to the allowlist: a copy, name
   included, with the replica's number in the place of the 0 in each of the
   listed texts. Every other entry is the same for any number of replicas.
4. Set c8s.ta in the values to where the cluster's Trust Authority answers
   (`cidrs`, and `port` if it isn't the chart's). It is in no allowlist, and
   the chart's own address reaches nothing.
5. Sign the allowlist with the cluster's operator key and write it to the
   Trust Authority, with the c8s CLI of the release's C8s: `c8s allowlist
   upload --cvm-mode bare-metal`. Without that mode the CLI refuses the list,
   which leaves out two components that C8s's node image has. The signature of
   step 1 says who made the file, not that this cluster may run it. Wait 90 s,
   until the nodes have it: a pod that C8s refuses before that stays refused
   until it is deleted.
6. Install the chart in the namespace confidential-inference. The allowlist
   has that name in it, so in another namespace C8s refuses the pods. The name
   of the Helm release isn't in it.
7. Send the endpoint's host name to the gateway: `c8s routes add --new --host
   <host> --path / --workload gateway --address
   c8s-gateway.confidential-inference.svc.cluster.local:9443`, signed with the
   same key. `--new` is for the first route of a cluster. If the cluster has
   routes, leave it out and name its operator keys with `--operator-keys`.

After step 4, the allowlist is the one that scripts/render-allowlist.py writes
for these values. release/endpoint/values.yaml says what the cluster has to be
like before step 5.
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


def node_driver(spec: dict[str, Any]) -> dict[str, str]:
    """The policy's `cdi`: the record of the NVIDIA driver in the release's own node image."""
    node_image = f"{spec['c8s']['nodeImage']['reference']}@{spec['c8s']['nodeImage']['digest']}"
    found = [{"driverVersion": record["driverVersion"], "input": str(path.relative_to(ROOT))}
             for path in sorted((ROOT / "release/inputs/cdi").glob("*.json"))
             for record in [json.loads(path.read_text(encoding="utf-8"))] if node_image in record["nodeImages"]]
    require(len(found) == 1, f"{len(found)} NVIDIA CDI records list the node image {node_image} (release/inputs/cdi/README.md)")
    return found[0]


def controllers(layout: str, replicas: int) -> dict[str, str]:
    """The controllers that run the model, by the name of their allowlist entry."""
    if layout == "worker":
        return {"inference-worker": "StatefulSet/inference-worker"}
    return {"inference-pair": "StatefulSet/inference-pair",
            **{f"pd-router-{replica}": f"Deployment/pd-router-{replica}" for replica in range(replicas)}}


def render(recipe: Path, manifest: dict[str, Any], spec: dict[str, Any], c8s: Path, canonical_tool: Path | None,
           bundle_sha256: str, settings: dict[str, Any], replicas: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """The allowlist and the chart values of the recipe with `settings`, the values of every endpoint."""
    try:
        values = RECIPES["recipe_values"](RECIPES["load"](recipe / "recipe.yaml"), manifest["images"], manifest)
    except RECIPES["RecipeError"] as error:
        raise ManifestError(f"recipe {recipe.name}: {error}") from error
    layout = values["inference"]["layout"]
    values = merged(merged(values, settings), {"inference": {"replicas": replicas}})
    policy = json.loads((SETTINGS / "allowlist-policy.json").read_text(encoding="utf-8"))
    policy["cdi"] = node_driver(spec)
    policy["workloads"] += [{"name": name, "controller": controller}
                            for name, controller in controllers(layout, replicas).items()]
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
    return json.loads(files["allowlist.json"]), merged(values, yaml.safe_load(files["release-values.yaml"]))


def with_replicas(allowlist: dict[str, Any], per_replica: dict[str, list[str]], replicas: int) -> dict[str, Any]:
    """The allowlist of that many replicas, made as step 3 at the top says."""
    workloads = dict(allowlist["workloads"])
    for name, texts in per_replica.items():
        for replica in range(1, replicas):
            entry = json.dumps({name: allowlist["workloads"][name]})
            for text in texts:
                entry = entry.replace(text, text.replace("0", str(replica)))
            workloads.update(json.loads(entry))
    return {**allowlist, "workloads": workloads}


def endpoint(recipe: Path, manifest: dict[str, Any], spec: dict[str, Any], c8s: Path, canonical_tool: Path | None,
             bundle_sha256: str, settings: dict[str, Any], holes: dict[str, dict[str, str]]) -> dict[str, Any]:
    """The recipe's part of the output. `settings` are the values of every endpoint."""
    allowlist, values = render(recipe, manifest, spec, c8s, canonical_tool, bundle_sha256, settings, 1)
    per_replica = {"pd-router-0": list(REPLICA_TEXTS)} if "pd-router-0" in allowlist["workloads"] else {}
    # Nobody can see from the file that the list of more replicas is right, so check it before it is signed.
    two, _values = render(recipe, manifest, spec, c8s, canonical_tool, bundle_sha256, settings, 2)
    require(with_replicas(allowlist, per_replica, 2) == two,
            f"recipe {recipe.name}: the entries of two replicas don't follow from those of one")
    for name, hole in holes.items():
        for what, value in (("allowlist", allowlist), ("values", values)):
            require(hole["placeholder"] in json.dumps(value), f"recipe {recipe.name}: the {what} has no place for {name}")
    return {"allowlist": allowlist, "perReplica": per_replica, "values": values}


def endpoints(manifest: dict[str, Any], bundle_sha256: str, spec: dict[str, Any], c8s: Path,
              canonical_tool: Path | None = None, recipes: Path = RECIPES["RECIPES"]) -> bytes:
    """The file for the release `manifest`, whose bytes have the SHA-256 `bundle_sha256`."""
    _data, bound = RENDER["MAN"]["recipes_file"](manifest["images"], manifest["confidentialSglang"], recipes)
    require(bound == manifest["recipes"], "the recipes differ from those of the framework release")
    settings = yaml.safe_load((SETTINGS / "values.yaml").read_text(encoding="utf-8"))
    holes = read_holes()
    document = {
        "schema": SCHEMA,
        "release": {"name": manifest["release"]["name"], "sourceCommit": manifest["source"]["commit"],
                    "bundleSha256": bundle_sha256},
        "holes": holes,
        "recipes": {name: endpoint(recipes / name, manifest, spec, c8s, canonical_tool, bundle_sha256, settings, holes)
                    for name in bound["recipes"]},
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
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        # The checks of the C8s release take cosign from PATH too.
        cosign = shutil.which("cosign")
        require(cosign is not None, "verifying the releases needs cosign on PATH")
        manifest, bundle = RENDER["verify_release"](args.release, args.signature, Path(cosign).resolve())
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
