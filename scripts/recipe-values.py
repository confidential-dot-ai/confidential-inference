#!/usr/bin/env python3
"""Check a recipe and render its Helm values for the confidential-inference chart.

A recipe (recipes/<name>/recipe.yaml, schema confidential.ai/recipe/v2) says
how one model runs: the engine image, what one replica is and its hardware,
the model and its byte manifest, the worker arguments, the routing between
replicas, and the API behavior that validation and warm-up expect.
recipes/README.md documents every field.

A replica is one of two layouts:

- `worker`: one aggregated SGLang worker pod. The recipe gives its flags.
- `pair`: one prefill/decode pair. The recipe names a launch plan that the
  engine image bakes (/opt/sglang/layouts/<plan>.json); the release pins its
  bytes (release/inputs/confidential-sglang/layouts/<record>/). The values
  carry the plan's worker and PD router arguments, less the flags the chart
  sets itself.

The values hold no environment setting: no replica count (inference.replicas),
no model server address (inference.model.download.hosts), no node, no router
API server address, no replica identity, no pod requests. Apply them before
the environment values files. The framework release supplies the image
digests (scripts/render-allowlist.py); the recipe names the chart image key
only.

    python3 scripts/recipe-values.py recipes/qwen35-0.8b-1xb200/recipe.yaml \\
      [--release release-bundle.json] [--output values.yaml]

Without --release, the image keys and the layouts are those of release/spec.yaml.
With --release, a pair recipe's layout must have the SHA-256 that the
release manifest binds (confidentialSglang.layouts). For a pool on the
second engine, --secondary requires --release and uses secondaryLayouts.
Verify the release signature before running this command.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
RECIPES = ROOT / "recipes"
sys.path.append(str(ROOT / "scripts"))
import confidential_sglang_release  # noqa: E402

SCHEMA = "confidential.ai/recipe/v2"
MODEL_MANIFEST_SCHEMA = "confidential-benchmark/local-model-byte-manifest/v1"
# wait-for-model reads the byte manifest under this name (values.yaml
# inference.model.mountVerification.revisionMetadata).
REVISION_METADATA = ".model-lock-local-manifest.json"
NAME = re.compile(r"[a-z0-9][a-z0-9.-]{0,62}")
REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*")
COMMIT = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
PARSER = re.compile(r"[a-z0-9_-]{0,64}")
# A request body field, such as n or top_logprobs.
PARAMETER = re.compile(r"[a-z0-9_]{1,64}")
SPECULATIVE = re.compile(r"[A-Z0-9_]{0,32}")
FLAG = re.compile(r"--[a-z0-9][a-z0-9-]*(=.*)?")
# The files of a recipe directory.
FILES = {"recipe.yaml", "model-manifest.json"}
# The chart image keys of the confidential-sglang images (release/spec.yaml confidentialSglang).
ENGINE_IMAGES = ("confidentialSglangEngine",)
ROUTER_IMAGES = ("confidentialSglangRouter",)
GPU_ARCHITECTURES = ("HOPPER", "BLACKWELL")
APIS = ("chat", "completions", "responses", "messages")
LAYOUTS = ("worker", "pair")
# The SGLang flags that the chart sets itself (templates/inference-workers.yaml).
# A recipe sets them through their own fields or not at all.
CHART_FLAGS = {
    "--model-path", "--served-model-name", "--revision", "--tool-call-parser", "--reasoning-parser", "--tp",
    "--tensor-parallel-size", "--moe-runner-backend", "--speculative-algorithm", "--context-length",
    "--max-running-requests", "--mem-fraction-static", "--chunked-prefill-size", "--swa-full-tokens-ratio",
    "--enable-metrics", "--enable-cache-report", "--enable-trace", "--trace-modules", "--otlp-traces-endpoint",
    "--host", "--port", "--log-dir", "--log-requests", "--log-requests-level", "--warmups",
}
# The worker flags of a pair plan that the chart sets itself
# (templates/inference-pairs.yaml): the model path and name of the chart, the
# pod address the replica's PD router reaches, and the cold-path warmup.
PAIR_CHART_FLAGS = ("--model-path", "--served-model-name", "--host", "--warmups")
# The cold-path warmup the chart runs on every worker (confidential-sglang
# python/sglang/srt/entrypoints/warmup.py).
WARMUP = "confidential_cold_path"
# PD router flags of a plan that the chart sets itself (templates/pd-routers.yaml).
PAIR_ROUTER_CHART_FLAGS = ("--pd-disaggregation", "--prefill", "--decode", "--host", "--port",
                           "--prometheus-host", "--prometheus-port", "--request-timeout-secs",
                           "--worker-startup-timeout-secs", "--service-discovery", "--log-dir", "--log-level")
# Worker env names that sglang-pair sets (confidential-sglang pair_supervisor.py).
PAIR_ENV = ("CUDA_VISIBLE_DEVICES", "SGLANG_HOST_IP")
# The worker env of a CED-split plan (confidential-sglang launch.py --ced-split):
# its prefill runs the encoder layers only and sets no --speculative-algorithm.
CED_SPLIT_ENV = "SGLANG_OPT_DSV41_CED_SPLIT"
# Recipes record the chart default; deployments may override router.* directly.
ROUTING_POLICIES = ("cache_aware",)


class RecipeError(ValueError):
    """The recipe is invalid."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RecipeError(message)


def fields(value: Any, where: str, required: set[str], optional: set[str] = frozenset()) -> dict[str, Any]:
    require(isinstance(value, dict), f"{where} must be a mapping")
    missing, extra = required - set(value), set(value) - required - set(optional)
    require(not missing, f"{where} needs {sorted(missing)}")
    require(not extra, f"{where} has unknown fields {sorted(extra)}")
    return value


def integer(value: Any, where: str, low: int, high: int) -> int:
    require(isinstance(value, int) and not isinstance(value, bool) and low <= value <= high,
            f"{where} must be an integer from {low} to {high}")
    return value


def text(value: Any, where: str, pattern: re.Pattern[str]) -> str:
    require(isinstance(value, str) and pattern.fullmatch(value) is not None, f"{where} is invalid: {value!r}")
    return value


def load(path: Path) -> dict[str, Any]:
    """Read and check the recipe at `path` and its directory. Return it with its model manifest text."""
    directory = path.parent
    require(path.name == "recipe.yaml", f"{path} is not a recipe.yaml")
    present = {item.relative_to(directory).as_posix() for item in directory.rglob("*") if item.is_file()}
    require(present == FILES, f"{directory.name} holds exactly {sorted(FILES)}, not {sorted(present)}")
    try:
        recipe = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise RecipeError(f"cannot read {path}: {error}") from error
    check(recipe, directory.name)
    manifest = (directory / recipe["model"]["manifest"]).read_bytes()
    check_model_manifest(recipe["model"], manifest)
    return {**recipe, "_modelManifest": manifest.decode("utf-8")}


def check(recipe: Any, directory_name: str) -> None:
    fields(recipe, "recipe", {"schema", "name", "description", "engine", "replica", "model", "worker", "routing",
                              "behavior"})
    require(recipe["schema"] == SCHEMA, f"recipe schema must be {SCHEMA}")
    text(recipe["name"], "name", NAME)
    require(recipe["name"] == directory_name, f"name {recipe['name']} differs from its directory {directory_name}")
    require(isinstance(recipe["description"], str) and 0 < len(recipe["description"]) <= 500,
            "description must be 1 to 500 characters")

    engine = fields(recipe["engine"], "engine", {"image", "flashinferDisableJit"})
    require(engine["image"] in ENGINE_IMAGES, f"engine.image must be one of {list(ENGINE_IMAGES)}")
    require(isinstance(engine["flashinferDisableJit"], bool), "engine.flashinferDisableJit must be true or false")

    replica = recipe["replica"]
    require(isinstance(replica, dict), "replica must be a mapping")
    require("workers" not in replica, "replica.workers was removed (recipe/v2): the deployment sets the replica "
            "count (inference.replicas), not the recipe")
    require(replica.get("layout") in LAYOUTS, f"replica.layout must be one of {list(LAYOUTS)}")
    pair = replica["layout"] == "pair"
    fields(replica, "replica", {"layout", "gpus", "gpuArchitectures"} | ({"plan"} if pair else set()),
           {"attestedGpuCount"})
    gpus = integer(replica["gpus"], "replica.gpus", 2 if pair else 1, 8)
    if pair:
        text(replica["plan"], "replica.plan", NAME)
        require(engine["image"] == "confidentialSglangEngine",
                "a pair replica needs engine.image confidentialSglangEngine, the image that bakes its plan")
    # Descriptive metadata kept for recipe and chart schema compatibility;
    # nothing verifies these values as pod annotations (the GPU models a node
    # accepts are configured in the worker launch file's nvidiaGPUModels).
    architectures = replica["gpuArchitectures"]
    require(isinstance(architectures, list) and architectures and len(set(architectures)) == len(architectures)
            and all(item in GPU_ARCHITECTURES for item in architectures),
            f"replica.gpuArchitectures must be distinct values of {list(GPU_ARCHITECTURES)}")
    if "attestedGpuCount" in replica:
        integer(replica["attestedGpuCount"], "replica.attestedGpuCount", gpus, 8)

    model = fields(recipe["model"], "model", {"repository", "revision", "manifest", "manifestSha256", "checkFiles",
                                              "contextLength"}, {"verityRootHash"})
    text(model["repository"], "model.repository", REPOSITORY)
    text(model["revision"], "model.revision", COMMIT)
    require(model["manifest"] == "model-manifest.json", "model.manifest must be model-manifest.json")
    text(model["manifestSha256"], "model.manifestSha256", SHA256)
    if "verityRootHash" in model:
        text(model["verityRootHash"], "model.verityRootHash", SHA256)
    check_files = model["checkFiles"]
    require(isinstance(check_files, list) and len(set(check_files)) == len(check_files)
            and all(isinstance(item, str) and item and item != REVISION_METADATA for item in check_files),
            "model.checkFiles must be distinct file paths of the model")
    context = integer(model["contextLength"], "model.contextLength", 1, 16777216)

    if pair:
        # The plan holds every worker flag; these say what it must hold.
        worker = fields(recipe["worker"], "worker", {"toolCallParser", "reasoningParser", "speculativeAlgorithm"})
    else:
        worker = fields(recipe["worker"], "worker", {"toolCallParser", "reasoningParser", "moeRunnerBackend",
                                                     "speculativeAlgorithm", "maxRunningRequests", "extraArgs"})
    text(worker["toolCallParser"], "worker.toolCallParser", PARSER)
    text(worker["reasoningParser"], "worker.reasoningParser", PARSER)
    text(worker["speculativeAlgorithm"], "worker.speculativeAlgorithm", SPECULATIVE)
    require(worker["toolCallParser"] != "", "worker.toolCallParser is required")
    if not pair:
        text(worker["moeRunnerBackend"], "worker.moeRunnerBackend", re.compile(r"[a-z0-9_]{1,64}"))
        integer(worker["maxRunningRequests"], "worker.maxRunningRequests", 0, 65536)
        extra = worker["extraArgs"]
        require(isinstance(extra, list), "worker.extraArgs must be a list")
        for argument in extra:
            text(argument, "worker.extraArgs item", FLAG)
            flag = argument.split("=", 1)[0]
            # SGLang's argparse also accepts a unique prefix of a flag (--warmup for --warmups).
            taken = sorted(chart for chart in CHART_FLAGS if len(flag) > 2 and chart.startswith(flag))
            require(not taken, f"worker.extraArgs sets {taken[0] if taken else flag}, which the chart sets: use its recipe field")

    routing = fields(recipe["routing"], "routing", {"kind", "policy"}, {"image"})
    require(routing["kind"] == "sglang-router", "routing.kind must be sglang-router")
    require(routing["policy"] in ROUTING_POLICIES, f"routing.policy must be one of {list(ROUTING_POLICIES)}")
    if "image" in routing:
        require(routing["image"] in ROUTER_IMAGES, f"routing.image must be one of {list(ROUTER_IMAGES)}")
    if pair:
        require(routing.get("image") == "confidentialSglangRouter",
                "a pair replica needs routing.image confidentialSglangRouter: its PD router runs that image")

    behavior = fields(recipe["behavior"], "behavior", {"apis"}, {"supportedParameters"})
    apis = behavior["apis"]
    require(isinstance(apis, dict) and apis and set(apis) <= set(APIS), f"behavior.apis keys must be from {list(APIS)}")
    for name, api in apis.items():
        fields(api if api is not None else {}, f"behavior.apis.{name}", set(), {"minOutputTokens"})
        if api and "minOutputTokens" in api:
            integer(api["minOutputTokens"], f"behavior.apis.{name}.minOutputTokens", 1, context)
    if "supportedParameters" in behavior:
        supported_parameters(behavior["supportedParameters"])
    # No warm-up field: the chart runs confidential-sglang's warmup on every worker
    # (--warmups=confidential_cold_path), before the server listens.


def supported_parameters(items: Any) -> None:
    """behavior.supportedParameters: what services/gateway/src/settings.rs accepts."""
    where = "behavior.supportedParameters"
    require(isinstance(items, list) and 0 < len(items) <= 128, f"{where} must be a list of 1 to 128 entries")
    names = []
    for index, item in enumerate(items):
        entry = fields(item, f"{where}[{index}]", {"name"}, {"allowed"})
        text(entry["name"], f"{where}[{index}].name", PARAMETER)
        require(entry["name"] != "chat_template", f"{where}[{index}].name must not allow chat_template")
        names.append(entry["name"])
        if "allowed" in entry:
            allowed = entry["allowed"]
            require(isinstance(allowed, list) and 0 < len(allowed) <= 16
                    and all(isinstance(value, (bool, int, str)) or isinstance(value, float) and math.isfinite(value)
                            for value in allowed),
                    f"{where}[{index}].allowed must be a list of 1 to 16 booleans, numbers or strings")
    require(len(set(names)) == len(names), f"{where} names a parameter twice")


def check_model_manifest(model: dict[str, Any], data: bytes) -> None:
    require(hashlib.sha256(data).hexdigest() == model["manifestSha256"],
            "model-manifest.json differs from model.manifestSha256")
    try:
        manifest = json.loads(data)
    except json.JSONDecodeError as error:
        raise RecipeError(f"model-manifest.json is not JSON: {error}") from error
    require(isinstance(manifest, dict) and manifest.get("schema") == MODEL_MANIFEST_SCHEMA,
            f"model-manifest.json schema must be {MODEL_MANIFEST_SCHEMA}")
    require(manifest.get("repository") == model["repository"], "model-manifest.json names another repository")
    require(manifest.get("immutable_revision") == model["revision"], "model-manifest.json names another revision")
    files = {item.get("path"): item.get("content_sha256") for item in manifest.get("files", [])
             if isinstance(item, dict)}
    for path in model["checkFiles"]:
        require(isinstance(files.get(path), str) and SHA256.fullmatch(files[path]) is not None,
                f"model-manifest.json has no SHA-256 for {path}")


def expected_files(recipe: dict[str, Any]) -> list[dict[str, str]]:
    """wait-for-model's first checks: the byte manifest, then the recipe's checkFiles."""
    files = {item["path"]: item["content_sha256"] for item in json.loads(recipe["_modelManifest"])["files"]}
    return [{"path": REVISION_METADATA, "sha256": recipe["model"]["manifestSha256"]},
            *({"path": path, "sha256": files[path]} for path in recipe["model"]["checkFiles"])]


def split_flags(argv: list[str], where: str) -> list[tuple[str, list[str]]]:
    """An argv of flags as (flag, values) items, in order. `--flag=value` is one item with one value."""
    items: list[tuple[str, list[str]]] = []
    for argument in argv:
        require(isinstance(argument, str), f"{where}: an argument is not a string")
        if argument.startswith("--"):
            flag, equals, value = argument.partition("=")
            items.append((flag, [value] if equals else []))
        else:
            require(bool(items), f"{where}: {argument!r} follows no flag")
            items[-1][1].append(argument)
    return items


def join_flags(items: list[tuple[str, list[str]]]) -> list[str]:
    return [part for flag, values in items for part in (flag, *values)]


def one(items: list[tuple[str, list[str]]], flag: str, where: str) -> str | None:
    """The one value of `flag`, None when absent. A flag given twice or without one value is refused."""
    found = [values for name, values in items if name == flag]
    require(len(found) <= 1, f"{where} sets {flag} twice")
    if not found:
        return None
    require(len(found[0]) == 1, f"{where}: {flag} needs one value")
    return found[0][0]


def ced_encoder(worker: dict[str, Any]) -> bool:
    """A CED-split worker of a confidential-sglang plan (launch.py --ced-split sets this env on both)."""
    env = worker.get("env")
    return isinstance(env, dict) and env.get(CED_SPLIT_ENV) == "1"


def pair_worker(worker: Any, role: str, name: str, layout: dict[str, Any], recipe: dict[str, Any]) -> dict[str, Any]:
    """The chart values of one worker of a pair plan: `role` prefill or decode, `name` its plan name."""
    where = f"layout {layout['layout']} worker {name}"
    require(isinstance(worker, dict) and worker.get("name") == name, f"layout {layout['layout']}: the workers "
            "must be the prefill workers (prefill, or prefill0, prefill1, ...) and then one decode")
    python = layout["paths"]["python"]
    command = worker.get("command")
    require(isinstance(command, list) and command[:3] == [python, "-m", "sglang.launch_server"],
            f"{where}: the command is not {python} -m sglang.launch_server")
    items = split_flags(command[3:], where)
    require(one(items, "--model-path", where) == layout["paths"]["model"], f"{where}: --model-path is not paths.model")
    require(one(items, "--disaggregation-mode", where) == role, f"{where}: --disaggregation-mode is not {role}")
    warmups = one(items, "--warmups", where)
    require(warmups in (None, WARMUP), f"{where} runs warmups {warmups}; the chart runs {WARMUP}")
    tp = int(one(items, "--tp-size", where) or "1")
    pp = int(one(items, "--pp-size", where) or "1")
    require(one(items, "--dp-size", where) in (None, "1"), f"{where}: a pair worker runs DP size 1")
    port = int(one(items, "--port", where) or "0")
    require(1024 <= port <= 65534, f"{where}: --port is not a port from 1024 to 65534")
    model, spec = recipe["model"], recipe["worker"]
    for flag, expected, field in (("--context-length", str(model["contextLength"]), "model.contextLength"),
                                  ("--tool-call-parser", spec["toolCallParser"], "worker.toolCallParser"),
                                  ("--reasoning-parser", spec["reasoningParser"] or None, "worker.reasoningParser"),
                                  ("--speculative-algorithm", spec["speculativeAlgorithm"] or None,
                                   "worker.speculativeAlgorithm")):
        found = one(items, flag, where)
        if flag == "--speculative-algorithm" and role == "prefill" and found is None and ced_encoder(worker):
            # A CED-split prefill builds only the encoder layers: no draft model,
            # no speculative decoding. The decode runs the recipe's algorithm.
            continue
        require(found == expected, f"{where} sets {flag} {found}; the recipe's {field} is {expected}")
    blocked = ("--log-requests", "--log-dir", "--enable-trace", "--crash-dump-folder", "--debug-tensor-dump-output-folder")
    for flag, _ in items:
        require(not any(flag == name for name in blocked), f"{where} sets {flag}, which the pair refuses")
    env = worker.get("env")
    require(isinstance(env, dict) and all(isinstance(key, str) and isinstance(value, str)
                                         for key, value in env.items()), f"{where}: env is not a string map")
    require(not any(key.startswith("SGLANG_PAIR_") for key in env), f"{where}: env sets an sglang-pair control")
    entry = {
        "gpus": tp * pp,
        "port": port,
        # Every flag but those of PAIR_CHART_FLAGS, in plan order.
        "args": join_flags([(flag, values) for flag, values in items if flag not in PAIR_CHART_FLAGS]),
        # sglang-pair gives each worker its GPUs and its loopback address.
        "env": {key: value for key, value in sorted(env.items()) if key not in PAIR_ENV},
    }
    if role == "prefill":
        bootstrap = one(items, "--disaggregation-bootstrap-port", where)
        require(bootstrap is not None and bootstrap.isdigit(), f"{where}: no --disaggregation-bootstrap-port")
        entry["bootstrapPort"] = int(bootstrap)
    if role == "decode":
        entry["maxRunningRequests"] = int(one(items, "--max-running-requests", where) or "0")
    return entry


def pair_router(router: Any, layout: dict[str, Any], prefills: list[dict[str, Any]],
                decode: dict[str, Any]) -> dict[str, Any]:
    """The chart values of a pair plan's PD router: its arguments less the chart's, its ports."""
    where = f"layout {layout['layout']} router"
    python = layout["paths"]["python"]
    command = router.get("command") if isinstance(router, dict) else None
    require(isinstance(command, list) and command[:3] == [python, "-m", "sglang_router.launch_router"],
            f"{where}: the command is not {python} -m sglang_router.launch_router")
    items = split_flags(command[3:], where)
    require([values for flag, values in items if flag == "--pd-disaggregation"] == [[]],
            f"{where} does not run --pd-disaggregation once")
    loopback = "http://127.0.0.1:{}"
    require([values for flag, values in items if flag == "--prefill"]
            == [[loopback.format(prefill["port"]), str(prefill["bootstrapPort"])] for prefill in prefills],
            f"{where}: --prefill is not the plan's prefill workers, in order")
    require([values for flag, values in items if flag == "--decode"] == [[loopback.format(decode["port"])]],
            f"{where}: --decode is not the plan's one decode")
    port = int(one(items, "--port", where) or "0")
    metrics = int(one(items, "--prometheus-port", where) or "0")
    require(1024 <= port <= 65534 and 1024 <= metrics <= 65534 and port != metrics,
            f"{where}: --port and --prometheus-port must be two ports from 1024 to 65534")
    return {"port": port, "metricsPort": metrics,
            "args": join_flags([(flag, values) for flag, values in items if flag not in PAIR_ROUTER_CHART_FLAGS])}


def pair_values(recipe: dict[str, Any], layout: dict[str, Any]) -> dict[str, Any]:
    """The inference.pair values of a pair recipe and its checked layout."""
    plan, replica = layout.get("plan"), recipe["replica"]
    name = replica["plan"]
    # sglang-pair runs one decode worker and one to seven prefill workers.
    require(isinstance(plan, dict) and isinstance(plan.get("workers"), list) and 2 <= len(plan["workers"]) <= 8,
            f"layout {name} is not one decode worker and one to seven prefill workers")
    require(layout.get("target", {}).get("gpu_count") == replica["gpus"],
            f"layout {name} uses {layout.get('target', {}).get('gpu_count')} GPUs; replica.gpus is {replica['gpus']}")
    paths = layout.get("paths")
    require(isinstance(paths, dict) and all(isinstance(paths.get(key), str) and paths[key].startswith("/")
                                            for key in ("python", "model", "engram_holder", "kernel_cache_dir")),
            f"layout {name}: paths.python, paths.model, paths.engram_holder and paths.kernel_cache_dir must be "
            "absolute paths")
    # The chart seeds this directory (inference.pair.kernelCache.seed). It is
    # in the pair's /tmp emptyDir, the only writable place of the pod.
    require(re.fullmatch(r"/tmp/[A-Za-z0-9._/-]+", paths["kernel_cache_dir"]) is not None
            and "/../" not in paths["kernel_cache_dir"] + "/",
            f"layout {name}: paths.kernel_cache_dir {paths['kernel_cache_dir']} is not below /tmp")
    count = len(plan["workers"]) - 1
    names = ["prefill"] if count == 1 else [f"prefill{index}" for index in range(count)]
    prefills = [pair_worker(worker, "prefill", worker_name, layout, recipe)
                for worker, worker_name in zip(plan["workers"][:count], names)]
    decode = pair_worker(plan["workers"][count], "decode", "decode", layout, recipe)
    workers = [*prefills, decode]
    gpus = sum(worker["gpus"] for worker in workers)
    require(gpus == replica["gpus"], f"layout {name}: the workers use {gpus} GPUs; replica.gpus is {replica['gpus']}")
    # sglang-pair gives the workers the pod's GPUs in plan order, prefills
    # first. The plan must agree, or its NVLink pairing would be another one.
    visible = [worker.get("env", {}).get("CUDA_VISIBLE_DEVICES") for worker in plan["workers"]]
    starts = [sum(worker["gpus"] for worker in workers[:index]) for index in range(len(workers))]
    expected = [",".join(map(str, range(start, start + worker["gpus"]))) for start, worker in zip(starts, workers)]
    require(visible == expected, f"layout {name}: the workers see GPUs {visible}; sglang-pair gives {expected}")
    ports = [worker["port"] for worker in workers] + [prefill["bootstrapPort"] for prefill in prefills]
    require(len(set(ports)) == len(ports), f"layout {name}: the worker and bootstrap ports must differ")
    router = pair_router(plan.get("router"), layout, prefills, decode)
    require(router["port"] not in [worker["port"] for worker in workers],
            f"layout {name}: the router port is a worker port")
    return {
        "plan": name,
        "layoutSha256": layout["_sha256"],
        "python": paths["python"],
        "engramHolder": paths["engram_holder"],
        "kernelCache": {"planDirectory": paths["kernel_cache_dir"].rstrip("/")},
        # One prefill renders as prefill, as before; several as prefills, in order.
        **({"prefill": prefills[0]} if count == 1 else {"prefills": prefills}),
        "decode": decode,
        "router": router,
    }


def release_layout(name: str, release: dict[str, Any] | None) -> dict[str, Any]:
    """The checked layout `name` of the release's engine image."""
    if release is not None:
        section = release.get("confidentialSglang", {})
        record = section.get("record")
        bound = section.get("layouts", {}).get(name)
        require(bound is not None, f"the release binds no layout {name} (confidentialSglang.layouts)")
    else:
        record = yaml.safe_load((ROOT / "release/spec.yaml").read_text(encoding="utf-8"))["confidentialSglang"]["record"]
        bound = None
    try:
        layout = confidential_sglang_release.read_layout(record, name)
    except confidential_sglang_release.RecordError as error:
        raise RecipeError(str(error)) from error
    require(bound is None or layout["_sha256"] == bound,
            f"layout {name} of the checkout differs from the release ({layout['_sha256']}, not {bound})")
    return layout


def values(recipe: dict[str, Any], images: dict[str, Any], layout: dict[str, Any] | None = None) -> dict[str, Any]:
    """The chart values of a loaded recipe. `images` holds the chart image keys of the release, and
    `layout` the checked layout of a pair recipe (release_layout)."""
    engine, replica, model, worker, routing = (recipe[key] for key in ("engine", "replica", "model", "worker",
                                                                       "routing"))
    require(engine["image"] in images, f"the release has no image {engine['image']} (engine.image)")
    if "image" in routing:
        require(routing["image"] in images, f"the release has no image {routing['image']} (routing.image)")
    pair = replica["layout"] == "pair"
    inference: dict[str, Any] = {
        "mode": "model",
        "layout": replica["layout"],
        "engineImage": engine["image"],
        "flashinferDisableJit": engine["flashinferDisableJit"],
        "gpusPerReplica": replica["gpus"],
        "gpuArchitectures": list(replica["gpuArchitectures"]),
        "attestedGpuCount": replica.get("attestedGpuCount", replica["gpus"]),
        "contextLength": model["contextLength"],
        "toolCallParser": worker["toolCallParser"],
        "reasoningParser": worker["reasoningParser"],
        "speculativeAlgorithm": worker["speculativeAlgorithm"],
    }
    if pair:
        require(layout is not None and layout.get("layout") == replica["plan"],
                f"the pair recipe needs the layout {replica['plan']}")
        inference["pair"] = pair_values(recipe, layout)
    else:
        inference.update({
            "maxRunningRequests": worker["maxRunningRequests"],
            "moeRunnerBackend": worker["moeRunnerBackend"],
            "workerExtraArgs": list(worker["extraArgs"]),
        })
    inference["model"] = {
        "name": model["repository"],
        "revision": model["revision"],
        "mountVerification": {"revisionMetadata": REVISION_METADATA, "expectedFileList": expected_files(recipe)},
        "download": {"manifest": recipe["_modelManifest"]},
    }
    if "verityRootHash" in model:
        inference["model"]["mountVerification"]["verityRootHash"] = model["verityRootHash"]
    rendered: dict[str, Any] = {"inference": inference}
    parameters = recipe["behavior"].get("supportedParameters")
    if parameters:
        # The gateway enforces this allowlist (GATEWAY_RUNTIME_CONFIG supportedParameters).
        rendered["gateway"] = {"supportedParameters": [
            {"name": item["name"], **({"allowed": list(item["allowed"])} if "allowed" in item else {})}
            for item in parameters]}
    if "image" in routing:
        rendered["router"] = {"image": routing["image"]}
    return rendered


def recipe_values(recipe: dict[str, Any], images: dict[str, Any], release: dict[str, Any] | None = None) -> dict[str, Any]:
    """values() with the layout of a pair recipe read from the checkout (and checked against `release`)."""
    replica = recipe["replica"]
    layout = release_layout(replica["plan"], release) if replica["layout"] == "pair" else None
    return values(recipe, images, layout)


def secondary_values(path: Path, release: dict[str, Any] | None) -> dict[str, Any]:
    """Render a pair on the second GPU engine without changing the signed recipe."""
    require(release is not None, "--secondary requires --release")
    recipe = load(path)
    replica = recipe["replica"]
    require(replica["layout"] == "pair", "--secondary requires a pair recipe")
    csr = confidential_sglang_release
    require(release["recipes"]["recipes"].get(recipe["name"]) == csr.sha256(path.read_bytes()),
            "the pair recipe differs from the release")
    pin = release["confidentialSglang"]
    name = pin.get("secondaryRecord")
    require(name and name != pin["record"], "the release needs a distinct secondaryRecord")
    key = csr.SECONDARY_ENGINE_KEY
    try:
        engine = csr.release_pin({"record": name}, csr.INPUTS)
        layout = csr.read_layout(name, replica["plan"])
    except csr.RecordError as error:
        raise RecipeError(str(error)) from error
    require(engine["recordSha256"] == pin.get("secondaryRecordSha256")
            and engine["images"]["engine"] == pin.get("secondaryEngine")
            and engine["images"]["engine"]["reference"] == release["images"].get(key),
            "the secondary engine or record differs from the release")
    require(pin.get("secondaryLayouts", {}).get(replica["plan"]) == layout["_sha256"],
            "the secondary layout differs from the release")
    selected = {**recipe, "engine": {**recipe["engine"], "image": key}}
    return values(selected, release["images"], layout)


def release_image_keys(release: dict[str, Any] | None) -> dict[str, Any]:
    """The chart image keys of a framework release manifest, or of release/spec.yaml."""
    if release is not None:
        return release["images"]
    import release_spec

    spec = release_spec.read_spec()
    keys = {key: None for key in confidential_sglang_release.CHART_KEYS.values()}
    if "secondaryRecord" in spec["confidentialSglang"]:
        keys[confidential_sglang_release.SECONDARY_ENGINE_KEY] = None
    return {**spec["images"], **keys}


# Helm reads YAML 1.1, where these bare words are booleans (a parameter n).
YAML11_BOOLEANS = re.compile(r"y|Y|yes|Yes|YES|n|N|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF")


class Dumper(yaml.SafeDumper):
    def represent_str(self, data: str) -> yaml.Node:
        if YAML11_BOOLEANS.fullmatch(data):
            return self.represent_scalar("tag:yaml.org,2002:str", data, style='"')
        return super().represent_str(data)


Dumper.add_representer(str, Dumper.represent_str)


def dump(rendered: dict[str, Any]) -> str:
    return yaml.dump(rendered, Dumper=Dumper, sort_keys=False, width=1 << 20)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("recipe", type=Path)
    parser.add_argument("--release", type=Path, help="a framework release manifest (release-bundle.json)")
    parser.add_argument("--secondary", action="store_true", help="use the release's second engine and pair layout")
    parser.add_argument("--output", type=Path, help="the values file to write (default: stdout)")
    args = parser.parse_args()
    try:
        release = json.loads(args.release.read_text(encoding="utf-8")) if args.release else None
        rendered = (secondary_values(args.recipe, release) if args.secondary
                    else recipe_values(load(args.recipe), release_image_keys(release), release))
        output = dump(rendered)
    except (RecipeError, OSError, KeyError, json.JSONDecodeError) as error:
        print(f"recipe-values: {error}", file=sys.stderr)
        return 1
    if args.output:
        args.output.write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
