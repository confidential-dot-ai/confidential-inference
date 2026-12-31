#!/usr/bin/env python3
"""Write the fetch-model byte manifest of a pair's kernel cache seed.

    scripts/kernel-cache-manifest.py <cache directory> \\
      --repository confidential-ai/kernel-cache \\
      --engine-image ghcr.io/...@sha256:<64 hex> --plan dsv41-262k > manifest.json

The directory is the plan's warm kernel cache (paths.kernel_cache_dir of the
plan, /tmp/dsv41/kernel-cache in the engine image), copied from a pair of the
same engine image and plan after its warmup. Put the manifest in
inference.pair.kernelCache.seed.manifest, and serve each listed file on the
model mirror at <repository>/resolve/<revision>/<path>, where revision is
sha256-<engine image digest>-<plan>, and with --nvidia-driver
sha256-<engine image digest>-<plan>-nvidia-<driver>. The chart refuses a
manifest whose revision is not that of the engine image, plan and driver it
renders. The CUDA driver cache (nv/, CUDA_CACHE_PATH of the plan) is keyed by
the guest driver, so a cache that holds it needs --nvidia-driver: the version
of the driver the pair ran on (nvidia-smi on the capture host or node).

The manifest has the schema of fetch-model (confidential-sglang
confidential/helpers/fetch_model.py), which checks every file's SHA-256 and
size. Lock files, partial writes, run logs, pid files and the manifest's own
name are left out, and the tool refuses a symbolic link or a special file.
A seeded lock blocks the worker: torch waits for as long as
torch_extensions/<name>/lock exists. A seeded run log breaks it: fetch-model
writes every file read-only (0444) and FlashInfer appends to
flashinfer_jit.log when it is imported. Commit markers (DeepGEMM's .committed)
and ninja's .ninja_log and .ninja_deps are kept.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import sys
from pathlib import Path

SCHEMA = "confidential-benchmark/local-model-byte-manifest/v1"
REVISION_METADATA = ".kernel-cache-manifest.json"
IMAGE = re.compile(r"^[^@\s]+@sha256:(?P<digest>[0-9a-f]{64})$")
PLAN = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
DRIVER = re.compile(r"^[0-9]+(\.[0-9]+){1,3}$")
DRIVER_CACHE = "nv"
REPOSITORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")
SKIPPED_NAMES = frozenset({"lock"})
SKIPPED_SUFFIXES = (".lock", ".partial", ".tmp", ".log", ".pid")
BLOCK = 8 * 1024 * 1024


class ManifestError(ValueError):
    pass


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def revision(engine_image: str, plan: str, nvidia_driver: str | None = None) -> str:
    match = IMAGE.fullmatch(engine_image)
    if match is None:
        raise ManifestError(f"the engine image is not digest-pinned (repository@sha256:<64 hex>): {engine_image}")
    if PLAN.fullmatch(plan) is None:
        raise ManifestError(f"the plan is not a plan name: {plan!r}")
    if nvidia_driver is None:
        return f"sha256-{match.group('digest')}-{plan}"
    if DRIVER.fullmatch(nvidia_driver) is None:
        raise ManifestError(f"the NVIDIA driver is not a version such as 595.112.13: {nvidia_driver!r}")
    return f"sha256-{match.group('digest')}-{plan}-nvidia-{nvidia_driver}"


def skipped(relative: Path) -> bool:
    """Run-time state of the warm cache, not cache: locks, partial writes, logs and pid files."""
    directories = relative.parts[:-1]
    return (relative.name == REVISION_METADATA or relative.name in SKIPPED_NAMES
            or relative.name.endswith(SKIPPED_SUFFIXES) or "locks" in directories
            # Triton writes a kernel to tmp.pid_<pid>_<id>/ and then renames it.
            or any(part.startswith("tmp.") for part in directories))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(BLOCK), b""):
            digest.update(block)
    return digest.hexdigest()


def cache_files(directory: Path) -> list[dict]:
    if not directory.is_dir():
        raise ManifestError(f"{directory} is not a directory")
    files = []
    for path in sorted(directory.rglob("*")):
        relative = path.relative_to(directory)
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            raise ManifestError(f"{relative} is a symbolic link; fetch-model writes only regular files")
        if stat.S_ISDIR(mode) or skipped(relative):
            continue
        if not stat.S_ISREG(mode):
            raise ManifestError(f"{relative} is not a regular file")
        files.append({"content_sha256": sha256_file(path), "path": relative.as_posix(), "size": path.stat().st_size})
    if not files:
        raise ManifestError(f"{directory} holds no cache file")
    return files


def manifest(directory: Path, repository: str, engine_image: str, plan: str,
             nvidia_driver: str | None = None) -> bytes:
    if REPOSITORY.fullmatch(repository) is None:
        raise ManifestError(f"the repository is not <owner>/<name>: {repository!r}")
    immutable_revision = revision(engine_image, plan, nvidia_driver)
    files = cache_files(directory)
    if nvidia_driver is None and any(item["path"].startswith(f"{DRIVER_CACHE}/") for item in files):
        raise ManifestError(f"{directory} holds the CUDA driver cache ({DRIVER_CACHE}/), which is keyed by the driver: "
                            "pass --nvidia-driver")
    payload = {"files": files, "immutable_revision": immutable_revision, "repository": repository}
    return canonical({
        "canonical_local_manifest_sha256": hashlib.sha256(canonical(payload)).hexdigest(),
        "classification": "verified_local_snapshot_bytes",
        "files": files,
        "immutable_ref": f"{repository}@{immutable_revision}",
        "immutable_revision": immutable_revision,
        "repository": repository,
        "schema": SCHEMA,
    }) + b"\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("directory", type=Path, help="the warm kernel cache directory")
    parser.add_argument("--repository", required=True, help="the mirror repository of the seed, <owner>/<name>")
    parser.add_argument("--engine-image", required=True, help="the engine image, repository@sha256:<digest>")
    parser.add_argument("--plan", required=True, help="the launch plan, for example dsv41-262k")
    parser.add_argument("--nvidia-driver", help="the guest NVIDIA driver of the capture, for example 595.112.13")
    args = parser.parse_args()
    try:
        sys.stdout.buffer.write(manifest(args.directory, args.repository, args.engine_image, args.plan, args.nvidia_driver))
    except ManifestError as error:
        print(f"kernel-cache-manifest: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
