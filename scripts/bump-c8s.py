#!/usr/bin/env python3
"""Move the framework release to one c8s release tag.

Usage:

    scripts/bump-c8s.py --tag v0.99.29 --c8s-repo ../c8s [--allow-beta] [--c8s c8s]
        [--confos-repo ../confidential-os-builder]
        [--protocol-review --protocol-diff-out protocol.diff]

--c8s-repo is a clean c8s checkout at the tag. The script:

1. reads the published digests of the tag from the registry with crane: the
   core images of the chart component inventory, the worker guest image and
   the Trust Authority guest image (C8s v0.99.0 and later);
2. writes the new `c8s` mapping and the c8s operator image
   (images.c8sOperator) into release/spec.yaml, and the operator image into
   the release test overlay (tests/release-v1/fixtures/release-values.yaml).
   It edits only those values, then parses each file again and requires that
   nothing else changed;
3. adds the source lock entry, and shares the attestation protocol manifest
   when the protocol source files did not change, or changed only in Go
   comments (tools/go-strip-comments). With --protocol-review it also shares
   the manifest after another change, writes the diff to --protocol-diff-out,
   and notes in the manifest that the pull request shows that diff for
   review: merging the pull request is the review;
4. adds the new node image to the NVIDIA CDI record when the pinned driver
   inputs did not change. The inputs are bin/confos-fetch-gpu at the
   confidential-os-builder ref that c8s pins in .github/build-pins.json. When
   the ref changed, --confos-repo must be a confidential-os-builder checkout;
5. renders the seed and the component set with the c8s CLI (`c8s node-image
   render`, with the kubelet and Helm versions of the worker image build),
   requires the component set file to have the SHA-256 the signed release
   statement names, records the seed in release/inputs/c8s-seeds/<source
   commit>.json and the component set file in
   release/inputs/c8s-component-sets/<source commit>.json, and deletes the
   records of the old pin. Helm must be the version the worker image pins;
6. fetches the node and Trust Authority manifests and refreshes the image config;
7. regenerates the allowlist test fixture
   (tests/release-v1/fixtures/staging-allowlist.json) with the c8s CLI
   (--c8s, else the binary of the signed release statement, else a build
   of --c8s-repo; --c8s-source-build forces the build);
8. runs the release checks.

A deployment renders its allowlist with a c8s CLI built from the pinned
commit, so the bump does not write one. The test fixture names the c8s core
image digests, so it moves with the pins.

It checks the CLI and renders the seed before it writes a file. It stops when
a step needs a person: protocol source files that moved, or changed in more
than comments (without --protocol-review), changed NVIDIA driver inputs, a pin it cannot
edit in place, a deleted pinned source file, or a failed check. A step that
stops before the checks restores every file the bump changed. Review the full
diff before you commit. The image config diff is a release input.
"""

from __future__ import annotations

import argparse
import copy
import functools
import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import c8s_release
import release_spec

ROOT = Path(__file__).resolve().parents[1]
SOURCE_LOCK = ROOT / "release/inputs/c8s-source-lock.json"
PROTOCOLS = ROOT / "release/inputs/c8s-attestation-protocols"
CDI_DIR = ROOT / "release/inputs/cdi"
CANONICAL_TOOL = ROOT / "tools/c8s-allowlist-canonical"
STRIP_COMMENTS_TOOL = ROOT / "tools/go-strip-comments"
RELEASE_TESTS = ROOT / "tests/release-v1/test_release_tools.py"
RELEASE_TEST_OVERLAY = ROOT / "tests/release-v1/fixtures/release-values.yaml"
NODE = runpy.run_path(str(ROOT / "scripts/fetch-node-manifest.py"))
REGISTRY = "ghcr.io/confidential-dot-ai/"
C8S_MODULE = "github.com/confidential-dot-ai/confidential-kubernetes"
# A c8s release tag, or the Go pseudo-version of an untagged c8s commit (a dev
# build for staging, published under the image tags dev-<commit 12>).
TAG = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
                 r"(?:-beta\.([1-9][0-9]*)|-0\.[0-9]{14}-([0-9a-f]{12}))?$")
# The c8s file that pins the confidential-os-builder ref of the node image, and
# the confidential-os-builder script that pins the NVIDIA driver and toolkit.
BUILD_PINS = ".github/build-pins.json"
GPU_FETCH = "bin/confos-fetch-gpu"
# The protocol manifest also depends on the whole pkg/types tree.
PROTOCOL_TREES = ("pkg/types",)
# The chart component inventory and the chart values its valuePaths name.
COMPONENTS = "charts/lib/files/components.yaml"
CHART_VALUES = "charts/cloud/values.yaml"
# The first C8s release with the worker guest image (guests/worker) in place of
# node-guest-base. Not every later tag publishes a Trust Authority guest; the bump stops
# when crane finds no digest.
GUEST_IMAGES_SINCE = (0, 99, 0)
TA_IMAGE = REGISTRY + "guests/trust-authority"
# The worker image build: its pinned kubelet and Helm versions render the seed.
WORKER_SYNC = "images/node-guest/worker/mkosi.sync"
SEED_PLATFORM = "tdx"
# The file that carries the logic of a deleted pinned source file. A deleted
# pinned file without an entry stops the bump.
SOURCE_SUCCESSORS = {
    # The Trust Authority rename rewrote more of this file than git follows as a rename (C8s #1873).
    "internal/cdsconfig/flags.go": "internal/taconfig/flags.go",
    # The measured Trust Authority configuration bounds the node inventory dial (--node-cidr, C8s #1169).
    "internal/cmds/cds/inventorynodes.go": "internal/cdsconfig/cdsconfig.go",
    # The Trust Authority serves /measurements from the node pins of its measured configuration (C8s #1169).
    "internal/cmds/cds/measurementsconfig.go": "internal/cmds/cds/measuredconfig.go",
    # The plugin renders the Trust Authority pins for its credential clients (C8s #1158).
    "internal/cmds/nri-image-policy/setpins.go": "internal/cmds/nri-image-policy/cdspins.go",
    # The worker guest runs no RKE2; its preset enables the worker units (C8s #1240).
    "node-guest-image/c8s/mkosi.extra/usr/lib/systemd/system-preset/50-rke2.preset":
        "images/node-guest/worker/mkosi.extra/usr/lib/systemd/system-preset/50-worker.preset",
    # `c8s ta config` takes the replica set's endpoints (C8s #1782).
    "internal/taconfig/flags.go": "internal/cmds/talaunch/cmd.go",
    # The Trust Authority serves as the replica set its launch file names (C8s #1782).
    "internal/taconfig/ha.go": "internal/cmds/ta/ha.go",
}
# Source files a lock entry pins once its commit has them: the measured Trust Authority
# configuration and pin, and the Trust Authority address the node hands its credential clients.
ADDED_SOURCES = (
    "internal/cdsconfig/build.go",
    "internal/cdsconfig/cdsconfig.go",
    "internal/cdsconfig/flags.go",
    "internal/cdsconfig/ha.go",
    "internal/cdsconfig/kms.go",
    "internal/cdsconfig/pin.go",
    "internal/cdsconfig/podpolicy.go",
    "internal/cdsconfig/write.go",
    "internal/cmds/cds/measuredconfig.go",
    "internal/cmds/nri-image-policy/cdsaddress.go",
)


class BumpError(RuntimeError):
    """A step needs a person."""


def image_tag(tag: str) -> str:
    commit = TAG.fullmatch(tag).group(5)
    return f"dev-{commit}" if commit else tag


def run(command: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(command, cwd=cwd, env=env, text=True, capture_output=True, check=False)
    if result.returncode:
        raise BumpError(f"command failed: {' '.join(command)}\n{result.stderr.strip()}")
    return result.stdout


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def git(repo: Path, *args: str) -> str:
    return run(["git", "-C", str(repo), *args]).strip()


def git_show(repo: Path, commit: str, name: str) -> bytes:
    result = subprocess.run(["git", "-C", str(repo), "show", f"{commit}:{name}"], capture_output=True, check=False)
    if result.returncode:
        raise BumpError(f"cannot read {name} at {commit} in {repo}")
    return result.stdout


def files_at(repo: Path, commit: str, names: list[str]) -> set[str]:
    """The names that are files at the commit."""
    return set(git(repo, "ls-tree", "-r", "--name-only", commit, "--", *names).splitlines())


def go_env() -> dict[str, str]:
    env = dict(os.environ)
    env.setdefault("GOPRIVATE", "github.com/confidential-dot-ai/*")
    env["GOWORK"] = "off"
    return env


@functools.cache
def digest(reference: str) -> str:
    value = run(["crane", "digest", reference]).strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise BumpError(f"crane returned no digest for {reference}")
    return value


def write_json(path: Path, value: object) -> None:
    """Write JSON in the two-space form that the repository uses."""
    if path.exists():
        text = path.read_text(encoding="utf-8")
        if json.dumps(json.loads(text), indent=2, ensure_ascii=False) + "\n" != text:
            raise BumpError(f"{path.relative_to(ROOT)} is not in the expected JSON form")
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Pins
# ---------------------------------------------------------------------------


def operator_image(c8s: dict[str, Any]) -> str:
    return next(image for image in c8s["coreImages"] if image.partition("@")[0] == f"{REGISTRY}c8s-operator")


def core_images(c8s_repo: Path, commit: str, tag: str) -> list[str]:
    """The tag-locked images of the chart component inventory, then the router nginx image."""
    inventory = yaml.safe_load(git_show(c8s_repo, commit, COMPONENTS))
    values = yaml.safe_load(git_show(c8s_repo, commit, CHART_VALUES))
    components = (inventory or {}).get("components")
    if not isinstance(components, list) or not components:
        raise BumpError("the selected C8s chart has no component inventory")
    core = []
    for component in components:
        # A pinnedDigest component (attestation-api) follows another release cadence.
        if component.get("pinnedDigest"):
            continue
        image = values
        for key in component["valuePath"].split("."):
            image = image[key]
        repository = image.get("repository", "")
        if not repository.startswith(REGISTRY):
            raise BumpError("a tag-locked C8s component has an unexpected repository")
        core.append(f"{repository}@{digest(f'{repository}:{image_tag(tag)}')}")
    nginx = inventory["routerNginx"]["image"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", nginx.get("digest", "")):
        raise BumpError("the selected C8s chart nginx image has no immutable digest")
    core.append(nginx["repository"] + "@" + nginx["digest"])
    if len(core) != len(set(core)):
        raise BumpError("the selected C8s chart repeats a core image")
    return core


def version(tag: str) -> tuple[int, int, int]:
    return tuple(int(part) for part in TAG.fullmatch(tag).groups()[:3])


def node_pins(tag: str) -> tuple[str, str, str]:
    """The node image repository, its KubeVirt disk tag and its measurement artifact tag."""
    if version(tag) < GUEST_IMAGES_SINCE:
        return REGISTRY + "node-guest-base", f"rke2-tdx-cdi-{image_tag(tag)}", f"rke2-tdx-{image_tag(tag)}"
    return REGISTRY + "guests/worker", f"{image_tag(tag)}-tdx-kubevirt", f"{image_tag(tag)}-tdx"


def new_c8s(tag: str, commit: str, old: dict[str, Any], c8s_repo: Path) -> dict[str, Any]:
    """Return the c8s mapping of the tag: the old one with every pin moved, plus the Trust Authority guest image."""
    old_node = (old["nodeImage"]["reference"], old["nodeImage"]["tag"], old["nodeManifestArtifact"]["tag"])
    if old_node != node_pins(old["release"]):
        raise BumpError("the node image tags do not follow the c8s release tag; edit them by hand")
    if version(tag) < GUEST_IMAGES_SINCE:
        raise BumpError("the bump supports C8s v0.99.0 and later, which publish the worker and Trust Authority guest images")
    reference, node_tag, artifact_tag = node_pins(tag)
    artifact_digest = digest(f"{reference}:{artifact_tag}")
    ta_artifact = digest(f"{TA_IMAGE}:{image_tag(tag)}")
    value = copy.deepcopy(old)
    # baseRelease names the release a dev build previews; a release tag has none.
    if not TAG.fullmatch(tag).group(5):
        value.pop("baseRelease", None)
    value.update({
        "release": tag,
        "sourceCommit": commit,
        "coreImages": core_images(c8s_repo, commit, tag),
    })
    value["nodeImage"].update({"reference": reference, "tag": node_tag, "digest": digest(f"{reference}:{node_tag}")})
    value["nodeManifestArtifact"].update({
        "tag": artifact_tag,
        "digest": artifact_digest,
        "manifestJson": NODE["manifest_json_digest"](reference, artifact_digest),
    })
    ta_tag = f"{image_tag(tag)}-kubevirt"
    value["cdsImage"] = {"reference": TA_IMAGE, "tag": ta_tag, "digest": digest(f"{TA_IMAGE}:{ta_tag}")}
    value["cdsManifestArtifact"] = {
        "tag": image_tag(tag),
        "digest": ta_artifact,
        "manifestJson": NODE["manifest_json_digest"](TA_IMAGE, ta_artifact),
    }
    return value


def leaves(value: Any, path: tuple[Any, ...] = ()) -> dict[tuple[Any, ...], Any]:
    if isinstance(value, dict):
        return {k: v for key, child in value.items() for k, v in leaves(child, (*path, key)).items()}
    if isinstance(value, list):
        return {k: v for index, child in enumerate(value) for k, v in leaves(child, (*path, index)).items()}
    return {path: value}


def set_key(document: dict[str, Any], path: tuple[str, ...], value: Any) -> dict[str, Any]:
    result = copy.deepcopy(document)
    target = result
    for key in path[:-1]:
        target = target.setdefault(key, {})
    target[path[-1]] = value
    return result


def scalar_nodes(node: yaml.Node, path: tuple[Any, ...] = ()) -> dict[tuple[Any, ...], yaml.ScalarNode]:
    """The scalar nodes below a composed YAML node, by key path."""
    if isinstance(node, yaml.MappingNode):
        return {k: v for key, child in node.value for k, v in scalar_nodes(child, (*path, key.value)).items()}
    if isinstance(node, yaml.SequenceNode):
        return {k: v for index, child in enumerate(node.value) for k, v in scalar_nodes(child, (*path, index)).items()}
    return {path: node}


def edit_yaml(path: Path, key_path: tuple[str, ...], value: Any) -> None:
    """Set one key of a commented YAML file and keep every other byte.

    Each changed scalar is replaced at its own key path, in its own quoting.
    The file is then parsed again and must equal the old document with only
    that key changed. A key that the file does not set is appended.
    """
    text = path.read_text(encoding="utf-8")
    document = yaml.safe_load(text) or {}
    expected = set_key(document, key_path, value)
    current: Any = document
    for key in key_path:
        current = current.get(key) if isinstance(current, dict) else None
    if current is None:
        if len(key_path) > 1 and key_path[0] in document:
            raise BumpError(f"{path.relative_to(ROOT)} sets {key_path[0]} but not {'.'.join(key_path)}; edit it by hand")
        appended = {key_path[0]: expected[key_path[0]]}
        text = text.rstrip("\n") + "\n\n" + yaml.safe_dump(appended, sort_keys=False)
    else:
        old_leaves, new_leaves = leaves(current), leaves(value)
        if old_leaves.keys() != new_leaves.keys():
            raise BumpError(f"{path.relative_to(ROOT)} {'.'.join(key_path)} changes shape; edit it by hand")
        nodes = {leaf[len(key_path):]: node for leaf, node in scalar_nodes(yaml.compose(text)).items()
                 if leaf[:len(key_path)] == key_path}
        edits = []
        for leaf, old in old_leaves.items():
            new = new_leaves[leaf]
            if old == new:
                continue
            node = nodes[leaf]
            if node.style not in (None, "'", '"'):
                raise BumpError(f"{path.relative_to(ROOT)} writes {old} as a block scalar; edit it by hand")
            quote = node.style or ""
            edits.append((node.start_mark.index, node.end_mark.index, f"{quote}{new}{quote}"))
        for start, end, replacement in sorted(edits, reverse=True):
            text = text[:start] + replacement + text[end:]
    if yaml.safe_load(text) != expected:
        raise BumpError(f"{path.relative_to(ROOT)} changed more than {'.'.join(key_path)}; edit it by hand")
    path.write_text(text, encoding="utf-8")


def add_c8s_keys(path: Path, keys: dict[str, Any]) -> None:
    """Append keys at the end of the top-level c8s mapping and keep every other byte."""
    lines = path.read_text().splitlines(keepends=True)
    start = next(index for index, line in enumerate(lines) if re.fullmatch(r"c8s:[ \t]*\n?", line))
    end = next((index for index in range(start + 1, len(lines))
                if lines[index].strip() and not lines[index][0].isspace()), len(lines))
    while end > start + 1 and not lines[end - 1].strip():
        end -= 1
    indentation = re.match(r"[ ]*", next(line for line in lines[start + 1:end] if line.strip())).group(0)
    block = "".join(indentation + line + "\n" for line in yaml.safe_dump(keys, sort_keys=False).splitlines())
    text = "".join(lines[:end]) + block + "".join(lines[end:])
    expected = yaml.safe_load(path.read_text())
    expected["c8s"].update(keys)
    if yaml.safe_load(text) != expected:
        raise BumpError(f"{path.relative_to(ROOT)}: cannot add {', '.join(keys)} to c8s; edit it by hand")
    path.write_text(text)


def pin_c8s_mapping(path: Path, value: dict[str, Any]) -> None:
    """Permit only the reviewed core inventory list to change its length, and new c8s keys."""
    current = yaml.safe_load(path.read_text())
    if "baseRelease" in current.get("c8s", {}) and "baseRelease" not in value:
        # Drop the dev build's baseRelease line and the comment above it.
        text = re.sub(r"(?m)^(?:[ ]+#[^\n]*\n)*[ ]+baseRelease:[^\n]*\n", "", path.read_text(), count=1)
        expected = copy.deepcopy(current)
        del expected["c8s"]["baseRelease"]
        if yaml.safe_load(text) != expected:
            raise BumpError(f"{path.relative_to(ROOT)}: cannot drop c8s.baseRelease; edit it by hand")
        path.write_text(text)
        current = expected
    if "c8s" in current:
        removed = sorted(set(current["c8s"]) - set(value) - {"baseRelease"})
        if removed:
            raise BumpError(f"{path.relative_to(ROOT)}: the new c8s pins drop {', '.join(removed)}; edit it by hand")
        added = {key: value[key] for key in value if key not in current["c8s"]}
        if added:
            add_c8s_keys(path, added)
            current = yaml.safe_load(path.read_text())
    if "c8s" not in current or current["c8s"]["coreImages"] == value["coreImages"]:
        edit_yaml(path, ("c8s",), value)
        return
    held_core = copy.deepcopy(value)
    held_core["coreImages"] = current["c8s"]["coreImages"]
    edit_yaml(path, ("c8s",), held_core)
    text = path.read_text()
    pattern = re.compile(r"(?m)^([ ]*)coreImages:[ \t]*\n((?:[ ]*-[ ]+[^\n]+\n)+)")
    matches = list(pattern.finditer(text))
    if len(matches) != 1:
        raise BumpError(f"{path.relative_to(ROOT)} has no unique coreImages list")
    match = matches[0]
    indentation = re.match(r"([ ]*)-", match.group(2)).group(1)
    replacement = match.group(1) + "coreImages:\n" + "".join(
        indentation + "- " + image + "\n" for image in value["coreImages"])
    updated = text[:match.start()] + replacement + text[match.end():]
    expected = yaml.safe_load(text)
    expected["c8s"] = value
    if yaml.safe_load(updated) != expected:
        raise BumpError(f"{path.relative_to(ROOT)} core inventory changes another input")
    path.write_text(updated)


def pin_spec(c8s: dict[str, Any], spec: Path = release_spec.SPEC, overlay: Path = RELEASE_TEST_OVERLAY) -> None:
    pin_c8s_mapping(spec, c8s)
    edit_yaml(spec, ("images", "c8sOperator"), operator_image(c8s))
    edit_yaml(overlay, ("images", "c8sOperator"), operator_image(c8s))


# ---------------------------------------------------------------------------
# Shared c8s records
# ---------------------------------------------------------------------------


def bump_module(old_tag: str, tag: str) -> None:
    path = CANONICAL_TOOL / "go.mod"
    text = path.read_text(encoding="utf-8")
    old_line, new_line = f"require {C8S_MODULE} {old_tag}\n", f"require {C8S_MODULE} {tag}\n"
    if old_line in text:
        path.write_text(text.replace(old_line, new_line), encoding="utf-8")
    elif new_line not in text:
        raise BumpError(f"{path.relative_to(ROOT)} does not require {C8S_MODULE} {old_tag}")
    run(["go", "mod", "tidy"], cwd=CANONICAL_TOOL, env=go_env())


def add_source_lock(c8s_repo: Path, old: dict[str, Any], new: dict[str, Any]) -> None:
    lock = json.loads(SOURCE_LOCK.read_text(encoding="utf-8"))
    if any(entry["commit"] == new["sourceCommit"] for entry in lock["commits"]):
        return
    previous = [entry for entry in lock["commits"] if entry["commit"] == old["sourceCommit"]]
    if not previous:
        raise BumpError(f"the source lock has no entry for the old commit {old['sourceCommit']}")
    entry = copy.deepcopy(previous[0])
    entry.update({
        "commit": new["sourceCommit"],
        "tag": new["release"],
        "nodeImage": f"{new['nodeImage']['reference']}@{new['nodeImage']['digest']}",
        "c8sOperatorImage": operator_image(new),
    })
    names = list(pinned_names(c8s_repo, old["sourceCommit"], new["sourceCommit"], list(entry["files"])).values())
    present = files_at(c8s_repo, new["sourceCommit"], list(ADDED_SOURCES))
    names += [name for name in ADDED_SOURCES if name in present and name not in names]
    entry["files"] = {name: sha256_bytes(git_show(c8s_repo, new["sourceCommit"], name)) for name in names}
    lock["commits"].append(entry)
    write_json(SOURCE_LOCK, lock)


def pinned_names(c8s_repo: Path, old_commit: str, new_commit: str, names: list[str]) -> dict[str, str]:
    """Map each pinned source file to its name at the new commit.

    A rename keeps the pin under the new name, and a deleted file with an
    entry in SOURCE_SUCCESSORS moves the pin to its successor. Any other
    deleted pinned file, or two pins that end up at one file, stop the bump:
    the lock then needs a person.
    """
    moved: dict[str, str] = {}
    gone: list[str] = []
    for line in git(c8s_repo, "diff", "--name-status", "-M", old_commit, new_commit).splitlines():
        fields = line.split("\t")
        if fields[0].startswith("R") and fields[1] in names:
            moved[fields[1]] = fields[2]
        elif fields[0] == "D" and fields[1] in names:
            if fields[1] in SOURCE_SUCCESSORS:
                moved[fields[1]] = SOURCE_SUCCESSORS[fields[1]]
            else:
                gone.append(fields[1])
    if gone:
        raise BumpError(f"the pinned c8s source files {', '.join(sorted(gone))} are gone at {new_commit};"
                        " edit the source lock by hand")
    result = {name: moved.get(name, name) for name in names}
    if len(set(result.values())) != len(names):
        raise BumpError("two pinned c8s source files end up at one file; edit the source lock by hand")
    return result


def only_comments_changed(c8s_repo: Path, old_commit: str, new_commit: str, sources: list[str]) -> bool:
    """Whether the sources differ between the commits only in Go comments.

    An added, deleted or renamed file, or a changed file that is not Go,
    counts as a real change.
    """
    status = git(c8s_repo, "diff", "--name-status", "--no-renames", old_commit, new_commit, "--", *sources)
    with tempfile.TemporaryDirectory() as directory:
        tool = Path(directory) / "go-strip-comments"
        run(["go", "build", "-o", str(tool), "."], cwd=STRIP_COMMENTS_TOOL, env=go_env())
        for line in status.splitlines():
            kind, name = line.split("\t", 1)
            if kind != "M" or not name.endswith(".go"):
                return False
            stripped = []
            for commit in (old_commit, new_commit):
                result = subprocess.run([str(tool)], input=git_show(c8s_repo, commit, name),
                                        capture_output=True, check=False)
                if result.returncode:
                    return False
                stripped.append(result.stdout)
            if stripped[0] != stripped[1]:
                return False
    return True


def share_protocol_manifest(c8s_repo: Path, old_commit: str, new_commit: str, tag: str,
                            diff_out: Path | None = None) -> None:
    """Share the manifest of the old commit with the new one.

    A change only in Go comments keeps the protocol, so it shares the
    manifest. With diff_out, another change does not stop the bump: its diff
    goes to diff_out, and the manifest notes that the pull request shows it
    for review.
    """
    manifests = {path: json.loads(path.read_text(encoding="utf-8")) for path in sorted(PROTOCOLS.glob("*.json"))}
    if any(new_commit == manifest["commit"] or new_commit in manifest.get("sharedWithCommits", [])
           for manifest in manifests.values()):
        return
    for path, manifest in manifests.items():
        shared = manifest.get("sharedWithCommits", [])
        if old_commit != manifest["commit"] and old_commit not in shared:
            continue
        captured = list(manifest["capturedFrom"].values())
        missing = sorted(set(captured) - files_at(c8s_repo, new_commit, captured))
        if missing:
            raise BumpError("capture a new protocol manifest from the new source paths; missing: " + ", ".join(missing))
        sources = captured + list(PROTOCOL_TREES)
        changed = git(c8s_repo, "diff", "--name-only", old_commit, new_commit, "--", *sources)
        comments_only = bool(changed) and only_comments_changed(c8s_repo, old_commit, new_commit, sources)
        if changed and not comments_only and diff_out is None:
            raise BumpError("the attestation protocol source files changed: " + ", ".join(changed.splitlines())
                            + ". Capture a new protocol manifest by hand.")
        manifest["sharedWithCommits"] = shared + [new_commit]
        if comments_only:
            manifest["capturedFromNote"] += (
                f" c8s {tag} commit {new_commit} differs from commit {old_commit} in "
                + ", ".join(sources) + " only in Go comments (tools/go-strip-comments), and therefore shares"
                " this manifest."
            )
        elif changed:
            diff_out.write_text(git(c8s_repo, "diff", old_commit, new_commit, "--", *sources) + "\n",
                                encoding="utf-8")
            manifest["capturedFromNote"] += (
                f" c8s {tag} commit {new_commit} differs from commit {old_commit} in "
                + ", ".join(changed.splitlines()) + ". It shares this manifest only after a person reviews"
                " that diff in the pull request that adds it and merges it."
            )
        else:
            manifest["capturedFromNote"] += (
                f" c8s {tag} commit {new_commit} is byte-identical to commit {old_commit} in "
                + ", ".join(sources) + ", and therefore shares this manifest."
            )
        write_json(path, manifest)
        return
    raise BumpError(f"no attestation protocol manifest covers the old commit {old_commit}")


def confos_ref(c8s_repo: Path, commit: str) -> str:
    pins = json.loads(git_show(c8s_repo, commit, BUILD_PINS))
    return pins["builds"]["node-image"]["confos_ref"]


def driver_inputs(c8s_repo: Path, commit: str, confos_repo: Path | None) -> str:
    """Return the SHA-256 of the confidential-os-builder script that pins the driver."""
    if confos_repo is None:
        raise BumpError("the node image confidential-os-builder ref changed; pass --confos-repo")
    return sha256_bytes(git_show(confos_repo, confos_ref(c8s_repo, commit), GPU_FETCH))


def extend_cdi_record(c8s_repo: Path, confos_repo: Path | None, old: dict[str, Any], new: dict[str, Any]) -> None:
    """Let each CDI record hold for the new node image when its driver inputs did not change."""
    old_image = f"{old['nodeImage']['reference']}@{old['nodeImage']['digest']}"
    new_image = f"{new['nodeImage']['reference']}@{new['nodeImage']['digest']}"
    same_ref = confos_ref(c8s_repo, old["sourceCommit"]) == confos_ref(c8s_repo, new["sourceCommit"])
    for path in sorted(CDI_DIR.glob("*.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        if old_image not in record.get("nodeImages", []) or new_image in record["nodeImages"]:
            continue
        if not same_ref:
            pinned = record.get("driverInputs", {}).get("confosFetchGpuSha256")
            if driver_inputs(c8s_repo, new["sourceCommit"], confos_repo) != pinned:
                raise BumpError(f"the pinned NVIDIA driver inputs changed. Derive {path.name} again.")
        record["nodeImages"].append(new_image)
        write_json(path, record)


# ---------------------------------------------------------------------------
# Generation and checks
# ---------------------------------------------------------------------------


def sync_setting(sync: str, name: str) -> str:
    match = re.search(rf'^{name}="(v[0-9]+\.[0-9]+\.[0-9]+)"$', sync, re.MULTILINE)
    if match is None:
        raise BumpError(f"{WORKER_SYNC} pins no {name}")
    return match.group(1)


def render_node_image(binary: Path, c8s_repo: Path, new: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], bytes]:
    """Render the seed and the component set the release serves, before the bump writes anything.

    Both are the render of the pinned CLI with the inputs of the worker image
    build: its kubelet version, its Helm version, the operator, mesh and
    volumed images. Return the record inputs, the rendered seed and the
    bytes of the component set file.
    """
    sync = git_show(c8s_repo, new["sourceCommit"], WORKER_SYNC).decode()
    inputs = {"sourceCommit": new["sourceCommit"], "coreImages": new["coreImages"], "hardwarePlatform": SEED_PLATFORM,
              "kubeVersion": sync_setting(sync, "KUBERNETES_VERSION"), "helmVersion": sync_setting(sync, "HELM_VERSION")}
    generator = runpy.run_path(str(ROOT / "scripts/generate-release-allowlist.py"))
    try:
        return (inputs, *generator["render_node_image"](binary, inputs))
    except generator["GenerationError"] as error:
        raise BumpError(str(error)) from error


def require_signed_component_set(tag: str, commit: str, component_set_file: bytes) -> None:
    """Require the rendered component set file to be the one the C8s release statement signs for the commit."""
    with tempfile.TemporaryDirectory(prefix="bump-c8s-statement-") as directory:
        try:
            signed = c8s_release.signed_statement(tag, Path(directory), subprocess.run,
                                                  cosign=shutil.which("cosign"), allow_beta="-beta." in tag)
            expected = c8s_release.signed_component_set_sha256(signed, SEED_PLATFORM)
        except c8s_release.ReleaseError as error:
            raise BumpError(str(error)) from error
    if signed["commit"] != commit:
        raise BumpError(f"the signed c8s {tag} statement names commit {signed['commit']}, not {commit}")
    if hashlib.sha256(component_set_file).hexdigest() != expected:
        raise BumpError(f"the rendered component set is not the file the signed c8s {tag} statement names")


def record_node_image_render(inputs: dict[str, Any], seed: dict[str, Any], component_set_file: bytes,
                     old: dict[str, Any]) -> None:
    """Record the seed in release/inputs/c8s-seeds/<source commit>.json and the component set file in
    release/inputs/c8s-component-sets/<source commit>.json, and delete the records of the old pin."""
    seeds, component_sets = ROOT / "release/inputs/c8s-seeds", ROOT / "release/inputs/c8s-component-sets"
    generator = runpy.run_path(str(ROOT / "scripts/generate-release-allowlist.py"))
    write_json(seeds / (inputs["sourceCommit"] + ".json"),
               {**inputs, "allowlist": json.loads(generator["canonicalize"](seed, None))})
    component_sets.mkdir(parents=True, exist_ok=True)
    (component_sets / (inputs["sourceCommit"] + ".json")).write_bytes(component_set_file)
    if old["sourceCommit"] == inputs["sourceCommit"]:
        return
    for records in (seeds, component_sets):
        stale = records / (old["sourceCommit"] + ".json")
        if stale.exists():
            run(["git", "-C", str(ROOT), "rm", "-q", str(stale)])


def regenerate() -> None:
    run([sys.executable, "scripts/fetch-node-manifest.py"], cwd=ROOT)
    run([sys.executable, "scripts/generate-release-allowlist.py", "--refresh-image-config"], cwd=ROOT)


def c8s_cli(binary: Path | None, c8s_repo: Path, commit: str, tag: str, directory: Path,
            source_build: bool = False) -> Path:
    """The c8s CLI of the commit: --c8s; else the binary of the signed release
    statement when the release has one; else (or with --c8s-source-build) a
    build of the checkout into directory."""
    if binary is None and not source_build:
        try:
            _entry, binary = c8s_release.signed_cli(tag, commit, directory, allow_beta="-beta." in tag, download=True)
        except c8s_release.ReleaseError as error:
            print(f"bump-c8s: no signed c8s CLI ({error}); building it from the checkout", file=sys.stderr)
            binary = None
    if binary is None:
        binary = directory / "c8s"
        run(["go", "build", "-o", str(binary), "./cmd/c8s"], cwd=c8s_repo, env=go_env())
    generator = runpy.run_path(str(ROOT / "scripts/generate-release-allowlist.py"))
    try:
        generator["verify_c8s_binary"](binary, commit, tag)
    except generator["GenerationError"] as error:
        raise BumpError(str(error)) from error
    return binary


def regenerate_fixture(binary: Path) -> None:
    """Generate the allowlist test fixture with the c8s CLI of the tag."""
    tests = runpy.run_path(str(RELEASE_TESTS))
    try:
        data = tests["staging_allowlist"](binary)
    except (tests["MAN"].ManifestError, tests["REN"].ManifestError) as error:
        raise BumpError(f"cannot generate the allowlist fixture: {error}") from error
    tests["STAGING_ALLOWLIST"].write_bytes(data)


def check(c8s_repo: Path, commit: str) -> None:
    run([sys.executable, "scripts/verify-c8s-admission-source.py", "--repository", str(c8s_repo),
         "--commit", commit], cwd=ROOT)
    run([sys.executable, "-m", "unittest", "discover", "-s", "tests/release-v1", "-p", "test_*.py"], cwd=ROOT)


def restore_tree() -> None:
    """Undo a partial bump. The bump starts from a clean tree, so HEAD holds its state."""
    run(["git", "-C", str(ROOT), "checkout", "-q", "HEAD", "--", "."])
    run(["git", "-C", str(ROOT), "clean", "-fdq"])


def write_bump(args: argparse.Namespace, c8s_repo: Path, commit: str,
               old: dict[str, Any], new: dict[str, Any]) -> None:
    """Check the CLI and render the seed, then write every tracked input, or none."""
    with tempfile.TemporaryDirectory(prefix="bump-c8s-") as directory:
        binary = c8s_cli(args.c8s.resolve() if args.c8s else None, c8s_repo, commit, args.tag, Path(directory),
                        getattr(args, "c8s_source_build", False))
        seed_inputs, seed, component_set_file = render_node_image(binary, c8s_repo, new)
        require_signed_component_set(args.tag, commit, component_set_file)
        try:
            pin_spec(new)
            bump_module(old["release"], args.tag)
            add_source_lock(c8s_repo, old, new)
            share_protocol_manifest(c8s_repo, old["sourceCommit"], commit, args.tag,
                                    args.protocol_diff_out.resolve() if args.protocol_review else None)
            extend_cdi_record(c8s_repo, args.confos_repo.resolve() if args.confos_repo else None, old, new)
            record_node_image_render(seed_inputs, seed, component_set_file, old)
            regenerate()
            regenerate_fixture(binary)
        except BaseException:
            restore_tree()
            raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--allow-beta", action="store_true", help="permit a signed c8s beta")
    parser.add_argument("--tag", required=True, help="the c8s release tag, for example v0.33.8")
    parser.add_argument("--c8s-repo", required=True, type=Path, help="a clean c8s checkout at the tag")
    parser.add_argument("--c8s", type=Path,
                        help="the c8s CLI of the tag (default: the binary of the signed release statement, "
                             "else go build ./cmd/c8s in --c8s-repo)")
    parser.add_argument("--c8s-source-build", action="store_true",
                        help="build the c8s CLI from --c8s-repo instead of downloading the signed release binary")
    parser.add_argument("--confos-repo", type=Path, help="a confidential-os-builder checkout")
    parser.add_argument("--protocol-review", action="store_true",
                        help="share the protocol manifest also when its source files changed, for review")
    parser.add_argument("--protocol-diff-out", type=Path,
                        help="with --protocol-review, the file for the diff of changed protocol source files")
    args = parser.parse_args()
    try:
        if not TAG.fullmatch(args.tag) or TAG.fullmatch(args.tag).group(5):
            raise BumpError("--tag must be vX.Y.Z or vX.Y.Z-beta.N")
        if "-beta." in args.tag and not args.allow_beta:
            raise BumpError("a beta requires --allow-beta")
        if args.protocol_review != (args.protocol_diff_out is not None):
            raise BumpError("--protocol-review and --protocol-diff-out go together")
        verified = c8s_release.verify_c8s_tag(args.tag, allow_beta=True) if "-beta." in args.tag else None
        c8s_repo = args.c8s_repo.resolve()
        ref = args.tag
        commit = git(c8s_repo, "rev-parse", f"{ref}^{{commit}}")
        if verified is not None and verified["commit"] != commit:
            raise BumpError("the verified release commit differs from the local tag")
        if git(c8s_repo, "rev-parse", "HEAD") != commit or git(c8s_repo, "status", "--porcelain"):
            raise BumpError(f"--c8s-repo must be a clean checkout at {ref}")
        if git(ROOT, "status", "--porcelain"):
            raise BumpError("the repository must be clean")
        old = release_spec.read_spec()["c8s"]
        if old["release"] == args.tag:
            raise BumpError(f"release/spec.yaml already pins {args.tag}")
        new = new_c8s(args.tag, commit, old, c8s_repo)

        write_bump(args, c8s_repo, commit, old, new)
        check(c8s_repo, commit)
    except (BumpError, c8s_release.ReleaseError, release_spec.SpecError, NODE["FetchError"]) as error:
        print(f"bump-c8s: {error}", file=sys.stderr)
        return 1
    print(json.dumps({"tag": args.tag, "c8s": new}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
