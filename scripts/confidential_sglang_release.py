#!/usr/bin/env python3
"""Pin the images that confidential-dot-ai/confidential-sglang publishes.

confidential-sglang builds an SGLang engine image, a router image and, in
newer records, a CPU engine image, engine-cpu. Its
image workflow builds each image twice on clean runners, requires equal
digests, pushes the image, and publishes a release record: the JSON asset
`images-<12hex>.json` of the GitHub release `images-<12hex>`, where <12hex> is the
first 12 hex digits of the source commit. docs/confidential-sglang-images.md
describes the record.

This repository does not build these images, so a framework release has no
Release-images build proof for them. It carries the confidential-sglang
record instead, as it carries the C8s release for the C8s images:

- release/spec.yaml `confidentialSglang.record` names the record, for
  example `images-0123456789ab`. That one line is the pin.
- release/inputs/confidential-sglang/<record>.json holds the record bytes.
  `pin` downloads them and writes the file and the line.
- <record>.sigstore.json beside it is the keyless signature of the record by
  confidential-sglang's images workflow on main. `pin` and the release build
  verify it with cosign. UNSIGNED_RECORDS lists the only records without one.
- The release build (scripts/build-release-manifest.py) reads the file,
  checks it, adds its images to the release images by chart image key,
  and binds the record and its SHA-256 in the signed manifest.

The engine image bakes confidential-sglang's DeepSeek-V4.1 launch plans
(layouts) at /opt/sglang/layouts/<name>.json (confidential/layouts/README.md
there). A pair recipe names one (recipes/README.md). `pin` also copies every
layout of the pinned engine image to
release/inputs/confidential-sglang/layouts/<record>/<name>.json: it reads the
image's small top layers by digest and merges their layouts as the image's
filesystem does, so it needs crane, not the whole image. The release build checks each layout (its
schema, its name, and its revision equal to the record's source commit) and
binds its SHA-256 in the signed manifest (confidentialSglang.layouts).
`check-image` compares the committed layouts with the image again.

The spec ships with a placeholder record, `images-000000000000`. The release
build refuses to build a release while the placeholder is the pin.

    python3 scripts/confidential_sglang_release.py pin images-0123456789ab
    python3 scripts/confidential_sglang_release.py pin --secondary images-abcdef012345
    python3 scripts/confidential_sglang_release.py check
    python3 scripts/confidential_sglang_release.py check-image
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
import c8s_release

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "release/spec.yaml"
INPUTS = ROOT / "release/inputs/confidential-sglang"
REPOSITORY = "confidential-dot-ai/confidential-sglang"
RECORD_SCHEMA = "confidential.ai/confidential-sglang-images/v1"
# The record asset of release images-<12hex> is images-<12hex>.json.
RECORD = re.compile(r"images-[0-9a-f]{12}")
# The record name in release/spec.yaml until confidential-sglang publishes
# its first record. The release build refuses it.
PLACEHOLDER = "images-000000000000"
IMAGE_PREFIX = "ghcr.io/confidential-dot-ai/confidential-sglang/"
# Each record component and its chart image key (values.yaml `images`).
# engine-cpu is optional for backward compatibility with older records that carry engine and router only.
CHART_KEYS = {
    "engine": "confidentialSglangEngine",
    "engine-cpu": "confidentialSglangEngineCpu",
    "router": "confidentialSglangRouter",
}
SECONDARY_ENGINE_KEY = "confidentialSglangEngineSecondary"
REQUIRED_COMPONENTS = ("engine", "router")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
MAX_RECORD_BYTES = 65536
# The only workflow that signs a record. images.yml publishes only from main.
RECORD_SIGNER = f"https://github.com/{REPOSITORY}/.github/workflows/images.yml@refs/heads/main"
# The records that were pinned before images.yml signed them, with the SHA-256 of the committed
# file. Add no record here: a new pin needs a bundle.
UNSIGNED_RECORDS = {
    "images-945d1e37d3ae": "sha256:914a29d99d921d3e5a74069d829bab45fc5a958b29cd529250db7eec20d5836c",
    "images-2f18f91b70fd": "sha256:b956fd42a3133876b068269d492d30c051fa58b253e211aad0469db69b0c61dc",
}
# The baked launch plans of the engine image (confidential-sglang confidential/layouts).
LAYOUT_SCHEMA = "confidential-sglang/dsv41-layout/v1"
LAYOUT_DIRECTORY = "opt/sglang/layouts"
LAYOUT_NAME = re.compile(r"[a-z0-9][a-z0-9.-]{0,62}")
MAX_LAYOUT_BYTES = 1 << 20
# The pin reads the engine image's layers from the top; the layouts layer is
# among the last few small ones. A larger layer is not read.
MAX_LAYER_BYTES = 64 << 20


class RecordError(ValueError):
    """The confidential-sglang pin or record is invalid."""


def sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RecordError(message)


def validate_name(name: Any) -> str:
    require(isinstance(name, str) and RECORD.fullmatch(name) is not None,
            f"confidentialSglang.record must be images-<12 hex>, not {name!r}")
    return name


# The only run that may publish a record: confidential-sglang's own images workflow on main. (The
# first record, images-d0169679925d, came from confidential-sglang-ci, now archived, which called
# that workflow while Actions were off in confidential-sglang. It is no longer accepted.)
RECORD_KEYS = {"schema", "repository", "sourceCommit", "run", "images"}
OPTIONAL_RECORD_KEYS = {"sourceDateEpoch"}


def validate_record(record: Any, name: str) -> dict[str, Any]:
    """Check one record (confidential-sglang `confidential/ci/release_record.py`, schema v1) and that it
    is the record `name` names. Return it normalized: images by component with image, digest and
    buildDigests, and the run ID as runId."""
    require(isinstance(record, dict) and RECORD_KEYS <= set(record) <= RECORD_KEYS | OPTIONAL_RECORD_KEYS,
            f"the record holds exactly {sorted(RECORD_KEYS)} (and optionally {sorted(OPTIONAL_RECORD_KEYS)})")
    require(record["schema"] == RECORD_SCHEMA, f"the record schema is not {RECORD_SCHEMA}")
    require(record["repository"] == f"https://github.com/{REPOSITORY}",
            f"the record repository is not https://github.com/{REPOSITORY}")
    commit = record["sourceCommit"]
    require(isinstance(commit, str) and COMMIT.fullmatch(commit) is not None, "record sourceCommit is not a full commit")
    require(name == f"images-{commit[:12]}", f"the record {name} names source commit {commit}")
    if "sourceDateEpoch" in record:
        require(type(record["sourceDateEpoch"]) is int and record["sourceDateEpoch"] > 0,
                "record sourceDateEpoch is not a positive integer")
    run = record["run"]
    require(isinstance(run, dict) and set(run) == {"repository", "id", "attempt", "url", "workflow"},
            "record run holds exactly repository, id, attempt, url and workflow")
    run_id = run.get("id")
    require(isinstance(run_id, int) and not isinstance(run_id, bool) and run_id > 0, "record run.id is not a run ID")
    repository = run["repository"]
    require(repository == REPOSITORY, f"record run.repository is not {REPOSITORY}")
    attempt = run["attempt"]
    require(type(attempt) is int and attempt > 0, "record run.attempt is not a positive integer")
    require(run["url"] == f"https://github.com/{repository}/actions/runs/{run_id}/attempts/{attempt}",
            "record run.url does not name its repository, run ID and attempt")
    # The upstream engine repository publishes its records only from main.
    require(run["workflow"] == f"{repository}/.github/workflows/images.yml@refs/heads/main",
            "record run.workflow is not its repository's images workflow on main")
    images = record["images"]
    names = [entry.get("name") for entry in images] if isinstance(images, list) and all(isinstance(entry, dict) for entry in images) else []
    require(isinstance(images, list) and all(isinstance(entry, dict) for entry in images)
            and all(isinstance(n, str) for n in names)
            and names == sorted(names) and len(set(names)) == len(names)
            and set(REQUIRED_COMPONENTS) <= set(names) <= set(CHART_KEYS),
            f"record images must include {list(REQUIRED_COMPONENTS)} and only components from {sorted(CHART_KEYS)}, sorted")
    normalized: dict[str, dict[str, Any]] = {}
    for entry in images:
        require(set(entry) == {"name", "image", "digest", "builds", "reference", "tag"},
                "record image holds exactly name, image, digest, builds, reference and tag")
        component = entry["name"]
        image, digest, builds = entry.get("image"), entry.get("digest"), entry.get("builds")
        require(image == IMAGE_PREFIX + component,
                f"record image {component} is not the untagged {IMAGE_PREFIX + component} image")
        require(isinstance(digest, str) and DIGEST.fullmatch(digest) is not None,
                f"record image {component} digest is not a SHA-256 digest")
        # Two clean builds with equal digests: the reproducibility evidence that replaces this
        # repository's own build proof.
        require(isinstance(builds, list) and len(builds) == 2 and all(build == digest for build in builds),
                f"record image {component} needs two build digests equal to its digest")
        require(entry["reference"] == f"{image}@{digest}", f"record image {component} reference is not image@digest")
        require(entry["tag"] == f"sha-{commit}", f"record image {component} tag is not sha-<sourceCommit>")
        normalized[component] = {"image": image, "digest": digest, "buildDigests": list(builds)}
    return {"schema": record["schema"], "repository": REPOSITORY, "sourceCommit": commit, "runId": run_id,
            "images": normalized}


def read_record(name: str, inputs: Path = INPUTS) -> tuple[bytes, dict[str, Any]]:
    """Return the bytes and the checked record of `name` from release/inputs/confidential-sglang/."""
    validate_name(name)
    require(name != PLACEHOLDER,
            f"release/spec.yaml confidentialSglang.record is the placeholder {PLACEHOLDER}: "
            "pin a published record with scripts/confidential_sglang_release.py pin images-<12hex>")
    path = inputs / f"{name}.json"
    try:
        data = path.read_bytes()
        require(len(data) <= MAX_RECORD_BYTES, "the record is too large")
        record = json.loads(data)
    except (OSError, json.JSONDecodeError) as error:
        raise RecordError(f"cannot read the record {path}: {error}") from error
    return data, validate_record(record, name)


def verify_record(name: str, data: bytes, directory: Path,
                  run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
                  cosign: str | None = None) -> None:
    """Require the signature bundle of the record `name` in `directory` to sign its bytes `data`,
    or the record to be one of UNSIGNED_RECORDS."""
    if UNSIGNED_RECORDS.get(name) == sha256(data):
        return
    record, bundle = directory / f"{name}.json", directory / f"{name}.sigstore.json"
    require(bundle.is_file(), f"the record {name} has no signature bundle {bundle.name}")
    try:
        c8s_release.verify_blob(record, bundle, RECORD_SIGNER, f"the record {name}", run, cosign)
    except c8s_release.ReleaseError as error:
        raise RecordError(str(error)) from error


def verify_pins(spec_section: dict[str, Any], inputs: Path = INPUTS) -> None:
    """Verify the committed bundle of each pinned record."""
    for key in ("record", "secondaryRecord"):
        if key in spec_section:
            data, _record = read_record(spec_section[key], inputs)
            verify_record(spec_section[key], data, inputs)


def layouts_directory(name: str, inputs: Path = INPUTS) -> Path:
    """release/inputs/confidential-sglang/layouts/<record>: the layouts of the record's engine image."""
    return inputs / "layouts" / validate_name(name)


def validate_layout(data: bytes, layout: str, source_commit: str) -> dict[str, Any]:
    """Check one layout file of the engine image: its schema, its name and its source revision."""
    require(len(data) <= MAX_LAYOUT_BYTES, f"layout {layout} is too large")
    require(LAYOUT_NAME.fullmatch(layout) is not None, f"layout name {layout!r} is invalid")
    try:
        value = json.loads(data)
    except json.JSONDecodeError as error:
        raise RecordError(f"layout {layout} is not JSON: {error}") from error
    require(isinstance(value, dict) and value.get("schema") == LAYOUT_SCHEMA,
            f"layout {layout} schema is not {LAYOUT_SCHEMA}")
    require(value.get("layout") == layout, f"layout {layout} names layout {value.get('layout')!r}")
    require(value.get("revision") == source_commit and isinstance(value.get("plan"), dict)
            and value["plan"].get("revision") == source_commit,
            f"layout {layout} was built from {value.get('revision')!r}, not the record's source commit {source_commit}")
    return value


def read_layouts(name: str, source_commit: str, inputs: Path = INPUTS) -> dict[str, bytes]:
    """The committed layouts of record `name`, by layout name, each checked. None committed: {}."""
    directory = layouts_directory(name, inputs)
    if not directory.is_dir():
        return {}
    layouts: dict[str, bytes] = {}
    for path in sorted(directory.iterdir()):
        require(path.is_file() and path.suffix == ".json", f"{path} is not a layout file")
        data = path.read_bytes()
        validate_layout(data, path.stem, source_commit)
        layouts[path.stem] = data
    return layouts


def read_layout(name: str, layout: str, inputs: Path | None = None) -> dict[str, Any]:
    """The checked layout `layout` of record `name` (from release/inputs), with its SHA-256 as `_sha256`."""
    inputs = INPUTS if inputs is None else inputs
    _, record = read_record(name, inputs)
    layouts = read_layouts(name, record["sourceCommit"], inputs)
    require(layout in layouts, f"the engine image of {name} has no layout {layout} "
            f"(release/inputs/confidential-sglang/layouts/{name} holds {sorted(layouts)}); "
            f"pin the record again with scripts/confidential_sglang_release.py pin {name}")
    return {**json.loads(layouts[layout]), "_sha256": sha256(layouts[layout])}


def release_pin(spec_section: Any, inputs: Path = INPUTS) -> dict[str, Any]:
    """The manifest block of the pin: the record, optional secondaryRecord, each image by digest, and each layout."""
    require(
        isinstance(spec_section, dict)
        and "record" in spec_section
        and set(spec_section) <= {"record", "secondaryRecord"},
        "confidentialSglang holds record and optional secondaryRecord",
    )
    require("secondaryRecord" not in spec_section or spec_section["secondaryRecord"] != spec_section["record"],
            "the secondary record must differ from the primary record")
    data, record = read_record(spec_section["record"], inputs)
    layouts = read_layouts(spec_section["record"], record["sourceCommit"], inputs)
    pin: dict[str, Any] = {
        "repository": REPOSITORY,
        "record": spec_section["record"],
        "recordAsset": f"{spec_section['record']}.json",
        "recordSha256": sha256(data),
        "sourceCommit": record["sourceCommit"],
        "runId": record["runId"],
        "images": {component: {"reference": f"{entry['image']}@{entry['digest']}",
                               "buildDigests": list(entry["buildDigests"])}
                   for component, entry in sorted(record["images"].items())},
        **({"layouts": {layout: sha256(content) for layout, content in sorted(layouts.items())}} if layouts else {}),
    }
    if "secondaryRecord" in spec_section:
        sec_name = spec_section["secondaryRecord"]
        sec_data, sec_record = read_record(sec_name, inputs)
        sec_layouts = read_layouts(sec_name, sec_record["sourceCommit"], inputs)
        sec_engine = sec_record["images"]["engine"]
        pin["secondaryRecord"] = sec_name
        pin["secondaryRecordSha256"] = sha256(sec_data)
        pin["secondaryEngine"] = {
            "reference": f"{sec_engine['image']}@{sec_engine['digest']}",
            "buildDigests": list(sec_engine["buildDigests"]),
        }
        if sec_layouts:
            pin["secondaryLayouts"] = {
                layout: sha256(content) for layout, content in sorted(sec_layouts.items())
            }
    return pin


def chart_images(pin: dict[str, Any]) -> dict[str, str]:
    """The pinned images by chart image key."""
    out = {CHART_KEYS[component]: entry["reference"] for component, entry in pin["images"].items()}
    if "secondaryEngine" in pin:
        out[SECONDARY_ENGINE_KEY] = pin["secondaryEngine"]["reference"]
    return out


def download(name: str, directory: Path,
             run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run) -> bytes:
    """Download the record asset of release `name`, and its signature bundle when it has one, with gh."""
    asset = f"{validate_name(name)}.json"
    result = run(["gh", "release", "download", name, "--repo", REPOSITORY, "--pattern", asset,
                  "--pattern", f"{name}.sigstore.json", "--dir", str(directory), "--clobber"], text=True, capture_output=True, check=False)
    require(result.returncode == 0, f"cannot download {asset} of {REPOSITORY} {name}: {result.stderr.strip()}")
    data = (directory / asset).read_bytes()
    require(len(data) <= MAX_RECORD_BYTES, "the record is too large")
    return data


def image_layouts(reference: str,
                  run: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run) -> dict[str, bytes]:
    """Every /opt/sglang/layouts/*.json of the engine image `reference` (repository@sha256:...).

    Reads the layers by digest with crane, from the top layer down, and merges
    the layouts of every layer as the image's filesystem does: an upper layer's
    file wins, and a lower layer's other files stay. It stops at the first layer
    larger than MAX_LAYER_BYTES (the engine's library layers), so it never reads
    the whole image; a layout below such a layer is not seen. The engine
    contract workflow lists /opt/sglang/layouts in the pulled image and catches
    that. A whiteout of the directory or of a layout is an error, and so is no
    layout above the first large layer. zstd and gzip layers.
    """
    require(re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", reference) is not None,
            f"the engine image {reference} is not pinned by digest")
    repository = reference.split("@", 1)[0]

    def crane(*arguments: str) -> bytes:
        result = run(["crane", *arguments], capture_output=True, check=False)
        require(result.returncode == 0, f"crane {arguments[0]} {arguments[1]} failed: "
                f"{result.stderr.decode(errors='replace').strip()}")
        return result.stdout

    manifest = json.loads(crane("manifest", reference))
    require(isinstance(manifest.get("layers"), list), f"{reference} is not an image manifest")
    prefix = LAYOUT_DIRECTORY + "/"
    found: dict[str, bytes] = {}
    for layer in reversed(manifest["layers"]):
        if int(layer.get("size", 0)) > MAX_LAYER_BYTES:
            break
        blob = crane("blob", f"{repository}@{layer['digest']}")
        media = layer.get("mediaType", "")
        if media.endswith("+zstd") or media.endswith(".zstd"):
            result = run(["zstd", "-dcq"], input=blob, capture_output=True, check=False)
            require(result.returncode == 0, f"cannot decompress layer {layer['digest']}")
            blob = result.stdout
        with tempfile.TemporaryFile() as handle:
            handle.write(blob)
            handle.seek(0)
            with tarfile.open(fileobj=handle, mode="r:*") as archive:
                for member in archive.getmembers():
                    path = member.name.removeprefix("./")
                    parent, _, base = path.rpartition("/")
                    if base.startswith(".wh."):
                        # A whiteout removes parent/<name>; an opaque one, everything below parent.
                        removed = parent if base == ".wh..wh..opq" else f"{parent}/{base[4:]}".lstrip("/")
                        if (removed + "/").startswith(prefix) or prefix.startswith(removed + "/"):
                            raise RecordError(f"{reference}: layer {layer['digest']} removes {removed}")
                    if path.startswith(prefix) and "/" not in path[len(prefix):] and path.endswith(".json"):
                        require(member.isfile(), f"{reference}: {path} is not a regular file")
                        name = path[len(prefix):-len(".json")]
                        if name not in found:
                            extracted = archive.extractfile(member)
                            found[name] = extracted.read() if extracted else b""
    require(bool(found), f"{reference} has no {prefix} above its first layer of more than {MAX_LAYER_BYTES} bytes")
    return found


def write_layouts(name: str, layouts: dict[str, bytes], source_commit: str, inputs: Path = INPUTS) -> None:
    """Replace the committed layouts of record `name` with `layouts`, each checked first."""
    for layout, data in layouts.items():
        validate_layout(data, layout, source_commit)
    directory = layouts_directory(name, inputs)
    if directory.is_dir():
        for path in directory.iterdir():
            path.unlink()
    directory.mkdir(parents=True, exist_ok=True)
    for layout, data in sorted(layouts.items()):
        (directory / f"{layout}.json").write_bytes(data)


def check_image(name: str, inputs: Path = INPUTS,
                extract: Callable[[str], dict[str, bytes]] = image_layouts) -> None:
    """Require the committed layouts of record `name` to be exactly the layouts of its engine image."""
    _, record = read_record(name, inputs)
    engine = record["images"]["engine"]
    committed = read_layouts(name, record["sourceCommit"], inputs)
    baked = extract(f"{engine['image']}@{engine['digest']}")
    require(committed == baked, f"the committed layouts of {name} ({sorted(committed)}) differ from the layouts "
            f"of its engine image ({sorted(baked)}); pin the record again")


SPEC_LINE = re.compile(r"^(  record: )(images-[0-9a-f]{12})([ \t]*(?:#.*)?)$", re.MULTILINE)
SECONDARY_LINE = re.compile(r"^(  secondaryRecord: )(images-[0-9a-f]{12})([ \t]*(?:#.*)?)$", re.MULTILINE)


def pin(name: str, spec: Path = SPEC, inputs: Path = INPUTS,
        fetch: Callable[[str, Path], bytes] = download,
        extract: Callable[[str], dict[str, bytes]] = image_layouts, *, secondary: bool = False) -> None:
    """Download a verified record, its signature bundle and layouts. Change only the selected spec key."""
    import yaml

    validate_name(name)
    require(name != PLACEHOLDER, "the placeholder is not a published record")
    text = spec.read_text(encoding="utf-8")
    expected = yaml.safe_load(text)
    section = expected["confidentialSglang"]
    require(len(SPEC_LINE.findall(text)) == 1, f"{spec} must set confidentialSglang.record on one line")
    key = "secondaryRecord" if secondary else "record"
    other = "record" if secondary else "secondaryRecord"
    require(name != section.get(other), "the secondary record must differ from the primary record")
    if secondary and key not in section:
        updated = SPEC_LINE.sub(lambda m: f"{m[0]}\n  secondaryRecord: {name}", text)
    else:
        line = SECONDARY_LINE if secondary else SPEC_LINE
        require(len(line.findall(text)) == 1, f"{spec} must set confidentialSglang.{key} on one line")
        updated = line.sub(lambda m: f"{m[1]}{name}{m[3]}", text)
    expected["confidentialSglang"][key] = name
    require(yaml.safe_load(updated) == expected, f"cannot update only confidentialSglang.{key}")
    with tempfile.TemporaryDirectory(prefix="confidential-sglang-record-") as directory:
        data = fetch(name, Path(directory))
        try:
            record = validate_record(json.loads(data), name)
        except json.JSONDecodeError as error:
            raise RecordError(f"the record is not JSON: {error}") from error
        verify_record(name, data, Path(directory))
        bundle = Path(directory) / f"{name}.sigstore.json"
        signature = bundle.read_bytes() if bundle.is_file() else None
    engine = record["images"]["engine"]
    layouts = extract(f"{engine['image']}@{engine['digest']}")
    inputs.mkdir(parents=True, exist_ok=True)
    write_layouts(name, layouts, record["sourceCommit"], inputs)
    (inputs / f"{name}.json").write_bytes(data)
    if signature is not None:
        (inputs / f"{name}.sigstore.json").write_bytes(signature)
    spec.write_text(updated, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    pin_command = commands.add_parser("pin", help="download a record and pin it in release/spec.yaml")
    pin_command.add_argument("--secondary", action="store_true", help="set only the additional GPU engine record")
    pin_command.add_argument("record", help="the record release name, images-<12hex>")
    commands.add_parser("check", help="check the pinned records and their signatures")
    commands.add_parser("check-image", help="check the committed layouts against the pinned engine image")
    args = parser.parse_args()
    try:
        import yaml

        if args.command == "pin":
            pin(args.record, secondary=args.secondary)
        section = yaml.safe_load(SPEC.read_text(encoding="utf-8")).get("confidentialSglang")
        if args.command == "check":
            verify_pins(section)
        if args.command == "check-image":
            check_image(validate_name(section["record"]))
            if "secondaryRecord" in section:
                check_image(validate_name(section["secondaryRecord"]))
        print(json.dumps(release_pin(section), indent=2, sort_keys=True))
    except (RecordError, OSError, KeyError, TypeError, yaml.YAMLError) as error:
        print(f"confidential_sglang_release: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
