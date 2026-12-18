#!/usr/bin/env python3
"""Check an upstream image against its lock in upstream/NAME/source.lock.

scripts/reproduce-image.sh verify-upstream runs this with `python3 -I` from
your checkout. It never runs code from the image or from a fetched commit.
See docs/verify-images.md.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import stat
import sys
import tarfile
from pathlib import Path, PurePosixPath

SCHEMA = "confidential-inference.upstream-image-lock/v1"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
IMAGE = re.compile(r"[a-z0-9.-]+(?::[0-9]+)?(?:/[a-z0-9._-]+)+")
ABSOLUTE = re.compile(r"(?:/[A-Za-z0-9._-]+)+")
RELATIVE = re.compile(r"[^\x00-\x1f\x7f/]+(?:/[^\x00-\x1f\x7f/]+)*")
REPOSITORY = re.compile(r"https://[A-Za-z0-9.-]+(?:/[A-Za-z0-9._-]+)+")
ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")
# Printable ASCII: a docker --env-file line holds one variable.
ENV_VALUE = re.compile(r"[ -~]*")
# The container's own mounts and variables; a lock must not move them.
RESERVED_DIRECTORIES = ("/go", "/home/build", "/out", "/recipe", "/tmp")
RESERVED_ENV = {"HOME", "PATH", "TMPDIR", "GOPATH", "GOMODCACHE", "GOCACHE"}
CONFIG_KEYS = {"Entrypoint", "Cmd", "Env", "User", "WorkingDir"}
INDEX_TYPES = {"application/vnd.oci.image.index.v1+json",
               "application/vnd.docker.distribution.manifest.list.v2+json"}
MANIFEST_TYPES = {"application/vnd.oci.image.manifest.v1+json",
                  "application/vnd.docker.distribution.manifest.v2+json"}
WHITEOUT = ".wh."
OPAQUE = ".wh..wh..opq"


class Failure(Exception):
    """The image, the lock or the rebuild does not verify."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise Failure(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def matches(pattern: re.Pattern[str], value: object) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def safe_path(pattern: re.Pattern[str], value: object) -> bool:
    return matches(pattern, value) and not {".", ".."} & set(str(value).split("/"))


def load_lock(path: Path) -> dict:
    """Reads and validates a lock; every value that reaches a command is checked here."""
    try:
        lock = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Failure(f"cannot read {path}: {error}") from error
    where = f"{path}:"
    require(isinstance(lock, dict) and lock.get("schema") == SCHEMA, f"{where} schema is not {SCHEMA}")
    require(set(lock) <= {"schema", "image", "version", "index", "manifest", "toolchain", "source", "env",
                          "binary", "config", "labels", "dataLayers"}, f"{where} unknown keys")
    require(matches(IMAGE, lock.get("image")), f"{where} invalid image")
    require(matches(re.compile(r"[A-Za-z0-9._+-]+"), lock.get("version")), f"{where} invalid version")
    for key in ("index", "manifest"):
        require(matches(DIGEST, lock.get(key)), f"{where} invalid {key} digest")
    toolchain = lock.get("toolchain")
    require(isinstance(toolchain, str) and "@" in toolchain and matches(IMAGE, toolchain.split("@")[0])
            and matches(DIGEST, toolchain.split("@", 1)[1]), f"{where} toolchain is not IMAGE@sha256:DIGEST")
    source = lock.get("source")
    require(isinstance(source, dict) and set(source) == {"repository", "commit", "directory"},
            f"{where} source needs repository, commit and directory")
    require(matches(REPOSITORY, source["repository"]), f"{where} invalid source repository")
    require(matches(re.compile(r"[0-9a-f]{40}"), source["commit"]), f"{where} invalid source commit")
    directory = source["directory"]
    require(safe_path(ABSOLUTE, directory) and not any(
        directory == reserved or directory.startswith(reserved + "/") and reserved != "/go"
        for reserved in RESERVED_DIRECTORIES), f"{where} invalid source directory")
    env = lock.get("env")
    require(isinstance(env, dict) and all(
        matches(ENV_NAME, name) and name not in RESERVED_ENV and matches(ENV_VALUE, value)
        for name, value in env.items()), f"{where} invalid env")
    binary = lock.get("binary")
    require(isinstance(binary, dict) and set(binary) == {"path", "sha256"} and safe_path(ABSOLUTE, binary["path"])
            and matches(DIGEST, binary["sha256"]), f"{where} binary needs path and sha256:DIGEST")
    config = lock.get("config")
    require(isinstance(config, dict) and set(config) == CONFIG_KEYS,
            f"{where} config must pin {', '.join(sorted(CONFIG_KEYS))}; null for an absent value")
    entrypoint = config.get("Entrypoint")
    require(isinstance(entrypoint, list) and entrypoint[:1] == [binary["path"]],
            f"{where} config.Entrypoint must start with the binary")
    labels = lock.get("labels", {})
    require(isinstance(labels, dict) and all(isinstance(v, str) for v in labels.values()), f"{where} invalid labels")
    layers = lock.get("dataLayers")
    require(isinstance(layers, list), f"{where} dataLayers must be a list")
    for layer in layers:
        require(isinstance(layer, dict) and {"diffID", "holds", "paths"} <= set(layer)
                <= {"diffID", "holds", "paths", "executable"}
                and matches(DIGEST, layer["diffID"]) and isinstance(layer["holds"], str) and layer["holds"]
                and isinstance(layer["paths"], list) and all(safe_path(RELATIVE, p) for p in layer["paths"])
                and set(layer.get("executable", [])) <= set(layer["paths"]),
                f"{where} a data layer needs diffID, holds and relative paths; executable lists some of them")
    require(len({layer["diffID"] for layer in layers}) == len(layers), f"{where} a data layer is listed twice")
    return lock


def cmd_select(args: argparse.Namespace) -> None:
    found = []
    for path in sorted(Path(args.recipes, "upstream").glob("*/source.lock")):
        lock = load_lock(path)
        if args.digest in (lock["index"], lock["manifest"]):
            found.append((path, lock))
    require(found, f"no lock in upstream/*/source.lock pins {args.digest}; the image is not the locked version")
    require(len(found) == 1, f"several locks pin {args.digest}")
    [(path, lock)] = found
    with open(args.env_file, "w", encoding="utf-8") as env_file:
        env_file.writelines(f"{name}={value}\n" for name, value in sorted(lock["env"].items()))
    source = lock["source"]
    print(path.parent.name, path, lock["image"], lock["version"], lock["index"], lock["manifest"],
          lock["toolchain"], source["repository"], source["commit"], source["directory"], sep="\t")


def read_digested(path: Path, digest: str) -> dict:
    actual = sha256_file(path)
    require(actual == digest, f"the registry returned {actual} for {digest}")
    return json.loads(path.read_bytes())


def cmd_resolve(args: argparse.Namespace) -> None:
    """Prints the linux/amd64 manifest digest that the lock pins for DIGEST."""
    lock = load_lock(Path(args.lock))
    top = read_digested(Path(args.top), args.digest)
    if top.get("mediaType") in INDEX_TYPES or "manifests" in top:
        require(args.digest == lock["index"], f"{args.digest} is an index, the lock pins index {lock['index']}")
        amd64 = [entry.get("digest") for entry in top.get("manifests", [])
                 if entry.get("platform", {}).get("os") == "linux"
                 and entry.get("platform", {}).get("architecture") == "amd64"]
        require(len(amd64) == 1, f"the index has {len(amd64)} linux/amd64 manifests, not one")
        require(amd64[0] == lock["manifest"],
                f"the index names linux/amd64 manifest {amd64[0]}, the lock pins {lock['manifest']}")
    else:
        require(args.digest == lock["manifest"], f"the lock pins manifest {lock['manifest']}, not {args.digest}")
    print(lock["manifest"])


class HashingReader(io.RawIOBase):
    def __init__(self, raw):
        self.raw = raw
        self.hash = hashlib.sha256()

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        data = self.raw.read(len(buffer))
        self.hash.update(data)
        buffer[: len(data)] = data
        return len(data)


def layer_stream(blob):
    """Uncompresses a layer blob as docker save wrote it: gzip or plain tar."""
    buffered = io.BufferedReader(blob, 1 << 20)
    magic = buffered.peek(4)[:4]
    if magic[:2] == b"\x1f\x8b":
        return gzip.GzipFile(fileobj=buffered)
    require(magic != b"\x28\xb5\x2f\xfd", "zstd layers are not supported")
    return buffered


def normalize(name: str) -> str | None:
    """Returns the layer path of a tar member, or None for the root directory."""
    path = name.lstrip("/")
    while path.startswith("./"):
        path = path[2:]
    path = path.rstrip("/")
    if path in ("", "."):
        return None
    require(safe_path(RELATIVE, path), f"layer member with an unsafe path: {name!r}")
    return path


def remove_tree(files: dict, path: str, below: int) -> None:
    """Removes PATH and everything under it that a layer before BELOW added; "" is the root."""
    prefix = path + "/" if path else ""
    for name in [n for n in files if (n == path or n.startswith(prefix)) and files[n]["layer"] < below]:
        del files[name]


def kind(member: tarfile.TarInfo) -> str:
    if member.isreg():
        return "file"
    if member.isdir():
        return "dir"
    if member.issym():
        return "symlink"
    if member.islnk():
        return "hardlink"
    return "special"


def apply_layer(files: dict, layer: int, stream, members: list) -> None:
    """Applies one layer tar to FILES with OCI whiteout rules; records its members."""
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for member in archive:
            path = normalize(member.name)
            if path is None:
                continue
            parent, _, base = path.rpartition("/")
            if base.startswith(WHITEOUT):
                members.append((path, "whiteout"))
                remove_tree(files, parent if base == OPAQUE else f"{parent}/{base[len(WHITEOUT):]}".lstrip("/"), layer)
                continue
            members.append((path, kind(member)))
            entry = {"layer": layer, "type": kind(member), "mode": member.mode}
            existing = files.get(path)
            # A directory over a directory merges; anything else replaces the whole tree.
            if existing and (existing["type"], entry["type"]) != ("dir", "dir"):
                remove_tree(files, path, layer + 1)
            if member.isreg():
                content = archive.extractfile(member)
                digest = hashlib.sha256()
                for chunk in iter(lambda: content.read(1 << 20), b""):
                    digest.update(chunk)
                entry["sha256"] = "sha256:" + digest.hexdigest()
            elif member.issym() or member.islnk():
                entry["target"] = member.linkname
            files[path] = entry


def flatten(archive_path: Path, manifest: dict) -> tuple[dict, dict, list]:
    """Returns the image config, the flattened files and each layer's diff ID and members."""
    with tarfile.open(archive_path, "r:") as archive:
        saved = json.load(archive.extractfile("manifest.json"))
        require(len(saved) == 1, "the saved archive holds more than one image")
        [saved] = saved
        config_bytes = archive.extractfile(saved["Config"]).read()
        config_digest = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
        require(config_digest == manifest["config"]["digest"],
                f"the saved image config is {config_digest}, the manifest names {manifest['config']['digest']}")
        config = json.loads(config_bytes)
        require((config.get("os"), config.get("architecture")) == ("linux", "amd64"), "the image is not linux/amd64")
        diff_ids = config.get("rootfs", {}).get("diff_ids", [])
        require(len(diff_ids) == len(saved["Layers"]) == len(manifest["layers"]),
                "the config, the manifest and the saved archive list different layer counts")
        files: dict = {}
        layers = []
        for number, (name, diff_id) in enumerate(zip(saved["Layers"], diff_ids)):
            reader = HashingReader(layer_stream(archive.extractfile(name)))
            members: list = []
            apply_layer(files, number, io.BufferedReader(reader, 1 << 20), members)
            while reader.read(1 << 20):
                pass
            actual = "sha256:" + reader.hash.hexdigest()
            require(actual == diff_id, f"layer {number} has diff ID {actual}, the config names {diff_id}")
            layers.append({"diffID": diff_id, "members": members})
    return config, files, layers


def cmd_inspect(args: argparse.Namespace) -> None:
    """Checks everything about the image that needs no rebuild, and records its files."""
    lock = load_lock(Path(args.lock))
    manifest = read_digested(Path(args.manifest), lock["manifest"])
    require(manifest.get("mediaType") in MANIFEST_TYPES, "the digest names no image manifest")
    config, files, layers = flatten(Path(args.archive), manifest)
    problems = []
    image_config = config.get("config") or {}
    for key in sorted(CONFIG_KEYS):
        if image_config.get(key) != lock["config"][key]:
            problems.append(f"config {key} is {image_config.get(key)!r}, the lock pins {lock['config'][key]!r}")
    if (image_config.get("Entrypoint") or [None])[0] != lock["binary"]["path"]:
        problems.append("the entrypoint is not the verified binary")
    labels = image_config.get("Labels") or {}
    for name, value in sorted(lock.get("labels", {}).items()):
        if labels.get(name) != value:
            problems.append(f"label {name} is {labels.get(name)!r}, the lock pins {value!r}")

    by_diff_id = {layer["diffID"]: number for number, layer in enumerate(layers)}
    data = set()
    allowed_executables = set()
    for pinned in lock["dataLayers"]:
        if pinned["diffID"] not in by_diff_id:
            problems.append(f"the image has no data layer {pinned['diffID']} ({pinned['holds']})")
            continue
        number = by_diff_id[pinned["diffID"]]
        data.add(number)
        allowed_executables |= {(number, path) for path in pinned.get("executable", [])}
        held = {path for path, type_ in layers[number]["members"] if type_ != "dir"}
        listed = set(pinned["paths"])
        if held != listed:
            problems.append(f"data layer {pinned['diffID']} holds {sorted(held ^ listed)} differently from the lock")

    binary = lock["binary"]["path"].lstrip("/")
    for path, entry in sorted(files.items()):
        if entry["mode"] & (stat.S_ISUID | stat.S_ISGID) and entry["type"] == "file":
            problems.append(f"/{path} is setuid or setgid")
        if (entry["type"] == "file" and entry["mode"] & 0o111 and path != binary
                and (entry["layer"], path) not in allowed_executables):
            problems.append(f"/{path} is an executable other than the verified binary")
        if entry["layer"] in data or entry["type"] == "dir":
            continue
        if entry["type"] != "file":
            problems.append(f"/{path} is an unaccounted {entry['type']} in layer {entry['layer']}")
    if binary not in files or files[binary]["type"] != "file":
        problems.append(f"the image has no file {lock['binary']['path']}")
    else:
        if not files[binary]["mode"] & 0o100:
            problems.append(f"{lock['binary']['path']} is not executable")
        if files[binary]["sha256"] != lock["binary"]["sha256"]:
            problems.append(f"{lock['binary']['path']} is {files[binary]['sha256']}, "
                            f"the lock pins {lock['binary']['sha256']}")
    require(not problems, "\n".join(problems))
    rebuilt = {path: entry for path, entry in files.items() if entry["layer"] not in data and entry["type"] == "file"}
    Path(args.files).write_text(json.dumps(rebuilt, indent=1, sort_keys=True), encoding="utf-8")
    print(f"image: {len(files)} paths; {len(rebuilt)} files to rebuild; {len(data)} pinned data layers")


def cmd_compare(args: argparse.Namespace) -> None:
    """Compares the files outside data layers with the recipe's output tree."""
    lock = load_lock(Path(args.lock))
    expected = json.loads(Path(args.files).read_text(encoding="utf-8"))
    out = Path(args.out)
    built = {}
    for path in sorted(out.rglob("*")):
        relative = path.relative_to(out).as_posix()
        require(not path.is_symlink(), f"the recipe wrote a symbolic link: {relative}")
        if path.is_file():
            built[relative] = sha256_file(path)
    problems = [f"/{path} is in the image but the recipe does not build it" for path in sorted(set(expected) - set(built))]
    problems += [f"/{path} is built by the recipe but not in the image" for path in sorted(set(built) - set(expected))]
    for path in sorted(set(expected) & set(built)):
        if expected[path]["sha256"] != built[path]:
            problems.append(f"/{path} differs: image {expected[path]['sha256']}, rebuilt {built[path]}")
    binary = lock["binary"]["path"].lstrip("/")
    if built.get(binary) not in (None, lock["binary"]["sha256"]):
        problems.append(f"the rebuilt {lock['binary']['path']} is {built[binary]}, "
                        f"the lock pins {lock['binary']['sha256']}")
    require(not problems, "\n".join(problems))
    for path in sorted(built):
        print(f"rebuilt /{path} {built[path]}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    select = commands.add_parser("select")
    select.add_argument("--recipes", required=True)
    select.add_argument("--digest", required=True)
    select.add_argument("--env-file", required=True)
    resolve = commands.add_parser("resolve")
    resolve.add_argument("--lock", required=True)
    resolve.add_argument("--digest", required=True)
    resolve.add_argument("--top", required=True)
    inspect = commands.add_parser("inspect")
    inspect.add_argument("--lock", required=True)
    inspect.add_argument("--manifest", required=True)
    inspect.add_argument("--archive", required=True)
    inspect.add_argument("--files", required=True)
    compare = commands.add_parser("compare")
    compare.add_argument("--lock", required=True)
    compare.add_argument("--files", required=True)
    compare.add_argument("--out", required=True)
    args = parser.parse_args()
    try:
        {"select": cmd_select, "resolve": cmd_resolve, "inspect": cmd_inspect, "compare": cmd_compare}[
            args.command](args)
    except Failure as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
