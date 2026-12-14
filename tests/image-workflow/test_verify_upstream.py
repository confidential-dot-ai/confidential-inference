"""scripts/reproduce-image.sh verify-upstream and the locks in upstream/."""

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
SPEC = yaml.safe_load((ROOT / "release/spec.yaml").read_text())
REPOSITORY_IMAGES = "ghcr.io/confidential-dot-ai/confidential-inference/"
UPSTREAM = "https://example.invalid/upstream"
TOOLCHAIN = "docker.io/library/golang@sha256:" + "11" * 32
OCI_INDEX = "application/vnd.oci.image.index.v1+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
BINARY = b"\x7fELF the collector"
CONFIG_YAML = b"receivers: {}\n"

# Spec images without a lock. Each entry needs a reason; remove it when its
# lock lands or the image leaves release/spec.yaml.
UNLOCKED = {
    "c8sOperator": "built by the C8s release, not an upstream image",
    "nodeExporter": "not deployed; removal pending",
    "kubeStateMetrics": "not deployed; removal pending",
}

# Records each argv and fakes the registry, docker save and the recipe runs.
FAKE_DOCKER = """#!/usr/bin/env python3
import json, os, shutil, sys
config = json.load(open(os.path.join(os.path.dirname(sys.argv[0]), "fake.json")))
argv = sys.argv[1:]
with open(config["log"], "a") as log:
    log.write(json.dumps({"argv": argv, "env": sorted(os.environ)}) + "\\n")
if argv[:3] == ["buildx", "imagetools", "inspect"]:
    digest = argv[-1].split("@", 1)[1]
    if digest not in config["registry"]:
        sys.exit("not found")
    sys.stdout.buffer.write(bytes.fromhex(config["registry"][digest]))
elif argv[:2] == ["image", "inspect"]:
    sys.exit(0 if argv[2] in config["present"] else 1)
elif argv[0] == "save":
    shutil.copy(config["archive"], argv[argv.index("--output") + 1])
elif argv[0] == "run" and argv[-1] == "build":
    mounts = [dict(part.split("=", 1) for part in argv[i + 1].split(",") if "=" in part)
              for i, arg in enumerate(argv) if arg == "--mount"]
    [out] = [mount["source"] for mount in mounts if mount["target"] == "/out"]
    for path, (content, mode) in config["outputs"].items():
        target = os.path.join(out, path)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as stream:
            stream.write(bytes.fromhex(content))
        os.chmod(target, mode)
"""

# Serves the lock's upstream URL from a local repository; runs real git.
FAKE_GIT = """#!/usr/bin/env python3
import json, os, sys
config = json.load(open(os.path.join(os.path.dirname(sys.argv[0]), "fake.json")))
argv = [config["upstream"] if arg == config["upstream_url"] else arg for arg in sys.argv[1:]]
os.execv(config["git"], [config["git"], "-c", "protocol.file.allow=always", *argv])
"""


def sha256(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def layer(*entries):
    """Builds a layer tar from (name, type, data, mode) tuples."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, kind, data, mode in entries:
            info = tarfile.TarInfo(name)
            info.type, info.mode = kind, mode
            if kind == tarfile.SYMTYPE:
                info.linkname = data
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def file(name, data, mode=0o644):
    return (name, tarfile.REGTYPE, data, mode)


def directory(name):
    return (name, tarfile.DIRTYPE, b"", 0o755)


CA_LAYER = layer(directory("etc/"), directory("etc/ssl/"), file("etc/ssl/ca.crt", b"certificates"))
BINARY_LAYER = layer(file("app", BINARY, 0o755))
CONFIG_LAYER = layer(directory("etc/"), directory("etc/app/"), file("etc/app/config.yaml", CONFIG_YAML))


def git(cwd, *args):
    return subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid", *args],
        cwd=cwd, check=True, capture_output=True, text=True,
    ).stdout.strip()


class VerifyUpstreamTests(unittest.TestCase):
    def setUp(self):
        directory_ = tempfile.TemporaryDirectory()
        self.addCleanup(directory_.cleanup)
        self.tmp = Path(directory_.name)
        self.upstream = self.tmp / "upstream"
        self.upstream.mkdir()
        (self.upstream / "main.go").write_text("package main\n")
        git(self.upstream, "init", "--quiet", "--initial-branch=main")
        git(self.upstream, "add", ".")
        git(self.upstream, "commit", "--quiet", "-m", "upstream")
        self.commit = git(self.upstream, "rev-parse", "HEAD")
        self.repo = self.tmp / "repo"
        for path in ("scripts/reproduce-image.sh", "scripts/upstream-image.py"):
            (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / path, self.repo / path)
        (self.repo / "upstream/app").mkdir(parents=True)
        (self.repo / "upstream/app/build.sh").write_text("exit 0\n")
        self.image()
        git(self.repo, "init", "--quiet", "--initial-branch=main")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "--quiet", "-m", "trusted")

    def image(self, layers=(CA_LAYER, BINARY_LAYER, CONFIG_LAYER), lock_changes=None, **config_changes):
        """Writes the fake image and a lock that pins its digests."""
        diff_ids = [sha256(data) for data in layers]
        # The binary layer is compressed, the others are plain, as docker save may give either.
        blobs = [gzip.compress(data, mtime=0) if data is BINARY_LAYER else data for data in layers]
        container_config = {
            "Entrypoint": ["/app"], "Cmd": ["--config", "/etc/app/config.yaml"], "User": "10001",
            "Labels": {"org.opencontainers.image.version": "1.0.0"}, **config_changes,
        }
        config = json.dumps({"architecture": "amd64", "os": "linux", "config": container_config,
                             "rootfs": {"type": "layers", "diff_ids": diff_ids}}).encode()
        manifest = json.dumps({"schemaVersion": 2, "mediaType": OCI_MANIFEST,
                               "config": {"digest": sha256(config)},
                               "layers": [{"digest": sha256(blob)} for blob in blobs]}).encode()
        index = json.dumps({"mediaType": OCI_INDEX, "manifests": [
            {"digest": sha256(manifest), "platform": {"os": "linux", "architecture": "amd64"}},
            {"digest": "sha256:" + "22" * 32, "platform": {"os": "linux", "architecture": "arm64"}},
        ]}).encode()
        self.index, self.manifest = sha256(index), sha256(manifest)
        self.registry = {self.index: index.hex(), self.manifest: manifest.hex()}
        self.archive = self.tmp / "image.tar"
        with tarfile.open(self.archive, "w") as archive:
            entries = {"manifest.json": json.dumps([{
                "Config": f"blobs/sha256/{sha256(config)[7:]}",
                "Layers": [f"blobs/sha256/{sha256(blob)[7:]}" for blob in blobs]}]).encode(),
                f"blobs/sha256/{sha256(config)[7:]}": config}
            entries.update((f"blobs/sha256/{sha256(blob)[7:]}", blob) for blob in blobs)
            for name, data in entries.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        self.write_lock(**(lock_changes or {}))

    def write_lock(self, **changes):
        lock = {
            "schema": "confidential-inference.upstream-image-lock/v1",
            "image": "docker.io/example/app",
            "version": "1.0.0",
            "index": self.index,
            "manifest": self.manifest,
            "toolchain": TOOLCHAIN,
            "source": {"repository": UPSTREAM, "commit": self.commit, "directory": "/src"},
            "env": {"GOFLAGS": "", "GO_LDFLAGS": "-s -w"},
            "binary": {"path": "/app", "sha256": sha256(BINARY)},
            "config": {"Entrypoint": ["/app"], "Cmd": ["--config", "/etc/app/config.yaml"], "Env": None,
                       "User": "10001", "WorkingDir": None},
            "labels": {"org.opencontainers.image.version": "1.0.0"},
            "dataLayers": [{"diffID": sha256(CA_LAYER), "holds": "CA bundle", "paths": ["etc/ssl/ca.crt"]}],
            **changes,
        }
        (self.repo / "upstream/app/source.lock").write_text(json.dumps(lock))

    def verify(self, digest=None, *extra, outputs=None, registry=None, extra_env=None):
        outputs = outputs or {"app": (BINARY.hex(), 0o755), "etc/app/config.yaml": (CONFIG_YAML.hex(), 0o644)}
        fake = self.tmp / "fake"
        fake.mkdir(exist_ok=True)
        log = fake / "log"
        log.unlink(missing_ok=True)
        for name, text in (("docker", FAKE_DOCKER), ("git", FAKE_GIT)):
            (fake / name).write_text(text)
            (fake / name).chmod(0o755)
        (fake / "fake.json").write_text(json.dumps({
            "log": str(log), "registry": registry or self.registry, "present": [], "archive": str(self.archive),
            "outputs": outputs, "upstream": self.upstream.as_uri(), "upstream_url": UPSTREAM,
            "git": shutil.which("git"),
        }))
        env = {**os.environ, "PATH": f"{fake}:{os.environ['PATH']}", **(extra_env or {})}
        result = subprocess.run(
            [str(self.repo / "scripts/reproduce-image.sh"), "verify-upstream",
             f"docker.io/example/app@{digest or self.index}", *extra],
            env=env, capture_output=True, text=True)
        records = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return result, [record["argv"] for record in records], records

    def runs(self, calls):
        return [call for call in calls if call[0] == "run"]

    def assertFails(self, result, calls, message, built=False):
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(message, result.stderr)
        self.assertNotIn("verified", result.stdout)
        self.assertEqual(bool(self.runs(calls)), built, calls)

    def test_index_digest_verifies_linux_amd64(self):
        result, calls, _ = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, (
            f"verified: docker.io/example/app@{self.index}\n"
            f"  linux/amd64 manifest: {self.manifest}\n"
            f"  rebuilt from {UPSTREAM} at {self.commit} with upstream/app\n"
            "  other platforms are not verified\n"))
        fetch, build = self.runs(calls)
        self.assertEqual(fetch[-2:], ["/recipe/build.sh", "fetch"])
        self.assertEqual(build[-1], "build")
        for run, network in ((fetch, "bridge"), (build, "none")):
            self.assertEqual(run[run.index("--network") + 1], network)
            self.assertEqual(run[run.index("--user") + 1], f"{os.getuid()}:{os.getgid()}")
            self.assertEqual(run[run.index("--cap-drop") + 1], "ALL")
            self.assertIn("--read-only", run)
            self.assertNotIn("--privileged", run)
            self.assertIn(TOOLCHAIN, run)
            self.assertIn("type=bind,source=" + str(self.repo / "upstream/app") + ",target=/recipe,readonly", run)

    def test_manifest_digest_verifies(self):
        result, _, _ = self.verify(self.manifest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"verified: docker.io/example/app@{self.manifest}\n", result.stdout)

    def test_memory_limit_reaches_the_recipe(self):
        result, calls, _ = self.verify(self.index, "--memory", "6g")
        self.assertEqual(result.returncode, 0, result.stderr)
        for run in self.runs(calls):
            self.assertEqual(run[run.index("--memory") + 1], "6g")
        for value in ("6", "6g;x"):
            with self.subTest(value=value):
                result, calls, _ = self.verify(self.index, "--memory", value)
                self.assertFails(result, calls, "--memory takes a size")

    def test_uncommitted_lock_warns(self):
        (self.repo / "upstream/app/note").write_text("x")
        result, _, _ = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("warning: using uncommitted changes", result.stderr)

    def test_pulled_images_are_removed(self):
        _, calls, _ = self.verify()
        removed = [call[2] for call in calls if call[:2] == ["image", "rm"]]
        self.assertEqual(sorted(removed), sorted([f"docker.io/example/app@{self.manifest}", TOOLCHAIN]))

    def test_user_environment_does_not_reach_docker(self):
        result, _, records = self.verify(extra_env={"GOFLAGS": "-tags=evil", "DOCKER_DEFAULT_PLATFORM": "x"})
        self.assertEqual(result.returncode, 0, result.stderr)
        for record in records:
            self.assertFalse({"GOFLAGS", "DOCKER_DEFAULT_PLATFORM"} & set(record["env"]))

    def test_tampered_binary_fails_before_the_build(self):
        self.image(layers=(CA_LAYER, layer(file("app", b"evil", 0o755)), CONFIG_LAYER))
        result, calls, _ = self.verify()
        self.assertFails(result, calls, f"/app is {sha256(b'evil')}, the lock pins {sha256(BINARY)}")

    def test_rebuild_that_differs_fails(self):
        result, calls, _ = self.verify(outputs={"app": (b"other".hex(), 0o755),
                                                "etc/app/config.yaml": (CONFIG_YAML.hex(), 0o644)})
        self.assertFails(result, calls, "/app differs", built=True)

    def test_config_that_differs_from_source_fails(self):
        result, calls, _ = self.verify(outputs={"app": (BINARY.hex(), 0o755),
                                                "etc/app/config.yaml": (b"x".hex(), 0o644)})
        self.assertFails(result, calls, "/etc/app/config.yaml differs", built=True)

    def test_extra_file_in_a_layer_fails(self):
        self.image(layers=(CA_LAYER, layer(file("app", BINARY, 0o755), file("etc/extra", b"x")), CONFIG_LAYER))
        result, calls, _ = self.verify()
        self.assertFails(result, calls, "/etc/extra is in the image but the recipe does not build it", built=True)

    def test_extra_file_in_a_data_layer_fails(self):
        changed = layer(file("etc/ssl/ca.crt", b"certificates"), file("etc/ld.so.preload", b"/x.so"))
        self.image(layers=(changed, BINARY_LAYER, CONFIG_LAYER), lock_changes={"dataLayers": [
            {"diffID": sha256(changed), "holds": "CA bundle", "paths": ["etc/ssl/ca.crt"]}]})
        result, calls, _ = self.verify()
        self.assertFails(result, calls, "holds ['etc/ld.so.preload'] differently from the lock")

    def test_unpinned_data_layer_fails(self):
        self.image(lock_changes={"dataLayers": [
            {"diffID": "sha256:" + "33" * 32, "holds": "CA bundle", "paths": ["etc/ssl/ca.crt"]}]})
        result, calls, _ = self.verify()
        self.assertFails(result, calls, "the image has no data layer")

    def test_extra_executable_fails(self):
        self.image(layers=(CA_LAYER, BINARY_LAYER, CONFIG_LAYER, layer(file("bin/sh", b"shell", 0o755))))
        result, calls, _ = self.verify()
        self.assertFails(result, calls, "/bin/sh is an executable other than the verified binary")

    def test_executable_in_a_data_layer_needs_a_lock_entry(self):
        data = layer(file("etc/ssl/ca.crt", b"certificates", 0o755))
        lock = {"diffID": sha256(data), "holds": "CA bundle", "paths": ["etc/ssl/ca.crt"]}
        self.image(layers=(data, BINARY_LAYER, CONFIG_LAYER), lock_changes={"dataLayers": [lock]})
        result, calls, _ = self.verify()
        self.assertFails(result, calls, "/etc/ssl/ca.crt is an executable other than the verified binary")
        self.write_lock(dataLayers=[{**lock, "executable": ["etc/ssl/ca.crt"]}])
        result, _, _ = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_unaccounted_symlink_fails(self):
        self.image(layers=(CA_LAYER, BINARY_LAYER, CONFIG_LAYER, layer(("bin", tarfile.SYMTYPE, "/app", 0o777))))
        result, calls, _ = self.verify()
        self.assertFails(result, calls, "/bin is an unaccounted symlink")

    def test_changed_entrypoint_fails(self):
        self.image(Entrypoint=["/bin/sh", "-c"])
        result, calls, _ = self.verify()
        self.assertFails(result, calls, "the entrypoint is not the verified binary")

    def test_changed_command_fails(self):
        self.image(Cmd=["--config", "/tmp/other.yaml"])
        result, calls, _ = self.verify()
        self.assertFails(result, calls, "config Cmd is")

    def test_lock_entrypoint_must_be_the_binary(self):
        self.write_lock(config={"Entrypoint": ["/bin/sh"], "Cmd": None, "Env": None, "User": None,
                                "WorkingDir": None})
        result, calls, _ = self.verify()
        self.assertFails(result, calls, "config.Entrypoint must start with the binary")

    def test_version_label_mismatch_fails(self):
        self.image(lock_changes={"labels": {"org.opencontainers.image.version": "0.9.0"}})
        result, calls, _ = self.verify()
        self.assertFails(result, calls, "label org.opencontainers.image.version is '1.0.0', the lock pins '0.9.0'")

    def test_digest_without_a_lock_fails(self):
        result, calls, _ = self.verify("sha256:" + "44" * 32)
        self.assertFails(result, calls, "no lock in upstream/*/source.lock pins")
        self.assertFalse([call for call in calls if call[:2] == ["buildx", "imagetools"]])

    def test_other_platform_digest_fails(self):
        self.write_lock(manifest="sha256:" + "55" * 32)
        result, calls, _ = self.verify()
        self.assertFails(result, calls, f"the index names linux/amd64 manifest {self.manifest}")

    def test_registry_bytes_must_match_the_digest(self):
        result, calls, _ = self.verify(registry={**self.registry, self.index: b"{}".hex()})
        self.assertFails(result, calls, f"the registry returned {sha256(b'{}')} for {self.index}")

    def test_whiteouts_remove_lower_files(self):
        scratch = layer(directory("tmp/"), file("tmp/junk", b"x", 0o755), directory("var/"), file("var/old", b"x"))
        cleanup = layer(file("tmp/.wh.junk", b""), directory("var/"), file("var/.wh..wh..opq", b""))
        self.image(layers=(CA_LAYER, scratch, BINARY_LAYER, cleanup, CONFIG_LAYER))
        result, _, _ = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_whiteout_of_the_binary_fails(self):
        self.image(layers=(CA_LAYER, BINARY_LAYER, CONFIG_LAYER, layer(file(".wh.app", b""))))
        result, calls, _ = self.verify()
        self.assertFails(result, calls, "the image has no file /app")

    def test_file_readded_after_a_whiteout_counts(self):
        self.image(layers=(CA_LAYER, BINARY_LAYER, CONFIG_LAYER, layer(file("etc/.wh.app", b"")),
                           layer(directory("etc/"), file("etc/app/extra", b"x"))))
        result, calls, _ = self.verify()
        self.assertFails(result, calls, "/etc/app/extra is in the image", built=True)

    def test_unsafe_lock_values_are_refused(self):
        for changes in ({"source": {"repository": UPSTREAM, "commit": self.commit, "directory": "/src/../etc"}},
                        {"source": {"repository": UPSTREAM, "commit": self.commit, "directory": "/out"}},
                        {"source": {"repository": "file:///x", "commit": self.commit, "directory": "/src"}},
                        {"env": {"HOME": "/root"}},
                        {"env": {"GO_LDFLAGS": "-s\n-w"}},
                        {"toolchain": "docker.io/library/golang:latest"}):
            with self.subTest(changes=changes):
                self.write_lock(**changes)
                result, calls, _ = self.verify()
                self.assertFails(result, calls, "upstream/app/source.lock:")

    def test_revision_takes_the_lock_of_that_commit(self):
        trusted = git(self.repo, "rev-parse", "HEAD")
        self.write_lock(version="9.9.9")
        result, _, _ = self.verify(self.index, "--revision", trusted)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("(docker.io/example/app 1.0.0)", result.stderr)

    def test_fetched_revision_off_main_is_refused(self):
        other = self.tmp / "other"
        git(self.tmp, "clone", "--quiet", str(self.repo), str(other))
        git(other, "checkout", "--quiet", "-b", "side")
        git(other, "commit", "--quiet", "--allow-empty", "-m", "side")
        side = git(other, "rev-parse", "HEAD")
        result, calls, _ = self.verify(self.index, "--revision", side,
                                       extra_env={"REPRODUCE_IMAGE_REMOTE": other.as_uri()})
        self.assertFails(result, calls, "is not on the main branch")


class LockCoverageTests(unittest.TestCase):
    """Every upstream image in release/spec.yaml has a lock for the same digest."""

    def locks(self):
        return {
            f"{lock['image']}@{lock['index']}": path
            for path in sorted((ROOT / "upstream").glob("*/source.lock"))
            for lock in [json.loads(path.read_text())]
        }

    def test_every_lock_is_valid(self):
        for path in sorted((ROOT / "upstream").glob("*/source.lock")):
            with self.subTest(path=path), tempfile.NamedTemporaryFile() as env:
                result = subprocess.run(
                    ["python3", "-I", str(ROOT / "scripts/upstream-image.py"), "select", "--recipes", str(ROOT),
                     "--digest", json.loads(path.read_text())["index"], "--env-file", env.name],
                    capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue((path.parent / "build.sh").is_file())

    def test_spec_images_and_locks_match(self):
        upstream = {key: value for key, value in SPEC["images"].items() if not value.startswith(REPOSITORY_IMAGES)}
        locks = self.locks()
        for key, reference in upstream.items():
            with self.subTest(image=key):
                if key in UNLOCKED:
                    self.assertNotIn(reference, locks, f"{key} has a lock; remove it from UNLOCKED")
                else:
                    self.assertIn(reference, locks, f"{key}: no upstream/*/source.lock pins {reference}")
        self.assertFalse(set(locks) - set(upstream.values()), "a lock pins an image that release/spec.yaml does not")
        self.assertFalse(set(UNLOCKED) - set(upstream), "UNLOCKED names an image that release/spec.yaml lacks")


if __name__ == "__main__":
    unittest.main()
