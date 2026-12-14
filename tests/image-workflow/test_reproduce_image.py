"""scripts/reproduce-image.sh must build exactly as the release workflow does."""

import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/reproduce-image.sh"
WORKFLOW_PATH = ROOT / ".github/workflows/release-images.yml"
WORKFLOW = yaml.safe_load(WORKFLOW_PATH.read_text())
TABLE = runpy.run_path(str(ROOT / "scripts/affected-release-images.py"))
DIGEST = "sha256:" + "ab" * 32
OTHER_DIGEST = "sha256:" + "cd" * 32
# A bump of either action can change build defaults: review them, then update.
SETUP_BUILDX = "docker/setup-buildx-action@e468171a9de216ec08956ac3ada2f0791b6bd435"
BUILD_PUSH = "docker/build-push-action@263435318d21b8e681c14492fe198d362a7d2c83"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"

# Records each argv and fakes what docker prints and writes. The script runs
# docker with a scrubbed environment, so the settings live in fake.json.
FAKE_DOCKER = """#!/usr/bin/env python3
import io, json, os, sys, tarfile
config = json.load(open(os.path.join(os.path.dirname(sys.argv[0]), "fake.json")))
argv = sys.argv[1:]
with open(config["log"], "a") as log:
    log.write(json.dumps({"argv": argv, "env": sorted(os.environ)}) + "\\n")
value = lambda flag: argv[argv.index(flag) + 1]
if argv[:2] == ["buildx", "version"]:
    print("github.com/docker/buildx " + config["buildx_version"] + " 0000000")
elif argv[:3] == ["buildx", "imagetools", "inspect"] and "--raw" in argv:
    print(json.dumps({"mediaType": config["media_type"]}))
elif argv[:3] == ["buildx", "imagetools", "inspect"]:
    print(json.dumps(config["labels"]))
elif argv[:2] == ["buildx", "build"]:
    digest = config["digest"]
    with open(value("--metadata-file"), "w") as metadata:
        json.dump({"containerimage.digest": digest}, metadata)
    dest = dict(part.split("=", 1) for part in value("--output").split(","))["dest"]
    index = json.dumps({"manifests": [{"digest": digest}]}).encode()
    with tarfile.open(dest, "w") as archive:
        entry = tarfile.TarInfo("index.json")
        entry.size = len(index)
        archive.addfile(entry, io.BytesIO(index))
"""


def step(job, name):
    [found] = [s for s in WORKFLOW["jobs"][job]["steps"] if s.get("name") == name]
    return found


def options(argv):
    """Splits `--flag value` and bare `--flag` arguments; returns them and the positionals."""
    flags, positionals, i = {}, [], 0
    while i < len(argv):
        if argv[i].startswith("--"):
            if i + 1 < len(argv) and not argv[i + 1].startswith("--"):
                flags.setdefault(argv[i], []).append(argv[i + 1])
                i += 2
            else:
                flags.setdefault(argv[i], []).append(True)
                i += 1
        else:
            positionals.append(argv[i])
            i += 1
    return flags, positionals


def output_attrs(value):
    attrs = dict(part.split("=", 1) for part in value.split(","))
    attrs.pop("dest")
    return attrs


def git(cwd, *args):
    return subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid", *args],
        cwd=cwd, check=True, capture_output=True, text=True,
    ).stdout.strip()


class FakeDockerTestCase(unittest.TestCase):
    def run_script(self, *args, script=SCRIPT, extra_env=None, **fake):
        with tempfile.TemporaryDirectory() as directory:
            fake_dir = Path(directory)
            (fake_dir / "docker").write_text(FAKE_DOCKER)
            (fake_dir / "docker").chmod(0o755)
            log = fake_dir / "log"
            (fake_dir / "fake.json").write_text(json.dumps({
                "log": str(log),
                "digest": DIGEST,
                "buildx_version": WORKFLOW["env"]["BUILDX_VERSION"],
                "media_type": OCI_MANIFEST,
                "labels": {},
                **fake,
            }))
            env = {**os.environ, "PATH": f"{directory}:{os.environ['PATH']}", **(extra_env or {})}
            result = subprocess.run([str(script), *args], env=env, capture_output=True, text=True)
            records = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return result, [record["argv"] for record in records], records

    def builds(self, calls):
        return [call for call in calls if call[:2] == ["buildx", "build"]]


class BuildTests(FakeDockerTestCase):
    def build(self, image, **fake):
        with tempfile.TemporaryDirectory() as directory:
            return self.run_script(
                "build", image, "--revision", "HEAD", "--output", str(Path(directory) / "image.tar"), **fake
            )

    def expected_build(self, image, revision, epoch):
        build = step("reproducibility", "build image")
        values = {
            "${{ github.sha }}": revision,
            "${{ steps.source.outputs.epoch }}": epoch,
            "${{ matrix.title }}": image.title,
            "${{ matrix.context }}": image.context,
            "${{ matrix.dockerfile }}": image.dockerfile,
            "${{ matrix.image }}": image.image,
            "${{ matrix.pass }}": "1",
        }

        def render(value):
            value = str(value)
            for placeholder, replacement in values.items():
                value = value.replace(placeholder, replacement)
            self.assertNotIn("${{", value)
            return value

        settings = build["with"]
        # A new build-push-action input needs a matching flag in the script.
        self.assertEqual(set(settings), {
            "builder", "context", "file", "build-args", "platforms", "no-cache",
            "push", "outputs", "labels", "provenance", "sbom",
        })
        self.assertIs(settings["no-cache"], True)
        self.assertIs(settings["push"], False)
        return {
            "context": render(settings["context"]),
            "--file": [render(settings["file"])],
            "--build-arg": sorted(render(line) for line in settings["build-args"].splitlines()),
            "--platform": [settings["platforms"]],
            "--no-cache": [True],
            "--output": output_attrs(render(settings["outputs"])),
            "--label": sorted(render(line) for line in settings["labels"].splitlines()),
            "--provenance": [str(settings["provenance"]).lower()],
            "--sbom": [str(settings["sbom"]).lower()],
        }

    def test_actions_are_the_reviewed_versions(self):
        self.assertEqual(step("reproducibility", "setup buildx")["uses"], SETUP_BUILDX)
        self.assertEqual(step("reproducibility", "build image")["uses"], BUILD_PUSH)

    def test_no_environment_reaches_the_build(self):
        self.assertEqual(set(WORKFLOW["env"]), {"REGISTRY", "BUILDX_VERSION", "BUILDKIT_IMAGE"})
        self.assertNotIn("env", WORKFLOW["jobs"]["reproducibility"])
        for name in ("setup buildx", "build image"):
            self.assertNotIn("env", step("reproducibility", name))

    def test_source_epoch_is_the_commit_time(self):
        self.assertIn('git show -s --format=%ct "$GITHUB_SHA"', step("reproducibility", "check clean source")["run"])

    def test_builder_matches_workflow(self):
        setup = step("reproducibility", "setup buildx")
        self.assertEqual(set(setup["with"]), {"name", "driver", "version", "driver-opts"})
        self.assertEqual(setup["with"]["version"], "${{ env.BUILDX_VERSION }}")
        result, calls, _ = self.build("rollout-client")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("warning", result.stderr)
        [create] = [call for call in calls if call[:2] == ["buildx", "create"]]
        flags, _ = options(create[2:])
        self.assertEqual(flags["--driver"], [setup["with"]["driver"]])
        self.assertEqual(
            flags["--driver-opt"],
            [setup["with"]["driver-opts"].replace("${{ env.BUILDKIT_IMAGE }}", WORKFLOW["env"]["BUILDKIT_IMAGE"])],
        )
        self.assertEqual(len(flags["--buildkitd-config"]), 1)
        self.assertEqual(len([call for call in calls if call[:2] == ["buildx", "rm"]]), 1)

    def test_build_flags_match_workflow_for_every_standard_image(self):
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        epoch = subprocess.check_output(["git", "show", "-s", "--format=%ct", "HEAD"], cwd=ROOT, text=True).strip()
        self.assertTrue(TABLE["IMAGES"])
        for image in TABLE["IMAGES"]:
            with self.subTest(image=image.image):
                result, calls, _ = self.build(image.image)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, DIGEST + "\n")
                [build] = self.builds(calls)
                flags, positionals = options(build[2:])
                self.assertEqual(set(flags) - {"--builder", "--metadata-file"}, {
                    "--file", "--build-arg", "--platform", "--no-cache", "--output",
                    "--label", "--provenance", "--sbom",
                })
                actual = {
                    "context": positionals[0] if len(positionals) == 1 else positionals,
                    "--file": flags["--file"],
                    "--build-arg": sorted(flags["--build-arg"]),
                    "--platform": flags["--platform"],
                    "--no-cache": flags["--no-cache"],
                    "--output": output_attrs(flags["--output"][0]),
                    "--label": sorted(flags["--label"]),
                    "--provenance": flags["--provenance"],
                    "--sbom": flags["--sbom"],
                }
                self.assertEqual(actual, self.expected_build(image, revision, epoch))

    def test_user_environment_does_not_reach_docker(self):
        result, _, records = self.build(
            "rollout-client", extra_env={"BUILDX_GIT_LABELS": "full", "SOURCE_DATE_EPOCH": "1", "BUILDX_CONFIG": "/x"}
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for record in records:
            self.assertFalse({"BUILDX_GIT_LABELS", "SOURCE_DATE_EPOCH", "BUILDX_CONFIG"} & set(record["env"]))

    def test_other_buildx_version_warns(self):
        result, _, _ = self.build("rollout-client", buildx_version="v0.1.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("warning: release builds use buildx", result.stderr)


class VerifyTests(FakeDockerTestCase):
    """verify against a scratch repository whose main branch is the trusted history."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name) / "repo"
        for path in (".github/workflows/release-images.yml", "scripts/reproduce-image.sh",
                     "scripts/affected-release-images.py", "images/rollout-client/Dockerfile"):
            (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / path, self.repo / path)
        # The script must parse the table, never run it.
        table = self.repo / "scripts/affected-release-images.py"
        table.write_text('raise SystemExit("the table was executed")\n' + table.read_text())
        git(self.repo, "init", "--quiet", "--initial-branch=main")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "--quiet", "-m", "trusted")
        self.trusted = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "checkout", "--quiet", "--orphan", "other")
        git(self.repo, "commit", "--quiet", "-m", "untrusted")
        self.untrusted = git(self.repo, "rev-parse", "HEAD")
        # A tag named main must not stand in for the main branch.
        git(self.repo, "tag", "main", self.untrusted)
        git(self.repo, "checkout", "--quiet", "main")

    def verify(self, reference, labels, **fake):
        return self.run_script(
            "verify", reference, script=self.repo / "scripts/reproduce-image.sh",
            extra_env={"REPRODUCE_IMAGE_REMOTE": self.repo.as_uri()}, labels=labels, **fake,
        )

    def labels(self, revision, title="Confidential Inference rollout client"):
        return {"org.opencontainers.image.revision": revision, "org.opencontainers.image.title": title}

    def test_match(self):
        result, calls, _ = self.verify(f"ghcr.io/x/rollout-client@{DIGEST}", self.labels(self.trusted))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, f"reproduced: rollout-client@{DIGEST} from commit {self.trusted}\n")
        [build] = self.builds(calls)
        self.assertIn(f"org.opencontainers.image.revision={self.trusted}", build)

    def test_mismatch_prints_both_digests(self):
        result, _, _ = self.verify(f"ghcr.io/x/rollout-client@{OTHER_DIGEST}", self.labels(self.trusted))
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"published: {OTHER_DIGEST}", result.stderr)
        self.assertIn(f"rebuilt:   {DIGEST}", result.stderr)
        self.assertNotIn("reproduced", result.stdout)

    def test_title_finds_a_renamed_mirror(self):
        result, _, _ = self.verify(f"mirror.example/renamed@{DIGEST}", self.labels(self.trusted))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reproduced: rollout-client@", result.stdout)

    def test_missing_or_malformed_revision_is_refused(self):
        for labels in ({}, self.labels("abc"), self.labels(self.trusted.upper()), self.labels(f"{self.trusted};x")):
            with self.subTest(labels=labels):
                result, calls, _ = self.verify(f"ghcr.io/x/rollout-client@{DIGEST}", labels)
                self.assertEqual(result.returncode, 1)
                self.assertIn("names no source commit", result.stderr)
                self.assertFalse(self.builds(calls))

    def test_commit_off_main_is_refused_even_behind_a_tag_named_main(self):
        result, calls, _ = self.verify(f"ghcr.io/x/rollout-client@{DIGEST}", self.labels(self.untrusted))
        self.assertEqual(result.returncode, 1)
        self.assertIn("is not on the main branch", result.stderr)
        self.assertFalse(self.builds(calls))

    def test_index_is_refused(self):
        result, calls, _ = self.verify(
            f"ghcr.io/x/rollout-client@{DIGEST}", self.labels(self.trusted),
            media_type="application/vnd.oci.image.index.v1+json",
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("not a single-platform image manifest", result.stderr)
        self.assertFalse(self.builds(calls))

    def test_large_image_of_an_older_table_is_refused(self):
        table = self.repo / "scripts/affected-release-images.py"
        table.write_text(table.read_text() + 'LARGE_IMAGES = ("rollout-client",)\n')
        git(self.repo, "commit", "--quiet", "-am", "large")
        result, calls, _ = self.verify(
            f"ghcr.io/x/rollout-client@{DIGEST}", self.labels(git(self.repo, "rev-parse", "HEAD")))
        self.assertEqual(result.returncode, 1)
        self.assertIn("not supported", result.stderr)
        self.assertFalse(self.builds(calls))

    def test_unpinned_buildkit_is_refused(self):
        workflow = self.repo / ".github/workflows/release-images.yml"
        workflow.write_text(workflow.read_text().replace(
            WORKFLOW["env"]["BUILDKIT_IMAGE"], "moby/buildkit:latest"))
        git(self.repo, "commit", "--quiet", "-am", "unpinned")
        result, calls, _ = self.verify(
            f"ghcr.io/x/rollout-client@{DIGEST}", self.labels(git(self.repo, "rev-parse", "HEAD")))
        self.assertEqual(result.returncode, 1)
        self.assertIn("BUILDKIT_IMAGE", result.stderr)
        self.assertFalse([call for call in calls if call[:2] == ["buildx", "create"]])


if __name__ == "__main__":
    unittest.main()
