"""Run the release preflight against local Git refs and stub external services."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class PreflightTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = root = Path(temporary.name)
        self.env = dict(os.environ, GIT_CONFIG_GLOBAL=str(root / "config"), GIT_CONFIG_NOSYSTEM="1",
                        PATH=f"{root}:{os.environ['PATH']}", EVENTS=str(root / "events"))
        self.env.pop("GIT_CONFIG_COUNT", None)

        def git(*args):
            return subprocess.check_output(["git", *args], env=self.env, cwd=root, text=True).strip()

        git("init", "-qb", "main")
        git("config", "user.name", "Test")
        git("config", "user.email", "test@example.com")
        for repo in ("confidential-inference", "confidential-kubernetes"):
            git("config", "--global", "--add", f"url.{root.as_uri()}.insteadOf",
                f"https://github.com/confidential-dot-ai/{repo}.git")
        (root / "scripts").mkdir()
        (root / "release").mkdir()
        (root / "gh").write_text("""#!/bin/sh
set -eu
test "$1 $2 $3" = "run download 42"
while [ "$1" != "--dir" ]; do shift; done
mkdir -p "$2"
touch "$2/image-publication-manifest.json"
""")
        (root / "gh").chmod(0o755)
        git("add", "gh")
        git("commit", "-qm", "C8s input")
        c8s = git("rev-parse", "HEAD")
        (root / "release/spec.yaml").write_text(f'c8s: {{sourceCommit: "{c8s}"}}\n')
        (root / "scripts/release_line.py").write_text("""
import os, sys
assert sys.argv[1:] == ["--tag", "v1.2.3", "--commit", os.environ["TIP"]]
with open(os.environ["EVENTS"], "a") as out:
    print("authorize", file=out)
""")
        for name in ("find-image-publication-run", "image-publication-manifest", "verify-c8s-admission-source",
                     "build-release-manifest", "check-public-images"):
            (root / f"scripts/{name}.py").write_text("""
import os, sys, subprocess
from pathlib import Path
assert sys.flags.isolated and sys.flags.dont_write_bytecode
assert str(Path.cwd()) not in sys.path and str(Path.cwd() / "scripts") not in sys.path
assert subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() == os.environ["TIP"]
step = Path(__file__).stem + (" --check" if "--check" in sys.argv else "")
with open(os.environ["EVENTS"], "a") as out:
    print(step, file=out)
if step == os.getenv("FAIL_AT"):
    sys.exit(1)
if step == "find-image-publication-run":
    assert sys.argv[-4:] == ["--proposed-tag", "v1.2.3", "--proposed-run", "42"]
    print("run_id=42")
    print("artifact_name=release-image-publication-" + "a" * 40)
if step == "image-publication-manifest":
    assert Path(sys.argv[-1]).is_file()
""")
        git("add", "scripts", "release")
        git("commit", "-qm", "Line tip")
        self.env["TIP"] = git("rev-parse", "HEAD")
        git("branch", "release/1.2")
        (root / "scripts/build-release-manifest.py").write_text('raise RuntimeError("wrong source")')
        git("commit", "-qam", "Later main change")

    def preflight(self, fail_at=""):
        return subprocess.run(["bash", ROOT / "scripts/preflight-release.sh", "v1.2.3", self.env["TIP"], "42"],
                              cwd=self.root, env=dict(self.env, FAIL_AT=fail_at), capture_output=True, text=True)

    def test_builds_exact_tip_twice_before_final_authorization(self):
        result = self.preflight()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "events").read_text().splitlines(), [
            "authorize", "find-image-publication-run", "image-publication-manifest",
            "verify-c8s-admission-source", "build-release-manifest", "build-release-manifest --check",
            "check-public-images", "authorize"])

    def test_stops_on_bad_image_evidence_or_failed_build_check(self):
        for step in ("find-image-publication-run", "verify-c8s-admission-source",
                     "build-release-manifest --check", "check-public-images"):
            with self.subTest(step=step):
                self.assertNotEqual(self.preflight(step).returncode, 0)
                self.assertEqual((self.root / "events").read_text().splitlines()[-1], step)
