"""Exercise the same release policy before and after a tag push, using real local Git refs."""

from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("release_line", ROOT / "scripts/release_line.py")
policy = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(policy)

RULES = [
    {"type": kind} for kind in ("creation", "deletion", "non_fast_forward", "required_linear_history")
] + [
    {"type": "pull_request", "parameters": {
        "required_approving_review_count": 1,
        "dismiss_stale_reviews_on_push": True,
        "require_last_push_approval": True,
        "required_review_thread_resolution": True,
    }},
    {"type": "required_status_checks", "parameters": {
        "strict_required_status_checks_policy": True,
        "required_status_checks": [{"context": name, "integration_id": 15368} for name in ("pr", "tests")],
    }},
]


class ProtectionTests(unittest.TestCase):
    def test_only_canonical_versions(self):
        for tag, branch in (("v0.0.0", "release/0.0"), ("v12.34.56", "release/12.34")):
            self.assertEqual(policy.branch_for(tag), branch)
        for tag in ("v01.1.1", "v1.02.1", "v0.2.03", "v1.0", "v1.0.0-rc.1", "v1.0.0-staging",
                    "v1.0.0\n", "v１.2.3", "v1x0x1", "v1.0.0/../main"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                policy.branch_for(tag)

    def test_missing_or_weakened_protection_fails(self):
        policy.require_protection(RULES)
        for pos in range(len(RULES)):
            with self.subTest(rule=RULES[pos]["type"]), self.assertRaises(ValueError):
                policy.require_protection(RULES[:pos] + RULES[pos+1:])
        for index in (-1, -2):
            for key in RULES[index]["parameters"]:
                rules = copy.deepcopy(RULES)
                rules[index]["parameters"][key] = [] if key == "required_status_checks" else False
                with self.subTest(parameter=key), self.assertRaises(ValueError):
                    policy.require_protection(rules)
        for check in (0, 1):
            rules = copy.deepcopy(RULES)
            rules[-1]["parameters"]["required_status_checks"][check]["integration_id"] = 123
            with self.assertRaises(ValueError):
                policy.require_protection(rules)

    def test_image_dispatch_filters(self):
        for ref in ("refs/tags/main", "refs/heads/feature", "refs/heads/release/1.x",
                    "refs/tags/release/1.2", "refs/heads/release/1.2-extra", "refs/heads/release/01.2"):
            with self.subTest(ref=ref), patch.object(sys, "argv", ["check", "--commit", "a"*40, "--image-ref", ref]), \
                    patch.object(policy, "api", side_effect=AssertionError), patch("sys.stderr"):
                self.assertEqual(policy.main(), 1)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        old = os.getcwd()
        os.chdir(temporary.name)
        self.addCleanup(os.chdir, old)
        env = patch.dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        env.start()
        self.addCleanup(env.stop)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "user.name", "Test")
        self.git("config", f"url.{Path.cwd()}.insteadOf", f"https://github.com/{policy.REPOSITORY}.git")
        self.save(".github/workflows/pr.yml", "on: pull_request\n")
        self.main = self.save("scripts/release_line.py", (ROOT / "scripts/release_line.py").read_text())
        self.git("update-ref", "refs/remotes/origin/main", self.main)
        self.git("switch", "-qc", "release/12.34")
        self.tip = self.save("chart")
        self.git("switch", "-q", "main")
        self.rules = copy.deepcopy(RULES)

        def lookup(path):
            if path == "git/ref/heads/main":
                return {"object": {"sha": self.main}}
            if path == "git/ref/heads/release/12.34":
                return {"ref": "refs/heads/release/12.34", "object": {"type": "commit", "sha": self.tip}}
            if path == "rules/branches/release%2F12.34":
                return self.rules
            raise ValueError("unknown ref")

        mock = patch.object(policy, "api", side_effect=lookup)
        mock.start()
        self.addCleanup(mock.stop)

    def git(self, *args):
        return subprocess.check_output(["git", *args], text=True).strip()

    def save(self, filename, content="test\n"):
        path = Path(filename)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        self.git("add", filename)
        self.git("commit", "-qm", filename)
        return self.git("rev-parse", "HEAD")

    def test_accepts_protected_branch_ahead_of_main_and_annotated_tag(self):
        policy.authorize("v12.34.5", self.tip, pushed=False)
        self.git("tag", "-a", "v12.34.5", "-m", "signed bundle", self.tip)
        policy.authorize("v12.34.5", self.tip, pushed=True)
        with self.assertRaisesRegex(ValueError, "already exists"):
            policy.authorize("v12.34.5", self.tip, pushed=False)

    def test_rejects_another_line_stale_tip_or_tag_on_main(self):
        for tag, commit in (("v12.35.5", self.tip), ("v12.34.5", self.main), ("v12.34.5", "HEAD")):
            with self.subTest(tag=tag, commit=commit), self.assertRaises(ValueError):
                policy.authorize(tag, commit, pushed=False)
        self.git("tag", "v12.34.5", self.main)
        with self.assertRaisesRegex(ValueError, "pushed tag"):
            policy.authorize("v12.34.5", self.tip, pushed=True)

    def test_old_staging_chart_version_is_reserved(self):
        self.git("tag", "v12.34.5-staging", self.tip)
        with self.assertRaisesRegex(ValueError, "staging tag"):
            policy.authorize("v12.34.5", self.tip, pushed=False)

    def test_no_signing_under_stale_policy_or_mismatched_workflow(self):
        self.save(".github/workflows/release-bundle.yml")
        with self.assertRaisesRegex(ValueError, "clean checkout"):
            policy.authorize("v12.34.5", self.tip, pushed=False)
        self.main = self.git("rev-parse", "HEAD")
        with self.assertRaisesRegex(ValueError, "release-bundle.yml"):
            policy.authorize("v12.34.5", self.tip, pushed=False)

    def test_existing_workflows_must_match_main_before_signing_or_publishing_images(self):
        workflow = ".github/workflows/pr.yml"
        for operation in ("change", "delete", "rename"):
            with self.subTest(operation=operation):
                self.git("switch", "-q", "--detach", "release/12.34")
                if operation == "change":
                    self.save(workflow, "on: workflow_dispatch\npermissions: write-all\n")
                else:
                    if operation == "rename":
                        self.git("mv", workflow, ".github/workflows/renamed.yml")
                    else:
                        self.git("rm", "-q", workflow)
                    self.git("commit", "-qm", operation)
                self.tip = self.git("rev-parse", "HEAD")
                self.git("switch", "-q", "main")
                self.assertIn(workflow, policy.policy_changes(self.main, self.tip))
                with self.assertRaisesRegex(ValueError, "pr.yml"):
                    policy.authorize("v12.34.5", self.tip, pushed=False)
                args = ["guard", "--image-ref", "refs/heads/release/12.34", "--commit", self.tip]
                with patch.object(sys, "argv", args), patch("sys.stderr"):
                    self.assertEqual(policy.main(), 1)

    def test_cannot_change_which_application_inputs_require_new_images(self):
        for path in ("scripts/affected-release-images.py", "scripts/build-release-manifest.py",
                     "scripts/release_spec.py", "scripts/confidential_sglang_release.py",
                     "scripts/c8s_release.py", "api/image-publication-manifest.schema.json", "scripts/recipe-values.py"):
            with self.subTest(path=path):
                self.git("switch", "-q", "release/12.34")
                self.tip = self.save(path)
                self.git("switch", "-q", "main")
                with self.assertRaisesRegex(ValueError, path):
                    policy.authorize("v12.34.5", self.tip, pushed=False)

    def test_unreviewed_modules_and_image_checks_stop_preflight_before_download(self):
        # Feed the shell preflight the same local refs and protection rules.
        # Its real authorization script must exit before cloning the product.
        gh = Path("gh")
        gh.write_text("""#!/bin/sh
set -eu
case "$2" in
  */git/ref/heads/main) echo "$MAIN_REF" ;;
  */git/ref/heads/release/12.34) echo "$LINE_REF" ;;
  */rules/branches/release%2F12.34) echo "$RULES" ;;
  *) exit 2 ;;
esac
""")
        gh.chmod(0o755)
        for path in ("scripts/json.py", "scripts/release_signature/__init__.py", "scripts/c8s_release/__init__.py",
                     "scripts/release_spec.so", "scripts/__pycache__/release_spec.cpython-312.pyc",
                     "yaml.py", "pip.py", "scripts/check-image-build-output.sh",
                     "scripts/ci/__init__.py", ".gitattributes", "dist/release-bundle.json",
                     ".github/workflows/unreviewed.yml", ".github/actions/local/action.yml",
                     "scripts/render-allowlist.py", "scripts/generate-release-allowlist.py"):
            with self.subTest(path=path):
                self.git("switch", "-q", "--detach", "release/12.34")
                self.tip = self.save(path)
                self.git("switch", "-q", "main")
                self.assertIn(path, policy.policy_changes(self.main, self.tip, repo="scripts"))
                with self.assertRaisesRegex(ValueError, "backport the current release policy"):
                    policy.authorize("v12.34.5", self.tip, pushed=True)
                env = dict(os.environ, PATH=f"{Path.cwd()}:{os.environ['PATH']}",
                           MAIN_REF=json.dumps(policy.api("git/ref/heads/main")),
                           LINE_REF=json.dumps(policy.api("git/ref/heads/release/12.34")),
                           RULES=json.dumps(RULES))
                result = subprocess.run(["bash", ROOT / "scripts/preflight-release.sh",
                                         "v12.34.5", self.tip, "42"], env=env, text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(path, result.stderr)

    def test_all_image_publication_scripts_are_checked_for_evidence_reuse(self):
        workflow = (ROOT / ".github/workflows/release-images.yml").read_text()
        scripts = set(re.findall(r"scripts/[a-zA-Z0-9._/-]+", workflow))
        # This one comes from main, never the source of the image build.
        self.assertIn("git show refs/remotes/origin/main:scripts/release_line.py", workflow)
        scripts.remove("scripts/release_line.py")
        self.assertTrue(scripts)
        self.assertFalse(scripts - set(policy.IMAGE_POLICY))
        self.assertIn("scripts/release_spec.py", policy.IMAGE_POLICY)
        self.assertFalse(set(policy.IMAGE_POLICY) & policy.PRODUCT_COMMANDS)

    def test_product_inputs_and_standalone_commands_can_differ(self):
        self.git("switch", "-q", "release/12.34")
        for path in ("helm/chart.yaml", "recipes/older/recipe.yaml", "release/spec.yaml",
                     "release/inputs/pin.json", "services/gateway/src/main.rs", "images/gateway/Dockerfile",
                     "api/gateway-inference.openapi.json", *sorted(policy.PRODUCT_COMMANDS)):
            self.tip = self.save(path)
        self.git("switch", "-q", "main")
        policy.authorize("v12.34.5", self.tip, pushed=False)

    def test_image_publication_requires_policy_parity_before_the_first_build(self):
        args = ["guard", "--image-ref", "refs/heads/release/12.34", "--commit", self.tip]
        with patch.object(sys, "argv", args):
            self.assertEqual(policy.main(), 0)
        self.git("switch", "-q", "release/12.34")
        self.tip = self.save("scripts/check-image-build-output.sh")
        args[-1] = self.tip
        with patch.object(sys, "argv", args), patch("sys.stderr"):
            self.assertEqual(policy.main(), 1)

    def test_protection_is_checked_again_after_a_push(self):
        policy.authorize("v12.34.5", self.tip, pushed=False)
        self.git("tag", "v12.34.5", self.tip)
        self.rules.pop()
        with self.assertRaisesRegex(ValueError, "independent PR"):
            policy.authorize("v12.34.5", self.tip, pushed=True)
