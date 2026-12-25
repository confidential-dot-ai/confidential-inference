"""Backports use the entire merged change and never push to a release branch."""

import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("backport", ROOT / "scripts/backport.py")
backport = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(backport)


class BackportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name) / "source"
        self.repo.mkdir()
        conf = Path(temp.name) / "config"
        env = patch.dict(os.environ, GIT_CONFIG_GLOBAL=str(conf), GIT_CONFIG_NOSYSTEM="1")
        env.start()
        self.addCleanup(env.stop)
        self.git("init", "-qb", "main")
        self.git("config", "--global", "user.email", "test@example.com")
        self.git("config", "--global", "user.name", "Test")
        self.git("config", "--global", f"url.{self.repo}.insteadOf",
                 f"https://github.com/{backport.release_line.REPOSITORY}.git")
        self.base = self.save("base")
        self.git("branch", "release/1.2")
        self.source = self.save("fix")
        self.git("update-ref", "refs/pull/42/head", self.source)
        self.pr = {
            "merged": True, "base": {"ref": "main", "sha": self.base},
            "head": {"sha": self.source}, "merge_commit_sha": self.source,
            "labels": [{"name": "backport/1.2"}],
        }
        api = patch.object(backport.release_line, "api", return_value=self.pr)
        api.start()
        self.addCleanup(api.stop)
        guard = patch.object(backport.release_line, "check_branch")
        self.guard = guard.start()
        self.addCleanup(guard.stop)

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, text=True).strip()

    def save(self, path):
        (self.repo / path).write_text("fix\n")
        self.git("add", path)
        self.git("commit", "-qm", path)
        return self.git("rev-parse", "HEAD")

    def test_requires_matching_label_and_merged_main_pr(self):
        for changes in ({"merged": False}, {"labels": [{"name": "backport/2.0"}]},
                        {"base": {"ref": "other"}}, {"merge_commit_sha": "HEAD"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                backport.source_commit({**self.pr, **changes}, "1.2")

    def test_no_partial_rebased_backport(self):
        last = self.save("other-fix")
        self.pr["head"]["sha"] = self.pr["merge_commit_sha"] = last
        self.git("update-ref", "refs/pull/42/head", last)
        with self.assertRaisesRegex(ValueError, "complete PR"):
            backport.backport(42, "1.2", publish=False)

    def test_squash_on_an_updated_file_requires_the_exact_whole_change(self):
        path = self.repo / "input"
        original = "".join(f"line {i}\n" for i in range(20))

        def edit(text):
            path.write_text(text)
            self.git("add", "input")
            self.git("commit", "-qm", "edit")
            return self.git("rev-parse", "HEAD")

        start = edit(original)
        self.git("branch", "-f", "release/1.2", start)
        self.git("switch", "-qc", "topic")
        fix = original.replace("line 15\n", "line 15 fixed\n")
        head = edit(fix)
        self.git("update-ref", "refs/pull/42/head", head)
        self.git("switch", "-q", "main")
        self.pr["base"]["sha"] = edit("unrelated\n" + original)
        self.pr["head"]["sha"] = head
        self.pr["merge_commit_sha"] = edit("unrelated\n" + fix)
        backport.backport(42, "1.2", publish=False)

        self.git("switch", "-qc", "extra", self.pr["base"]["sha"])
        self.pr["merge_commit_sha"] = edit("unrelated\n" + fix + "extra\n")
        self.git("branch", "-f", "main", self.pr["merge_commit_sha"])
        with self.assertRaisesRegex(ValueError, "complete PR"):
            backport.backport(42, "1.2", publish=False)

    def test_preview_has_no_remote_writes(self):
        before = self.git("show-ref")
        backport.backport(42, "1.2", publish=False)
        self.guard.assert_called_once_with("release/1.2", self.base)
        self.assertEqual(self.git("show-ref"), before)

    def test_publication_pushes_only_topic_branch(self):
        original = subprocess.run
        calls = []

        def intercept(cmd, *args, **kwargs):
            if cmd[0] == "gh":
                calls.append(cmd)
                return
            return original(cmd, *args, **kwargs)

        with patch.object(subprocess, "run", side_effect=intercept):
            backport.backport(42, "1.2", publish=True)
        self.assertEqual(self.git("rev-parse", "release/1.2"), self.base)
        self.assertIn(self.source, self.git("log", "-1", "--format=%B", "backport/1.2/pr-42"))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:3], ("gh", "pr", "create"))
        self.assertEqual(calls[0][5:9], ("--base", "release/1.2", "--head", "backport/1.2/pr-42"))
