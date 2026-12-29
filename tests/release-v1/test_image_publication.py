from __future__ import annotations

import importlib.util
import json
import subprocess
import tempfile
import sys
from unittest.mock import patch
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/image-publication-manifest.py"
SPEC = importlib.util.spec_from_file_location("image_publication_manifest", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)
FINDER_SCRIPT = ROOT / "scripts/find-image-publication-run.py"
FINDER_SPEC = importlib.util.spec_from_file_location("find_image_publication_run", FINDER_SCRIPT)
FINDER = importlib.util.module_from_spec(FINDER_SPEC)
assert FINDER_SPEC.loader is not None
FINDER_SPEC.loader.exec_module(FINDER)


class ImagePublicationTests(unittest.TestCase):
    def record(self, image: str = "gateway", digest: str = "sha256:" + "a" * 64):
        return MODULE.record(
            image=f"ghcr.io/confidential-dot-ai/confidential-inference/{image}",
            pushed_digest=digest,
            reproducibility_digest=digest,
            source_commit="b" * 40,
            base_ref="v0.13.28-rc.2",
            base_ref_commit="c" * 40,
        )

    def test_record_proves_the_pushed_digest(self):
        value = self.record()
        self.assertEqual(value["images"][0], {
            "name": "ghcr.io/confidential-dot-ai/confidential-inference/gateway",
            "digest": "sha256:" + "a" * 64,
        })
        self.assertNotIn("releaseVersion", value)
        MODULE.validate(value)

    def test_record_rejects_a_different_pushed_digest(self):
        with self.assertRaisesRegex(MODULE.PublicationError, "differs"):
            MODULE.record(
                image="ghcr.io/confidential-dot-ai/confidential-inference/gateway",
                pushed_digest="sha256:" + "a" * 64,
                reproducibility_digest="sha256:" + "c" * 64,
                source_commit="b" * 40,
                base_ref="v0.13.28-rc.2",
                base_ref_commit="c" * 40,
            )

    def test_merge_requires_the_exact_selected_image_set(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            records = []
            for name, character in (("gateway", "a"), ("maintenance-gateway", "c")):
                path = root / f"{name}.json"
                path.write_text(json.dumps(self.record(name, "sha256:" + character * 64)))
                records.append(path)
            merged = MODULE.merge(records, ["gateway", "maintenance-gateway"])
            self.assertEqual(
                [entry["name"] for entry in merged["images"]],
                [
                    "ghcr.io/confidential-dot-ai/confidential-inference/gateway",
                    "ghcr.io/confidential-dot-ai/confidential-inference/maintenance-gateway",
                ],
            )
            with self.assertRaisesRegex(MODULE.PublicationError, "image set"):
                MODULE.merge(records, ["gateway"])

    def test_workflows_bind_publication_to_reproducibility_and_signing(self):
        images = (ROOT / ".github/workflows/release-images.yml").read_text()
        bundle = (ROOT / ".github/workflows/release-bundle.yml").read_text()
        self.assertIn("needs: [select-images, reproducibility]\n", images)
        self.assertIn("needs: [select-images, reproducibility-compare]\n", images)
        # Each clean build has its own runner; the first upload is what publish pushes.
        audit = images[images.index("  reproducibility:"):images.index("  reproducibility-compare:")]
        self.assertEqual(audit.count("docker/build-push-action"), 1)
        self.assertIn("if: inputs.publish && matrix.pass == 1", audit)
        self.assertIn("outputs.pass_matrix", audit)
        self.assertIn("needs: [select-images, publish]\n", images)
        self.assertEqual(images.count("--reproducibility-digest"), 1)
        self.assertEqual(images.count("--pushed-digest"), 1)
        # The SGLang engine and router images come from confidential-sglang.
        self.assertNotIn("sglang", images.replace("confidential-sglang", ""))
        self.assertIn("name: release-image-publication-${{ github.sha }}", images)
        self.assertNotIn("inputs.release_version", images)
        self.assertIn('select=(--tag "$RELEASE_TAG")', bundle)
        self.assertIn('--release-commit "$(git rev-parse HEAD)" \\\n            "${select[@]}" >> "$GITHUB_OUTPUT"', bundle)
        self.assertIn("scripts/find-image-publication-run.py", bundle)
        self.assertIn("name: ${{ steps.publication.outputs.artifact_name }}", bundle)
        self.assertIn("run-id: ${{ steps.publication.outputs.run_id }}", bundle)
        self.assertIn("--image-publication dist/image-publication-manifest.json", bundle)
        self.assertIn("dist/image-publication-manifest.json#Image publication evidence", bundle)
        self.assertNotIn("allowlist.json", bundle)
        self.assertNotIn("release-values.yaml", bundle)
        self.assertIn('"dist/ta-manifest.json#Trust Authority guest image manifest"', bundle)
        self.assertIn("            dist/ta-manifest.json\n", bundle)
        self.assertNotIn("--base-release", bundle)
        build = bundle[bundle.index("- name: build release"):]
        self.assertIn("GH_TOKEN: ${{ github.token }}", build[:build.index("run: |")])

    def test_only_a_release_tag_starts_a_release(self):
        import yaml
        workflow = yaml.safe_load((ROOT / ".github/workflows/release-bundle.yml").read_text())
        self.assertEqual(workflow[True], {"push": {"tags": ["v[0-9]*"]}})
        self.assertEqual(workflow["env"]["RELEASE_TAG"], "${{ github.ref_name }}")
        images = yaml.safe_load((ROOT / ".github/workflows/release-images.yml").read_text())
        self.assertEqual(set(images[True]), {"workflow_dispatch"})
        self.assertNotIn("single_build", (ROOT / ".github/workflows/release-images.yml").read_text())

    def test_build_requests_have_no_shared_cancellation_or_pending_slot(self):
        import yaml
        workflow = yaml.safe_load((ROOT / ".github/workflows/release-images.yml").read_text())
        # A shared group with cancel-in-progress false still replaces pending
        # runs. Every dispatch, including one from staging, must be independent.
        self.assertNotIn("concurrency", workflow)
        for name, job in workflow["jobs"].items():
            self.assertNotIn("concurrency", job, name)
        self.assertIn("github.run_id", workflow["jobs"]["reproducibility"]["steps"][3]["with"]["name"])

    def test_the_audit_builds_with_the_checked_buildx_binary(self):
        import yaml
        workflow = yaml.safe_load((ROOT / ".github/workflows/release-images.yml").read_text())
        self.assertRegex(workflow["env"]["BUILDX_SHA256"], r"\A[0-9a-f]{64}\Z")
        steps = workflow["jobs"]["reproducibility"]["steps"]
        setup = next(i for i, step in enumerate(steps) if "docker/setup-buildx-action@" in step.get("uses", ""))
        self.assertIn('echo "$BUILDX_SHA256  /tmp/docker-buildx" | sha256sum --check --strict', steps[setup - 1]["run"])
        # A version would make the action download another binary.
        self.assertNotIn("version", steps[setup]["with"])
        self.assertIs(steps[setup]["with"]["cache-binary"], False)

    def test_publication_installs_the_pinned_validator_before_use(self):
        import yaml
        workflow = yaml.safe_load((ROOT / ".github/workflows/release-images.yml").read_text())
        for job in ("publish", "publication-manifest"):
            with self.subTest(job=job):
                steps = workflow["jobs"][job]["steps"]
                install = next(i for i, step in enumerate(steps) if "pip install" in step.get("run", ""))
                command = steps[install]["run"]
                self.assertIn("python3 -I -B -m pip install --require-hashes --only-binary=:all:", command)
                self.assertIn("--requirement scripts/requirements-release-signing.txt", command)
                use = next(i for i, step in enumerate(steps)
                           if "scripts/image-publication-manifest.py" in step.get("run", ""))
                self.assertLess(install, use)
                if job == "publish":
                    self.assertLess(install, next(i for i, step in enumerate(steps)
                                                  if "crane push " in step.get("run", "")))

    def test_images_publish_the_audited_archive(self):
        images = (ROOT / ".github/workflows/release-images.yml").read_text()
        publish = images[images.index("\n  publish:\n"):images.index("  publication-manifest:")]
        self.assertIn("needs: [select-images, reproducibility-compare]\n", publish)
        self.assertIn("name: release-oci-${{ matrix.image }}", publish)
        self.assertIn("crane push /tmp/layout", publish)
        self.assertIn("sha256sum --check --strict", publish)
        self.assertNotIn("docker/build-push-action", publish)

    def test_publication_schema_is_valid(self):
        import jsonschema
        schema = json.loads((ROOT / "api/image-publication-manifest.schema.json").read_text())
        jsonschema.Draft202012Validator.check_schema(schema)


def run_response(runs: dict[int, str], artifacts: dict[str, list[int]], tag_message: str | None = None,
                 branch: str = "main"):
    """A GitHub API stub: successful release-images runs on `branch` by id and head commit.

    With tag_message, the release tag is annotated with that message.
    """
    def response(url):
        if "/git/ref/tags/" in url:
            return {"object": {"type": "tag" if tag_message is not None else "commit", "sha": "1" * 40}}
        if "/git/tags/" in url:
            return {"message": tag_message}
        if "actions/artifacts" in url:
            name = url.split("name=", 1)[1].split("&", 1)[0]
            return {"artifacts": [
                {"name": name, "expired": False, "workflow_run": {"id": run_id}}
                for run_id in artifacts.get(name, [])
            ]}
        run_id = int(url.rsplit("/", 1)[-1])
        return {
            "event": "workflow_dispatch",
            "path": ".github/workflows/release-images.yml",
            "conclusion": "success",
            "head_branch": branch,
            "head_sha": runs[run_id],
            "repository": {"full_name": "confidential-dot-ai/confidential-inference"},
        }
    return response


class PublicationRunLookupTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.repo = Path(self.temporary.name)
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "user.name", "Test")
        # image: changes the gateway; docs: changes no image.
        self.image = self.commit("images/gateway/Dockerfile", "FROM scratch\n")
        self.docs = self.commit("docs/notes.md", "notes\n")
        self.head = self.commit("docs/notes.md", "more notes\n")
        self.git("update-ref", "refs/remotes/origin/main", self.head)
        self.original = FINDER.gh_api

    def tearDown(self):
        FINDER.gh_api = self.original
        self.temporary.cleanup()

    def git(self, *args: str) -> str:
        return subprocess.check_output(["git", *args], cwd=self.repo, text=True).strip()

    def commit(self, path: str, text: str) -> str:
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        self.git("add", ".")
        self.git("commit", "-qm", path)
        return self.git("rev-parse", "HEAD")

    def find(self, runs, artifacts):
        FINDER.gh_api = run_response(runs, artifacts)
        return FINDER.find_nearest("confidential-dot-ai/confidential-inference", self.head, self.repo)

    def test_the_release_commit_uses_its_own_evidence(self):
        name = FINDER.artifact_name(self.head)
        self.assertEqual(self.find({73: self.head}, {name: [73]}), (self.head, 73))

    def test_a_later_commit_without_image_changes_uses_the_earlier_evidence(self):
        name = FINDER.artifact_name(self.image)
        self.assertEqual(self.find({73: self.image}, {name: [73]}), (self.image, 73))

    def test_the_walk_stops_at_an_image_change_without_evidence(self):
        with self.assertRaisesRegex(FINDER.LookupError, "changes an image build input"):
            self.find({}, {})

    def test_a_selector_change_alone_keeps_the_earlier_evidence(self):
        selector = self.commit("scripts/affected-release-images.py", "# changed\n")
        name = FINDER.artifact_name(self.image)
        FINDER.gh_api = run_response({73: self.image}, {name: [73]})
        self.assertEqual(FINDER.find_nearest("confidential-dot-ai/confidential-inference", selector, self.repo), (self.image, 73))

    def test_main_build_survives_reviewed_publication_tool_changes(self):
        tip = self.commit(".github/workflows/release-images.yml", "# updated publication controls\n")
        name = FINDER.artifact_name(self.image)
        FINDER.gh_api = run_response({73: self.image}, {name: [73]}, branch="main")
        self.assertEqual(FINDER.find_nearest(
            "confidential-dot-ai/confidential-inference", tip, self.repo,
            branches=("main", "release/10.3")), (self.image, 73))

    def test_signing_and_product_tools_do_not_expire_line_image_evidence(self):
        self.commit("scripts/bump-c8s.py", "# unrelated product command\n")
        tip = self.commit("scripts/build-release-manifest.py", "# reviewed signing change\n")
        name = FINDER.artifact_name(self.image)
        FINDER.gh_api = run_response({73: self.image}, {name: [73]}, branch="release/10.3")
        self.assertEqual(FINDER.find_nearest(
            "confidential-dot-ai/confidential-inference", tip, self.repo,
            branches=("main", "release/10.3")), (self.image, 73))

    def test_a_run_named_main_must_be_on_the_main_history(self):
        tip = self.commit("images/gateway/Dockerfile", "FROM scratch\n# line only\n")
        name = FINDER.artifact_name(tip)
        FINDER.gh_api = run_response({73: tip}, {name: [73]}, branch="main")
        with self.assertRaisesRegex(FINDER.LookupError, "changes an image build input"):
            FINDER.find_nearest("confidential-dot-ai/confidential-inference", tip, self.repo,
                                branches=("main", "release/10.3"))
        self.git("update-ref", "-d", "refs/remotes/origin/main")
        with self.assertRaisesRegex(FINDER.LookupError, "origin/main"):
            FINDER.find_nearest("confidential-dot-ai/confidential-inference", tip, self.repo)

    def test_line_evidence_before_an_image_policy_fix_cannot_authorize_the_release(self):
        guarded = self.commit("scripts/check-image-build-output.sh", "# updated check\n")
        name = FINDER.artifact_name(self.image)
        FINDER.gh_api = run_response({73: self.image}, {name: [73]}, branch="release/10.3")
        with self.assertRaisesRegex(FINDER.LookupError, "changes an image build input"):
            FINDER.find_nearest("confidential-dot-ai/confidential-inference", guarded, self.repo,
                                branches=("main", "release/10.3"))

    def test_a_branch_run_is_trusted_only_by_a_build_of_that_branch(self):
        name = FINDER.artifact_name(self.head)
        repository = "confidential-dot-ai/confidential-inference"
        FINDER.gh_api = run_response({73: self.head}, {name: [73]}, branch="conf-inf-integration")
        with self.assertRaisesRegex(FINDER.LookupError, "changes an image build input"):
            FINDER.find_nearest(repository, self.head, self.repo)
        self.assertEqual(FINDER.find_nearest(repository, self.head, self.repo,
                                             branches=("main", "conf-inf-integration")), (self.head, 73))

    def test_tag_filters_run_branches_for_preview_and_signing(self):
        repository = "confidential-dot-ai/confidential-inference"
        name = FINDER.artifact_name(self.head)
        for option in ("--tag", "--proposed-tag"):
            for branch, success in (("main", True), ("release/10.3", True), ("release/10.4", False),
                                    ("review/v10.3", False), ("v10.3", False)):
                args = ["find", "--repository", repository, "--release-commit", self.head, option, "v10.3.8"]
                response = run_response({73: self.head}, {name: [73]}, branch=branch)
                original = FINDER.find_nearest

                def find(*args, **kwargs):
                    return original(*args, repo=self.repo, **kwargs)

                with self.subTest(branch=branch, option=option), patch.object(sys, "argv", args), \
                        patch.object(FINDER, "gh_api", side_effect=response), \
                        patch.object(FINDER, "find_nearest", side_effect=find), patch("sys.stderr"), patch("sys.stdout"):
                    self.assertEqual(FINDER.main(), 0 if success else 1)

    def test_duplicate_publication_runs_fail_closed(self):
        name = FINDER.artifact_name(self.docs)
        with self.assertRaisesRegex(FINDER.LookupError, "more than one"):
            self.find({73: self.docs, 74: self.docs}, {name: [73, 74]})

    def named(self, runs, artifacts, message):
        FINDER.gh_api = run_response(runs, artifacts, message)
        repository = "confidential-dot-ai/confidential-inference"
        selected = FINDER.named_run(repository, "v0.14.6-staging")
        return FINDER.find_nearest(repository, self.head, self.repo, selected_run=selected)

    def test_the_tag_selects_one_of_duplicate_runs(self):
        # Staging run 37609539592: a run by hand and a staging run of one
        # commit, with other bases.
        name = FINDER.artifact_name(self.docs)
        message = "Release v0.14.6-staging\n\nImage-Publication-Run: 74\n"
        self.assertEqual(self.named({73: self.docs, 74: self.docs}, {name: [73, 74]}, message), (self.docs, 74))

    def test_the_tag_cannot_name_an_untrusted_run(self):
        name = FINDER.artifact_name(self.docs)
        for runs, artifacts in (({73: self.docs, 74: self.docs}, {name: [73, 74]}),
                                ({73: self.docs, 75: self.image}, {name: [73, 75]})):
            with self.subTest(runs=runs), self.assertRaisesRegex(FINDER.LookupError, "not a trusted"):
                self.named(runs, artifacts, "Release\n\nImage-Publication-Run: 75\n")

    def test_a_tag_without_the_trailer_keeps_duplicates_closed(self):
        name = FINDER.artifact_name(self.docs)
        for message in ("Release v0.14.6-staging", None):
            with self.subTest(message=message), self.assertRaisesRegex(FINDER.LookupError, "more than one"):
                self.named({73: self.docs, 74: self.docs}, {name: [73, 74]}, message)

    def test_a_tag_that_names_two_runs_is_refused(self):
        with self.assertRaisesRegex(FINDER.LookupError, "more than one image publication run"):
            self.named({}, {}, "Release\n\nImage-Publication-Run: 73\nImage-Publication-Run: 74\n")

    def test_a_run_at_another_commit_is_ignored(self):
        name = FINDER.artifact_name(self.head)
        self.assertEqual(self.find({72: self.docs, 73: self.head}, {name: [72, 73]}), (self.head, 73))


if __name__ == "__main__":
    unittest.main()
