#!/usr/bin/env python3
"""Check a proposed release from a clean checkout of the current main branch."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from urllib.parse import quote

REPOSITORY = "confidential-dot-ai/confidential-inference"
NUMBER = r"(?:0|[1-9][0-9]*)"
LINE = re.compile(rf"release/{NUMBER}\.{NUMBER}")
TAG = re.compile(rf"v({NUMBER}\.{NUMBER})\.({NUMBER})")
ACTIONS_APP = 15368
# Publication uses isolated Python, explicit files and the guard from main.
# Changes to signing tools alone do not invalidate earlier image evidence.
IMAGE_POLICY = (
    ".github/workflows/release-images.yml",
    ".gitattributes",
    "api/.gitattributes",
    "scripts/.gitattributes",
    "api/image-publication-manifest.schema.json",
    "scripts/affected-release-images.py",
    "scripts/release_spec.py",
    "scripts/image-publication-manifest.py",
    "scripts/requirements-release-signing.txt",
    "scripts/check-image-build-output.sh",
)
# Check the entire Python search directory, including new packages, bytecode,
# extension modules and file modes before signing.
POLICY = (
    *IMAGE_POLICY,
    ".github/workflows/release-bundle.yml",
    "release/.gitattributes",
    "scripts",
    "release/trust",
    "dist",
    ":(top,glob)*.py",
    ":(top,glob)*.pyc",
    ":(top,glob)*.so",
    "api/release-manifest.schema.json",
    "api/release-manifest-v2.schema.json",
)
# Standalone deployment and test commands. None is importable as a Python
# module or called by the release tools. Match exact paths, never subtrees.
PRODUCT_COMMANDS = frozenset({
    "scripts/bump-c8s.py",
    "scripts/check-c8s-admission.py",
    "scripts/ci",
    "scripts/fetch-node-manifest.py",
    "scripts/gateway-harness-ci.py",
    "scripts/generate-release-allowlist.py",
    "scripts/kernel-cache-manifest.py",
    "scripts/smoke-images.py",
    "scripts/validate-kubernetes.sh",
})


def branch_for(tag: str) -> str:
    match = TAG.fullmatch(tag)
    if not match:
        raise ValueError("use a release tag vX.Y.Z without leading zeros or suffixes")
    return "release/" + match[1]


def api(path: str):
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{REPOSITORY}/{path}"]))


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True).strip()


def require_protection(rules: list[dict]) -> None:
    required = {"creation", "deletion", "non_fast_forward", "required_linear_history"}
    missing = required - {rule["type"] for rule in rules}
    if missing:
        raise ValueError(f"missing release branch rules: {', '.join(sorted(missing))}")
    reviews = False
    checks = set()
    for rule in rules:
        params = rule.get("parameters", {})
        if rule["type"] == "pull_request":
            reviews |= (
                params.get("required_approving_review_count", 0) >= 1
                and params.get("dismiss_stale_reviews_on_push") is True
                and params.get("require_last_push_approval") is True
                and params.get("required_review_thread_resolution") is True
            )
        if rule["type"] == "required_status_checks" and params.get("strict_required_status_checks_policy"):
            checks.update(c["context"] for c in params["required_status_checks"]
                          if c.get("integration_id") == ACTIONS_APP)
    if not reviews or not {"pr", "tests"} <= checks:
        raise ValueError("require independent PR review, resolved threads and current GitHub Actions pr and tests")


def check_branch(branch: str, commit: str) -> None:
    if not LINE.fullmatch(branch):
        raise ValueError("use a numeric release/X.Y branch")
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("supply the full lowercase commit SHA")
    ref = api("git/ref/heads/" + branch)
    if (ref["ref"] != "refs/heads/" + branch or ref["object"]["type"] != "commit"
            or ref["object"]["sha"] != commit):
        raise ValueError(f"the commit must be the current tip of {branch}")
    require_protection(api("rules/branches/" + quote(branch, safe="")))


def policy_changes(policy: str, commit: str, *, repo=".", images_only: bool = False) -> list[str]:
    """Compare Git objects, never the contents of an untrusted working tree."""
    root = subprocess.check_output(["git", "rev-parse", "--show-toplevel"], cwd=repo, text=True).rstrip("\n")

    def changes(paths, *options):
        diff = subprocess.check_output([
            "git", "diff", "--no-ext-diff", "--no-renames", "--ignore-submodules=none",
            "--name-only", "-z", *options, policy, commit, "--", *paths,
        ], cwd=root)
        return set(diff.decode().split("\0")) - {""}

    if images_only:
        return sorted(changes(IMAGE_POLICY))
    # Keep product CI independent, but never introduce a new workflow only
    # on the branch that will supply the release tag.
    added = changes([".github/workflows"], "--diff-filter=A")
    return sorted(added | (changes(POLICY) - PRODUCT_COMMANDS))


def require_policy(branch: str, commit: str, *, checkout: str = "HEAD") -> str:
    policy = api("git/ref/heads/main")["object"]["sha"]
    if git("rev-parse", checkout) != policy:
        raise ValueError("run from a clean checkout of the current main commit")
    changed = policy_changes(policy, commit)
    if changed:
        raise ValueError(f"backport the current release policy to {branch} first: {changed!r}")
    return policy


def authorize(tag: str, commit: str, *, pushed: bool) -> None:
    branch = branch_for(tag)
    check_branch(branch, commit)
    if git("status", "--porcelain", "--untracked-files=no"):
        raise ValueError("run from a clean checkout of the current main commit")
    policy = require_policy(branch, commit)

    refs = git("ls-remote", "--tags", "--refs", f"https://github.com/{REPOSITORY}.git",
               f"refs/tags/{tag}", f"refs/tags/{tag}-staging")
    tags = {ref: sha for sha, ref in (line.split() for line in refs.splitlines())}
    if f"refs/tags/{tag}-staging" in tags:
        raise ValueError("a staging tag already uses this chart version")
    ref = f"refs/tags/{tag}"
    if pushed:
        if (tags.get(ref) != git("rev-parse", "--verify", ref)
                or git("rev-parse", "--verify", ref + "^{commit}") != commit):
            raise ValueError("the pushed tag does not match the authorized commit")
    elif ref in tags:
        raise ValueError("the tag already exists, use a new version")
    print(f"{tag} at {commit} matches {branch} and release policy {policy}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--tag", help="Proposed or pushed vX.Y.Z tag")
    source.add_argument("--image-ref", help="Check a workflow dispatch source before image publication")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--pushed", action="store_true", help="verify the live tag in the signing workflow")
    args = parser.parse_args()
    try:
        if args.image_ref:
            if args.pushed or not args.image_ref.startswith("refs/heads/"):
                raise ValueError("image publication requires a branch dispatch")
            if args.image_ref != "refs/heads/main":
                branch = args.image_ref.removeprefix("refs/heads/")
                check_branch(branch, args.commit)
                require_policy(branch, args.commit, checkout="refs/remotes/origin/main")
        else:
            authorize(args.tag, args.commit, pushed=args.pushed)
    except (ValueError, KeyError, TypeError, OSError, subprocess.CalledProcessError) as error:
        print(f"release-line: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
