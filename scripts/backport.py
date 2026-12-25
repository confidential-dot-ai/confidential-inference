#!/usr/bin/env python3
"""Try a labeled, merged main fix on a protected release line. Pass --open to open a PR."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.append(str(Path(__file__).resolve().parent))
import release_line


def source_commit(pr: dict, line: str) -> str:
    branch = "release/" + line
    if not release_line.LINE.fullmatch(branch):
        raise ValueError("use a numeric line X.Y")
    if not pr["merged"] or pr["base"]["ref"] != "main":
        raise ValueError("the source PR must be merged to main")
    if f"backport/{line}" not in {label["name"] for label in pr["labels"]}:
        raise ValueError(f"the source PR needs the backport/{line} label")
    commit = pr["merge_commit_sha"]
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("invalid merge commit")
    return commit


def backport(number: int, line: str, *, publish: bool) -> None:
    if number < 1:
        raise ValueError("use a positive PR number")
    repo = release_line.REPOSITORY
    pr = release_line.api(f"pulls/{number}")
    commit = source_commit(pr, line)
    target = "release/" + line
    topic = f"backport/{line}/pr-{number}"
    # A conflict or failed preview must leave the operator's checkout alone.
    with tempfile.TemporaryDirectory() as work:
        def run(*cmd):
            subprocess.run(cmd, check=True, cwd=work)

        def git(*args):
            return subprocess.check_output(["git", *args], cwd=work).strip()

        run("git", "clone", "-q", "--no-checkout", "--filter=blob:none", "--no-tags",
            f"https://github.com/{repo}.git", ".")
        tip = git("rev-parse", f"refs/remotes/origin/{target}").decode()
        release_line.check_branch(target, tip)
        run("git", "merge-base", "--is-ancestor", commit, "refs/remotes/origin/main")
        run("git", "fetch", "-q", "origin", f"refs/pull/{number}/head")
        if git("rev-parse", "FETCH_HEAD").decode() != pr["head"]["sha"]:
            raise ValueError("the PR head changed, review the source again")
        # Replay each change on the other's base. Both trees must match.
        # This allows unrelated edits in the same file. The reverse check
        # catches a rebase where merge_commit_sha is only the last change.
        base = git("merge-base", pr["base"]["sha"], "FETCH_HEAD").decode()
        parent = commit + "^"
        merge = ("merge-tree", "--write-tree", "--merge-base")
        if (git(*merge, base, parent, "FETCH_HEAD") != git("rev-parse", commit + "^{tree}")
                or git(*merge, parent, base, commit) != git("rev-parse", "FETCH_HEAD^{tree}")):
            raise ValueError("the complete PR does not match one commit, backport it manually")
        run("git", "switch", "-qc", topic, tip)
        run("git", "cherry-pick", "-x", commit)
        run("git", "diff", "--stat", tip, "HEAD")
        if not publish:
            print("Preview only. Use --open to push the topic branch and open a PR.")
            return
        run("git", "push", "origin", f"HEAD:refs/heads/{topic}")
        run("gh", "pr", "create", "--repo", repo, "--base", target, "--head", topic,
            "--title", f"[{target}] Backport #{number}",
            "--body", f"Backports #{number} ({commit}) to `{target}`. Review and test this line independently.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pr", type=int)
    parser.add_argument("line", help="X.Y")
    parser.add_argument("--open", action="store_true", help="push a topic branch and create the backport PR")
    args = parser.parse_args()
    try:
        backport(args.pr, args.line, publish=args.open)
    except (ValueError, KeyError, TypeError, OSError, subprocess.CalledProcessError) as error:
        print(f"backport: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
