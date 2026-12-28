# Developer workflow

## 1. Overview

This repository contains the public Confidential Inference software and its
workload definitions. It produces framework releases that the private deployment
repository deploys.

Keep these concepts separate:

- A **source commit** is one version of the source code.
- An **artifact** is a built image or another fixed build output.
- A **framework release** (`vX.Y.Z`) is a signed record of the exact artifacts
  and dependencies that belong together.
- An **environment** is one configuration, for example `staging` or
  `production`. The deployment repository keeps it.
- A **deployment** is an immutable snapshot of one environment at one commit.
  It can run on a new cluster or replace a release on existing infrastructure.
- An **alias** (`staging`, `candidate`, or `production`) points to one
  deployment. Aliases are not source branches.

The public repository creates a release. It does not define which private
cluster receives that release or when that cluster receives production traffic.

## 2. Branch model

Start work on a short-lived branch from `main`. Review and merge it there.
Cut a branch for a minor version only when it is ready to stabilize.
Keep the branch while that version needs fixes.

| Name | What goes there | Example |
| --- | --- | --- |
| `main` | New development and fixes for future versions | The next feature |
| `release/X.Y` | Selected fixes for one supported version, each in a reviewed PR | `release/0.26` |
| `vX.Y.Z` | A permanent tag on the exact tip of the matching release branch | `v0.26.6` |
| `staging`, `candidate`, `production` | Deployment aliases in the deployment repository | Promote the same verified release |

A fix for 0.26 does not bring newer features from `main` into 0.26. Leave
other lines alone unless they need the fix. Never merge all of `main` into
a release branch. Never merge an entire maintenance branch back into `main`.

### Start a release line

1. Choose a reviewed commit on `main` for a new minor. To resume maintenance
   of an older version, verify its latest signed release and use the exact
   commit from `release-tag-commit.txt`. Check the tag resolves to it.
   Record the branch point, full commit SHA and source tag or parent
   branch in the line's first review.
2. A repository administrator checks that the `release-line-creation` and
   `release-line-protection` rules cover the numeric branch. Only an
   administrator can create the ref. Do this once per line, before any PRs.
3. Create `release/X.Y` at that commit. For example, to start maintenance
   from an already verified `v0.26.5`, run the following **only if the
   branch does not exist**. Never reset an existing line.

   ```sh
   git fetch --tags origin
   git push origin "$(git rev-parse 'refs/tags/v0.26.5^{commit}'):refs/heads/release/0.26"
   ```

4. Add the exact branch to the active `release-line-linear-history` ruleset.
   Keep the other lines in the rule. Older releases can contain historical
   merges, so apply this additional rule after creation. Create the label
   `backport/X.Y` for this line.
5. **Install the release policy first.** A historical tag can contain an
   older signing workflow. Merge the reviewed policy into `main`, then
   backport the workflows, local actions, signing tools, trust files, schemas
   and tests in a PR on the line. Leave product inputs on their own version.
   Before accepting product fixes or publishing images, verify the tip,
   all six branch protections and policy parity from a clean checkout of
   current `main`. For example, with `v0.26.6` as the planned next release,

   ```sh
   git fetch origin
   git switch --detach origin/main
   python3 -I scripts/release_line.py --image-ref refs/heads/release/0.26 \
     --commit "$(git rev-parse origin/release/0.26)"
   python3 -I scripts/release_line.py --tag v0.26.6 \
     --commit "$(git rev-parse origin/release/0.26)"
   ```

### Required branch protections

Check all six rules for the exact branch at setup and again before
tagging. Review the effective rules and the bypass lists in the active
rulesets. The automated check reads branch rules. It cannot certify who
can bypass them. Only the creation rule permits an administrator bypass.
Stop on missing protections, exclusions or unexpected bypass actors.

| Ruleset | Rule | Required behavior |
| --- | --- | --- |
| `release-line-creation` | `creation` | Restrict creation of numeric release branches to repository administrators. |
| `release-line-protection` | `pull_request` | Require one independent approval, dismiss stale approvals, require approval of the last push and resolve all review threads. Allow squash or rebase. |
| `release-line-protection` | `required_status_checks` | Require current `pr` and `tests` from GitHub Actions (app 15368). Enable strict checks for updates. |
| `release-line-protection` | `non_fast_forward` | Block force pushes. |
| `release-line-protection` | `deletion` | Block deletion. |
| `release-line-linear-history` | `required_linear_history` | Require linear history on the exact branch after creation. |

To retire a line, stop backports and lock updates. Keep the release history.

### Backport a fix

A backport applies one fix from `main` to an older version. Label the source
PR `backport/X.Y` only if that version needs the fix. After it merges, a
maintainer can use Git 2.43 or later, Python and an authenticated GitHub CLI. For example,
replace 123 with the merged PR number.

```sh
python3 -I scripts/backport.py 123 0.26          # preview in a temporary clone
python3 -I scripts/backport.py 123 0.26 --open   # open the PR against release/0.26
```

The label records intent. The command uses the maintainer's credentials.
It checks the complete PR against the merged change in both directions
and runs `git cherry-pick -x`. It never merges.
Review the diff, run the tests on that line and get independent approval.
If the pick conflicts or the source spans multiple commits, start a topic
branch at `origin/release/X.Y`, port the full fix by hand and link the
source PR. Include the regression test.

For an urgent production fix, start from the affected release line. Open
a linked PR for the equivalent change on `main` immediately. Track both
through review so the next minor keeps the fix. A live override also needs
a record in the deployment repository and a test that removes it safely.

## 3. Release model

The tag supplies the version. The workflow signs the release manifest. It
binds image digests, the chart, C8s and node image pins to the source commit.
No version bump commit or deployment setting is needed. Use a major version
for an incompatible change, a minor for compatible features, and a patch
for compatible fixes. Check the HTTP and streaming APIs, tools, authentication,
attestation evidence, release schemas and operator interfaces.

Only the release administrator or authorized release app may push a protected
version tag. GitHub loads the workflow from the tagged tree. The tag creator
must run the check in section 5 before the push. In the new workflow a
read-only job checks the live tag, branch tip and active protection rules
again. It runs the check from `main` and compares the signing controls
listed in `scripts/release_line.py` with that commit. If they differ, review
a policy backport before tagging. Never add a special case for one tag.
Only the signing job can request the signing token. Keep the existing
signature identity, C8s checks, image checks and publication checks.

### Supported formats

The shared signing tools must read every supported line's existing inputs.
The current worker and pair recipes use `confidential.ai/recipe/v2`.
The signer also reads older signed v1 manifests as base releases.
When changing a format, keep its existing reader and add a separate reader
for the new format. Check both the declared schema and the allowed fields.
Reject unknown versions and fields. Keep a frozen example of each supported
format in the release tests. The worker and pair examples under
`tests/release-v1/fixtures/supported-recipes/` come from v0.26.5. The tests
check the original bytes and the pair's engine layout.

The oldest inputs verified with this reader are from v0.23.8. The same
`recipe/v2` label also appears in v0.20.3, v0.21.0 and v0.22.2, where
`behavior.unsupportedParameters` is part of the format. The current reader
rejects that field. Before reopening such a line, add a reviewed reader
and a frozen example for that variant. A passing format check alone does
not make a line supported.

Test the shared change on `main` and with the inputs of each supported
line. Run the release tests, build twice and compare the recipes and
image pins. If an older line cannot pass, add compatibility to the shared
tools on `main` before backporting them. Never migrate an older model,
chart or recipe just to obtain a patch. When resuming an unsupported
line, restore its input support and tests first. Remove a reader only
after its last supported line and base release no longer need it.

For two GPU engine versions, use `confidential_sglang_release.py pin
--secondary` to add or replace the second record. Run `check-image` on
both pins. After verifying the release, use `recipe-values.py --release
<bundle> --secondary` for the second engine's pair pools. Never copy a
primary launch plan to a second engine based on the plan name alone.

The release check compares every workflow and local action with `main`.
A file added, changed, renamed or removed on just one side blocks
authorization. Update the shared CI first and backport it with any
required helpers. A workflow diff check at release time cannot prevent
a workflow from running on a push. Review workflow changes before merge.

The check also covers `scripts/`, including new modules, the deployment
renderer and its allowlist generator. Only the exact product command
paths in `PRODUCT_COMMANDS` may differ. The image and signing tools must
never depend on those exceptions. Keep unrelated new tools outside
that directory. Both release workflows and the preflight use isolated
Python. Install dependencies into the interpreter or a virtual environment.

### Tag permissions

Before creating a line or pushing a version tag, an administrator checks
the active tag rules under **Settings → Rules → Rulesets** and the
signing environment under **Settings → Environments**. For an existing
line repeat the [branch rules and bypass audit](#required-branch-protections).
Record both checks.

- `production-release-tag-creation` covers `refs/tags/v*` except historical
  `v*-staging` tags. Only repository administrators and the authorized
  release app can bypass the creation block. Check both the app identity
  and the current administrators. Stop if another actor can create a tag.
- `production-release-tag-immutability` blocks updates and deletions for
  all `refs/tags/v*` with no bypass. Check that the planned tag matches.
- `signed-release-production` currently has no additional required reviewer.
  The independent review happens on the release branch. The tag creator
  remains trusted because they can select an old tree with an old workflow.
  A passing branch check alone cannot certify these repository settings.

### Release history

Published tags and assets are permanent. If the code needs a fix or the
version is taken, use a higher patch number. The tools can still read older
`-staging` and `-transition` base releases. Clients verify the signed release
and its build evidence.

C8s and other release dependencies are exact release inputs. TEErminator is
pinned by version in `docs/verification.md`.
A production release can pin a C8s beta version. It must bind the exact
source commit, node image, measurements, and core image digests. The normal
release verification checks still apply. A
dependency update enters a cluster only through a new Confidential Inference
release. Classify its version change by its effect on clients, verifiers, and
operators, not by the dependency's own version number.

### Image build requests

`Release images` can publish audited builds from `main` or the protected
release line. The signer accepts evidence only from `main` or its own line.
An earlier build must be on the release history with no intervening image
input change. A `main` run must also be on the fetched `origin/main` history.
For a line run, the image workflow and the files listed in `IMAGE_POLICY`
must still match. Changes confined to signing tools require the usual
policy backport but do not invalidate an audited image build.
Staging and production release tools can request these builds. A request does
not deploy a cluster, and it does not require a staging deployment first.

Each image build runs independently. A staging request must never cancel
a release build. Only the final framework publication jobs share a
[queue](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idconcurrency).
This keeps a slower maintenance release from replacing a newer release
as Latest.

Each audit uses isolated runners. Builder names include the run ID. Keep the
clean rebuild audit, digest checks, and publication evidence. If several
successful runs publish evidence for the same source commit, select one
explicitly with `Image-Publication-Run` in the release tag annotation.

## 4. Repository boundary

Keep product software, workload definitions, public contracts, build inputs,
and release definitions in this repository. The maintenance gateway is part of
this public product boundary.

Keep private topology, DNS state, secret references, traffic state, deployment
receipts, the admin system, and private infrastructure controls in
`confidential-inference-internal`.

The interface between the repositories is a signed framework release. The
private repository selects a release version, verifies it, supplies the
Helm values and allowlist policy of each environment, and renders the
allowlist of each deployment with `scripts/render-allowlist.py --environment
<name>`. It does not rebuild product
artifacts.

## 5. Check and tag a release

Example for a patch on 0.26. Start in a clean public repository clone with
GitHub CLI access. Confirm the line's changes, CI, review and test evidence
before creating the tag. Complete the [tag audit](#tag-permissions).
Freeze merges on the line and changes to the signing policy on `main`
until publication finishes and the release has been verified.
Set `REVIEWED_SHA` from the release review. Use the same full commit
and tag in both commands below. If the branch moved, review the new
commit and repeat the checks before proceeding.

```sh
set -eu
git fetch --tags origin
git switch --detach origin/main
tag=v0.26.6
commit=${REVIEWED_SHA:?set the full reviewed release commit}
test "$(git rev-parse 'refs/remotes/origin/release/0.26^{commit}')" = "$commit"
git log --oneline v0.26.5.."$commit"
python3 -I scripts/release_line.py --tag "$tag" --commit "$commit"
python3 -I -B scripts/find-image-publication-run.py \
  --repository confidential-dot-ai/confidential-inference \
  --release-commit "$commit" --proposed-tag "$tag"
```

If the lookup finds more than one eligible run, inspect them, then rerun
the lookup with `--proposed-run RUN_ID`. If an image input changed, use
[the audited build procedure](../../release/README.md#order). Do not tag
without valid evidence. Record the selected run ID and the commit.

Only the authorized tag creator runs this next block, in the same shell.
Set `run_id` to the verified numeric `run_id` from the lookup. Use Git, the
GitHub CLI, Cosign and the dependencies in `scripts/requirements-release-signing.txt`.
The preflight checks the exact commit in a temporary clone. It checks the
C8s source lock, verifies image evidence, rebuilds the unsigned bundle twice
and checks public image access. Check that the two builds match. Save
the bundle and chart hashes from the output. Stop on any failure.

```sh
: "${run_id:?set run_id to the verified image publication run}"
scripts/preflight-release.sh "$tag" "$commit" "$run_id"
test "$(git ls-remote --exit-code origin refs/heads/release/0.26 | cut -f1)" = "$commit"
git tag -a "$tag" "$commit" -m "Release $tag" -m "Image-Publication-Run: $run_id"
git push origin "refs/tags/$tag"
```

Wait for `Signed release bundle`. If a runner fails, fetch the remote refs,
return to current `origin/main` and repeat the authorization with the
original commit and `--pushed`. A retry of failed jobs skips earlier
successful checks. Retry only a transient failure with the same tag,
tip and signing policy. If the branch or policy changed, leave the tag
and any published artifacts intact. Review the change, backport the policy
if needed, and start again at the next patch number.

After publication, download the release assets and compare the hashes of
`release-bundle.json` and the chart archive with both saved hashes. Verify
the signature, source commit and image evidence. Stop on any mismatch
before selecting the release in the deployment repository. A tag has no
effect on a running cluster.

## 6. Rehearse a patch upgrade

Start from the running version with the same overrides on an isolated
deployment. Record the workloads, image digests, active sources and a sample
of successful requests. Render the new version without the superseded
overrides and review the diff. Keep unrelated overrides. Check that the
new chart supplies each behavior that an override provided.

Run streaming and non-streaming requests throughout the upgrade. Check
current application logs, fresh worker metrics for each model and replica,
and router health before and after the change. Verify the per-model dashboard.
Exercise worker drain and resume where the layout supports them. Rehearse
rollback with the previous version and overrides. Record any gaps the test
environment cannot cover. A smoke pass alone does not establish telemetry
coverage. Promote the same verified artifacts only after deployment checks pass.
