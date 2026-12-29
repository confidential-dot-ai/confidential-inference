# confidential-sglang images

`confidential-dot-ai/confidential-sglang` builds the SGLang engine image and
the router image. This repository defines how they run (the chart, the
recipes, the contracts) and signs framework releases that pin them. It pins
them as it pins C8s: by a release record of the repository that builds them,
not by its own image publication.

## The release record

confidential-sglang's image workflow (`.github/workflows/images.yml`) builds
each image twice on clean runners, requires equal digests, and pushes the
image. It then creates the GitHub release `images-<12hex>`, where `<12hex>`
is the first 12 hex digits of the source commit, with two assets: the record
`images-<12hex>.json` and its signature bundle `images-<12hex>.sigstore.json`.
confidential-sglang defines the record format in
`confidential/ci/release_record.py`:

```json
{
  "schema": "confidential.ai/confidential-sglang-images/v1",
  "repository": "https://github.com/confidential-dot-ai/confidential-sglang",
  "sourceCommit": "<40 hex>",
  "sourceDateEpoch": 1795169221,
  "run": {
    "id": 44811154899,
    "attempt": 1,
    "repository": "confidential-dot-ai/confidential-sglang",
    "workflow": "confidential-dot-ai/confidential-sglang/.github/workflows/images.yml@refs/heads/main",
    "url": "https://github.com/confidential-dot-ai/confidential-sglang/actions/runs/44811154899/attempts/1"
  },
  "images": [
    {
      "name": "engine",
      "image": "ghcr.io/confidential-dot-ai/confidential-sglang/engine",
      "digest": "sha256:<64 hex>",
      "builds": ["sha256:<64 hex>", "sha256:<64 hex>"],
      "reference": "ghcr.io/confidential-dot-ai/confidential-sglang/engine@sha256:<64 hex>",
      "tag": "sha-<40 hex>"
    },
    {"name": "router", "...": "the same fields"}
  ]
}
```

`scripts/confidential_sglang_release.py` checks:

- The record holds exactly these fields; `sourceDateEpoch` is optional and,
  when present, is a positive integer. Records are at most 64 KiB.
- `sourceCommit` is the commit the release name names.
- `images` holds `engine` and `router`, and may hold `engine-cpu`, once each
  and sorted by name. Each
  `image` is that component's exact untagged name below
  `ghcr.io/confidential-dot-ai/confidential-sglang/`; its `reference` and
  `tag` must match its digest and source commit.
- `builds` are the digests of the two clean builds run by confidential-sglang's
  own workflow. Both must equal `digest`. This repository does not rebuild the
  engine and router images itself.
- `run` names a run of the images workflow **on `main`** in confidential-sglang
  itself. Records naming any other repository are refused, including those of
  the archived `confidential-sglang-ci`, which built the first record
  (`images-d0169679925d`) while Actions were off in confidential-sglang.
- The run ID and attempt are positive integers. Its URL names that
  repository, ID and attempt; its workflow names that repository's
  `.github/workflows/images.yml@refs/heads/main`.

The images workflow signs the record keyless with Sigstore. `pin`, `check` and
the release build verify the bundle with cosign, offline, against the pinned
trusted root (`release/trust/`). The signer must be exactly
`https://github.com/confidential-dot-ai/confidential-sglang/.github/workflows/images.yml@refs/heads/main`
with the GitHub Actions issuer. A record without a valid bundle is refused. The
only exceptions are the two records in `UNSIGNED_RECORDS` of
`scripts/confidential_sglang_release.py`, which were pinned before the workflow
signed its records. They are accepted by name and SHA-256. Do not add to that
list.

The manifest stores the record normalized: each image by digest with its
`buildDigests`, and the run ID as `runId`. Its record hash binds the original
bytes, including the run repository, attempt and workflow.

## The pin

`release/spec.yaml` names the record on one line:

```yaml
confidentialSglang:
  record: images-0123456789ab
```

`release/inputs/confidential-sglang/<record>.json` holds the record bytes, and
`<record>.sigstore.json` beside it the signature bundle. To pin a published
record, with `gh`, `cosign` and `crane` on `PATH`:

```sh
python3 scripts/confidential_sglang_release.py pin images-0123456789ab
```

The script downloads the record and its bundle with `gh`, checks and verifies
them, writes both input files, and changes the record line only. It also copies every launch plan that
the record's engine image bakes (`/opt/sglang/layouts/<name>.json`) to
`release/inputs/confidential-sglang/layouts/<record>/`. It reads the image's
layers by digest with `crane` from the top down, merges their layouts as the
image's filesystem does (an upper file wins, lower files stay), and stops at
the first large layer, so it does not pull the image; the engine contract
workflow lists the directory in the pulled image. Each layout must have confidential-sglang's
layout schema, its own name, and the record's source commit as its revision.
Review the files and commit them. `python3
scripts/confidential_sglang_release.py check-image` compares them with the
image again, and the engine contract workflow compares them with the pulled
image on a pull request that changes the pin.

`images-000000000000` is the placeholder until confidential-sglang publishes
its first record. The release build refuses it, so no framework release is
built until the record is pinned.

## Keep two engine versions during an upgrade

Only an additional pair pool can select `confidentialSglangEngineSecondary`.
The top-level `inference.engineImage` accepts `confidentialSglangEngine`.
Use the tools in the same checkout as the release inputs. Older checkouts
can lack `--secondary`. Stop if either help check fails. Plain `pin`
replaces the primary record.

Start with a clean checkout. Set `SECONDARY` to the published record name.
The secondary pin preserves the primary engine, CPU image, router and layouts.
Run the same pin command to restore missing layouts for that record.

```sh
set -eu
: "${SECONDARY:?set the published images-<12hex> record name}"
python3 -I scripts/confidential_sglang_release.py pin --help | grep -q -- --secondary
python3 -I scripts/recipe-values.py --help | grep -q -- --secondary
python3 -I scripts/confidential_sglang_release.py pin --secondary "$SECONDARY"
python3 -I scripts/confidential_sglang_release.py check-image
git diff -- release/spec.yaml
git status --short -- release/inputs/confidential-sglang
```

Only `secondaryRecord` may change in the spec. Review and commit
the new record, its signature bundle and its layout files with the spec. The image check reads
both pinned digests. The contract test runs separately for each image.

All pair pools use the primary record's `confidentialSglangRouter` image.
The second engine supplies its own PD router arguments. The secondary
engine contract renders the additional pools and checks those arguments
with the primary router's parser and configuration validator. This checks
the flags without a GPU. Also test routing and completions in staging.

For deployment, verify the release signature and use its source checkout.
Set `BUNDLE` to that release's `release-bundle.json` and `RECIPE` to the
pair's `recipe.yaml`. Render the second engine's plan explicitly.

```sh
python3 -I scripts/recipe-values.py "$RECIPE" --release "$BUNDLE" \
  --secondary --output secondary-values.yaml
```

Copy the generated `inference.engineImage`, `inference.model` and complete
`inference.pair` into the `engineImage`, `model` and `pair` fields of one
`inference.additionalPairPools[]` entry. Apply that pool's deployment
settings separately. Do not pass `secondary-values.yaml` directly to
Helm as top-level values. Never reuse the primary plan with a new image.

The secondary command checks the recipe, record, engine digest and selected layout
against the bundle. Compare `pair.layoutSha256` with
`confidentialSglang.secondaryLayouts[pair.plan]`. The chart uses the
rendered commands and ports. It does not enforce that hash. Review the
actual pod template and signed workload entry before replacing a replica.
An `OnDelete` StatefulSet can retain older pods. Check each live image
digest and launch plan before removing an old record.

### Promote or retire the second engine

Prepare a separate release. Confirm all deployments can stop selecting
the engine key that will disappear. Keep the previous signed release
and workload entries for rollback.

1. To promote, edit `release/spec.yaml` in one change. Copy the validated
   `secondaryRecord` value to `record` and delete the `secondaryRecord`
   line. To retire without promotion, only delete that line. The tools
   reject a duplicate record. Promotion also changes the primary CPU
   image and router if the promoted record supplies different digests.
2. Keep the selected record and layouts. Search the tree for the old
   record name. Remove its JSON file, signature bundle and layout directory from
   `release/inputs/confidential-sglang/` only when no remaining input,
   test or compatibility fixture needs them.
3. Run `python3 -I scripts/confidential_sglang_release.py check-image`.
   Check the chosen primary and the absence of `secondaryRecord`,
   `secondaryEngine` and `secondaryLayouts` in the release manifest.
   The image map must omit `confidentialSglangEngineSecondary`.
4. Render each affected recipe without `--secondary` against the new
   verified release. Review all worker and router changes and both sets
   of workload entries. Test the transition and rollback on staging.

## In a framework release

The release build reads the record file, verifies its signature bundle and adds its images to the release
images by chart image key: `engine` as `images.confidentialSglangEngine`,
`engine-cpu` (when present) as `images.confidentialSglangEngineCpu` and
`router` as `images.confidentialSglangRouter`. The signed manifest binds
`confidentialSglang`: the record name, the asset name, the SHA-256 of the
record bytes, the source commit, the run ID, each image with its two
build digests, and the SHA-256 of each committed layout (`layouts`). A pair
recipe names one of the layouts; the build refuses a pair recipe whose layout
the release does not bind.

The optional second record adds only `images.confidentialSglangEngineSecondary`.
The manifest binds `secondaryRecord`, `secondaryRecordSha256`,
`secondaryEngine` and the second engine's plans in `secondaryLayouts`.

`scripts/render-allowlist.py` reads the image configuration (`ENV`,
`ENTRYPOINT`, `CMD`) of a confidential-sglang image from the registry by
digest, as it does for an image of this repository.

A recipe chooses the images (`engine.image`, `routing.image`;
`recipes/README.md`). They are also the chart defaults: every worker,
`inference.mode=simulator` included, runs `images.confidentialSglangEngine`,
and the router runs `images.confidentialSglangRouter`. This repository's own
SGLang images (`images/sglang-confidential`, `images/sglang-router`) were
removed after v0.18.0.

## What confidential-sglang checks, and what this repository checks

confidential-sglang publishes a record only after its images workflow
passes: the helper and router tests (`confidential/ci/python-tests.sh`,
`confidential/router/run_router_tests.sh`), the two equal clean builds, and
each image's `check-image.sh`. The helpers (`wait-for-model`, `fetch-model`,
the HTTP, media and distributed hardening, the DCGM counters) and the
router launcher live in its `confidential/` directory.

`tests/images/engine-contract` checks the pinned engine as this chart runs
it (`.github/workflows/engine-contract.yml`): the user, a read-only `/opt`,
the helpers, the hardened routes, the refused logging settings, the
FlashInfer kernels, the worker log policy, and the CPU simulator.
