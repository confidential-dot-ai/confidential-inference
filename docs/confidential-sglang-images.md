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
is the first 12 hex digits of the source commit, with one asset,
`images-<12hex>.json`. confidential-sglang defines the format in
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
  own workflow. Both must equal `digest`. The release record is not signed;
  this repository checks the record's schema and field consistency rather than
  verifying a signature or rebuilding the engine and router images itself.
- `run` names a run of the images workflow **on `main`** in confidential-sglang
  itself. Records naming any other repository are refused, including those of
  the archived `confidential-sglang-ci`, which built the first record
  (`images-d0169679925d`) while Actions were off in confidential-sglang.
- The run ID and attempt are positive integers. Its URL names that
  repository, ID and attempt; its workflow names that repository's
  `.github/workflows/images.yml@refs/heads/main`.

The manifest stores the record normalized: each image by digest with its
`buildDigests`, and the run ID as `runId`. Its record hash binds the original
bytes, including the run repository, attempt and workflow.

## The pin

`release/spec.yaml` names the record on one line:

```yaml
confidentialSglang:
  record: images-0123456789ab
```

`release/inputs/confidential-sglang/<record>.json` holds the record bytes.
To pin a published record:

```sh
python3 scripts/confidential_sglang_release.py pin images-0123456789ab
```

The script downloads `images-<12hex>.json` with `gh`, checks it, writes the input
file, and changes the record line only. It also copies every launch plan that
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

Use `confidentialSglang.secondaryRecord` when a pool still needs a different
engine. Commit its published record and layouts alongside the primary record.
Keep `record` unchanged when the existing router, CPU image and primary engine
must stay in service. Only the engine from the second record becomes
`images.confidentialSglangEngineSecondary`. A pool selects it with
`engineImage: confidentialSglangEngineSecondary`.

Check both records with `python3 scripts/confidential_sglang_release.py check-image`.
The engine contract runs separately for each pin. Verify the digest and
launch plan of each live replica before removing an old record. An OnDelete
StatefulSet can still have pods with the earlier image.

## In a framework release

The release build reads the record file and adds its images to the release
images by chart image key: `engine` as `images.confidentialSglangEngine`,
`engine-cpu` (when present) as `images.confidentialSglangEngineCpu` and
`router` as `images.confidentialSglangRouter`. The signed manifest binds
`confidentialSglang`: the record name, the asset name, the SHA-256 of the
record bytes, the source commit, the run ID, each image with its two
build digests, and the SHA-256 of each committed layout (`layouts`). A pair
recipe names one of the layouts; the build refuses a pair recipe whose layout
the release does not bind.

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
