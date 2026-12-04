# Contributing

Use `main` as the only long-lived branch. Create a short-lived branch from
`main` for each change and merge it into `main` when ready. See
[release/README.md](release/README.md) for how signed framework releases are
built and tagged from `main`.

Open an issue before you make a large change. Keep each pull request small and
focused.

Every pull request runs the `tests` job of `.github/workflows/pr.yml`. To run
the suites before you submit a change, run the commands of that job.

Keep reusable product software, workload definitions, public contracts, build
inputs, and release definitions in this repository. Do not add live addresses,
credentials, private infrastructure, benchmark results, or generated build
files. Pin container images and workflow actions by digest or full commit. Add
tests for changed behavior.

By submitting a change, you agree that it is available under the repository
license.
