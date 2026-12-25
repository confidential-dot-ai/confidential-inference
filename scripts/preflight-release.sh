#!/usr/bin/env bash
# Check the exact release tip without creating a tag, a signature or a release.
set -euo pipefail

if [[ $# != 3 || ! $3 =~ ^[1-9][0-9]*$ ]]; then
  echo 'usage: scripts/preflight-release.sh vX.Y.Z <full commit> <publication run id>' >&2
  exit 2
fi
tag=$1
commit=$2
run=$3
repo=confidential-dot-ai/confidential-inference
python3 -I scripts/release_line.py --tag "$tag" --commit "$commit"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
# The product, recipes and chart must come from the line, even when main has moved on.
git clone --quiet --no-checkout --no-local "https://github.com/$repo.git" "$work/source"
(
  cd "$work/source"
  git switch --quiet --detach "$commit"
  test "$(git rev-parse HEAD)" = "$commit"
  python3 -I -B scripts/find-image-publication-run.py --repository "$repo" --release-commit "$commit" \
    --proposed-tag "$tag" --proposed-run "$run" > "$work/evidence"
  grep -Fxq "run_id=$run" "$work/evidence"
  artifact=$(sed -n 's/^artifact_name=//p' "$work/evidence")
  [[ "$artifact" =~ ^release-image-publication-[0-9a-f]{40}$ ]]
  gh run download "$run" --repo "$repo" --name "$artifact" --dir "$work/publication"
  publication="$work/publication/image-publication-manifest.json"
  python3 -I -B scripts/image-publication-manifest.py check "$publication"

  c8s=$(python3 -I -B -c 'import yaml; print(yaml.safe_load(open("release/spec.yaml"))["c8s"]["sourceCommit"])')
  [[ "$c8s" =~ ^[0-9a-f]{40}$ ]]
  git init -q "$work/c8s"
  git -C "$work/c8s" fetch --quiet --depth 1 --no-tags \
    https://github.com/confidential-dot-ai/confidential-kubernetes.git "$c8s"
  python3 -I -B scripts/verify-c8s-admission-source.py --repository "$work/c8s" \
    --lock release/inputs/c8s-source-lock.json --commit "$c8s"
  build=(python3 -I -B scripts/build-release-manifest.py --tag "$tag" --source-commit "$commit"
         --image-publication "$publication" --output-dir "$work/dist")
  "${build[@]}"
  "${build[@]}" --check
  python3 -I -B scripts/check-public-images.py "$work/dist/release-bundle.json"
)
python3 -I scripts/release_line.py --tag "$tag" --commit "$commit"
