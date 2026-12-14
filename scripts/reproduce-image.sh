#!/usr/bin/env bash
# Rebuild a release image as .github/workflows/release-images.yml does, and
# compare it with a published image; or rebuild the binary of an upstream
# image from its lock in upstream/. See docs/verify-images.md.
set -euo pipefail

readonly repository=https://github.com/confidential-dot-ai/confidential-inference
# Where commits and main are fetched from. Tests point it at a local repository.
remote=${REPRODUCE_IMAGE_REMOTE:-$repository}

usage() {
  cat >&2 <<'EOF'
Usage:
  scripts/reproduce-image.sh build IMAGE [--revision COMMIT] [--output OCI_TAR]
  scripts/reproduce-image.sh verify IMAGE_REF@sha256:DIGEST
  scripts/reproduce-image.sh verify-upstream IMAGE_REF@sha256:DIGEST [--revision COMMIT] [--memory LIMIT]

build            Rebuilds IMAGE at COMMIT (default: HEAD of a clean checkout)
                 and prints its image digest.
verify           Reads the source commit from the published image, rebuilds
                 it at that commit, and compares the digests.
verify-upstream  Rebuilds the binary of an upstream image from the lock in
                 upstream/ (of COMMIT, default: this checkout) that pins
                 DIGEST, and accounts for every file of its linux/amd64 image.
                 --memory caps the build container's memory.
EOF
  exit 2
}

fail() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

# User configuration must not reach the build: BUILDX_GIT_LABELS adds a label,
# a global attributes file rewrites checked-out bytes, insteadOf redirects
# fetches. Only connection settings for the Docker daemon and proxies pass.
clean_env() {
  local name passed=()
  for name in PATH HOME XDG_RUNTIME_DIR DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG \
    DOCKER_CERT_PATH DOCKER_TLS_VERIFY HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy; do
    if [[ -n ${!name:-} ]]; then
      passed+=("$name=${!name}")
    fi
  done
  env -i "${passed[@]}" "$@"
}

docker_() {
  clean_env docker "$@"
}

git_() {
  clean_env GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
    git -c core.attributesFile=/dev/null -c core.autocrlf=false -C "$root" "$@"
}

if [[ $remote != "$repository" ]]; then
  printf 'warning: fetching commits and main from %s, not %s\n' "$remote" "$repository" >&2
fi

root="$(git -C "$(dirname -- "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"
work=""
builder=""
output_dir=""
container=""
pulled=()

cleanup() {
  local image
  if [[ -n $builder ]]; then
    docker_ buildx rm --force "$builder" >/dev/null 2>&1 || true
  fi
  if [[ -n $container ]]; then
    docker_ rm --force "$container" >/dev/null 2>&1 || true
  fi
  for image in "${pulled[@]}"; do
    docker_ image rm "$image" >/dev/null 2>&1 || true
  done
  if [[ -n $work ]]; then
    git_ worktree remove --force "$work/src" >/dev/null 2>&1 || true
    git_ worktree remove --force "$work/recipes" >/dev/null 2>&1 || true
    # The Go module cache is read-only.
    chmod -R u+w -- "$work" 2>/dev/null || true
    rm -rf -- "$work"
  fi
  if [[ -n $output_dir ]]; then
    rm -rf -- "$output_dir"
  fi
}
trap cleanup EXIT

# image_entry CHECKOUT NAME [TITLE]: prints "name<TAB>context<TAB>dockerfile
# <TAB>title<TAB>large" for the entry whose title is TITLE, else NAME. It
# parses the table without running it: the checkout is not yet trusted code.
image_entry() {
  python3 -I - "$1/scripts/affected-release-images.py" "$2" "${3:-}" <<'PY'
import ast
import re
import sys

path, name, title = sys.argv[1:]
values = {
    node.targets[0].id: node.value
    for node in ast.parse(open(path).read()).body
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
}
fields = ("image", "context", "dockerfile", "title")
images = []
for call in values["IMAGES"].elts:
    if not (isinstance(call, ast.Call) and getattr(call.func, "id", None) == "Image"):
        sys.exit("error: the image table holds an entry that is not Image(...)")
    arguments = dict(zip(fields, call.args))
    arguments.update((keyword.arg, keyword.value) for keyword in call.keywords if keyword.arg in fields)
    images.append({field: ast.literal_eval(arguments[field]) for field in fields})
# Tables before LARGE_IMAGES named the engine image "sglang"; current tables
# have no large image.
large = ast.literal_eval(values["LARGE_IMAGES"]) if "LARGE_IMAGES" in values else ("sglang",)

matches = [image for image in images if title and image["title"] == title]
if len(matches) != 1:
    matches = [image for image in images if image["image"] == name]
if len(matches) != 1:
    sys.exit(f"error: unknown image {name!r}; known: {', '.join(image['image'] for image in images)}")
[image] = matches
safe_path = r"(?!/)(?!.*(^|/)\.\.(/|$))[A-Za-z0-9._/-]+"
for field, pattern in (("image", "[a-z0-9][a-z0-9-]*"), ("context", safe_path), ("dockerfile", safe_path),
                       ("title", r"[^\t\n]+")):
    if not isinstance(image[field], str) or not re.fullmatch(pattern, image[field]):
        sys.exit(f"error: image {image['image']!r} has an invalid {field}: {image[field]!r}")
print(*(image[field] for field in fields), str(image["image"] in large).lower(), sep="\t")
PY
}

# Prints the value of the top-level `env:` key $2 of the workflow at $1 if it
# matches the regular expression $3.
workflow_pin() {
  local value
  value="$(sed -n "s/^  $2: //p" "$1")"
  [[ $value =~ ^$3$ ]] || fail "$1 does not set $2 exactly once to a value matching $3"
  printf '%s\n' "$value"
}

# Fetches COMMIT if this clone lacks it, and then requires it to be on the
# public main branch unless $2 is "local-ok".
ensure_commit() {
  if git_ cat-file -e "$1^{commit}" 2>/dev/null && [[ ${2:-} == local-ok ]]; then
    return
  fi
  git_ cat-file -e "$1^{commit}" 2>/dev/null || git_ fetch --quiet "$remote" "$1"
  require_on_main "$1"
}

require_on_main() {
  local main
  # refs/heads/ in full: a bare "main" would match a tag named main first.
  git_ fetch --quiet "$remote" refs/heads/main
  main="$(git_ rev-parse FETCH_HEAD)"
  git_ merge-base --is-ancestor "$1" "$main" \
    || fail "commit $1 is not on the main branch of $remote"
}

# rebuild IMAGE COMMIT OUTPUT [TITLE]: builds into the OCI archive OUTPUT and
# sets rebuilt to the image manifest digest. It runs in this shell, not in
# $(...), so that the EXIT trap removes its builder and checkout.
rebuilt=""
rebuilt_image=""
rebuild() {
  local revision=$2 output=$3
  local src image context dockerfile title large buildx_version local_buildx buildkit_image epoch digest archived

  work="$(mktemp -d)"
  src="$work/src"
  # A fresh checkout gives every file the same mode on every machine (umask
  # 002 changes the digest) and an mtime after SOURCE_DATE_EPOCH, which
  # rewrite-timestamp then clamps.
  (umask 022 && git_ worktree add --quiet --detach "$src" "$revision")

  IFS=$'\t' read -r image context dockerfile title large < <(image_entry "$src" "$1" "${4:-}") \
    || fail "cannot read image $1 from scripts/affected-release-images.py at $revision"
  if [[ $large == true ]]; then
    fail "$image is not supported: its release build labels an input content id, not a commit, and needs about 20 GB of disk"
  fi
  [[ -f $src/$dockerfile ]] || fail "$dockerfile does not exist at $revision"

  buildx_version="$(workflow_pin "$src/.github/workflows/release-images.yml" BUILDX_VERSION 'v[0-9]+\.[0-9]+\.[0-9]+')"
  buildkit_image="$(workflow_pin "$src/.github/workflows/release-images.yml" BUILDKIT_IMAGE 'moby/buildkit@sha256:[0-9a-f]{64}')"
  epoch="$(git -C "$src" show -s --format=%ct HEAD)"

  # Tested: buildx v0.30.1 and v0.36.1 produce the same digest; BuildKit,
  # which is pinned, does the build and the export.
  local_buildx="$(docker_ buildx version | awk '{print $2}')"
  if [[ ${local_buildx#v} != "${buildx_version#v}" ]]; then
    printf 'warning: release builds use buildx %s; this machine has %s\n' "$buildx_version" "$local_buildx" >&2
  fi

  # An empty buildkitd config keeps ~/.docker/buildx/buildkitd.default.toml out.
  : > "$work/buildkitd.toml"
  builder="reproduce-image-$$-$RANDOM"
  docker_ buildx create --name "$builder" --driver docker-container \
    --driver-opt "image=$buildkit_image" --buildkitd-config "$work/buildkitd.toml" --bootstrap >/dev/null

  (
    cd "$src"
    docker_ buildx build \
      --builder "$builder" \
      --file "$dockerfile" \
      --build-arg "SOURCE_REVISION=$revision" \
      --build-arg "SOURCE_DATE_EPOCH=$epoch" \
      --platform linux/amd64 \
      --no-cache \
      --output "type=oci,dest=$output,rewrite-timestamp=true" \
      --label "org.opencontainers.image.title=$title" \
      --label "org.opencontainers.image.source=$repository" \
      --label "org.opencontainers.image.revision=$revision" \
      --label "org.opencontainers.image.version=sha-$revision" \
      --provenance false \
      --sbom false \
      --metadata-file "$work/metadata.json" \
      "$context" >&2
  )

  digest="$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["containerimage.digest"])' "$work/metadata.json")"
  archived="$(tar -xOf "$output" index.json \
    | python3 -I -c 'import json, sys; [m] = json.load(sys.stdin)["manifests"]; print(m["digest"])')"
  [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || fail "buildx reported no image digest"
  [[ $archived == "$digest" ]] || fail "the OCI archive holds $archived, buildx reported $digest"
  rebuilt=$digest
  rebuilt_image=$image
}

cmd_build() {
  local image="" revision="" output=""
  while (($#)); do
    case $1 in
      --revision) revision=${2:?--revision needs a commit}; shift 2 ;;
      --output) output=${2:?--output needs a path}; shift 2 ;;
      -*) usage ;;
      *) [[ -z $image ]] || usage; image=$1; shift ;;
    esac
  done
  [[ -n $image ]] || usage

  if [[ -z $revision ]]; then
    # The build uses committed files only; refuse to let local edits look built.
    [[ -z "$(git_ status --porcelain --untracked-files=all)" ]] \
      || fail "the checkout has uncommitted changes; commit them or pass --revision"
    revision=HEAD
  fi
  # A commit already in this clone is the user's own choice; a fetched one
  # must be on the public main branch.
  ensure_commit "$revision" local-ok
  revision="$(git_ rev-parse --verify "$revision^{commit}")"

  if [[ -z $output ]]; then
    output_dir="$(mktemp -d)"
    output="$output_dir/image.tar"
  fi
  output="$(cd "$(dirname -- "$output")" && pwd)/$(basename -- "$output")"
  rebuild "$image" "$revision" "$output"
  printf '%s\n' "$rebuilt"
}

cmd_verify() {
  (($# == 1)) || usage
  local reference=$1 published name manifest_type labels revision title
  [[ $reference =~ ^([^@]+)@(sha256:[0-9a-f]{64})$ ]] || fail "pass an image reference pinned by digest: IMAGE@sha256:DIGEST"
  published=${BASH_REMATCH[2]}
  name=${BASH_REMATCH[1]##*/}
  name=${name%%:*}

  manifest_type="$(docker_ buildx imagetools inspect --raw "$reference" \
    | python3 -I -c 'import json, sys; print(json.load(sys.stdin).get("mediaType", ""))')" \
    || fail "cannot read $reference from its registry"
  [[ $manifest_type == application/vnd.oci.image.manifest.v1+json ]] \
    || fail "$reference is a $manifest_type, not a single-platform image manifest"
  labels="$(docker_ buildx imagetools inspect --format '{{json .Image.Config.Labels}}' "$reference")" \
    || fail "cannot read the configuration of $reference"
  revision="$(python3 -I -c 'import json, sys; print((json.loads(sys.argv[1]) or {}).get(sys.argv[2], ""))' \
    "$labels" org.opencontainers.image.revision)"
  title="$(python3 -I -c 'import json, sys; print((json.loads(sys.argv[1]) or {}).get(sys.argv[2], ""))' \
    "$labels" org.opencontainers.image.title)"
  [[ $revision =~ ^[0-9a-f]{40}$ ]] || fail "the image names no source commit: revision label '$revision'"

  # Run nothing from a commit that is not on the public main branch.
  ensure_commit "$revision"

  output_dir="$(mktemp -d)"
  rebuild "$name" "$revision" "$output_dir/image.tar" "$title"
  if [[ $rebuilt != "$published" ]]; then
    printf 'mismatch: %s\n  published: %s\n  rebuilt:   %s\n' "$rebuilt_image" "$published" "$rebuilt" >&2
    exit 1
  fi
  printf 'reproduced: %s@%s from commit %s\n' "$rebuilt_image" "$published" "$revision"
}

upstream_() {
  python3 -I "$root/scripts/upstream-image.py" "$@"
}

# Pulls an image pinned by digest, and removes it on exit if it was not here.
pull() {
  if ! docker_ image inspect "$1" >/dev/null 2>&1; then
    pulled+=("$1")
  fi
  docker_ pull --quiet --platform linux/amd64 "$1" >/dev/null || fail "cannot pull $1"
}

# recipe NETWORK PHASE: runs upstream/NAME/build.sh PHASE in the pinned
# toolchain image as your user, without capabilities, on a read-only root.
recipe() {
  container="reproduce-image-$$-$RANDOM"
  docker_ run --rm --name "$container" --platform linux/amd64 --pull never \
    --network "$1" --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges --read-only \
    ${memory:+--memory "$memory"} \
    --env-file "$work/env" --env HOME=/home/build \
    --mount "type=bind,source=$work/go,target=/go" \
    --mount "type=bind,source=$work/home,target=/home/build" \
    --mount "type=bind,source=$work/tmp,target=/tmp" \
    --mount "type=bind,source=$work/src,target=$directory" \
    --mount "type=bind,source=$recipe_dir,target=/recipe,readonly" \
    --mount "type=bind,source=$work/out,target=/out" \
    --workdir "$directory" \
    "$toolchain" bash /recipe/build.sh "$2" >&2 || fail "the recipe failed in its $2 phase"
  container=""
}

cmd_verify_upstream() {
  local reference="" revision="" recipes=$root name digest lock_name lock image version manifest
  local toolchain source_repository commit directory recipe_dir memory=""
  while (($#)); do
    case $1 in
      --revision) revision=${2:?--revision needs a commit}; shift 2 ;;
      --memory) memory=${2:?--memory needs a limit}; shift 2 ;;
      -*) usage ;;
      *) [[ -z $reference ]] || usage; reference=$1; shift ;;
    esac
  done
  [[ $reference =~ ^([a-z0-9][a-z0-9._/:-]*)@(sha256:[0-9a-f]{64})$ ]] \
    || fail "pass an image reference pinned by digest: IMAGE@sha256:DIGEST"
  name=${BASH_REMATCH[1]}
  digest=${BASH_REMATCH[2]}
  [[ -z $memory || $memory =~ ^[1-9][0-9]*[kmg]$ ]] || fail "--memory takes a size such as 8g"

  work="$(mktemp -d)"
  [[ $work$root != *[,:]* ]] || fail "paths with a comma or colon cannot be mounted: $work, $root"
  if [[ -n $revision ]]; then
    # A commit already in this clone is your own choice; a fetched one must
    # be on the public main branch.
    ensure_commit "$revision" local-ok
    revision="$(git_ rev-parse --verify "$revision^{commit}")"
    (umask 022 && git_ worktree add --quiet --detach "$work/recipes" "$revision")
    recipes=$work/recipes
  elif [[ -n "$(git_ status --porcelain --untracked-files=all -- upstream scripts)" ]]; then
    printf 'warning: using uncommitted changes to upstream/ or scripts/ in %s\n' "$root" >&2
  fi

  IFS=$'\t' read -r lock_name lock image version _ manifest toolchain source_repository commit directory \
    < <(upstream_ select --recipes "$recipes" --digest "$digest" --env-file "$work/env") \
    || fail "no usable lock"
  recipe_dir=$recipes/upstream/$lock_name
  printf 'lock: upstream/%s/source.lock (%s %s)\n' "$lock_name" "$image" "$version" >&2
  if [[ $name != "$image" ]]; then
    printf 'warning: the lock names %s; reading %s\n' "$image" "$name" >&2
  fi

  docker_ buildx imagetools inspect --raw "$name@$digest" > "$work/top.json" || fail "cannot read $reference"
  manifest="$(upstream_ resolve --lock "$lock" --digest "$digest" --top "$work/top.json")" || exit 1
  if [[ $manifest == "$digest" ]]; then
    cp -- "$work/top.json" "$work/manifest.json"
  else
    docker_ buildx imagetools inspect --raw "$name@$manifest" > "$work/manifest.json" \
      || fail "cannot read $name@$manifest"
  fi

  pull "$name@$manifest"
  docker_ save --output "$work/image.tar" "$name@$manifest" || fail "cannot save $name@$manifest"
  upstream_ inspect --lock "$lock" --manifest "$work/manifest.json" --archive "$work/image.tar" \
    --files "$work/files.json" >&2 || exit 1
  rm -f -- "$work/image.tar"

  mkdir "$work/src" "$work/go" "$work/home" "$work/tmp" "$work/out"
  # Docker would create a mount point under /go as root, which cleanup cannot remove.
  if [[ $directory == /go/* ]]; then
    mkdir -p -- "$work/go/${directory#/go/}"
  fi
  (
    umask 022
    upstream_git() {
      clean_env GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
        git -c core.attributesFile=/dev/null -c core.autocrlf=false -C "$work/src" "$@"
    }
    upstream_git init --quiet
    upstream_git fetch --quiet --depth 1 "$source_repository" "$commit"
    upstream_git checkout --quiet --detach FETCH_HEAD
    [[ "$(upstream_git rev-parse HEAD)" == "$commit" ]]
  ) || fail "cannot check out $commit from $source_repository"

  pull "$toolchain"
  recipe bridge fetch
  recipe none build
  upstream_ compare --lock "$lock" --files "$work/files.json" --out "$work/out" >&2 || exit 1

  printf 'verified: %s@%s\n' "$name" "$digest"
  if [[ $digest != "$manifest" ]]; then
    printf '  linux/amd64 manifest: %s\n' "$manifest"
  fi
  printf '  rebuilt from %s at %s with upstream/%s\n' "$source_repository" "$commit" "$lock_name"
  printf '  other platforms are not verified\n'
}

case ${1:-} in
  build) shift; cmd_build "$@" ;;
  verify) shift; cmd_verify "$@" ;;
  verify-upstream) shift; cmd_verify_upstream "$@" ;;
  *) usage ;;
esac
