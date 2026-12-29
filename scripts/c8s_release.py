"""Exact C8s release channels. Beta use requires explicit approval."""
import re

TAG = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-beta\.([1-9][0-9]*))?$")


def version(tag):
    match = TAG.fullmatch(tag)
    if match is None:
        raise ValueError(f"invalid C8s release tag: {tag}")
    return (*map(int, match.group(1, 2, 3)), 0 if match[4] else 1, int(match[4] or 0))


def channel(tag, allow_beta=False):
    version(tag)
    if "-beta." in tag:
        if not allow_beta:
            raise ValueError("C8s beta requires explicit opt-in")
        return "beta"
    return "main"


def signer(tag, allow_beta=False):
    branch = channel(tag, allow_beta)
    return f"https://github.com/{C8S_REPOSITORY}/.github/workflows/semver-tag.yml@refs/heads/{branch}"

import hashlib
import json
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from collections.abc import Callable

ROOT = Path(__file__).resolve().parents[1]
TRUSTED_ROOT = ROOT / "release/trust/sigstore-public-good-trusted-root.json"
C8S_REPOSITORY = "confidential-dot-ai/confidential-kubernetes"
C8S_STATEMENT = "release-statement.json"
C8S_BUNDLE = "release-statement.sigstore.json"
C8S_GUEST_STATEMENT = "guest-statement.json"
C8S_GUEST_BUNDLE = "guest-statement.sigstore.json"
# This workflow runs on main and signs the guest images of every release, betas included.
C8S_GUEST_SIGNER = f"https://github.com/{C8S_REPOSITORY}/.github/workflows/c8s-image-publish.yml@refs/heads/main"
# The router image, the only core image that C8s does not build. No C8s statement names it: the
# component inventory of the signed commit pins it.
NGINX_REPOSITORY = "nginx/nginx-unprivileged"
C8S_SIGNER_ISSUER = "https://token.actions.githubusercontent.com"
SHA256 = re.compile(r"[0-9a-f]{64}")
CHART = re.compile(r"ghcr\.io/confidential-dot-ai/charts/c8s-cloud@sha256:[0-9a-f]{64}")
# The CPU TEE of the worker node image: the platform of the allowlist seed and
# the component set that the framework release takes from the C8s release.
PLATFORM = "tdx"


class ReleaseError(RuntimeError):
    """A release does not meet the channel trust requirements."""


def verify_c8s_tag(tag: str, run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
                   cosign: str | None = None, allow_beta: bool = False) -> dict[str, Any]:
    """Check a c8s release tag and its signed release statement.

    The tag commit must have a GitHub-verified signature and be on its channel branch.
    Beta commits must not be on main. Both main and beta releases require signed
    statement assets: the c8s semver-tag workflow signs a statement
    {repository, tag, commit[, chart]} keyless with Sigstore and attaches it and its
    bundle to the GitHub release of the tag. cosign verifies the bundle offline
    against the pinned Sigstore trusted root and the exact workflow identity and
    issuer, and the statement must name this repository, this tag and its commit.

    Missing releases, missing assets, or invalid signatures fail closed with
    ReleaseError.
    """
    try:
        branch = channel(tag, allow_beta)
    except ValueError as error:
        raise ReleaseError(str(error)) from error

    def gh(*args: str) -> subprocess.CompletedProcess[str]:
        return run(["gh", *args], text=True, capture_output=True, check=False)

    def api(path: str) -> Any:
        result = gh("api", f"repos/{C8S_REPOSITORY}/{path}")
        if result.returncode:
            raise ReleaseError(f"gh api {path} failed: {result.stderr.strip()}")
        return json.loads(result.stdout)

    reference = api(f"git/ref/tags/{tag}")["object"]
    tag_object = api(f"git/tags/{reference['sha']}") if reference["type"] == "tag" else None
    commit = tag_object["object"]["sha"] if tag_object else reference["sha"]
    verification = api(f"commits/{commit}")["commit"]["verification"]
    if not verification.get("verified"):
        raise ReleaseError(f"c8s {tag} commit {commit} has no verified signature: {verification.get('reason')}")
    comparison = api(f"compare/{commit}...{branch}")
    if comparison.get("status") not in {"ahead", "identical"}:
        raise ReleaseError(f"c8s {tag} commit {commit} is not on c8s {branch}")
    if branch == "beta" and api(f"compare/{commit}...main").get("status") in {"ahead", "identical"}:
        raise ReleaseError("a beta tag must name a commit on beta and not on main")
    result = {"tag": tag, "commit": commit, "commitSignature": "verified", "onMain": branch == "main", "branch": branch,
              "tagSignature": (tag_object or {}).get("verification", {}).get("reason", "lightweight")}

    release = gh("api", f"repos/{C8S_REPOSITORY}/releases/tags/{tag}")
    if release.returncode and "HTTP 404" in release.stderr:
        raise ReleaseError(f"the c8s {tag} tag has no GitHub release with signed statement assets")
    if release.returncode:
        raise ReleaseError(f"cannot read the c8s {tag} release: {release.stderr.strip()}")
    release_data = json.loads(release.stdout)
    if branch == "beta" and release_data.get("prerelease") is not True:
        raise ReleaseError("a beta release must be marked prerelease")
    names = {asset["name"] for asset in release_data.get("assets", [])}
    present = names & {C8S_STATEMENT, C8S_BUNDLE}
    if not present:
        raise ReleaseError(f"the c8s {tag} release has no signed statement assets ({C8S_STATEMENT} and {C8S_BUNDLE})")
    if present != {C8S_STATEMENT, C8S_BUNDLE}:
        raise ReleaseError(f"the c8s {tag} release has {sorted(present)} but needs both "
                             f"{C8S_STATEMENT} and {C8S_BUNDLE}")
    with tempfile.TemporaryDirectory() as directory:
        signed = signed_statement(tag, Path(directory), run, cosign, allow_beta)
    if signed["commit"] != commit:
        raise ReleaseError(f"the signed c8s {tag} statement does not name commit {commit}")
    return {**result, "releaseSignature": "verified"}


STATEMENT_FIELDS = {"repository", "tag", "commit", "allowlistSeeds", "componentSets", "chart", "cli", "images"}


def verify_blob(blob: Path, bundle: Path, identity: str, what: str,
                run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
                cosign: str | None = None) -> None:
    """Require a keyless signature of `blob` by exactly the GitHub Actions workflow `identity`.
    cosign checks it offline with the pinned trusted root. `what` names the signature in errors."""
    cosign = cosign or shutil.which("cosign")
    if not cosign:
        raise ReleaseError(f"{what} is signed, but cosign is not installed")
    if not TRUSTED_ROOT.is_file():
        raise ReleaseError(f"missing pinned Sigstore trusted root: {TRUSTED_ROOT}")
    checked = run([cosign, "verify-blob", "--offline",
                   "--trusted-root", str(TRUSTED_ROOT),
                   "--bundle", str(bundle),
                   "--certificate-identity", identity,
                   "--certificate-oidc-issuer", C8S_SIGNER_ISSUER, str(blob)],
                  text=True, capture_output=True, check=False)
    if checked.returncode:
        raise ReleaseError(f"{what} signature does not verify: {checked.stderr.strip()}")


def download_statement(tag: str, directory: Path, run: Callable[..., subprocess.CompletedProcess[str]],
                       cosign: str | None, asset: str, bundle: str, identity: str, kind: str) -> Any:
    """Download a statement asset of the c8s tag and its bundle; return the statement after cosign verifies it."""
    download = run(["gh", "release", "download", tag, "--repo", C8S_REPOSITORY, "--dir", str(directory),
                    "--pattern", asset, "--pattern", bundle],
                   text=True, capture_output=True, check=False)
    if download.returncode:
        raise ReleaseError(f"cannot download the c8s {tag} {kind} statement: {download.stderr.strip()}")
    verify_blob(directory / asset, directory / bundle, identity, f"the c8s {tag} {kind}", run, cosign)
    try:
        return json.loads((directory / asset).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ReleaseError(f"the c8s {tag} {kind} statement is not JSON: {error}") from error


def signed_statement(tag: str, directory: Path, run: Callable[..., subprocess.CompletedProcess[str]],
                     cosign: str | None, allow_beta: bool) -> dict[str, Any]:
    """Download the release statement and its bundle of the c8s tag into
    `directory`; return the statement after cosign verifies it against
    the exact release workflow identity and it names this repository and tag."""
    signed = download_statement(tag, directory, run, cosign, C8S_STATEMENT, C8S_BUNDLE,
                                signer(tag, allow_beta), "release")
    # Statements from C8s #1070 list the allowlist seed assets; later ones name the chart instead,
    # from C8s #1685 the CLI binaries, and from C8s #2078 the component image digests.
    if (not isinstance(signed, dict) or set(signed) - STATEMENT_FIELDS
            or signed.get("repository") != C8S_REPOSITORY or signed.get("tag") != tag
            or not isinstance(signed.get("commit"), str)):
        raise ReleaseError(f"the signed c8s {tag} statement {signed} does not name {C8S_REPOSITORY} {tag}")
    if "chart" in signed and CHART.fullmatch(str(signed["chart"])) is None:
        raise ReleaseError(f"the signed c8s {tag} statement names no digest-pinned C8s chart: {signed['chart']}")
    return signed


def signed_guest_statement(tag: str, commit: str, directory: Path,
                           run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
                           cosign: str | None = None) -> dict[str, Any]:
    """Download the guest image statement of the c8s tag into `directory`; return it after cosign
    verifies it against the exact guest image workflow identity and it names this repository, tag and commit."""
    signed = download_statement(tag, directory, run, cosign, C8S_GUEST_STATEMENT, C8S_GUEST_BUNDLE,
                                C8S_GUEST_SIGNER, "guest")
    if (not isinstance(signed, dict) or signed.get("repository") != C8S_REPOSITORY
            or signed.get("tag") != tag or signed.get("commit") != commit):
        raise ReleaseError(f"the signed c8s {tag} guest statement does not name {C8S_REPOSITORY} {tag} {commit}")
    return signed


def require_signed_images(c8s: dict[str, Any], signed: dict[str, Any]) -> None:
    """Require the pinned C8s images to be the ones that the signed statements of the release name:
    the core images except NGINX_REPOSITORY in the release statement `signed`, the guest images in
    the guest statement."""
    tag = c8s["release"]
    images = signed.get("images")
    for reference in c8s["coreImages"]:
        repository, _, digest = reference.partition("@")
        if repository != NGINX_REPOSITORY and (not isinstance(images, dict) or images.get(repository) != digest):
            raise ReleaseError(f"the signed c8s {tag} statement does not name the pinned core image {reference}")
    with tempfile.TemporaryDirectory(prefix="c8s-guests-") as directory:
        statement = signed_guest_statement(tag, c8s["sourceCommit"], Path(directory))
    try:
        guests = {"node": statement["guests"]["worker"][PLATFORM], "ta": statement["guests"]["ta"]}
        named = {name: (guest["kubevirt"], guest["raw"], guest["manifestJson"]) for name, guest in guests.items()}
    except (KeyError, TypeError) as error:
        raise ReleaseError(f"the signed c8s {tag} guest statement names no {PLATFORM} guest images") from error
    for name, digests in named.items():
        image, artifact = c8s[f"{name}Image"], c8s[f"{name}ManifestArtifact"]
        pinned = (f"{image['reference']}@{image['digest']}", f"{image['reference']}@{artifact['digest']}",
                  artifact["manifestJson"])
        if pinned != digests:
            raise ReleaseError(f"the signed c8s {tag} guest statement names other {image['reference']} digests "
                               "than the pinned ones")


def signed_entry(signed: dict[str, Any], field: str, platform: str, asset: str, what: str) -> dict[str, str]:
    """The {asset, sha256} entry that a signed statement gives `platform` under `field`."""
    entries = signed.get(field)
    entry = entries.get(platform) if isinstance(entries, dict) else None
    if (not isinstance(entry, dict) or entry.get("asset") != asset
            or SHA256.fullmatch(str(entry.get("sha256"))) is None):
        raise ReleaseError(f"the signed c8s {signed['tag']} statement names no {what} for {platform}")
    return entry


def signed_component_set_sha256(signed: dict[str, Any], platform: str) -> str:
    """The SHA-256, in hex, that a signed statement gives the component set file of the CPU TEE."""
    return signed_entry(signed, "componentSets", platform, f"component-set-{platform}.json", "component set")["sha256"]


def download_signed_asset(tag: str, entry: dict[str, str], directory: Path,
                          run: Callable[..., subprocess.CompletedProcess[str]]) -> Path:
    """Download the release asset of a signed statement entry into `directory`. Return its path
    only when its SHA-256 equals the one the statement names."""
    fetched = run(["gh", "release", "download", tag, "--repo", C8S_REPOSITORY, "--dir", str(directory),
                   "--pattern", entry["asset"]], text=True, capture_output=True, check=False)
    if fetched.returncode:
        raise ReleaseError(f"cannot download the c8s {tag} asset {entry['asset']}: {fetched.stderr.strip()}")
    path = directory / entry["asset"]
    try:
        actual = file_sha256(path)
    except OSError as error:
        raise ReleaseError(f"cannot read the c8s {tag} asset {entry['asset']}: {error}") from error
    if actual != entry["sha256"]:
        raise ReleaseError(f"the c8s {tag} asset {entry['asset']} does not match the SHA-256 of the signed statement")
    return path


def signed_allowlist_seed(tag: str, commit: str, directory: Path,
                          run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
                          cosign: str | None = None, allow_beta: bool = False,
                          platform: str = PLATFORM) -> tuple[dict[str, Any], Path]:
    """Download the allowlist seed of the c8s tag for the CPU TEE into `directory`.

    cosign verifies the release statement against the release workflow
    identity (signed_statement), and the statement must name the C8s
    repository, the tag and `commit`. From C8s #1070 it names the seed asset
    of each CPU TEE (allowlist-seed-<platform>.json) with its SHA-256; the
    downloaded asset must have that SHA-256. Return the statement and the
    path of the asset.
    """
    signed = signed_statement(tag, directory, run, cosign, allow_beta)
    if signed["commit"] != commit:
        raise ReleaseError(f"the signed c8s {tag} statement does not name commit {commit}")
    entry = signed_entry(signed, "allowlistSeeds", platform, f"allowlist-seed-{platform}.json", "allowlist seed")
    return signed, download_signed_asset(tag, entry, directory, run)


def verified_seed(c8s: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Read the seed only after verifying its release, commit and asset digest."""
    with tempfile.TemporaryDirectory(prefix="c8s-release-") as directory:
        try:
            statement, path = signed_allowlist_seed(
                c8s["release"], c8s["sourceCommit"], Path(directory), allow_beta="-beta." in c8s["release"])
            seed = json.loads(path.read_text(encoding="utf-8"))
        except (ReleaseError, OSError, ValueError) as error:
            raise ReleaseError(f"no signed C8s allowlist seed for {c8s['release']}: {error}") from error
    if (not isinstance(seed, dict) or seed.get("schema") != "c8s.allowlist/v1"
            or not isinstance(seed.get("workloads"), dict)):
        raise ReleaseError("the C8s node seed has no valid allowlist")
    return statement, seed


def component_set_file(c8s: dict[str, Any], root: Path) -> bytes:
    path = root / "release/inputs/c8s-component-sets" / (c8s["sourceCommit"] + ".json")
    if not path.exists():
        raise ReleaseError(f"no C8s component set file for {c8s['sourceCommit']}; run scripts/bump-c8s.py")
    return path.read_bytes()


def component_set_pin(c8s: dict[str, Any], root: Path) -> dict[str, str]:
    return {"version": c8s["release"].removeprefix("v"), "asset": f"component-set-{PLATFORM}.json",
            "sha256": "sha256:" + hashlib.sha256(component_set_file(c8s, root)).hexdigest()}


def host_platform() -> str:
    """The C8s release platform name of this host, for example linux-amd64."""
    machine = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(
        platform.machine().lower(), platform.machine().lower())
    return f"{platform.system().lower()}-{machine}"


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def signed_cli(tag: str, commit: str, directory: Path,
               run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
               cosign: str | None = None, allow_beta: bool = False, target: str | None = None,
               download: bool = False) -> tuple[dict[str, str], Path | None]:
    """Return the CLI entry of the signed statement of the c8s tag for the platform.

    cosign verifies the statement against the release workflow identity
    (signed_statement), and the statement must name the C8s repository, the
    tag and `commit`. From C8s #1685 it names each CLI binary with its SHA-256.
    With `download`, also download the binary into `directory` and require
    its SHA-256 to equal the signed one; return its path.
    """
    target = target or host_platform()
    signed = signed_statement(tag, directory, run, cosign, allow_beta)
    if signed["commit"] != commit:
        raise ReleaseError(f"the signed c8s {tag} statement does not name commit {commit}")
    entry = signed_entry(signed, "cli", target, f"c8s-{target}", "c8s CLI")
    if not download:
        return entry, None
    binary = download_signed_asset(tag, entry, directory, run)
    binary.chmod(0o755)
    return entry, binary
