#!/usr/bin/env python3
"""Render the allowlist manifest of one channel of a framework release.

The manifest (`c8s.allowlist-manifest/v1`) names the channel allowlist and the
C8s release manifest only by URL and SHA-256. The tool reads only its flags
and the files that they name.

    python3 scripts/render-allowlist-manifest.py \\
      --channel production --version v0.27.0 --source-commit "$(git rev-parse HEAD)" \\
      --c8s-manifest c8s-release-manifest.json --c8s-manifest-url https://example.com/c8s-release-manifest.json \\
      --allowlist allowlist-production.json --output allowlist-production-manifest.json

The --allowlist file must be canonical JSON (RFC 8785) with no trailing
newline, and its `schema` member must be `c8s.allowlist/v2`. The tool does not
check the other members of the allowlist, and it hashes the C8s release
manifest without parsing it. It writes the manifest in the same canonical form,
replacing --output, and prints the manifest's SHA-256. It writes nothing when a
flag or the allowlist is not valid.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_spec

SCHEMA = "c8s.allowlist-manifest/v1"
ALLOWLIST_SCHEMA = "c8s.allowlist/v2"
PRODUCT = "confidential-inference"
SOURCE_REPO = "github.com/confidential-dot-ai/confidential-inference"
# A DNS label: the rule for an environment name in scripts/render-allowlist.py.
CHANNEL = re.compile(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?")
COMMIT = re.compile(r"[0-9a-f]{40}")
# The `https` pattern of the attestation spec (schemas/common.schema.json).
HTTPS = re.compile(r"https://(?:\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::[0-9]{1,5})?(?:[/?#][^\s\\]*)?")
MAX_SAFE_INTEGER = 2**53 - 1


class ManifestError(ValueError):
    """The inputs do not give a valid allowlist manifest."""


def require(condition: bool, problem: str) -> None:
    if not condition:
        raise ManifestError(problem)


def sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(value: Any) -> bytes:
    """RFC 8785 bytes: on this subset, Python sorts and escapes as RFC 8785 does."""
    require_canonical_subset(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def require_canonical_subset(value: Any) -> None:
    """Refuse a value whose Python serialization can differ from RFC 8785."""
    if isinstance(value, dict):
        for key, member in value.items():
            # INVARIANT: sort_keys orders by code point, which equals RFC 8785 UTF-16 order only inside the BMP.
            require(all(ord(character) <= 0xFFFF for character in key),
                    "a member name has a character outside the Basic Multilingual Plane")
            require_canonical_subset(member)
    elif isinstance(value, list):
        for item in value:
            require_canonical_subset(item)
    elif isinstance(value, int) and not isinstance(value, bool):
        require(abs(value) <= MAX_SAFE_INTEGER, "an integer is outside the safe range")
    else:
        require(value is None or isinstance(value, (str, bool)),
                "a value is not null, a boolean, a string or an integer")


def unique_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    require(len({key for key, _ in pairs}) == len(pairs), "an object has a duplicate member name")
    return dict(pairs)


def parse_json(data: bytes) -> Any:
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_members)


def require_canonical_allowlist(data: bytes) -> None:
    """Check the canonical form and the `schema` member only."""
    allowlist = parse_json(data)
    require(isinstance(allowlist, dict) and allowlist.get("schema") == ALLOWLIST_SCHEMA,
            f"the allowlist schema is not {ALLOWLIST_SCHEMA}")
    require(canonical_json(allowlist) == data, "the allowlist is not canonical JSON with no trailing newline")


def require_flags(args: argparse.Namespace) -> None:
    require(release_spec.TAG.fullmatch(args.version) is not None, "--version is not vX.Y.Z")
    require(CHANNEL.fullmatch(args.channel) is not None, "--channel is not lowercase letters, digits and hyphens")
    require(COMMIT.fullmatch(args.source_commit) is not None, "--source-commit is not 40 lowercase hex digits")
    require(args.c8s_manifest_url.isascii() and HTTPS.fullmatch(args.c8s_manifest_url) is not None,
            "--c8s-manifest-url is not an ASCII https URL")


def render(args: argparse.Namespace) -> bytes:
    require_flags(args)
    allowlist = args.allowlist.read_bytes()
    require_canonical_allowlist(allowlist)
    return canonical_json({
        "schema": SCHEMA,
        "product": PRODUCT,
        "channel": args.channel,
        "version": args.version,
        "source": {"repo": SOURCE_REPO, "commit": args.source_commit},
        "c8s_ref": {"url": args.c8s_manifest_url, "sha256": sha256(args.c8s_manifest.read_bytes())},
        "allowlist_sha256": sha256(allowlist),
        "allowlist_url": f"https://{SOURCE_REPO}/releases/download/{args.version}/allowlist-{args.channel}.json",
    })


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--channel", required=True, help="the channel name, for example staging or production")
    parser.add_argument("--version", required=True, help="the framework release tag, vX.Y.Z with no prerelease")
    parser.add_argument("--source-commit", required=True, help="the full source commit of the framework release")
    parser.add_argument("--c8s-manifest", type=Path, required=True, help="the C8s release manifest file, hashed as is")
    parser.add_argument("--c8s-manifest-url", required=True, help="the https URL that serves --c8s-manifest")
    parser.add_argument("--allowlist", type=Path, required=True,
                        help="the canonical allowlist of the channel, the release asset allowlist-<channel>.json")
    parser.add_argument("--output", type=Path, required=True, help="the manifest file to write or replace")
    args = parser.parse_args(argv)
    try:
        manifest = render(args)
        args.output.write_bytes(manifest)
    except (ValueError, OSError, RecursionError) as error:
        print(f"render-allowlist-manifest: {error}", file=sys.stderr)
        return 1
    print(sha256(manifest))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
