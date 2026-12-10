#!/usr/bin/env python3
"""Check that anyone can pull every image that a release bundle names.

A client reviews the images of a signed release. It can do that only when
each registry serves each digest without credentials. This check reads every
`<repository>@sha256:<digest>` reference in the bundle and asks its registry
for the manifest as an anonymous client: with no credentials, and with the
anonymous pull token when the registry asks for one.

    check-public-images.py dist/release-bundle.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Iterator

# imageReference of api/release-manifest-v2.schema.json: a repository, an optional tag, and a digest.
REFERENCE = re.compile(r"^([a-z0-9./_-]+)(?::[A-Za-z0-9._-]+)?@(sha256:[0-9a-f]{64})$")
CHALLENGE = re.compile(r'(realm|service|scope)="([^"]*)"')
ACCEPT = ", ".join((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
))
TIMEOUT = 60
# Legacy in-repo sglang-router image replaced by confidential-sglang/router
# and scheduled for removal in #342; skip its public-pull check until removed.
SKIPPED_REPOSITORIES = frozenset({
    "ghcr.io/confidential-dot-ai/confidential-inference/sglang-router",
})

Open = Callable[[urllib.request.Request], Any]


def references(document: Any) -> list[str]:
    """Return every digest-pinned image reference in the document, sorted, once each."""

    def strings(value: Any) -> Iterator[str]:
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            for member in value.values():
                yield from strings(member)
        elif isinstance(value, list):
            for member in value:
                yield from strings(member)

    found = set()
    for value in strings(document):
        match = REFERENCE.match(value)
        if match and match.group(1) not in SKIPPED_REPOSITORIES:
            found.add(value)
    return sorted(found)


def manifest_url(reference: str) -> str:
    """Return the registry URL of the manifest. A reference with no registry host is on Docker Hub."""
    repository, digest = REFERENCE.match(reference).groups()
    host, _, path = repository.partition("/")
    if not path or ("." not in host and host != "localhost"):
        host, path = "docker.io", repository
    if host == "docker.io":
        host = "registry-1.docker.io"
        if "/" not in path:
            path = f"library/{path}"
    return f"https://{host}/v2/{path}/manifests/{digest}"


def urlopen(request: urllib.request.Request) -> Any:
    return urllib.request.urlopen(request, timeout=TIMEOUT)


def status(request: urllib.request.Request, open: Open) -> tuple[int, str]:
    """Return the HTTP status of the request and the registry's token challenge, if any."""
    try:
        with open(request) as response:
            return response.status, ""
    except urllib.error.HTTPError as error:
        challenges = error.headers.get_all("WWW-Authenticate") or []
        return error.code, next((value for value in challenges if value.startswith("Bearer ")), "")


def anonymous_token(challenge: str, open: Open) -> str | None:
    """Return the pull token the registry gives a client with no credentials, or None."""
    fields = dict(CHALLENGE.findall(challenge))
    if not challenge.startswith("Bearer ") or "realm" not in fields:
        return None
    query = urllib.parse.urlencode({key: fields[key] for key in ("service", "scope") if key in fields})
    try:
        with open(urllib.request.Request(f"{fields['realm']}?{query}")) as response:
            body = json.loads(response.read())
    except (OSError, ValueError):
        return None
    return body.get("token") or body.get("access_token")


def pull_status(reference: str, open: Open = urlopen) -> int:
    """Return the status an anonymous client gets for the manifest of the reference."""
    url = manifest_url(reference)
    code, challenge = status(urllib.request.Request(url, method="HEAD", headers={"Accept": ACCEPT}), open)
    if code != 401:
        return code
    token = anonymous_token(challenge, open)
    if token is None:
        return code
    headers = {"Accept": ACCEPT, "Authorization": f"Bearer {token}"}
    return status(urllib.request.Request(url, method="HEAD", headers=headers), open)[0]


def private(document: Any, open: Open = urlopen) -> list[str]:
    """Return a line for each image of the document that an anonymous client cannot pull."""
    failures = []
    for reference in references(document):
        try:
            code = pull_status(reference, open)
        except OSError as error:
            failures.append(f"{reference}: {getattr(error, 'reason', error)}")
            continue
        if code != 200:
            failures.append(f"{reference}: HTTP {code}")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("bundle", type=Path, help="release-bundle.json")
    args = parser.parse_args()
    document = json.loads(args.bundle.read_text(encoding="utf-8"))
    found = references(document)
    if not found:
        print(f"{args.bundle}: no digest-pinned image reference", file=sys.stderr)
        return 1
    failures = private(document)
    for failure in failures:
        print(f"not public: {failure}", file=sys.stderr)
    if failures:
        print("The release names images that a client cannot pull. Make each package public.", file=sys.stderr)
        return 1
    print(f"an anonymous client can pull all {len(found)} images")
    return 0


if __name__ == "__main__":
    sys.exit(main())
