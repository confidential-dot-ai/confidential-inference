"""scripts/check-public-images.py: every image of a release bundle pulls without credentials."""

import email.message
import io
import json
import runpy
import unittest
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK = runpy.run_path(str(ROOT / "scripts/check-public-images.py"))

DIGEST = "sha256:" + "a" * 64
PUBLIC = f"ghcr.io/example/public@{DIGEST}"
PRIVATE = f"ghcr.io/example/private@{DIGEST}"
HUB = f"nginx/nginx-unprivileged@{DIGEST}"
TAGGED = f"ghcr.io/example/public:v1.0@{DIGEST}"
OFFICIAL = f"nginx@{DIGEST}"
CHALLENGE = 'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:{}:pull"'


class Response(io.BytesIO):
    status = 200


def refusal(request, code, *challenges):
    headers = email.message.Message()
    for challenge in challenges:
        headers["WWW-Authenticate"] = challenge
    return urllib.error.HTTPError(request.full_url, code, "refused", headers, None)


def registry(request):
    """A registry that serves example/public to a token holder, and gives no token for example/private."""
    url = request.full_url
    if url.startswith("https://ghcr.io/token?"):
        if "example%2Fprivate" in url:
            raise refusal(request, 401)
        return Response(json.dumps({"token": "anonymous"}).encode())
    if url.startswith("https://registry-1.docker.io/"):
        return Response()
    name = url.removeprefix("https://ghcr.io/v2/").split("/manifests/")[0]
    if request.get_header("Authorization") == "Bearer anonymous":
        return Response()
    raise refusal(request, 401, 'Basic realm="ghcr.io"', CHALLENGE.format(name))


class PublicImagesTests(unittest.TestCase):
    def test_references_are_the_digest_pinned_strings_once_each(self):
        document = {
            "images": {"gateway": PUBLIC, "again": PUBLIC, "tagged": TAGGED},
            "c8s": {"coreImages": [HUB, OFFICIAL]},
            "chart": {"reference": "ghcr.io/example/charts/chart:0.1.0", "sha256": DIGEST},
        }
        self.assertEqual(CHECK["references"](document), sorted([PUBLIC, TAGGED, HUB, OFFICIAL]))

    def test_manifest_url_names_the_registry(self):
        for reference, url in (
            (PUBLIC, f"https://ghcr.io/v2/example/public/manifests/{DIGEST}"),
            (TAGGED, f"https://ghcr.io/v2/example/public/manifests/{DIGEST}"),
            (OFFICIAL, f"https://registry-1.docker.io/v2/library/nginx/manifests/{DIGEST}"),
            (HUB, f"https://registry-1.docker.io/v2/nginx/nginx-unprivileged/manifests/{DIGEST}"),
            (f"docker.io/otel/collector@{DIGEST}", f"https://registry-1.docker.io/v2/otel/collector/manifests/{DIGEST}"),
        ):
            with self.subTest(reference=reference):
                self.assertEqual(CHECK["manifest_url"](reference), url)

    def test_pull_status(self):
        for reference, want in ((PUBLIC, 200), (TAGGED, 200), (HUB, 200), (PRIVATE, 401)):
            with self.subTest(reference=reference):
                self.assertEqual(CHECK["pull_status"](reference, registry), want)

    def test_private_names_each_image_that_does_not_pull(self):
        document = {"images": {"gateway": PUBLIC, "router": PRIVATE}, "c8s": {"coreImages": [HUB]}}
        self.assertEqual(CHECK["private"](document, registry), [f"{PRIVATE}: HTTP 401"])

    def test_private_reports_a_registry_that_does_not_answer(self):
        for error, reason in ((urllib.error.URLError("no route"), "no route"),
                              (ConnectionResetError("reset by peer"), "reset by peer")):
            with self.subTest(error=error):
                def unreachable(request, error=error):
                    raise error

                self.assertEqual(CHECK["private"]({"image": PUBLIC}, unreachable), [f"{PUBLIC}: {reason}"])

    def test_anonymous_token_refuses_non_https_realm(self):
        called = []

        def must_not_call(request):
            called.append(request.full_url)
            return Response(json.dumps({"token": "bad"}).encode())

        for realm in (
            "http://ghcr.io/token",
            "file:///etc/passwd",
            "https://",
            "ftp://ghcr.io/token",
            "HTTPS://ghcr.io/token",
        ):
            with self.subTest(realm=realm):
                challenge = f'Bearer realm="{realm}",service="ghcr.io",scope="repository:example/public:pull"'
                self.assertIsNone(CHECK["anonymous_token"](challenge, must_not_call))
        self.assertEqual(called, [])

        def http_realm_registry(request):
            if request.full_url.startswith("https://ghcr.io/v2/"):
                raise refusal(
                    request,
                    401,
                    'Bearer realm="http://ghcr.io/token",service="ghcr.io",scope="repository:example/public:pull"',
                )
            called.append(request.full_url)
            return Response(json.dumps({"token": "bad"}).encode())

        self.assertEqual(CHECK["pull_status"](PUBLIC, http_realm_registry), 401)
        self.assertEqual(called, [])


if __name__ == "__main__":
    unittest.main()
