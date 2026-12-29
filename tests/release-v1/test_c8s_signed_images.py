"""The pinned C8s images are the ones that the signed statements of the C8s release name."""

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import c8s_release  # noqa: E402

TAG, COMMIT = "v0.144.0", "a" * 40
REGISTRY = "ghcr.io/confidential-dot-ai/"
WORKER, TA = REGISTRY + "guests/worker", REGISTRY + "guests/trust-authority"
OPERATOR = REGISTRY + "c8s-operator"


def digest(digit: str) -> str:
    return "sha256:" + digit * 64


PINS = {
    "release": TAG, "sourceCommit": COMMIT,
    "coreImages": [f"{OPERATOR}@{digest('1')}", f"nginx/nginx-unprivileged@{digest('2')}"],
    "nodeImage": {"reference": WORKER, "digest": digest("3")},
    "nodeManifestArtifact": {"digest": digest("4"), "manifestJson": digest("5")},
    "taImage": {"reference": TA, "digest": digest("6")},
    "taManifestArtifact": {"digest": digest("7"), "manifestJson": digest("8")},
}
SIGNED = {"images": {OPERATOR: digest("1"), REGISTRY + "get-cert": digest("9")}}
GUESTS = {
    "repository": c8s_release.C8S_REPOSITORY, "tag": TAG, "commit": COMMIT,
    "guests": {
        "worker": {"tdx": {"kubevirt": f"{WORKER}@{digest('3')}", "raw": f"{WORKER}@{digest('4')}",
                           "manifestJson": digest("5"), "diskRaw": digest("a")}},
        "ta": {"kubevirt": f"{TA}@{digest('6')}", "raw": f"{TA}@{digest('7')}",
               "manifestJson": digest("8"), "diskRaw": digest("b")},
    },
}


class SignedImageTests(unittest.TestCase):
    def require(self, pins=PINS, signed=SIGNED, guests=GUESTS):
        with mock.patch.object(c8s_release, "signed_guest_statement", return_value=guests):
            c8s_release.require_signed_images(pins, signed)

    def test_the_statements_must_name_every_pinned_c8s_image(self):
        self.require()
        for images in ({}, None, {OPERATOR: digest("0")}):
            with self.subTest(images=images), self.assertRaisesRegex(c8s_release.ReleaseError, "pinned core image"):
                self.require(signed={"images": images})
        for moved in ("registry.example/c8s-operator", "c8s-operator", "registry.example/nginx/nginx-unprivileged"):
            with self.subTest(moved=moved), self.assertRaisesRegex(c8s_release.ReleaseError, "pinned core image"):
                self.require(pins={**PINS, "coreImages": [f"{moved}@{digest('1')}"]})
        for path in (("nodeImage", "digest"), ("nodeManifestArtifact", "digest"), ("nodeManifestArtifact", "manifestJson"),
                     ("taImage", "digest"), ("taManifestArtifact", "digest"), ("taManifestArtifact", "manifestJson")):
            pins = copy.deepcopy(PINS)
            pins[path[0]][path[1]] = digest("0")
            with self.subTest(path=path), self.assertRaisesRegex(c8s_release.ReleaseError, "than the pinned ones"):
                self.require(pins=pins)
        for guests in ({}, {"worker": {"sev-snp": {}}, "ta": {}}):
            with self.subTest(guests=guests), self.assertRaisesRegex(c8s_release.ReleaseError, "no tdx guest images"):
                self.require(guests={"guests": guests})

    def test_the_guest_statement_needs_the_exact_signer_and_release(self):
        def statement(document, cosign_status=0):
            def run(command, **_kwargs):
                if command[0] == "gh":
                    directory = Path(command[command.index("--dir") + 1])
                    (directory / c8s_release.C8S_GUEST_STATEMENT).write_text(json.dumps(document))
                    return subprocess.CompletedProcess(command, 0, "", "")
                self.assertEqual(command[command.index("--certificate-identity") + 1],
                                 "https://github.com/confidential-dot-ai/confidential-kubernetes/"
                                 ".github/workflows/c8s-image-publish.yml@refs/heads/main")
                self.assertEqual(command[command.index("--trusted-root") + 1], str(c8s_release.TRUSTED_ROOT))
                return subprocess.CompletedProcess(command, cosign_status, "", "no match")
            with tempfile.TemporaryDirectory() as directory:
                return c8s_release.signed_guest_statement(TAG, COMMIT, Path(directory), run, "cosign")

        self.assertEqual(statement(GUESTS), GUESTS)
        with self.assertRaisesRegex(c8s_release.ReleaseError, "signature does not verify"):
            statement(GUESTS, cosign_status=1)
        for change in ({"tag": "v0.143.0"}, {"commit": "b" * 40}, {"repository": "example/other"}):
            with self.subTest(change), self.assertRaisesRegex(c8s_release.ReleaseError, "guest statement does not name"):
                statement({**GUESTS, **change})


if __name__ == "__main__":
    unittest.main()
