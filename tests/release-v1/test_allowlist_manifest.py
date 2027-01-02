"""Tests for scripts/render-allowlist-manifest.py.

They use no network and no git. fixtures/spec/ holds exact copies of files of
the attestation spec (github.com/confidential-dot-ai/attestation-spec) at
commit 0c56475593261e5c5c97decb8aa2ac47d0c2f415.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

import jsonschema
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[2]
SPEC = ROOT / "tests/release-v1/fixtures/spec"
# To bump: copy schemas/<name> or test-vectors/<name> with `git show <commit>:<path>`, then set its SHA-256 here.
SPEC_FILES = {
    "proof-schemas.json": "4760ca50286cc5c68af8ebff6216ac6d1948a4e5f929ef93b4e0a2072090d067",
    "canonical.json": "1424002114ecb5959695befbe1748391deb8c32756ec59fa65cff395037d1a2f",
    "allowlist-manifest.schema.json": "d05c9c5188e21c85cc764a2841cc764aef2621ef37ec7c619ea983be9af34a67",
    "common.schema.json": "7ac90d295b46cd5e6ba420e9ad19b2c3f87fb9021567a8944f811bb51ccf04ec",
    "boot-manifest.schema.json": "bcbb4120804d15439f20400fa351c8826c584e59559d016233947e28ac4c317f",
}
ALLOWLIST = (b'{"component_sets":[{"retire_after":"2027-06-30T00:00:00Z","sha256":"sha256:' + b"1" * 64 + b'"}],'
             b'"schema":"c8s.allowlist/v2","workloads":{"gateway":{"containers":[{"digest":"sha256:' + b"2" * 64
             + b'"}],"host_ports":[{"container_port":8080,"host_port":443,"protocol":"TCP"}],"init_containers":[],'
             b'"node_service":false}}}')
C8S_MANIFEST = b'{"schema": "c8s.release-manifest/v1"}\n'
FLAGS = {
    "channel": "production",
    "version": "v0.27.0",
    "source_commit": "0123456789abcdef0123456789abcdef01234567",
    "c8s_manifest_url": "https://example.com/c8s/v0.150.0/release-manifest.json",
}
# The expected output for ALLOWLIST, C8S_MANIFEST and FLAGS.
MANIFEST = (
    b'{"allowlist_sha256":"sha256:b33538d813ea2a092be3b2a08a13ab22d171874dd54f44e9ad17125a5311ab68",'
    b'"allowlist_url":"https://github.com/confidential-dot-ai/confidential-inference/releases/download/v0.27.0/'
    b'allowlist-production.json",'
    b'"c8s_ref":{"sha256":"sha256:3bdf96056f8ebdcd00af7d651915e50a071597de8a9b22aa3e164e71aadfe02c",'
    b'"url":"https://example.com/c8s/v0.150.0/release-manifest.json"},'
    b'"channel":"production","product":"confidential-inference","schema":"c8s.allowlist-manifest/v1",'
    b'"source":{"commit":"0123456789abcdef0123456789abcdef01234567",'
    b'"repo":"github.com/confidential-dot-ai/confidential-inference"},"version":"v0.27.0"}'
)


def load(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


TOOL = load("render_allowlist_manifest", "scripts/render-allowlist-manifest.py")


def read_spec(name: str):
    return json.loads((SPEC / name).read_bytes())


def manifest_validator() -> jsonschema.Draft202012Validator:
    registry = Registry().with_resources(
        (name, Resource.from_contents(read_spec(name))) for name in ("common.schema.json", "boot-manifest.schema.json"))
    return jsonschema.Draft202012Validator(read_spec("allowlist-manifest.schema.json"), registry=registry)


class SpecTests(unittest.TestCase):
    def test_copies_match_the_pinned_digests(self):
        for name, digest in SPEC_FILES.items():
            with self.subTest(name=name):
                self.assertEqual(hashlib.sha256((SPEC / name).read_bytes()).hexdigest(), digest)

    def test_the_schema_decides_the_allowlist_manifest_vectors(self):
        cases = [case for case in read_spec("proof-schemas.json")["cases"]
                 if case["schema"] == "allowlist-manifest.schema.json"]
        self.assertEqual([case["name"] for case in cases],
                         ["allowlist-by-reference", "allowlist-embedded-measurement", "allowlist-embedded-release"])
        validator = manifest_validator()
        for case in cases:
            with self.subTest(name=case["name"]):
                self.assertIs(validator.is_valid(case["input"]), case["expected"])

    def test_canonical_json_gives_the_spec_bytes_or_refuses(self):
        refused = []
        for case in read_spec("canonical.json")["cases"]:
            raw, expected = case["input"]["raw"].encode(), case["expected"]
            try:
                canonical = TOOL.canonical_json(TOOL.parse_json(raw))
            except TOOL.ManifestError:
                refused.append(case["name"])
                continue
            with self.subTest(name=case["name"]):
                self.assertEqual(canonical, expected["jcs"].encode())
                self.assertIs(canonical == raw, expected["canonical"])
        self.assertEqual(refused, ["utf16-order", "duplicate-escaped-key"])

    def test_canonical_json_writes_utf8_and_refuses_other_numbers(self):
        self.assertEqual(TOOL.canonical_json({"b": "é", "a": [True, None, 2**53 - 1]}),
                         '{"a":[true,null,9007199254740991],"b":"é"}'.encode())
        for number in (1.5, 2**53, -(2**53)):
            with self.subTest(number=number), self.assertRaises(TOOL.ManifestError):
                TOOL.canonical_json({"port": number})


class RenderTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.allowlist = self.dir / "allowlist.json"
        self.allowlist.write_bytes(ALLOWLIST)
        (self.dir / "c8s.json").write_bytes(C8S_MANIFEST)
        self.output = self.dir / "manifest.json"

    def render(self, **changes: str) -> int:
        flags = {**FLAGS, "c8s_manifest": str(self.dir / "c8s.json"), "allowlist": str(self.allowlist),
                 "output": str(self.output), **changes}
        self.stdout = io.StringIO()
        with contextlib.redirect_stdout(self.stdout), contextlib.redirect_stderr(io.StringIO()):
            return TOOL.main([part for name, value in flags.items() for part in (f"--{name.replace('_', '-')}", value)])

    def assert_refused(self, **changes: str) -> None:
        self.output.write_bytes(b"earlier output")
        self.assertEqual(self.render(**changes), 1)
        self.assertEqual(self.output.read_bytes(), b"earlier output")
        self.assertEqual(self.stdout.getvalue(), "")

    def test_render_writes_the_golden_manifest(self):
        self.assertEqual(self.render(), 0)
        self.assertEqual(self.output.read_bytes(), MANIFEST)
        self.assertEqual(self.stdout.getvalue(), f"sha256:{hashlib.sha256(MANIFEST).hexdigest()}\n")

    def test_the_manifest_is_valid_under_the_schema(self):
        self.assertEqual(self.render(), 0)
        manifest_validator().validate(json.loads(self.output.read_bytes()))

    def test_a_flag_out_of_range_is_refused(self):
        for flag, value in (
            ("version", "0.27.0"), ("version", "v0.27.0-rc.1"), ("version", "v0.27.0-staging"),
            ("source_commit", "0" * 39), ("source_commit", "A" * 40), ("source_commit", "0" * 41),
            ("channel", "Production"), ("channel", "a" * 64), ("channel", "production/x"),
            ("c8s_manifest_url", "http://example.com/c8s.json"), ("c8s_manifest_url", "https://example.com/a b"),
            ("c8s_manifest_url", "https://example.com/a\\b"), ("c8s_manifest_url", "https://example.com/\ufeff"),
            ("c8s_manifest", str(self.dir / "missing.json")),
        ):
            with self.subTest(flag=flag, value=value):
                self.assert_refused(**{flag: value})

    def test_an_allowlist_that_is_not_canonical_v2_is_refused(self):
        v2 = b'{"schema":"c8s.allowlist/v2"'
        for name, data in (
            ("schema v1", ALLOWLIST.replace(b"c8s.allowlist/v2", b"c8s.allowlist/v1")),
            ("trailing newline", ALLOWLIST + b"\n"),
            ("spaces", json.dumps(json.loads(ALLOWLIST)).encode()),
            ("member order", v2 + b',"a":1}'),
            ("duplicate member", ALLOWLIST.replace(b'"schema"', v2[1:] + b',"schema"')),
            ("float", ALLOWLIST.replace(b'"host_port":443', b'"host_port":443.0')),
            ("name outside the BMP", v2 + ',"\U0001F600":1}'.encode()),
            ("not JSON", ALLOWLIST[:-1]),
            ("deep nesting", b'{"a":' + b"[" * 100000 + b"]" * 100000 + b"," + v2[1:] + b"}"),
        ):
            with self.subTest(name=name):
                self.allowlist.write_bytes(data)
                self.assert_refused()


if __name__ == "__main__":
    unittest.main()
