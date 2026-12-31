import copy
import json
import re
import subprocess
import unittest
from pathlib import Path

import jsonschema
import yaml


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def validate(instance: dict, schema: dict) -> None:
    jsonschema.validate(
        instance,
        schema,
        format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER,
    )


class GatewayInferenceContractTests(unittest.TestCase):
    """Checks api/gateway-inference.openapi.json against the gateway source."""

    EXPECTED_PATHS = {
        "/health",
        "/ready",
        "/v1/models",
        "/v1/provider/models",
        "/v1/chat/completions",
        "/v1/completions",
        "/v1/responses",
        "/v1/messages",
        "/v1/discovery",
        "/.well-known/ta-cert.pem",
        "/.well-known/mesh-ca.pem",
        "/.well-known/c8s/{path}",
        "/allowlist",
        "/allowlist/objects/sha256/{digest}",
        "/readyz",
        "/healthz",
        "/usage-reporter-key",
    }

    # Every module that adds routes to the public listener, not only lib.rs.
    PUBLIC_ROUTE_SOURCES = (
        "services/gateway/src/lib.rs",
        "services/gateway/src/cloud_usage.rs",
    )

    @classmethod
    def setUpClass(cls):
        cls.contract = load(ROOT / "api/gateway-inference.openapi.json")
        cls.gateway_source = (
            ROOT / "services/gateway/src/lib.rs"
        ).read_text(encoding="utf-8")
        cls.public_route_sources = [
            (ROOT / path).read_text(encoding="utf-8")
            for path in cls.PUBLIC_ROUTE_SOURCES
        ]

    def test_contract_is_valid_json(self):
        self.assertEqual(self.contract["openapi"], "3.1.0")
        self.assertIn("paths", self.contract)

    def test_key_limit_errors_are_documented(self):
        """The 429 response lists the per-key limit codes that lib.rs emits."""
        capacity = self.contract["components"]["responses"]["InferenceCapacity"]
        codes = {
            example["value"]["error"]["code"]
            for example in capacity["content"]["application/json"]["examples"].values()
        }
        for code in ("rate_limit_exceeded", "insufficient_quota", "token_budget_unavailable"):
            self.assertIn(code, codes)
            self.assertIn(f'"{code}"', self.gateway_source)

    def test_expected_paths_are_present(self):
        self.assertEqual(set(self.contract["paths"]), self.EXPECTED_PATHS)

    def test_paths_match_the_gateway_route_table(self):
        """The Rust-served paths in the spec must equal the .route(...) calls of
        the public listener's modules, by literal or by a path constant."""
        routed_paths = set()
        for source in self.public_route_sources:
            constants = dict(
                re.findall(r'const ([A-Z_]+): &str = "([^"]+)";', source)
            )
            for literal, constant in re.findall(
                r'\.route\(\s*(?:"([^"]+)"|([A-Z_]+)\s*,)', source
            ):
                self.assertTrue(literal or constant in constants, constant)
                routed_paths.add(literal or constants[constant])
        self.assertTrue(routed_paths, "no .route(...) calls found")

        rust_served_spec_paths = {
            path
            for path, item in self.contract["paths"].items()
            for operation in item.values()
            if "tls-lb-static" not in operation.get("tags", [])
        }
        self.assertEqual(rust_served_spec_paths, routed_paths)


if __name__ == "__main__":
    unittest.main()
