"""The audit routes of docs/telemetry-egress.md against the gateway and the log policy."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GATEWAY = ROOT / "services/gateway/src"
DOC = (ROOT / "docs/telemetry-egress.md").read_text()


def policy_route_pattern() -> str:
    text = (ROOT / "helm/confidential-inference/templates/_log-policy.tpl").read_text()
    return re.search(r"^  route: \{string: '([^']+)'\}", text, re.M).group(1)


def gateway_routes() -> set[str]:
    lib = (GATEWAY / "lib.rs").read_text()
    api = (GATEWAY / "inference_api.rs").read_text()
    return set(re.findall(r'route: "(/v1/[^"]+)"', lib)) | set(re.findall(r'=> "(/v1/[^"]+)"', api))


def doc_routes(sentence_start: str) -> set[str]:
    sentence = re.search(re.escape(sentence_start) + r"(.*?)\.\s", DOC, re.S)
    if sentence is None:
        raise AssertionError(f"docs/telemetry-egress.md has no sentence {sentence_start!r}")
    return set(re.findall(r"`(/v1/[^`]+)`", sentence.group(1)))


class AuditRoutesTest(unittest.TestCase):
    def test_the_doc_names_the_routes_the_log_policy_lets_leave(self):
        pattern = re.compile(policy_route_pattern())
        routes = gateway_routes()
        self.assertEqual(len(routes), 6, routes)
        leaving = {route for route in routes if pattern.match(route)}
        self.assertEqual(doc_routes("The log policy lets a record leave only for"), leaving)
        self.assertEqual(doc_routes("The node log agent drops the records of"), routes - leaving)


if __name__ == "__main__":
    unittest.main()
