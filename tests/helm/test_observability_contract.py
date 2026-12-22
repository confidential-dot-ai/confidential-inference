"""The metric labels of docs/observability-metrics.yaml against what the chart ships."""
from __future__ import annotations

import copy
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CONTRACT = yaml.safe_load((ROOT / "docs/observability-metrics.yaml").read_text())
TELEMETRY = yaml.safe_load((ROOT / "helm/confidential-inference/values.yaml").read_text())["telemetry"]


def rule_labels(promql: str) -> set[str]:
    """The labels a PromQL expression groups or filters by."""
    labels = set()
    for group in re.findall(r"\b(?:by|without)\s*\(([^)]*)\)", promql):
        labels.update(name.strip() for name in group.split(",") if name.strip())
    for matchers in re.findall(r"\{([^}]*)\}", promql):
        labels.update(re.findall(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:=~|!~|!=|=)", matchers))
    return labels


def violations(contract: dict, telemetry: dict) -> list[str]:
    forbidden = set(contract["collection"]["sensitiveLabelsForbidden"])
    gateway_only = set(contract["collection"]["gatewayOnlyBoundedLabels"])
    found = []
    jobs = {"common": telemetry["commonLabels"], **telemetry["labels"]}
    for job, labels in jobs.items():
        found += [f"telemetry.labels.{job} ships forbidden label {label}" for label in forbidden & set(labels)]
        if job != "gateway":
            found += [f"telemetry.labels.{job} ships gateway-only label {label}" for label in gateway_only & set(labels)]
    for rule in contract["recordingRules"]:
        labels = rule_labels(rule["promql"])
        found += [f"{rule['record']} uses forbidden label {label}" for label in forbidden & labels]
        if not rule.get("gatewayOnly"):
            found += [f"{rule['record']} uses gateway-only label {label}" for label in gateway_only & labels]
        elif undeclared := labels - gateway_only - {"environment", "le"}:
            found.append(f"{rule['record']} is gatewayOnly but uses undeclared labels {sorted(undeclared)}")
    return found


class ObservabilityContractTest(unittest.TestCase):
    def test_no_shipped_label_or_recording_rule_breaks_the_contract(self):
        self.assertEqual(violations(CONTRACT, TELEMETRY), [])

    def test_a_forbidden_label_in_the_allowlist_fails(self):
        for label in CONTRACT["collection"]["sensitiveLabelsForbidden"]:
            telemetry = copy.deepcopy(TELEMETRY)
            telemetry["labels"]["gateway"].append(label)
            self.assertEqual(violations(CONTRACT, telemetry),
                             [f"telemetry.labels.gateway ships forbidden label {label}"])

    def test_a_forbidden_label_in_a_recording_rule_fails(self):
        contract = copy.deepcopy(CONTRACT)
        contract["recordingRules"].append({"record": "r", "promql": 'sum by (environment) (x{api_key=~".+"})'})
        self.assertEqual(violations(contract, TELEMETRY), ["r uses forbidden label api_key"])

    def test_the_key_label_ships_only_from_the_gateway(self):
        telemetry = copy.deepcopy(TELEMETRY)
        telemetry["labels"]["router"].append("key_id")
        self.assertEqual(violations(CONTRACT, telemetry), ["telemetry.labels.router ships gateway-only label key_id"])


if __name__ == "__main__":
    unittest.main()
