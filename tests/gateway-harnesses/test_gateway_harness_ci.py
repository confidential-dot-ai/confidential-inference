"""Unit tests for scripts/gateway-harness-ci.py."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "gateway-harness-ci.py"
VALUES_FILE = ROOT / "helm" / "confidential-inference" / "values.yaml"


def _load_module():
    spec = importlib.util.spec_from_file_location("gateway_harness_ci", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    import sys
    sys.modules["gateway_harness_ci"] = module
    spec.loader.exec_module(module)
    return module


MOD = _load_module()


class TestGatewayHarnessCI(unittest.TestCase):
    def test_load_supported_parameters_from_repo_values(self) -> None:
        params = MOD.load_supported_parameters(VALUES_FILE)
        self.assertIsInstance(params, list)

    def test_parse_supported_parameters_fallback_with_entries(self) -> None:
        sample = (
            "environment: test\n"
            "gateway:\n"
            "  replicas: 1\n"
            "  supportedParameters:\n"
            "    - {name: model}\n"
            "    - {name: messages}\n"
            "    - {name: \"n\", allowed: [1]}\n"
            "    - {name: logprobs, allowed: [false]}\n"
            "  usage:\n"
            "    enabled: false\n"
        )
        parsed = MOD._parse_supported_parameters_fallback(sample)
        self.assertEqual(
            parsed,
            [
                {"name": "model"},
                {"name": "messages"},
                {"name": "n", "allowed": [1]},
                {"name": "logprobs", "allowed": [False]},
            ],
        )

    def test_build_runtime_config_shape(self) -> None:
        cfg = MOD.build_runtime_config("ci-mock-model", [{"name": "model"}])
        self.assertEqual(cfg["schemaVersion"], 1)
        self.assertEqual(cfg["catalogModelIds"], ["ci-mock-model"])
        self.assertEqual(cfg["inferenceModelIds"], ["ci-mock-model"])
        self.assertEqual(cfg["supportedParameters"], [{"name": "model"}])
        self.assertGreaterEqual(cfg["bodyMemoryBytes"], 5 * cfg["maximumBodyBytes"])

    def test_select_harnesses(self) -> None:
        all_specs = MOD.select_harnesses(["all"])
        self.assertEqual(len(all_specs), 10)
        names = [s.name for s in all_specs]
        self.assertEqual(
            names,
            [
                "claude-code",
                "codex",
                "prime-agent",
                "pi",
                "openclaw",
                "hermes",
                "opencode",
                "aider",
                "cline",
                "goose",
            ],
        )
        subset = MOD.select_harnesses(["claude-code,codex", "codex"])
        self.assertEqual([s.name for s in subset], ["claude-code", "codex"])
        with self.assertRaises(MOD.HarnessError):
            MOD.select_harnesses(["nonexistent"])

    def test_prepare_all_ten_harnesses(self) -> None:
        ambient = {
            "PATH": "/usr/bin:/bin",
            "OPENAI_API_KEY": "leaked-external-key",
            "ANTHROPIC_API_KEY": "leaked-anthropic-key",
            "CLAUDE_FOO": "bar",
        }
        for spec in MOD.HARNESSES:
            with self.subTest(harness=spec.name):
                with tempfile.TemporaryDirectory() as tmp:
                    prepared = MOD.prepare_harness(
                        spec,
                        Path(tmp),
                        base_url="http://127.0.0.1:9443",
                        model="ci-mock-model",
                        api_key="test-secret-key",
                        base_env=ambient,
                    )
                    self.assertTrue(prepared.command)
                    self.assertEqual(prepared.command[0], spec.binary)
                    self.assertNotIn("CLAUDE_FOO", prepared.env)
                    self.assertNotEqual(prepared.env.get("OPENAI_API_KEY"), "leaked-external-key")
                    self.assertNotEqual(prepared.env.get("ANTHROPIC_API_KEY"), "leaked-anthropic-key")
                    self.assertTrue((prepared.cwd / "hello.txt").is_file())

    def test_evaluate_output(self) -> None:
        self.assertIsNone(MOD.evaluate_output(0, '{"result":"PONG"}', ""))
        self.assertIsNone(MOD.evaluate_output(0, "pong\n", ""))
        self.assertIsNotNone(MOD.evaluate_output(1, "PONG", ""))
        self.assertIsNotNone(MOD.evaluate_output(0, "", ""))
        self.assertIsNotNone(MOD.evaluate_output(0, "HTTP 400 Bad Request PONG", ""))
        self.assertIsNotNone(MOD.evaluate_output(0, '{"type":"invalid_request_error"} PONG', ""))
        self.assertIsNotNone(MOD.evaluate_output(0, "hello world without expected token", ""))

    def test_scrub_secret(self) -> None:
        self.assertEqual(MOD.scrub_secret("token=abc123 ok", "abc123"), "token=[REDACTED] ok")

    def test_merge_reports_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            in_dir = Path(tmp)
            (in_dir / "harness-codex.json").write_text(
                json.dumps({
                    "model": "ci-mock-model",
                    "harnesses": [{
                        "name": "codex",
                        "displayName": "OpenAI Codex",
                        "endpoint": "/v1/responses",
                        "version": "0.174.0",
                        "durationSeconds": 1.2,
                        "result": "pass",
                        "message": "ok",
                    }],
                }),
                encoding="utf-8",
            )
            (in_dir / "harness-claude-code.json").write_text(
                json.dumps({
                    "model": "ci-mock-model",
                    "harnesses": [{
                        "name": "claude-code",
                        "displayName": "Claude Code",
                        "endpoint": "/v1/messages",
                        "version": "2.1.329",
                        "durationSeconds": 0.8,
                        "result": "pass",
                        "message": "ok",
                    }],
                }),
                encoding="utf-8",
            )
            merged = MOD.merge_reports(in_dir)
            self.assertEqual(merged["result"], "pass")
            self.assertEqual(merged["passed"], 2)
            self.assertEqual(merged["total"], 2)
            # Canonical order puts claude-code before codex
            self.assertEqual([h["name"] for h in merged["harnesses"]], ["claude-code", "codex"])
            md = MOD.format_summary_markdown(merged)
            self.assertIn("Gateway Harness CI Tests: **PASS**", md)
            self.assertIn("`claude-code`", md)
            self.assertIn("`codex`", md)


if __name__ == "__main__":
    unittest.main()
