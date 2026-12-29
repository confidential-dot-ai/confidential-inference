#!/usr/bin/env python3
"""Gateway-level CI tests for the top 10 AI coding/agent harnesses.

Runs the real top-10 AI coding/agent harness CLIs (`claude-code`, `codex`,
`prime-agent`, `pi`, `openclaw`, `hermes`, `opencode`, `aider`, `cline`,
`goose`) against a locally built `confidential-gateway` backed by the
lightweight `mock_sglang` server (`services/gateway/examples/mock_sglang.rs`).

Subcommands:

    scripts/gateway-harness-ci.py list [--json]
    scripts/gateway-harness-ci.py run [--harness NAME ...]
                                      [--gateway-bin PATH]
                                      [--mock-sglang-bin PATH]
                                      [--values-file PATH]
                                      [--model ID]
                                      [--install | --skip-install]
                                      [--tools-dir DIR]
                                      [--timeout SECONDS]
                                      [--out FILE]
    scripts/gateway-harness-ci.py merge --in-dir DIR [--out FILE]

Each harness runs in an isolated mode-0700 sandbox so parallel or repeated
runs never touch the caller's `$HOME` or leak API keys into reports.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_VALUES_FILE = ROOT / "helm" / "confidential-inference" / "values.yaml"
DEFAULT_GATEWAY_BIN = ROOT / "target" / "debug" / "confidential-gateway"
DEFAULT_MOCK_SGLANG_BIN = ROOT / "target" / "debug" / "examples" / "mock_sglang"

SCHEMA = "confidential.ai/gateway-harness-ci/v1"
DEFAULT_MODEL = "ci-mock-model"
DEFAULT_PROMPT = "Reply with the exact word PONG and nothing else."
DEFAULT_TIMEOUT_SECONDS = 180
GATEWAY_PORT = 9443
GATEWAY_METRICS_PORT = 9090
OUTPUT_TAIL_CHARS = 1200

ERROR_PATTERNS = (
    re.compile(r"\bHTTP\s+(?:4\d\d|5\d\d)\b", re.IGNORECASE),
    re.compile(r"\bstatus(?:\s+code)?[:=]\s*(?:4\d\d|5\d\d)\b", re.IGNORECASE),
    re.compile(
        r"\b(?:400|401|403|404|422|429|500|502|503|504)\s+"
        r"(?:Bad Request|Unauthorized|Forbidden|Not Found|Unprocessable|"
        r"Too Many Requests|Internal Server Error|Bad Gateway|"
        r"Service Unavailable|Gateway Timeout)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\"type\"\s*:\s*\"(?:invalid_request_error|authentication_error|"
        r"permission_error|not_found_error|rate_limit_error|api_error|"
        r"overloaded_error|server_error)\"",
        re.IGNORECASE,
    ),
)

PONG_PATTERN = re.compile(r"\bPONG\b", re.IGNORECASE)


class HarnessError(RuntimeError):
    """A gateway harness CI configuration or runtime error."""


@dataclass(frozen=True)
class HarnessSpec:
    """Declarative specification for one AI coding/agent harness."""

    name: str
    display_name: str
    protocol: str
    endpoint: str
    binary: str
    # "npm" and "pip" take a package at an exact version. "archive" and "script" take the URL of a
    # versioned file with its SHA-256.
    install_kind: str
    install_target: str
    install_sha256: str = ""
    install_args: tuple[str, ...] = ()
    version_args: tuple[str, ...] = ("--version",)


# npm resolves the dependencies of the npm harnesses as the registry was at this time.
NPM_BEFORE = "2026-12-29T00:00:00Z"

# The one place that pins what the harness jobs install. To bump a harness, change its version, its
# SHA-256 when it has one, and NPM_BEFORE when the npm version is newer.
HARNESSES: tuple[HarnessSpec, ...] = (
    HarnessSpec(
        name="claude-code",
        display_name="Claude Code",
        protocol="anthropic-messages",
        endpoint="/v1/messages",
        binary="claude",
        install_kind="npm",
        install_target="@anthropic-ai/claude-code@2.1.358",
    ),
    HarnessSpec(
        name="codex",
        display_name="OpenAI Codex",
        protocol="openai-responses",
        endpoint="/v1/responses",
        binary="codex",
        install_kind="npm",
        install_target="@openai/codex@0.180.0",
    ),
    HarnessSpec(
        name="prime-agent",
        display_name="Prime Agent",
        protocol="openai-completions",
        endpoint="/v1/chat/completions",
        binary="prime-agent",
        install_kind="archive",
        install_target=(
            "https://pub-728493de92a943e2a9b2d17b4719f318.r2.dev/releases/v0.10.10/"
            "prime-agent-0.10.10-linux-x64.tar.gz"
        ),
        install_sha256="e9296ca88b4a452d2557b43121d9ef13854ea879cf64cb4bd2a92adc73c2a8e2",
    ),
    HarnessSpec(
        name="pi",
        display_name="Pi Coding Agent",
        protocol="openai-completions",
        endpoint="/v1/chat/completions",
        binary="pi",
        install_kind="npm",
        install_target="@mariozechner/pi-coding-agent@0.73.1",
    ),
    HarnessSpec(
        name="openclaw",
        display_name="OpenClaw",
        protocol="openai-completions",
        endpoint="/v1/chat/completions",
        binary="openclaw",
        install_kind="npm",
        install_target="openclaw@2026.12.22",
    ),
    HarnessSpec(
        name="hermes",
        display_name="Hermes Agent",
        protocol="openai-completions",
        endpoint="/v1/chat/completions",
        binary="hermes",
        install_kind="script",
        # v1.1.2. The script pins uv by SHA-256 and installs the locked dependencies of --commit.
        install_target=(
            "https://raw.githubusercontent.com/NousResearch/hermes-agent/"
            "d8778557d325ba4ad5c7da02ec9717c7e7b72e66/scripts/install.sh"
        ),
        install_sha256="3ed57075cda8a8301b3f39347852db0dbaad6fdd9c2f3c92c8719fd7b93cb084",
        install_args=(
            "--commit", "d8778557d325ba4ad5c7da02ec9717c7e7b72e66", "--skip-setup", "--skip-browser",
        ),
    ),
    HarnessSpec(
        name="opencode",
        display_name="OpenCode",
        protocol="openai-completions",
        endpoint="/v1/chat/completions",
        binary="opencode",
        install_kind="npm",
        install_target="opencode-ai@1.19.6",
    ),
    HarnessSpec(
        name="aider",
        display_name="Aider",
        protocol="openai-completions",
        endpoint="/v1/chat/completions",
        binary="aider",
        install_kind="pip",
        install_target="aider-chat==0.86.2",
    ),
    HarnessSpec(
        name="cline",
        display_name="Cline CLI",
        protocol="openai-completions",
        endpoint="/v1/chat/completions",
        binary="cline",
        install_kind="npm",
        install_target="cline@3.0.77",
    ),
    HarnessSpec(
        name="goose",
        display_name="Goose",
        protocol="openai-completions",
        endpoint="/v1/chat/completions",
        binary="goose",
        install_kind="archive",
        install_target=(
            "https://github.com/aaif-goose/goose/releases/download/v1.64.0/"
            "goose-x86_64-unknown-linux-gnu.tar.bz2"
        ),
        install_sha256="60d18abe7a93a38b4986192e317e11346761c4d25a5bd6faf831a1fc3246f4ad",
    ),
)

HARNESS_BY_NAME: dict[str, HarnessSpec] = {spec.name: spec for spec in HARNESSES}


@dataclass(frozen=True)
class PreparedRun:
    """Isolated command, environment, and working directory for one harness."""

    command: list[str]
    env: dict[str, str]
    cwd: Path
    pre_commands: tuple[list[str], ...] = ()


@dataclass(frozen=True)
class HarnessResult:
    """Structured result of running one harness against the local gateway."""

    name: str
    display_name: str
    protocol: str
    endpoint: str
    result: str
    message: str
    duration_seconds: float
    version: str | None = None
    exit_code: int | None = None
    stdout_tail: str = ""
    stderr_tail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "displayName": self.display_name,
            "protocol": self.protocol,
            "endpoint": self.endpoint,
            "result": self.result,
            "message": self.message,
            "durationSeconds": round(self.duration_seconds, 2),
            "version": self.version,
            "exitCode": self.exit_code,
            "stdoutTail": self.stdout_tail,
            "stderrTail": self.stderr_tail,
        }


def scrub_secret(text: str, secret: str) -> str:
    """Remove any occurrence of `secret` from captured output."""
    if not text or not secret:
        return text
    return text.replace(secret, "[REDACTED]")


def write_private_file(path: Path, content: str) -> None:
    """Write a file with mode 0600, creating parent directories with mode 0700."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(content)


def private_sandbox_dir(prefix: str) -> Path:
    """Create a mode-0700 sandbox directory, preferring `/dev/shm` when available."""
    base = "/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else None
    path = Path(tempfile.mkdtemp(prefix=prefix, dir=base))
    os.chmod(path, 0o700)
    return path


def _parse_supported_parameters_fallback(text: str) -> list[dict[str, Any]]:
    """Minimal stdlib parser for `gateway.supportedParameters` in values.yaml."""
    in_gateway = False
    in_params = False
    params: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        stripped = raw_line.split("#", 1)[0].rstrip()
        if not stripped.strip():
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            in_gateway = stripped == "gateway:"
            in_params = False
            continue
        if not in_gateway:
            continue
        if indent == 2:
            if stripped.strip() == "supportedParameters: []":
                return []
            in_params = stripped.strip() == "supportedParameters:"
            continue
        if in_params and indent >= 4:
            item = stripped.strip()
            if item.startswith("- "):
                body = item[2:].strip()
                if body.startswith("{") and body.endswith("}"):
                    inner = body[1:-1]
                    entry: dict[str, Any] = {}
                    name_match = re.search(r"name\s*:\s*['\"]?([a-z0-9_]+)['\"]?", inner)
                    if not name_match:
                        raise HarnessError(f"cannot parse supportedParameters entry: {item}")
                    entry["name"] = name_match.group(1)
                    allowed_match = re.search(r"allowed\s*:\s*(\[[^\]]*\])", inner)
                    if allowed_match:
                        entry["allowed"] = json.loads(allowed_match.group(1))
                    params.append(entry)
    return params


def load_supported_parameters(values_file: Path) -> list[dict[str, Any]]:
    """Load `gateway.supportedParameters` from `helm/confidential-inference/values.yaml`."""
    if not values_file.is_file():
        raise HarnessError(f"Helm values file not found: {values_file}")
    text = values_file.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        raw_params = _parse_supported_parameters_fallback(text)
    else:
        document = yaml.safe_load(text)
        if not isinstance(document, dict):
            raise HarnessError(f"{values_file} did not parse to a YAML mapping")
        gateway = document.get("gateway") or {}
        if not isinstance(gateway, dict):
            raise HarnessError(f"{values_file}: gateway must be a mapping")
        raw_params = gateway.get("supportedParameters")
        if raw_params is None:
            raw_params = []
        if not isinstance(raw_params, list):
            raise HarnessError(f"{values_file}: gateway.supportedParameters must be a list")

    normalized: list[dict[str, Any]] = []
    for entry in raw_params:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            raise HarnessError(f"invalid supportedParameters entry in {values_file}: {entry!r}")
        item: dict[str, Any] = {"name": entry["name"]}
        if entry.get("allowed"):
            item["allowed"] = list(entry["allowed"])
        normalized.append(item)
    return normalized


def build_runtime_config(
    model: str,
    supported_parameters: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a `GATEWAY_RUNTIME_CONFIG` JSON object matching `GatewaySettings`."""
    return {
        "schemaVersion": 1,
        "catalogModelIds": [model],
        "inferenceModelIds": [model],
        "maximumBodyBytes": 2_097_152,
        "bodyMemoryBytes": 268_435_456,
        "upstreamTimeoutSeconds": 300,
        "bodyTimeoutSeconds": 10,
        "streamIdleTimeoutSeconds": 60,
        "firstTokenTimeoutSeconds": 60,
        "streamKeepAliveSeconds": 15,
        "nonStreamTimeoutSeconds": 300,
        "streamHeaderWaitSeconds": 5,
        "attestationCacheSeconds": 10,
        "globalRequestConcurrency": 256,
        "perAddressConcurrency": 256,
        "inferenceConcurrency": 48,
        "inferenceQueue": 0,
        "queueTimeoutSeconds": 2,
        "perKeyConcurrency": 128,
        "attestationConcurrency": 4,
        "requestsPerAddressPerSecond": 256,
        "supportedParameters": supported_parameters,
    }


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_http_ok(url: str, *, timeout: float = 15.0, proc: subprocess.Popen[bytes] | None = None) -> None:
    deadline = time.monotonic() + timeout
    last_error = "no response"
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise HarnessError(f"process exited early with code {proc.returncode} while waiting for {url}")
        request = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=2.0) as response:  # noqa: S310 - loopback URL
                if response.status == 200:
                    return
                last_error = f"HTTP {response.status}"
        except urllib.error.HTTPError as error:
            last_error = f"HTTP {error.code}"
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            last_error = str(error)
        time.sleep(0.15)
    raise HarnessError(f"timed out waiting for {url} ({last_error})")


def _generate_p256_cert(cert_path: Path) -> None:
    """Generate a throwaway self-signed P-256 certificate for gateway startup."""
    openssl = shutil.which("openssl")
    if not openssl:
        raise HarnessError("openssl is required to generate an ephemeral admin signer certificate")
    key_path = cert_path.parent / "admin-signer.key"
    proc = subprocess.run(
        [openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_path)],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        raise HarnessError(f"openssl ecparam failed: {proc.stderr.strip()}")
    proc = subprocess.run(
        [
            openssl, "req", "-new", "-x509",
            "-key", str(key_path),
            "-out", str(cert_path),
            "-days", "1",
            "-subj", "/CN=ci-harness-admin",
        ],
        capture_output=True, text=True, check=False,
    )
    key_path.unlink(missing_ok=True)
    if proc.returncode != 0:
        raise HarnessError(f"openssl req failed: {proc.stderr.strip()}")


def _push_key_snapshot(base_url: str, *, environment: str, admin_key: str, client_key: str) -> None:
    """Push a single-key SHA-256 snapshot so the local gateway accepts `client_key`."""
    digest = hashlib.sha256(client_key.encode("utf-8")).digest()
    key_hash = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = json.dumps({
        "schemaVersion": "confidential.ai/key-registry-snapshot/v1",
        "environment": environment,
        "revision": 1,
        "generatedAt": now,
        "pepperFingerprint": "",
        "keys": [{
            "id": "ci-harness-key-1",
            "name": "ci-harness",
            "owner": "ci",
            "prefix": client_key[:8],
            "keyHash": key_hash,
            "hashAlgorithm": "sha256",
            "pepperFingerprint": "",
            "tags": ["ci"],
            "createdAt": now,
            "createdBy": "ci",
            "version": 1,
        }],
    }).encode("utf-8")
    request = urllib.request.Request(
        f"{base_url}/admin/v1/api-keys/snapshot",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {admin_key}",
        },
        method="PUT",
    )
    try:
        with urllib.request.urlopen(request, timeout=10.0) as response:  # noqa: S310 - loopback URL
            if response.status != 200:
                raise HarnessError(f"key snapshot push returned HTTP {response.status}")
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", "replace")
        raise HarnessError(f"key snapshot push failed (HTTP {error.code}): {body}") from None


def _verify_gateway_roundtrip(base_url: str, model: str, api_key: str) -> None:
    """Send one direct `/v1/chat/completions` probe through gateway -> mock_sglang."""
    payload = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": "ping"}],
        "stream": False,
    }).encode("utf-8")
    request = urllib.request.Request(
        f"{base_url}/v1/chat/completions",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10.0) as response:  # noqa: S310 - loopback URL
            body = response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", "replace")
        raise HarnessError(f"gateway warmup probe failed (HTTP {error.code}): {body}") from None
    if "PONG" not in body:
        raise HarnessError(f"gateway warmup probe did not return PONG: {body[:300]}")


class LocalGatewayStack:
    """Context manager running `mock_sglang` + `confidential-gateway` locally."""

    def __init__(
        self,
        *,
        gateway_bin: Path,
        mock_sglang_bin: Path,
        model: str,
        supported_parameters: list[dict[str, Any]],
    ) -> None:
        self.gateway_bin = gateway_bin
        self.mock_sglang_bin = mock_sglang_bin
        self.model = model
        self.supported_parameters = supported_parameters
        self.environment = "ci-harness"
        self.base_url = f"http://127.0.0.1:{GATEWAY_PORT}"
        self.api_key = f"ci-harness-{secrets.token_urlsafe(24)}"
        self._runtime_dir: Path | None = None
        self._mock_proc: subprocess.Popen[bytes] | None = None
        self._gateway_proc: subprocess.Popen[bytes] | None = None
        self._mock_log_path: Path | None = None
        self._gateway_log_path: Path | None = None
        self._mock_log_file: Any = None
        self._gateway_log_file: Any = None

    def __enter__(self) -> LocalGatewayStack:
        if not self.gateway_bin.is_file():
            raise HarnessError(
                f"confidential-gateway binary not found at {self.gateway_bin}; "
                "build it with `cargo build --locked --package confidential-gateway "
                "--bin confidential-gateway --example mock_sglang`"
            )
        if not self.mock_sglang_bin.is_file():
            raise HarnessError(
                f"mock_sglang binary not found at {self.mock_sglang_bin}; "
                "build it with `cargo build --locked --package confidential-gateway "
                "--bin confidential-gateway --example mock_sglang`"
            )

        self._runtime_dir = private_sandbox_dir("gateway-ci-stack-")
        try:
            mock_port = _find_free_port()
            mock_url = f"http://127.0.0.1:{mock_port}"

            self._mock_log_path = self._runtime_dir / "mock_sglang.log"
            self._gateway_log_path = self._runtime_dir / "gateway.log"
            self._mock_log_file = open(self._mock_log_path, "wb")
            self._gateway_log_file = open(self._gateway_log_path, "wb")

            self._mock_proc = subprocess.Popen(
                [
                    str(self.mock_sglang_bin),
                    "--listen", f"127.0.0.1:{mock_port}",
                    "--model", self.model,
                    "--reply", "PONG",
                ],
                stdout=self._mock_log_file,
                stderr=subprocess.STDOUT,
            )
            _wait_http_ok(f"{mock_url}/health", proc=self._mock_proc)

            pepper_path = self._runtime_dir / "pepper"
            write_private_file(pepper_path, secrets.token_hex(32))

            admin_token = secrets.token_urlsafe(36)
            admin_config_path = self._runtime_dir / "admin-config.json"
            write_private_file(admin_config_path, json.dumps({"token": admin_token}))

            signer_cert_path = self._runtime_dir / "admin-signer.crt"
            _generate_p256_cert(signer_cert_path)

            admin_api_key = secrets.token_urlsafe(32)
            admin_hashes_path = self._runtime_dir / "admin-api-key.sha256"
            write_private_file(
                admin_hashes_path,
                hashlib.sha256(admin_api_key.encode("utf-8")).hexdigest() + "\n",
            )

            runtime_config = build_runtime_config(self.model, self.supported_parameters)
            self._gateway_proc = subprocess.Popen(
                [
                    str(self.gateway_bin),
                    "--listen", f"127.0.0.1:{GATEWAY_PORT}",
                    "--metrics-listen", f"127.0.0.1:{GATEWAY_METRICS_PORT}",
                    "--allow-direct-inference-url",
                    "--inference-url", mock_url,
                    "--environment", self.environment,
                    "--model", self.model,
                    "--admin-endpoint", "https://admin.example.invalid/api/usage/ingest",
                    "--admin-config-file", str(admin_config_path),
                    # The one pushed snapshot is never confirmed by a pull.
                    "--key-snapshot-max-age-seconds", "86400",
                    "--api-key-pepper-file", str(pepper_path),
                    "--admin-signer-certificate-file", str(signer_cert_path),
                    "--admin-api-key-hashes-file", str(admin_hashes_path),
                    "--runtime-config", json.dumps(runtime_config),
                ],
                stdout=self._gateway_log_file,
                stderr=subprocess.STDOUT,
            )
            _wait_http_ok(f"{self.base_url}/health", proc=self._gateway_proc)
            _push_key_snapshot(
                self.base_url,
                environment=self.environment,
                admin_key=admin_api_key,
                client_key=self.api_key,
            )
            _wait_http_ok(f"{self.base_url}/ready", proc=self._gateway_proc)
            _verify_gateway_roundtrip(self.base_url, self.model, self.api_key)
            return self
        except Exception:
            self.dump_logs_to_stderr()
            self.__exit__(None, None, None)
            raise

    def dump_logs_to_stderr(self) -> None:
        for label, path in (("mock_sglang", self._mock_log_path), ("confidential-gateway", self._gateway_log_path)):
            if path and path.is_file():
                text = path.read_text(encoding="utf-8", errors="replace").strip()
                if text:
                    tail = scrub_secret(text[-2000:], self.api_key)
                    print(f"--- {label} log tail ---\n{tail}\n", file=sys.stderr)

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        for proc in (self._gateway_proc, self._mock_proc):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        for handle in (self._gateway_log_file, self._mock_log_file):
            if handle is not None:
                handle.close()
        if self._runtime_dir is not None:
            shutil.rmtree(self._runtime_dir, ignore_errors=True)


def _init_workspace(workspace: Path) -> None:
    """Create a tiny clean workspace directory (with a git repo) for coding harnesses."""
    workspace.mkdir(parents=True, exist_ok=True)
    (workspace / "hello.txt").write_text("hello confidential inference\n", encoding="utf-8")
    if shutil.which("git"):
        for cmd in (
            ["git", "init", "-q"],
            ["git", "config", "user.email", "ci@confidential.ai"],
            ["git", "config", "user.name", "CI"],
            ["git", "add", "hello.txt"],
            ["git", "commit", "-q", "-m", "init"],
        ):
            subprocess.run(cmd, cwd=workspace, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _base_env(home: Path, tools_path_entries: list[str], base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Build an isolated environment with private HOME/XDG dirs and tool bin paths."""
    source = dict(os.environ if base_env is None else base_env)
    for key in list(source):
        if any(key.startswith(prefix) for prefix in (
            "OPENAI_", "ANTHROPIC_", "GEMINI_", "GOOGLE_API_KEY", "OPENROUTER_",
            "DEEPSEEK_", "GROQ_", "TOGETHER_", "MISTRAL_", "AZURE_OPENAI_",
            "CLAUDE_", "CODEX_", "GOOSE_",
        )):
            source.pop(key, None)
    xdg_config = home / ".config"
    xdg_data = home / ".local" / "share"
    xdg_cache = home / ".cache"
    for directory in (xdg_config, xdg_data, xdg_cache):
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)

    extra_bins = [
        *tools_path_entries,
        str(home / ".local" / "bin"),
        str(home / ".prime" / "bin"),
        str(home / ".hermes" / "bin"),
        str(home / ".opencode" / "bin"),
    ]
    existing_path = source.get("PATH", "")
    source["PATH"] = os.pathsep.join([*extra_bins, existing_path]) if existing_path else os.pathsep.join(extra_bins)
    source["HOME"] = str(home)
    source["XDG_CONFIG_HOME"] = str(xdg_config)
    source["XDG_DATA_HOME"] = str(xdg_data)
    source["XDG_CACHE_HOME"] = str(xdg_cache)
    source["NO_COLOR"] = "1"
    source["CI"] = "true"
    return source


def prepare_harness(
    spec: HarnessSpec,
    sandbox: Path,
    *,
    base_url: str,
    model: str,
    api_key: str,
    prompt: str = DEFAULT_PROMPT,
    tools_path_entries: list[str] | None = None,
    base_env: dict[str, str] | None = None,
) -> PreparedRun:
    """Write isolated harness configuration and return the command + environment to run."""
    home = sandbox / "home"
    workspace = sandbox / "workspace"
    home.mkdir(parents=True, exist_ok=True, mode=0o700)
    _init_workspace(workspace)

    env = _base_env(home, list(tools_path_entries or []), base_env)
    v1_url = f"{base_url}/v1"

    if spec.name == "claude-code":
        env["ANTHROPIC_BASE_URL"] = base_url
        env["ANTHROPIC_AUTH_TOKEN"] = api_key
        env["ANTHROPIC_API_KEY"] = api_key
        env["ANTHROPIC_MODEL"] = model
        env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
        env["DISABLE_TELEMETRY"] = "1"
        env["DISABLE_ERROR_REPORTING"] = "1"
        env["DISABLE_AUTOUPDATER"] = "1"
        command = [
            spec.binary, "-p", prompt,
            "--model", model,
            "--output-format", "json",
            "--max-turns", "1",
            "--no-session-persistence",
        ]
        return PreparedRun(command=command, env=env, cwd=workspace)

    if spec.name == "codex":
        env["CONFIDENTIAL_API_KEY"] = api_key
        config_toml = (
            f"model = {json.dumps(model)}\n"
            'model_provider = "confidential"\n\n'
            "[model_providers.confidential]\n"
            'name = "Confidential Inference"\n'
            f"base_url = {json.dumps(v1_url)}\n"
            'wire_api = "responses"\n'
            'env_key = "CONFIDENTIAL_API_KEY"\n'
        )
        write_private_file(home / ".codex" / "config.toml", config_toml)
        command = [
            spec.binary, "exec",
            "--skip-git-repo-check",
            "--sandbox", "read-only",
            "--config", 'approval_policy="never"',
            "--json",
            prompt,
        ]
        return PreparedRun(command=command, env=env, cwd=workspace)

    if spec.name == "prime-agent":
        env["CONFIDENTIAL_API_KEY"] = api_key
        models_json = {
            "providers": {
                "confidential": {
                    "baseUrl": v1_url,
                    "api": "openai-completions",
                    "apiKey": api_key,
                    "models": [{
                        "id": model,
                        "name": model,
                        "contextWindow": 128000,
                        "maxTokens": 4096,
                        "reasoning": False,
                    }],
                }
            }
        }
        write_private_file(home / ".prime" / "agent" / "models.json", json.dumps(models_json, indent=2) + "\n")
        command = [spec.binary, "--provider", "confidential", "--model", model, "-p", prompt]
        return PreparedRun(command=command, env=env, cwd=workspace)

    if spec.name == "pi":
        env["CONFIDENTIAL_API_KEY"] = api_key
        models_json = {
            "providers": {
                "confidential": {
                    "baseUrl": v1_url,
                    "api": "openai-completions",
                    "apiKey": api_key,
                    "models": [{
                        "id": model,
                        "name": model,
                        "contextWindow": 128000,
                        "maxTokens": 4096,
                    }],
                }
            }
        }
        write_private_file(home / ".pi" / "agent" / "models.json", json.dumps(models_json, indent=2) + "\n")
        command = [spec.binary, "--provider", "confidential", "--model", model, "--no-session", "-p", prompt]
        return PreparedRun(command=command, env=env, cwd=workspace)

    if spec.name == "openclaw":
        env["CONFIDENTIAL_API_KEY"] = api_key
        openclaw_config = {
            "models": {
                "mode": "merge",
                "providers": {
                    "confidential": {
                        "baseUrl": v1_url,
                        "apiKey": api_key,
                        "api": "openai-completions",
                        "models": [{
                            "id": model,
                            "name": model,
                            "reasoning": True,
                            "input": ["text"],
                            "contextWindow": 128000,
                            "maxTokens": 4096,
                        }],
                    }
                },
            },
            "agents": {
                "defaults": {
                    "model": {
                        "primary": f"confidential/{model}",
                    }
                }
            },
        }
        encoded = json.dumps(openclaw_config, indent=2) + "\n"
        write_private_file(home / ".openclaw" / "openclaw.json", encoded)
        write_private_file(home / ".openclaw" / "config.json", encoded)
        command = [spec.binary, "agent", "--local", "--message", prompt, "--json"]
        return PreparedRun(command=command, env=env, cwd=workspace)

    if spec.name == "hermes":
        env["OPENAI_BASE_URL"] = v1_url
        env["OPENAI_API_KEY"] = api_key
        hermes_yaml = (
            "provider: custom\n"
            f"model: {json.dumps(model)}\n"
            "providers:\n"
            "  custom:\n"
            f"    base_url: {json.dumps(v1_url)}\n"
            f"    api_key: {json.dumps(api_key)}\n"
        )
        write_private_file(home / ".hermes" / "config.yaml", hermes_yaml)
        command = [
            spec.binary, "chat",
            "--provider", "custom",
            "--base-url", v1_url,
            "-m", model,
            "--oneshot",
            "--max-turns", "1",
            "-Q",
            "-q", prompt,
        ]
        return PreparedRun(command=command, env=env, cwd=workspace)

    if spec.name == "opencode":
        env["CONFIDENTIAL_API_KEY"] = api_key
        opencode_config = {
            "$schema": "https://opencode.ai/config.json",
            "provider": {
                "confidential": {
                    "name": "Confidential Inference",
                    "npm": "@ai-sdk/openai-compatible",
                    "options": {
                        "baseURL": v1_url,
                        "apiKey": "{env:CONFIDENTIAL_API_KEY}",
                    },
                    "models": {
                        model: {"name": model},
                    },
                }
            },
        }
        write_private_file(
            home / ".config" / "opencode" / "opencode.json",
            json.dumps(opencode_config, indent=2) + "\n",
        )
        command = [spec.binary, "run", "--model", f"confidential/{model}", prompt]
        return PreparedRun(command=command, env=env, cwd=workspace)

    if spec.name == "aider":
        env["OPENAI_API_BASE"] = v1_url
        env["OPENAI_API_KEY"] = api_key
        command = [
            spec.binary,
            "--model", f"openai/{model}",
            "--no-git",
            "--no-auto-commits",
            "--no-check-update",
            "--no-analytics",
            "--yes",
            "--message", prompt,
        ]
        return PreparedRun(command=command, env=env, cwd=workspace)

    if spec.name == "cline":
        env["CONFIDENTIAL_API_KEY"] = api_key
        # Newer Cline CLI releases refuse an untrusted workspace.
        env["CLINE_TRUST_WORKSPACE"] = "1"
        pre = ([spec.binary, "auth", "-p", "openai-compatible", "-k", api_key, "-m", model, "-b", v1_url],)
        command = [spec.binary, "--plan", "--retries", "1", "--json", prompt]
        return PreparedRun(command=command, env=env, cwd=workspace, pre_commands=pre)

    if spec.name == "goose":
        env["GOOSE_PROVIDER"] = "openai"
        env["OPENAI_HOST"] = base_url
        env["OPENAI_API_KEY"] = api_key
        env["GOOSE_MODEL"] = model
        command = [spec.binary, "run", "--no-session", "-t", prompt]
        return PreparedRun(command=command, env=env, cwd=workspace)

    raise HarnessError(f"unknown harness: {spec.name}")


def download_pinned(spec: HarnessSpec, directory: Path, *, timeout: int) -> Path:
    """Download the install file of `spec` and return it only when it has the pinned SHA-256."""
    path = directory / spec.install_target.rsplit("/", 1)[-1]
    proc = subprocess.run(
        ["curl", "-fsSL", "--proto", "=https", "--retry", "3", "-o", str(path), spec.install_target],
        capture_output=True, text=True, timeout=timeout, check=False,
    )
    if proc.returncode != 0:
        raise HarnessError(f"download of {spec.install_target} failed ({proc.returncode}): {proc.stderr.strip()[-400:]}")
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != spec.install_sha256:
        path.unlink()
        raise HarnessError(f"{spec.install_target} has SHA-256 {actual}, not the pinned {spec.install_sha256}")
    return path


def install_harness(spec: HarnessSpec, tools_dir: Path, *, timeout: int = 300) -> list[str]:
    """Install the pinned version of `spec` into `tools_dir` and return bin directories."""
    tools_dir.mkdir(parents=True, exist_ok=True)
    if spec.install_kind == "npm":
        prefix = tools_dir / f"npm-{spec.name}"
        prefix.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(
            ["npm", "install", "-g", "--no-audit", "--no-fund", "--before", NPM_BEFORE,
             "--prefix", str(prefix), spec.install_target],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()[-400:]
            raise HarnessError(f"npm install {spec.install_target} failed ({proc.returncode}): {detail}")
        candidates = [
            prefix / "bin",
            prefix / "node_modules" / ".bin",
            prefix / "lib" / "node_modules" / spec.binary / "bin",
        ]
        return [str(p) for p in candidates if p.is_dir()]

    if spec.install_kind == "pip":
        venv = tools_dir / f"venv-{spec.name}"
        uv = shutil.which("uv") or (
            str(Path.home() / ".local" / "bin" / "uv")
            if (Path.home() / ".local" / "bin" / "uv").is_file()
            else None
        )
        if uv:
            proc = subprocess.run(
                [uv, "venv", "--python", "3.12", str(venv)],
                capture_output=True, text=True, timeout=120, check=False,
            )
            if proc.returncode != 0:
                raise HarnessError(f"uv venv creation for {spec.name} failed: {(proc.stderr or proc.stdout)[-300:]}")
            proc = subprocess.run(
                [uv, "pip", "install", "--python", str(venv / "bin" / "python"), "--upgrade", spec.install_target],
                capture_output=True, text=True, timeout=timeout, check=False,
            )
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout).strip()[-400:]
                raise HarnessError(f"uv pip install {spec.install_target} failed ({proc.returncode}): {detail}")
            return [str(venv / "bin")]
        proc = subprocess.run(
            [sys.executable, "-m", "venv", str(venv)],
            capture_output=True, text=True, timeout=120, check=False,
        )
        if proc.returncode != 0:
            raise HarnessError(f"venv creation for {spec.name} failed: {(proc.stderr or proc.stdout)[-300:]}")
        pip = venv / "bin" / "pip"
        proc = subprocess.run(
            [str(pip), "install", "--disable-pip-version-check", "--upgrade", spec.install_target],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()[-400:]
            raise HarnessError(f"pip install {spec.install_target} failed ({proc.returncode}): {detail}")
        return [str(venv / "bin")]

    if spec.install_kind == "archive":
        payload = tools_dir / f"archive-{spec.name}"
        payload.mkdir(parents=True, exist_ok=True)
        with tarfile.open(download_pinned(spec, tools_dir, timeout=timeout)) as archive:
            archive.extractall(payload, filter="data")
        return [str(payload)]

    if spec.install_kind == "script":
        install_home = tools_dir / f"home-{spec.name}"
        install_home.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ)
        env["HOME"] = str(install_home)
        script = download_pinned(spec, tools_dir, timeout=timeout)
        proc = subprocess.run(
            ["bash", str(script), *spec.install_args],
            env=env, capture_output=True, text=True, timeout=timeout, check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()[-400:]
            raise HarnessError(f"installer for {spec.name} failed ({proc.returncode}): {detail}")
        candidates = [
            install_home / ".local" / "bin",
            install_home / ".hermes" / "bin",
        ]
        return [str(p) for p in candidates if p.is_dir()]

    raise HarnessError(f"unsupported install kind {spec.install_kind!r} for {spec.name}")


def detect_version(spec: HarnessSpec, env: dict[str, str], cwd: Path) -> str | None:
    """Best-effort version detection for the installed harness binary."""
    try:
        proc = subprocess.run(
            [spec.binary, *spec.version_args],
            env=env, cwd=cwd, capture_output=True, text=True, timeout=20, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (proc.stdout or proc.stderr or "").strip()
    if not text:
        return None
    return text.splitlines()[0][:120]


def evaluate_output(exit_code: int, stdout: str, stderr: str) -> str | None:
    """Return a failure message if the harness run failed, else None."""
    if exit_code != 0:
        return f"exited with code {exit_code}"
    combined = f"{stdout}\n{stderr}"
    if not combined.strip():
        return "harness exited 0 but produced empty output"
    for pattern in ERROR_PATTERNS:
        match = pattern.search(combined)
        if match:
            return f"harness output contained an endpoint error ({match.group(0)})"
    if not PONG_PATTERN.search(combined):
        return "harness exited 0 but output did not contain expected PONG reply"
    return None


def run_one_harness(
    spec: HarnessSpec,
    *,
    base_url: str,
    model: str,
    api_key: str,
    prompt: str = DEFAULT_PROMPT,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    install: bool = False,
    tools_dir: Path | None = None,
    installer: Callable[[HarnessSpec, Path], list[str]] = install_harness,
) -> HarnessResult:
    """Install (optional), configure in isolation, and run a single harness."""
    started = time.monotonic()
    sandbox = private_sandbox_dir(f"gateway-harness-{spec.name}-")
    try:
        extra_bins: list[str] = []
        if install:
            target_tools = tools_dir or (sandbox / "tools")
            try:
                extra_bins = installer(spec, target_tools)
            except HarnessError as error:
                return HarnessResult(
                    name=spec.name,
                    display_name=spec.display_name,
                    protocol=spec.protocol,
                    endpoint=spec.endpoint,
                    result="fail",
                    message=f"install failed: {scrub_secret(str(error), api_key)}",
                    duration_seconds=time.monotonic() - started,
                )

        prepared = prepare_harness(
            spec, sandbox, base_url=base_url, model=model, api_key=api_key,
            prompt=prompt, tools_path_entries=extra_bins,
        )
        if install and spec.name == "hermes":
            hermes_src = (tools_dir or (sandbox / "tools")) / f"home-{spec.name}" / ".hermes"
            hermes_dst = sandbox / "home" / ".hermes"
            for entry in ("hermes-agent", "installs", "runtime"):
                src_path = hermes_src / entry
                dst_path = hermes_dst / entry
                if src_path.exists() and not dst_path.exists():
                    dst_path.symlink_to(src_path)
        version = detect_version(spec, prepared.env, prepared.cwd)

        for pre_cmd in prepared.pre_commands:
            try:
                pre_proc = subprocess.run(
                    pre_cmd, env=prepared.env, cwd=prepared.cwd,
                    capture_output=True, text=True, timeout=60, check=False,
                )
            except FileNotFoundError:
                return HarnessResult(
                    name=spec.name, display_name=spec.display_name,
                    protocol=spec.protocol, endpoint=spec.endpoint,
                    result="fail", message=f"binary not found on PATH: {spec.binary}",
                    duration_seconds=time.monotonic() - started, version=version,
                )
            except subprocess.TimeoutExpired:
                return HarnessResult(
                    name=spec.name, display_name=spec.display_name,
                    protocol=spec.protocol, endpoint=spec.endpoint,
                    result="fail", message="pre-configuration command timed out",
                    duration_seconds=time.monotonic() - started, version=version,
                )
            if pre_proc.returncode != 0:
                return HarnessResult(
                    name=spec.name, display_name=spec.display_name,
                    protocol=spec.protocol, endpoint=spec.endpoint,
                    result="fail",
                    message=f"pre-configuration failed (exit {pre_proc.returncode})",
                    duration_seconds=time.monotonic() - started, version=version,
                    exit_code=pre_proc.returncode,
                    stdout_tail=scrub_secret(pre_proc.stdout, api_key)[-OUTPUT_TAIL_CHARS:],
                    stderr_tail=scrub_secret(pre_proc.stderr, api_key)[-OUTPUT_TAIL_CHARS:],
                )

        try:
            proc = subprocess.run(
                prepared.command,
                env=prepared.env,
                cwd=prepared.cwd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError:
            return HarnessResult(
                name=spec.name, display_name=spec.display_name,
                protocol=spec.protocol, endpoint=spec.endpoint,
                result="fail", message=f"binary not found on PATH: {spec.binary}",
                duration_seconds=time.monotonic() - started, version=version,
            )
        except subprocess.TimeoutExpired as error:
            out = error.stdout.decode("utf-8", "replace") if isinstance(error.stdout, bytes) else (error.stdout or "")
            err = error.stderr.decode("utf-8", "replace") if isinstance(error.stderr, bytes) else (error.stderr or "")
            return HarnessResult(
                name=spec.name, display_name=spec.display_name,
                protocol=spec.protocol, endpoint=spec.endpoint,
                result="fail", message=f"timed out after {timeout}s",
                duration_seconds=time.monotonic() - started, version=version,
                stdout_tail=scrub_secret(out, api_key)[-OUTPUT_TAIL_CHARS:],
                stderr_tail=scrub_secret(err, api_key)[-OUTPUT_TAIL_CHARS:],
            )

        clean_out = scrub_secret(proc.stdout or "", api_key)
        clean_err = scrub_secret(proc.stderr or "", api_key)
        problem = evaluate_output(proc.returncode, clean_out, clean_err)
        return HarnessResult(
            name=spec.name,
            display_name=spec.display_name,
            protocol=spec.protocol,
            endpoint=spec.endpoint,
            result="fail" if problem else "pass",
            message=problem or "ok",
            duration_seconds=time.monotonic() - started,
            version=version,
            exit_code=proc.returncode,
            stdout_tail=clean_out[-OUTPUT_TAIL_CHARS:],
            stderr_tail=clean_err[-OUTPUT_TAIL_CHARS:],
        )
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)


def select_harnesses(requested: list[str] | None) -> list[HarnessSpec]:
    """Resolve CLI `--harness` values (or `all`) into an ordered list of HarnessSpecs."""
    if not requested:
        return list(HARNESSES)
    items: list[str] = []
    for raw in requested:
        for part in raw.split(","):
            part = part.strip()
            if part:
                items.append(part)
    if not items or "all" in items:
        return list(HARNESSES)
    unknown = [name for name in items if name not in HARNESS_BY_NAME]
    if unknown:
        valid = ", ".join(HARNESS_BY_NAME)
        raise HarnessError(f"unknown harness(es): {', '.join(unknown)} (valid: {valid})")
    seen: set[str] = set()
    selected: list[HarnessSpec] = []
    for name in items:
        if name not in seen:
            seen.add(name)
            selected.append(HARNESS_BY_NAME[name])
    return selected


def merge_reports(in_dir: Path) -> dict[str, Any]:
    """Merge per-harness JSON reports from `in_dir` into one combined report."""
    files = sorted(in_dir.rglob("harness-*.json"))
    if not files:
        raise HarnessError(f"no harness-*.json files found in {in_dir}")
    entries: dict[str, dict[str, Any]] = {}
    model = ""
    for path in files:
        document = json.loads(path.read_text(encoding="utf-8"))
        model = model or str(document.get("model") or "")
        for item in document.get("harnesses") or []:
            entries[str(item["name"])] = item
    order = [spec.name for spec in HARNESSES if spec.name in entries]
    order += sorted(name for name in entries if name not in order)
    ordered = [entries[name] for name in order]
    failed = [item for item in ordered if item.get("result") != "pass"]
    return {
        "schema": SCHEMA,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "model": model,
        "harnesses": ordered,
        "passed": len(ordered) - len(failed),
        "failed": len(failed),
        "total": len(ordered),
        "result": "pass" if ordered and not failed else "fail",
    }


def format_summary_markdown(report: dict[str, Any]) -> str:
    """Render a concise GitHub Step Summary Markdown table for a harness report."""
    lines = [
        f"## Gateway Harness CI Tests: **{report['result'].upper()}**",
        "",
        f"- **Model:** `{report.get('model') or 'unknown'}`",
        f"- **Score:** {report['passed']}/{report['total']} passed",
        "",
        "| Harness | Protocol | Version | Duration | Result | Details |",
        "| --- | --- | --- | ---: | --- | --- |",
    ]
    for item in report.get("harnesses") or []:
        badge = "PASS" if item.get("result") == "pass" else "FAIL"
        version = (item.get("version") or "unknown").replace("|", "/")
        message = (item.get("message") or "").replace("|", "/").replace("\n", " ")[:120]
        lines.append(
            f"| `{item['name']}` ({item.get('displayName', '')}) | `{item.get('endpoint', '')}` "
            f"| `{version}` | {item.get('durationSeconds', 0):.1f}s | **{badge}** | {message} |"
        )
    return "\n".join(lines) + "\n"


def _write_github_summary(markdown: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as stream:
        stream.write(markdown)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gateway-harness-ci",
        description="Run top-10 AI coding/agent harnesses against a local confidential-gateway + mock SGLang.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    list_cmd = sub.add_parser("list", help="List the 10 supported harnesses")
    list_cmd.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    run_cmd = sub.add_parser("run", help="Start local gateway + mock SGLang and run selected harness(es)")
    run_cmd.add_argument(
        "--harness", action="append", default=[],
        help="Harness name(s), comma-separated or repeatable (default: all)",
    )
    run_cmd.add_argument(
        "--gateway-bin", type=Path, default=DEFAULT_GATEWAY_BIN,
        help=f"Path to confidential-gateway binary (default: {DEFAULT_GATEWAY_BIN})",
    )
    run_cmd.add_argument(
        "--mock-sglang-bin", type=Path, default=DEFAULT_MOCK_SGLANG_BIN,
        help=f"Path to mock_sglang binary (default: {DEFAULT_MOCK_SGLANG_BIN})",
    )
    run_cmd.add_argument(
        "--values-file", type=Path, default=DEFAULT_VALUES_FILE,
        help=f"Path to Helm values.yaml for supportedParameters (default: {DEFAULT_VALUES_FILE})",
    )
    run_cmd.add_argument("--model", default=DEFAULT_MODEL, help=f"Mock model ID (default: {DEFAULT_MODEL})")
    run_cmd.add_argument("--prompt", default=DEFAULT_PROMPT, help="Prompt sent to each harness")
    run_cmd.add_argument(
        "--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Per-harness timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS})",
    )
    install_group = run_cmd.add_mutually_exclusive_group()
    install_group.add_argument(
        "--install", action="store_true",
        help="Install the pinned version of each selected harness before running",
    )
    install_group.add_argument(
        "--skip-install", action="store_true",
        help="Use already-installed harness binaries from PATH (default)",
    )
    run_cmd.add_argument("--tools-dir", type=Path, help="Directory for --install prefixes/venvs")
    run_cmd.add_argument("--out", type=Path, help="Write JSON result report to this file")

    merge_cmd = sub.add_parser("merge", help="Merge per-harness JSON reports and write a step summary")
    merge_cmd.add_argument("--in-dir", type=Path, required=True, help="Directory containing harness-*.json files")
    merge_cmd.add_argument("--out", type=Path, help="Write combined JSON report to this file")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            if args.json:
                payload = {
                    "harnesses": [
                        {
                            "name": spec.name,
                            "displayName": spec.display_name,
                            "protocol": spec.protocol,
                            "endpoint": spec.endpoint,
                            "binary": spec.binary,
                            "installKind": spec.install_kind,
                            "installTarget": spec.install_target,
                        }
                        for spec in HARNESSES
                    ],
                }
                print(json.dumps(payload, indent=2))
            else:
                for spec in HARNESSES:
                    print(f"{spec.name:14s}  {spec.endpoint:22s}  {spec.display_name}")
            return 0

        if args.command == "run":
            specs = select_harnesses(args.harness)
            supported_parameters = load_supported_parameters(args.values_file)
            results: list[dict[str, Any]] = []
            with LocalGatewayStack(
                gateway_bin=args.gateway_bin,
                mock_sglang_bin=args.mock_sglang_bin,
                model=args.model,
                supported_parameters=supported_parameters,
            ) as stack:
                for spec in specs:
                    res = run_one_harness(
                        spec,
                        base_url=stack.base_url,
                        model=args.model,
                        api_key=stack.api_key,
                        prompt=args.prompt,
                        timeout=args.timeout,
                        install=args.install,
                        tools_dir=args.tools_dir,
                    )
                    if res.result != "pass":
                        stack.dump_logs_to_stderr()
                    results.append(res.to_dict())

            failed = [item for item in results if item["result"] != "pass"]
            report = {
                "schema": SCHEMA,
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "model": args.model,
                "supportedParametersCount": len(supported_parameters),
                "harnesses": results,
                "passed": len(results) - len(failed),
                "failed": len(failed),
                "total": len(results),
                "result": "pass" if results and not failed else "fail",
            }
            encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
            if args.out:
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(encoded, encoding="utf-8")
            print(encoded, end="")
            return 0 if report["result"] == "pass" else 1

        if args.command == "merge":
            report = merge_reports(args.in_dir)
            encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
            if args.out:
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(encoded, encoding="utf-8")
            _write_github_summary(format_summary_markdown(report))
            print(encoded, end="")
            return 0 if report["result"] == "pass" else 1

    except (HarnessError, OSError, ValueError) as error:
        print(f"gateway-harness-ci: {error}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
