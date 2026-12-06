#!/usr/bin/env python3
"""Static tests for the from-source kube-state-metrics image recipe."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
RECIPE = ROOT / "images" / "kube-state-metrics"
LOCK = json.loads((RECIPE / "source.lock").read_text(encoding="utf-8"))
DOCKERFILE = (RECIPE / "Dockerfile").read_text(encoding="utf-8")

EXPECTED_SOURCE = "https://github.com/kubernetes/kube-state-metrics"
EXPECTED_ENTRYPOINT = ["/kube-state-metrics", "--port=8080", "--telemetry-port=8081"]
GOLANG = re.compile(r"^FROM docker\.io/library/golang@sha256:([0-9a-f]{64}) AS build$")


def instructions() -> list[str]:
    """Return the Dockerfile's instructions, continuation lines joined."""
    joined = re.sub(r"\\\n\s*", " ", DOCKERFILE)
    return [line.strip() for line in joined.splitlines() if line.strip() and not line.lstrip().startswith("#")]


def stages() -> list[list[str]]:
    result: list[list[str]] = []
    for line in instructions():
        if line.upper().startswith("FROM "):
            result.append([])
        result[-1].append(line)
    return result


class KubeStateMetricsRecipeTests(unittest.TestCase):
    def test_source_lock_pins_the_upstream_release(self) -> None:
        source = LOCK["source"]
        self.assertEqual(1, LOCK["schemaVersion"])
        self.assertEqual(EXPECTED_SOURCE, source["repository"])
        self.assertRegex(source["commit"], r"^[0-9a-f]{40}$")
        self.assertRegex(source["version"], r"^v[0-9]+\.[0-9]+\.[0-9]+$")
        self.assertRegex(source["commitDate"], r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
        self.assertRegex(LOCK["goVersion"], r"^go[0-9]+\.[0-9]+\.[0-9]+$")
        self.assertRegex(LOCK["goSumSha256"], r"^[0-9a-f]{64}$")

    def test_every_base_image_is_pinned_by_digest(self) -> None:
        froms = [stage[0] for stage in stages()]
        self.assertEqual(2, len(froms))
        self.assertRegex(froms[0], GOLANG)
        self.assertEqual("FROM scratch", froms[1])

    def test_the_build_installs_no_packages(self) -> None:
        for tool in ("apt-get", "apt ", "apk ", "curl", "wget", "pip ", "go install", "go get"):
            self.assertNotIn(tool, DOCKERFILE)

    def test_the_build_checks_the_lock_before_compiling(self) -> None:
        build = " ".join(stages()[0])
        for check in (
            'git fetch -q --depth=1 origin "${commit}"',
            'test "$(git rev-parse HEAD)" = "${commit}"',
            'test "$(go env GOVERSION)" = "${go_version}"',
            'echo "${go_sum}  go.sum" | sha256sum -c',
        ):
            self.assertIn(check, build)
            self.assertLess(build.index(check), build.index("go build"), check)
        for key in ('d["goVersion"]', 'd["goSumSha256"]', 's["commit"]', 's["version"]', 's["commitDate"]'):
            self.assertIn(key, build)
        self.assertNotIn("git apply", build)

    def test_the_go_build_is_hermetic(self) -> None:
        build = " ".join(stages()[0])
        for setting in ("CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOFLAGS=-mod=readonly", "GOPROXY=https://proxy.golang.org "):
            self.assertIn(setting, build)
        self.assertIn("go build -trimpath -buildvcs=false", build)
        # Upstream's Makefile reads these from `date` and `hostname`.
        self.assertNotIn("date ", build)
        self.assertNotIn("hostname", build)
        self.assertIn("${pkg}.BuildDate=${commit_date}", build)

    def test_runtime_contract_matches_the_chart(self) -> None:
        runtime = stages()[1]
        self.assertEqual(EXPECTED_ENTRYPOINT, LOCK["runtime"]["entrypoint"])
        self.assertIn(f"ENTRYPOINT {json.dumps(EXPECTED_ENTRYPOINT)}", runtime)
        self.assertIn(f'USER {LOCK["runtime"]["uid"]}:{LOCK["runtime"]["gid"]}', runtime)
        self.assertEqual((65534, 65534), (LOCK["runtime"]["uid"], LOCK["runtime"]["gid"]))
        self.assertIn("EXPOSE 8080 8081", runtime)
        env = " ".join(line for line in runtime if line.startswith("ENV "))
        self.assertIn("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", env)
        self.assertIn("SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt", env)
        copies = sorted(line for line in runtime if line.startswith("COPY "))
        self.assertEqual(
            [
                "COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt",
                "COPY --from=build /out/kube-state-metrics /kube-state-metrics",
            ],
            copies,
        )

    def test_labels_mirror_the_lock(self) -> None:
        lines = set(instructions())
        source = LOCK["source"]
        golang = GOLANG.match(stages()[0][0]).group(1)
        for name, value in (
            ("ai.confidential.upstream.source", source["repository"]),
            ("ai.confidential.upstream.revision", source["commit"]),
            ("ai.confidential.upstream.version", source["version"]),
            ("ai.confidential.kube-state-metrics.go-sum.sha256", LOCK["goSumSha256"]),
            ("ai.confidential.build.image", f"docker.io/library/golang@sha256:{golang}"),
        ):
            self.assertIn(f'LABEL {name}="{value}"', lines)

    def test_the_release_workflow_sets_the_shared_labels(self) -> None:
        # CI passes title, source, revision and version; a second copy here
        # could disagree with them.
        for name in ("title", "source", "revision", "version"):
            self.assertNotIn(f"LABEL org.opencontainers.image.{name}=", DOCKERFILE)


if __name__ == "__main__":
    unittest.main()
