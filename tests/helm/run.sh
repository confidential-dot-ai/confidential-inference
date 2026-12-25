#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
python3 "$repo_root/tests/helm/test_render.py"
python3 "$repo_root/tests/helm/test_staging_validation_agent.py"
python3 -m unittest discover -s "$repo_root/tests/helm" -p test_qwen35_staging.py
python3 -m unittest discover -s "$repo_root/tests/helm" -p test_vanilla_v41.py
python3 -m unittest discover -s "$repo_root/tests/helm" -p test_pair_layout.py
python3 -m unittest discover -s "$repo_root/tests/helm" -p test_observability_contract.py
python3 -m unittest discover -s "$repo_root/tests/helm" -p test_audit_routes.py
python3 -m unittest discover -s "$repo_root/tests/helm" -p test_replica_control.py
exit 0
