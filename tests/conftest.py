"""Temporary CI diagnostics; never changes test outcomes."""
from __future__ import annotations

import os


def pytest_runtest_logreport(report):
    """Expose failing production-contract node IDs as Actions annotations."""
    if not os.environ.get("GITHUB_ACTIONS") or report.when != "call" or not report.failed:
        return
    if not report.nodeid.startswith(
        (
            "tests/test_production_host_reality.py::",
            "tests/test_production_storage_reclaim.py::",
            "tests/test_production_live_workflow.py::",
            "tests/test_production_runner_bootstrap_contract.py::",
            "tests/test_production_ddns_reconcile.py::",
            "tests/test_g5_g6_evidence_acceptance.py::",
            "tests/test_g5_schedule_runtime_receipt.py::",
            "tests/test_production_internal_dns_contract.py::",
            "tests/test_production_network_identity.py::",
            "tests/test_production_secret_init.py::",
            "tests/test_production_execution_trust_bootstrap.py::",
            "tests/test_production_aws_backup_bootstrap.py::",
        )
    ):
        return
    path, line, _ = report.location
    print(f"\n::error file={path},line={line + 1}::{report.nodeid} failed")
