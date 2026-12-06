import hashlib
from pathlib import Path
import subprocess
import sys

from avira.demo import (
    DEFAULT_DEMO_COUNT,
    _SYNTHETIC_SENSITIVE_MARKER,
    _browser_target_url,
    format_demo_report,
    main,
    run_demo,
)

DEFAULT_DB = Path("data/avira.db")
DEFAULT_POLICIES = Path("config/policies.yaml")


def test_run_demo_executes_500_scenarios_isolated_and_preserves_default_db():
    existed_before = DEFAULT_DB.exists()
    before_sha = (
        hashlib.sha256(DEFAULT_DB.read_bytes()).hexdigest() if existed_before else None
    )

    result = run_demo(policy_path=DEFAULT_POLICIES)

    if existed_before:
        after_sha = hashlib.sha256(DEFAULT_DB.read_bytes()).hexdigest()
        assert after_sha == before_sha
    else:
        assert not DEFAULT_DB.exists()

    assert result.all_passed is True
    assert result.passed_count == DEFAULT_DEMO_COUNT == 500
    assert result.failed_count == 0
    assert result.elapsed_seconds < 180.0
    assert [o.call_id for o in result.outcomes[:5]] == [
        "Support-Ticket-01",
        "Late-Fee-Waiver-02",
        "Approved-Refund-Claim-03",
        "Repayment-Schedule-04",
        "Account-Email-Check-05",
    ]
    tiers = {o.length_tier for o in result.outcomes}
    assert tiers == {"short", "medium", "long"}

    assert result.overview["total_calls"] == 500
    assert result.overview["total_audits"] == 500
    assert result.overview["jobs"]["completed_count"] == 500

    by_cls = result.overview["findings"]["by_classification"]
    assert by_cls["VIOLATION"] > 0
    assert by_cls["REVIEW_REQUIRED"] > 0
    assert by_cls["INFORMATIONAL"] > 0

    by_sev = result.overview["findings"]["by_severity"]
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        assert by_sev[sev] > 0

    report = format_demo_report(result)
    assert "Summary: 500/500 scenarios passed, 0 failed" in report
    assert _SYNTHETIC_SENSITIVE_MARKER not in report


def test_demo_cli_executes_and_returns_zero():
    proc = subprocess.run(
        [sys.executable, "-m", "avira.demo"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "[PASS] Scenario 1:" in proc.stdout
    assert "[PASS] Scenario 5:" in proc.stdout
    assert "Summary: 500/500 scenarios passed, 0 failed" in proc.stdout
    assert _SYNTHETIC_SENSITIVE_MARKER not in proc.stdout


def test_demo_fails_loudly_when_expected_detection_is_missing(tmp_path):
    broken_policies = tmp_path / "policies_no_conf.yaml"
    broken_policies.write_text(
        DEFAULT_POLICIES.read_text(encoding="utf-8").replace(
            'detector: "confirmation"\n    category: "confirmation"\n    enabled: true',
            'detector: "confirmation"\n    category: "confirmation"\n    enabled: false',
        ),
        encoding="utf-8",
    )

    exit_code = main(["--policies", str(broken_policies)])
    assert exit_code == 1


def test_browser_target_url_normalizes_wildcard_hosts_and_verify_all_flag(monkeypatch):
    assert _browser_target_url("0.0.0.0", 8000) == "http://127.0.0.1:8000/"
    assert _browser_target_url("::", 8080) == "http://127.0.0.1:8080/"
    assert _browser_target_url("127.0.0.1", 8000) == "http://127.0.0.1:8000/"

    called: dict[str, str] = {}

    def fake_verify(*, policy_path):
        called["policy_path"] = str(policy_path)
        return True

    monkeypatch.setattr("avira.demo._run_full_verification", fake_verify)
    exit_code = main(["--verify-all", "--policies", str(DEFAULT_POLICIES)])
    assert exit_code == 0
    assert called["policy_path"] == str(DEFAULT_POLICIES)
