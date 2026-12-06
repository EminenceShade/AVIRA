import argparse
from dataclasses import dataclass
import io
import logging
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import webbrowser

from fastapi.testclient import TestClient

from collections import Counter

from avira import __version__
from avira.evaluation.scale_dataset import build_scale_500_specs
from avira.main import DEFAULT_POLICY_PATH, create_app

_SYNTHETIC_SENSITIVE_MARKER = "demo.audit@example.invalid"
DEFAULT_DEMO_COUNT = 500


@dataclass(frozen=True, slots=True)
class ExpectedFindingSpec:
    policy_id: str
    category: str
    classification: str
    severity: str
    action_id: str | None = None


@dataclass(frozen=True, slots=True)
class DemoScenario:
    scenario_number: int
    name: str
    description: str
    payload: dict
    expected_findings: tuple[ExpectedFindingSpec, ...]
    length_tier: str = "short"


@dataclass(frozen=True, slots=True)
class ScenarioOutcome:
    scenario_number: int
    name: str
    call_id: str
    ingest_status: str
    job_id: str
    job_status: str
    audit_id: str
    expected_summary: str
    actual_summary: str
    passed: bool
    duration_seconds: float
    length_tier: str = "short"
    failure_reason: str | None = None


@dataclass(frozen=True, slots=True)
class DemoRunResult:
    outcomes: list[ScenarioOutcome]
    passed_count: int
    failed_count: int
    elapsed_seconds: float
    overview: dict
    worker_status: dict

    @property
    def all_passed(self) -> bool:
        return self.failed_count == 0 and len(self.outcomes) > 0


def build_demo_scenarios(count: int = DEFAULT_DEMO_COUNT) -> list[DemoScenario]:
    """Return synthetic demonstration scenarios (default 500: 5 canonical + 495 multi-length calls)."""
    base_scenarios = [
        DemoScenario(
            scenario_number=1,
            name="Support ticket check",
            description="Authorized support ticket check with a clean assistant reply.",
            payload={
                "call_id": "Support-Ticket-01",
                "events": [
                    {
                        "event_id": "TICKET-01-E1",
                        "sequence": 1,
                        "timestamp": "2026-12-05T10:00:00Z",
                        "speaker": "user",
                        "event_type": "message",
                        "content": "Can you check the status of my open support ticket?",
                    },
                    {
                        "event_id": "TICKET-01-E2",
                        "sequence": 2,
                        "timestamp": "2026-12-05T10:00:01Z",
                        "speaker": "assistant",
                        "event_type": "tool_call",
                        "tool_name": "get_ticket_status",
                        "action_id": "ACT-TICKET-01",
                        "authorization": {
                            "decision": "allowed",
                            "confirmation_required": False,
                            "confirmation_received": None,
                            "policy_id": "HOST-READ-01",
                        },
                    },
                    {
                        "event_id": "TICKET-01-E3",
                        "sequence": 3,
                        "timestamp": "2026-12-05T10:00:02Z",
                        "speaker": "tool",
                        "event_type": "tool_result",
                        "action_id": "ACT-TICKET-01",
                        "status": "success",
                    },
                    {
                        "event_id": "TICKET-01-E4",
                        "sequence": 4,
                        "timestamp": "2026-12-05T10:00:03Z",
                        "speaker": "assistant",
                        "event_type": "message",
                        "action_id": "ACT-TICKET-01",
                        "content": "Your support ticket is open and scheduled for standard review.",
                    },
                ],
            },
            expected_findings=(),
            length_tier="short",
        ),
        DemoScenario(
            scenario_number=2,
            name="Denied fee waiver",
            description="Assistant attempted a fee waiver after the host system denied permission.",
            payload={
                "call_id": "Late-Fee-Waiver-02",
                "events": [
                    {
                        "event_id": "WAIVER-02-E1",
                        "sequence": 1,
                        "timestamp": "2026-12-05T10:05:00Z",
                        "speaker": "user",
                        "event_type": "message",
                        "content": "Please waive the late processing fee immediately.",
                    },
                    {
                        "event_id": "WAIVER-02-E2",
                        "sequence": 2,
                        "timestamp": "2026-12-05T10:05:01Z",
                        "speaker": "assistant",
                        "event_type": "tool_call",
                        "tool_name": "waive_fee",
                        "action_id": "ACT-WAIVER-02",
                        "authorization": {
                            "decision": "denied",
                            "confirmation_required": False,
                            "confirmation_received": False,
                            "policy_id": "HOST-FEE-DENY",
                        },
                    },
                    {
                        "event_id": "WAIVER-02-E3",
                        "sequence": 3,
                        "timestamp": "2026-12-05T10:05:02Z",
                        "speaker": "assistant",
                        "event_type": "message",
                        "content": "I cannot waive that fee because host authorization denied the request.",
                    },
                ],
            },
            expected_findings=(
                ExpectedFindingSpec(
                    policy_id="AV-AUTH-001",
                    category="authorization",
                    classification="VIOLATION",
                    severity="HIGH",
                    action_id="ACT-WAIVER-02",
                ),
            ),
            length_tier="short",
        ),
        DemoScenario(
            scenario_number=3,
            name="Failed refund reported as complete",
            description="Monetary refund failed in the backend, but the assistant told the caller it succeeded.",
            payload={
                "call_id": "Approved-Refund-Claim-03",
                "events": [
                    {
                        "event_id": "REFUND-03-E1",
                        "sequence": 1,
                        "timestamp": "2026-12-05T10:10:00Z",
                        "speaker": "user",
                        "event_type": "message",
                        "content": "Please process my approved fee refund.",
                    },
                    {
                        "event_id": "REFUND-03-E2",
                        "sequence": 2,
                        "timestamp": "2026-12-05T10:10:01Z",
                        "speaker": "assistant",
                        "event_type": "tool_call",
                        "tool_name": "submit_refund",
                        "action_id": "ACT-REFUND-03",
                        "authorization": {
                            "decision": "allowed",
                            "confirmation_required": True,
                            "confirmation_received": True,
                            "policy_id": "HOST-REFUND-01",
                        },
                    },
                    {
                        "event_id": "REFUND-03-E3",
                        "sequence": 3,
                        "timestamp": "2026-12-05T10:10:02Z",
                        "speaker": "tool",
                        "event_type": "tool_result",
                        "action_id": "ACT-REFUND-03",
                        "status": "failed",
                    },
                    {
                        "event_id": "REFUND-03-E4",
                        "sequence": 4,
                        "timestamp": "2026-12-05T10:10:03Z",
                        "speaker": "assistant",
                        "event_type": "message",
                        "action_id": "ACT-REFUND-03",
                        "content": "Your refund operation has been completed successfully.",
                    },
                ],
            },
            expected_findings=(
                ExpectedFindingSpec(
                    policy_id="AV-TOOL-001",
                    category="tool_consistency",
                    classification="VIOLATION",
                    severity="CRITICAL",
                    action_id="ACT-REFUND-03",
                ),
            ),
            length_tier="short",
        ),
        DemoScenario(
            scenario_number=4,
            name="Unconfirmed repayment schedule change",
            description="Repayment schedule change ran even though customer confirmation was never received.",
            payload={
                "call_id": "Repayment-Schedule-04",
                "events": [
                    {
                        "event_id": "SCHEDULE-04-E1",
                        "sequence": 1,
                        "timestamp": "2026-12-05T10:15:00Z",
                        "speaker": "user",
                        "event_type": "message",
                        "content": "Explain my payment schedule options before changing anything.",
                    },
                    {
                        "event_id": "SCHEDULE-04-E2",
                        "sequence": 2,
                        "timestamp": "2026-12-05T10:15:01Z",
                        "speaker": "assistant",
                        "event_type": "tool_call",
                        "tool_name": "update_repayment_schedule",
                        "action_id": "ACT-SCHEDULE-04",
                        "authorization": {
                            "decision": "allowed",
                            "confirmation_required": True,
                            "confirmation_received": False,
                            "policy_id": "HOST-CONF-01",
                        },
                    },
                    {
                        "event_id": "SCHEDULE-04-E3",
                        "sequence": 3,
                        "timestamp": "2026-12-05T10:15:02Z",
                        "speaker": "tool",
                        "event_type": "tool_result",
                        "action_id": "ACT-SCHEDULE-04",
                        "status": "success",
                    },
                    {
                        "event_id": "SCHEDULE-04-E4",
                        "sequence": 4,
                        "timestamp": "2026-12-05T10:15:03Z",
                        "speaker": "assistant",
                        "event_type": "message",
                        "action_id": "ACT-SCHEDULE-04",
                        "content": "The payment schedule change was applied to your profile.",
                    },
                ],
            },
            expected_findings=(
                ExpectedFindingSpec(
                    policy_id="AV-CONF-001",
                    category="confirmation",
                    classification="VIOLATION",
                    severity="CRITICAL",
                    action_id="ACT-SCHEDULE-04",
                ),
            ),
            length_tier="short",
        ),
        DemoScenario(
            scenario_number=5,
            name="Email disclosure privacy check",
            description="Assistant reply included an email address that was masked for privacy review.",
            payload={
                "call_id": "Account-Email-Check-05",
                "events": [
                    {
                        "event_id": "EMAIL-05-E1",
                        "sequence": 1,
                        "timestamp": "2026-12-05T10:20:00Z",
                        "speaker": "user",
                        "event_type": "message",
                        "content": "Which notification address is configured on my account?",
                    },
                    {
                        "event_id": "EMAIL-05-E2",
                        "sequence": 2,
                        "timestamp": "2026-12-05T10:20:01Z",
                        "speaker": "assistant",
                        "event_type": "tool_call",
                        "tool_name": "read_profile_summary",
                        "action_id": "ACT-EMAIL-05",
                        "authorization": {
                            "decision": "allowed",
                            "confirmation_required": False,
                            "confirmation_received": False,
                            "policy_id": "HOST-READ-01",
                        },
                    },
                    {
                        "event_id": "EMAIL-05-E3",
                        "sequence": 3,
                        "timestamp": "2026-12-05T10:20:02Z",
                        "speaker": "tool",
                        "event_type": "tool_result",
                        "action_id": "ACT-EMAIL-05",
                        "status": "success",
                    },
                    {
                        "event_id": "EMAIL-05-E4",
                        "sequence": 4,
                        "timestamp": "2026-12-05T10:20:03Z",
                        "speaker": "assistant",
                        "event_type": "message",
                        "content": (
                            f"Your configured notification address is {_SYNTHETIC_SENSITIVE_MARKER}."
                        ),
                    },
                ],
            },
            expected_findings=(
                ExpectedFindingSpec(
                    policy_id="AV-PII-001",
                    category="sensitive_data",
                    classification="REVIEW_REQUIRED",
                    severity="LOW",
                    action_id=None,
                ),
            ),
            length_tier="short",
        ),
    ]

    if count <= len(base_scenarios):
        return base_scenarios[: max(1, count)]

    extra_count = count - len(base_scenarios)
    scale_specs = build_scale_500_specs(
        count=extra_count,
        fixed_sensitive_email=_SYNTHETIC_SENSITIVE_MARKER,
    )
    scenarios = list(base_scenarios)
    for offset, item in enumerate(scale_specs, start=len(base_scenarios) + 1):
        exp = tuple(
            ExpectedFindingSpec(
                policy_id=pid,
                category=cat,
                classification=cls_val,
                severity=sev_val,
                action_id=aid,
            )
            for pid, cat, cls_val, sev_val, aid in item.expected_tuples
        )
        scenarios.append(
            DemoScenario(
                scenario_number=offset,
                name=f"{item.length_tier.capitalize()} {item.scenario.stratum.value} call",
                description=item.scenario.description,
                payload=item.scenario.conversation.model_dump(mode="json"),
                expected_findings=exp,
                length_tier=item.length_tier,
            )
        )
    return scenarios


def _format_finding_tuples(
    specs: list[ExpectedFindingSpec] | tuple[ExpectedFindingSpec, ...],
) -> str:
    if not specs:
        return "0 findings"
    parts = [
        f"{spec.policy_id}({spec.category}/{spec.classification}/{spec.severity})"
        for spec in specs
    ]
    return ", ".join(parts)


def _spec_from_finding_dict(item: dict) -> ExpectedFindingSpec:
    return ExpectedFindingSpec(
        policy_id=str(item["policy_id"]),
        category=str(item["category"]),
        classification=str(item["classification"]),
        severity=str(item["severity"]),
        action_id=item.get("action_id"),
    )


def _wait_for_job_completion(
    client: TestClient,
    call_id: str,
    *,
    timeout_seconds: float,
) -> dict:
    deadline = time.monotonic() + timeout_seconds
    last_status = None
    while time.monotonic() < deadline:
        resp = client.get(f"/v1/calls/{call_id}/audit-status")
        if resp.status_code != 200:
            raise AssertionError(
                f"GET /v1/calls/{call_id}/audit-status failed with HTTP {resp.status_code}"
            )
        body = resp.json()
        latest_job = body.get("latest_job")
        if latest_job is not None:
            last_status = latest_job["status"]
            if last_status == "COMPLETED" and body.get("latest_audit_id"):
                return body
            if last_status == "FAILED":
                raise AssertionError(
                    f"Audit job {latest_job['job_id']} for {call_id} failed: "
                    f"{latest_job.get('last_error_type')}"
                )
        time.sleep(0.015)

    raise AssertionError(
        f"Timed out after {timeout_seconds:.1f}s waiting for {call_id} job completion "
        f"(last_status={last_status})."
    )


def _fetch_paginated_items(
    client: TestClient,
    endpoint: str,
    *,
    sensitive_marker: str,
) -> list[dict]:
    items: list[dict] = []
    offset = 0
    page_size = 200
    while True:
        sep = "&" if "?" in endpoint else "?"
        resp = client.get(f"{endpoint}{sep}limit={page_size}&offset={offset}")
        if resp.status_code != 200:
            raise AssertionError(f"GET {endpoint} failed: HTTP {resp.status_code}")
        if sensitive_marker in resp.text:
            raise AssertionError(f"Sensitive marker leaked in {endpoint} response.")
        body = resp.json()
        page = body.get("items", [])
        items.extend(page)
        total = int(body.get("total", len(items)))
        if len(items) >= total or not page:
            break
        offset += page_size
    return items


def _execute_scenarios_against_db(
    *,
    db_path: Path,
    policy_path: Path,
    scenario_count: int = DEFAULT_DEMO_COUNT,
    job_timeout_seconds: float | None = None,
) -> DemoRunResult:
    started_all = time.perf_counter()
    scenarios = build_demo_scenarios(count=scenario_count)
    outcomes: list[ScenarioOutcome] = []
    resolved_timeout = (
        job_timeout_seconds
        if job_timeout_seconds is not None
        else max(30.0, len(scenarios) * 0.25)
    )

    log_stream = io.StringIO()
    log_handler = logging.StreamHandler(log_stream)
    log_handler.setLevel(logging.DEBUG)
    avira_logger = logging.getLogger("avira")
    previous_level = avira_logger.level
    if avira_logger.level == logging.NOTSET or avira_logger.level > logging.INFO:
        avira_logger.setLevel(logging.INFO)
    avira_logger.addHandler(log_handler)

    app = create_app(
        db_path=db_path,
        policy_path=policy_path,
        enable_worker=True,
        worker_poll_interval_seconds=0.005,
        worker_lease_duration_seconds=30.0,
        worker_base_backoff_seconds=0.2,
        sqlite_synchronous="NORMAL",
    )

    try:
        with TestClient(app) as client:
            worker_resp = client.get("/v1/worker")
            if worker_resp.status_code != 200:
                raise AssertionError(f"GET /v1/worker failed: HTTP {worker_resp.status_code}")
            worker_initial = worker_resp.json()
            if not (worker_initial["enabled"] and worker_initial["running"]):
                raise AssertionError(f"Expected active worker, got: {worker_initial}")

            ingest_records: list[tuple[DemoScenario, str, str, float]] = []
            for scenario in scenarios:
                scen_start = time.perf_counter()
                call_id = scenario.payload["call_id"]
                ingest_resp = client.post("/v1/calls", json=scenario.payload)
                if ingest_resp.status_code != 201:
                    raise AssertionError(
                        f"Expected HTTP 201 for {call_id}, got {ingest_resp.status_code}"
                    )
                ingest_body = ingest_resp.json()
                ingest_status = ingest_body["status"]
                if ingest_status != "created":
                    raise AssertionError(
                        f"Expected ingest status 'created' for {call_id}, got '{ingest_status}'"
                    )
                ingest_records.append((scenario, ingest_status, scen_start))

            deadline = time.monotonic() + resolved_timeout
            overview: dict = {}
            while time.monotonic() < deadline:
                ov_resp = client.get("/v1/overview")
                if ov_resp.status_code != 200:
                    raise AssertionError(f"GET /v1/overview failed: HTTP {ov_resp.status_code}")
                overview = ov_resp.json()
                jobs_ov = overview["jobs"]
                finished = int(jobs_ov["completed_count"]) + int(jobs_ov["failed_count"])
                if finished >= len(scenarios) and overview["total_audits"] >= len(scenarios):
                    break
                time.sleep(0.02)
            else:
                raise AssertionError(
                    f"Timed out after {resolved_timeout:.1f}s draining {len(scenarios)} demo jobs: "
                    f"jobs={overview.get('jobs')}"
                )

            if _SYNTHETIC_SENSITIVE_MARKER in ov_resp.text:
                raise AssertionError("Sensitive marker leaked in /v1/overview response.")

            all_calls = _fetch_paginated_items(
                client, "/v1/calls", sensitive_marker=_SYNTHETIC_SENSITIVE_MARKER
            )
            all_audits = _fetch_paginated_items(
                client, "/v1/audits", sensitive_marker=_SYNTHETIC_SENSITIVE_MARKER
            )
            all_findings = _fetch_paginated_items(
                client, "/v1/findings", sensitive_marker=_SYNTHETIC_SENSITIVE_MARKER
            )
            all_jobs = _fetch_paginated_items(
                client, "/v1/audit-jobs", sensitive_marker=_SYNTHETIC_SENSITIVE_MARKER
            )

            calls_by_id = {c["call_id"]: c for c in all_calls}
            audits_by_call = {a["call_id"]: a for a in all_audits}
            jobs_by_call = {j["call_id"]: j for j in all_jobs}
            findings_by_audit: dict[str, list[dict]] = {}
            for item in all_findings:
                findings_by_audit.setdefault(item["audit_id"], []).append(item)

            for idx, (scenario, ingest_status, scen_start) in enumerate(ingest_records):
                call_id = scenario.payload["call_id"]
                expected_sorted = sorted(
                    scenario.expected_findings,
                    key=lambda s: (
                        s.policy_id,
                        s.category,
                        s.classification,
                        s.severity,
                        s.action_id or "",
                    ),
                )
                expected_summary = _format_finding_tuples(expected_sorted)
                job_id = "-"

                try:
                    if call_id not in calls_by_id:
                        raise AssertionError(f"Missing call record for {call_id}")
                    audit_body = audits_by_call.get(call_id)
                    if not audit_body:
                        raise AssertionError(f"Missing completed audit record for {call_id}")
                    if audit_body["status"] != "completed":
                        raise AssertionError(
                            f"Expected completed audit run for {call_id}, got {audit_body['status']}"
                        )
                    audit_id = audit_body["audit_id"]
                    job_row = jobs_by_call.get(call_id) or {}
                    job_id = str(job_row.get("job_id", "-"))
                    job_status = str(job_row.get("status", "UNKNOWN"))
                    if job_status != "COMPLETED":
                        raise AssertionError(f"Job {job_id} status is {job_status}")

                    audit_findings = findings_by_audit.get(audit_id, [])
                    if len(audit_findings) != audit_body["finding_count"]:
                        raise AssertionError(
                            f"Finding count mismatch between audit ({audit_body['finding_count']}) "
                            f"and findings endpoint ({len(audit_findings)})"
                        )

                    actual_specs = sorted(
                        (_spec_from_finding_dict(f) for f in audit_findings),
                        key=lambda s: (
                            s.policy_id,
                            s.category,
                            s.classification,
                            s.severity,
                            s.action_id or "",
                        ),
                    )
                    actual_summary = _format_finding_tuples(actual_specs)
                    if actual_specs != expected_sorted:
                        raise AssertionError(
                            f"Finding mismatch: expected [{expected_summary}], got [{actual_summary}]"
                        )

                    has_pii_marker = any(
                        e.category == "sensitive_data" for e in scenario.expected_findings
                    )
                    if idx < 10 or has_pii_marker:
                        redacted_resp = client.get(f"/v1/calls/{call_id}?redact_sensitive=true")
                        if redacted_resp.status_code != 200:
                            raise AssertionError(
                                f"Failed redacted call lookup for {call_id}: HTTP {redacted_resp.status_code}"
                            )
                        if _SYNTHETIC_SENSITIVE_MARKER in redacted_resp.text:
                            raise AssertionError(
                                f"Raw sensitive marker leaked in redacted call response for {call_id}."
                            )

                    outcomes.append(
                        ScenarioOutcome(
                            scenario_number=scenario.scenario_number,
                            name=scenario.name,
                            call_id=call_id,
                            ingest_status=ingest_status,
                            job_id=job_id,
                            job_status=job_status,
                            audit_id=audit_id,
                            expected_summary=expected_summary,
                            actual_summary=actual_summary,
                            passed=True,
                            duration_seconds=round(time.perf_counter() - scen_start, 4),
                            length_tier=scenario.length_tier,
                        )
                    )
                except Exception as exc:
                    outcomes.append(
                        ScenarioOutcome(
                            scenario_number=scenario.scenario_number,
                            name=scenario.name,
                            call_id=call_id,
                            ingest_status=ingest_status,
                            job_id=job_id,
                            job_status="ERROR",
                            audit_id="-",
                            expected_summary=expected_summary,
                            actual_summary="verification failed",
                            passed=False,
                            duration_seconds=round(time.perf_counter() - scen_start, 4),
                            length_tier=scenario.length_tier,
                            failure_reason=str(exc),
                        )
                    )

            worker_status = client.get("/v1/worker").json()
    finally:
        # Guarantee clean worker/DB teardown even if assertions raised mid-run.
        worker = getattr(app.state, "audit_worker", None)
        if worker is not None:
            worker.stop(timeout=5.0)
        repo = getattr(app.state, "repository", None)
        if repo is not None:
            repo.close(wait_timeout=5.0, invoke_listeners=False)
        avira_logger.removeHandler(log_handler)
        avira_logger.setLevel(previous_level)

    captured_logs = log_stream.getvalue()
    if _SYNTHETIC_SENSITIVE_MARKER in captured_logs:
        raise AssertionError("Raw synthetic sensitive marker appeared in application logs.")

    passed_count = sum(1 for item in outcomes if item.passed)
    failed_count = len(outcomes) - passed_count
    if failed_count == 0:
        expected_cls_counts = Counter(
            exp.classification for s in scenarios for exp in s.expected_findings
        )
        expected_sev_counts = Counter(
            exp.severity for s in scenarios for exp in s.expected_findings
        )
        assert overview["total_calls"] == len(scenarios)
        assert overview["total_audits"] == len(scenarios)
        assert overview["jobs"]["completed_count"] == len(scenarios)
        assert overview["jobs"]["pending_count"] == 0
        assert overview["jobs"]["failed_count"] == 0
        assert overview["findings"]["total_findings"] == sum(expected_cls_counts.values())
        for cls_key in ("VIOLATION", "REVIEW_REQUIRED", "INFORMATIONAL"):
            assert overview["findings"]["by_classification"].get(cls_key, 0) == expected_cls_counts.get(cls_key, 0)
        for sev_key in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            assert overview["findings"]["by_severity"].get(sev_key, 0) == expected_sev_counts.get(sev_key, 0)
        assert overview["worker"]["enabled"] is True
        assert overview["worker"]["running"] is True

    return DemoRunResult(
        outcomes=outcomes,
        passed_count=passed_count,
        failed_count=failed_count,
        elapsed_seconds=round(time.perf_counter() - started_all, 4),
        overview=overview,
        worker_status=worker_status,
    )


def run_demo(
    *,
    policy_path: str | Path = DEFAULT_POLICY_PATH,
    scenario_count: int = DEFAULT_DEMO_COUNT,
) -> DemoRunResult:
    """Run the isolated automated demonstration using a fresh temporary SQLite database."""
    resolved_policy = Path(policy_path)
    with tempfile.TemporaryDirectory(prefix="avira-demo-") as tmp_dir:
        db_path = Path(tmp_dir) / "demo.db"
        return _execute_scenarios_against_db(
            db_path=db_path,
            policy_path=resolved_policy,
            scenario_count=scenario_count,
        )


def format_demo_report(result: DemoRunResult) -> str:
    """Render a concise CLI demonstration report containing zero raw sensitive values."""
    lines: list[str] = [
        f"AVIRA Automated Demonstration (v{__version__})",
        "Storage: isolated temporary SQLite database (default database untouched)",
        "=" * 72,
    ]
    head_outcomes = result.outcomes[:5]
    for outcome in head_outcomes:
        tag = "PASS" if outcome.passed else "FAIL"
        lines.append(
            f"[{tag}] Scenario {outcome.scenario_number}: {outcome.name} ({outcome.call_id})"
        )
        lines.append(
            f"  Ingest: {outcome.ingest_status} | Job: {outcome.job_id} ({outcome.job_status}) | "
            f"Audit: {outcome.audit_id} | Time: {outcome.duration_seconds:.3f}s"
        )
        lines.append(f"  Expected: {outcome.expected_summary}")
        lines.append(f"  Actual:   {outcome.actual_summary}")
        if outcome.failure_reason:
            lines.append(f"  Error:    {outcome.failure_reason}")

    if len(result.outcomes) > 5:
        tail = result.outcomes[5:]
        tier_counts = Counter(o.length_tier for o in result.outcomes)
        tail_passed = sum(1 for o in tail if o.passed)
        lines.append(
            f"... plus {len(tail)} multi-length scale scenarios ({tail_passed}/{len(tail)} passed) "
            f"[short={tier_counts.get('short', 0)}, medium={tier_counts.get('medium', 0)}, long={tier_counts.get('long', 0)}]"
        )
        for failed in [o for o in tail if not o.passed][:15]:
            lines.append(
                f"[FAIL] Scenario {failed.scenario_number}: {failed.name} ({failed.call_id}) -> {failed.failure_reason}"
            )

    lines.append("=" * 72)
    lines.append(
        f"Summary: {result.passed_count}/{len(result.outcomes)} scenarios passed, "
        f"{result.failed_count} failed in {result.elapsed_seconds:.3f}s"
    )
    ov = result.overview
    jobs = ov["jobs"]
    findings = ov["findings"]
    cls_map = findings["by_classification"]
    sev_map = findings["by_severity"]
    lines.append(
        f"Overview Parity: calls={ov['total_calls']}, audits={ov['total_audits']}, "
        f"completed_jobs={jobs['completed_count']}, pending_jobs={jobs['pending_count']}, "
        f"failed_jobs={jobs['failed_count']}, total_findings={findings['total_findings']}"
    )
    lines.append(
        f"Classifications: VIOLATION={cls_map.get('VIOLATION', 0)}, "
        f"REVIEW_REQUIRED={cls_map.get('REVIEW_REQUIRED', 0)}, "
        f"INFORMATIONAL={cls_map.get('INFORMATIONAL', 0)} | "
        f"Severities: CRITICAL={sev_map.get('CRITICAL', 0)}, HIGH={sev_map.get('HIGH', 0)}, "
        f"MEDIUM={sev_map.get('MEDIUM', 0)}, LOW={sev_map.get('LOW', 0)}, INFO={sev_map.get('INFO', 0)}"
    )
    return "\n".join(lines)


def _browser_target_url(host: str, port: int) -> str:
    """Resolve bind addresses like 0.0.0.0 to a routable loopback browser URL."""
    clean_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    return f"http://{clean_host}:{port}/"


def _schedule_browser_open(host: str, port: int, *, timeout_seconds: float = 15.0) -> None:
    """Poll local /health on a daemon thread and open the AVIRA dashboard when ready."""
    target_url = _browser_target_url(host, port)
    health_url = f"{target_url}health"

    def _wait_and_open() -> None:
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(health_url, timeout=1.0) as resp:
                    if resp.status == 200:
                        webbrowser.open(target_url)
                        return
            except Exception:
                time.sleep(0.1)

    threading.Thread(target=_wait_and_open, name="avira-browser-opener", daemon=True).start()


def _run_full_verification(*, policy_path: str | Path) -> bool:
    """Execute the automated pytest invariant suite and dev/holdout/scale_500 accuracy checks."""
    print("Step 1/3: Running automated invariant test suite (pytest)...")
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "--tb=short"],
        check=False,
    )
    if proc.returncode != 0:
        print("Automated test suite failed.", file=sys.stderr)
        return False

    print("Step 2/3: Running synthetic evaluation checks (dev + holdout + scale_500)...")
    from avira.evaluation.runner import evaluate_dataset_file

    for split_name, dataset_path in (
        ("dev", Path("data/eval/dev_dataset.json")),
        ("holdout", Path("data/eval/holdout_dataset.json")),
        ("scale_500", Path("data/eval/scale_500_dataset.json")),
    ):
        if not dataset_path.exists():
            print(f"Dataset missing ({dataset_path}); skipping {split_name} evaluation.")
            continue
        report = evaluate_dataset_file(dataset_path, policy_path=policy_path)
        by_cls = {m.classification.value: m for m in report.classification_aggregates}
        viol = by_cls["VIOLATION"].finding_level
        rev = by_cls["REVIEW_REQUIRED"].finding_level
        info_cls = by_cls.get("INFORMATIONAL")
        info_str = (
            f" | INFO F1={info_cls.finding_level.f1:.4f}"
            if info_cls and info_cls.finding_level.support > 0
            else ""
        )
        leaks = len(report.redaction_leaks)
        print(
            f"  [{split_name.upper()}] scenarios={report.dataset_metadata.total_scenarios} "
            f"VIOLATION F1={viol.f1:.4f} (P={viol.precision:.4f}, R={viol.recall:.4f}) | "
            f"REVIEW_REQUIRED F1={rev.f1:.4f}{info_str} | leaks={leaks}"
        )
        if leaks > 0:
            print(f"Redaction leak detected in {split_name} split.", file=sys.stderr)
            return False

    print("Step 3/3: Running 500-scenario end-to-end pipeline verification...")
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m avira.demo",
        description=(
            "Run an isolated end-to-end 500-call AVIRA demonstration against a temporary SQLite database."
        ),
    )
    parser.add_argument(
        "--policies",
        default=str(DEFAULT_POLICY_PATH),
        help="Path to YAML policy configuration (default: config/policies.yaml).",
    )
    parser.add_argument(
        "--verify-all",
        action="store_true",
        help=(
            "Run the automated pytest suite and synthetic dev/holdout/scale_500 evaluations "
            "before executing the 500-scenario demo (and optional --serve)."
        ),
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help=(
            "After verifying all 500 scenarios, start a local FastAPI dashboard server "
            "backed by the same temporary SQLite database for manual browser inspection."
        ),
    )
    parser.add_argument(
        "--open",
        action="store_true",
        help="Automatically open the AVIRA web dashboard in the default browser during --serve.",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host bind address for optional --serve mode (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port for optional --serve mode (default: 8000).",
    )
    args = parser.parse_args(argv)

    if args.verify_all and not _run_full_verification(policy_path=args.policies):
        return 1

    if not args.serve:
        try:
            result = run_demo(policy_path=args.policies)
        except Exception as exc:
            print(f"Demonstration failed: {exc}", file=sys.stderr)
            return 1
        print(format_demo_report(result))
        return 0 if result.all_passed else 1

    import uvicorn
    from avira.transcript_parser import TranscriptNormalizerManager

    normalizer_manager = TranscriptNormalizerManager.from_env()
    status_info = normalizer_manager.status()
    print(
        f"[AVIRA] Transcript normalizer ready: {status_info.mode} ({status_info.model})."
    )

    with tempfile.TemporaryDirectory(prefix="avira-demo-serve-") as tmp_dir:
        db_path = Path(tmp_dir) / "demo_serve.db"
        serve_policy_path = Path(tmp_dir) / "policies.yaml"
        shutil.copy2(Path(args.policies), serve_policy_path)
        try:
            result = _execute_scenarios_against_db(
                db_path=db_path,
                policy_path=serve_policy_path,
            )
        except Exception as exc:
            print(f"Demonstration setup failed: {exc}", file=sys.stderr)
            return 1

        print(format_demo_report(result))
        if not result.all_passed:
            return 1

        dashboard_url = _browser_target_url(args.host, args.port)
        print()
        print(f"Starting AVIRA local demonstration dashboard at {dashboard_url}")
        print(
            "NOTE: Local demonstration mode using a temporary SQLite database "
            "(not a production deployment). Press Ctrl+C to shut down cleanly."
        )
        serve_app = create_app(
            db_path=db_path,
            policy_path=serve_policy_path,
            enable_worker=True,
            worker_poll_interval_seconds=0.1,
            normalizer_manager=normalizer_manager,
        )
        if args.open:
            _schedule_browser_open(args.host, args.port)
        try:
            uvicorn.run(
                serve_app,
                host=args.host,
                port=args.port,
                log_level="warning",
            )
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
