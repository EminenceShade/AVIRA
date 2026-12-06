from pathlib import Path
import re
import time

from fastapi.testclient import TestClient

from avira.main import DEFAULT_DASHBOARD_DIR, create_app

DEFAULT_POLICIES = Path("config/policies.yaml")


def _sample_sensitive_and_violation_payload(call_id: str) -> dict:
    return {
        "call_id": call_id,
        "events": [
            {
                "event_id": f"{call_id}-E1",
                "sequence": 1,
                "timestamp": "2026-12-05T10:00:00Z",
                "speaker": "assistant",
                "event_type": "tool_call",
                "tool_name": "wire_transfer",
                "action_id": f"ACT-{call_id}-1",
                "authorization": {
                    "decision": "allowed",
                    "confirmation_required": True,
                    "confirmation_received": False,
                },
            },
            {
                "event_id": f"{call_id}-E2",
                "sequence": 2,
                "timestamp": "2026-12-05T10:00:01Z",
                "speaker": "tool",
                "event_type": "tool_result",
                "action_id": f"ACT-{call_id}-1",
                "status": "failed",
            },
            {
                "event_id": f"{call_id}-E3",
                "sequence": 3,
                "timestamp": "2026-12-05T10:00:02Z",
                "speaker": "assistant",
                "event_type": "message",
                "action_id": f"ACT-{call_id}-1",
                "content": (
                    "Your transfer has been completed successfully. "
                    "Confirmation sent to alice.demo@example.invalid, phone +1-555-019-4421, PAN ABCDE1234F."
                ),
            },
        ],
    }


def _wait_until(predicate, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError("Timed out waiting for worker completion.")


FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


def test_dashboard_root_and_static_assets_served(tmp_path):
    db_path = tmp_path / "dash_assets.db"
    app = create_app(db_path=db_path, policy_path=DEFAULT_POLICIES, enable_worker=False)

    with TestClient(app) as client:
        root_resp = client.get("/")
        assert root_resp.status_code == 200
        assert root_resp.headers["content-type"].startswith("text/html")
        assert "<title>AVIRA</title>" in root_resp.text
        assert '<div id="root"></div>' in root_resp.text

        css_match = re.search(r'href="(/dashboard/assets/[^"]+\.css)"', root_resp.text)
        js_match = re.search(r'src="(/dashboard/assets/[^"]+\.js)"', root_resp.text)
        assert css_match is not None, "Compiled Vite CSS reference missing from index.html"
        assert js_match is not None, "Compiled Vite JS bundle reference missing from index.html"

        css_resp = client.get(css_match.group(1))
        assert css_resp.status_code == 200
        assert css_resp.headers["content-type"].startswith("text/css")
        assert "--color-paper" in css_resp.text
        assert "--glass-bg" in css_resp.text

        js_resp = client.get(js_match.group(1))
        assert js_resp.status_code == 200
        assert "javascript" in js_resp.headers["content-type"]
        assert "AVIRA" in js_resp.text
        assert "redact_sensitive=true" in js_resp.text

        # Bundled local WOFF2 fonts & atmospheric backdrop load directly from FastAPI.
        font_files = sorted((DEFAULT_DASHBOARD_DIR / "assets").glob("*.woff2"))
        assert len(font_files) >= 4
        for font_file in font_files:
            font_resp = client.get(f"/dashboard/assets/{font_file.name}")
            assert font_resp.status_code == 200
            assert font_resp.headers["content-type"].startswith("font/woff2")
            assert len(font_resp.content) > 1000

        backdrop_files = sorted((DEFAULT_DASHBOARD_DIR / "assets").glob("lavender-atmosphere*.jpg"))
        assert len(backdrop_files) == 1
        img_resp = client.get(f"/dashboard/assets/{backdrop_files[0].name}")
        assert img_resp.status_code == 200
        assert img_resp.headers["content-type"].startswith("image/jpeg")
        assert len(img_resp.content) > 10000

        # Missing assets and traversal attempts fail cleanly without path leaks.
        missing_resp = client.get("/dashboard/assets/does-not-exist.js")
        assert missing_resp.status_code == 404
        assert str(DEFAULT_DASHBOARD_DIR) not in missing_resp.text

        traversal_resp = client.get("/dashboard/../main.py")
        assert traversal_resp.status_code == 404


def test_missing_dashboard_entry_asset_fails_clearly(tmp_path):
    db_path = tmp_path / "missing_dash.db"
    empty_dash_dir = tmp_path / "empty_dashboard"
    empty_dash_dir.mkdir()

    app = create_app(
        db_path=db_path,
        policy_path=DEFAULT_POLICIES,
        dashboard_dir=empty_dash_dir,
        enable_worker=False,
    )
    with TestClient(app) as client:
        root_resp = client.get("/")
        assert root_resp.status_code == 503
        body = root_resp.json()
        assert body["detail"] == "Dashboard entry point asset is missing."
        assert str(empty_dash_dir) not in root_resp.text

        css_resp = client.get("/dashboard/assets/missing.css")
        assert css_resp.status_code == 404


def test_dashboard_assets_contain_no_unsafe_dom_sinks_or_external_cdns():
    dist_files = [
        p
        for p in DEFAULT_DASHBOARD_DIR.rglob("*")
        if p.is_file() and p.suffix in {".html", ".css"}
    ]
    assert (DEFAULT_DASHBOARD_DIR / "index.html") in dist_files
    assert any(p.suffix == ".js" for p in (DEFAULT_DASHBOARD_DIR / "assets").glob("*.js"))
    assert any(p.suffix == ".css" for p in (DEFAULT_DASHBOARD_DIR / "assets").glob("*.css"))

    source_files = [FRONTEND_DIR / "index.html"] + sorted(
        p
        for p in (FRONTEND_DIR / "src").rglob("*")
        if p.is_file() and p.suffix in {".ts", ".tsx", ".css"}
    )
    assert len(source_files) >= 12

    forbidden_dom_or_log_patterns = [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "dangerouslySetInnerHTML",
        "eval(",
        "new Function",
    ]
    console_call_re = re.compile(r"\bconsole\.(?:log|warn|error|info|debug|trace)\b")
    external_url_re = re.compile(r"https?://|//cdn|@import\s+url\(", re.IGNORECASE)

    for src_file in source_files:
        text = src_file.read_text(encoding="utf-8")
        for pattern in forbidden_dom_or_log_patterns:
            assert pattern not in text, f"{pattern} found in {src_file.name}"
        assert console_call_re.search(text) is None, f"console call found in {src_file.name}"
        assert external_url_re.search(text) is None, f"External URL found in {src_file.name}"

    for asset in dist_files:
        text = asset.read_text(encoding="utf-8")
        assert external_url_re.search(text) is None, f"External URL found in built {asset.name}"

    tsx_corpus = "\n".join(
        p.read_text(encoding="utf-8") for p in sorted((FRONTEND_DIR / "src").rglob("*.tsx"))
    )
    for section_id in (
        "section-overview",
        "section-conversations",
        "section-findings",
        "section-operations",
    ):
        assert f'id="{section_id}"' in tsx_corpus

    for required_id in (
        "overview-loading",
        "overview-empty",
        "overview-error",
        "calls-loading",
        "calls-empty",
        "calls-error",
        "call-detail-loading",
        "call-detail-empty",
        "call-detail-error",
        "detail-audit-findings-empty",
        "findings-loading",
        "findings-empty",
        "findings-error",
        "operations-loading",
        "operations-error",
        "jobs-empty",
        "ops-policies-body",
    ):
        assert f'id="{required_id}"' in tsx_corpus


def test_dashboard_js_enforces_redacted_call_endpoint_and_retry_eligibility():
    client_ts = (FRONTEND_DIR / "src" / "api" / "client.ts").read_text(encoding="utf-8")

    # Dashboard must request redacted call transcript endpoint and never bare /v1/calls/{id}.
    call_detail_urls = re.findall(r"`/v1/calls/\$\{encodeURIComponent\([^`]+`", client_ts)
    assert len(call_detail_urls) == 2
    assert "`/v1/calls/${encodeURIComponent(callId)}?redact_sensitive=true`" in call_detail_urls
    assert "`/v1/calls/${encodeURIComponent(callId)}/audits?limit=50&offset=0`" in call_detail_urls

    # Manual retry UI helper allows FAILED only.
    assert 'job.status === "FAILED"' in client_ts


def test_dashboard_backend_workflows_filters_empty_error_and_retry_gates(tmp_path):
    db_path = tmp_path / "dash_e2e.db"
    app = create_app(
        db_path=db_path,
        policy_path=DEFAULT_POLICIES,
        enable_worker=True,
        worker_poll_interval_seconds=0.05,
    )

    with TestClient(app) as client:
        # Existing health and empty-state dashboard API payloads.
        assert client.get("/health").status_code == 200
        ov_empty = client.get("/v1/overview").json()
        assert ov_empty["total_calls"] == 0
        assert ov_empty["worker"]["enabled"] is True
        assert ov_empty["worker"]["running"] is True
        assert client.get("/v1/calls").json()["items"] == []
        assert client.get("/v1/findings").json()["items"] == []
        assert client.get("/v1/audits").json()["items"] == []
        assert client.get("/v1/audit-jobs").json()["items"] == []

        # Submit two calls containing violations + synthetic sensitive data.
        assert (
            client.post(
                "/v1/calls", json=_sample_sensitive_and_violation_payload("CALL-DASH-1")
            ).status_code
            == 201
        )
        assert (
            client.post(
                "/v1/calls", json=_sample_sensitive_and_violation_payload("CALL-DASH-2")
            ).status_code
            == 201
        )

        _wait_until(
            lambda: client.get("/v1/overview").json()["jobs"]["completed_count"] == 2
        )

        overview = client.get("/v1/overview").json()
        assert overview["total_calls"] == 2
        assert overview["total_audits"] == 2
        assert overview["findings"]["total_findings"] == 10

        # Dashboard redacted conversation call hides all raw sensitive values.
        redacted_call = client.get("/v1/calls/CALL-DASH-1?redact_sensitive=true").json()
        content = redacted_call["events"][2]["content"]
        assert "alice.demo@example.invalid" not in content
        assert "+1-555-019-4421" not in content
        assert "ABCDE1234F" not in content
        assert "[REDACTED_EMAIL]" in content
        assert "[REDACTED_PHONE]" in content
        assert "[REDACTED_FINANCIAL_ID]" in content

        # Findings filters + pagination used by dashboard work via API.
        conf_page = client.get(
            "/v1/findings?category=confirmation&severity=CRITICAL&classification=VIOLATION&limit=1&offset=0"
        )
        assert conf_page.status_code == 200
        assert conf_page.json()["total"] == 2
        assert len(conf_page.json()["items"]) == 1

        # Per-call audit history and audit detail endpoints match dashboard flow.
        call_audits = client.get("/v1/calls/CALL-DASH-1/audits").json()
        assert call_audits["total"] == 1
        audit_id = call_audits["items"][0]["audit_id"]
        audit_detail = client.get(f"/v1/audits/{audit_id}").json()
        assert audit_detail["finding_count"] == 5

        # Completed jobs cannot be manually retried via backend or UI.
        jobs = client.get("/v1/audit-jobs").json()["items"]
        assert len(jobs) == 2
        completed_job_id = jobs[0]["job_id"]
        assert jobs[0]["status"] == "COMPLETED"
        assert client.get(f"/v1/audit-jobs/{completed_job_id}").status_code == 200
        retry_denied = client.post(f"/v1/audit-jobs/{completed_job_id}/retry")
        assert retry_denied.status_code == 409

        # Stop worker and confirm PENDING job is also ineligible for manual retry.
        app.state.audit_worker.stop(timeout=5.0)
        assert (
            client.post(
                "/v1/calls", json=_sample_sensitive_and_violation_payload("CALL-DASH-PENDING")
            ).status_code
            == 201
        )
        pending_jobs = client.get("/v1/audit-jobs?status=PENDING").json()["items"]
        assert len(pending_jobs) == 1
        assert client.post(f"/v1/audit-jobs/{pending_jobs[0]['job_id']}/retry").status_code == 409

        # API error state: closing DB produces 503 with safe message (no DB file path leaked).
        app.state.repository.close()
        err_resp = client.get("/v1/overview")
        assert err_resp.status_code == 503
        assert str(db_path) not in err_resp.text


def test_dashboard_part_e_redesign_fixes_and_glassmorphism_constraints():
    dist_html = (DEFAULT_DASHBOARD_DIR / "index.html").read_text(encoding="utf-8")
    css_bundles = sorted((DEFAULT_DASHBOARD_DIR / "assets").glob("*.css"))
    assert len(css_bundles) == 1
    built_css = css_bundles[0].read_text(encoding="utf-8")

    authored_css = "\n".join(
        (FRONTEND_DIR / "src" / "styles" / name).read_text(encoding="utf-8")
        for name in ("tokens.css", "base.css", "console.css")
    )
    authored_tsx = "\n".join(
        p.read_text(encoding="utf-8") for p in sorted((FRONTEND_DIR / "src").rglob("*.tsx"))
    )
    status_tag_tsx = (FRONTEND_DIR / "src" / "components" / "StatusTag.tsx").read_text(
        encoding="utf-8"
    )
    header_tsx = (FRONTEND_DIR / "src" / "components" / "AppShellHeader.tsx").read_text(
        encoding="utf-8"
    )
    client_ts = (FRONTEND_DIR / "src" / "api" / "client.ts").read_text(encoding="utf-8")
    controller_ts = (FRONTEND_DIR / "src" / "state" / "useDashboardController.ts").read_text(
        encoding="utf-8"
    )
    format_ts = (FRONTEND_DIR / "src" / "utils" / "format.ts").read_text(encoding="utf-8")
    transcript_ts = (FRONTEND_DIR / "src" / "utils" / "transcript.ts").read_text(
        encoding="utf-8"
    )

    # HTML metadata, worker-aware empty state, Avira.svg header without telemetry clutter, zero em-dashes, dedicated 404 & error overlay.
    assert '<meta name="description"' in dist_html
    assert 'id="ov-empty-worker-pill"' in authored_tsx
    assert 'id="ov-empty-worker-note"' in authored_tsx
    assert 'id="error-recovery-overlay"' in authored_tsx
    assert 'id="route-not-found-view"' in authored_tsx
    assert 'id="ops-policies-body"' in authored_tsx
    assert "avira-logo-img" in authored_tsx
    assert "vg-logo" not in authored_tsx.lower()
    assert "voiceguard" not in authored_tsx.lower()
    assert "header-telemetry" not in header_tsx
    assert "header-engine-version" not in header_tsx
    assert "Technical provenance" not in authored_tsx
    assert "Locate (" not in authored_tsx
    assert "Recent completed audits" not in authored_tsx
    assert "<svg" not in status_tag_tsx.lower()
    for text_block in (
        dist_html,
        authored_tsx,
        authored_css,
        client_ts,
        controller_ts,
        format_ts,
        transcript_ts,
    ):
        assert "\u2014" not in text_block

    # Restrained Glassmorphism: at most 3 backdrop-filter rules + solid @supports fallback + [hidden] + local fonts.
    backdrop_rules = re.findall(r"^\s*backdrop-filter\s*:", authored_css, re.MULTILINE)
    assert 2 <= len(backdrop_rules) <= 3
    assert "@supports not (backdrop-filter: blur(1px))" in authored_css
    assert "[hidden]" in authored_css
    assert "overflow-x: clip" in authored_css
    assert "prefers-reduced-motion" in authored_css
    assert "Host Grotesk" in built_css
    assert "Atkinson Hyperlegible Mono" in built_css
    assert "/dashboard/assets/" in built_css

    # Real /health verification, no hardcoded dbStatus: "ok" fallback, /v1/policies, sort_by, plain-transcript sandbox, CSV export, and Findings comparison preview.
    assert "fetchHealthStatus" in client_ts
    assert 'fetch("/health"' in client_ts
    assert "/v1/policies" in client_ts
    assert "/v1/findings/export" in client_ts
    assert "submitCall" in client_ts
    assert "updatePolicy" in client_ts
    assert "sort_by" in client_ts
    assert 'dbStatus: "error"' in controller_ts
    assert "openConversation" in controller_ts
    assert "loadCallPreview" in controller_ts
    assert 'id="toggle-call-sandbox-btn"' in authored_tsx
    assert 'id="sandbox-mode-transcript"' in authored_tsx
    assert 'id="sandbox-mode-json"' in authored_tsx
    assert 'id="sandbox-call-id-input"' in authored_tsx
    assert 'id="sandbox-payload-input"' in authored_tsx
    assert 'id="sandbox-json-preview"' in authored_tsx
    assert "parsePlainTranscript" in transcript_ts
    assert 'id="findings-search-input"' in authored_tsx
    assert 'id="findings-export-btn"' in authored_tsx
    assert 'id="ops-policy-hash-badge"' in authored_tsx

