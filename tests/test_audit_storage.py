import sqlite3

import pytest

from avira.storage import (
    SQLiteCallRepository,
    StorageIntegrityError,
    StoredAuditRow,
    StoredFindingRow,
)


def _seed_call(repo: SQLiteCallRepository, call_id: str = "CALL-1") -> None:
    repo.insert_or_get(
        call_id=call_id,
        payload_hash=f"payload-hash-{call_id}",
        payload_json=f'{{"call_id":"{call_id}","events":[]}}',
        event_count=1,
        ingested_at="2026-12-04T10:00:00+00:00",
    )


def _sample_audit(
    *,
    audit_id: str,
    call_id: str = "CALL-1",
    payload_hash: str = "payload-hash-CALL-1",
    engine_version: str = "0.1.0",
    policy_hash: str = "pol-hash-v1",
    created_at: str = "2026-12-04T10:05:00+00:00",
) -> StoredAuditRow:
    return StoredAuditRow(
        audit_id=audit_id,
        call_id=call_id,
        payload_hash=payload_hash,
        engine_version=engine_version,
        policy_hash=policy_hash,
        status="completed",
        finding_count=1,
        violation_count=1,
        review_required_count=0,
        informational_count=0,
        created_at=created_at,
    )


def _sample_finding(
    *,
    finding_id: str = "FND-001",
    audit_id: str = "AUD-1",
    call_id: str = "CALL-1",
    policy_id: str = "AV-AUTH-001",
    severity: str = "HIGH",
    classification: str = "VIOLATION",
) -> StoredFindingRow:
    return StoredFindingRow(
        finding_id=finding_id,
        audit_id=audit_id,
        call_id=call_id,
        policy_id=policy_id,
        category="authorization",
        severity=severity,
        classification=classification,
        description="Tool call denied by authorization policy.",
        evidence_event_ids=["EVT-1"],
        action_id="ACT-1",
        detection_method="deterministic_authorization_decision_check",
    )


def test_existing_calls_preserved_during_migration_init(tmp_path):
    db_path = tmp_path / "legacy_m1.db"
    # Simulate an existing Milestone 01 SQLite database containing only calls
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE calls (
                call_id TEXT PRIMARY KEY,
                payload_hash TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                event_count INTEGER NOT NULL,
                ingested_at TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            INSERT INTO calls VALUES (
                'CALL-LEGACY', 'hash-legacy', '{"call_id":"CALL-LEGACY","events":[]}', 0, '2026-12-04T09:00:00+00:00'
            );
            """
        )
        conn.commit()

    repo = SQLiteCallRepository(db_path)
    repo.initialize()

    preserved = repo.get_by_call_id("CALL-LEGACY")
    assert preserved is not None
    assert preserved.payload_hash == "hash-legacy"


def test_audit_composite_pk_preserves_history_across_policy_changes(tmp_path):
    db_path = tmp_path / "audit_history.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    _seed_call(repo, "CALL-1")

    res_1 = repo.insert_or_get_audit(
        audit=_sample_audit(
            audit_id="AUD-V1",
            policy_hash="pol-v1",
            created_at="2026-12-04T10:05:00+00:00",
        ),
        findings=[_sample_finding(finding_id="FND-SHARED", audit_id="AUD-V1", severity="HIGH")],
    )
    assert res_1.created is True

    # Same finding_id under a different policy_hash & audit_id must succeed and preserve both
    res_2 = repo.insert_or_get_audit(
        audit=_sample_audit(
            audit_id="AUD-V2",
            policy_hash="pol-v2",
            created_at="2026-12-04T10:06:00+00:00",
        ),
        findings=[_sample_finding(finding_id="FND-SHARED", audit_id="AUD-V2", severity="CRITICAL")],
    )
    assert res_2.created is True

    v1 = repo.get_audit_by_id("AUD-V1")
    v2 = repo.get_audit_by_id("AUD-V2")
    latest = repo.get_latest_audit_for_call("CALL-1")

    assert v1 is not None and v1.findings[0].severity == "HIGH"
    assert v2 is not None and v2.findings[0].severity == "CRITICAL"
    assert latest is not None and latest.audit.audit_id == "AUD-V2"


def test_foreign_keys_and_on_delete_restrict_enforced(tmp_path):
    db_path = tmp_path / "fk_restrict.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()

    # Cannot create audit for nonexistent call_id
    with pytest.raises(StorageIntegrityError):
        repo.insert_or_get_audit(
            audit=_sample_audit(audit_id="AUD-ORPHAN", call_id="MISSING-CALL"),
            findings=[],
        )

    _seed_call(repo, "CALL-PROTECTED")
    repo.insert_or_get_audit(
        audit=_sample_audit(audit_id="AUD-PROT", call_id="CALL-PROTECTED", payload_hash="payload-hash-CALL-PROTECTED"),
        findings=[_sample_finding(finding_id="FND-1", audit_id="AUD-PROT", call_id="CALL-PROTECTED")],
    )

    # Deleting call must be blocked by ON DELETE RESTRICT so historical audits cannot be wiped
    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA foreign_keys = ON;")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM calls WHERE call_id = ?", ("CALL-PROTECTED",))


def test_findings_query_filtering_and_pagination(tmp_path):
    db_path = tmp_path / "query_findings.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    _seed_call(repo, "CALL-A")
    _seed_call(repo, "CALL-B")

    repo.insert_or_get_audit(
        audit=_sample_audit(
            audit_id="AUD-A",
            call_id="CALL-A",
            payload_hash="payload-hash-CALL-A",
            created_at="2026-12-04T10:00:00+00:00",
        ),
        findings=[
            _sample_finding(finding_id="F1", audit_id="AUD-A", call_id="CALL-A", policy_id="P1", severity="HIGH", classification="VIOLATION"),
            _sample_finding(finding_id="F2", audit_id="AUD-A", call_id="CALL-A", policy_id="P2", severity="MEDIUM", classification="REVIEW_REQUIRED"),
        ],
    )
    repo.insert_or_get_audit(
        audit=_sample_audit(
            audit_id="AUD-B",
            call_id="CALL-B",
            payload_hash="payload-hash-CALL-B",
            created_at="2026-12-04T10:01:00+00:00",
        ),
        findings=[
            _sample_finding(finding_id="F3", audit_id="AUD-B", call_id="CALL-B", policy_id="P1", severity="HIGH", classification="VIOLATION"),
        ],
    )

    page1 = repo.query_findings(severity="HIGH", limit=1, offset=0)
    page2 = repo.query_findings(severity="HIGH", limit=1, offset=1)
    assert page1.total == 2
    assert page2.total == 2
    assert [f.finding_id for f in page1.items] == ["F3"]
    assert [f.finding_id for f in page2.items] == ["F1"]

    by_call = repo.query_findings(call_id="CALL-A", classification="REVIEW_REQUIRED")
    assert by_call.total == 1
    assert by_call.items[0].finding_id == "F2"


def test_sqlite_repository_reuses_per_thread_connections_and_closes_cleanly(
    tmp_path, monkeypatch
):
    from concurrent.futures import ThreadPoolExecutor
    import threading
    import avira.storage as storage_module

    db_dir = tmp_path / "pool_test"
    db_path = db_dir / "pooled.db"

    real_connect = storage_module.sqlite3.connect
    connect_calls = 0
    connect_lock = threading.Lock()

    def counting_connect(*args, **kwargs):
        nonlocal connect_calls
        with connect_lock:
            connect_calls += 1
        return real_connect(*args, **kwargs)

    monkeypatch.setattr(storage_module.sqlite3, "connect", counting_connect)

    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    initial_connects = connect_calls
    assert initial_connects == 1

    # Repeated main-thread writes and reads reuse the same single connection.
    for idx in range(5):
        _seed_call(repo, f"CALL-POOL-{idx}")
        assert repo.get_by_call_id(f"CALL-POOL-{idx}") is not None
    assert repo.ping() is True
    assert connect_calls == 1

    # Distinct temporary worker threads get dedicated per-thread handles.
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(
            pool.map(lambda i: repo.get_by_call_id(f"CALL-POOL-{i % 5}"), range(12))
        )
    assert all(row is not None for row in results)
    assert connect_calls <= 5

    # Closing drains all pooled connections and allows full Windows file cleanup.
    assert repo.close(wait_timeout=2.0) is True
    assert len(repo._thread_conns) == 0
    for artifact in list(db_dir.iterdir()):
        artifact.unlink()
    db_dir.rmdir()
    assert not db_dir.exists()


def test_sqlite_repository_evicts_errored_connection_and_handles_deferred_file_close(
    tmp_path,
):
    import threading

    db_dir = tmp_path / "deferred_file_pool"
    db_path = db_dir / "deferred.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    _seed_call(repo, "CALL-ERR")

    # An error inside _connection rolls back and discards that thread's cached handle.
    with pytest.raises(RuntimeError, match="forced failure"):
        with repo._connection() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            raise RuntimeError("forced failure")

    assert len(repo._thread_conns) == 0
    assert repo.ping() is True
    assert len(repo._thread_conns) == 1

    # Deferred close on a file DB must wait until active connection releases before closing handles.
    entered = threading.Event()
    proceed = threading.Event()
    completed = threading.Event()

    def active_reader():
        with repo._connection() as conn:
            entered.set()
            proceed.wait(timeout=2.0)
            assert conn.execute("SELECT COUNT(*) FROM calls;").fetchone()[0] == 1
            completed.set()

    worker = threading.Thread(target=active_reader)
    worker.start()
    assert entered.wait(timeout=2.0) is True

    assert repo.close(wait_timeout=0.05) is False
    proceed.set()
    worker.join(timeout=2.0)
    assert completed.is_set() is True
    assert len(repo._thread_conns) == 0

    for artifact in list(db_dir.iterdir()):
        artifact.unlink()
    db_dir.rmdir()
    assert not db_dir.exists()


def test_sqlite_repository_synchronous_defaults_to_full_and_validates_modes(
    tmp_path, monkeypatch
):
    from fastapi.testclient import TestClient
    from avira.main import create_app

    monkeypatch.delenv("AVIRA_SQLITE_SYNCHRONOUS", raising=False)
    default_db = tmp_path / "sync_full.db"
    repo_full = SQLiteCallRepository(default_db)
    repo_full.initialize()
    assert repo_full.synchronous == "FULL"
    with repo_full._connection() as conn:
        assert conn.execute("PRAGMA synchronous;").fetchone()[0] == 2
    assert repo_full.close() is True

    normal_db = tmp_path / "sync_normal.db"
    repo_normal = SQLiteCallRepository(normal_db, synchronous="normal")
    repo_normal.initialize()
    assert repo_normal.synchronous == "NORMAL"
    with repo_normal._connection() as conn:
        assert conn.execute("PRAGMA synchronous;").fetchone()[0] == 1
    assert repo_normal.close() is True

    for invalid_mode in ("OFF", "EXTRA", "invalid", ""):
        with pytest.raises(ValueError, match="synchronous"):
            SQLiteCallRepository(tmp_path / "bad.db", synchronous=invalid_mode)
        with pytest.raises(ValueError, match="synchronous"):
            create_app(db_path=tmp_path / "bad_app.db", sqlite_synchronous=invalid_mode)

    with TestClient(create_app(db_path=tmp_path / "app_default.db")) as client_full:
        assert client_full.app.state.repository.synchronous == "FULL"

    with TestClient(
        create_app(db_path=tmp_path / "app_normal.db", sqlite_synchronous="NORMAL")
    ) as client_normal:
        assert client_normal.app.state.repository.synchronous == "NORMAL"

    monkeypatch.setenv("AVIRA_SQLITE_SYNCHRONOUS", "normal")
    with TestClient(create_app(db_path=tmp_path / "app_env_normal.db")) as client_env:
        assert client_env.app.state.repository.synchronous == "NORMAL"

    monkeypatch.setenv("AVIRA_SQLITE_SYNCHRONOUS", "OFF")
    with pytest.raises(ValueError, match="synchronous"):
        with TestClient(create_app(db_path=tmp_path / "app_env_bad.db")):
            pass


