from concurrent.futures import ThreadPoolExecutor

from avira.storage import SQLiteCallRepository


def test_storage_insert_get_and_idempotency(tmp_path):
    db_path = tmp_path / "calls.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()

    assert repo.ping() is True
    assert repo.get_by_call_id("CALL-1") is None

    first = repo.insert_or_get(
        call_id="CALL-1",
        payload_hash="hash-a",
        payload_json='{"call_id":"CALL-1","events":[]}',
        event_count=1,
        ingested_at="2026-12-04T10:00:00+00:00",
    )
    assert first.created is True
    assert first.row.call_id == "CALL-1"

    second = repo.insert_or_get(
        call_id="CALL-1",
        payload_hash="hash-b",
        payload_json='{"call_id":"CALL-1","events":[{"modified":true}]}',
        event_count=2,
        ingested_at="2026-12-04T10:01:00+00:00",
    )
    assert second.created is False
    assert second.row.payload_hash == "hash-a"
    assert second.row.event_count == 1

    fetched = repo.get_by_call_id("CALL-1")
    assert fetched == first.row


def test_storage_concurrent_insert_or_get_single_winner(tmp_path):
    db_path = tmp_path / "concurrent.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()

    def worker(idx: int):
        return repo.insert_or_get(
            call_id="CALL-RACE",
            payload_hash=f"hash-{idx}",
            payload_json=f'{{"idx":{idx}}}',
            event_count=idx + 1,
            ingested_at="2026-12-04T10:00:00+00:00",
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(16)))

    created_results = [r for r in results if r.created]
    replayed_results = [r for r in results if not r.created]

    assert len(created_results) == 1
    assert len(replayed_results) == 15
    winner_hash = created_results[0].row.payload_hash
    assert all(r.row.payload_hash == winner_hash for r in results)


def test_storage_ping_false_when_uninitialized_or_deleted(tmp_path):
    db_path = tmp_path / "missing.db"
    repo = SQLiteCallRepository(db_path)

    assert repo.ping() is False

    repo.initialize()
    assert repo.ping() is True

    # Release pooled Windows SQLite file handles before unlinking the database file.
    assert repo.close() is True
    db_path.unlink()
    assert repo.ping() is False
    assert SQLiteCallRepository(db_path).ping() is False
