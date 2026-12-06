import json
import os
from pathlib import Path
import random
import subprocess
import sys

from avira import __version__
from avira.evaluation.benchmark import (
    BenchmarkConfig,
    BenchmarkReport,
    _MonotonicJobTimings,
    _collect_e2e_metrics_for_calls,
    _run_retry_and_recovery_benchmark,
    compute_latency_summary,
    generate_benchmark_conversation,
    read_process_memory_snapshot,
    run_benchmarks,
    write_benchmark_report,
)
from avira.evaluation.dataset import load_evaluation_dataset
from avira.ingestion import CallIngestionService
from avira.storage import SQLiteCallRepository

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICIES = PROJECT_ROOT / "config" / "policies.yaml"


def test_percentile_status_boundaries_and_missing_data_honesty():
    empty = compute_latency_summary([])
    assert empty.available is False
    assert empty.count == 0
    assert empty.min_ms is None
    assert empty.mean_ms is None
    assert empty.max_ms is None
    assert empty.p50.value_ms is None and empty.p50.sample_count == 0 and empty.p50.status == "unavailable"
    assert empty.p95.value_ms is None and empty.p95.sample_count == 0 and empty.p95.status == "unavailable"
    assert empty.p99.value_ms is None and empty.p99.sample_count == 0 and empty.p99.status == "unavailable"

    def _statuses(n: int) -> tuple[str, str, str]:
        s = compute_latency_summary([float(i) for i in range(n)])
        assert s.available is True
        assert s.p50.sample_count == n
        assert s.p95.sample_count == n
        assert s.p99.sample_count == n
        return s.p50.status, s.p95.status, s.p99.status

    assert _statuses(29) == ("exploratory", "exploratory", "exploratory")
    assert _statuses(30) == ("minimum_sample_count_met", "exploratory", "exploratory")
    assert _statuses(99) == ("minimum_sample_count_met", "exploratory", "exploratory")
    assert _statuses(100) == ("minimum_sample_count_met", "preliminary", "preliminary")
    assert _statuses(299) == ("minimum_sample_count_met", "preliminary", "preliminary")
    assert _statuses(300) == ("minimum_sample_count_met", "minimum_sample_count_met", "preliminary")
    assert _statuses(499) == ("minimum_sample_count_met", "minimum_sample_count_met", "preliminary")

    at_500 = compute_latency_summary([float(i) for i in range(500)])
    assert _statuses(500) == (
        "minimum_sample_count_met",
        "minimum_sample_count_met",
        "minimum_sample_count_met",
    )
    assert "adequate" not in at_500.sample_convention_note.lower()
    assert "not statistical guarantees" in at_500.sample_convention_note.lower()

    proc_mem = read_process_memory_snapshot()
    if os.name == "nt":
        assert proc_mem.source == "windows_GetProcessMemoryInfo"
        assert proc_mem.rss_bytes is not None and proc_mem.rss_bytes > 0
        assert (
            proc_mem.lifetime_peak_rss_bytes is not None
            and proc_mem.lifetime_peak_rss_bytes >= proc_mem.rss_bytes
        )


def test_benchmark_generator_disjoint_from_eval_datasets_and_supports_large_calls():
    dev_dataset = load_evaluation_dataset(PROJECT_ROOT / "data" / "eval" / "dev_dataset.json")
    holdout_dataset = load_evaluation_dataset(
        PROJECT_ROOT / "data" / "eval" / "holdout_dataset.json"
    )
    eval_call_ids = {s.conversation.call_id for s in dev_dataset.scenarios} | {
        s.conversation.call_id for s in holdout_dataset.scenarios
    }

    rng = random.Random(12345)
    bench_convs = [
        generate_benchmark_conversation(tag="TESTLARGE", index=i, rng=rng, event_count=45)
        for i in range(1, 10)
    ]
    assert all(c.call_id.startswith("BENCH-TESTLARGE-") for c in bench_convs)
    assert all(c.call_id not in eval_call_ids for c in bench_convs)
    assert all(len(c.events) >= 45 for c in bench_convs)


def test_run_benchmarks_first_attempt_retry_recovery_and_missing_attempt_accounting(tmp_path):
    cfg = BenchmarkConfig(
        seed=999,
        warmup_calls=2,
        direct_calls=24,
        large_calls=6,
        large_events_per_call=30,
        target_rate_cps=2.0,
        target_duration_seconds=1.0,
        tenx_rate_cps=20.0,
        tenx_duration_seconds=0.3,
        burst_calls=16,
        burst_concurrency=4,
        retry_calls=3,
        retry_expired_lease_calls=2,
        worker_poll_interval_seconds=0.01,
        base_backoff_seconds=0.03,
        lease_duration_seconds=0.08,
    )

    report = run_benchmarks(cfg, policy_path=DEFAULT_POLICIES)

    assert report.environment.engine_version == __version__
    assert "initial_queue_wait_ms" in report.metric_definitions
    assert "ingest_to_final_claim_ms" in report.metric_definitions
    assert "attempt_processing_ms_total" in report.metric_definitions
    assert "retry_backoff_wait_ms" in report.metric_definitions
    backoff_def = report.metric_definitions["retry_backoff_wait_ms"].lower()
    assert "retry backoff" in backoff_def
    assert "polling" in backoff_def
    assert "scheduling overhead" in backoff_def

    by_mode = {item.workload_mode: item for item in report.end_to_end_benchmarks}

    # First-attempt completion modes: pure initial queue wait == ingest_to_final_claim_ms,
    # total == final processing, and retry_backoff_wait_ms is unavailable (not fake 0.0).
    for mode in ("paced_target_rate", "paced_10x_rate", "concurrent_burst"):
        item = by_mode[mode]
        assert item.calls_completed == item.calls_submitted
        assert item.calls_failed == 0
        assert item.initial_queue_wait_ms.available is True
        assert item.initial_queue_wait_ms.count == item.calls_submitted
        assert item.ingest_to_final_claim_ms.p50.value_ms == item.initial_queue_wait_ms.p50.value_ms
        assert item.ingest_to_final_claim_ms.p99.value_ms == item.initial_queue_wait_ms.p99.value_ms
        assert (
            item.attempt_processing_ms_total.p50.value_ms
            == item.final_attempt_processing_ms.p50.value_ms
        )
        assert item.retry_backoff_wait_ms.available is False
        assert item.retry_backoff_wait_ms.p50.status == "unavailable"
        assert item.retry_backoff_wait_ms.p50.value_ms is None

    # Mixed retry + crashed-lease run: crashed attempts lack duration_ms, so only the 3 clean
    # transient-retry calls contribute to attempt_processing_ms_total and retry_backoff_wait_ms!
    retry_res = by_mode["retry_and_lease_recovery"]
    assert retry_res.calls_submitted == 5
    assert retry_res.calls_completed == 5
    assert retry_res.recovered_expired_leases == 2
    assert retry_res.total_retry_attempts >= 5
    assert retry_res.initial_queue_wait_ms.count == 5
    assert retry_res.ingest_to_final_claim_ms.count == 5
    assert retry_res.final_attempt_processing_ms.count == 5
    assert retry_res.attempt_processing_ms_total.count == 3
    assert retry_res.retry_backoff_wait_ms.available is True
    assert retry_res.retry_backoff_wait_ms.count == 3
    assert (
        retry_res.ingest_to_final_claim_ms.p50.value_ms is not None
        and retry_res.initial_queue_wait_ms.p50.value_ms is not None
        and retry_res.ingest_to_final_claim_ms.p50.value_ms
        > retry_res.initial_queue_wait_ms.p50.value_ms
    )

    out_path = tmp_path / "bench_report.json"
    write_benchmark_report(report, json_path=out_path)
    parsed = BenchmarkReport.model_validate_json(out_path.read_text(encoding="utf-8"))
    assert parsed.environment.policy_hash == report.environment.policy_hash


def test_retry_backoff_and_failed_attempt_duration_excluded_from_initial_queue_wait():
    rng = random.Random(2026)
    cfg = BenchmarkConfig(
        seed=2026,
        warmup_calls=1,
        direct_calls=1,
        large_calls=1,
        target_duration_seconds=1.0,
        tenx_duration_seconds=0.2,
        burst_calls=1,
        burst_concurrency=1,
        retry_calls=3,
        retry_expired_lease_calls=1,
        worker_poll_interval_seconds=0.01,
        base_backoff_seconds=0.08,
        lease_duration_seconds=0.5,
    )
    # Single call: eliminates head-of-line waiting behind other calls so initial_queue_wait_ms
    # proves directly that neither the 60ms failed attempt nor the 80ms backoff leaks into it.
    single_res = _run_retry_and_recovery_benchmark(
        warmup_count=1,
        expired_lease_conversations=[],
        transient_retry_conversations=[
            generate_benchmark_conversation(tag="SLOWFAIL1", index=1, rng=rng)
        ],
        policy_path=DEFAULT_POLICIES,
        config=cfg,
        rng=rng,
        pre_failure_delay_seconds=0.06,
    )

    assert single_res.calls_completed == 1
    assert single_res.total_retry_attempts == 1
    assert single_res.retry_backoff_wait_ms.available is True
    assert single_res.retry_backoff_wait_ms.count == 1
    s_init_q = single_res.initial_queue_wait_ms.min_ms
    s_backoff = single_res.retry_backoff_wait_ms.min_ms
    s_total_proc = single_res.attempt_processing_ms_total.min_ms
    s_final_proc = single_res.final_attempt_processing_ms.max_ms
    s_ingest_final = single_res.ingest_to_final_claim_ms.min_ms
    s_e2e = single_res.end_to_end_turnaround_ms.min_ms
    assert s_init_q is not None and s_backoff is not None
    assert s_total_proc is not None and s_final_proc is not None
    assert s_ingest_final is not None and s_e2e is not None

    assert s_init_q < 45.0
    assert s_init_q < s_backoff
    assert s_backoff >= 78.0
    assert s_total_proc > s_final_proc + 55.0
    assert s_ingest_final > s_backoff + 55.0
    assert s_e2e > s_total_proc + s_backoff

    # Multiple retried calls: all 3 attempts recorded cleanly across attempts with real worker.notify()
    retry_convs = [
        generate_benchmark_conversation(tag="SLOWFAIL3", index=i, rng=rng)
        for i in range(1, 4)
    ]
    result = _run_retry_and_recovery_benchmark(
        warmup_count=1,
        expired_lease_conversations=[],
        transient_retry_conversations=retry_convs,
        policy_path=DEFAULT_POLICIES,
        config=cfg,
        rng=rng,
        pre_failure_delay_seconds=0.06,
    )

    assert result.calls_completed == 3
    assert result.total_retry_attempts == 3
    assert result.initial_queue_wait_ms.count == 3
    assert result.ingest_to_final_claim_ms.count == 3
    assert result.final_attempt_processing_ms.count == 3
    assert result.attempt_processing_ms_total.count == 3
    assert result.retry_backoff_wait_ms.available is True
    assert result.retry_backoff_wait_ms.count == 3

    init_q_min = result.initial_queue_wait_ms.min_ms
    backoff_min = result.retry_backoff_wait_ms.min_ms
    total_proc_min = result.attempt_processing_ms_total.min_ms
    total_proc_mean = result.attempt_processing_ms_total.mean_ms
    final_proc_mean = result.final_attempt_processing_ms.mean_ms
    ingest_to_final_min = result.ingest_to_final_claim_ms.min_ms
    e2e_min = result.end_to_end_turnaround_ms.min_ms

    assert init_q_min is not None and backoff_min is not None
    assert total_proc_min is not None and total_proc_mean is not None
    assert final_proc_mean is not None
    assert ingest_to_final_min is not None and e2e_min is not None

    assert init_q_min < 45.0
    assert backoff_min >= 78.0
    assert total_proc_min >= 58.0
    assert total_proc_mean > final_proc_mean + 55.0
    assert ingest_to_final_min > backoff_min + 55.0
    assert e2e_min > total_proc_min + backoff_min


def test_worker_retry_backoff_deterministic_clock_and_notify_sync(tmp_path):
    from datetime import datetime, timedelta, timezone
    import threading
    from avira.audit import AuditService
    from avira.worker import AuditWorker

    class _VirtualClock:
        def __init__(self, initial: datetime) -> None:
            self._now = initial
            self._lock = threading.Lock()

        def now(self) -> datetime:
            with self._lock:
                return self._now

        def advance(self, seconds: float) -> None:
            with self._lock:
                self._now = self._now + timedelta(seconds=seconds)

    db_path = tmp_path / "deterministic_retry.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    try:
        clock = _VirtualClock(datetime.now(timezone.utc) + timedelta(minutes=5))
        conv = generate_benchmark_conversation(tag="DETCLK", index=1, rng=random.Random(77))
        CallIngestionService(repo).ingest_call(conv)

        failed_once = threading.Event()
        real_audit = AuditService(repo, policy_path=DEFAULT_POLICIES)

        class _OneShotFailAuditService:
            def __init__(self) -> None:
                self.attempts = 0

            def run_audit(self, call_id: str):
                self.attempts += 1
                if self.attempts == 1:
                    clock.advance(0.025)
                    raise TimeoutError("deterministic first-attempt failure")
                return real_audit.run_audit(call_id)

        audit_delegate = _OneShotFailAuditService()
        worker = AuditWorker(
            repository=repo,
            audit_service=audit_delegate,  # type: ignore[arg-type]
            poll_interval_seconds=0.5,
            base_backoff_seconds=5.0,
            max_backoff_seconds=20.0,
            now_fn=clock.now,
        )

        orig_fail = repo.fail_job

        def _sync_fail(**kwargs):
            row = orig_fail(**kwargs)
            failed_once.set()
            return row

        repo.fail_job = _sync_fail  # type: ignore[method-assign]

        # Attempt 1 fails deterministically and schedules next_run_at = t0 + 0.025 + 5.0
        assert worker.process_once() is True
        assert failed_once.is_set()
        job_after_fail = repo.get_latest_job_for_call(conv.call_id)
        assert job_after_fail is not None
        assert job_after_fail.status == "PENDING"
        assert job_after_fail.attempts_in_cycle == 1

        # Before backoff expires (+4.9s total), worker must NOT claim early
        clock.advance(4.9)
        assert worker.process_once() is False

        # Once backoff expires (+0.2s -> +5.1s >= 5.0s), claim + completion succeeds deterministically
        clock.advance(0.2)
        assert worker.process_once() is True
        job_done = repo.get_latest_job_for_call(conv.call_id)
        assert job_done is not None
        assert job_done.status == "COMPLETED"
        assert job_done.total_attempt_count == 2
        assert audit_delegate.attempts == 2
    finally:
        repo.close()


def test_missing_timing_records_never_fabricated(tmp_path):
    db_path = tmp_path / "missing_timings.db"
    repo = SQLiteCallRepository(db_path)
    repo.initialize()
    try:
        conv = generate_benchmark_conversation(tag="MISSING", index=1, rng=random.Random(1))
        CallIngestionService(repo).ingest_call(conv)
        # Job sits PENDING with zero instrumentation timestamps -> metrics must stay empty/unavailable
        timings = _MonotonicJobTimings(active_call_ids={conv.call_id})
        collected = _collect_e2e_metrics_for_calls(repo, timings=timings)
        assert collected.completed_count == 0
        assert collected.pending_count == 1
        assert collected.initial_queue_wait_ms == []
        assert collected.ingest_to_final_claim_ms == []
        assert collected.final_attempt_processing_ms == []
        assert collected.attempt_processing_ms_total == []
        assert collected.retry_backoff_wait_ms == []
        assert collected.e2e_turnaround_ms == []

        summary = compute_latency_summary(
            collected.attempt_processing_ms_total,
            unavailable_reason="Unavailable: job did not complete.",
        )
        assert summary.available is False
        assert summary.p50.value_ms is None
        assert summary.p99.status == "unavailable"
    finally:
        repo.close()


def test_benchmark_cli_executes_and_writes_json(tmp_path):
    json_out = tmp_path / "cli_bench.json"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "avira.evaluation.benchmark",
            "--policies",
            str(DEFAULT_POLICIES),
            "--json-out",
            str(json_out),
            "--warmup-calls",
            "1",
            "--direct-calls",
            "12",
            "--large-calls",
            "3",
            "--large-events",
            "20",
            "--target-duration",
            "1.0",
            "--tenx-duration",
            "0.2",
            "--burst-calls",
            "6",
            "--burst-concurrency",
            "2",
            "--retry-calls",
            "2",
            "--expired-lease-calls",
            "1",
        ],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json_out.exists()
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["environment"]["engine_version"] == __version__
    assert len(data["end_to_end_benchmarks"]) == 4
