from __future__ import annotations

import os
from pathlib import Path
import random

from avira.evaluation.tcp_benchmark import (
    TcpBenchmarkConfig,
    TcpBenchmarkReport,
    _ManagedUvicornServer,
    _run_single_tcp_workload,
    generate_mixed_workload_conversations,
    run_tcp_benchmark_suite,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICIES = PROJECT_ROOT / "config" / "policies.yaml"


def test_tcp_benchmark_smoke_suite_real_server_isolation_and_integrity(tmp_path):
    cfg = TcpBenchmarkConfig(
        seed=20261209,
        warmup_calls=2,
        profile_a_rate_cps=6.0,
        profile_a_calls=8,
        profile_b1_rate_cps=15.0,
        profile_b1_calls=10,
        profile_b2_mixed_calls=10,
        burst_baseline_calls=8,
        burst_baseline_concurrency=4,
        burst_large_calls=12,
        burst_large_concurrency=4,
        stress_1_rate_cps=25.0,
        stress_1_calls=10,
        stress_2_rate_cps=40.0,
        stress_2_calls=10,
        retry_calls=3,
        retry_expired_lease_calls=2,
        base_backoff_seconds=0.05,
        retry_pre_fail_delay_ms=40.0,
    )
    report = run_tcp_benchmark_suite(cfg, policy_path=DEFAULT_POLICIES)

    out_path = tmp_path / "tcp_smoke_test.json"
    out_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    parsed = TcpBenchmarkReport.model_validate_json(out_path.read_text(encoding="utf-8"))

    assert len(parsed.workloads) == 8
    assert len(parsed.ablation_comparisons) == 2

    parent_pid = os.getpid()
    for workload in parsed.workloads + parsed.ablation_comparisons:
        assert workload.integrity.passed is True
        assert workload.integrity.findings_mismatched_calls == 0
        assert workload.integrity.redaction_leaks_detected == 0
        assert workload.calls_accepted_201 == workload.scheduled_arrivals - workload.dropped_arrivals
        assert workload.calls_completed == workload.calls_accepted_201
        assert workload.server_resources.pid is not None
        assert workload.server_resources.pid != parent_pid
        assert workload.client_resources.pid == parent_pid
        # Must measure real Uvicorn Python RSS (>20 MB), not a 4 MB venv launcher shim
        assert workload.server_resources.observed_peak_rss_bytes is not None
        assert workload.server_resources.observed_peak_rss_bytes > 20 * 1024 * 1024
        assert workload.initial_queue_wait_ms.available is True
        assert workload.final_attempt_processing_ms.available is True
        assert workload.stage_breakdown.policy_eval_ms.available is True

    by_name = {w.name: w for w in parsed.workloads}
    retry_res = by_name["tcp_profile_d_retry_and_lease_recovery"]
    assert retry_res.recovered_expired_leases == 2
    assert retry_res.total_retry_attempts >= 3
    assert retry_res.retry_backoff_wait_ms.available is True
    assert retry_res.retry_backoff_wait_ms.min_ms is not None
    assert retry_res.retry_backoff_wait_ms.min_ms >= 48.0

    # Verify policy caching ablation actually removes YAML disk reload cost
    cached_arm = {w.name: w for w in parsed.ablation_comparisons}["ablation_burst_24_cached_policy_only"]
    assert cached_arm.policy_caching_enabled is True
    assert cached_arm.stage_breakdown.yaml_load_ms.mean_ms is not None
    assert cached_arm.stage_breakdown.yaml_load_ms.mean_ms < 0.1


def test_open_model_scheduler_records_dropped_arrivals_on_saturation():
    import asyncio

    rng = random.Random(55)
    convs = generate_mixed_workload_conversations(tag="DROPCHK", count=20, rng=rng)
    res = asyncio.run(
        _run_single_tcp_workload(
            name="saturation_drop_test",
            workload_mode="open_model_saturation_check",
            arrival_model="open_model_paced",
            payload_distribution="mixed_6_to_84_events",
            conversations=convs,
            warmup_count=2,
            policy_path=DEFAULT_POLICIES,
            rate_cps=2000.0,
            concurrency=1,
            rng=rng,
        )
    )
    assert res.scheduled_arrivals == 20
    assert res.attempted_arrivals + res.dropped_arrivals == 20
    assert res.dropped_arrivals >= 1
    assert res.calls_completed == res.calls_accepted_201
    assert res.sqlite_storage.completed_jobs == res.calls_completed
    assert isinstance(_ManagedUvicornServer.__name__, str)
