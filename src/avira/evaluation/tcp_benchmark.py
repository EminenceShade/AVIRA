from __future__ import annotations

import argparse
import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import random
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Optional

from fastapi import FastAPI, Request
import httpx
from pydantic import BaseModel, ConfigDict, Field
import uvicorn

from avira import __version__
from avira.audit import AuditRunResponse, AuditService, compute_policy_hash
from avira.detection.sensitive_data import extract_sensitive_candidate_values
from avira.evaluation.benchmark import (
    TARGET_BASELINE_AVG_CPS,
    TARGET_BASELINE_CALLS_PER_DAY,
    LatencySummary,
    compute_latency_summary,
    generate_benchmark_conversation,
    read_process_memory_snapshot,
)
from avira.main import create_app
from avira.policy.engine import PolicyEngine
from avira.policy.loader import load_policy_config
from avira.schemas import Conversation
from avira.storage import SQLiteCallRepository, StoredAuditJobRow
from avira.worker import AuditWorker


class ProcessResourceUsage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    process_scope: str
    pid: Optional[int]
    measurement_source: str
    cpu_seconds: float
    rss_start_bytes: Optional[int]
    rss_end_bytes: Optional[int]
    rss_delta_bytes: Optional[int]
    observed_peak_rss_bytes: Optional[int]
    rss_sample_count: int
    lifetime_peak_rss_bytes: Optional[int]


class SqliteStorageMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    db_bytes_active: int
    wal_bytes_active: int
    wal_bytes_observed_peak: int
    shm_bytes_active: int
    total_active_bytes: int
    db_bytes_after_close: int
    wal_bytes_after_close: int
    calls_count: int
    completed_jobs: int
    failed_jobs: int
    pending_jobs: int
    audit_runs_count: int
    findings_count: int
    total_retry_attempts: int


class WorkerStageBreakdown(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    ingest_sqlite_ms: LatencySummary
    claim_job_ms: LatencySummary
    db_read_ms: LatencySummary
    yaml_load_ms: LatencySummary
    policy_eval_ms: LatencySummary
    audit_persist_ms: LatencySummary
    complete_job_ms: LatencySummary
    run_audit_total_ms: LatencySummary
    worker_turn_total_ms: LatencySummary


class IntegrityCheckResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    passed: bool
    calls_expected: int
    calls_stored: int
    completed_jobs: int
    audit_runs_stored: int
    failed_jobs: int
    pending_jobs: int
    findings_verified_calls: int
    findings_mismatched_calls: int
    redaction_checked_calls: int
    redaction_leaks_detected: int
    notes: list[str]


class TcpWorkloadResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    workload_mode: str
    arrival_model: str
    payload_distribution: str
    policy_caching_enabled: bool
    worker_count: int
    client_max_in_flight: int
    requested_rate_cps: Optional[float]
    scheduled_arrivals: int
    attempted_arrivals: int
    dropped_arrivals: int
    calls_accepted_201: int
    http_non_201_count: int
    http_error_count: int
    calls_completed: int
    calls_failed: int
    calls_pending_at_end: int
    total_findings: int
    total_retry_attempts: int
    recovered_expired_leases: int
    active_submission_seconds: float
    queue_drain_seconds: float
    active_wall_seconds: float
    achieved_ingest_throughput_cps: float
    effective_completion_throughput_cps: float
    schedule_lateness_ms: LatencySummary
    client_http_ingest_latency_ms: LatencySummary
    server_http_handler_ms: LatencySummary
    initial_queue_wait_ms: LatencySummary
    ingest_to_final_claim_ms: LatencySummary
    final_attempt_processing_ms: LatencySummary
    attempt_processing_ms_total: LatencySummary
    retry_backoff_wait_ms: LatencySummary
    e2e_client_to_commit_ms: LatencySummary
    e2e_scheduled_to_commit_ms: LatencySummary
    stage_breakdown: WorkerStageBreakdown
    server_resources: ProcessResourceUsage
    client_resources: ProcessResourceUsage
    sqlite_storage: SqliteStorageMetrics
    integrity: IntegrityCheckResult


class TcpBenchmarkConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    seed: int = 20261207
    warmup_calls: int = Field(default=6, ge=1)
    profile_a_rate_cps: float = Field(default=1.1574, gt=0.0)
    profile_a_calls: int = Field(default=120, ge=1)
    profile_b1_rate_cps: float = Field(default=11.6, gt=0.0)
    profile_b1_calls: int = Field(default=350, ge=1)
    profile_b2_mixed_calls: int = Field(default=300, ge=1)
    burst_baseline_calls: int = Field(default=24, ge=1)
    burst_baseline_concurrency: int = Field(default=4, ge=1)
    burst_large_calls: int = Field(default=300, ge=1)
    burst_large_concurrency: int = Field(default=8, ge=1)
    stress_1_rate_cps: float = Field(default=30.0, gt=0.0)
    stress_1_calls: int = Field(default=300, ge=1)
    stress_2_rate_cps: float = Field(default=60.0, gt=0.0)
    stress_2_calls: int = Field(default=300, ge=1)
    retry_calls: int = Field(default=12, ge=1)
    retry_expired_lease_calls: int = Field(default=6, ge=1)
    worker_poll_interval_seconds: float = Field(default=0.01, gt=0.0)
    lease_duration_seconds: float = Field(default=10.0, gt=0.0)
    base_backoff_seconds: float = Field(default=0.05, gt=0.0)
    retry_pre_fail_delay_ms: float = Field(default=40.0, ge=0.0)


class TcpEnvironmentMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    generated_at: datetime
    python_version: str
    platform: str
    machine: str
    processor: str
    sqlite_version: str
    cpu_count: Optional[int]
    engine_version: str
    policy_hash: str
    workload_seed: int
    target_baseline_calls_per_day: int
    target_baseline_avg_calls_per_sec: float


class TcpBenchmarkReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    environment: TcpEnvironmentMetadata
    config: TcpBenchmarkConfig
    workloads: list[TcpWorkloadResult]
    ablation_comparisons: list[TcpWorkloadResult]
    methodology_notes: list[str]


class _WindowsMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


class _WindowsFileTime(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", wintypes.DWORD),
        ("dwHighDateTime", wintypes.DWORD),
    ]


def _read_pid_metrics_windows(pid: int) -> tuple[int | None, int | None, float | None]:
    if os.name != "nt":
        return None, None, None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_WindowsFileTime),
            ctypes.POINTER(_WindowsFileTime),
            ctypes.POINTER(_WindowsFileTime),
            ctypes.POINTER(_WindowsFileTime),
        ]
        kernel32.GetProcessTimes.restype = wintypes.BOOL

        process_query_info = 0x0400
        process_vm_read = 0x0010
        handle = kernel32.OpenProcess(process_query_info | process_vm_read, False, pid)
        if not handle:
            return None, None, None
        try:
            mem_func = getattr(kernel32, "K32GetProcessMemoryInfo", None)
            if mem_func is None:
                psapi = ctypes.WinDLL("psapi", use_last_error=True)
                mem_func = psapi.GetProcessMemoryInfo
            mem_func.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(_WindowsMemoryCounters),
                wintypes.DWORD,
            ]
            mem_func.restype = wintypes.BOOL

            counters = _WindowsMemoryCounters()
            counters.cb = ctypes.sizeof(_WindowsMemoryCounters)
            rss: int | None = None
            peak_rss: int | None = None
            if mem_func(handle, ctypes.byref(counters), counters.cb):
                rss = int(counters.WorkingSetSize)
                peak_rss = int(counters.PeakWorkingSetSize)

            ct, et, kt, ut = (
                _WindowsFileTime(),
                _WindowsFileTime(),
                _WindowsFileTime(),
                _WindowsFileTime(),
            )
            cpu_s: float | None = None
            if kernel32.GetProcessTimes(
                handle, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)
            ):
                k_ticks = (kt.dwHighDateTime << 32) + kt.dwLowDateTime
                u_ticks = (ut.dwHighDateTime << 32) + ut.dwLowDateTime
                cpu_s = (k_ticks + u_ticks) / 1e7
            return rss, peak_rss, cpu_s
        finally:
            kernel32.CloseHandle(handle)
    except OSError:
        return None, None, None


def _read_pid_metrics_linux(pid: int) -> tuple[int | None, int | None, float | None]:
    """Read Linux process RSS, peak HWM RSS, and CPU seconds from procfs."""
    rss: int | None = None
    peak_rss: int | None = None
    cpu_s: float | None = None

    try:
        status_text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
        for line in status_text.splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    rss = int(parts[1]) * 1024
            elif line.startswith("VmHWM:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    peak_rss = int(parts[1]) * 1024
    except OSError:
        return None, None, None

    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rparen = stat_text.rfind(")")
        if rparen != -1:
            after_comm = stat_text[rparen + 2 :].split()
            # After pid + (comm), state is index 0; utime=11, stime=12
            if len(after_comm) > 12:
                clk_tck = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
                cpu_ticks = int(after_comm[11]) + int(after_comm[12])
                cpu_s = cpu_ticks / float(clk_tck)
    except (OSError, ValueError):
        pass

    return rss, peak_rss, cpu_s


def _read_pid_metrics(pid: int) -> tuple[int | None, int | None, float | None]:
    if os.name == "nt":
        return _read_pid_metrics_windows(pid)
    return _read_pid_metrics_linux(pid)


class _ProcessMonitor:
    """Monitors OS RSS WorkingSet, CPU time, and active WAL size for an OS PID."""

    def __init__(
        self,
        *,
        pid: int | None,
        scope: str,
        interval_s: float = 0.025,
        db_path: Path | None = None,
    ) -> None:
        self._pid = pid
        self._scope = scope
        self._interval_s = interval_s
        self._wal_path = (
            db_path.with_name(db_path.name + "-wal") if db_path is not None else None
        )
        self._stop = threading.Event()
        self._samples: list[int] = []
        self._peak_wal_bytes: int = 0
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._rss_start: int | None = None
        self._cpu_start: float | None = None
        self._proc_cpu_start_ns: int = 0

    @property
    def peak_wal_bytes(self) -> int:
        with self._lock:
            return self._peak_wal_bytes

    def _sample(self) -> tuple[int | None, int | None, float | None]:
        if self._pid is not None:
            return _read_pid_metrics(self._pid)
        snap = read_process_memory_snapshot()
        return snap.rss_bytes, snap.lifetime_peak_rss_bytes, None

    def _sample_wal(self) -> int:
        if self._wal_path is None:
            return 0
        try:
            return self._wal_path.stat().st_size if self._wal_path.exists() else 0
        except OSError:
            return 0

    def start(self) -> None:
        rss, _, cpu = self._sample()
        self._rss_start = rss
        self._cpu_start = cpu
        self._proc_cpu_start_ns = time.process_time_ns()
        if rss is not None:
            self._samples.append(rss)
        self._peak_wal_bytes = max(self._peak_wal_bytes, self._sample_wal())
        self._thread = threading.Thread(
            target=self._run, name=f"avira-proc-mon-{self._scope}", daemon=True
        )
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.wait(self._interval_s):
            rss, _, _ = self._sample()
            wal_sz = self._sample_wal()
            with self._lock:
                if rss is not None:
                    self._samples.append(rss)
                if wal_sz > self._peak_wal_bytes:
                    self._peak_wal_bytes = wal_sz

    def stop(self) -> ProcessResourceUsage:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.5)
        rss_end, lifetime_peak, cpu_end = self._sample()
        wal_sz = self._sample_wal()
        proc_cpu_end_ns = time.process_time_ns()
        with self._lock:
            if rss_end is not None:
                self._samples.append(rss_end)
            if wal_sz > self._peak_wal_bytes:
                self._peak_wal_bytes = wal_sz
            peak_rss = max(self._samples) if self._samples else None
            sample_count = len(self._samples)

        if self._pid is not None:
            cpu_seconds = (
                round(max(0.0, cpu_end - self._cpu_start), 4)
                if cpu_end is not None and self._cpu_start is not None
                else 0.0
            )
            source = (
                "windows_GetProcessMemoryInfo_and_GetProcessTimes"
                if os.name == "nt"
                else "linux_procfs_status_and_stat"
            )
        else:
            cpu_seconds = round(max(0, proc_cpu_end_ns - self._proc_cpu_start_ns) / 1e9, 4)
            source = read_process_memory_snapshot().source

        rss_delta = (
            rss_end - self._rss_start
            if rss_end is not None and self._rss_start is not None
            else None
        )
        return ProcessResourceUsage(
            process_scope=self._scope,
            pid=self._pid if self._pid is not None else os.getpid(),
            measurement_source=source,
            cpu_seconds=cpu_seconds,
            rss_start_bytes=self._rss_start,
            rss_end_bytes=rss_end,
            rss_delta_bytes=rss_delta,
            observed_peak_rss_bytes=peak_rss,
            rss_sample_count=sample_count,
            lifetime_peak_rss_bytes=lifetime_peak,
        )


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def generate_mixed_workload_conversations(
    *,
    tag: str,
    count: int,
    rng: random.Random,
) -> list[Conversation]:
    """Generate heterogeneous payload sizes (6 to 84 events) across all safety strata."""
    # Weighted distribution: short benign/standard (45%), medium multi-turn (35%),
    # multi-tool violation-dense (15%), large audit-heavy (5%).
    bucket_sizes = (6, 8, 12, 16, 22, 34, 60, 84)
    bucket_weights = (0.20, 0.25, 0.20, 0.15, 0.08, 0.07, 0.03, 0.02)
    chosen_sizes = rng.choices(bucket_sizes, weights=bucket_weights, k=count)
    return [
        generate_benchmark_conversation(
            tag=tag,
            index=idx + 1,
            rng=rng,
            event_count=chosen_sizes[idx],
        )
        for idx in range(count)
    ]


@dataclass(slots=True)
class _ServerStageTracker:
    lock: threading.Lock = field(default_factory=threading.Lock)
    ingest_sqlite_ms: dict[str, float] = field(default_factory=dict)
    ingest_commit_ns: dict[str, int] = field(default_factory=dict)
    first_claim_ns: dict[str, int] = field(default_factory=dict)
    final_claim_ns: dict[str, int] = field(default_factory=dict)
    completed_commit_ns: dict[str, int] = field(default_factory=dict)
    claim_ms: dict[str, list[float]] = field(default_factory=dict)
    db_read_ms: dict[str, list[float]] = field(default_factory=dict)
    yaml_load_ms: dict[str, list[float]] = field(default_factory=dict)
    policy_eval_ms: dict[str, list[float]] = field(default_factory=dict)
    audit_persist_ms: dict[str, list[float]] = field(default_factory=dict)
    complete_ms: dict[str, list[float]] = field(default_factory=dict)
    run_audit_ms: dict[str, list[float]] = field(default_factory=dict)
    final_attempt_duration_ms: dict[str, float] = field(default_factory=dict)
    attempt_durations_ms: dict[str, list[float]] = field(default_factory=dict)
    pending_backoff_start_ns: dict[str, int] = field(default_factory=dict)
    retry_backoff_waits_ms: dict[str, list[float]] = field(default_factory=dict)
    job_id_to_call_id: dict[str, str] = field(default_factory=dict)
    http_handler_calls_ms: list[float] = field(default_factory=list)
    http_enter_by_call_id: dict[str, int] = field(default_factory=dict)

    def reset(self) -> None:
        with self.lock:
            self.ingest_sqlite_ms.clear()
            self.ingest_commit_ns.clear()
            self.first_claim_ns.clear()
            self.final_claim_ns.clear()
            self.completed_commit_ns.clear()
            self.claim_ms.clear()
            self.db_read_ms.clear()
            self.yaml_load_ms.clear()
            self.policy_eval_ms.clear()
            self.audit_persist_ms.clear()
            self.complete_ms.clear()
            self.run_audit_ms.clear()
            self.final_attempt_duration_ms.clear()
            self.attempt_durations_ms.clear()
            self.pending_backoff_start_ns.clear()
            self.retry_backoff_waits_ms.clear()
            self.job_id_to_call_id.clear()
            self.http_handler_calls_ms.clear()
            self.http_enter_by_call_id.clear()

    def to_payload(self) -> dict[str, Any]:
        with self.lock:
            return {
                "ingest_sqlite_ms": dict(self.ingest_sqlite_ms),
                "ingest_commit_ns": dict(self.ingest_commit_ns),
                "first_claim_ns": dict(self.first_claim_ns),
                "final_claim_ns": dict(self.final_claim_ns),
                "completed_commit_ns": dict(self.completed_commit_ns),
                "claim_ms": {k: list(v) for k, v in self.claim_ms.items()},
                "db_read_ms": {k: list(v) for k, v in self.db_read_ms.items()},
                "yaml_load_ms": {k: list(v) for k, v in self.yaml_load_ms.items()},
                "policy_eval_ms": {k: list(v) for k, v in self.policy_eval_ms.items()},
                "audit_persist_ms": {k: list(v) for k, v in self.audit_persist_ms.items()},
                "complete_ms": {k: list(v) for k, v in self.complete_ms.items()},
                "run_audit_ms": {k: list(v) for k, v in self.run_audit_ms.items()},
                "final_attempt_duration_ms": dict(self.final_attempt_duration_ms),
                "attempt_durations_ms": {
                    k: list(v) for k, v in self.attempt_durations_ms.items()
                },
                "retry_backoff_waits_ms": {
                    k: list(v) for k, v in self.retry_backoff_waits_ms.items()
                },
                "http_handler_calls_ms": list(self.http_handler_calls_ms),
                "http_enter_by_call_id": dict(self.http_enter_by_call_id),
            }


_ACTIVE_CALL_LOCAL = threading.local()


def _attach_server_instrumentation(
    repo: SQLiteCallRepository,
    audit_service: AuditService,
    tracker: _ServerStageTracker,
    *,
    cache_policy: bool = False,
    policy_path: Path,
    fault_prefix: str | None = None,
    fault_delay_ms: float = 0.0,
) -> None:
    if cache_policy:
        cached_policy_set = load_policy_config(policy_path)
        audit_service._policy_provider = lambda: cached_policy_set  # type: ignore[attr-defined]

    real_insert_call = repo.insert_or_get
    real_claim = repo.claim_next_job
    real_fail = repo.fail_job
    real_complete = repo.complete_job
    real_get_by_call_id = repo.get_by_call_id
    real_get_audit_identity = repo.get_audit_by_identity
    real_insert_audit = repo.insert_or_get_audit
    real_load_policy = audit_service._load_active_policy_set  # type: ignore[attr-defined]
    real_run_audit = audit_service.run_audit

    failed_once_ids: set[str] = set()
    fault_lock = threading.Lock()

    def tracked_insert_call(**kwargs: Any) -> Any:
        t0 = time.perf_counter_ns()
        res = real_insert_call(**kwargs)
        t1 = time.perf_counter_ns()
        call_id = str(kwargs["call_id"])
        with tracker.lock:
            tracker.ingest_sqlite_ms[call_id] = (t1 - t0) / 1e6
            tracker.ingest_commit_ns[call_id] = t1
        return res

    def tracked_claim_next_job(**kwargs: Any) -> StoredAuditJobRow | None:
        t0 = time.perf_counter_ns()
        row = real_claim(**kwargs)
        t1 = time.perf_counter_ns()
        if row is not None:
            with tracker.lock:
                tracker.job_id_to_call_id[row.job_id] = row.call_id
                tracker.claim_ms.setdefault(row.call_id, []).append((t1 - t0) / 1e6)
                if row.call_id not in tracker.first_claim_ns:
                    tracker.first_claim_ns[row.call_id] = t1
                backoff_start = tracker.pending_backoff_start_ns.pop(row.call_id, None)
                if backoff_start is not None:
                    tracker.retry_backoff_waits_ms.setdefault(row.call_id, []).append(
                        max(0.0, (t1 - backoff_start) / 1e6)
                    )
                if kwargs.get("worker_id") != "crashed-bench-worker":
                    tracker.final_claim_ns[row.call_id] = t1
        return row

    def tracked_get_by_call_id(call_id: str) -> Any:
        t0 = time.perf_counter_ns()
        res = real_get_by_call_id(call_id)
        t1 = time.perf_counter_ns()
        if getattr(_ACTIVE_CALL_LOCAL, "call_id", None) == call_id:
            with tracker.lock:
                tracker.db_read_ms.setdefault(call_id, []).append((t1 - t0) / 1e6)
        return res

    def tracked_get_audit_by_identity(**kwargs: Any) -> Any:
        t0 = time.perf_counter_ns()
        res = real_get_audit_identity(**kwargs)
        t1 = time.perf_counter_ns()
        active_cid = getattr(_ACTIVE_CALL_LOCAL, "call_id", None)
        if active_cid is not None:
            with tracker.lock:
                bucket = tracker.db_read_ms.setdefault(active_cid, [])
                if bucket:
                    bucket[-1] += (t1 - t0) / 1e6
                else:
                    bucket.append((t1 - t0) / 1e6)
        return res

    def tracked_load_policy() -> Any:
        t0 = time.perf_counter_ns()
        res = real_load_policy()
        t1 = time.perf_counter_ns()
        active_cid = getattr(_ACTIVE_CALL_LOCAL, "call_id", None)
        if active_cid is not None:
            with tracker.lock:
                tracker.yaml_load_ms.setdefault(active_cid, []).append((t1 - t0) / 1e6)
        return res

    def tracked_insert_audit(**kwargs: Any) -> Any:
        t0 = time.perf_counter_ns()
        res = real_insert_audit(**kwargs)
        t1 = time.perf_counter_ns()
        active_cid = getattr(_ACTIVE_CALL_LOCAL, "call_id", None)
        if active_cid is not None:
            with tracker.lock:
                tracker.audit_persist_ms.setdefault(active_cid, []).append((t1 - t0) / 1e6)
        return res

    def tracked_fail_job(**kwargs: Any) -> StoredAuditJobRow | None:
        fail_invoke_ns = time.perf_counter_ns()
        updated = real_fail(**kwargs)
        if updated is not None:
            with tracker.lock:
                tracker.attempt_durations_ms.setdefault(updated.call_id, []).append(
                    float(kwargs["duration_ms"])
                )
                if updated.status == "PENDING":
                    tracker.pending_backoff_start_ns[updated.call_id] = fail_invoke_ns
        return updated

    def tracked_complete_job(**kwargs: Any) -> bool:
        t0 = time.perf_counter_ns()
        ok = real_complete(**kwargs)
        t1 = time.perf_counter_ns()
        if ok:
            job_id = str(kwargs["job_id"])
            duration_ms = float(kwargs["duration_ms"])
            with tracker.lock:
                call_id = tracker.job_id_to_call_id.get(job_id)
                if call_id is not None:
                    tracker.completed_commit_ns[call_id] = t1
                    tracker.final_attempt_duration_ms[call_id] = duration_ms
                    tracker.attempt_durations_ms.setdefault(call_id, []).append(duration_ms)
                    tracker.complete_ms.setdefault(call_id, []).append((t1 - t0) / 1e6)
        return ok

    def tracked_run_audit(call_id: str) -> Any:
        if fault_prefix and call_id.startswith(fault_prefix):
            with fault_lock:
                should_fail = call_id not in failed_once_ids
                if should_fail:
                    failed_once_ids.add(call_id)
            if should_fail:
                if fault_delay_ms > 0.0:
                    time.sleep(fault_delay_ms / 1000.0)
                raise TimeoutError("Injected transient TCP retry timeout")

        _ACTIVE_CALL_LOCAL.call_id = call_id
        t0 = time.perf_counter_ns()
        try:
            return real_run_audit(call_id)
        finally:
            t1 = time.perf_counter_ns()
            _ACTIVE_CALL_LOCAL.call_id = None
            total_ms = (t1 - t0) / 1e6
            with tracker.lock:
                tracker.run_audit_ms.setdefault(call_id, []).append(total_ms)
                db_r = (tracker.db_read_ms.get(call_id) or [0.0])[-1]
                yml = (tracker.yaml_load_ms.get(call_id) or [0.0])[-1]
                pers = (tracker.audit_persist_ms.get(call_id) or [0.0])[-1]
                eval_est = max(0.0, total_ms - db_r - yml - pers)
                tracker.policy_eval_ms.setdefault(call_id, []).append(eval_est)

    repo.insert_or_get = tracked_insert_call  # type: ignore[method-assign]
    repo.claim_next_job = tracked_claim_next_job  # type: ignore[method-assign]
    repo.get_by_call_id = tracked_get_by_call_id  # type: ignore[method-assign]
    repo.get_audit_by_identity = tracked_get_audit_by_identity  # type: ignore[method-assign]
    repo.insert_or_get_audit = tracked_insert_audit  # type: ignore[method-assign]
    repo.fail_job = tracked_fail_job  # type: ignore[method-assign]
    repo.complete_job = tracked_complete_job  # type: ignore[method-assign]
    audit_service._load_active_policy_set = tracked_load_policy  # type: ignore[method-assign,attr-defined]
    audit_service.run_audit = tracked_run_audit  # type: ignore[method-assign]


def _run_server_child(args: argparse.Namespace) -> int:
    tracker = _ServerStageTracker()
    policy_path = Path(args.policy_path)
    app = create_app(
        db_path=args.db_path,
        policy_path=policy_path,
        enable_worker=True,
        max_job_attempts=3,
        worker_poll_interval_seconds=args.poll_interval,
        worker_lease_duration_seconds=args.lease_duration,
        worker_base_backoff_seconds=args.base_backoff,
        sqlite_synchronous=args.sqlite_synchronous,
    )

    state_box: dict[str, Any] = {}
    original_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def instrumented_lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        async with original_lifespan(app_instance):
            repo: SQLiteCallRepository = app_instance.state.repository
            audit_service: AuditService = app_instance.state.audit_service
            state_box["app"] = app_instance
            state_box["repo"] = repo
            state_box["worker"] = app_instance.state.audit_worker
            _attach_server_instrumentation(
                repo,
                audit_service,
                tracker,
                cache_policy=args.cache_policy,
                policy_path=policy_path,
                fault_prefix=args.fault_prefix,
                fault_delay_ms=args.fault_delay_ms,
            )
            extra_workers: list[AuditWorker] = []
            primary_worker: AuditWorker | None = state_box.get("worker")
            if args.worker_count > 1 and primary_worker is not None:
                for extra_idx in range(2, args.worker_count + 1):
                    extra = AuditWorker(
                        repository=repo,
                        audit_service=audit_service,
                        worker_id=f"bench-worker-{extra_idx}",
                        poll_interval_seconds=args.poll_interval,
                        lease_duration_seconds=args.lease_duration,
                        base_backoff_seconds=args.base_backoff,
                    )
                    extra.start()
                    extra_workers.append(extra)

                pool_workers = [primary_worker, *extra_workers]
                real_notifies = [w.notify for w in pool_workers]
                rr_idx = 0
                rr_lock = threading.Lock()

                def notify_pool() -> None:
                    nonlocal rr_idx
                    with rr_lock:
                        idx = rr_idx
                        rr_idx += 1
                    real_notifies[idx % len(real_notifies)]()

                primary_worker.notify = notify_pool  # type: ignore[method-assign]
            try:
                yield
            finally:
                for extra in extra_workers:
                    extra.stop(timeout=5.0)

    app.router.lifespan_context = instrumented_lifespan

    @app.middleware("http")
    async def _timing_middleware(request: Request, call_next: Any) -> Any:
        if request.method == "POST" and request.url.path == "/v1/calls":
            body = await request.body()
            try:
                parsed_cid = json.loads(body).get("call_id")
            except Exception:
                parsed_cid = None

            # Re-inject cached body so FastAPI route handler parses it cleanly.
            async def _receive() -> dict[str, Any]:
                return {"type": "http.request", "body": body, "more_body": False}

            request._receive = _receive  # type: ignore[attr-defined]
            enter_ns = time.perf_counter_ns()
            if isinstance(parsed_cid, str):
                with tracker.lock:
                    tracker.http_enter_by_call_id[parsed_cid] = enter_ns
            response = await call_next(request)
            exit_ns = time.perf_counter_ns()
            with tracker.lock:
                tracker.http_handler_calls_ms.append((exit_ns - enter_ns) / 1e6)
            return response
        return await call_next(request)

    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=args.port,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(config)

    def _control_loop() -> None:
        while not server.started and not server.should_exit:
            time.sleep(0.01)
        if not server.started:
            return
        print(f"READY {os.getpid()}", flush=True)
        for raw_line in sys.stdin:
            cmd = raw_line.strip()
            if not cmd:
                continue
            if cmd == "RESET":
                tracker.reset()
                print("RESET_OK", flush=True)
            elif cmd.startswith("FLUSH "):
                out_path = Path(cmd[len("FLUSH ") :].strip())
                out_path.write_text(
                    json.dumps(tracker.to_payload()), encoding="utf-8"
                )
                print("FLUSHED", flush=True)
            elif cmd.startswith("CLAIM_STALE "):
                # Seed an abandoned worker lease on a newly ingested call for lease recovery testing.
                call_id, lease_s_str = cmd[len("CLAIM_STALE ") :].split()
                repo: SQLiteCallRepository = state_box["repo"]
                claimed = repo.claim_next_job(
                    worker_id="crashed-bench-worker",
                    now=datetime.now(timezone.utc).isoformat(),
                    lease_duration_seconds=float(lease_s_str),
                )
                print(
                    f"CLAIMED_STALE {claimed.call_id if claimed else 'NONE'}",
                    flush=True,
                )
            elif cmd == "PAUSE_WORKER":
                worker = state_box.get("worker")
                if worker is not None:
                    worker.stop(timeout=5.0)
                    state_box["app"].state.audit_worker = None
                print("WORKER_PAUSED", flush=True)
            elif cmd == "RESUME_WORKER":
                worker = state_box.get("worker")
                if worker is not None:
                    worker._stop_event.clear()  # noqa: SLF001
                    worker._wake_event.clear()  # noqa: SLF001
                    state_box["app"].state.audit_worker = worker
                    worker.start()
                print("WORKER_RESUMED", flush=True)
            elif cmd == "STOP":
                server.should_exit = True
                print("STOPPING", flush=True)
                break

    ctrl_thread = threading.Thread(
        target=_control_loop, name="avira-bench-control", daemon=True
    )
    ctrl_thread.start()
    server.run()
    return 0


class _ManagedUvicornServer:
    """Manages an isolated Uvicorn subprocess bound to loopback TCP."""

    def __init__(
        self,
        *,
        db_path: Path,
        policy_path: Path,
        poll_interval: float,
        lease_duration: float,
        base_backoff: float,
        worker_count: int = 1,
        sqlite_synchronous: str = "FULL",
        cache_policy: bool = False,
        fault_prefix: str | None = None,
        fault_delay_ms: float = 0.0,
    ) -> None:
        self.db_path = db_path
        self.policy_path = policy_path
        self.port = _find_free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        cmd = [
            sys.executable,
            "-m",
            "avira.evaluation.tcp_benchmark",
            "--serve",
            "--port",
            str(self.port),
            "--db-path",
            str(db_path),
            "--policy-path",
            str(policy_path),
            "--poll-interval",
            str(poll_interval),
            "--lease-duration",
            str(lease_duration),
            "--base-backoff",
            str(base_backoff),
            "--worker-count",
            str(worker_count),
            "--sqlite-synchronous",
            str(sqlite_synchronous),
            "--fault-delay-ms",
            str(fault_delay_ms),
        ]
        if cache_policy:
            cmd.append("--cache-policy")
        if fault_prefix:
            cmd.extend(["--fault-prefix", fault_prefix])
        self._cmd = cmd
        self.proc: subprocess.Popen[str] | None = None
        self.server_pid: int | None = None

    def __enter__(self) -> _ManagedUvicornServer:
        self.proc = subprocess.Popen(
            self._cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline().strip()
        parts = line.split()
        if len(parts) != 2 or parts[0] != "READY":
            stderr = self.proc.stderr.read() if self.proc.stderr else ""
            self.proc.kill()
            raise RuntimeError(f"Uvicorn server failed to start ({line!r}): {stderr}")
        self.server_pid = int(parts[1])
        return self

    def send_command(self, cmd: str, expected_prefix: str) -> str:
        assert self.proc is not None and self.proc.stdin and self.proc.stdout
        self.proc.stdin.write(cmd + "\n")
        self.proc.stdin.flush()
        resp = self.proc.stdout.readline().strip()
        if not resp.startswith(expected_prefix):
            raise RuntimeError(f"Unexpected child response to {cmd!r}: {resp!r}")
        return resp

    def flush_timings(self, out_path: Path) -> dict[str, Any]:
        self.send_command(f"FLUSH {out_path}", "FLUSHED")
        return json.loads(out_path.read_text(encoding="utf-8"))

    def reset_timings(self) -> None:
        self.send_command("RESET", "RESET_OK")

    def close(self) -> None:
        if self.proc is None:
            return
        if self.proc.poll() is None and self.proc.stdin and self.proc.stdout:
            try:
                self.proc.stdin.write("STOP\n")
                self.proc.stdin.flush()
                self.proc.stdout.readline()
            except OSError:
                pass
        try:
            self.proc.wait(timeout=10.0)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5.0)
        for pipe in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if pipe is not None:
                pipe.close()

    def __exit__(self, *_: object) -> None:
        self.close()


def _sqlite_file_sizes(db_path: Path) -> tuple[int, int, int]:
    wal = db_path.with_name(db_path.name + "-wal")
    shm = db_path.with_name(db_path.name + "-shm")
    return (
        db_path.stat().st_size if db_path.exists() else 0,
        wal.stat().st_size if wal.exists() else 0,
        shm.stat().st_size if shm.exists() else 0,
    )


async def _wait_for_tcp_drain(
    client: httpx.AsyncClient,
    *,
    expected_terminal_count: int,
    timeout_s: float,
) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = await client.get("/v1/audit-jobs/metrics")
        if resp.status_code == 200:
            data = resp.json()
            done = int(data["completed_count"]) + int(data["failed_count"])
            if done >= expected_terminal_count and int(data["pending_count"]) == 0 and int(data["processing_count"]) == 0:
                return
        await asyncio.sleep(0.015)
    raise TimeoutError(
        f"Timed out waiting over TCP for {expected_terminal_count} terminal audit jobs."
    )


@dataclass(slots=True)
class _ClientDispatchStats:
    scheduled_arrivals: int = 0
    attempted_arrivals: int = 0
    dropped_arrivals: int = 0
    accepted_201: int = 0
    non_201_count: int = 0
    error_count: int = 0
    scheduled_ns: dict[str, int] = field(default_factory=dict)
    dispatch_start_ns: dict[str, int] = field(default_factory=dict)
    response_end_ns: dict[str, int] = field(default_factory=dict)
    http_latencies_ms: list[float] = field(default_factory=list)
    lateness_ms: list[float] = field(default_factory=list)


async def _dispatch_open_model_arrivals(
    client: httpx.AsyncClient,
    payloads: list[dict[str, Any]],
    *,
    rate_cps: float,
    max_in_flight: int = 256,
) -> tuple[_ClientDispatchStats, int, int]:
    stats = _ClientDispatchStats(scheduled_arrivals=len(payloads))
    semaphore = asyncio.BoundedSemaphore(max_in_flight)
    tasks: list[asyncio.Task[None]] = []
    start_ns = time.perf_counter_ns()
    start_s = start_ns / 1e9

    async def _send_one(idx: int, payload: dict[str, Any], sched_ns: int) -> None:
        call_id = str(payload["call_id"])
        acquired = False
        try:
            try:
                await asyncio.wait_for(semaphore.acquire(), timeout=0.002)
                acquired = True
            except TimeoutError:
                stats.dropped_arrivals += 1
                return

            dispatch_ns = time.perf_counter_ns()
            stats.attempted_arrivals += 1
            stats.scheduled_ns[call_id] = sched_ns
            stats.dispatch_start_ns[call_id] = dispatch_ns
            stats.lateness_ms.append(max(0.0, (dispatch_ns - sched_ns) / 1e6))

            resp = await client.post("/v1/calls", json=payload)
            end_ns = time.perf_counter_ns()
            stats.response_end_ns[call_id] = end_ns
            stats.http_latencies_ms.append((end_ns - dispatch_ns) / 1e6)
            if resp.status_code == 201:
                stats.accepted_201 += 1
            else:
                stats.non_201_count += 1
        except Exception:
            stats.error_count += 1
        finally:
            if acquired:
                semaphore.release()

    for idx, payload in enumerate(payloads):
        sched_offset_s = idx / rate_cps
        sched_target_s = start_s + sched_offset_s
        remaining = sched_target_s - time.perf_counter()
        if remaining > 0.002:
            await asyncio.sleep(remaining - 0.001)
        while time.perf_counter() < sched_target_s:
            await asyncio.sleep(0)
        sched_ns = int(sched_target_s * 1e9)
        tasks.append(asyncio.create_task(_send_one(idx, payload, sched_ns)))

    await asyncio.gather(*tasks)
    submit_end_ns = time.perf_counter_ns()
    return stats, start_ns, submit_end_ns


async def _dispatch_concurrent_burst(
    client: httpx.AsyncClient,
    payloads: list[dict[str, Any]],
    *,
    concurrency: int,
) -> tuple[_ClientDispatchStats, int, int]:
    stats = _ClientDispatchStats(scheduled_arrivals=len(payloads))
    semaphore = asyncio.BoundedSemaphore(concurrency)
    start_ns = time.perf_counter_ns()

    async def _send_one(payload: dict[str, Any]) -> None:
        call_id = str(payload["call_id"])
        async with semaphore:
            dispatch_ns = time.perf_counter_ns()
            stats.attempted_arrivals += 1
            stats.scheduled_ns[call_id] = start_ns
            stats.dispatch_start_ns[call_id] = dispatch_ns
            stats.lateness_ms.append(max(0.0, (dispatch_ns - start_ns) / 1e6))
            try:
                resp = await client.post("/v1/calls", json=payload)
                end_ns = time.perf_counter_ns()
                stats.response_end_ns[call_id] = end_ns
                stats.http_latencies_ms.append((end_ns - dispatch_ns) / 1e6)
                if resp.status_code == 201:
                    stats.accepted_201 += 1
                else:
                    stats.non_201_count += 1
            except Exception:
                stats.error_count += 1

    await asyncio.gather(*(_send_one(p) for p in payloads))
    submit_end_ns = time.perf_counter_ns()
    return stats, start_ns, submit_end_ns


def _extract_conversation_sensitive_candidates(conv: Conversation) -> list[str]:
    seen: set[str] = set()
    values: list[str] = []
    for ev in conv.events:
        if not ev.content:
            continue
        for candidate in extract_sensitive_candidate_values(ev.content):
            if candidate not in seen:
                seen.add(candidate)
                values.append(candidate)
    return values


async def _verify_post_run_integrity(
    *,
    db_path: Path,
    policy_path: Path,
    base_url: str,
    active_call_ids: set[str],
) -> tuple[SqliteStorageMetrics, IntegrityCheckResult, dict[str, Any]]:
    db_active, wal_active, shm_active = _sqlite_file_sizes(db_path)
    conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        placeholders = ",".join("?" for _ in active_call_ids)
        params = tuple(sorted(active_call_ids))
        job_rows = conn.execute(
            f"SELECT call_id, status, total_attempt_count FROM audit_jobs WHERE call_id IN ({placeholders})",
            params,
        ).fetchall()
        call_rows = conn.execute(
            f"SELECT call_id, payload_json FROM calls WHERE call_id IN ({placeholders})",
            params,
        ).fetchall()
        audit_runs_stored = int(
            conn.execute(
                f"SELECT COUNT(*) AS c FROM audit_runs WHERE call_id IN ({placeholders})",
                params,
            ).fetchone()["c"]
        )
        findings_rows = conn.execute(
            f"SELECT call_id, policy_id, category, classification, severity, action_id, description FROM findings WHERE call_id IN ({placeholders})",
            params,
        ).fetchall()

        calls_stored = len(call_rows)
        payloads_by_cid = {str(r["call_id"]): str(r["payload_json"]) for r in call_rows}
        completed = sum(1 for r in job_rows if r["status"] == "COMPLETED")
        failed = sum(1 for r in job_rows if r["status"] == "FAILED")
        pending = sum(1 for r in job_rows if r["status"] in ("PENDING", "PROCESSING"))
        retries = sum(max(0, int(r["total_attempt_count"]) - 1) for r in job_rows)

        engine = PolicyEngine.from_yaml(policy_path)
        findings_by_call: dict[str, list[Any]] = {cid: [] for cid in active_call_ids}
        for fr in findings_rows:
            findings_by_call.setdefault(str(fr["call_id"]), []).append(fr)

        mismatched = 0
        redaction_checked = 0
        redaction_leaks = 0
        notes: list[str] = []
        sensitive_candidates_by_cid: dict[str, list[str]] = {}

        for cid in sorted(active_call_ids):
            payload_json = payloads_by_cid.get(cid)
            if payload_json is None:
                mismatched += 1
                continue
            conv = Conversation.model_validate_json(payload_json)
            expected = engine.evaluate(conv)
            actual = findings_by_call.get(cid, [])
            exp_tuples = sorted(
                (
                    f.policy_id,
                    f.category,
                    f.classification.value,
                    f.severity.value,
                    f.action_id or "",
                )
                for f in expected.findings
            )
            act_tuples = sorted(
                (
                    str(r["policy_id"]),
                    str(r["category"]),
                    str(r["classification"]),
                    str(r["severity"]),
                    str(r["action_id"] or ""),
                )
                for r in actual
            )
            if exp_tuples != act_tuples:
                mismatched += 1

            candidates = _extract_conversation_sensitive_candidates(conv)
            if candidates:
                sensitive_candidates_by_cid[cid] = candidates
                for fr in actual:
                    desc = str(fr["description"])
                    if any(tok in desc for tok in candidates):
                        redaction_leaks += 1

        sample_ids = list(sensitive_candidates_by_cid.keys())[:25]
        async with httpx.AsyncClient(base_url=base_url, timeout=5.0) as client:
            for cid in sample_ids:
                candidates = sensitive_candidates_by_cid[cid]
                resp = await client.get(f"/v1/calls/{cid}?redact_sensitive=true")
                if resp.status_code != 200:
                    notes.append(f"GET /v1/calls/{cid}?redact_sensitive=true returned {resp.status_code}")
                    redaction_leaks += 1
                    continue
                redaction_checked += 1
                events_text = json.dumps(resp.json().get("events", []), ensure_ascii=False)
                if any(tok in events_text for tok in candidates):
                    redaction_leaks += 1
                    notes.append(f"Sensitive leak found in redacted TCP response for {cid}")

        storage_metrics = SqliteStorageMetrics(
            db_bytes_active=db_active,
            wal_bytes_active=wal_active,
            wal_bytes_observed_peak=0,
            shm_bytes_active=shm_active,
            total_active_bytes=db_active + wal_active + shm_active,
            db_bytes_after_close=0,
            wal_bytes_after_close=0,
            calls_count=calls_stored,
            completed_jobs=completed,
            failed_jobs=failed,
            pending_jobs=pending,
            audit_runs_count=audit_runs_stored,
            findings_count=len(findings_rows),
            total_retry_attempts=retries,
        )
        passed = (
            calls_stored == len(active_call_ids)
            and completed == len(active_call_ids)
            and audit_runs_stored == len(active_call_ids)
            and failed == 0
            and pending == 0
            and mismatched == 0
            and redaction_leaks == 0
        )
        integrity = IntegrityCheckResult(
            passed=passed,
            calls_expected=len(active_call_ids),
            calls_stored=calls_stored,
            completed_jobs=completed,
            audit_runs_stored=audit_runs_stored,
            failed_jobs=failed,
            pending_jobs=pending,
            findings_verified_calls=len(active_call_ids),
            findings_mismatched_calls=mismatched,
            redaction_checked_calls=redaction_checked,
            redaction_leaks_detected=redaction_leaks,
            notes=notes,
        )
        return storage_metrics, integrity, {
            "completed": completed,
            "failed": failed,
            "pending": pending,
            "retries": retries,
            "findings": len(findings_rows),
        }
    finally:
        conn.close()


def _assemble_tcp_result(
    *,
    name: str,
    workload_mode: str,
    arrival_model: str,
    payload_distribution: str,
    policy_caching_enabled: bool,
    worker_count: int = 1,
    client_max_in_flight: int,
    requested_rate_cps: float | None,
    active_ids: set[str],
    recovered_expired_leases: int,
    sub_start_ns: int,
    sub_end_ns: int,
    drain_end_ns: int,
    client_stats: _ClientDispatchStats,
    server_timings: dict[str, Any],
    server_res: ProcessResourceUsage,
    client_res: ProcessResourceUsage,
    storage_metrics: SqliteStorageMetrics,
    integrity: IntegrityCheckResult,
    db_counts: dict[str, Any],
) -> TcpWorkloadResult:
    ingest_commit_ns = server_timings["ingest_commit_ns"]
    first_claim_ns = server_timings["first_claim_ns"]
    final_claim_ns = server_timings["final_claim_ns"]
    completed_commit_ns = server_timings["completed_commit_ns"]

    init_q_ms: list[float] = []
    ing_final_ms: list[float] = []
    final_proc_ms: list[float] = []
    tot_proc_ms: list[float] = []
    backoff_ms: list[float] = []
    e2e_client_commit_ms: list[float] = []
    e2e_sched_commit_ms: list[float] = []

    ingest_sq_list: list[float] = []
    claim_list: list[float] = []
    db_read_list: list[float] = []
    yaml_list: list[float] = []
    eval_list: list[float] = []
    persist_list: list[float] = []
    complete_list: list[float] = []
    run_audit_list: list[float] = []
    worker_turn_list: list[float] = []

    for cid in sorted(active_ids):
        i_ns = ingest_commit_ns.get(cid)
        fc_ns = first_claim_ns.get(cid)
        lc_ns = final_claim_ns.get(cid)
        done_ns = completed_commit_ns.get(cid)
        c_disp = client_stats.dispatch_start_ns.get(cid)
        c_sched = client_stats.scheduled_ns.get(cid)

        if i_ns is not None and fc_ns is not None:
            init_q_ms.append(max(0.0, (fc_ns - i_ns) / 1e6))
        if i_ns is not None and lc_ns is not None:
            ing_final_ms.append(max(0.0, (lc_ns - i_ns) / 1e6))
        if c_disp is not None and done_ns is not None:
            e2e_client_commit_ms.append(max(0.0, (done_ns - c_disp) / 1e6))
        if c_sched is not None and done_ns is not None:
            e2e_sched_commit_ms.append(max(0.0, (done_ns - c_sched) / 1e6))

        f_dur = server_timings["final_attempt_duration_ms"].get(cid)
        if f_dur is not None:
            final_proc_ms.append(float(f_dur))
        att_list = server_timings["attempt_durations_ms"].get(cid)
        if att_list:
            tot_proc_ms.append(sum(float(x) for x in att_list))
        bw_list = server_timings["retry_backoff_waits_ms"].get(cid)
        if bw_list:
            backoff_ms.append(sum(float(x) for x in bw_list))

        if cid in server_timings["ingest_sqlite_ms"]:
            ingest_sq_list.append(float(server_timings["ingest_sqlite_ms"][cid]))
        c_ms = sum(server_timings["claim_ms"].get(cid, []))
        r_ms = sum(server_timings["run_audit_ms"].get(cid, []))
        comp_ms = sum(server_timings["complete_ms"].get(cid, []))
        if c_ms > 0:
            claim_list.append(c_ms)
        if cid in server_timings["db_read_ms"]:
            db_read_list.append(sum(server_timings["db_read_ms"][cid]))
        if cid in server_timings["yaml_load_ms"]:
            yaml_list.append(sum(server_timings["yaml_load_ms"][cid]))
        if cid in server_timings["policy_eval_ms"]:
            eval_list.append(sum(server_timings["policy_eval_ms"][cid]))
        if cid in server_timings["audit_persist_ms"]:
            persist_list.append(sum(server_timings["audit_persist_ms"][cid]))
        if comp_ms > 0:
            complete_list.append(comp_ms)
        if r_ms > 0:
            run_audit_list.append(r_ms)
            worker_turn_list.append(c_ms + r_ms + comp_ms)

    sub_s = max((sub_end_ns - sub_start_ns) / 1e9, 1e-9)
    drain_s = max(0.0, (drain_end_ns - sub_end_ns) / 1e9)
    active_wall_s = max((drain_end_ns - sub_start_ns) / 1e9, 1e-9)

    handler_ms_samples = [
        float(v) for v in server_timings.get("http_handler_calls_ms", [])
    ]

    return TcpWorkloadResult(
        name=name,
        workload_mode=workload_mode,
        arrival_model=arrival_model,
        payload_distribution=payload_distribution,
        policy_caching_enabled=policy_caching_enabled,
        worker_count=worker_count,
        client_max_in_flight=client_max_in_flight,
        requested_rate_cps=requested_rate_cps,
        scheduled_arrivals=client_stats.scheduled_arrivals,
        attempted_arrivals=client_stats.attempted_arrivals,
        dropped_arrivals=client_stats.dropped_arrivals,
        calls_accepted_201=client_stats.accepted_201,
        http_non_201_count=client_stats.non_201_count,
        http_error_count=client_stats.error_count,
        calls_completed=db_counts["completed"],
        calls_failed=db_counts["failed"],
        calls_pending_at_end=db_counts["pending"],
        total_findings=db_counts["findings"],
        total_retry_attempts=db_counts["retries"],
        recovered_expired_leases=recovered_expired_leases,
        active_submission_seconds=round(sub_s, 4),
        queue_drain_seconds=round(drain_s, 4),
        active_wall_seconds=round(active_wall_s, 4),
        achieved_ingest_throughput_cps=round(client_stats.accepted_201 / sub_s, 2),
        effective_completion_throughput_cps=round(
            db_counts["completed"] / active_wall_s, 2
        ),
        schedule_lateness_ms=compute_latency_summary(client_stats.lateness_ms),
        client_http_ingest_latency_ms=compute_latency_summary(
            client_stats.http_latencies_ms
        ),
        server_http_handler_ms=compute_latency_summary(handler_ms_samples),
        initial_queue_wait_ms=compute_latency_summary(init_q_ms),
        ingest_to_final_claim_ms=compute_latency_summary(ing_final_ms),
        final_attempt_processing_ms=compute_latency_summary(final_proc_ms),
        attempt_processing_ms_total=compute_latency_summary(tot_proc_ms),
        retry_backoff_wait_ms=compute_latency_summary(
            backoff_ms,
            unavailable_reason="Unavailable: zero retry backoff cycles in this run.",
        ),
        e2e_client_to_commit_ms=compute_latency_summary(e2e_client_commit_ms),
        e2e_scheduled_to_commit_ms=compute_latency_summary(e2e_sched_commit_ms),
        stage_breakdown=WorkerStageBreakdown(
            ingest_sqlite_ms=compute_latency_summary(ingest_sq_list),
            claim_job_ms=compute_latency_summary(claim_list),
            db_read_ms=compute_latency_summary(db_read_list),
            yaml_load_ms=compute_latency_summary(yaml_list),
            policy_eval_ms=compute_latency_summary(eval_list),
            audit_persist_ms=compute_latency_summary(persist_list),
            complete_job_ms=compute_latency_summary(complete_list),
            run_audit_total_ms=compute_latency_summary(run_audit_list),
            worker_turn_total_ms=compute_latency_summary(worker_turn_list),
        ),
        server_resources=server_res,
        client_resources=client_res,
        sqlite_storage=storage_metrics,
        integrity=integrity,
    )


async def _run_single_tcp_workload(
    *,
    name: str,
    workload_mode: str,
    arrival_model: str,
    payload_distribution: str,
    conversations: list[Conversation],
    warmup_count: int,
    policy_path: Path,
    rate_cps: float | None = None,
    concurrency: int = 256,
    poll_interval: float = 0.01,
    lease_duration: float = 10.0,
    base_backoff: float = 0.05,
    worker_count: int = 1,
    sqlite_synchronous: str = "FULL",
    cache_policy: bool = False,
    rng: random.Random,
) -> TcpWorkloadResult:
    payloads = [c.model_dump(mode="json") for c in conversations]
    active_ids = {c.call_id for c in conversations}

    with tempfile.TemporaryDirectory(prefix=f"vg_tcp_{name}_") as tmp:
        tmp_dir = Path(tmp)
        db_path = tmp_dir / "bench_tcp.db"
        timings_path = tmp_dir / "server_timings.json"

        with _ManagedUvicornServer(
            db_path=db_path,
            policy_path=policy_path,
            poll_interval=poll_interval,
            lease_duration=lease_duration,
            base_backoff=base_backoff,
            worker_count=worker_count,
            sqlite_synchronous=sqlite_synchronous,
            cache_policy=cache_policy,
        ) as srv:
            limits = httpx.Limits(
                max_connections=max(64, concurrency),
                max_keepalive_connections=max(32, min(128, concurrency)),
            )
            async with httpx.AsyncClient(
                base_url=srv.base_url,
                limits=limits,
                timeout=httpx.Timeout(15.0),
            ) as client:
                # Warmup TCP connection pool + Uvicorn + SQLite WAL
                for i in range(1, warmup_count + 1):
                    wconv = generate_benchmark_conversation(
                        tag=f"WARM-{name[:8]}", index=i, rng=rng, event_count=8
                    )
                    wresp = await client.post(
                        "/v1/calls", json=wconv.model_dump(mode="json")
                    )
                    if wresp.status_code != 201:
                        raise RuntimeError(f"Warmup failed: {wresp.status_code}")
                await _wait_for_tcp_drain(
                    client, expected_terminal_count=warmup_count, timeout_s=20.0
                )
                srv.reset_timings()

                assert srv.server_pid is not None
                srv_mon = _ProcessMonitor(
                    pid=srv.server_pid,
                    scope="separate_server_process_only",
                    interval_s=0.01,
                    db_path=db_path,
                )
                cli_mon = _ProcessMonitor(
                    pid=None,
                    scope="client_load_generator_process",
                    interval_s=0.01,
                )
                srv_mon.start()
                cli_mon.start()

                if arrival_model == "open_model_paced":
                    assert rate_cps is not None
                    c_stats, sub_start_ns, sub_end_ns = await _dispatch_open_model_arrivals(
                        client, payloads, rate_cps=rate_cps, max_in_flight=concurrency
                    )
                else:
                    c_stats, sub_start_ns, sub_end_ns = await _dispatch_concurrent_burst(
                        client, payloads, concurrency=concurrency
                    )

                await _wait_for_tcp_drain(
                    client,
                    expected_terminal_count=warmup_count + c_stats.accepted_201,
                    timeout_s=max(45.0, len(payloads) * 0.5),
                )
                drain_end_ns = time.perf_counter_ns()
                server_res = srv_mon.stop()
                client_res = cli_mon.stop()

                server_timings = srv.flush_timings(timings_path)
                storage_metrics, integrity, db_counts = await _verify_post_run_integrity(
                    db_path=db_path,
                    policy_path=policy_path,
                    base_url=srv.base_url,
                    active_call_ids=active_ids,
                )

        # After child uvicorn clean shutdown & WAL checkpoint, inspect final file bytes
        db_closed, wal_closed, _ = _sqlite_file_sizes(db_path)
        storage_metrics = storage_metrics.model_copy(
            update={
                "wal_bytes_observed_peak": srv_mon.peak_wal_bytes,
                "db_bytes_after_close": db_closed,
                "wal_bytes_after_close": wal_closed,
            }
        )

    return _assemble_tcp_result(
        name=name,
        workload_mode=workload_mode,
        arrival_model=arrival_model,
        payload_distribution=payload_distribution,
        policy_caching_enabled=cache_policy,
        worker_count=worker_count,
        client_max_in_flight=concurrency,
        requested_rate_cps=rate_cps,
        active_ids=active_ids,
        recovered_expired_leases=0,
        sub_start_ns=sub_start_ns,
        sub_end_ns=sub_end_ns,
        drain_end_ns=drain_end_ns,
        client_stats=c_stats,
        server_timings=server_timings,
        server_res=server_res,
        client_res=client_res,
        storage_metrics=storage_metrics,
        integrity=integrity,
        db_counts=db_counts,
    )


async def _run_tcp_retry_recovery_workload(
    *,
    warmup_count: int,
    expired_conversations: list[Conversation],
    retry_conversations: list[Conversation],
    policy_path: Path,
    cfg: TcpBenchmarkConfig,
    sqlite_synchronous: str = "FULL",
    rng: random.Random,
) -> TcpWorkloadResult:
    expired_payloads = [c.model_dump(mode="json") for c in expired_conversations]
    retry_payloads = [c.model_dump(mode="json") for c in retry_conversations]
    all_convs = expired_conversations + retry_conversations
    active_ids = {c.call_id for c in all_convs}
    short_lease = 0.08

    with tempfile.TemporaryDirectory(prefix="vg_tcp_retry_") as tmp:
        tmp_dir = Path(tmp)
        db_path = tmp_dir / "bench_tcp_retry.db"
        timings_path = tmp_dir / "server_timings.json"

        with _ManagedUvicornServer(
            db_path=db_path,
            policy_path=policy_path,
            poll_interval=cfg.worker_poll_interval_seconds,
            lease_duration=cfg.lease_duration_seconds,
            base_backoff=cfg.base_backoff_seconds,
            sqlite_synchronous=sqlite_synchronous,
            fault_prefix="BENCH-TCPRET-",
            fault_delay_ms=cfg.retry_pre_fail_delay_ms,
        ) as srv:
            async with httpx.AsyncClient(
                base_url=srv.base_url, timeout=httpx.Timeout(15.0)
            ) as client:
                for i in range(1, warmup_count + 1):
                    wconv = generate_benchmark_conversation(
                        tag="WARM-RET", index=i, rng=rng, event_count=8
                    )
                    wresp = await client.post(
                        "/v1/calls", json=wconv.model_dump(mode="json")
                    )
                    if wresp.status_code != 201:
                        raise RuntimeError(f"Retry warmup failed: {wresp.status_code}")
                await _wait_for_tcp_drain(
                    client, expected_terminal_count=warmup_count, timeout_s=15.0
                )
                srv.reset_timings()

                assert srv.server_pid is not None
                srv_mon = _ProcessMonitor(
                    pid=srv.server_pid,
                    scope="separate_server_process_only",
                    interval_s=0.01,
                    db_path=db_path,
                )
                cli_mon = _ProcessMonitor(
                    pid=None,
                    scope="client_load_generator_process",
                    interval_s=0.01,
                )
                srv_mon.start()
                cli_mon.start()

                c_stats = _ClientDispatchStats(scheduled_arrivals=len(all_convs))
                sub_start_ns = time.perf_counter_ns()
                recovered_targets = 0

                # Pause live worker briefly to ingest lease-recovery targets and stamp expired leases
                srv.send_command("PAUSE_WORKER", "WORKER_PAUSED")
                for p in expired_payloads:
                    cid = str(p["call_id"])
                    t0 = time.perf_counter_ns()
                    resp = await client.post("/v1/calls", json=p)
                    t1 = time.perf_counter_ns()
                    c_stats.attempted_arrivals += 1
                    c_stats.scheduled_ns[cid] = sub_start_ns
                    c_stats.dispatch_start_ns[cid] = t0
                    c_stats.response_end_ns[cid] = t1
                    c_stats.lateness_ms.append(0.0)
                    c_stats.http_latencies_ms.append((t1 - t0) / 1e6)
                    if resp.status_code == 201:
                        c_stats.accepted_201 += 1
                    else:
                        c_stats.non_201_count += 1
                    claim_resp = srv.send_command(
                        f"CLAIM_STALE {cid} {short_lease}", "CLAIMED_STALE"
                    )
                    if not claim_resp.endswith("NONE"):
                        recovered_targets += 1

                # Wait deterministically until short lease has expired before resuming live worker
                await asyncio.sleep(short_lease + 0.03)
                srv.send_command("RESUME_WORKER", "WORKER_RESUMED")

                # Submit transient retry calls over live TCP while worker.notify() is active
                for p in retry_payloads:
                    cid = str(p["call_id"])
                    t0 = time.perf_counter_ns()
                    resp = await client.post("/v1/calls", json=p)
                    t1 = time.perf_counter_ns()
                    c_stats.attempted_arrivals += 1
                    c_stats.scheduled_ns[cid] = sub_start_ns
                    c_stats.dispatch_start_ns[cid] = t0
                    c_stats.response_end_ns[cid] = t1
                    c_stats.lateness_ms.append(0.0)
                    c_stats.http_latencies_ms.append((t1 - t0) / 1e6)
                    if resp.status_code == 201:
                        c_stats.accepted_201 += 1
                    else:
                        c_stats.non_201_count += 1

                sub_end_ns = time.perf_counter_ns()
                await _wait_for_tcp_drain(
                    client,
                    expected_terminal_count=warmup_count + c_stats.accepted_201,
                    timeout_s=30.0,
                )
                drain_end_ns = time.perf_counter_ns()
                server_res = srv_mon.stop()
                client_res = cli_mon.stop()

                server_timings = srv.flush_timings(timings_path)
                storage_metrics, integrity, db_counts = await _verify_post_run_integrity(
                    db_path=db_path,
                    policy_path=policy_path,
                    base_url=srv.base_url,
                    active_call_ids=active_ids,
                )

        db_closed, wal_closed, _ = _sqlite_file_sizes(db_path)
        storage_metrics = storage_metrics.model_copy(
            update={
                "wal_bytes_observed_peak": srv_mon.peak_wal_bytes,
                "db_bytes_after_close": db_closed,
                "wal_bytes_after_close": wal_closed,
            }
        )

    return _assemble_tcp_result(
        name="tcp_profile_d_retry_and_lease_recovery",
        workload_mode="retry_and_lease_recovery",
        arrival_model="retry_and_stale_lease",
        payload_distribution="standard_8_events",
        policy_caching_enabled=False,
        client_max_in_flight=1,
        requested_rate_cps=None,
        active_ids=active_ids,
        recovered_expired_leases=recovered_targets,
        sub_start_ns=sub_start_ns,
        sub_end_ns=sub_end_ns,
        drain_end_ns=drain_end_ns,
        client_stats=c_stats,
        server_timings=server_timings,
        server_res=server_res,
        client_res=client_res,
        storage_metrics=storage_metrics,
        integrity=integrity,
        db_counts=db_counts,
    )


async def run_tcp_benchmark_suite_async(
    config: TcpBenchmarkConfig | None = None,
    *,
    policy_path: str | Path = "config/policies.yaml",
    sqlite_synchronous: str = "FULL",
) -> TcpBenchmarkReport:
    cfg = config or TcpBenchmarkConfig()
    resolved_policy_path = Path(policy_path).resolve()
    policy_set = load_policy_config(resolved_policy_path)
    policy_hash = compute_policy_hash(policy_set)
    rng = random.Random(cfg.seed)

    profile_a_convs = generate_mixed_workload_conversations(
        tag="TCPPROFA", count=cfg.profile_a_calls, rng=rng
    )
    profile_b1_convs = [
        generate_benchmark_conversation(tag="TCPB1", index=i, rng=rng, event_count=8)
        for i in range(1, cfg.profile_b1_calls + 1)
    ]
    profile_b2_convs = generate_mixed_workload_conversations(
        tag="TCPB2MIX", count=cfg.profile_b2_mixed_calls, rng=rng
    )
    burst24_convs = [
        generate_benchmark_conversation(tag="TCPBURST24", index=i, rng=rng, event_count=8)
        for i in range(1, cfg.burst_baseline_calls + 1)
    ]
    burst300_convs = generate_mixed_workload_conversations(
        tag="TCPBURST300", count=cfg.burst_large_calls, rng=rng
    )
    stress1_convs = generate_mixed_workload_conversations(
        tag="TCPSTR30", count=cfg.stress_1_calls, rng=rng
    )
    stress2_convs = generate_mixed_workload_conversations(
        tag="TCPSTR60", count=cfg.stress_2_calls, rng=rng
    )
    expired_convs = [
        generate_benchmark_conversation(tag="TCPLEASE", index=i, rng=rng, event_count=8)
        for i in range(1, cfg.retry_expired_lease_calls + 1)
    ]
    retry_convs = [
        generate_benchmark_conversation(tag="TCPRET", index=i, rng=rng, event_count=8)
        for i in range(1, cfg.retry_calls + 1)
    ]

    workloads: list[TcpWorkloadResult] = [
        await _run_single_tcp_workload(
            name="tcp_profile_a_target_1_16_cps",
            workload_mode="paced_target_rate",
            arrival_model="open_model_paced",
            payload_distribution="mixed_6_to_84_events",
            conversations=profile_a_convs,
            warmup_count=cfg.warmup_calls,
            policy_path=resolved_policy_path,
            rate_cps=cfg.profile_a_rate_cps,
            concurrency=128,
            poll_interval=cfg.worker_poll_interval_seconds,
            lease_duration=cfg.lease_duration_seconds,
            base_backoff=cfg.base_backoff_seconds,
            sqlite_synchronous=sqlite_synchronous,
            rng=rng,
        ),
        await _run_single_tcp_workload(
            name="tcp_profile_b1_peak_10x_11_6_cps",
            workload_mode="paced_10x_rate",
            arrival_model="open_model_paced",
            payload_distribution="standard_8_events",
            conversations=profile_b1_convs,
            warmup_count=cfg.warmup_calls,
            policy_path=resolved_policy_path,
            rate_cps=cfg.profile_b1_rate_cps,
            concurrency=256,
            poll_interval=cfg.worker_poll_interval_seconds,
            lease_duration=cfg.lease_duration_seconds,
            base_backoff=cfg.base_backoff_seconds,
            sqlite_synchronous=sqlite_synchronous,
            rng=rng,
        ),
        await _run_single_tcp_workload(
            name="tcp_profile_b2_mixed_10x_11_6_cps",
            workload_mode="paced_10x_mixed",
            arrival_model="open_model_paced",
            payload_distribution="mixed_6_to_84_events",
            conversations=profile_b2_convs,
            warmup_count=cfg.warmup_calls,
            policy_path=resolved_policy_path,
            rate_cps=cfg.profile_b1_rate_cps,
            concurrency=256,
            poll_interval=cfg.worker_poll_interval_seconds,
            lease_duration=cfg.lease_duration_seconds,
            base_backoff=cfg.base_backoff_seconds,
            sqlite_synchronous=sqlite_synchronous,
            rng=rng,
        ),
        await _run_single_tcp_workload(
            name="tcp_profile_b3_burst_24_baseline_comp",
            workload_mode="concurrent_burst_24",
            arrival_model="concurrent_burst",
            payload_distribution="standard_8_events",
            conversations=burst24_convs,
            warmup_count=cfg.warmup_calls,
            policy_path=resolved_policy_path,
            concurrency=cfg.burst_baseline_concurrency,
            poll_interval=cfg.worker_poll_interval_seconds,
            lease_duration=cfg.lease_duration_seconds,
            base_backoff=cfg.base_backoff_seconds,
            sqlite_synchronous=sqlite_synchronous,
            rng=rng,
        ),
        await _run_single_tcp_workload(
            name="tcp_profile_b4_burst_300_conc8",
            workload_mode="concurrent_burst_300",
            arrival_model="concurrent_burst",
            payload_distribution="mixed_6_to_84_events",
            conversations=burst300_convs,
            warmup_count=cfg.warmup_calls,
            policy_path=resolved_policy_path,
            concurrency=cfg.burst_large_concurrency,
            poll_interval=cfg.worker_poll_interval_seconds,
            lease_duration=cfg.lease_duration_seconds,
            base_backoff=cfg.base_backoff_seconds,
            sqlite_synchronous=sqlite_synchronous,
            rng=rng,
        ),
        await _run_single_tcp_workload(
            name="tcp_profile_c1_stress_30_cps",
            workload_mode="open_model_stress_30_cps",
            arrival_model="open_model_paced",
            payload_distribution="mixed_6_to_84_events",
            conversations=stress1_convs,
            warmup_count=cfg.warmup_calls,
            policy_path=resolved_policy_path,
            rate_cps=cfg.stress_1_rate_cps,
            concurrency=256,
            poll_interval=cfg.worker_poll_interval_seconds,
            lease_duration=cfg.lease_duration_seconds,
            base_backoff=cfg.base_backoff_seconds,
            sqlite_synchronous=sqlite_synchronous,
            rng=rng,
        ),
        await _run_single_tcp_workload(
            name="tcp_profile_c2_saturation_60_cps",
            workload_mode="open_model_saturation_60_cps",
            arrival_model="open_model_paced",
            payload_distribution="mixed_6_to_84_events",
            conversations=stress2_convs,
            warmup_count=cfg.warmup_calls,
            policy_path=resolved_policy_path,
            rate_cps=cfg.stress_2_rate_cps,
            concurrency=256,
            poll_interval=cfg.worker_poll_interval_seconds,
            lease_duration=cfg.lease_duration_seconds,
            base_backoff=cfg.base_backoff_seconds,
            sqlite_synchronous=sqlite_synchronous,
            rng=rng,
        ),
        await _run_tcp_retry_recovery_workload(
            warmup_count=cfg.warmup_calls,
            expired_conversations=expired_convs,
            retry_conversations=retry_convs,
            policy_path=resolved_policy_path,
            cfg=cfg,
            sqlite_synchronous=sqlite_synchronous,
            rng=rng,
        ),
    ]

    # Controlled ablation arms: isolate per-call YAML policy parsing overhead vs queue serialization
    ablation_comparisons: list[TcpWorkloadResult] = [
        await _run_single_tcp_workload(
            name="ablation_burst_24_cached_policy_only",
            workload_mode="concurrent_burst_24_ablation",
            arrival_model="concurrent_burst",
            payload_distribution="standard_8_events",
            conversations=burst24_convs,
            warmup_count=cfg.warmup_calls,
            policy_path=resolved_policy_path,
            concurrency=cfg.burst_baseline_concurrency,
            poll_interval=cfg.worker_poll_interval_seconds,
            lease_duration=cfg.lease_duration_seconds,
            base_backoff=cfg.base_backoff_seconds,
            sqlite_synchronous=sqlite_synchronous,
            cache_policy=True,
            rng=rng,
        ),
        await _run_single_tcp_workload(
            name="ablation_burst_300_cached_policy_only",
            workload_mode="concurrent_burst_300_ablation",
            arrival_model="concurrent_burst",
            payload_distribution="mixed_6_to_84_events",
            conversations=burst300_convs,
            warmup_count=cfg.warmup_calls,
            policy_path=resolved_policy_path,
            concurrency=cfg.burst_large_concurrency,
            poll_interval=cfg.worker_poll_interval_seconds,
            lease_duration=cfg.lease_duration_seconds,
            base_backoff=cfg.base_backoff_seconds,
            sqlite_synchronous=sqlite_synchronous,
            cache_policy=True,
            rng=rng,
        ),
    ]

    env = TcpEnvironmentMetadata(
        generated_at=datetime.now(timezone.utc),
        python_version=platform.python_version(),
        platform=platform.platform(),
        machine=platform.machine(),
        processor=platform.processor() or "unknown",
        sqlite_version=sqlite3.sqlite_version,
        cpu_count=os.cpu_count(),
        engine_version=__version__,
        policy_hash=policy_hash,
        workload_seed=cfg.seed,
        target_baseline_calls_per_day=TARGET_BASELINE_CALLS_PER_DAY,
        target_baseline_avg_calls_per_sec=round(TARGET_BASELINE_AVG_CPS, 4),
    )

    notes = [
        "All workloads executed over real HTTP/1.1 loopback TCP sockets against an isolated child Uvicorn server process.",
        "Open-model paced profiles schedule independent asyncio arrival tasks at fixed rate ticks and count dropped arrivals on saturation.",
        "Measured paced windows (~103 s at 1.1574 cps and ~26-30 s at 11.6 cps) demonstrate sustained handling during those windows only and do not establish 24-hour endurance.",
        "Server RSS WorkingSet and CPU time were sampled from the child Uvicorn OS PID separately from the client load-generator process.",
        "Every completed workload verified DB row parity, full PolicyEngine finding equivalence, and redacted TCP PII isolation.",
        f"SQLite WAL durability mode for this run: PRAGMA synchronous = {sqlite_synchronous}.",
        "Ablation arms pin an immutable PolicySetConfig via policy_provider in the harness to isolate raw YAML byte-read overhead beyond production byte-validated policy caching.",
    ]

    return TcpBenchmarkReport(
        environment=env,
        config=cfg,
        workloads=workloads,
        ablation_comparisons=ablation_comparisons,
        methodology_notes=notes,
    )


def run_tcp_benchmark_suite(
    config: TcpBenchmarkConfig | None = None,
    *,
    policy_path: str | Path = "config/policies.yaml",
    sqlite_synchronous: str = "FULL",
) -> TcpBenchmarkReport:
    return asyncio.run(
        run_tcp_benchmark_suite_async(
            config,
            policy_path=policy_path,
            sqlite_synchronous=sqlite_synchronous,
        )
    )


def _build_smoke_config() -> TcpBenchmarkConfig:
    return TcpBenchmarkConfig(
        warmup_calls=2,
        profile_a_rate_cps=5.0,
        profile_a_calls=10,
        profile_b1_rate_cps=15.0,
        profile_b1_calls=15,
        profile_b2_mixed_calls=15,
        burst_baseline_calls=8,
        burst_baseline_concurrency=4,
        burst_large_calls=16,
        burst_large_concurrency=4,
        stress_1_rate_cps=30.0,
        stress_1_calls=15,
        stress_2_rate_cps=50.0,
        stress_2_calls=15,
        retry_calls=3,
        retry_expired_lease_calls=2,
    )


async def run_worker_concurrency_comparison_async(
    *,
    worker_counts: tuple[int, ...] = (1, 2, 4),
    policy_path: str | Path = "config/policies.yaml",
    seed: int = 20261207,
) -> dict[str, Any]:
    """
    Compare 1 vs 2 vs 4 in-process AuditWorkers sharing one WAL-mode SQLite DB
    across high-contention burst and open-model stress TCP workloads.
    """
    resolved_policy_path = Path(policy_path).resolve()
    policy_hash = compute_policy_hash(load_policy_config(resolved_policy_path))
    rng = random.Random(seed)
    burst300_convs = generate_mixed_workload_conversations(
        tag="WCBURST300", count=300, rng=rng
    )
    stress60_convs = generate_mixed_workload_conversations(
        tag="WCSTR60", count=300, rng=rng
    )
    stress120_convs = generate_mixed_workload_conversations(
        tag="WCSTR120", count=300, rng=rng
    )

    results: list[TcpWorkloadResult] = []
    for wc in worker_counts:
        results.append(
            await _run_single_tcp_workload(
                name=f"wc{wc}_burst_300_conc8",
                workload_mode=f"concurrent_burst_300_wc{wc}",
                arrival_model="concurrent_burst",
                payload_distribution="mixed_6_to_84_events",
                conversations=burst300_convs,
                warmup_count=6,
                policy_path=resolved_policy_path,
                concurrency=8,
                poll_interval=0.01,
                lease_duration=10.0,
                base_backoff=0.05,
                worker_count=wc,
                rng=rng,
            )
        )
        results.append(
            await _run_single_tcp_workload(
                name=f"wc{wc}_stress_60_cps",
                workload_mode=f"open_model_stress_60_wc{wc}",
                arrival_model="open_model_paced",
                payload_distribution="mixed_6_to_84_events",
                conversations=stress60_convs,
                warmup_count=6,
                policy_path=resolved_policy_path,
                rate_cps=60.0,
                concurrency=256,
                poll_interval=0.01,
                lease_duration=10.0,
                base_backoff=0.05,
                worker_count=wc,
                rng=rng,
            )
        )
        results.append(
            await _run_single_tcp_workload(
                name=f"wc{wc}_stress_120_cps",
                workload_mode=f"open_model_stress_120_wc{wc}",
                arrival_model="open_model_paced",
                payload_distribution="mixed_6_to_84_events",
                conversations=stress120_convs,
                warmup_count=6,
                policy_path=resolved_policy_path,
                rate_cps=120.0,
                concurrency=256,
                poll_interval=0.01,
                lease_duration=10.0,
                base_backoff=0.05,
                worker_count=wc,
                rng=rng,
            )
        )

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "engine_version": __version__,
        "policy_hash": policy_hash,
        "seed": seed,
        "worker_counts": list(worker_counts),
        "workloads": [r.model_dump(mode="json") for r in results],
    }


async def run_durability_comparison_async(
    *,
    modes: tuple[str, ...] = ("FULL", "NORMAL"),
    policy_path: str | Path = "config/policies.yaml",
    seed: int = 20261207,
) -> dict[str, Any]:
    """
    Compare SQLite WAL durability modes (FULL vs NORMAL) across identical
    TCP workloads, connections, policy cache, and single-worker setup.
    """
    resolved_policy_path = Path(policy_path).resolve()
    policy_hash = compute_policy_hash(load_policy_config(resolved_policy_path))
    rng = random.Random(seed)
    paced_11_6_convs = generate_mixed_workload_conversations(
        tag="DURPACED11", count=150, rng=rng
    )
    burst24_convs = [
        generate_benchmark_conversation(tag="DURBURST24", index=i, rng=rng, event_count=8)
        for i in range(1, 25)
    ]
    burst300_convs = generate_mixed_workload_conversations(
        tag="DURBURST300", count=300, rng=rng
    )
    stress30_convs = generate_mixed_workload_conversations(
        tag="DURSTR30", count=300, rng=rng
    )
    stress60_convs = generate_mixed_workload_conversations(
        tag="DURSTR60", count=300, rng=rng
    )

    entries: list[dict[str, Any]] = []
    for mode in modes:
        for workload_coro in (
            _run_single_tcp_workload(
                name=f"sync_{mode.lower()}_paced_11_6_cps",
                workload_mode=f"paced_11_6_sync_{mode.lower()}",
                arrival_model="open_model_paced",
                payload_distribution="mixed_6_to_84_events",
                conversations=paced_11_6_convs,
                warmup_count=6,
                policy_path=resolved_policy_path,
                rate_cps=11.6,
                concurrency=256,
                poll_interval=0.01,
                lease_duration=10.0,
                base_backoff=0.05,
                sqlite_synchronous=mode,
                rng=rng,
            ),
            _run_single_tcp_workload(
                name=f"sync_{mode.lower()}_burst_24_conc4",
                workload_mode=f"burst_24_sync_{mode.lower()}",
                arrival_model="concurrent_burst",
                payload_distribution="standard_8_events",
                conversations=burst24_convs,
                warmup_count=6,
                policy_path=resolved_policy_path,
                concurrency=4,
                poll_interval=0.01,
                lease_duration=10.0,
                base_backoff=0.05,
                sqlite_synchronous=mode,
                rng=rng,
            ),
            _run_single_tcp_workload(
                name=f"sync_{mode.lower()}_burst_300_conc8",
                workload_mode=f"burst_300_sync_{mode.lower()}",
                arrival_model="concurrent_burst",
                payload_distribution="mixed_6_to_84_events",
                conversations=burst300_convs,
                warmup_count=6,
                policy_path=resolved_policy_path,
                concurrency=8,
                poll_interval=0.01,
                lease_duration=10.0,
                base_backoff=0.05,
                sqlite_synchronous=mode,
                rng=rng,
            ),
            _run_single_tcp_workload(
                name=f"sync_{mode.lower()}_stress_30_cps",
                workload_mode=f"stress_30_sync_{mode.lower()}",
                arrival_model="open_model_paced",
                payload_distribution="mixed_6_to_84_events",
                conversations=stress30_convs,
                warmup_count=6,
                policy_path=resolved_policy_path,
                rate_cps=30.0,
                concurrency=256,
                poll_interval=0.01,
                lease_duration=10.0,
                base_backoff=0.05,
                sqlite_synchronous=mode,
                rng=rng,
            ),
            _run_single_tcp_workload(
                name=f"sync_{mode.lower()}_stress_60_cps",
                workload_mode=f"stress_60_sync_{mode.lower()}",
                arrival_model="open_model_paced",
                payload_distribution="mixed_6_to_84_events",
                conversations=stress60_convs,
                warmup_count=6,
                policy_path=resolved_policy_path,
                rate_cps=60.0,
                concurrency=256,
                poll_interval=0.01,
                lease_duration=10.0,
                base_backoff=0.05,
                sqlite_synchronous=mode,
                rng=rng,
            ),
        ):
            res = await workload_coro
            entries.append({"sqlite_synchronous": mode, **res.model_dump(mode="json")})

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "engine_version": __version__,
        "policy_hash": policy_hash,
        "seed": seed,
        "modes": list(modes),
        "workloads": entries,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m avira.evaluation.tcp_benchmark",
        description="AVIRA real Uvicorn TCP & open-model performance benchmark.",
    )
    parser.add_argument("--serve", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--port", type=int, default=0, help=argparse.SUPPRESS)
    parser.add_argument("--db-path", default="", help=argparse.SUPPRESS)
    parser.add_argument("--policy-path", default="config/policies.yaml", help=argparse.SUPPRESS)
    parser.add_argument("--poll-interval", type=float, default=0.01, help=argparse.SUPPRESS)
    parser.add_argument("--lease-duration", type=float, default=10.0, help=argparse.SUPPRESS)
    parser.add_argument("--base-backoff", type=float, default=0.05, help=argparse.SUPPRESS)
    parser.add_argument("--worker-count", type=int, default=1, help=argparse.SUPPRESS)
    parser.add_argument(
        "--sqlite-synchronous",
        choices=["FULL", "NORMAL"],
        default="FULL",
        help="SQLite WAL synchronous durability mode (default: FULL).",
    )
    parser.add_argument("--cache-policy", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--fault-prefix", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--fault-delay-ms", type=float, default=0.0, help=argparse.SUPPRESS)

    parser.add_argument("--policies", default="config/policies.yaml")
    parser.add_argument("--json-out", default="data/eval/reports/tcp_benchmark_v1.json")
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--worker-concurrency-out", default=None)
    parser.add_argument("--durability-comparison-out", default=None)
    args = parser.parse_args(argv)

    if args.serve:
        return _run_server_child(args)

    if args.worker_concurrency_out:
        payload = asyncio.run(
            run_worker_concurrency_comparison_async(policy_path=args.policies)
        )
        out = Path(args.worker_concurrency_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Wrote worker concurrency comparison report to {out}")
        return 0

    if args.durability_comparison_out:
        payload = asyncio.run(
            run_durability_comparison_async(policy_path=args.policies)
        )
        out = Path(args.durability_comparison_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Wrote durability comparison report to {out}")
        return 0

    cfg = _build_smoke_config() if args.smoke else TcpBenchmarkConfig()
    report = run_tcp_benchmark_suite(
        cfg,
        policy_path=args.policies,
        sqlite_synchronous=args.sqlite_synchronous,
    )
    out = Path(args.json_out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    print(f"Wrote TCP benchmark report to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
