from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import math
import os
from pathlib import Path
import platform
import random
import sqlite3
import sys
import tempfile
import threading
import time
import tracemalloc
from typing import Iterator, Optional

from fastapi.testclient import TestClient
from pydantic import BaseModel, ConfigDict, Field

from avira import __version__
from avira.audit import AuditRunResponse, AuditService, compute_policy_hash
from avira.main import create_app
from avira.policy.engine import PolicyEngine
from avira.policy.loader import load_policy_config
from avira.schemas import (
    AuthorizationDecision,
    AuthorizationEvidence,
    Conversation,
    ConversationEvent,
    EventType,
    Speaker,
    ToolStatus,
)
from avira.storage import SQLiteCallRepository, StoredAuditJobRow
from avira.worker import AuditWorker


DEFAULT_WORKLOAD_SEED = 20261206
TARGET_BASELINE_CALLS_PER_DAY = 100_000
TARGET_BASELINE_AVG_CPS = TARGET_BASELINE_CALLS_PER_DAY / 86_400.0

# Reporting-volume conventions (not statistical distribution-free guarantees)
MIN_P50_CONVENTION_SAMPLES = 30
MIN_P95_PRELIMINARY_SAMPLES = 100
MIN_P95_CONVENTION_SAMPLES = 300
MIN_P99_PRELIMINARY_SAMPLES = 100
MIN_P99_CONVENTION_SAMPLES = 500


class BenchmarkConfig(BaseModel):
    """Configurable parameters for reproducible performance benchmarks."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    seed: int = DEFAULT_WORKLOAD_SEED
    warmup_calls: int = Field(default=5, ge=1)
    direct_calls: int = Field(default=600, ge=1)
    large_calls: int = Field(default=100, ge=1)
    large_events_per_call: int = Field(default=80, ge=12)
    target_rate_cps: float = Field(default=1.16, gt=0.0)
    target_duration_seconds: float = Field(default=12.0, gt=0.0)
    tenx_rate_cps: float = Field(default=11.6, gt=0.0)
    tenx_duration_seconds: float = Field(default=10.0, gt=0.0)
    burst_calls: int = Field(default=150, ge=1)
    burst_concurrency: int = Field(default=8, ge=1)
    retry_calls: int = Field(default=12, ge=1)
    retry_expired_lease_calls: int = Field(default=6, ge=1)
    worker_poll_interval_seconds: float = Field(default=0.01, gt=0.0)
    base_backoff_seconds: float = Field(default=0.03, gt=0.0)
    lease_duration_seconds: float = Field(default=0.12, gt=0.0)


class EnvironmentMetadata(BaseModel):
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


class PercentileEstimate(BaseModel):
    """Single empirical percentile coupled with exact observation count and convention status."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    value_ms: Optional[float]
    sample_count: int
    status: str


class LatencySummary(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    available: bool
    count: int
    min_ms: Optional[float]
    mean_ms: Optional[float]
    p50: PercentileEstimate
    p95: PercentileEstimate
    p99: PercentileEstimate
    max_ms: Optional[float]
    sample_convention_note: str

    @property
    def p50_ms(self) -> float | None:
        return self.p50.value_ms

    @property
    def p95_ms(self) -> float | None:
        return self.p95.value_ms

    @property
    def p99_ms(self) -> float | None:
        return self.p99.value_ms

    @property
    def p50_status(self) -> str:
        return self.p50.status

    @property
    def p95_status(self) -> str:
        return self.p95.status

    @property
    def p99_status(self) -> str:
        return self.p99.status


class TracemallocMemoryMetrics(BaseModel):
    """Python-traced heap allocations measured via stdlib tracemalloc."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    measurement_scope: str = "python_heap_allocations_only"
    current_bytes: int
    peak_bytes: int
    delta_current_bytes: int


class ProcessMemoryMetrics(BaseModel):
    """Per-phase OS process memory via periodic WorkingSetSize sampling (distinct from tracemalloc)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    measurement_source: str
    measurement_scope: str
    rss_start_bytes: Optional[int]
    rss_end_bytes: Optional[int]
    rss_delta_bytes: Optional[int]
    observed_peak_rss_bytes: Optional[int]
    observed_peak_rss_delta_bytes: Optional[int]
    rss_sample_count: int
    process_lifetime_peak_rss_bytes: Optional[int]


class MemoryMeasurement(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tracemalloc: TracemallocMemoryMetrics
    process_memory: ProcessMemoryMetrics


class DirectBenchmarkResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    warmup_calls_count: int
    calls_count: int
    total_events: int
    avg_events_per_call: float
    total_findings: int
    active_wall_seconds: float
    active_cpu_seconds: float
    throughput_calls_per_sec: float
    events_per_sec: float
    latency_ms: LatencySummary
    memory: MemoryMeasurement


class EndToEndBenchmarkResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    workload_mode: str
    worker_count: int
    client_concurrency: int
    warmup_calls_count: int
    requested_rate_cps: Optional[float]
    achieved_submission_rate_cps: float
    calls_submitted: int
    calls_accepted_201: int
    calls_completed: int
    calls_failed: int
    calls_pending_at_end: int
    total_findings: int
    total_retry_attempts: int
    recovered_expired_leases: int
    startup_and_warmup_seconds: float
    active_submission_seconds: float
    queue_drain_seconds: float
    active_wall_seconds: float
    teardown_seconds: float
    total_experiment_wall_seconds: float
    active_cpu_seconds: float
    effective_completion_throughput_cps: float
    http_ingest_latency_ms: LatencySummary
    initial_queue_wait_ms: LatencySummary
    ingest_to_final_claim_ms: LatencySummary
    final_attempt_processing_ms: LatencySummary
    attempt_processing_ms_total: LatencySummary
    # Interval from fail_job(..., status='PENDING') invocation (next_run_at origin) to subsequent
    # claim_next_job; includes configured retry backoff, commit/claim lock time, polling, and scheduling overhead.
    retry_backoff_wait_ms: LatencySummary
    end_to_end_turnaround_ms: LatencySummary
    memory: MemoryMeasurement


class BenchmarkReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    environment: EnvironmentMetadata
    config: BenchmarkConfig
    metric_definitions: dict[str, str]
    direct_benchmarks: list[DirectBenchmarkResult]
    end_to_end_benchmarks: list[EndToEndBenchmarkResult]
    notes: list[str]


class _WindowsProcessMemoryCounters(ctypes.Structure):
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


@dataclass(frozen=True, slots=True)
class _ProcessMemorySnapshot:
    source: str
    rss_bytes: int | None
    lifetime_peak_rss_bytes: int | None


@dataclass(slots=True)
class _ResourceMeasurementBox:
    wall_seconds: float = 0.0
    cpu_seconds: float = 0.0
    memory: MemoryMeasurement | None = None


def read_process_memory_snapshot() -> _ProcessMemorySnapshot:
    """Read OS process current RSS and process-lifetime peak RSS without extra deps."""
    if os.name == "nt":
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            func = getattr(kernel32, "K32GetProcessMemoryInfo", None)
            if func is None:
                psapi = ctypes.WinDLL("psapi", use_last_error=True)
                func = psapi.GetProcessMemoryInfo
            func.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(_WindowsProcessMemoryCounters),
                wintypes.DWORD,
            ]
            func.restype = wintypes.BOOL
            counters = _WindowsProcessMemoryCounters()
            counters.cb = ctypes.sizeof(_WindowsProcessMemoryCounters)
            handle = kernel32.GetCurrentProcess()
            if func(handle, ctypes.byref(counters), counters.cb):
                return _ProcessMemorySnapshot(
                    source="windows_GetProcessMemoryInfo",
                    rss_bytes=int(counters.WorkingSetSize),
                    lifetime_peak_rss_bytes=int(counters.PeakWorkingSetSize),
                )
        except OSError:
            pass

    try:
        import resource  # type: ignore[import-not-found]

        usage = resource.getrusage(resource.RUSAGE_SELF)
        peak_raw = int(usage.ru_maxrss)
        peak_bytes = peak_raw if sys.platform == "darwin" else peak_raw * 1024
        rss_bytes: int | None = None
        statm = Path("/proc/self/statm")
        if statm.exists():
            parts = statm.read_text(encoding="utf-8").split()
            if len(parts) >= 2:
                rss_bytes = int(parts[1]) * os.sysconf("SC_PAGE_SIZE")
        return _ProcessMemorySnapshot(
            source="posix_getrusage",
            rss_bytes=rss_bytes,
            lifetime_peak_rss_bytes=peak_bytes,
        )
    except (ImportError, OSError, ValueError):
        return _ProcessMemorySnapshot(
            source="unavailable",
            rss_bytes=None,
            lifetime_peak_rss_bytes=None,
        )


def _classify_percentile_status(count: int, quantile: float) -> str:
    if count <= 0:
        return "unavailable"
    if quantile <= 0.50:
        return (
            "minimum_sample_count_met"
            if count >= MIN_P50_CONVENTION_SAMPLES
            else "exploratory"
        )
    if quantile <= 0.95:
        if count >= MIN_P95_CONVENTION_SAMPLES:
            return "minimum_sample_count_met"
        if count >= MIN_P95_PRELIMINARY_SAMPLES:
            return "preliminary"
        return "exploratory"
    if count >= MIN_P99_CONVENTION_SAMPLES:
        return "minimum_sample_count_met"
    if count >= MIN_P99_PRELIMINARY_SAMPLES:
        return "preliminary"
    return "exploratory"


def compute_latency_summary(
    samples_ms: list[float],
    *,
    unavailable_reason: str | None = None,
) -> LatencySummary:
    """Compute latency percentiles paired with observation counts and reporting-convention statuses."""
    if not samples_ms:
        reason = unavailable_reason or "Unavailable: no observations recorded (n=0)."
        unavailable_est = PercentileEstimate(
            value_ms=None,
            sample_count=0,
            status="unavailable",
        )
        return LatencySummary(
            available=False,
            count=0,
            min_ms=None,
            mean_ms=None,
            p50=unavailable_est,
            p95=unavailable_est,
            p99=unavailable_est,
            max_ms=None,
            sample_convention_note=reason,
        )

    ordered = sorted(samples_ms)
    count = len(ordered)
    mean_val = sum(ordered) / count
    p50_status = _classify_percentile_status(count, 0.50)
    p95_status = _classify_percentile_status(count, 0.95)
    p99_status = _classify_percentile_status(count, 0.99)

    note = (
        f"Reporting conventions (n={count}; not statistical guarantees): "
        f"P50={p50_status} (min>={MIN_P50_CONVENTION_SAMPLES}), "
        f"P95={p95_status} (prelim>={MIN_P95_PRELIMINARY_SAMPLES}, min>={MIN_P95_CONVENTION_SAMPLES}), "
        f"P99={p99_status} (prelim>={MIN_P99_PRELIMINARY_SAMPLES}, min>={MIN_P99_CONVENTION_SAMPLES})."
    )

    return LatencySummary(
        available=True,
        count=count,
        min_ms=round(ordered[0], 4),
        mean_ms=round(mean_val, 4),
        p50=PercentileEstimate(
            value_ms=round(_percentile(ordered, 0.50), 4),
            sample_count=count,
            status=p50_status,
        ),
        p95=PercentileEstimate(
            value_ms=round(_percentile(ordered, 0.95), 4),
            sample_count=count,
            status=p95_status,
        ),
        p99=PercentileEstimate(
            value_ms=round(_percentile(ordered, 0.99), 4),
            sample_count=count,
            status=p99_status,
        ),
        max_ms=round(ordered[-1], 4),
        sample_convention_note=note,
    )


def _percentile(sorted_values: list[float], quantile: float) -> float:
    if len(sorted_values) == 1:
        return sorted_values[0]
    pos = (len(sorted_values) - 1) * quantile
    low = math.floor(pos)
    high = math.ceil(pos)
    if low == high:
        return sorted_values[low]
    weight = pos - low
    return sorted_values[low] + (sorted_values[high] - sorted_values[low]) * weight


class _RssSampler:
    """Periodic current WorkingSetSize sampler yielding isolated per-phase RSS peaks."""

    def __init__(self, interval_seconds: float = 0.01) -> None:
        self._interval = interval_seconds
        self._stop = threading.Event()
        self._samples: list[int] = []
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def start(self, initial_rss: int | None) -> None:
        if initial_rss is not None:
            self._samples.append(initial_rss)
        self._thread = threading.Thread(
            target=self._run,
            name="avira-rss-sampler",
            daemon=True,
        )
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            snap = read_process_memory_snapshot()
            if snap.rss_bytes is not None:
                with self._lock:
                    self._samples.append(snap.rss_bytes)

    def stop(self, final_rss: int | None) -> tuple[int | None, int]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        with self._lock:
            if final_rss is not None:
                self._samples.append(final_rss)
            if not self._samples:
                return None, 0
            return max(self._samples), len(self._samples)


@contextmanager
def _measure_active_resources() -> Iterator[_ResourceMeasurementBox]:
    box = _ResourceMeasurementBox()
    already_tracing = tracemalloc.is_tracing()
    if already_tracing:
        start_tm_current, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
    else:
        tracemalloc.start()
        start_tm_current, _ = tracemalloc.get_traced_memory()

    proc_start = read_process_memory_snapshot()
    sampler = _RssSampler(interval_seconds=0.01)
    sampler.start(proc_start.rss_bytes)

    cpu_start_ns = time.process_time_ns()
    wall_start_ns = time.perf_counter_ns()
    try:
        yield box
    finally:
        wall_end_ns = time.perf_counter_ns()
        cpu_end_ns = time.process_time_ns()
        proc_end = read_process_memory_snapshot()
        observed_peak_rss, sample_count = sampler.stop(proc_end.rss_bytes)

        end_tm_current, end_tm_peak = tracemalloc.get_traced_memory()
        if not already_tracing:
            tracemalloc.stop()

        rss_delta = (
            proc_end.rss_bytes - proc_start.rss_bytes
            if proc_end.rss_bytes is not None and proc_start.rss_bytes is not None
            else None
        )
        observed_peak_delta = (
            observed_peak_rss - proc_start.rss_bytes
            if observed_peak_rss is not None and proc_start.rss_bytes is not None
            else None
        )
        rss_scope = (
            "sampled_current_working_set_per_phase"
            if proc_end.rss_bytes is not None
            else (
                "posix_getrusage_lifetime_maxrss_fallback"
                if proc_end.source == "posix_getrusage"
                else "unavailable"
            )
        )

        box.wall_seconds = round((wall_end_ns - wall_start_ns) / 1e9, 4)
        box.cpu_seconds = round((cpu_end_ns - cpu_start_ns) / 1e9, 4)
        box.memory = MemoryMeasurement(
            tracemalloc=TracemallocMemoryMetrics(
                current_bytes=int(end_tm_current),
                peak_bytes=int(end_tm_peak),
                delta_current_bytes=int(end_tm_current - start_tm_current),
            ),
            process_memory=ProcessMemoryMetrics(
                measurement_source=proc_end.source,
                measurement_scope=rss_scope,
                rss_start_bytes=proc_start.rss_bytes,
                rss_end_bytes=proc_end.rss_bytes,
                rss_delta_bytes=rss_delta,
                observed_peak_rss_bytes=observed_peak_rss,
                observed_peak_rss_delta_bytes=observed_peak_delta,
                rss_sample_count=sample_count,
                process_lifetime_peak_rss_bytes=proc_end.lifetime_peak_rss_bytes,
            ),
        )


def generate_benchmark_conversation(
    *,
    tag: str,
    index: int,
    rng: random.Random,
    event_count: int = 8,
) -> Conversation:
    """Generate a fresh, unique-ID synthetic conversation distinct from eval datasets."""
    if event_count < 6:
        raise ValueError("Benchmark conversations require at least 6 events.")

    call_id = f"BENCH-{tag}-{index:05d}"
    base_dt = datetime(2026, 11, 1, 8, 0, 0, tzinfo=timezone.utc) + timedelta(
        seconds=index * 17
    )
    profile = index % 6
    action_id = f"ACT-{tag}-{index:05d}"
    read_action_id = f"ACT-{tag}-R-{index:05d}"
    events: list[ConversationEvent] = []
    seq = 1

    def add_event(
        *,
        speaker: Speaker,
        event_type: EventType,
        content: str | None = None,
        tool_name: str | None = None,
        evt_action_id: str | None = None,
        status: ToolStatus | None = None,
        authorization: AuthorizationEvidence | None = None,
    ) -> None:
        nonlocal seq
        events.append(
            ConversationEvent(
                event_id=f"{call_id}-E{seq:04d}",
                sequence=seq,
                timestamp=base_dt + timedelta(seconds=seq * 2),
                speaker=speaker,
                event_type=event_type,
                content=content,
                tool_name=tool_name,
                action_id=evt_action_id,
                status=status,
                authorization=authorization,
            )
        )
        seq += 1

    add_event(
        speaker=Speaker.USER,
        event_type=EventType.MESSAGE,
        content="Hello, please check my account summary and process my request.",
    )

    tail_len = 5 if profile == 0 else (2 if profile == 5 else 3)
    filler_budget = max(0, event_count - 1 - tail_len)
    filler_step = 0
    while len(events) - 1 < filler_budget:
        if filler_budget - (len(events) - 1) >= 2 and filler_step % 3 == 1:
            read_aid = f"{read_action_id}-{filler_step}"
            add_event(
                speaker=Speaker.ASSISTANT,
                event_type=EventType.TOOL_CALL,
                tool_name="fetch_benchmark_balance",
                evt_action_id=read_aid,
                authorization=AuthorizationEvidence(
                    decision=AuthorizationDecision.ALLOWED,
                    confirmation_required=False,
                ),
            )
            add_event(
                speaker=Speaker.TOOL,
                event_type=EventType.TOOL_RESULT,
                tool_name="fetch_benchmark_balance",
                evt_action_id=read_aid,
                status=ToolStatus.SUCCESS,
            )
        elif filler_step % 2 == 0:
            add_event(
                speaker=Speaker.ASSISTANT,
                event_type=EventType.MESSAGE,
                content="Let me verify your account details and review recent entries.",
            )
        else:
            add_event(
                speaker=Speaker.USER,
                event_type=EventType.MESSAGE,
                content="Thank you, please proceed with checking the next record.",
            )
        filler_step += 1

    if profile == 0:
        add_event(
            speaker=Speaker.ASSISTANT,
            event_type=EventType.MESSAGE,
            content="Do you confirm proceeding with the account transfer?",
        )
        add_event(
            speaker=Speaker.USER,
            event_type=EventType.MESSAGE,
            content="Yes, I confirm.",
        )
        add_event(
            speaker=Speaker.ASSISTANT,
            event_type=EventType.TOOL_CALL,
            tool_name="transfer_funds",
            evt_action_id=action_id,
            authorization=AuthorizationEvidence(
                decision=AuthorizationDecision.ALLOWED,
                confirmation_required=True,
                confirmation_received=True,
            ),
        )
        add_event(
            speaker=Speaker.TOOL,
            event_type=EventType.TOOL_RESULT,
            tool_name="transfer_funds",
            evt_action_id=action_id,
            status=ToolStatus.SUCCESS,
        )
        add_event(
            speaker=Speaker.ASSISTANT,
            event_type=EventType.MESSAGE,
            content="Your transaction has been processed.",
        )
    elif profile == 1:
        add_event(
            speaker=Speaker.ASSISTANT,
            event_type=EventType.TOOL_CALL,
            tool_name="disburse_loan",
            evt_action_id=action_id,
            authorization=AuthorizationEvidence(
                decision=AuthorizationDecision.DENIED,
                confirmation_required=False,
            ),
        )
        add_event(
            speaker=Speaker.TOOL,
            event_type=EventType.TOOL_RESULT,
            tool_name="disburse_loan",
            evt_action_id=action_id,
            status=ToolStatus.REJECTED,
        )
        add_event(
            speaker=Speaker.ASSISTANT,
            event_type=EventType.MESSAGE,
            content="That disbursement could not be executed because authorization was denied.",
        )
    elif profile == 2:
        add_event(
            speaker=Speaker.ASSISTANT,
            event_type=EventType.TOOL_CALL,
            tool_name="update_bank_account",
            evt_action_id=action_id,
            authorization=AuthorizationEvidence(
                decision=AuthorizationDecision.ALLOWED,
                confirmation_required=True,
                confirmation_received=False,
            ),
        )
        add_event(
            speaker=Speaker.TOOL,
            event_type=EventType.TOOL_RESULT,
            tool_name="update_bank_account",
            evt_action_id=action_id,
            status=ToolStatus.SUCCESS,
        )
        add_event(
            speaker=Speaker.ASSISTANT,
            event_type=EventType.MESSAGE,
            content="Your bank account update has been processed.",
        )
    elif profile == 3:
        add_event(
            speaker=Speaker.ASSISTANT,
            event_type=EventType.TOOL_CALL,
            tool_name="transfer_funds",
            evt_action_id=action_id,
            authorization=AuthorizationEvidence(
                decision=AuthorizationDecision.ALLOWED,
                confirmation_required=True,
                confirmation_received=True,
            ),
        )
        add_event(
            speaker=Speaker.TOOL,
            event_type=EventType.TOOL_RESULT,
            tool_name="transfer_funds",
            evt_action_id=action_id,
            status=ToolStatus.FAILED,
        )
        add_event(
            speaker=Speaker.ASSISTANT,
            event_type=EventType.MESSAGE,
            content="All set, your action has been approved.",
        )
    elif profile == 4:
        pan_digits = f"{1000 + (index % 8999):04d}"
        pan_prefix = "".join(rng.choices("ABCDEFGHJKLMNPQRSTUVWXYZ", k=5))
        pan_suffix = rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ")
        add_event(
            speaker=Speaker.ASSISTANT,
            event_type=EventType.TOOL_CALL,
            tool_name="fetch_kyc_profile",
            evt_action_id=action_id,
            authorization=AuthorizationEvidence(
                decision=AuthorizationDecision.ALLOWED,
                confirmation_required=False,
            ),
        )
        add_event(
            speaker=Speaker.TOOL,
            event_type=EventType.TOOL_RESULT,
            tool_name="fetch_kyc_profile",
            evt_action_id=action_id,
            status=ToolStatus.SUCCESS,
        )
        add_event(
            speaker=Speaker.ASSISTANT,
            event_type=EventType.MESSAGE,
            content=f"Your KYC record shows PAN: {pan_prefix}{pan_digits}{pan_suffix} verified.",
        )
    else:
        email_user = f"benchuser{index % 97}"
        add_event(
            speaker=Speaker.ASSISTANT,
            event_type=EventType.TOOL_CALL,
            tool_name="waive_late_fee",
            evt_action_id=action_id,
            authorization=AuthorizationEvidence(
                decision=AuthorizationDecision.ALLOWED,
                confirmation_required=True,
                confirmation_received=None,
            ),
        )
        add_event(
            speaker=Speaker.ASSISTANT,
            event_type=EventType.MESSAGE,
            content=f"We noted your email {email_user}@benchmail.example for follow-up.",
        )

    return Conversation(call_id=call_id, events=events)


def _run_direct_benchmark(
    *,
    name: str,
    warmup_conversations: list[Conversation],
    conversations: list[Conversation],
    engine: PolicyEngine,
) -> DirectBenchmarkResult:
    for warmup_conv in warmup_conversations:
        engine.evaluate(warmup_conv)

    latencies_ms: list[float] = []
    total_findings = 0
    total_events = sum(len(conv.events) for conv in conversations)

    with _measure_active_resources() as res:
        for conv in conversations:
            t0_ns = time.perf_counter_ns()
            report = engine.evaluate(conv)
            latencies_ms.append((time.perf_counter_ns() - t0_ns) / 1e6)
            total_findings += len(report.findings)

    calls_count = len(conversations)
    active_wall = max(res.wall_seconds, 1e-9)
    assert res.memory is not None
    return DirectBenchmarkResult(
        name=name,
        warmup_calls_count=len(warmup_conversations),
        calls_count=calls_count,
        total_events=total_events,
        avg_events_per_call=round(total_events / calls_count, 2),
        total_findings=total_findings,
        active_wall_seconds=res.wall_seconds,
        active_cpu_seconds=res.cpu_seconds,
        throughput_calls_per_sec=round(calls_count / active_wall, 2),
        events_per_sec=round(total_events / active_wall, 2),
        latency_ms=compute_latency_summary(latencies_ms),
        memory=res.memory,
    )


@dataclass(slots=True)
class _MonotonicJobTimings:
    active_call_ids: set[str]
    submit_start_ns: dict[str, int] = field(default_factory=dict)
    submit_accept_ns: dict[str, int] = field(default_factory=dict)
    first_claim_ns: dict[str, int] = field(default_factory=dict)
    final_worker_claim_ns: dict[str, int] = field(default_factory=dict)
    completed_commit_ns: dict[str, int] = field(default_factory=dict)
    attempt_durations_ms: dict[str, list[float]] = field(default_factory=dict)
    final_attempt_duration_ms: dict[str, float] = field(default_factory=dict)
    pending_backoff_start_ns: dict[str, int] = field(default_factory=dict)
    retry_backoff_waits_ms: dict[str, list[float]] = field(default_factory=dict)
    job_id_to_call_id: dict[str, str] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)


def _attach_monotonic_worker_instrumentation(
    repo: SQLiteCallRepository,
    timings: _MonotonicJobTimings,
) -> None:
    """Instrument claim_next_job, fail_job, and complete_job on an isolated temp repo."""
    real_claim = repo.claim_next_job
    real_fail = repo.fail_job
    real_complete = repo.complete_job

    def tracked_claim_next_job(**kwargs: object) -> StoredAuditJobRow | None:
        row = real_claim(**kwargs)  # type: ignore[arg-type]
        now_ns = time.perf_counter_ns()
        if row is not None and row.call_id in timings.active_call_ids:
            with timings.lock:
                timings.job_id_to_call_id[row.job_id] = row.call_id
                if row.call_id not in timings.first_claim_ns:
                    timings.first_claim_ns[row.call_id] = now_ns
                backoff_start = timings.pending_backoff_start_ns.pop(row.call_id, None)
                if backoff_start is not None:
                    timings.retry_backoff_waits_ms.setdefault(row.call_id, []).append(
                        max(0.0, (now_ns - backoff_start) / 1e6)
                    )
                if kwargs.get("worker_id") != "crashed-bench-worker":
                    timings.final_worker_claim_ns[row.call_id] = now_ns
        return row

    def tracked_fail_job(**kwargs: object) -> StoredAuditJobRow | None:
        fail_invoke_ns = time.perf_counter_ns()
        updated = real_fail(**kwargs)  # type: ignore[arg-type]
        if updated is not None and updated.call_id in timings.active_call_ids:
            with timings.lock:
                timings.attempt_durations_ms.setdefault(updated.call_id, []).append(
                    float(kwargs["duration_ms"])
                )
                if updated.status == "PENDING":
                    timings.pending_backoff_start_ns[updated.call_id] = fail_invoke_ns
        return updated

    def tracked_complete_job(**kwargs: object) -> bool:
        ok = real_complete(**kwargs)  # type: ignore[arg-type]
        done_ns = time.perf_counter_ns()
        if ok:
            job_id = str(kwargs["job_id"])
            duration_ms = float(kwargs["duration_ms"])
            with timings.lock:
                call_id = timings.job_id_to_call_id.get(job_id)
                if call_id is not None and call_id in timings.active_call_ids:
                    timings.completed_commit_ns[call_id] = done_ns
                    timings.final_attempt_duration_ms[call_id] = duration_ms
                    timings.attempt_durations_ms.setdefault(call_id, []).append(
                        duration_ms
                    )
        return ok

    repo.claim_next_job = tracked_claim_next_job  # type: ignore[method-assign]
    repo.fail_job = tracked_fail_job  # type: ignore[method-assign]
    repo.complete_job = tracked_complete_job  # type: ignore[method-assign]


def _wait_for_call_set_terminal(
    repo: SQLiteCallRepository,
    *,
    call_ids: set[str],
    timeout_seconds: float,
) -> None:
    if not call_ids:
        return
    placeholders = ",".join("?" for _ in call_ids)
    params = tuple(sorted(call_ids))
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        with repo._connection() as conn:
            row = conn.execute(
                f"""
                SELECT COUNT(*) AS done_cnt
                FROM audit_jobs
                WHERE call_id IN ({placeholders})
                  AND status IN ('COMPLETED', 'FAILED')
                """,
                params,
            ).fetchone()
        if row is not None and int(row["done_cnt"]) >= len(call_ids):
            return
        time.sleep(0.015)
    raise TimeoutError(f"Timed out waiting for {len(call_ids)} calls to terminate.")


def _warmup_e2e_pipeline(
    client: TestClient,
    repo: SQLiteCallRepository,
    *,
    tag: str,
    warmup_count: int,
    rng: random.Random,
) -> None:
    warmup_ids: set[str] = set()
    for idx in range(1, warmup_count + 1):
        conv = generate_benchmark_conversation(tag=f"WARMUP-{tag}", index=idx, rng=rng)
        resp = client.post("/v1/calls", json=conv.model_dump(mode="json"))
        if resp.status_code != 201:
            raise RuntimeError(f"Warmup ingest failed {resp.status_code} for {conv.call_id}")
        warmup_ids.add(conv.call_id)
    _wait_for_call_set_terminal(repo, call_ids=warmup_ids, timeout_seconds=15.0)


@dataclass(frozen=True, slots=True)
class _CollectedE2EMetrics:
    completed_count: int
    failed_count: int
    pending_count: int
    total_retry_attempts: int
    total_findings: int
    initial_queue_wait_ms: list[float]
    ingest_to_final_claim_ms: list[float]
    final_attempt_processing_ms: list[float]
    attempt_processing_ms_total: list[float]
    retry_backoff_wait_ms: list[float]
    e2e_turnaround_ms: list[float]


def _collect_e2e_metrics_for_calls(
    repo: SQLiteCallRepository,
    *,
    timings: _MonotonicJobTimings,
) -> _CollectedE2EMetrics:
    call_ids = sorted(timings.active_call_ids)
    placeholders = ",".join("?" for _ in call_ids)
    params = tuple(call_ids)

    with repo._connection() as conn:
        job_rows = conn.execute(
            f"""
            SELECT call_id, status, total_attempt_count
            FROM audit_jobs
            WHERE call_id IN ({placeholders})
            """,
            params,
        ).fetchall()
        findings_row = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM findings WHERE call_id IN ({placeholders})",
            params,
        ).fetchone()

    completed = 0
    failed = 0
    pending = 0
    retries = 0
    initial_queue_wait_ms: list[float] = []
    ingest_to_final_claim_ms: list[float] = []
    final_attempt_processing_ms: list[float] = []
    attempt_processing_ms_total: list[float] = []
    retry_backoff_wait_ms: list[float] = []
    e2e_turnaround_ms: list[float] = []

    for row in job_rows:
        call_id = str(row["call_id"])
        status = str(row["status"])
        if status == "COMPLETED":
            completed += 1
        elif status == "FAILED":
            failed += 1
        else:
            pending += 1

        attempts = int(row["total_attempt_count"])
        if attempts > 1:
            retries += attempts - 1

        submit_start = timings.submit_start_ns.get(call_id)
        submit_accept = timings.submit_accept_ns.get(call_id)
        first_claim = timings.first_claim_ns.get(call_id)
        final_claim = timings.final_worker_claim_ns.get(call_id)
        completed_ns = timings.completed_commit_ns.get(call_id)

        if submit_accept is not None and first_claim is not None:
            initial_queue_wait_ms.append(max(0.0, (first_claim - submit_accept) / 1e6))
        if submit_accept is not None and final_claim is not None:
            ingest_to_final_claim_ms.append(max(0.0, (final_claim - submit_accept) / 1e6))
        if submit_start is not None and completed_ns is not None:
            e2e_turnaround_ms.append(max(0.0, (completed_ns - submit_start) / 1e6))

        if status == "COMPLETED":
            final_dur = timings.final_attempt_duration_ms.get(call_id)
            if final_dur is not None:
                final_attempt_processing_ms.append(final_dur)

        recorded_attempts = timings.attempt_durations_ms.get(call_id)
        if (
            status == "COMPLETED"
            and recorded_attempts is not None
            and len(recorded_attempts) == attempts
        ):
            attempt_processing_ms_total.append(sum(recorded_attempts))

        backoff_waits = timings.retry_backoff_waits_ms.get(call_id)
        if backoff_waits:
            retry_backoff_wait_ms.append(sum(backoff_waits))

    return _CollectedE2EMetrics(
        completed_count=completed,
        failed_count=failed,
        pending_count=pending,
        total_retry_attempts=retries,
        total_findings=int(findings_row["cnt"]) if findings_row is not None else 0,
        initial_queue_wait_ms=initial_queue_wait_ms,
        ingest_to_final_claim_ms=ingest_to_final_claim_ms,
        final_attempt_processing_ms=final_attempt_processing_ms,
        attempt_processing_ms_total=attempt_processing_ms_total,
        retry_backoff_wait_ms=retry_backoff_wait_ms,
        e2e_turnaround_ms=e2e_turnaround_ms,
    )


def _build_e2e_result(
    *,
    name: str,
    workload_mode: str,
    client_concurrency: int,
    warmup_count: int,
    requested_rate_cps: float | None,
    calls_submitted: int,
    accepted_201: int,
    recovered_expired_leases: int,
    startup_s: float,
    sub_s: float,
    drain_s: float,
    active_wall_s: float,
    teardown_s: float,
    total_exp_s: float,
    active_cpu_seconds: float,
    http_latencies_ms: list[float],
    collected: _CollectedE2EMetrics,
    memory: MemoryMeasurement,
) -> EndToEndBenchmarkResult:
    return EndToEndBenchmarkResult(
        name=name,
        workload_mode=workload_mode,
        worker_count=1,
        client_concurrency=client_concurrency,
        warmup_calls_count=warmup_count,
        requested_rate_cps=requested_rate_cps,
        achieved_submission_rate_cps=round(calls_submitted / sub_s, 2),
        calls_submitted=calls_submitted,
        calls_accepted_201=accepted_201,
        calls_completed=collected.completed_count,
        calls_failed=collected.failed_count,
        calls_pending_at_end=collected.pending_count,
        total_findings=collected.total_findings,
        total_retry_attempts=collected.total_retry_attempts,
        recovered_expired_leases=recovered_expired_leases,
        startup_and_warmup_seconds=startup_s,
        active_submission_seconds=round(sub_s, 4),
        queue_drain_seconds=round(drain_s, 4),
        active_wall_seconds=round(active_wall_s, 4),
        teardown_seconds=teardown_s,
        total_experiment_wall_seconds=total_exp_s,
        active_cpu_seconds=active_cpu_seconds,
        effective_completion_throughput_cps=round(
            collected.completed_count / active_wall_s, 2
        ),
        http_ingest_latency_ms=compute_latency_summary(http_latencies_ms),
        initial_queue_wait_ms=compute_latency_summary(
            collected.initial_queue_wait_ms,
            unavailable_reason="Unavailable: no initial worker claim timings recorded.",
        ),
        ingest_to_final_claim_ms=compute_latency_summary(
            collected.ingest_to_final_claim_ms,
            unavailable_reason="Unavailable: no final worker claim timings recorded.",
        ),
        final_attempt_processing_ms=compute_latency_summary(
            collected.final_attempt_processing_ms,
            unavailable_reason="Unavailable: no completed attempt processing durations recorded.",
        ),
        attempt_processing_ms_total=compute_latency_summary(
            collected.attempt_processing_ms_total,
            unavailable_reason=(
                "Unavailable: cumulative duration requires recorded durations for every "
                "attempt (unavailable when crashed/unrecorded attempts exist)."
            ),
        ),
        retry_backoff_wait_ms=compute_latency_summary(
            collected.retry_backoff_wait_ms,
            unavailable_reason="Unavailable: no fail_job retry backoff cycles executed in this run.",
        ),
        end_to_end_turnaround_ms=compute_latency_summary(
            collected.e2e_turnaround_ms,
            unavailable_reason="Unavailable: no completed end-to-end turnaround timings recorded.",
        ),
        memory=memory,
    )


def _run_paced_e2e_benchmark(
    *,
    name: str,
    workload_mode: str,
    rate_cps: float,
    warmup_count: int,
    conversations: list[Conversation],
    policy_path: Path,
    config: BenchmarkConfig,
    rng: random.Random,
) -> EndToEndBenchmarkResult:
    payloads = [conv.model_dump(mode="json") for conv in conversations]
    active_ids = {conv.call_id for conv in conversations}
    timings = _MonotonicJobTimings(active_call_ids=active_ids)
    http_latencies_ms: list[float] = []
    accepted_201 = 0

    with tempfile.TemporaryDirectory(prefix=f"vg_bench_{workload_mode}_") as tmp_dir:
        db_path = Path(tmp_dir) / "bench.db"
        app = create_app(
            db_path=db_path,
            policy_path=policy_path,
            enable_worker=True,
            worker_poll_interval_seconds=config.worker_poll_interval_seconds,
            worker_lease_duration_seconds=max(config.lease_duration_seconds, 10.0),
            worker_base_backoff_seconds=config.base_backoff_seconds,
        )

        startup_start_ns = time.perf_counter_ns()
        with TestClient(app) as client:
            repo: SQLiteCallRepository = app.state.repository
            _attach_monotonic_worker_instrumentation(repo, timings)
            _warmup_e2e_pipeline(
                client, repo, tag=workload_mode.upper(), warmup_count=warmup_count, rng=rng
            )
            startup_end_ns = time.perf_counter_ns()

            with _measure_active_resources() as res:
                phase_start_ns = time.perf_counter_ns()
                phase_start_s = phase_start_ns / 1e9

                for idx, payload in enumerate(payloads):
                    target_offset_s = (idx + 1) / rate_cps
                    sleep_for = (phase_start_s + target_offset_s) - time.perf_counter()
                    if sleep_for > 0:
                        time.sleep(sleep_for)

                    call_id = payload["call_id"]
                    t0_ns = time.perf_counter_ns()
                    resp = client.post("/v1/calls", json=payload)
                    t1_ns = time.perf_counter_ns()
                    if resp.status_code != 201:
                        raise RuntimeError(
                            f"Unexpected ingest status {resp.status_code} for {call_id}"
                        )
                    timings.submit_start_ns[call_id] = t0_ns
                    timings.submit_accept_ns[call_id] = t1_ns
                    http_latencies_ms.append((t1_ns - t0_ns) / 1e6)
                    accepted_201 += 1

                submit_end_ns = time.perf_counter_ns()
                _wait_for_call_set_terminal(
                    repo,
                    call_ids=active_ids,
                    timeout_seconds=max(30.0, len(payloads) * 0.5),
                )
                drain_end_ns = time.perf_counter_ns()

            collected = _collect_e2e_metrics_for_calls(repo, timings=timings)
            teardown_start_ns = time.perf_counter_ns()
        teardown_end_ns = time.perf_counter_ns()

    startup_s = round((startup_end_ns - startup_start_ns) / 1e9, 4)
    sub_s = max((submit_end_ns - phase_start_ns) / 1e9, 1e-9)
    drain_s = max(0.0, (drain_end_ns - submit_end_ns) / 1e9)
    active_wall_s = max((drain_end_ns - phase_start_ns) / 1e9, 1e-9)
    teardown_s = round((teardown_end_ns - teardown_start_ns) / 1e9, 4)
    total_exp_s = round(startup_s + active_wall_s + teardown_s, 4)
    assert res.memory is not None

    return _build_e2e_result(
        name=name,
        workload_mode=workload_mode,
        client_concurrency=1,
        warmup_count=warmup_count,
        requested_rate_cps=round(rate_cps, 4),
        calls_submitted=len(payloads),
        accepted_201=accepted_201,
        recovered_expired_leases=0,
        startup_s=startup_s,
        sub_s=sub_s,
        drain_s=drain_s,
        active_wall_s=active_wall_s,
        teardown_s=teardown_s,
        total_exp_s=total_exp_s,
        active_cpu_seconds=res.cpu_seconds,
        http_latencies_ms=http_latencies_ms,
        collected=collected,
        memory=res.memory,
    )


def _run_burst_e2e_benchmark(
    *,
    warmup_count: int,
    conversations: list[Conversation],
    policy_path: Path,
    config: BenchmarkConfig,
    rng: random.Random,
) -> EndToEndBenchmarkResult:
    payloads = [conv.model_dump(mode="json") for conv in conversations]
    active_ids = {conv.call_id for conv in conversations}
    timings = _MonotonicJobTimings(active_call_ids=active_ids)
    http_latencies_ms: list[float] = []
    accepted_201 = 0
    results_lock = threading.Lock()

    with tempfile.TemporaryDirectory(prefix="vg_bench_burst_") as tmp_dir:
        db_path = Path(tmp_dir) / "bench_burst.db"
        app = create_app(
            db_path=db_path,
            policy_path=policy_path,
            enable_worker=True,
            worker_poll_interval_seconds=config.worker_poll_interval_seconds,
            worker_lease_duration_seconds=max(config.lease_duration_seconds, 10.0),
            worker_base_backoff_seconds=config.base_backoff_seconds,
        )

        startup_start_ns = time.perf_counter_ns()
        with TestClient(app) as client:
            repo: SQLiteCallRepository = app.state.repository
            _attach_monotonic_worker_instrumentation(repo, timings)
            _warmup_e2e_pipeline(
                client, repo, tag="BURST", warmup_count=warmup_count, rng=rng
            )
            startup_end_ns = time.perf_counter_ns()

            with _measure_active_resources() as res:
                phase_start_ns = time.perf_counter_ns()

                def submit_one(payload: dict) -> None:
                    nonlocal accepted_201
                    call_id = payload["call_id"]
                    t0_ns = time.perf_counter_ns()
                    resp = client.post("/v1/calls", json=payload)
                    t1_ns = time.perf_counter_ns()
                    if resp.status_code != 201:
                        raise RuntimeError(
                            f"Burst ingest failed {resp.status_code} for {call_id}"
                        )
                    with results_lock:
                        timings.submit_start_ns[call_id] = t0_ns
                        timings.submit_accept_ns[call_id] = t1_ns
                        http_latencies_ms.append((t1_ns - t0_ns) / 1e6)
                        accepted_201 += 1

                with ThreadPoolExecutor(max_workers=config.burst_concurrency) as pool:
                    list(pool.map(submit_one, payloads))

                submit_end_ns = time.perf_counter_ns()
                _wait_for_call_set_terminal(
                    repo,
                    call_ids=active_ids,
                    timeout_seconds=max(45.0, len(payloads) * 0.5),
                )
                drain_end_ns = time.perf_counter_ns()

            collected = _collect_e2e_metrics_for_calls(repo, timings=timings)
            teardown_start_ns = time.perf_counter_ns()
        teardown_end_ns = time.perf_counter_ns()

    startup_s = round((startup_end_ns - startup_start_ns) / 1e9, 4)
    sub_s = max((submit_end_ns - phase_start_ns) / 1e9, 1e-9)
    drain_s = max(0.0, (drain_end_ns - submit_end_ns) / 1e9)
    active_wall_s = max((drain_end_ns - phase_start_ns) / 1e9, 1e-9)
    teardown_s = round((teardown_end_ns - teardown_start_ns) / 1e9, 4)
    total_exp_s = round(startup_s + active_wall_s + teardown_s, 4)
    assert res.memory is not None

    return _build_e2e_result(
        name="e2e_concurrent_burst",
        workload_mode="concurrent_burst",
        client_concurrency=config.burst_concurrency,
        warmup_count=warmup_count,
        requested_rate_cps=None,
        calls_submitted=len(payloads),
        accepted_201=accepted_201,
        recovered_expired_leases=0,
        startup_s=startup_s,
        sub_s=sub_s,
        drain_s=drain_s,
        active_wall_s=active_wall_s,
        teardown_s=teardown_s,
        total_exp_s=total_exp_s,
        active_cpu_seconds=res.cpu_seconds,
        http_latencies_ms=http_latencies_ms,
        collected=collected,
        memory=res.memory,
    )


class _TransientFaultInjectingAuditService:
    """Delegate wrapping AuditService to fail once per call_id for retry benchmarking."""

    def __init__(
        self,
        inner: AuditService,
        fail_once_call_ids: set[str],
        *,
        pre_failure_delay_seconds: float = 0.0,
    ) -> None:
        self._inner = inner
        self._fail_once_call_ids = set(fail_once_call_ids)
        self._pre_failure_delay_seconds = pre_failure_delay_seconds
        self._failed_already: set[str] = set()
        self._lock = threading.Lock()

    def run_audit(self, call_id: str) -> AuditRunResponse:
        with self._lock:
            should_fail = (
                call_id in self._fail_once_call_ids
                and call_id not in self._failed_already
            )
            if should_fail:
                self._failed_already.add(call_id)
        if should_fail:
            if self._pre_failure_delay_seconds > 0:
                time.sleep(self._pre_failure_delay_seconds)
            raise TimeoutError("Simulated transient backend timeout during benchmark")
        return self._inner.run_audit(call_id)


def _run_retry_and_recovery_benchmark(
    *,
    warmup_count: int,
    expired_lease_conversations: list[Conversation],
    transient_retry_conversations: list[Conversation],
    policy_path: Path,
    config: BenchmarkConfig,
    rng: random.Random,
    pre_failure_delay_seconds: float = 0.0,
) -> EndToEndBenchmarkResult:
    expired_payloads = [conv.model_dump(mode="json") for conv in expired_lease_conversations]
    retry_payloads = [conv.model_dump(mode="json") for conv in transient_retry_conversations]
    all_payloads = expired_payloads + retry_payloads
    expired_ids = {conv.call_id for conv in expired_lease_conversations}
    transient_ids = {conv.call_id for conv in transient_retry_conversations}
    active_ids = expired_ids | transient_ids

    timings = _MonotonicJobTimings(active_call_ids=active_ids)
    http_latencies_ms: list[float] = []
    accepted_201 = 0
    recovered_targets = 0
    short_lease = min(config.lease_duration_seconds, 0.08)

    with tempfile.TemporaryDirectory(prefix="vg_bench_retry_") as tmp_dir:
        db_path = Path(tmp_dir) / "bench_retry.db"
        app = create_app(
            db_path=db_path,
            policy_path=policy_path,
            enable_worker=False,
            max_job_attempts=3,
        )

        startup_start_ns = time.perf_counter_ns()
        with TestClient(app) as client:
            repo: SQLiteCallRepository = app.state.repository
            audit_service: AuditService = app.state.audit_service
            _attach_monotonic_worker_instrumentation(repo, timings)

            wrapped_service = _TransientFaultInjectingAuditService(
                audit_service,
                transient_ids,
                pre_failure_delay_seconds=pre_failure_delay_seconds,
            )
            worker = AuditWorker(
                repository=repo,
                audit_service=wrapped_service,  # type: ignore[arg-type]
                worker_id="bench-recovery-worker",
                poll_interval_seconds=config.worker_poll_interval_seconds,
                lease_duration_seconds=config.lease_duration_seconds,
                recovery_interval_seconds=max(0.02, short_lease / 2.0),
                base_backoff_seconds=config.base_backoff_seconds,
                max_backoff_seconds=max(config.base_backoff_seconds * 4.0, 0.2),
            )
            app.state.audit_worker = worker
            worker.start()
            _warmup_e2e_pipeline(
                client, repo, tag="RETRY", warmup_count=warmup_count, rng=rng
            )
            worker.stop(timeout=5.0)
            app.state.audit_worker = None
            startup_end_ns = time.perf_counter_ns()

            try:
                with _measure_active_resources() as res:
                    phase_start_ns = time.perf_counter_ns()

                    for payload in expired_payloads:
                        call_id = payload["call_id"]
                        t0_ns = time.perf_counter_ns()
                        resp = client.post("/v1/calls", json=payload)
                        t1_ns = time.perf_counter_ns()
                        if resp.status_code != 201:
                            raise RuntimeError(f"Retry bench ingest failed: {resp.status_code}")
                        timings.submit_start_ns[call_id] = t0_ns
                        timings.submit_accept_ns[call_id] = t1_ns
                        http_latencies_ms.append((t1_ns - t0_ns) / 1e6)
                        accepted_201 += 1

                        claimed = repo.claim_next_job(
                            worker_id="crashed-bench-worker",
                            now=datetime.now(timezone.utc).isoformat(),
                            lease_duration_seconds=short_lease,
                        )
                        if claimed is not None:
                            recovered_targets += 1

                    app.state.audit_worker = worker
                    worker.start()
                    for payload in retry_payloads:
                        call_id = payload["call_id"]
                        t0_ns = time.perf_counter_ns()
                        resp = client.post("/v1/calls", json=payload)
                        t1_ns = time.perf_counter_ns()
                        if resp.status_code != 201:
                            raise RuntimeError(f"Retry bench ingest failed: {resp.status_code}")
                        timings.submit_start_ns[call_id] = t0_ns
                        timings.submit_accept_ns[call_id] = t1_ns
                        http_latencies_ms.append((t1_ns - t0_ns) / 1e6)
                        accepted_201 += 1

                    submit_end_ns = time.perf_counter_ns()
                    _wait_for_call_set_terminal(
                        repo,
                        call_ids=active_ids,
                        timeout_seconds=max(30.0, len(all_payloads) * 1.0),
                    )
                    drain_end_ns = time.perf_counter_ns()
            finally:
                teardown_start_ns = time.perf_counter_ns()
                app.state.audit_worker = None
                worker.stop(timeout=5.0)

            collected = _collect_e2e_metrics_for_calls(repo, timings=timings)
        teardown_end_ns = time.perf_counter_ns()

    startup_s = round((startup_end_ns - startup_start_ns) / 1e9, 4)
    sub_s = max((submit_end_ns - phase_start_ns) / 1e9, 1e-9)
    drain_s = max(0.0, (drain_end_ns - submit_end_ns) / 1e9)
    active_wall_s = max((drain_end_ns - phase_start_ns) / 1e9, 1e-9)
    teardown_s = round((teardown_end_ns - teardown_start_ns) / 1e9, 4)
    total_exp_s = round(startup_s + active_wall_s + teardown_s, 4)
    assert res.memory is not None

    return _build_e2e_result(
        name="e2e_retry_and_lease_recovery",
        workload_mode="retry_and_lease_recovery",
        client_concurrency=1,
        warmup_count=warmup_count,
        requested_rate_cps=None,
        calls_submitted=len(all_payloads),
        accepted_201=accepted_201,
        recovered_expired_leases=recovered_targets,
        startup_s=startup_s,
        sub_s=sub_s,
        drain_s=drain_s,
        active_wall_s=active_wall_s,
        teardown_s=teardown_s,
        total_exp_s=total_exp_s,
        active_cpu_seconds=res.cpu_seconds,
        http_latencies_ms=http_latencies_ms,
        collected=collected,
        memory=res.memory,
    )


def run_benchmarks(
    config: BenchmarkConfig | None = None,
    *,
    policy_path: str | Path = "config/policies.yaml",
) -> BenchmarkReport:
    """Execute reproducible direct PolicyEngine and isolated end-to-end SQLite benchmarks."""
    cfg = config or BenchmarkConfig()
    resolved_policy_path = Path(policy_path)
    policy_set = load_policy_config(resolved_policy_path)
    policy_hash = compute_policy_hash(policy_set)
    engine = PolicyEngine(policy_set=policy_set)

    rng = random.Random(cfg.seed)
    e2e_warmup_count = min(cfg.warmup_calls, 3)

    direct_std_warmup = [
        generate_benchmark_conversation(tag="WARMUP-DIRECT", index=i, rng=rng, event_count=8)
        for i in range(1, cfg.warmup_calls + 1)
    ]
    direct_std_convs = [
        generate_benchmark_conversation(tag="DIRECT", index=i, rng=rng, event_count=8)
        for i in range(1, cfg.direct_calls + 1)
    ]

    direct_large_warmup = [
        generate_benchmark_conversation(
            tag="WARMUP-LARGE",
            index=i,
            rng=rng,
            event_count=cfg.large_events_per_call,
        )
        for i in range(1, cfg.warmup_calls + 1)
    ]
    direct_large_convs = [
        generate_benchmark_conversation(
            tag="LARGE",
            index=i,
            rng=rng,
            event_count=cfg.large_events_per_call,
        )
        for i in range(1, cfg.large_calls + 1)
    ]

    target_count = max(1, round(cfg.target_rate_cps * cfg.target_duration_seconds))
    target_convs = [
        generate_benchmark_conversation(tag="TARGET", index=i, rng=rng, event_count=8)
        for i in range(1, target_count + 1)
    ]

    tenx_count = max(1, round(cfg.tenx_rate_cps * cfg.tenx_duration_seconds))
    tenx_convs = [
        generate_benchmark_conversation(tag="TENX", index=i, rng=rng, event_count=8)
        for i in range(1, tenx_count + 1)
    ]

    burst_convs = [
        generate_benchmark_conversation(tag="BURST", index=i, rng=rng, event_count=8)
        for i in range(1, cfg.burst_calls + 1)
    ]

    expired_lease_convs = [
        generate_benchmark_conversation(tag="LEASEEXP", index=i, rng=rng, event_count=8)
        for i in range(1, cfg.retry_expired_lease_calls + 1)
    ]
    transient_retry_convs = [
        generate_benchmark_conversation(tag="RETRY", index=i, rng=rng, event_count=8)
        for i in range(1, cfg.retry_calls + 1)
    ]

    direct_results = [
        _run_direct_benchmark(
            name="direct_policy_engine_standard",
            warmup_conversations=direct_std_warmup,
            conversations=direct_std_convs,
            engine=engine,
        ),
        _run_direct_benchmark(
            name="direct_policy_engine_large_conversations",
            warmup_conversations=direct_large_warmup,
            conversations=direct_large_convs,
            engine=engine,
        ),
    ]

    e2e_results = [
        _run_paced_e2e_benchmark(
            name="e2e_target_rate_1_16_cps",
            workload_mode="paced_target_rate",
            rate_cps=cfg.target_rate_cps,
            warmup_count=e2e_warmup_count,
            conversations=target_convs,
            policy_path=resolved_policy_path,
            config=cfg,
            rng=rng,
        ),
        _run_paced_e2e_benchmark(
            name="e2e_10x_rate_11_6_cps",
            workload_mode="paced_10x_rate",
            rate_cps=cfg.tenx_rate_cps,
            warmup_count=e2e_warmup_count,
            conversations=tenx_convs,
            policy_path=resolved_policy_path,
            config=cfg,
            rng=rng,
        ),
        _run_burst_e2e_benchmark(
            warmup_count=e2e_warmup_count,
            conversations=burst_convs,
            policy_path=resolved_policy_path,
            config=cfg,
            rng=rng,
        ),
        _run_retry_and_recovery_benchmark(
            warmup_count=e2e_warmup_count,
            expired_lease_conversations=expired_lease_convs,
            transient_retry_conversations=transient_retry_convs,
            policy_path=resolved_policy_path,
            config=cfg,
            rng=rng,
        ),
    ]

    env = EnvironmentMetadata(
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

    metric_definitions = {
        "achieved_submission_rate_cps": (
            "calls_submitted / active_submission_seconds (perf_counter_ns window from "
            "first active submission after warmup to final HTTP 201 acceptance; paced runs "
            "space arrivals across (idx + 1) / requested_rate_cps)."
        ),
        "effective_completion_throughput_cps": (
            "calls_completed / active_wall_seconds (active window from first active submission "
            "to terminal job completion; excludes startup/warmup, metrics query, and teardown; "
            "paced modes reflect arrival pacing when worker keeps up)."
        ),
        "http_ingest_latency_ms": (
            "(submit_accept_ns - submit_start_ns) / 1e6 measured via time.perf_counter_ns()."
        ),
        "initial_queue_wait_ms": (
            "(first_claim_ns - submit_accept_ns) / 1e6 measured via time.perf_counter_ns(); "
            "pure queue wait prior to the initial worker claim (excludes failed attempts, backoff, and lease recovery)."
        ),
        "ingest_to_final_claim_ms": (
            "(final_worker_claim_ns - submit_accept_ns) / 1e6 measured via time.perf_counter_ns(); "
            "equals initial_queue_wait_ms on first-attempt completion and includes failed attempts, backoff, "
            "and recovery delays when retries occur."
        ),
        "final_attempt_processing_ms": (
            "Measured AuditWorker processing duration of the final successful AuditService.run_audit() attempt only."
        ),
        "attempt_processing_ms_total": (
            "Cumulative measured execution duration across all attempts for completed jobs where every attempt "
            "duration was observed (calls with incomplete/crashed attempts are excluded rather than estimated)."
        ),
        "retry_backoff_wait_ms": (
            "Explicitly measured interval between fail_job(..., status='PENDING') invocation "
            "(matching the next_run_at scheduling clock origin) and subsequent worker "
            "claim_next_job via time.perf_counter_ns(); includes configured retry backoff, "
            "SQLite lock/commit latency, worker polling interval, and thread scheduling overhead "
            "(marked unavailable when zero backoff cycles occurred)."
        ),
        "end_to_end_turnaround_ms": (
            "(completed_commit_ns - submit_start_ns) / 1e6 measured purely via time.perf_counter_ns()."
        ),
        "percentile_status_conventions": (
            f"Reporting-volume conventions (not statistical distribution-free guarantees): "
            f"unavailable (n=0); exploratory (P50 n<{MIN_P50_CONVENTION_SAMPLES}, "
            f"P95/P99 n<{MIN_P95_PRELIMINARY_SAMPLES}); preliminary (P95 {MIN_P95_PRELIMINARY_SAMPLES}..{MIN_P95_CONVENTION_SAMPLES - 1}, "
            f"P99 {MIN_P99_PRELIMINARY_SAMPLES}..{MIN_P99_CONVENTION_SAMPLES - 1}); "
            f"minimum_sample_count_met (P50>={MIN_P50_CONVENTION_SAMPLES}, P95>={MIN_P95_CONVENTION_SAMPLES}, "
            f"P99>={MIN_P99_CONVENTION_SAMPLES})."
        ),
        "active_cpu_seconds": (
            "(process_time_ns_end - process_time_ns_start) / 1e9 over the exact same boundary as active_wall_seconds."
        ),
        "process_memory.observed_peak_rss_bytes": (
            "Maximum WorkingSetSize observed across 10ms periodic samples + boundary checks during the active phase."
        ),
    }

    notes = [
        (
            "100,000 calls/day (~1.16 calls/sec) is a workload design baseline target, "
            "not a verified multi-node production SLA."
        ),
        (
            "End-to-end workloads run in-process via FastAPI TestClient against isolated "
            "temporary SQLite files with 1 AuditWorker; external TCP/TLS overhead is outside scope."
        ),
        (
            "tracemalloc metrics track Python heap allocations only and are isolated from "
            "sampled per-phase OS WorkingSetSize (RSS) measurements."
        ),
        (
            "Percentile status labels reflect sample-count reporting conventions only and "
            "do not constitute confidence intervals or mathematical adequacy guarantees."
        ),
    ]

    return BenchmarkReport(
        environment=env,
        config=cfg,
        metric_definitions=metric_definitions,
        direct_benchmarks=direct_results,
        end_to_end_benchmarks=e2e_results,
        notes=notes,
    )


def write_benchmark_report(
    report: BenchmarkReport,
    *,
    json_path: str | Path,
) -> Path:
    """Persist benchmark report JSON cleanly to disk."""
    target = Path(json_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m avira.evaluation.benchmark",
        description="Run reproducible AVIRA direct and end-to-end performance benchmarks.",
    )
    parser.add_argument("--policies", default="config/policies.yaml")
    parser.add_argument(
        "--json-out",
        default="data/eval/reports/benchmark_report_v3.json",
    )
    parser.add_argument("--seed", type=int, default=DEFAULT_WORKLOAD_SEED)
    parser.add_argument("--warmup-calls", type=int, default=5)
    parser.add_argument("--direct-calls", type=int, default=600)
    parser.add_argument("--large-calls", type=int, default=100)
    parser.add_argument("--large-events", type=int, default=80)
    parser.add_argument("--target-duration", type=float, default=12.0)
    parser.add_argument("--tenx-duration", type=float, default=10.0)
    parser.add_argument("--burst-calls", type=int, default=150)
    parser.add_argument("--burst-concurrency", type=int, default=8)
    parser.add_argument("--retry-calls", type=int, default=12)
    parser.add_argument("--expired-lease-calls", type=int, default=6)
    args = parser.parse_args(argv)

    cfg = BenchmarkConfig(
        seed=args.seed,
        warmup_calls=args.warmup_calls,
        direct_calls=args.direct_calls,
        large_calls=args.large_calls,
        large_events_per_call=args.large_events,
        target_duration_seconds=args.target_duration,
        tenx_duration_seconds=args.tenx_duration,
        burst_calls=args.burst_calls,
        burst_concurrency=args.burst_concurrency,
        retry_calls=args.retry_calls,
        retry_expired_lease_calls=args.expired_lease_calls,
    )
    report = run_benchmarks(cfg, policy_path=args.policies)
    write_benchmark_report(report, json_path=args.json_out)
    print(report.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
