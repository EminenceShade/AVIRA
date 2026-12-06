from importlib import import_module

from avira.evaluation.dataset import (
    DatasetMetadata,
    DatasetSplit,
    EvaluationDataset,
    EvaluationScenario,
    ExpectedFindingSpec,
    ScenarioStratum,
    compute_scenarios_sha256,
    compute_structural_fingerprint,
    load_evaluation_dataset,
    save_evaluation_dataset,
    validate_disjoint_splits,
)
from avira.evaluation.generator import (
    DEV_SEED,
    DEV_STRATUM_COUNTS,
    HOLDOUT_SEED,
    HOLDOUT_STRATUM_COUNTS,
    generate_and_save_splits,
    generate_dataset,
)
from avira.evaluation.runner import (
    ConfusionMatrix,
    EvaluationReport,
    FindingLevelMetrics,
    MismatchExample,
    ScenarioLevelMetrics,
    SliceEvaluationMetrics,
    SliceMatchResult,
    evaluate_dataset,
    evaluate_dataset_file,
    match_findings_for_slice,
    write_evaluation_reports,
)

_BENCHMARK_EXPORTS = frozenset(
    {
        "BenchmarkConfig",
        "BenchmarkReport",
        "DEFAULT_WORKLOAD_SEED",
        "DirectBenchmarkResult",
        "EndToEndBenchmarkResult",
        "EnvironmentMetadata",
        "LatencySummary",
        "MemoryMeasurement",
        "PercentileEstimate",
        "ProcessMemoryMetrics",
        "TARGET_BASELINE_AVG_CPS",
        "TARGET_BASELINE_CALLS_PER_DAY",
        "TracemallocMemoryMetrics",
        "compute_latency_summary",
        "generate_benchmark_conversation",
        "read_process_memory_snapshot",
        "run_benchmarks",
        "write_benchmark_report",
    }
)


def __getattr__(name: str) -> object:
    if name in _BENCHMARK_EXPORTS:
        module = import_module("avira.evaluation.benchmark")
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "BenchmarkConfig",
    "BenchmarkReport",
    "ConfusionMatrix",
    "DEFAULT_WORKLOAD_SEED",
    "DEV_SEED",
    "DEV_STRATUM_COUNTS",
    "DatasetMetadata",
    "DatasetSplit",
    "DirectBenchmarkResult",
    "EndToEndBenchmarkResult",
    "EnvironmentMetadata",
    "EvaluationDataset",
    "EvaluationReport",
    "EvaluationScenario",
    "ExpectedFindingSpec",
    "FindingLevelMetrics",
    "HOLDOUT_SEED",
    "HOLDOUT_STRATUM_COUNTS",
    "LatencySummary",
    "MemoryMeasurement",
    "MismatchExample",
    "PercentileEstimate",
    "ProcessMemoryMetrics",
    "ScenarioLevelMetrics",
    "ScenarioStratum",
    "SliceEvaluationMetrics",
    "SliceMatchResult",
    "TARGET_BASELINE_AVG_CPS",
    "TARGET_BASELINE_CALLS_PER_DAY",
    "TracemallocMemoryMetrics",
    "compute_latency_summary",
    "compute_scenarios_sha256",
    "compute_structural_fingerprint",
    "evaluate_dataset",
    "evaluate_dataset_file",
    "generate_and_save_splits",
    "generate_benchmark_conversation",
    "generate_dataset",
    "load_evaluation_dataset",
    "match_findings_for_slice",
    "read_process_memory_snapshot",
    "run_benchmarks",
    "save_evaluation_dataset",
    "validate_disjoint_splits",
    "write_benchmark_report",
    "write_evaluation_reports",
]
