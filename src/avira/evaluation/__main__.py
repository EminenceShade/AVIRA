import argparse
import sys

from avira.evaluation.runner import (
    evaluate_dataset_file,
    write_evaluation_reports,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m avira.evaluation",
        description="Run AVIRA deterministic evaluation against a labelled dataset.",
    )
    parser.add_argument(
        "--dataset",
        required=True,
        help="Path to EvaluationDataset JSON file.",
    )
    parser.add_argument(
        "--policies",
        default="config/policies.yaml",
        help="Path to YAML policy configuration (default: config/policies.yaml).",
    )
    parser.add_argument(
        "--json-out",
        required=True,
        help="Output path for JSON evaluation report.",
    )
    parser.add_argument(
        "--csv-out",
        required=True,
        help="Output path for CSV metrics summary.",
    )
    parser.add_argument(
        "--mismatches-csv-out",
        default=None,
        help="Optional output path for CSV false-positive/false-negative diagnostics.",
    )
    args = parser.parse_args(argv)

    report = evaluate_dataset_file(args.dataset, policy_path=args.policies)
    write_evaluation_reports(
        report,
        json_path=args.json_out,
        csv_path=args.csv_out,
        mismatches_csv_path=args.mismatches_csv_out,
    )
    print(report.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
