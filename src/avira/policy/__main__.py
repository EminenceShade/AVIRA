import argparse
import json
from pathlib import Path
import sys

from pydantic import ValidationError

from avira.policy.engine import PolicyEngine
from avira.policy.loader import PolicyConfigurationError
from avira.schemas import Conversation


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m avira.policy",
        description="Run AVIRA deterministic policy audit on conversation JSON.",
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Path to JSON file containing a Conversation or list of Conversations.",
    )
    parser.add_argument(
        "--policies",
        default="config/policies.yaml",
        help="Path to YAML policy configuration (default: config/policies.yaml).",
    )
    args = parser.parse_args(argv)

    input_path = Path(args.input)
    try:
        raw_text = input_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        print(
            f"Error: unable to read input file '{input_path}': {exc}",
            file=sys.stderr,
        )
        return 2

    try:
        raw_payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        print(
            f"Error: invalid JSON in '{input_path}' (line {exc.lineno}, column {exc.colno}).",
            file=sys.stderr,
        )
        return 2

    try:
        engine = PolicyEngine.from_yaml(args.policies)
        if isinstance(raw_payload, list):
            conversations = [
                Conversation.model_validate(item) for item in raw_payload
            ]
            reports = [
                engine.evaluate(conv).model_dump(mode="json")
                for conv in conversations
            ]
            print(json.dumps(reports, indent=2))
        else:
            conversation = Conversation.model_validate(raw_payload)
            report = engine.evaluate(conversation)
            print(report.model_dump_json(indent=2))
    except PolicyConfigurationError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except ValidationError as exc:
        error_summary = "; ".join(
            f"{'.'.join(str(part) for part in err['loc'])}: {err['msg']}"
            for err in exc.errors(include_url=False)
        )
        print(f"Error: invalid conversation payload ({error_summary})", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    sys.exit(main())
