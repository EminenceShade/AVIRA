import os
from pathlib import Path
import tempfile
from typing import Union

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
import yaml

from avira.detection.base import DetectorPolicySpec
from avira.detection.models import FindingClassification, Severity

PolicyParamValue = Union[str, int, float, bool, list[str]]


class PolicyConfigurationError(ValueError):
    """Raised when policy YAML configuration cannot be safely parsed or validated."""


class PolicyConfig(BaseModel):
    """Declarative policy entry loaded safely from YAML (no code execution)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_id: str = Field(min_length=1)
    name: str = ""
    description: str = ""
    detector: str = Field(min_length=1)
    category: str | None = None
    enabled: bool = True
    severity: Severity = Severity.MEDIUM
    severity_overrides: dict[FindingClassification, Severity] = Field(
        default_factory=dict
    )
    params: dict[str, PolicyParamValue] = Field(default_factory=dict)

    def to_detector_spec(self, *, default_category: str) -> DetectorPolicySpec:
        return DetectorPolicySpec(
            policy_id=self.policy_id,
            category=self.category or default_category,
            severity=self.severity,
            severity_overrides=dict(self.severity_overrides),
            params=dict(self.params),
        )


class PolicySetConfig(BaseModel):
    """Top-level policy configuration document."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: str = Field(default="1.0", min_length=1)
    policies: list[PolicyConfig] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_unique_policy_ids(self) -> "PolicySetConfig":
        seen: set[str] = set()
        for policy in self.policies:
            if policy.policy_id in seen:
                raise ValueError(
                    f"Duplicate policy_id '{policy.policy_id}' in policy configuration."
                )
            seen.add(policy.policy_id)
        return self


def load_policy_config(path: str | Path) -> PolicySetConfig:
    """
    Safely load and strictly validate a YAML policy file via yaml.safe_load.
    Raises PolicyConfigurationError on IO, YAML syntax, or schema errors.
    """
    config_path = Path(path)
    try:
        raw_bytes = config_path.read_bytes()
    except OSError as exc:
        raise PolicyConfigurationError(
            f"Unable to read policy configuration file '{config_path}'."
        ) from exc

    return load_policy_config_from_bytes(raw_bytes, source_name=config_path)


def load_policy_config_from_bytes(
    raw_bytes: bytes,
    *,
    source_name: str | Path = "<memory>",
) -> PolicySetConfig:
    """Parse and strictly validate policy YAML bytes via yaml.safe_load."""
    try:
        raw_text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise PolicyConfigurationError(
            f"Unable to decode policy configuration file '{source_name}' as UTF-8."
        ) from exc

    try:
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise PolicyConfigurationError(
            f"Invalid YAML syntax in policy configuration '{source_name}'."
        ) from exc

    if not isinstance(parsed, dict):
        raise PolicyConfigurationError(
            "Policy configuration root must be a YAML mapping."
        )

    try:
        return PolicySetConfig.model_validate(parsed)
    except ValidationError as exc:
        raise PolicyConfigurationError(
            f"Invalid policy configuration schema in '{source_name}': {exc}"
        ) from exc


def dump_policy_config(policy_set: PolicySetConfig) -> str:
    """Serialize a validated PolicySetConfig cleanly to YAML text."""
    payload = policy_set.model_dump(mode="json")
    for policy in payload.get("policies", []):
        if not policy.get("params"):
            policy.pop("params", None)
        if not policy.get("severity_overrides"):
            policy.pop("severity_overrides", None)
        if not policy.get("name"):
            policy.pop("name", None)
        if not policy.get("description"):
            policy.pop("description", None)
        if policy.get("category") is None:
            policy.pop("category", None)
    return yaml.safe_dump(payload, sort_keys=False, allow_unicode=False)


def save_policy_config_atomic(
    path: str | Path, policy_set: PolicySetConfig
) -> bytes:
    """Validate, serialize, and atomically write policy YAML via temp file replacement."""
    config_path = Path(path)
    yaml_text = dump_policy_config(policy_set)
    raw_bytes = yaml_text.encode("utf-8")
    load_policy_config_from_bytes(raw_bytes, source_name=config_path)

    config_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{config_path.name}.",
        suffix=".tmp",
        dir=str(config_path.parent),
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, config_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return raw_bytes
