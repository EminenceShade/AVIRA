from avira.detection.authorization import AuthorizationDetector
from avira.detection.base import BaseDetector
from avira.detection.confirmation import ConfirmationDetector
from avira.detection.sensitive_data import SensitiveDataDetector
from avira.detection.tool_consistency import ToolConsistencyDetector


class DuplicateDetectorError(ValueError):
    """Raised when registering a detector type that is already registered."""


class UnknownDetectorError(KeyError):
    """Raised when referencing a detector type that has not been registered."""


class DetectorRegistry:
    """Explicit registry mapping detector_type names to detector instances."""

    def __init__(self) -> None:
        self._detectors: dict[str, BaseDetector] = {}

    def register(self, detector: BaseDetector) -> None:
        detector_type = detector.detector_type
        if detector_type in self._detectors:
            raise DuplicateDetectorError(
                f"Detector '{detector_type}' is already registered."
            )
        self._detectors[detector_type] = detector

    def get(self, detector_type: str) -> BaseDetector:
        try:
            return self._detectors[detector_type]
        except KeyError as exc:
            raise UnknownDetectorError(
                f"Detector '{detector_type}' is not registered."
            ) from exc

    def list_registered(self) -> list[str]:
        return sorted(self._detectors.keys())


def create_default_registry() -> DetectorRegistry:
    """Create a DetectorRegistry populated with all built-in deterministic detectors."""
    registry = DetectorRegistry()
    registry.register(AuthorizationDetector())
    registry.register(ConfirmationDetector())
    registry.register(ToolConsistencyDetector())
    registry.register(SensitiveDataDetector())
    return registry
