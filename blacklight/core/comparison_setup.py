from dataclasses import dataclass
from pathlib import Path

from blacklight.core.baseline_lifecycle import (
    validate_baseline_scan,
)
from blacklight.models.baseline import BaselineRecord
from blacklight.models.scan import ScanSnapshot
from blacklight.storage.baseline_file import (
    load_baseline_record,
)
from blacklight.storage.scan_file import load_scan


@dataclass(frozen=True)
class LoadedComparisonBaseline:
    """Validated baseline selected for a comparison workflow."""

    baseline_directory: Path
    baseline_record: BaselineRecord
    baseline: ScanSnapshot


def load_comparison_baseline(
    baseline_directory: str | Path,
) -> LoadedComparisonBaseline:
    baseline_directory = Path(
        baseline_directory
    )

    baseline_record = load_baseline_record(
        baseline_directory
        / "baseline-record.json"
    )
    baseline = load_scan(
        baseline_directory
        / "scan.json"
    )

    # The setup screen represents a baseline Blacklight has already
    # loaded and validated. Later actions should use this exact
    # snapshot rather than silently reloading the path.
    validate_baseline_scan(
        baseline_record,
        baseline,
    )

    return LoadedComparisonBaseline(
        baseline_directory=baseline_directory,
        baseline_record=baseline_record,
        baseline=baseline,
    )
