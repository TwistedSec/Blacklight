from dataclasses import dataclass

from blacklight.core.run_key_compare import (
    compare_run_key_sets,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.run_key import RunKeyComparison
from blacklight.models.scan import ScanSnapshot


@dataclass(frozen=True)
class RunKeyScanChange:
    comparison: RunKeyComparison


def analyze_run_key_scan_change(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> tuple[RunKeyScanChange, ...]:
    if (
        baseline.metadata.machine_id
        != current.metadata.machine_id
    ):
        raise ValueError(
            "Run key scan comparison requires "
            "scans from the same machine."
        )

    comparisons = compare_run_key_sets(
        baseline.run_keys,
        current.run_keys,
    )

    return tuple(
        RunKeyScanChange(
            comparison=comparison,
        )
        for comparison in comparisons
    )


def get_run_key_scan_changes(
    changes: tuple[
        RunKeyScanChange,
        ...
    ],
) -> tuple[
    RunKeyScanChange,
    ...
]:
    return tuple(
        change
        for change in changes
        if (
            change.comparison.status
            != ComparisonStatus.UNCHANGED
        )
    )
