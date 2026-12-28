from dataclasses import dataclass

from blacklight.core.startup_entry_compare import (
    compare_startup_entry_sets,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.scan import ScanSnapshot
from blacklight.models.startup_entry import (
    StartupEntryComparison,
)


@dataclass(frozen=True)
class StartupEntryScanChange:
    comparison: StartupEntryComparison


def analyze_startup_entry_scan_change(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> tuple[StartupEntryScanChange, ...]:
    if (
        baseline.metadata.machine_id
        != current.metadata.machine_id
    ):
        raise ValueError(
            "Startup entry scan comparison requires "
            "scans from the same machine."
        )

    comparisons = compare_startup_entry_sets(
        baseline.startup_entries,
        current.startup_entries,
    )

    return tuple(
        StartupEntryScanChange(
            comparison=comparison,
        )
        for comparison in comparisons
    )


def get_startup_entry_scan_changes(
    changes: tuple[
        StartupEntryScanChange,
        ...
    ],
) -> tuple[
    StartupEntryScanChange,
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
