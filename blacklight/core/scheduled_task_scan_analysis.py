from dataclasses import dataclass

from blacklight.core.scheduled_task_change_analysis import (
    ScheduledTaskChangeAnalysis,
    ScheduledTaskChangeCategory,
    analyze_scheduled_task_change,
)
from blacklight.core.scheduled_task_compare import (
    compare_scheduled_task_sets,
)
from blacklight.models.scan import ScanSnapshot
from blacklight.models.scheduled_task import (
    ScheduledTaskComparison,
)


@dataclass(frozen=True)
class ScheduledTaskScanChange:
    comparison: ScheduledTaskComparison
    analysis: ScheduledTaskChangeAnalysis


def analyze_scheduled_task_scan_change(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> tuple[ScheduledTaskScanChange, ...]:
    if (
        baseline.metadata.machine_id
        != current.metadata.machine_id
    ):
        raise ValueError(
            "Scheduled task scan comparison "
            "requires scans from the same machine."
        )

    comparisons = compare_scheduled_task_sets(
        baseline.scheduled_tasks,
        current.scheduled_tasks,
    )

    return tuple(
        ScheduledTaskScanChange(
            comparison=comparison,
            analysis=analyze_scheduled_task_change(
                comparison
            ),
        )
        for comparison in comparisons
    )


def get_scheduled_task_runtime_changes(
    changes: tuple[
        ScheduledTaskScanChange,
        ...
    ],
) -> tuple[
    ScheduledTaskScanChange,
    ...
]:
    return tuple(
        change
        for change in changes
        if (
            change.analysis.category
            == ScheduledTaskChangeCategory.RUNTIME_ONLY
        )
    )


def get_scheduled_task_configuration_changes(
    changes: tuple[
        ScheduledTaskScanChange,
        ...
    ],
) -> tuple[
    ScheduledTaskScanChange,
    ...
]:
    return tuple(
        change
        for change in changes
        if change.analysis.category in {
            ScheduledTaskChangeCategory.ADDED,
            ScheduledTaskChangeCategory.REMOVED,
            ScheduledTaskChangeCategory.CONFIGURATION,
        }
    )


def get_scheduled_task_meaningful_changes(
    changes: tuple[
        ScheduledTaskScanChange,
        ...
    ],
) -> tuple[
    ScheduledTaskScanChange,
    ...
]:
    return tuple(
        change
        for change in changes
        if (
            change.analysis.category
            != ScheduledTaskChangeCategory.UNCHANGED
        )
    )
