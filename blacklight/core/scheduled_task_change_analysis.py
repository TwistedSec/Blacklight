from dataclasses import dataclass
from enum import Enum

from blacklight.models.comparison import ComparisonStatus
from blacklight.models.scheduled_task import (
    ScheduledTaskComparison,
)


class ScheduledTaskChangeCategory(str, Enum):
    UNCHANGED = "Unchanged"
    ADDED = "Added"
    REMOVED = "Removed"
    RUNTIME_ONLY = "RuntimeOnly"
    CONFIGURATION = "Configuration"


_CONFIGURATION_FIELDS = {
    "author",
    "principal_user",
    "logon_type",
    "run_level",
    "enabled",
    "hidden",
    "actions",
    "triggers",
}


@dataclass(frozen=True)
class ScheduledTaskChangeAnalysis:
    task_path: str
    task_name: str
    status: ComparisonStatus
    category: ScheduledTaskChangeCategory

    runtime_changed: bool
    configuration_changed: bool


def analyze_scheduled_task_change(
    comparison: ScheduledTaskComparison,
) -> ScheduledTaskChangeAnalysis:
    if comparison.status == ComparisonStatus.ADDED:
        return ScheduledTaskChangeAnalysis(
            task_path=comparison.task_path,
            task_name=comparison.task_name,
            status=comparison.status,
            category=ScheduledTaskChangeCategory.ADDED,
            runtime_changed=False,
            configuration_changed=True,
        )

    if comparison.status == ComparisonStatus.REMOVED:
        return ScheduledTaskChangeAnalysis(
            task_path=comparison.task_path,
            task_name=comparison.task_name,
            status=comparison.status,
            category=ScheduledTaskChangeCategory.REMOVED,
            runtime_changed=False,
            configuration_changed=True,
        )

    if comparison.status == ComparisonStatus.UNCHANGED:
        return ScheduledTaskChangeAnalysis(
            task_path=comparison.task_path,
            task_name=comparison.task_name,
            status=comparison.status,
            category=ScheduledTaskChangeCategory.UNCHANGED,
            runtime_changed=False,
            configuration_changed=False,
        )

    if comparison.status != ComparisonStatus.MODIFIED:
        raise ValueError(
            "Unsupported scheduled task comparison status: "
            f"{comparison.status.value}"
        )

    changed_fields = set(
        comparison.changed_fields
    )

    runtime_changed = (
        "state" in changed_fields
    )

    configuration_changed = bool(
        changed_fields
        & _CONFIGURATION_FIELDS
    )

    if configuration_changed:
        category = (
            ScheduledTaskChangeCategory.CONFIGURATION
        )
    elif runtime_changed:
        category = (
            ScheduledTaskChangeCategory.RUNTIME_ONLY
        )
    else:
        raise ValueError(
            "Modified scheduled task has no recognized "
            "changed fields."
        )

    return ScheduledTaskChangeAnalysis(
        task_path=comparison.task_path,
        task_name=comparison.task_name,
        status=comparison.status,
        category=category,
        runtime_changed=runtime_changed,
        configuration_changed=configuration_changed,
    )
