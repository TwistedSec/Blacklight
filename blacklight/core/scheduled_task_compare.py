from dataclasses import fields

from blacklight.models.comparison import (
    ComparisonStatus,
    ComparisonSummary,
)
from blacklight.models.scheduled_task import (
    ScheduledTaskComparison,
    ScheduledTaskSnapshot,
)


_IDENTITY_FIELDS = {
    "task_path",
    "task_name",
}


def _task_key(
    task: ScheduledTaskSnapshot,
) -> tuple[str, str]:
    return (
        task.task_path.casefold(),
        task.task_name.casefold(),
    )


def _index_tasks(
    tasks: tuple[
        ScheduledTaskSnapshot,
        ...
    ],
) -> dict[
    tuple[str, str],
    ScheduledTaskSnapshot,
]:
    indexed = {}

    for task in tasks:
        key = _task_key(task)

        if key in indexed:
            raise ValueError(
                "Duplicate scheduled task identity: "
                f"{task.task_path}{task.task_name}."
            )

        indexed[key] = task

    return indexed


def compare_scheduled_task(
    baseline: ScheduledTaskSnapshot,
    current: ScheduledTaskSnapshot,
) -> ScheduledTaskComparison:
    if _task_key(baseline) != _task_key(current):
        raise ValueError(
            "Scheduled task identities must match "
            "for direct comparison."
        )

    changed_fields = []

    for field_info in fields(
        ScheduledTaskSnapshot
    ):
        field_name = field_info.name

        if field_name in _IDENTITY_FIELDS:
            continue

        if (
            getattr(baseline, field_name)
            != getattr(current, field_name)
        ):
            changed_fields.append(field_name)

    status = (
        ComparisonStatus.MODIFIED
        if changed_fields
        else ComparisonStatus.UNCHANGED
    )

    return ScheduledTaskComparison(
        status=status,
        task_path=current.task_path,
        task_name=current.task_name,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def compare_scheduled_task_sets(
    baseline_tasks: tuple[
        ScheduledTaskSnapshot,
        ...
    ],
    current_tasks: tuple[
        ScheduledTaskSnapshot,
        ...
    ],
) -> tuple[
    ScheduledTaskComparison,
    ...
]:
    baseline_by_key = _index_tasks(
        baseline_tasks
    )
    current_by_key = _index_tasks(
        current_tasks
    )

    results = []

    all_keys = sorted(
        set(baseline_by_key)
        | set(current_by_key)
    )

    for key in all_keys:
        baseline = baseline_by_key.get(key)
        current = current_by_key.get(key)

        if baseline is None and current is not None:
            results.append(
                ScheduledTaskComparison(
                    status=ComparisonStatus.ADDED,
                    task_path=current.task_path,
                    task_name=current.task_name,
                    current=current,
                )
            )
            continue

        if baseline is not None and current is None:
            results.append(
                ScheduledTaskComparison(
                    status=ComparisonStatus.REMOVED,
                    task_path=baseline.task_path,
                    task_name=baseline.task_name,
                    baseline=baseline,
                )
            )
            continue

        if baseline is not None and current is not None:
            results.append(
                compare_scheduled_task(
                    baseline,
                    current,
                )
            )

    return tuple(results)


def summarize_scheduled_task_comparisons(
    comparisons: tuple[
        ScheduledTaskComparison,
        ...
    ],
) -> ComparisonSummary:
    added = 0
    removed = 0
    modified = 0
    unchanged = 0

    for comparison in comparisons:
        if comparison.status == ComparisonStatus.ADDED:
            added += 1
        elif comparison.status == ComparisonStatus.REMOVED:
            removed += 1
        elif comparison.status == ComparisonStatus.MODIFIED:
            modified += 1
        elif comparison.status == ComparisonStatus.UNCHANGED:
            unchanged += 1
        else:
            raise ValueError(
                "Unsupported scheduled task "
                "comparison status: "
                f"{comparison.status.value}"
            )

    return ComparisonSummary(
        added=added,
        removed=removed,
        modified=modified,
        unchanged=unchanged,
    )


def get_scheduled_task_changes(
    comparisons: tuple[
        ScheduledTaskComparison,
        ...
    ],
) -> tuple[
    ScheduledTaskComparison,
    ...
]:
    return tuple(
        comparison
        for comparison in comparisons
        if comparison.status
        != ComparisonStatus.UNCHANGED
    )
