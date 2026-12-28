from blacklight.models.comparison import (
    ComparisonStatus,
    ComparisonSummary,
)
from blacklight.models.run_key import (
    RunKeyComparison,
    RunKeySnapshot,
)


def _run_key_identity(
    entry: RunKeySnapshot,
) -> tuple[str, str, str, str, str]:
    return (
        entry.scope.casefold(),
        (
            entry.user_sid.casefold()
            if entry.user_sid
            else ""
        ),
        entry.registry_view.casefold(),
        entry.key_name.casefold(),
        entry.value_name.casefold(),
    )


def _index_entries(
    entries: tuple[
        RunKeySnapshot,
        ...
    ],
) -> dict[
    tuple[str, str, str, str, str],
    RunKeySnapshot,
]:
    indexed = {}

    for entry in entries:
        key = _run_key_identity(entry)

        if key in indexed:
            raise ValueError(
                "Duplicate Run key identity: "
                f"{entry.scope} / "
                f"{entry.registry_view} / "
                f"{entry.key_name} / "
                f"{entry.value_name or '(Default)'}."
            )

        indexed[key] = entry

    return indexed


def compare_run_key(
    baseline: RunKeySnapshot,
    current: RunKeySnapshot,
) -> RunKeyComparison:
    if (
        _run_key_identity(baseline)
        != _run_key_identity(current)
    ):
        raise ValueError(
            "Run key identities must match "
            "for direct comparison."
        )

    changed_fields = []

    if baseline.value_data != current.value_data:
        changed_fields.append(
            "value_data"
        )

    if baseline.value_type != current.value_type:
        changed_fields.append(
            "value_type"
        )

    status = (
        ComparisonStatus.MODIFIED
        if changed_fields
        else ComparisonStatus.UNCHANGED
    )

    return RunKeyComparison(
        status=status,
        scope=current.scope,
        key_name=current.key_name,
        value_name=current.value_name,
        registry_view=current.registry_view,
        user_sid=current.user_sid,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def compare_run_key_sets(
    baseline_entries: tuple[
        RunKeySnapshot,
        ...
    ],
    current_entries: tuple[
        RunKeySnapshot,
        ...
    ],
) -> tuple[
    RunKeyComparison,
    ...
]:
    baseline_by_key = _index_entries(
        baseline_entries
    )
    current_by_key = _index_entries(
        current_entries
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
                RunKeyComparison(
                    status=ComparisonStatus.ADDED,
                    scope=current.scope,
                    key_name=current.key_name,
                    value_name=current.value_name,
                    registry_view=current.registry_view,
                    user_sid=current.user_sid,
                    current=current,
                )
            )
            continue

        if baseline is not None and current is None:
            results.append(
                RunKeyComparison(
                    status=ComparisonStatus.REMOVED,
                    scope=baseline.scope,
                    key_name=baseline.key_name,
                    value_name=baseline.value_name,
                    registry_view=baseline.registry_view,
                    user_sid=baseline.user_sid,
                    baseline=baseline,
                )
            )
            continue

        if baseline is not None and current is not None:
            results.append(
                compare_run_key(
                    baseline,
                    current,
                )
            )

    return tuple(results)


def summarize_run_key_comparisons(
    comparisons: tuple[
        RunKeyComparison,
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
                "Unsupported Run key comparison status: "
                f"{comparison.status.value}"
            )

    return ComparisonSummary(
        added=added,
        removed=removed,
        modified=modified,
        unchanged=unchanged,
    )


def get_run_key_changes(
    comparisons: tuple[
        RunKeyComparison,
        ...
    ],
) -> tuple[
    RunKeyComparison,
    ...
]:
    return tuple(
        comparison
        for comparison in comparisons
        if comparison.status
        != ComparisonStatus.UNCHANGED
    )
