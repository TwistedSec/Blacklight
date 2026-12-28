from dataclasses import fields

from blacklight.models.comparison import (
    ComparisonStatus,
    ComparisonSummary,
)
from blacklight.models.startup_entry import (
    StartupEntryComparison,
    StartupEntrySnapshot,
)


_IDENTITY_FIELDS = {
    "scope",
    "entry_path",
    "user_sid",
}


def _startup_identity(
    entry: StartupEntrySnapshot,
) -> tuple[str, str, str]:
    return (
        entry.scope.casefold(),
        (
            entry.user_sid.casefold()
            if entry.user_sid
            else ""
        ),
        entry.entry_path.casefold(),
    )


def _index_entries(
    entries: tuple[
        StartupEntrySnapshot,
        ...
    ],
) -> dict[
    tuple[str, str, str],
    StartupEntrySnapshot,
]:
    indexed = {}

    for entry in entries:
        key = _startup_identity(entry)

        if key in indexed:
            raise ValueError(
                "Duplicate Startup entry identity: "
                f"{entry.entry_path}."
            )

        indexed[key] = entry

    return indexed


def compare_startup_entry(
    baseline: StartupEntrySnapshot,
    current: StartupEntrySnapshot,
) -> StartupEntryComparison:
    if (
        _startup_identity(baseline)
        != _startup_identity(current)
    ):
        raise ValueError(
            "Startup entry identities must match "
            "for direct comparison."
        )

    changed_fields = []

    for field_info in fields(
        StartupEntrySnapshot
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

    return StartupEntryComparison(
        status=status,
        scope=current.scope,
        entry_path=current.entry_path,
        user_sid=current.user_sid,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def compare_startup_entry_sets(
    baseline_entries: tuple[
        StartupEntrySnapshot,
        ...
    ],
    current_entries: tuple[
        StartupEntrySnapshot,
        ...
    ],
) -> tuple[
    StartupEntryComparison,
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
                StartupEntryComparison(
                    status=ComparisonStatus.ADDED,
                    scope=current.scope,
                    entry_path=current.entry_path,
                    user_sid=current.user_sid,
                    current=current,
                )
            )
            continue

        if baseline is not None and current is None:
            results.append(
                StartupEntryComparison(
                    status=ComparisonStatus.REMOVED,
                    scope=baseline.scope,
                    entry_path=baseline.entry_path,
                    user_sid=baseline.user_sid,
                    baseline=baseline,
                )
            )
            continue

        if baseline is not None and current is not None:
            results.append(
                compare_startup_entry(
                    baseline,
                    current,
                )
            )

    return tuple(results)


def summarize_startup_entry_comparisons(
    comparisons: tuple[
        StartupEntryComparison,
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
                "Unsupported Startup entry "
                "comparison status: "
                f"{comparison.status.value}"
            )

    return ComparisonSummary(
        added=added,
        removed=removed,
        modified=modified,
        unchanged=unchanged,
    )


def get_startup_entry_changes(
    comparisons: tuple[
        StartupEntryComparison,
        ...
    ],
) -> tuple[
    StartupEntryComparison,
    ...
]:
    return tuple(
        comparison
        for comparison in comparisons
        if comparison.status
        != ComparisonStatus.UNCHANGED
    )
