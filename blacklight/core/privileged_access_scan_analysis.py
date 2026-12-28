from dataclasses import dataclass

from blacklight.core.local_group_compare import (
    compare_local_group_sets,
    get_local_group_changes,
    get_local_group_member_changes,
)
from blacklight.core.privileged_access import (
    select_privileged_local_groups,
)
from blacklight.models.local_group import (
    LocalGroupComparison,
    LocalGroupMemberComparison,
    LocalGroupSnapshot,
)
from blacklight.models.scan import ScanSnapshot


@dataclass(frozen=True)
class PrivilegedAccessScanAnalysis:
    group_comparisons: (
        tuple[
            LocalGroupComparison,
            ...,
        ]
        | None
    )

    changes: (
        tuple[
            LocalGroupComparison,
            ...,
        ]
        | None
    )

    membership_changes: (
        tuple[
            LocalGroupMemberComparison,
            ...,
        ]
        | None
    )

    membership_unavailable: (
        tuple[
            LocalGroupComparison,
            ...,
        ]
        | None
    )


def _membership_changes(
    comparisons: tuple[
        LocalGroupComparison,
        ...,
    ],
) -> tuple[
    LocalGroupMemberComparison,
    ...,
]:
    changes = []

    for comparison in comparisons:
        member_changes = (
            get_local_group_member_changes(
                comparison
            )
        )

        if member_changes is None:
            continue

        changes.extend(member_changes)

    return tuple(changes)


def _membership_unavailable(
    comparisons: tuple[
        LocalGroupComparison,
        ...,
    ],
) -> tuple[
    LocalGroupComparison,
    ...,
]:
    return tuple(
        comparison
        for comparison in comparisons
        if (
            comparison.baseline is not None
            and comparison.current is not None
            and comparison.member_comparisons
            is None
        )
    )


def analyze_privileged_access_change(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> PrivilegedAccessScanAnalysis:
    if (
        baseline.metadata.machine_id
        != current.metadata.machine_id
    ):
        raise ValueError(
            "Privileged Access comparison "
            "requires scans from the same machine."
        )

    if (
        baseline.local_groups is None
        or current.local_groups is None
    ):
        return PrivilegedAccessScanAnalysis(
            group_comparisons=None,
            changes=None,
            membership_changes=None,
            membership_unavailable=None,
        )

    baseline_groups = (
        select_privileged_local_groups(
            baseline.local_groups
        )
    )
    current_groups = (
        select_privileged_local_groups(
            current.local_groups
        )
    )

    comparisons = compare_local_group_sets(
        baseline_groups,
        current_groups,
    )

    return PrivilegedAccessScanAnalysis(
        group_comparisons=comparisons,
        changes=get_local_group_changes(
            comparisons
        ),
        membership_changes=(
            _membership_changes(
                comparisons
            )
        ),
        membership_unavailable=(
            _membership_unavailable(
                comparisons
            )
        ),
    )
