from dataclasses import fields

from blacklight.models.comparison import ComparisonStatus
from blacklight.models.local_group import (
    LocalGroupComparison,
    LocalGroupMemberComparison,
    LocalGroupMemberSnapshot,
    LocalGroupSnapshot,
)


_GROUP_IDENTITY_FIELDS = {
    "group_sid",
}

_GROUP_EVIDENCE_FIELDS = {
    "members",
    "members_available",
    "member_error",
}

_MEMBER_IDENTITY_FIELDS = {
    "member_sid",
}


def _sid_key(value: str) -> str:
    return value.casefold()


def _group_member_changes(
    comparisons: tuple[
        LocalGroupMemberComparison,
        ...,
    ],
) -> tuple[
    LocalGroupMemberComparison,
    ...,
]:
    return tuple(
        comparison
        for comparison in comparisons
        if comparison.status
        != ComparisonStatus.UNCHANGED
    )


def compare_local_group_member(
    baseline: LocalGroupMemberSnapshot,
    current: LocalGroupMemberSnapshot,
    *,
    group_sid: str,
    group_name: str,
) -> LocalGroupMemberComparison:
    if (
        _sid_key(baseline.member_sid)
        != _sid_key(current.member_sid)
    ):
        raise ValueError(
            "Local group member SIDs must match "
            "for direct comparison."
        )

    changed_fields = []

    for field_info in fields(
        LocalGroupMemberSnapshot
    ):
        field_name = field_info.name

        if field_name in _MEMBER_IDENTITY_FIELDS:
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

    return LocalGroupMemberComparison(
        status=status,
        group_sid=group_sid,
        group_name=group_name,
        member_sid=current.member_sid,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def compare_local_group_member_sets(
    baseline: LocalGroupSnapshot,
    current: LocalGroupSnapshot,
) -> (
    tuple[
        LocalGroupMemberComparison,
        ...,
    ]
    | None
):
    if (
        _sid_key(baseline.group_sid)
        != _sid_key(current.group_sid)
    ):
        raise ValueError(
            "Local group SIDs must match before "
            "member comparison."
        )

    if (
        not baseline.members_available
        or not current.members_available
    ):
        return None

    baseline_by_sid = {}

    for member in baseline.members:
        key = _sid_key(member.member_sid)

        if key in baseline_by_sid:
            raise ValueError(
                "Baseline local group contains "
                "duplicate member SID evidence."
            )

        baseline_by_sid[key] = member

    current_by_sid = {}

    for member in current.members:
        key = _sid_key(member.member_sid)

        if key in current_by_sid:
            raise ValueError(
                "Current local group contains "
                "duplicate member SID evidence."
            )

        current_by_sid[key] = member

    results = []

    for member_sid_key in sorted(
        set(baseline_by_sid)
        | set(current_by_sid)
    ):
        baseline_member = baseline_by_sid.get(
            member_sid_key
        )
        current_member = current_by_sid.get(
            member_sid_key
        )

        if (
            baseline_member is None
            and current_member is not None
        ):
            results.append(
                LocalGroupMemberComparison(
                    status=ComparisonStatus.ADDED,
                    group_sid=current.group_sid,
                    group_name=current.group_name,
                    member_sid=(
                        current_member.member_sid
                    ),
                    current=current_member,
                )
            )
            continue

        if (
            baseline_member is not None
            and current_member is None
        ):
            results.append(
                LocalGroupMemberComparison(
                    status=ComparisonStatus.REMOVED,
                    group_sid=baseline.group_sid,
                    group_name=baseline.group_name,
                    member_sid=(
                        baseline_member.member_sid
                    ),
                    baseline=baseline_member,
                )
            )
            continue

        if (
            baseline_member is not None
            and current_member is not None
        ):
            results.append(
                compare_local_group_member(
                    baseline_member,
                    current_member,
                    group_sid=current.group_sid,
                    group_name=current.group_name,
                )
            )

    return tuple(results)


def compare_local_group(
    baseline: LocalGroupSnapshot,
    current: LocalGroupSnapshot,
) -> LocalGroupComparison:
    if (
        _sid_key(baseline.group_sid)
        != _sid_key(current.group_sid)
    ):
        raise ValueError(
            "Local group SIDs must match "
            "for direct comparison."
        )

    changed_fields = []

    for field_info in fields(
        LocalGroupSnapshot
    ):
        field_name = field_info.name

        if field_name in _GROUP_IDENTITY_FIELDS:
            continue

        if field_name in _GROUP_EVIDENCE_FIELDS:
            continue

        if (
            getattr(baseline, field_name)
            != getattr(current, field_name)
        ):
            changed_fields.append(field_name)

    member_comparisons = (
        compare_local_group_member_sets(
            baseline,
            current,
        )
    )

    membership_changed = (
        member_comparisons is not None
        and bool(
            _group_member_changes(
                member_comparisons
            )
        )
    )

    status = (
        ComparisonStatus.MODIFIED
        if changed_fields or membership_changed
        else ComparisonStatus.UNCHANGED
    )

    return LocalGroupComparison(
        status=status,
        group_sid=current.group_sid,
        group_name=current.group_name,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
        member_comparisons=member_comparisons,
    )


def compare_local_group_sets(
    baseline_groups: tuple[
        LocalGroupSnapshot,
        ...,
    ],
    current_groups: tuple[
        LocalGroupSnapshot,
        ...,
    ],
) -> tuple[
    LocalGroupComparison,
    ...,
]:
    baseline_by_sid = {}

    for group in baseline_groups:
        key = _sid_key(group.group_sid)

        if key in baseline_by_sid:
            raise ValueError(
                "Baseline contains duplicate "
                "local group SID evidence."
            )

        baseline_by_sid[key] = group

    current_by_sid = {}

    for group in current_groups:
        key = _sid_key(group.group_sid)

        if key in current_by_sid:
            raise ValueError(
                "Current contains duplicate "
                "local group SID evidence."
            )

        current_by_sid[key] = group

    results = []

    for group_sid_key in sorted(
        set(baseline_by_sid)
        | set(current_by_sid)
    ):
        baseline = baseline_by_sid.get(
            group_sid_key
        )
        current = current_by_sid.get(
            group_sid_key
        )

        if baseline is None and current is not None:
            results.append(
                LocalGroupComparison(
                    status=ComparisonStatus.ADDED,
                    group_sid=current.group_sid,
                    group_name=current.group_name,
                    current=current,
                    member_comparisons=None,
                )
            )
            continue

        if baseline is not None and current is None:
            results.append(
                LocalGroupComparison(
                    status=ComparisonStatus.REMOVED,
                    group_sid=baseline.group_sid,
                    group_name=baseline.group_name,
                    baseline=baseline,
                    member_comparisons=None,
                )
            )
            continue

        if baseline is not None and current is not None:
            results.append(
                compare_local_group(
                    baseline,
                    current,
                )
            )

    return tuple(results)


def get_local_group_changes(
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
        if comparison.status
        != ComparisonStatus.UNCHANGED
    )


def get_local_group_member_changes(
    comparison: LocalGroupComparison,
) -> (
    tuple[
        LocalGroupMemberComparison,
        ...,
    ]
    | None
):
    if comparison.member_comparisons is None:
        return None

    return _group_member_changes(
        comparison.member_comparisons
    )
