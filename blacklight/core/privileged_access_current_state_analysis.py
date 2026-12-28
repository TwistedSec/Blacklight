from dataclasses import dataclass

from blacklight.core.privileged_access import (
    select_privileged_local_groups,
)
from blacklight.models.local_group import (
    LocalGroupMemberSnapshot,
    LocalGroupSnapshot,
)
from blacklight.models.scan import ScanSnapshot


@dataclass(frozen=True)
class PrivilegedAccessMembership:
    group_sid: str
    group_name: str
    member: LocalGroupMemberSnapshot


@dataclass(frozen=True)
class PrivilegedAccessCurrentState:
    groups: (
        tuple[
            LocalGroupSnapshot,
            ...,
        ]
        | None
    )

    direct_memberships: (
        tuple[
            PrivilegedAccessMembership,
            ...,
        ]
        | None
    )

    membership_unavailable: (
        tuple[
            LocalGroupSnapshot,
            ...,
        ]
        | None
    )


def analyze_privileged_access_current_state(
    scan: ScanSnapshot,
) -> PrivilegedAccessCurrentState:
    if scan.local_groups is None:
        return PrivilegedAccessCurrentState(
            groups=None,
            direct_memberships=None,
            membership_unavailable=None,
        )

    groups = select_privileged_local_groups(
        scan.local_groups
    )

    direct_memberships = []
    unavailable = []

    for group in groups:
        if not group.members_available:
            unavailable.append(group)
            continue

        for member in group.members:
            direct_memberships.append(
                PrivilegedAccessMembership(
                    group_sid=group.group_sid,
                    group_name=group.group_name,
                    member=member,
                )
            )

    return PrivilegedAccessCurrentState(
        groups=groups,
        direct_memberships=tuple(
            direct_memberships
        ),
        membership_unavailable=tuple(
            unavailable
        ),
    )
