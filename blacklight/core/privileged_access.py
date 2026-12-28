from blacklight.models.local_group import (
    LocalGroupSnapshot,
)


# Initial Phase One privileged/local-access group set.
#
# Selection is based on well-known SID rather than
# localized display name.
PRIVILEGED_LOCAL_GROUP_SIDS = frozenset(
    {
        "S-1-5-32-544",  # Administrators
        "S-1-5-32-547",  # Power Users
        "S-1-5-32-551",  # Backup Operators
        "S-1-5-32-555",  # Remote Desktop Users
        "S-1-5-32-556",  # Network Configuration Operators
        "S-1-5-32-578",  # Hyper-V Administrators
        "S-1-5-32-580",  # Remote Management Users
    }
)


def select_privileged_local_groups(
    groups: tuple[
        LocalGroupSnapshot,
        ...,
    ],
) -> tuple[
    LocalGroupSnapshot,
    ...,
]:
    return tuple(
        group
        for group in groups
        if group.group_sid.upper()
        in PRIVILEGED_LOCAL_GROUP_SIDS
    )
