import json
import subprocess

from blacklight.models.local_group import (
    LocalGroupMemberSnapshot,
    LocalGroupSnapshot,
)


class LocalGroupCollectorError(RuntimeError):
    """Raised when local group evidence cannot be trusted."""


_POWERSHELL = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$groups = @(
    Get-LocalGroup -ErrorAction Stop |
        Sort-Object SID
)

$results = @(
    foreach ($group in $groups) {
        $membersAvailable = $true
        $memberError = $null
        $members = @()

        try {
            $members = @(
                Get-LocalGroupMember `
                    -SID $group.SID `
                    -ErrorAction Stop |
                    ForEach-Object {
                        [PSCustomObject]@{
                            MemberName = [string]$_.Name
                            MemberSid = [string]$_.SID
                            ObjectClass = [string]$_.ObjectClass
                            PrincipalSource = $(
                                if (
                                    $null -ne $_.PrincipalSource
                                ) {
                                    [string]$_.PrincipalSource
                                }
                                else {
                                    $null
                                }
                            )
                        }
                    } |
                    Sort-Object MemberSid, MemberName
            )
        }
        catch {
            $membersAvailable = $false
            $memberError = [string]$_.Exception.Message
            $members = @()
        }

        [PSCustomObject]@{
            GroupName = [string]$group.Name
            GroupSid = [string]$group.SID
            Description = $(
                if (
                    [string]::IsNullOrWhiteSpace(
                        [string]$group.Description
                    )
                ) {
                    $null
                }
                else {
                    [string]$group.Description
                }
            )
            MembersAvailable = [bool]$membersAvailable
            MemberError = $memberError
            Members = @($members)
        }
    }
)

[PSCustomObject]@{
    Groups = @($results)
} |
    ConvertTo-Json -Depth 6 -Compress
"""


def _required_string(
    value,
    field_name: str,
) -> str:
    if not isinstance(value, str):
        raise LocalGroupCollectorError(
            f"{field_name} must be a string."
        )

    clean = value.strip()

    if not clean:
        raise LocalGroupCollectorError(
            f"{field_name} cannot be empty."
        )

    return clean


def _optional_string(
    value,
    field_name: str,
) -> str | None:
    if value is None:
        return None

    if not isinstance(value, str):
        raise LocalGroupCollectorError(
            f"{field_name} must be a string or null."
        )

    clean = value.strip()

    return clean or None


def _required_bool(
    value,
    field_name: str,
) -> bool:
    if not isinstance(value, bool):
        raise LocalGroupCollectorError(
            f"{field_name} must be a boolean."
        )

    return value


def _parse_member(
    record,
) -> LocalGroupMemberSnapshot:
    if not isinstance(record, dict):
        raise LocalGroupCollectorError(
            "Local group member record is malformed."
        )

    return LocalGroupMemberSnapshot(
        member_name=_required_string(
            record.get("MemberName"),
            "MemberName",
        ),
        member_sid=_required_string(
            record.get("MemberSid"),
            "MemberSid",
        ),
        object_class=_required_string(
            record.get("ObjectClass"),
            "ObjectClass",
        ),
        principal_source=_optional_string(
            record.get("PrincipalSource"),
            "PrincipalSource",
        ),
    )


def _parse_group(
    record,
) -> LocalGroupSnapshot:
    if not isinstance(record, dict):
        raise LocalGroupCollectorError(
            "Local group record is malformed."
        )

    members_available = _required_bool(
        record.get("MembersAvailable"),
        "MembersAvailable",
    )

    member_error = _optional_string(
        record.get("MemberError"),
        "MemberError",
    )

    raw_members = record.get("Members")

    if not isinstance(raw_members, list):
        raise LocalGroupCollectorError(
            "Members must be an array."
        )

    members = tuple(
        _parse_member(item)
        for item in raw_members
    )

    if (
        not members_available
        and members
    ):
        raise LocalGroupCollectorError(
            "Unavailable membership evidence "
            "cannot contain members."
        )

    if (
        not members_available
        and member_error is None
    ):
        raise LocalGroupCollectorError(
            "Unavailable membership evidence "
            "requires an error."
        )

    if (
        members_available
        and member_error is not None
    ):
        raise LocalGroupCollectorError(
            "Available membership evidence "
            "cannot contain an error."
        )

    member_sids = [
        member.member_sid.casefold()
        for member in members
    ]

    if len(member_sids) != len(
        set(member_sids)
    ):
        raise LocalGroupCollectorError(
            "Duplicate local group member SID."
        )

    return LocalGroupSnapshot(
        group_name=_required_string(
            record.get("GroupName"),
            "GroupName",
        ),
        group_sid=_required_string(
            record.get("GroupSid"),
            "GroupSid",
        ),
        description=_optional_string(
            record.get("Description"),
            "Description",
        ),
        members_available=members_available,
        members=tuple(
            sorted(
                members,
                key=lambda item: (
                    item.member_sid.casefold(),
                    item.member_name.casefold(),
                ),
            )
        ),
        member_error=member_error,
    )


def _parse_collection(
    data,
) -> tuple[LocalGroupSnapshot, ...]:
    if not isinstance(data, dict):
        raise LocalGroupCollectorError(
            "Local group collection is malformed."
        )

    raw_groups = data.get("Groups")

    if not isinstance(raw_groups, list):
        raise LocalGroupCollectorError(
            "Groups must be an array."
        )

    groups = tuple(
        _parse_group(record)
        for record in raw_groups
    )

    group_sids = [
        group.group_sid.casefold()
        for group in groups
    ]

    if len(group_sids) != len(
        set(group_sids)
    ):
        raise LocalGroupCollectorError(
            "Duplicate local group SID."
        )

    return tuple(
        sorted(
            groups,
            key=lambda item: (
                item.group_sid.casefold(),
                item.group_name.casefold(),
            ),
        )
    )


def collect_local_groups(
    timeout_seconds: int = 30,
) -> tuple[LocalGroupSnapshot, ...]:
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _POWERSHELL,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except (
        OSError,
        subprocess.TimeoutExpired,
    ) as exc:
        raise LocalGroupCollectorError(
            "Unable to collect local group evidence."
        ) from exc

    if result.returncode != 0:
        message = (
            result.stderr.strip()
            or result.stdout.strip()
            or "PowerShell collection failed."
        )

        raise LocalGroupCollectorError(
            message
        )

    try:
        data = json.loads(
            result.stdout.strip()
        )
    except (
        json.JSONDecodeError,
        TypeError,
    ) as exc:
        raise LocalGroupCollectorError(
            "Local group collector returned "
            "invalid JSON."
        ) from exc

    return _parse_collection(data)
