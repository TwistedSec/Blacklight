import json
import subprocess

from blacklight.models.network import (
    NetworkConnectionProfileSnapshot,
)


class NetworkConnectionProfileCollectorError(RuntimeError):
    """Raised when network connection profile collection fails."""


_POWERSHELL_SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$ErrorActionPreference = "Stop"

try {
    $profiles = @(
        Get-NetConnectionProfile -ErrorAction Stop |
        Sort-Object InterfaceIndex |
        ForEach-Object {
            $networkName = [string]$_.Name

            if (
                [string]::IsNullOrWhiteSpace(
                    $networkName
                )
            ) {
                $networkName = $null
            }

            [PSCustomObject]@{
                InterfaceAlias = [string]$_.InterfaceAlias
                InterfaceIndex = [int]$_.InterfaceIndex
                NetworkCategory = [string]$_.NetworkCategory
                NetworkName = $networkName
            }
        }
    )

    ConvertTo-Json `
        -InputObject $profiles `
        -Depth 3 `
        -Compress
}
catch {
    [Console]::Error.WriteLine(
        $_.Exception.Message
    )

    exit 1
}
"""


def _required_string(
    record: dict,
    field_name: str,
) -> str:
    value = record.get(field_name)

    if not isinstance(value, str) or not value.strip():
        raise NetworkConnectionProfileCollectorError(
            "Network connection profile record is malformed."
        )

    return value.strip()


def _required_int(
    record: dict,
    field_name: str,
) -> int:
    value = record.get(field_name)

    if (
        not isinstance(value, int)
        or isinstance(value, bool)
    ):
        raise NetworkConnectionProfileCollectorError(
            "Network connection profile record is malformed."
        )

    return value


def _optional_string(
    record: dict,
    field_name: str,
) -> str | None:
    value = record.get(field_name)

    if value is None:
        return None

    if not isinstance(value, str):
        raise NetworkConnectionProfileCollectorError(
            "Network connection profile record is malformed."
        )

    value = value.strip()

    return value or None


def network_connection_profile_from_record(
    record: dict,
) -> NetworkConnectionProfileSnapshot:
    if not isinstance(record, dict):
        raise NetworkConnectionProfileCollectorError(
            "Network connection profile record is malformed."
        )

    return NetworkConnectionProfileSnapshot(
        interface_alias=_required_string(
            record,
            "InterfaceAlias",
        ),
        interface_index=_required_int(
            record,
            "InterfaceIndex",
        ),
        network_category=_required_string(
            record,
            "NetworkCategory",
        ),
        network_name=_optional_string(
            record,
            "NetworkName",
        ),
    )


def collect_network_connection_profiles(
    timeout_seconds: int = 30,
) -> tuple[NetworkConnectionProfileSnapshot, ...]:
    try:
        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _POWERSHELL_SCRIPT,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_seconds,
            check=False,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise NetworkConnectionProfileCollectorError(
            "Unable to run the network connection "
            "profile collector."
        ) from exc

    if completed.returncode != 0:
        message = completed.stderr.strip()

        if not message:
            message = (
                "Network connection profile "
                "collection failed."
            )

        raise NetworkConnectionProfileCollectorError(
            message
        )

    output = completed.stdout.strip()

    if not output:
        return ()

    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        raise NetworkConnectionProfileCollectorError(
            "Network connection profile collector "
            "returned invalid JSON."
        ) from exc

    if isinstance(data, dict):
        records = [data]
    elif isinstance(data, list):
        records = data
    else:
        raise NetworkConnectionProfileCollectorError(
            "Network connection profile collector "
            "returned malformed data."
        )

    profiles = [
        network_connection_profile_from_record(
            record
        )
        for record in records
    ]

    return tuple(
        sorted(
            profiles,
            key=lambda profile: (
                profile.interface_index,
                profile.interface_alias.casefold(),
            ),
        )
    )
