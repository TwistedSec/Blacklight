import json
import subprocess

from blacklight.models.openssh import (
    OpenSshCapabilitySnapshot,
)


class OpenSshCapabilityCollectorError(Exception):
    """Raised when OpenSSH capability collection fails."""


_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$items = @(
    Get-WindowsCapability -Online |
    Where-Object {
        $_.Name -like 'OpenSSH*'
    }
)

$results = @(
    foreach ($item in $items) {
        $component = (
            (
                ([string]$item.Name -split '\.')[1]
            ) -split '~'
        )[0]

        [PSCustomObject]@{
            Component = [string]$component
            CapabilityName = [string]$item.Name
            State = [string]$item.State
        }
    }
)

[PSCustomObject]@{
    Capabilities = @(
        $results |
        Sort-Object Component, CapabilityName
    )
} |
    ConvertTo-Json -Depth 4 -Compress
"""


def _required_string(
    value,
    field_name: str,
) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise OpenSshCapabilityCollectorError(
            f"{field_name} is required."
        )

    return value


def _parse_collection(
    data,
) -> tuple[
    OpenSshCapabilitySnapshot,
    ...
]:
    if not isinstance(data, dict):
        raise OpenSshCapabilityCollectorError(
            "OpenSSH capability collection "
            "must be an object."
        )

    raw_items = data.get("Capabilities")

    if not isinstance(raw_items, list):
        raise OpenSshCapabilityCollectorError(
            "Capabilities must be an array."
        )

    if not all(
        isinstance(item, dict)
        for item in raw_items
    ):
        raise OpenSshCapabilityCollectorError(
            "Capabilities must contain objects."
        )

    capabilities = tuple(
        OpenSshCapabilitySnapshot(
            component=_required_string(
                record.get("Component"),
                "Component",
            ),
            capability_name=_required_string(
                record.get("CapabilityName"),
                "CapabilityName",
            ),
            state=_required_string(
                record.get("State"),
                "State",
            ),
        )
        for record in raw_items
    )

    names = [
        item.capability_name.casefold()
        for item in capabilities
    ]

    if len(names) != len(set(names)):
        raise OpenSshCapabilityCollectorError(
            "OpenSSH capability collection "
            "contains duplicate capability names."
        )

    return tuple(
        sorted(
            capabilities,
            key=lambda item: (
                item.component.casefold(),
                item.capability_name.casefold(),
            ),
        )
    )


def collect_openssh_capabilities(
) -> tuple[
    OpenSshCapabilitySnapshot,
    ...
]:
    try:
        result = subprocess.run(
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
            errors="strict",
            check=False,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except (OSError, UnicodeError) as exc:
        raise OpenSshCapabilityCollectorError(
            "Unable to launch OpenSSH "
            "capability collection."
        ) from exc

    if result.returncode != 0:
        message = result.stderr.strip()

        raise OpenSshCapabilityCollectorError(
            message
            or "OpenSSH capability collection failed."
        )

    raw = result.stdout.strip()

    if not raw:
        raise OpenSshCapabilityCollectorError(
            "OpenSSH capability collection "
            "returned no data."
        )

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise OpenSshCapabilityCollectorError(
            "OpenSSH capability collection "
            "returned invalid JSON."
        ) from exc

    return _parse_collection(data)
