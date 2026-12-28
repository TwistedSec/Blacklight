import json
import subprocess

from blacklight.models.wake_on_lan import (
    WakeOnLanAdapterSnapshot,
)


def _optional_string(
    record: dict[str, object],
    field_name: str,
) -> str | None:
    """Validate text observations without inventing values."""
    value = record.get(field_name)

    if value is None:
        return None

    if not isinstance(value, str):
        raise ValueError(
            f"Wake-on-LAN field '{field_name}' "
            "must be a string or null."
        )

    return value.strip() or None


def _wake_setting(
    record: dict[str, object],
    field_name: str,
) -> str | None:
    """Accept only recognized Windows wake-setting states."""
    value = _optional_string(record, field_name)

    if value is None:
        return None

    # Normalize recognized Windows values so differences
    # in capitalization cannot create false baseline changes.
    known_states = {
        "enabled": "Enabled",
        "disabled": "Disabled",
        "unsupported": "Unsupported",
    }

    normalized = known_states.get(value.casefold())

    # Unsupported is an observed driver capability state.
    # Unknown means the observation was unavailable.
    # Neither must be silently classified as Disabled.
    if normalized is None:
        raise ValueError(
            f"Wake-on-LAN field '{field_name}' "
            "must be Enabled, Disabled, Unsupported, or null."
        )

    return normalized


def wake_on_lan_from_record(
    record: dict[str, object],
) -> WakeOnLanAdapterSnapshot:
    """Reconstruct validated, read-only adapter observations."""
    if not isinstance(record, dict):
        raise TypeError(
            "Wake-on-LAN adapter record must be an object."
        )

    alias = _optional_string(record, "InterfaceAlias")

    # Every adapter observation needs an identifiable source.
    # An absent alias must not produce an anonymous adapter
    # that cannot be reliably reviewed by a technician.
    if alias is None:
        raise ValueError(
            "Wake-on-LAN adapter requires an interface alias."
        )

    # Missing status belongs to legacy evidence.
    # Never interpret an unrecorded query as successful.
    query_status = record.get("PowerManagementQueryStatus")

    if query_status is not None and query_status not in (
        "Succeeded",
        "Failed",
    ):
        raise ValueError(
            "Wake-on-LAN power-management query status "
            "must be Succeeded, Failed, or null."
        )

    return WakeOnLanAdapterSnapshot(
        interface_alias=alias,
        interface_guid=_optional_string(
            record,
            "InterfaceGuid",
        ),
        wake_on_magic_packet=_wake_setting(
            record,
            "WakeOnMagicPacket",
        ),
        wake_on_pattern=_wake_setting(
            record,
            "WakeOnPattern",
        ),
        power_management_query_status=query_status,
    )



class WakeOnLanCollectorError(RuntimeError):
    """Raised when usable Wake-on-LAN evidence cannot be collected."""


_POWERSHELL_SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$ErrorActionPreference = "Stop"

# Query settings only. Do not enable, disable, or reset
# adapters, even when Windows requires elevation.
try {
    $adapters = @(Get-NetAdapter -Physical -ErrorAction Stop)
}
catch {
    [Console]::Error.WriteLine(
        "Unable to enumerate physical network adapters."
    )
    exit 1
}

$records = [System.Collections.Generic.List[object]]::new()
$hasUsableEvidence = $false

foreach ($adapter in $adapters) {
    $alias = [string]$adapter.Name

    if ([string]::IsNullOrWhiteSpace($alias)) {
        continue
    }

    $guid = $null

    if ($null -ne $adapter.InterfaceGuid) {
        $guidText = ([string]$adapter.InterfaceGuid).Trim()

        if ($guidText.Length -gt 0) {
            $guid = $guidText
        }
    }

    $magicPacket = $null
    $wakePattern = $null
    # Default to failure until a usable query result arrives.
    $queryStatus = "Failed"

    try {
        # A failing adapter must not prevent collection
        # from other physical adapters.
        $power = Get-NetAdapterPowerManagement `
            -Name $alias `
            -ErrorAction Stop

        # Windows may return unexpected output instead
        # of a usable object when collection is blocked.
        if ($null -ne $power -and $power -isnot [string]) {
            # Windows returned a power-management result.
            # Individual wake settings may still be unknown.
            $queryStatus = "Succeeded"
            $magicValue = (
                [string]$power.WakeOnMagicPacket
            ).Trim()

            $patternValue = (
                [string]$power.WakeOnPattern
            ).Trim()

            # Only recognized observations are trustworthy.
            # Unsupported is not equivalent to Disabled.
            switch ($magicValue) {
                "Enabled"     { $magicPacket = "Enabled" }
                "Disabled"    { $magicPacket = "Disabled" }
                "Unsupported" { $magicPacket = "Unsupported" }
            }

            switch ($patternValue) {
                "Enabled"     { $wakePattern = "Enabled" }
                "Disabled"    { $wakePattern = "Disabled" }
                "Unsupported" { $wakePattern = "Unsupported" }
            }

            if (
                $null -ne $magicPacket -or
                $null -ne $wakePattern
            ) {
                $hasUsableEvidence = $true
            }
        }
    }
    catch {
        # A denied or failed query means Unknown for
        # this adapter, not Disabled or Unsupported.
    }

    $records.Add([PSCustomObject]@{
        PowerManagementQueryStatus = $queryStatus
        InterfaceAlias    = $alias
        InterfaceGuid     = $guid
        WakeOnMagicPacket = $magicPacket
        WakeOnPattern     = $wakePattern
    })
}

# No valid wake observations means collection failed.
# Do not present an all-Unknown result as successful.
if (-not $hasUsableEvidence) {
    [Console]::Error.WriteLine(
        "Wake-on-LAN collection unavailable: no usable observations."
    )
    exit 1
}

# Explicit evidence allowlist. Always serialize an array,
# including when only one physical adapter is present.
ConvertTo-Json `
    -InputObject @($records.ToArray()) `
    -Depth 3 `
    -Compress
"""


def collect_wake_on_lan(
    timeout_seconds: int = 30,
) -> tuple[WakeOnLanAdapterSnapshot, ...]:
    """Collect read-only Wake-on-LAN evidence from Windows."""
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
            creationflags=getattr(
                subprocess, "CREATE_NO_WINDOW", 0
            ),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WakeOnLanCollectorError(
            "Unable to run the Wake-on-LAN collector."
        ) from exc

    if completed.returncode != 0:
        raise WakeOnLanCollectorError(
            "Wake-on-LAN collection failed or was unavailable."
        )

    if not completed.stdout.strip():
        raise WakeOnLanCollectorError(
            "Wake-on-LAN collector returned no data."
        )

    try:
        records = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise WakeOnLanCollectorError(
            "Wake-on-LAN collector returned invalid JSON."
        ) from exc

    # An empty or unexpected response is not confirmation
    # that Wake-on-LAN is unsupported on this computer.
    if not isinstance(records, list) or not records:
        raise WakeOnLanCollectorError(
            "Wake-on-LAN collector returned malformed data."
        )

    try:
        return tuple(
            wake_on_lan_from_record(record)
            for record in records
        )
    except (TypeError, ValueError) as exc:
        raise WakeOnLanCollectorError(
            "Wake-on-LAN adapter evidence is malformed."
        ) from exc
