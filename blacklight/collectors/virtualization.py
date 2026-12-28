import json
import subprocess

from blacklight.models.virtualization import VirtualizationSnapshot


def _optional_bool(
    record: dict[str, object],
    field_name: str,
) -> bool | None:
    """Preserve True, False, and unavailable observations."""
    value = record.get(field_name)

    if value is None:
        return None

    # Reject integers and strings rather than interpreting
    # them as trustworthy Windows security observations.
    if type(value) is not bool:
        raise ValueError(
            f"Virtualization field '{field_name}' "
            "must be a boolean or null."
        )

    return value


def _optional_query_status(
    record: dict[str, object],
    field_name: str,
) -> str | None:
    """Validate an independently recorded CIM query outcome."""
    value = record.get(field_name)

    # Older evidence did not record query outcomes.
    # Missing status must never imply successful collection.
    if value is None:
        return None

    if type(value) is not str or value not in (
        "Succeeded",
        "Failed",
    ):
        raise ValueError(
            f"Virtualization field '{field_name}' "
            "must be Succeeded, Failed, or null."
        )

    return value


def virtualization_from_record(
    record: dict[str, object],
) -> VirtualizationSnapshot:
    """Reconstruct validated, read-only virtualization evidence."""
    if not isinstance(record, dict):
        raise TypeError(
            "Virtualization evidence must be an object."
        )

    vbs_status = record.get(
        "VirtualizationBasedSecurityStatus"
    )

    # Windows Device Guard reports:
    # 0 = not enabled
    # 1 = enabled but not running
    # 2 = enabled and running
    # Reject bool because Python treats bool as an int.
    if vbs_status is not None and (
        type(vbs_status) is not int
        or vbs_status not in (0, 1, 2)
    ):
        raise ValueError(
            "VBS status must be 0, 1, 2, or null."
        )

    return VirtualizationSnapshot(
        hypervisor_present=_optional_bool(
            record,
            "HypervisorPresent",
        ),
        virtualization_firmware_enabled=_optional_bool(
            record,
            "VirtualizationFirmwareEnabled",
        ),
        vm_monitor_mode_extensions=_optional_bool(
            record,
            "VMMonitorModeExtensions",
        ),
        vbs_status=vbs_status,
        computer_system_query_status=_optional_query_status(
            record,
            "ComputerSystemQueryStatus",
        ),
        processor_query_status=_optional_query_status(
            record,
            "ProcessorQueryStatus",
        ),
        device_guard_query_status=_optional_query_status(
            record,
            "DeviceGuardQueryStatus",
        ),
    )


class VirtualizationCollectorError(RuntimeError):
    """Windows virtualization evidence could not be collected."""


_POWERSHELL_SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$ErrorActionPreference = "Stop"

# Never modify firmware, hypervisor, or security settings.
# Each CIM source is independent: failure of one query
# must not erase successfully collected observations.
$record = [ordered]@{
    HypervisorPresent = $null
    VirtualizationFirmwareEnabled = $null
    VMMonitorModeExtensions = $null
    VirtualizationBasedSecurityStatus = $null
    ComputerSystemQueryStatus = "Failed"
    ProcessorQueryStatus = "Failed"
    DeviceGuardQueryStatus = "Failed"
}
$hasUsableEvidence = $false

try {
    $computer = Get-CimInstance `
        -ClassName Win32_ComputerSystem -ErrorAction Stop

    # A returned CIM object counts as a successful query,
    # even when an individual property is unavailable.
    if ($null -ne $computer -and $computer -isnot [string]) {
        $record["ComputerSystemQueryStatus"] = "Succeeded"
    }

    if (
        $null -ne $computer -and
        $computer.HypervisorPresent -is [bool]
    ) {
        $record["HypervisorPresent"] = $computer.HypervisorPresent
        $hasUsableEvidence = $true
    }
}
catch {
    # Leave this observation Unknown, not False.
}

try {
    $processors = @(
        Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop
    )

    if ($processors.Count -gt 0) {
        $record["ProcessorQueryStatus"] = "Succeeded"
        $firmwareValues = [System.Collections.Generic.List[bool]]::new()
        $extensionValues = [System.Collections.Generic.List[bool]]::new()

        foreach ($processor in $processors) {
            if ($processor.VirtualizationFirmwareEnabled -is [bool]) {
                $firmwareValues.Add(
                    [bool]$processor.VirtualizationFirmwareEnabled
                )
            }
            if ($processor.VMMonitorModeExtensions -is [bool]) {
                $extensionValues.Add(
                    [bool]$processor.VMMonitorModeExtensions
                )
            }
        }

        # Only make a system-wide claim when every
        # enumerated processor supplied that observation.
        if ($firmwareValues.Count -eq $processors.Count) {
            $record["VirtualizationFirmwareEnabled"] = (
                -not $firmwareValues.Contains($false)
            )
            $hasUsableEvidence = $true
        }

        if ($extensionValues.Count -eq $processors.Count) {
            $record["VMMonitorModeExtensions"] = (
                -not $extensionValues.Contains($false)
            )
            $hasUsableEvidence = $true
        }
    }
}
catch {
    # Preserve the system and Device Guard observations.
}

try {
    $guard = Get-CimInstance `
        -Namespace "root\Microsoft\Windows\DeviceGuard" `
        -ClassName Win32_DeviceGuard -ErrorAction Stop

    if ($null -ne $guard) {
        $record["DeviceGuardQueryStatus"] = "Succeeded"
        $status = $guard.VirtualizationBasedSecurityStatus

        if (
            $status -is [int] -or
            $status -is [uint32] -or
            $status -is [int64]
        ) {
            $statusCode = [int]$status

            if ($statusCode -in 0, 1, 2) {
                $record["VirtualizationBasedSecurityStatus"] = $statusCode
                $hasUsableEvidence = $true
            }
        }
    }
}
catch {
    # Device Guard may require elevation.
    # Unavailable does not mean VBS is disabled.
}

if (-not $hasUsableEvidence) {
    [Console]::Error.WriteLine(
        "Virtualization collection unavailable: no usable observations."
    )
    exit 1
}

ConvertTo-Json -InputObject ([PSCustomObject]$record) `
    -Depth 3 -Compress
"""


def collect_virtualization(
    timeout_seconds: int = 30,
) -> VirtualizationSnapshot:
    """Collect read-only Windows virtualization observations."""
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
                subprocess,
                "CREATE_NO_WINDOW",
                0,
            ),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VirtualizationCollectorError(
            "Unable to run the virtualization collector."
        ) from exc

    if completed.returncode != 0:
        raise VirtualizationCollectorError(
            "Virtualization collection failed or was unavailable."
        )

    if not completed.stdout.strip():
        raise VirtualizationCollectorError(
            "Virtualization collector returned no data."
        )

    try:
        record = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise VirtualizationCollectorError(
            "Virtualization collector returned invalid JSON."
        ) from exc

    try:
        snapshot = virtualization_from_record(record)
    except (TypeError, ValueError) as exc:
        raise VirtualizationCollectorError(
            "Virtualization evidence is malformed."
        ) from exc

    if all(
        value is None
        for value in (
            snapshot.hypervisor_present,
            snapshot.virtualization_firmware_enabled,
            snapshot.vm_monitor_mode_extensions,
            snapshot.vbs_status,
        )
    ):
        raise VirtualizationCollectorError(
            "Virtualization collector returned no usable observations."
        )

    return snapshot
