import json
import subprocess

from blacklight.models.network import (
    ListenerExposure,
    ListenerSnapshot,
)


def classify_listener_exposure(
    local_address: str,
) -> ListenerExposure:
    if local_address in {"127.0.0.1", "::1"}:
        return ListenerExposure.LOOPBACK_ONLY

    if local_address in {"0.0.0.0", "::"}:
        return ListenerExposure.ALL_INTERFACES

    return ListenerExposure.SPECIFIC_INTERFACE


def _string_tuple(value: object) -> tuple[str, ...]:
    if value is None:
        return ()

    if isinstance(value, str):
        return (value,) if value else ()

    if isinstance(value, (list, tuple)):
        return tuple(
            str(item)
            for item in value
            if item is not None and str(item)
        )

    return (str(value),)


def listener_from_record(
    record: dict[str, object],
) -> ListenerSnapshot:
    local_address = str(record["LocalAddress"])
    local_port = int(record["LocalPort"])

    process_id_raw = record.get("ProcessId")

    process_id = (
        int(process_id_raw)
        if process_id_raw is not None
        else None
    )

    return ListenerSnapshot(
        local_address=local_address,
        local_port=local_port,
        exposure=classify_listener_exposure(
            local_address
        ),
        process_id=process_id,
        process_name=(
            str(record["ProcessName"])
            if record.get("ProcessName") is not None
            else None
        ),
        process_path=(
            str(record["ProcessPath"])
            if record.get("ProcessPath") is not None
            else None
        ),
        process_user_sid=(
            str(record["ProcessUserSid"])
            if record.get("ProcessUserSid") is not None
            else None
        ),
        services=_string_tuple(
            record.get("Services")
        ),
        profiles=_string_tuple(
            record.get("Profiles")
        ),
        interfaces=_string_tuple(
            record.get("Interfaces")
        ),
    )


class TcpListenerCollectorError(RuntimeError):
    """Raised when TCP listener collection cannot be completed."""


_POWERSHELL_SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$ErrorActionPreference = "Stop"

try {
    $connectionProfiles = @()

    try {
        $connectionProfiles = @(
            Get-NetConnectionProfile -ErrorAction Stop
        )
    }
    catch {}

    $ipAddressObjects = @()

    try {
        $ipAddressObjects = @(
            Get-NetIPAddress -ErrorAction Stop
        )
    }
    catch {}

    $servicesByPid = @{}

    try {
        $runningServices = @(
            Get-CimInstance Win32_Service -ErrorAction Stop |
            Where-Object {
                $_.ProcessId -gt 0
            }
        )

        foreach ($service in $runningServices) {
            $pidKey = [string]$service.ProcessId

            if (-not $servicesByPid.ContainsKey($pidKey)) {
                $servicesByPid[$pidKey] = @()
            }

            $servicesByPid[$pidKey] += [string]$service.Name
        }
    }
    catch {}

    $connections = @(
        Get-NetTCPConnection `
            -State Listen `
            -ErrorAction Stop
    )

    $records = @()

    foreach ($connection in $connections) {
        $processName = $null
        $processPath = $null
        $processUserSid = $null

        try {
            $process = Get-Process `
                -Id $connection.OwningProcess `
                -ErrorAction Stop

            $processName = [string]$process.ProcessName

            try {
                if ($process.Path) {
                    $processPath = [string]$process.Path
                }
            }
            catch {}
        }
        catch {}

        try {
            $cimProcess = Get-CimInstance `
                Win32_Process `
                -Filter "ProcessId = $($connection.OwningProcess)" `
                -ErrorAction Stop

            if ($cimProcess) {
                $ownerSidResult = Invoke-CimMethod `
                    -InputObject $cimProcess `
                    -MethodName GetOwnerSid `
                    -ErrorAction Stop

                if (
                    $ownerSidResult.ReturnValue -eq 0 -and
                    -not [string]::IsNullOrWhiteSpace(
                        $ownerSidResult.Sid
                    )
                ) {
                    $processUserSid = [string]$ownerSidResult.Sid
                }
            }
        }
        catch {}

        $listenerInterfaces = @()
        $listenerProfiles = @()

        if (
            $connection.LocalAddress -eq "0.0.0.0" -or
            $connection.LocalAddress -eq "::"
        ) {
            $listenerInterfaces = @(
                $connectionProfiles |
                Select-Object `
                    -ExpandProperty InterfaceAlias `
                    -Unique
            )

            $listenerProfiles = @(
                $connectionProfiles |
                ForEach-Object {
                    [string]$_.NetworkCategory
                } |
                Select-Object -Unique
            )
        }
        elseif (
            $connection.LocalAddress -ne "127.0.0.1" -and
            $connection.LocalAddress -ne "::1"
        ) {
            $matchingAddresses = @(
                $ipAddressObjects |
                Where-Object {
                    $_.IPAddress -eq $connection.LocalAddress
                }
            )

            foreach ($ipAddress in $matchingAddresses) {
                if ($ipAddress.InterfaceAlias) {
                    $listenerInterfaces +=
                        [string]$ipAddress.InterfaceAlias
                }

                $matchingProfiles = @(
                    $connectionProfiles |
                    Where-Object {
                        $_.InterfaceIndex -eq
                            $ipAddress.InterfaceIndex
                    }
                )

                foreach ($profile in $matchingProfiles) {
                    $listenerProfiles +=
                        [string]$profile.NetworkCategory
                }
            }

            $listenerInterfaces = @(
                $listenerInterfaces |
                Select-Object -Unique
            )

            $listenerProfiles = @(
                $listenerProfiles |
                Select-Object -Unique
            )
        }

        $listenerServices = @()
        $pidKey = [string]$connection.OwningProcess

        if ($servicesByPid.ContainsKey($pidKey)) {
            $listenerServices = @(
                $servicesByPid[$pidKey]
            )
        }

        $records += [PSCustomObject]@{
            LocalAddress   = [string]$connection.LocalAddress
            LocalPort      = [int]$connection.LocalPort
            ProcessId      = [int]$connection.OwningProcess
            ProcessName    = $processName
            ProcessPath    = $processPath
            ProcessUserSid = $processUserSid
            Services       = $listenerServices
            Profiles       = $listenerProfiles
            Interfaces     = $listenerInterfaces
        }
    }

    $output = @(
        $records |
        Sort-Object LocalPort, LocalAddress
    )

    ConvertTo-Json `
        -InputObject $output `
        -Depth 4 `
        -Compress
}
catch {
    [Console]::Error.WriteLine(
        $_.Exception.Message
    )

    exit 1
}
"""


def collect_tcp_listeners(
    timeout_seconds: int = 60,
) -> tuple[ListenerSnapshot, ...]:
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
        raise TcpListenerCollectorError(
            "Unable to run the TCP listener collector."
        ) from exc

    if completed.returncode != 0:
        message = completed.stderr.strip()

        if not message:
            message = "PowerShell TCP listener collection failed."

        raise TcpListenerCollectorError(message)

    output = completed.stdout.strip()

    if not output:
        return ()

    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        raise TcpListenerCollectorError(
            "TCP listener collector returned invalid JSON."
        ) from exc

    if isinstance(data, dict):
        records = [data]
    elif isinstance(data, list):
        records = data
    else:
        raise TcpListenerCollectorError(
            "TCP listener collector returned malformed data."
        )

    listeners = []

    for record in records:
        if not isinstance(record, dict):
            raise TcpListenerCollectorError(
                "TCP listener record is malformed."
            )

        try:
            listeners.append(
                listener_from_record(record)
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise TcpListenerCollectorError(
                "TCP listener record is malformed."
            ) from exc

    # Windows may transiently return the same listener observation
    # more than once. Collapse only fully identical evidence here.
    # Conflicting observations must remain separate so comparison can
    # reject them rather than silently discard ownership information.
    unique_listeners = []
    seen_listeners = set()

    for listener in listeners:
        if listener in seen_listeners:
            continue

        seen_listeners.add(listener)
        unique_listeners.append(listener)

    return tuple(unique_listeners)
