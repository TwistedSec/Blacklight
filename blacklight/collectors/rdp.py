import json
import subprocess

from blacklight.models.rdp import (
    RdpConfigurationSnapshot,
)


class RdpCollectorError(Exception):
    """Raised when RDP configuration collection fails."""


_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$terminalServerKey = (
    'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
)

$rdpTcpKey = (
    'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
)

$terminalServerKeyPresent = Test-Path `
    -LiteralPath $terminalServerKey `
    -ErrorAction Stop

$rdpTcpKeyPresent = Test-Path `
    -LiteralPath $rdpTcpKey `
    -ErrorAction Stop

$terminalServer = $null
$rdpTcp = $null

if ($terminalServerKeyPresent) {
    $terminalServer = Get-ItemProperty `
        -LiteralPath $terminalServerKey `
        -ErrorAction Stop
}

if ($rdpTcpKeyPresent) {
    $rdpTcp = Get-ItemProperty `
        -LiteralPath $rdpTcpKey `
        -ErrorAction Stop
}

$fDenyTSConnections = $null
$userAuthentication = $null
$portNumber = $null

if ($null -ne $terminalServer) {
    if (
        $null -ne (
            $terminalServer.PSObject.Properties[
                'fDenyTSConnections'
            ]
        )
    ) {
        $value = $terminalServer.fDenyTSConnections

        if ($null -ne $value) {
            $fDenyTSConnections = [int]$value
        }
    }
}

if ($null -ne $rdpTcp) {
    if (
        $null -ne (
            $rdpTcp.PSObject.Properties[
                'UserAuthentication'
            ]
        )
    ) {
        $value = $rdpTcp.UserAuthentication

        if ($null -ne $value) {
            $userAuthentication = [int]$value
        }
    }

    if (
        $null -ne (
            $rdpTcp.PSObject.Properties[
                'PortNumber'
            ]
        )
    ) {
        $value = $rdpTcp.PortNumber

        if ($null -ne $value) {
            $portNumber = [int]$value
        }
    }
}

$termService = Get-CimInstance `
    Win32_Service `
    -Filter "Name='TermService'" `
    -ErrorAction Stop

$termServicePresent = (
    $null -ne $termService
)

$termServiceState = $null
$termServiceStartMode = $null

if ($termServicePresent) {
    $termServiceState = [string]$termService.State
    $termServiceStartMode = [string]$termService.StartMode
}

[PSCustomObject]@{
    TerminalServerKeyPresent = (
        [bool]$terminalServerKeyPresent
    )
    RdpTcpKeyPresent = (
        [bool]$rdpTcpKeyPresent
    )
    FDenyTSConnections = $fDenyTSConnections
    UserAuthentication = $userAuthentication
    PortNumber = $portNumber
    TermServicePresent = (
        [bool]$termServicePresent
    )
    TermServiceState = $termServiceState
    TermServiceStartMode = $termServiceStartMode
} |
    ConvertTo-Json -Depth 3 -Compress
"""


def _required_bool(
    value,
    field_name: str,
) -> bool:
    if not isinstance(value, bool):
        raise RdpCollectorError(
            f"{field_name} must be a boolean."
        )

    return value


def _optional_int(
    value,
    field_name: str,
) -> int | None:
    if value is None:
        return None

    if (
        isinstance(value, bool)
        or not isinstance(value, int)
    ):
        raise RdpCollectorError(
            f"{field_name} must be an integer "
            "or null."
        )

    return value


def _optional_string(
    value,
    field_name: str,
) -> str | None:
    if value is None:
        return None

    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise RdpCollectorError(
            f"{field_name} must be a non-empty "
            "string or null."
        )

    return value


def _parse_collection(
    data,
) -> RdpConfigurationSnapshot:
    if not isinstance(data, dict):
        raise RdpCollectorError(
            "RDP configuration collection "
            "must be an object."
        )

    terminal_server_key_present = (
        _required_bool(
            data.get(
                "TerminalServerKeyPresent"
            ),
            "TerminalServerKeyPresent",
        )
    )

    rdp_tcp_key_present = _required_bool(
        data.get("RdpTcpKeyPresent"),
        "RdpTcpKeyPresent",
    )

    f_deny_ts_connections = _optional_int(
        data.get("FDenyTSConnections"),
        "FDenyTSConnections",
    )

    user_authentication = _optional_int(
        data.get("UserAuthentication"),
        "UserAuthentication",
    )

    port_number = _optional_int(
        data.get("PortNumber"),
        "PortNumber",
    )

    termservice_present = _required_bool(
        data.get("TermServicePresent"),
        "TermServicePresent",
    )

    termservice_state = _optional_string(
        data.get("TermServiceState"),
        "TermServiceState",
    )

    termservice_start_mode = _optional_string(
        data.get("TermServiceStartMode"),
        "TermServiceStartMode",
    )

    if (
        not terminal_server_key_present
        and f_deny_ts_connections is not None
    ):
        raise RdpCollectorError(
            "Absent Terminal Server key cannot "
            "contain fDenyTSConnections."
        )

    if (
        not rdp_tcp_key_present
        and (
            user_authentication is not None
            or port_number is not None
        )
    ):
        raise RdpCollectorError(
            "Absent RDP-Tcp key cannot contain "
            "RDP-Tcp values."
        )

    if (
        not termservice_present
        and (
            termservice_state is not None
            or termservice_start_mode is not None
        )
    ):
        raise RdpCollectorError(
            "Absent TermService cannot contain "
            "service state."
        )

    return RdpConfigurationSnapshot(
        terminal_server_key_present=(
            terminal_server_key_present
        ),
        rdp_tcp_key_present=(
            rdp_tcp_key_present
        ),
        f_deny_ts_connections=(
            f_deny_ts_connections
        ),
        user_authentication=(
            user_authentication
        ),
        port_number=port_number,
        termservice_present=(
            termservice_present
        ),
        termservice_state=(
            termservice_state
        ),
        termservice_start_mode=(
            termservice_start_mode
        ),
    )


def collect_rdp_configuration(
) -> RdpConfigurationSnapshot:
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
        raise RdpCollectorError(
            "Unable to launch RDP "
            "configuration collection."
        ) from exc

    if result.returncode != 0:
        message = result.stderr.strip()

        raise RdpCollectorError(
            message
            or "RDP configuration collection "
            "failed."
        )

    raw = result.stdout.strip()

    if not raw:
        raise RdpCollectorError(
            "RDP configuration collection "
            "returned no data."
        )

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RdpCollectorError(
            "RDP configuration collection "
            "returned invalid JSON."
        ) from exc

    return _parse_collection(data)
