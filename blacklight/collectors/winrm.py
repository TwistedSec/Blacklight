import json
import subprocess

from blacklight.models.winrm import (
    WinRmConfigurationSnapshot,
    WinRmListenerSnapshot,
)


class WinRmCollectorError(Exception):
    """Raised when WinRM configuration collection fails."""


_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$wsmanKey = (
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN'
)

$serviceKey = (
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service'
)

$listenerKey = (
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener'
)

$policyKey = (
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM'
)

$service = Get-CimInstance `
    Win32_Service `
    -Filter "Name='WinRM'" `
    -ErrorAction Stop

$servicePresent = (
    $null -ne $service
)

$serviceState = $null
$serviceStartMode = $null

if ($servicePresent) {
    $serviceState = [string]$service.State
    $serviceStartMode = [string]$service.StartMode
}

$wsmanRegistryPresent = Test-Path `
    -LiteralPath $wsmanKey

$serviceRegistryPresent = Test-Path `
    -LiteralPath $serviceKey

$listenerRegistryPresent = Test-Path `
    -LiteralPath $listenerKey

$policyRegistryPresent = Test-Path `
    -LiteralPath $policyKey

$allowRemoteRequests = $null

if ($serviceRegistryPresent) {
    $serviceValues = Get-ItemProperty `
        -LiteralPath $serviceKey `
        -ErrorAction Stop

    $property = (
        $serviceValues.PSObject.Properties[
            'allow_remote_requests'
        ]
    )

    if ($null -ne $property) {
        if ($null -ne $property.Value) {
            $allowRemoteRequests = (
                [int]$property.Value
            )
        }
    }
}

$listeners = @()

if ($listenerRegistryPresent) {
    $listeners = @(
        Get-ChildItem `
            -LiteralPath $listenerKey `
            -ErrorAction Stop |
        ForEach-Object {
            $registryName = [string]$_.PSChildName

            $values = Get-ItemProperty `
                -LiteralPath $_.PSPath `
                -ErrorAction Stop

            $address = $null
            $transport = $null
            $port = $null
            $uriPrefix = $null
            $certificateThumbprint = $null

            if ($registryName -match '^(.*)\+([^+]+)$') {
                $address = [string]$Matches[1]
                $transport = [string]$Matches[2]
            }

            $property = (
                $values.PSObject.Properties[
                    'Port'
                ]
            )

            if (
                $null -ne $property -and
                $null -ne $property.Value
            ) {
                $port = [int]$property.Value
            }

            $property = (
                $values.PSObject.Properties[
                    'uriprefix'
                ]
            )

            if (
                $null -ne $property -and
                $null -ne $property.Value
            ) {
                $uriPrefix = [string]$property.Value
            }

            $property = (
                $values.PSObject.Properties[
                    'CertificateThumbprint'
                ]
            )

            if (
                $null -ne $property -and
                $null -ne $property.Value
            ) {
                $certificateThumbprint = (
                    [string]$property.Value
                )
            }

            [PSCustomObject]@{
                RegistryName = $registryName
                Address = $address
                Transport = $transport
                Port = $port
                UriPrefix = $uriPrefix
                CertificateThumbprint = (
                    $certificateThumbprint
                )
            }
        } |
        Sort-Object RegistryName
    )
}

[PSCustomObject]@{
    ServicePresent = [bool]$servicePresent
    ServiceState = $serviceState
    ServiceStartMode = $serviceStartMode

    WsmanRegistryPresent = (
        [bool]$wsmanRegistryPresent
    )

    ServiceRegistryPresent = (
        [bool]$serviceRegistryPresent
    )

    ListenerRegistryPresent = (
        [bool]$listenerRegistryPresent
    )

    PolicyRegistryPresent = (
        [bool]$policyRegistryPresent
    )

    AllowRemoteRequests = $allowRemoteRequests
    Listeners = @($listeners)
} |
    ConvertTo-Json -Depth 5 -Compress
"""


def _required_bool(
    value,
    field_name: str,
) -> bool:
    if not isinstance(value, bool):
        raise WinRmCollectorError(
            f"{field_name} must be a boolean."
        )

    return value


def _required_string(
    value,
    field_name: str,
) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise WinRmCollectorError(
            f"{field_name} must be a non-empty "
            "string."
        )

    return value.strip()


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
        raise WinRmCollectorError(
            f"{field_name} must be a non-empty "
            "string or null."
        )

    return value.strip()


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
        raise WinRmCollectorError(
            f"{field_name} must be an integer "
            "or null."
        )

    return value


def _parse_listener(
    data,
) -> WinRmListenerSnapshot:
    if not isinstance(data, dict):
        raise WinRmCollectorError(
            "WinRM listener record is malformed."
        )

    return WinRmListenerSnapshot(
        registry_name=_required_string(
            data.get("RegistryName"),
            "RegistryName",
        ),
        address=_optional_string(
            data.get("Address"),
            "Address",
        ),
        transport=_optional_string(
            data.get("Transport"),
            "Transport",
        ),
        port=_optional_int(
            data.get("Port"),
            "Port",
        ),
        uri_prefix=_optional_string(
            data.get("UriPrefix"),
            "UriPrefix",
        ),
        certificate_thumbprint=(
            _optional_string(
                data.get(
                    "CertificateThumbprint"
                ),
                "CertificateThumbprint",
            )
        ),
    )


def _parse_collection(
    data,
) -> WinRmConfigurationSnapshot:
    if not isinstance(data, dict):
        raise WinRmCollectorError(
            "WinRM configuration collection "
            "must be an object."
        )

    service_present = _required_bool(
        data.get("ServicePresent"),
        "ServicePresent",
    )

    service_state = _optional_string(
        data.get("ServiceState"),
        "ServiceState",
    )

    service_start_mode = _optional_string(
        data.get("ServiceStartMode"),
        "ServiceStartMode",
    )

    wsman_registry_present = _required_bool(
        data.get("WsmanRegistryPresent"),
        "WsmanRegistryPresent",
    )

    service_registry_present = _required_bool(
        data.get("ServiceRegistryPresent"),
        "ServiceRegistryPresent",
    )

    listener_registry_present = _required_bool(
        data.get("ListenerRegistryPresent"),
        "ListenerRegistryPresent",
    )

    policy_registry_present = _required_bool(
        data.get("PolicyRegistryPresent"),
        "PolicyRegistryPresent",
    )

    allow_remote_requests = _optional_int(
        data.get("AllowRemoteRequests"),
        "AllowRemoteRequests",
    )

    listeners_raw = data.get("Listeners")

    if not isinstance(listeners_raw, list):
        raise WinRmCollectorError(
            "Listeners must be an array."
        )

    listeners = tuple(
        _parse_listener(item)
        for item in listeners_raw
    )

    if (
        not service_present
        and (
            service_state is not None
            or service_start_mode is not None
        )
    ):
        raise WinRmCollectorError(
            "Absent WinRM service cannot contain "
            "service state."
        )

    if (
        not service_registry_present
        and allow_remote_requests is not None
    ):
        raise WinRmCollectorError(
            "Absent WinRM service registry key "
            "cannot contain allow_remote_requests."
        )

    if (
        not listener_registry_present
        and listeners
    ):
        raise WinRmCollectorError(
            "Absent WinRM listener registry key "
            "cannot contain listeners."
        )

    return WinRmConfigurationSnapshot(
        service_present=service_present,
        wsman_registry_present=(
            wsman_registry_present
        ),
        service_registry_present=(
            service_registry_present
        ),
        listener_registry_present=(
            listener_registry_present
        ),
        policy_registry_present=(
            policy_registry_present
        ),
        service_state=service_state,
        service_start_mode=service_start_mode,
        allow_remote_requests=(
            allow_remote_requests
        ),
        listeners=listeners,
    )


def collect_winrm_configuration(
) -> WinRmConfigurationSnapshot:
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
        raise WinRmCollectorError(
            "Unable to launch WinRM "
            "configuration collection."
        ) from exc

    if result.returncode != 0:
        message = result.stderr.strip()

        raise WinRmCollectorError(
            message
            or "WinRM configuration collection "
            "failed."
        )

    raw = result.stdout.strip()

    if not raw:
        raise WinRmCollectorError(
            "WinRM configuration collection "
            "returned no data."
        )

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise WinRmCollectorError(
            "WinRM configuration collection "
            "returned invalid JSON."
        ) from exc

    return _parse_collection(data)
