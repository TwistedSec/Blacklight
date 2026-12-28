import json
import subprocess

from blacklight.models.system import SystemContextSnapshot


class SystemContextCollectorError(RuntimeError):
    """Raised when Windows system context cannot be collected."""


_POWERSHELL_SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$ErrorActionPreference = "Stop"

try {
    $os = Get-CimInstance `
        Win32_OperatingSystem `
        -ErrorAction Stop

    $registry = Get-ItemProperty `
        "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" `
        -ErrorAction Stop

    $identity =
        [Security.Principal.WindowsIdentity]::GetCurrent()

    $principal =
        [Security.Principal.WindowsPrincipal]::new(
            $identity
        )

    $isElevated =
        $principal.IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator
        )

    $buildNumber = [int]$os.BuildNumber
    $isWorkstation = ([int]$os.ProductType -eq 1)

    $windowsName = "Unsupported Windows"
    $supportedOS = $false
    $supportStatus = "Unsupported Windows version"

    if ($isWorkstation -and $buildNumber -ge 22000) {
        $windowsName = "Windows 11"
        $supportedOS = $true
        $supportStatus = "Supported - Windows 11"
    }
    elseif ($isWorkstation -and $buildNumber -ge 10240) {
        $windowsName = "Windows 10"
        $supportedOS = $true
        $supportStatus = "Supported - Windows 10"
    }
    elseif (-not $isWorkstation) {
        $supportStatus =
            "Unsupported - Windows Server is not a v1.0 target"
    }

    $productName = [string]$registry.ProductName

    if ([string]::IsNullOrWhiteSpace($productName)) {
        $productName = [string]$os.Caption
    }

    $edition = [string]$registry.EditionID

    if ([string]::IsNullOrWhiteSpace($edition)) {
        $edition = "Unknown"
    }

    [PSCustomObject]@{
        Hostname       = [string]$env:COMPUTERNAME
        UserAccount    = [string]$identity.Name

        WindowsName    = $windowsName
        WindowsProduct = $productName
        WindowsEdition = $edition
        WindowsVersion = [string]$os.Version
        WindowsBuild   = [string]$os.BuildNumber

        Architecture   = [string]$env:PROCESSOR_ARCHITECTURE
        IsElevated     = [bool]$isElevated

        SupportedOS    = [bool]$supportedOS
        SupportStatus  = $supportStatus
    } |
        ConvertTo-Json `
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
    record: dict[str, object],
    field_name: str,
) -> str:
    value = record.get(field_name)

    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"System context field '{field_name}' is required."
        )

    return value.strip()


def _required_bool(
    record: dict[str, object],
    field_name: str,
) -> bool:
    value = record.get(field_name)

    if not isinstance(value, bool):
        raise ValueError(
            f"System context field '{field_name}' must be boolean."
        )

    return value


def system_context_from_record(
    record: dict[str, object],
) -> SystemContextSnapshot:
    return SystemContextSnapshot(
        hostname=_required_string(
            record,
            "Hostname",
        ),
        user_account=_required_string(
            record,
            "UserAccount",
        ),
        windows_name=_required_string(
            record,
            "WindowsName",
        ),
        windows_product=_required_string(
            record,
            "WindowsProduct",
        ),
        windows_edition=_required_string(
            record,
            "WindowsEdition",
        ),
        windows_version=_required_string(
            record,
            "WindowsVersion",
        ),
        windows_build=_required_string(
            record,
            "WindowsBuild",
        ),
        architecture=_required_string(
            record,
            "Architecture",
        ),
        is_elevated=_required_bool(
            record,
            "IsElevated",
        ),
        supported_os=_required_bool(
            record,
            "SupportedOS",
        ),
        support_status=_required_string(
            record,
            "SupportStatus",
        ),
    )


def collect_system_context(
    timeout_seconds: int = 30,
) -> SystemContextSnapshot:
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
        raise SystemContextCollectorError(
            "Unable to run the system context collector."
        ) from exc

    if completed.returncode != 0:
        message = completed.stderr.strip()

        if not message:
            message = "System context collection failed."

        raise SystemContextCollectorError(message)

    output = completed.stdout.strip()

    if not output:
        raise SystemContextCollectorError(
            "System context collector returned no data."
        )

    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        raise SystemContextCollectorError(
            "System context collector returned invalid JSON."
        ) from exc

    if not isinstance(data, dict):
        raise SystemContextCollectorError(
            "System context collector returned malformed data."
        )

    try:
        return system_context_from_record(data)
    except (TypeError, ValueError) as exc:
        raise SystemContextCollectorError(
            "System context record is malformed."
        ) from exc
