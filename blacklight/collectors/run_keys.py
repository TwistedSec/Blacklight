import json
import subprocess

from blacklight.models.run_key import RunKeySnapshot


class RunKeyCollectorError(Exception):
    """Raised when Run/RunOnce collection fails."""


_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$runPath = 'Software\Microsoft\Windows\CurrentVersion\Run'
$runOncePath = 'Software\Microsoft\Windows\CurrentVersion\RunOnce'

$currentSid = (
    [System.Security.Principal.WindowsIdentity]::GetCurrent()
).User.Value

function Get-RunKeyValues {
    param(
        [Microsoft.Win32.RegistryHive]$Hive,
        [Microsoft.Win32.RegistryView]$View,
        [string]$Scope,
        [string]$RegistryViewName,
        [string]$UserSid
    )

    $base = $null

    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
            $Hive,
            $View
        )

        foreach ($keyInfo in @(
            [PSCustomObject]@{
                Name = 'Run'
                Path = $runPath
            },
            [PSCustomObject]@{
                Name = 'RunOnce'
                Path = $runOncePath
            }
        )) {
            $key = $null

            try {
                $key = $base.OpenSubKey(
                    $keyInfo.Path,
                    $false
                )

                if ($null -eq $key) {
                    continue
                }

                foreach ($valueName in $key.GetValueNames()) {
                    $kind = $key.GetValueKind(
                        $valueName
                    )

                    $value = $key.GetValue(
                        $valueName,
                        $null,
                        [Microsoft.Win32.RegistryValueOptions]::
                            DoNotExpandEnvironmentNames
                    )

                    if ($value -is [array]) {
                        $valueText = (
                            [string]::Join(
                                [char]0,
                                [string[]]$value
                            )
                        )
                    }
                    elseif ($null -eq $value) {
                        $valueText = ''
                    }
                    else {
                        $valueText = [string]$value
                    }

                    [PSCustomObject]@{
                        Scope = $Scope
                        KeyName = $keyInfo.Name
                        ValueName = [string]$valueName
                        ValueData = $valueText
                        ValueType = [string]$kind
                        RegistryView = $RegistryViewName
                        UserSid = $UserSid
                    }
                }
            }
            finally {
                if ($null -ne $key) {
                    $key.Dispose()
                }
            }
        }
    }
    finally {
        if ($null -ne $base) {
            $base.Dispose()
        }
    }
}

$results = @()

if ([Environment]::Is64BitOperatingSystem) {
    $results += @(
        Get-RunKeyValues `
            -Hive LocalMachine `
            -View Registry64 `
            -Scope 'Machine' `
            -RegistryViewName 'Registry64' `
            -UserSid $null
    )

    $results += @(
        Get-RunKeyValues `
            -Hive LocalMachine `
            -View Registry32 `
            -Scope 'Machine' `
            -RegistryViewName 'Registry32' `
            -UserSid $null
    )

    $userView = (
        [Microsoft.Win32.RegistryView]::Registry64
    )
}
else {
    $results += @(
        Get-RunKeyValues `
            -Hive LocalMachine `
            -View Registry32 `
            -Scope 'Machine' `
            -RegistryViewName 'Registry32' `
            -UserSid $null
    )

    $userView = (
        [Microsoft.Win32.RegistryView]::Registry32
    )
}

$results += @(
    Get-RunKeyValues `
        -Hive CurrentUser `
        -View $userView `
        -Scope 'User' `
        -RegistryViewName 'Shared' `
        -UserSid $currentSid
)

$results |
    Sort-Object `
        Scope,
        UserSid,
        RegistryView,
        KeyName,
        ValueName |
    ConvertTo-Json -Depth 3 -Compress
"""


def _required_string(
    value,
    field_name: str,
) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise RunKeyCollectorError(
            f"{field_name} is required."
        )

    return value


def _string(
    value,
    field_name: str,
) -> str:
    if not isinstance(value, str):
        raise RunKeyCollectorError(
            f"{field_name} must be a string."
        )

    return value


def _optional_string(
    value,
    field_name: str,
) -> str | None:
    if value is None:
        return None

    if not isinstance(value, str):
        raise RunKeyCollectorError(
            f"{field_name} must be a string or null."
        )

    if not value.strip():
        return None

    return value


def _as_records(
    value,
) -> list[dict]:
    if value is None:
        return []

    if isinstance(value, dict):
        return [value]

    if isinstance(value, list):
        if not all(
            isinstance(item, dict)
            for item in value
        ):
            raise RunKeyCollectorError(
                "Run key collection must contain objects."
            )

        return value

    raise RunKeyCollectorError(
        "Run key collection must be an object or array."
    )


def _parse_entry(
    record: dict,
) -> RunKeySnapshot:
    scope = _required_string(
        record.get("Scope"),
        "Scope",
    )

    user_sid = _optional_string(
        record.get("UserSid"),
        "UserSid",
    )

    if scope == "User" and user_sid is None:
        raise RunKeyCollectorError(
            "User Run key evidence requires a SID."
        )

    if scope == "Machine" and user_sid is not None:
        raise RunKeyCollectorError(
            "Machine Run key evidence cannot have a SID."
        )

    return RunKeySnapshot(
        scope=scope,
        key_name=_required_string(
            record.get("KeyName"),
            "KeyName",
        ),
        value_name=_string(
            record.get("ValueName"),
            "ValueName",
        ),
        value_data=_string(
            record.get("ValueData"),
            "ValueData",
        ),
        value_type=_required_string(
            record.get("ValueType"),
            "ValueType",
        ),
        registry_view=_required_string(
            record.get("RegistryView"),
            "RegistryView",
        ),
        user_sid=user_sid,
    )


def collect_run_keys(
) -> tuple[RunKeySnapshot, ...]:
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
        raise RunKeyCollectorError(
            "Unable to launch Run key collection."
        ) from exc

    if result.returncode != 0:
        message = result.stderr.strip()

        raise RunKeyCollectorError(
            message
            or "Run key collection failed."
        )

    raw = result.stdout.strip()

    if not raw:
        return ()

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RunKeyCollectorError(
            "Run key collection returned invalid JSON."
        ) from exc

    entries = tuple(
        _parse_entry(record)
        for record in _as_records(data)
    )

    return tuple(
        sorted(
            entries,
            key=lambda entry: (
                entry.scope.casefold(),
                (
                    entry.user_sid.casefold()
                    if entry.user_sid
                    else ""
                ),
                entry.registry_view.casefold(),
                entry.key_name.casefold(),
                entry.value_name.casefold(),
            ),
        )
    )
