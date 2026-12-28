import json
import subprocess

from blacklight.models.service import ServiceSnapshot


class ServiceCollectorError(RuntimeError):
    """Raised when Windows service collection cannot be completed."""


_POWERSHELL_SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$ErrorActionPreference = "Stop"

try {
    $serviceTypeByName = @{}

    Get-Service -ErrorAction Stop |
        ForEach-Object {
            $serviceTypeByName[
                [string]$_.Name
            ] = [int]$_.ServiceType
        }

    $records = @(
        Get-CimInstance Win32_Service -ErrorAction Stop |
        Sort-Object Name |
        ForEach-Object {
            $processId = $null
            $serviceTypeValue = $null

            if (
                $_.ProcessId -ne $null -and
                [int64]$_.ProcessId -gt 0
            ) {
                $processId = [int64]$_.ProcessId
            }

            $serviceName = [string]$_.Name

            if (
                $serviceTypeByName.ContainsKey(
                    $serviceName
                )
            ) {
                $serviceTypeValue = [int](
                    $serviceTypeByName[
                        $serviceName
                    ]
                )
            }

            [PSCustomObject]@{
                ServiceName = $serviceName
                DisplayName = [string]$_.DisplayName
                State = [string]$_.State
                StartMode = [string]$_.StartMode
                PathName = [string]$_.PathName
                StartName = [string]$_.StartName
                ServiceType = [string]$_.ServiceType
                ServiceTypeValue = $serviceTypeValue
                ProcessId = $processId
            }
        }
    )

    ConvertTo-Json `
        -InputObject $records `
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
        raise ServiceCollectorError(
            "Service record is malformed."
        )

    return value.strip()


def _optional_string(
    record: dict,
    field_name: str,
) -> str | None:
    value = record.get(field_name)

    if value is None:
        return None

    if not isinstance(value, str):
        raise ServiceCollectorError(
            "Service record is malformed."
        )

    value = value.strip()

    return value or None


def _optional_int(
    record: dict,
    field_name: str,
) -> int | None:
    value = record.get(field_name)

    if value is None:
        return None

    if (
        not isinstance(value, int)
        or isinstance(value, bool)
    ):
        raise ServiceCollectorError(
            "Service record is malformed."
        )

    return value


def service_from_record(
    record: dict,
) -> ServiceSnapshot:
    if not isinstance(record, dict):
        raise ServiceCollectorError(
            "Service record is malformed."
        )

    return ServiceSnapshot(
        service_name=_required_string(
            record,
            "ServiceName",
        ),
        display_name=_optional_string(
            record,
            "DisplayName",
        ),
        state=_optional_string(
            record,
            "State",
        ),
        start_mode=_optional_string(
            record,
            "StartMode",
        ),
        path_name=_optional_string(
            record,
            "PathName",
        ),
        start_name=_optional_string(
            record,
            "StartName",
        ),
        service_type=_optional_string(
            record,
            "ServiceType",
        ),
        service_type_value=_optional_int(
            record,
            "ServiceTypeValue",
        ),
        process_id=_optional_int(
            record,
            "ProcessId",
        ),
    )


def collect_services(
    timeout_seconds: int = 30,
) -> tuple[ServiceSnapshot, ...]:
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
        raise ServiceCollectorError(
            "Unable to run the service collector."
        ) from exc

    if completed.returncode != 0:
        message = completed.stderr.strip()

        if not message:
            message = "Service collection failed."

        raise ServiceCollectorError(message)

    output = completed.stdout.strip()

    if not output:
        return ()

    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        raise ServiceCollectorError(
            "Service collector returned invalid JSON."
        ) from exc

    if isinstance(data, dict):
        records = [data]
    elif isinstance(data, list):
        records = data
    else:
        raise ServiceCollectorError(
            "Service collector returned malformed data."
        )

    services = tuple(
        service_from_record(record)
        for record in records
    )

    return tuple(
        sorted(
            services,
            key=lambda service: (
                service.service_name.casefold()
            ),
        )
    )
