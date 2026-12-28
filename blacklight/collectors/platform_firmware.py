import json
import subprocess

from blacklight.models.platform_firmware import (
    PlatformFirmwareSnapshot,
)


class PlatformFirmwareCollectorError(RuntimeError):
    """Raised when Windows BIOS evidence cannot be collected."""


_POWERSHELL_SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$ErrorActionPreference = "Stop"

try {
    # BIOS identification is independent of boot configuration.
    # Its failure must not prevent other read-only queries.
    $bios = $null

    try {
        $bios = Get-CimInstance `
            -ClassName Win32_BIOS `
            -ErrorAction Stop
    }
    catch {
        # BIOS identification remains Unknown. Continue with
        # independent boot-mode and Secure Boot observations.
    }

    $releaseDate = $null

    if ($null -ne $bios.ReleaseDate) {
        # CIM normally exposes this property as a DateTime.
        # The date identifies the firmware's reported release,
        # not the date the firmware was installed.
        try {
            $releaseDate = (
                [datetime]$bios.ReleaseDate
            ).ToString(
                "yyyy-MM-dd",
                [System.Globalization.CultureInfo]::InvariantCulture
            )
        }
        catch {
            # An unrecognized date is unknown, not evidence
            # that the firmware has no release date.
            $releaseDate = $null
        }
    }

    # Determine the firmware mode independently of BIOS identity.
    # A failed or unsupported query must leave the observation
    # unknown without discarding the successfully collected BIOS.
    $bootMode = $null

    try {
        $computerInfo = Get-ComputerInfo `
            -Property BiosFirmwareType `
            -ErrorAction Stop

        switch ([string]$computerInfo.BiosFirmwareType) {
            "Uefi" {
                $bootMode = "UEFI"
            }
            "Bios" {
                $bootMode = "Legacy BIOS"
            }
            default {
                $bootMode = $null
            }
        }
    }
    catch {
        $bootMode = $null
    }

    # Secure Boot requires a separate privileged query.
    # Access denied and unsupported platforms mean Unknown.
    # Only a successful Boolean result can establish whether
    # Secure Boot was enabled or disabled.
    $secureBootEnabled = $null

    try {
        $secureBootResult = Confirm-SecureBootUEFI `
            -ErrorAction Stop

        if ($secureBootResult -is [bool]) {
            $secureBootEnabled = $secureBootResult
        }
    }
    catch {
        $secureBootEnabled = $null
    }

    # A successful process must contain at least one usable
    # observation. Unknown values alone are not evidence of
    # successful collection. Confirmed False remains valid.
    if (
        [string]::IsNullOrWhiteSpace([string]$bios.Manufacturer) -and
        [string]::IsNullOrWhiteSpace([string]$bios.SMBIOSBIOSVersion) -and
        $null -eq $releaseDate -and
        $null -eq $bootMode -and
        $null -eq $secureBootEnabled
    ) {
        [Console]::Error.WriteLine(
            "Platform firmware collection unavailable: no usable observations."
        )
        exit 1
    }

    [PSCustomObject]@{
        BiosManufacturer = [string]$bios.Manufacturer
        BiosVersion      = [string]$bios.SMBIOSBIOSVersion
        BiosReleaseDate  = $releaseDate
        BootMode         = $bootMode
        SecureBootEnabled = $secureBootEnabled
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



def _optional_bios_string(
    record: dict[str, object],
    field_name: str,
) -> str | None:
    """Validate a BIOS observation without inventing missing values."""
    value = record.get(field_name)

    # Windows may return missing, null, or blank CIM properties.
    # These mean the observation is unknown, not that the
    # corresponding firmware property does not exist.
    if value is None:
        return None

    # Reject unexpected types rather than silently converting
    # them to strings and producing misleading audit evidence.
    if not isinstance(value, str):
        raise ValueError(
            f"BIOS field '{field_name}' must be a string or null."
        )

    normalized = value.strip()

    if not normalized:
        return None

    return normalized


def platform_firmware_from_record(
    record: dict[str, object],
) -> PlatformFirmwareSnapshot:
    """Convert validated Windows BIOS data to immutable evidence."""
    if not isinstance(record, dict):
        raise TypeError(
            "Platform firmware record must be an object."
        )

    # These values identify the firmware reported by Windows.
    # They do not establish when firmware was installed or
    # whether the installed firmware is trustworthy.
    boot_mode = _optional_bios_string(
        record,
        "BootMode",
    )

    # Windows may report "Uefi" while Blacklight stores "UEFI".
    # Normalize recognized spelling differences so baseline
    # comparisons do not report a change that never occurred.
    #
    # Unknown remains None. Unrecognized values are rejected
    # rather than silently classified as a different boot mode.
    if boot_mode is not None:
        known_modes = {
            "uefi": "UEFI",
            "legacy bios": "Legacy BIOS",
        }

        normalized_mode = known_modes.get(
            boot_mode.casefold()
        )

        if normalized_mode is None:
            raise ValueError(
                "BIOS field 'BootMode' must be UEFI, "
                "Legacy BIOS, or null."
            )

        boot_mode = normalized_mode

    secure_boot_enabled = record.get(
        "SecureBootEnabled"
    )

    # False means Windows confirmed Secure Boot is disabled.
    # None means its state could not be determined.
    # Do not convert strings or numbers into booleans.
    if (
        secure_boot_enabled is not None
        and not isinstance(secure_boot_enabled, bool)
    ):
        raise ValueError(
            "BIOS field 'SecureBootEnabled' "
            "must be boolean or null."
        )

    return PlatformFirmwareSnapshot(
        bios_manufacturer=_optional_bios_string(
            record,
            "BiosManufacturer",
        ),
        bios_version=_optional_bios_string(
            record,
            "BiosVersion",
        ),
        bios_release_date=_optional_bios_string(
            record,
            "BiosReleaseDate",
        ),
        boot_mode=boot_mode,
        secure_boot_enabled=secure_boot_enabled,
    )


def collect_platform_firmware(
    timeout_seconds: int = 30,
) -> PlatformFirmwareSnapshot:
    """Collect read-only BIOS identification evidence from Windows."""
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
        # A failed collection must not fabricate firmware values.
        raise PlatformFirmwareCollectorError(
            "Unable to run the platform firmware collector."
        ) from exc

    if completed.returncode != 0:
        message = completed.stderr.strip()

        if not message:
            message = "Platform firmware collection failed."

        raise PlatformFirmwareCollectorError(message)

    output = completed.stdout.strip()

    if not output:
        raise PlatformFirmwareCollectorError(
            "Platform firmware collector returned no data."
        )

    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        raise PlatformFirmwareCollectorError(
            "Platform firmware collector returned invalid JSON."
        ) from exc

    if not isinstance(data, dict):
        raise PlatformFirmwareCollectorError(
            "Platform firmware collector returned malformed data."
        )

    try:
        # Keep validation separate from Windows collection.
        # Unexpected types must not enter saved audit evidence.
        return platform_firmware_from_record(data)
    except (TypeError, ValueError) as exc:
        raise PlatformFirmwareCollectorError(
            "Platform firmware record is malformed."
        ) from exc
