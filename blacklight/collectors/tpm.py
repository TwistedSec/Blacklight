import json
import subprocess

from blacklight.models.tpm import TpmSnapshot


def _optional_boolean(
    record: dict[str, object],
    field_name: str,
) -> bool | None:
    """Preserve confirmed Boolean observations without guessing."""
    value = record.get(field_name)

    if value is None:
        return None

    # Reject numeric or string substitutes. In particular,
    # zero must not silently become a confirmed False.
    if type(value) is not bool:
        raise ValueError(
            f"TPM field '{field_name}' must be boolean or null."
        )

    return value


def _optional_spec_version(
    record: dict[str, object],
) -> str | None:
    """Preserve the reported TPM specification version."""
    value = record.get("SpecVersion")

    if value is None:
        return None

    if not isinstance(value, str):
        raise ValueError(
            "TPM field 'SpecVersion' must be a string or null."
        )

    # Windows may include revision details beyond "2.0".
    # Preserve those details without inferring a version.
    return value.strip() or None


def _optional_physical_presence_request(
    record: dict[str, object],
) -> int | None:
    """Preserve an observed request code, including zero."""
    value = record.get("PhysicalPresenceRequest")

    if value is None:
        return None

    # Python considers bool a subclass of int. Reject it
    # explicitly so True cannot become request code 1.
    # Windows request codes are nonnegative integers.
    if type(value) is not int or value < 0:
        raise ValueError(
            "TPM field 'PhysicalPresenceRequest' "
            "must be a nonnegative integer or null."
        )

    return value


def tpm_from_record(record: dict[str, object]) -> TpmSnapshot:
    """Validate independent, read-only TPM observations."""
    if not isinstance(record, dict):
        raise TypeError("TPM record must be an object.")

    # Missing information stays Unknown. A present TPM does
    # not establish readiness, and a missing physical-presence
    # query must never be represented as request code zero.
    return TpmSnapshot(
        present=_optional_boolean(record, "TpmPresent"),
        spec_version=_optional_spec_version(record),
        ready=_optional_boolean(record, "TpmReady"),
        restart_pending=_optional_boolean(
            record,
            "RestartPending",
        ),
        physical_presence_request=(
            _optional_physical_presence_request(record)
        ),
    )



class TpmCollectorError(RuntimeError):
    """Raised when TPM evidence collection cannot be completed."""


_POWERSHELL_SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$ErrorActionPreference = "Stop"

# Each observation starts Unknown. A failed query must not
# create a false assertion about the machine's TPM state.
$present = $null
$ready = $null
$restartPending = $null
$specVersion = $null
$physicalPresenceRequest = $null

# A successful process is not necessarily a successful
# collection. Count only validated TPM observations as
# evidence; Windows can return an error as ordinary text.
$hasUsableEvidence = $false

try {
    # Get-Tpm is read-only, but its object contains additional
    # information. Copy only the approved status fields.
    # Never place OwnerAuth or the full object in JSON.
    $state = Get-Tpm -ErrorAction Stop

    if ($null -ne $state) {
        if ($state.TpmPresent -is [bool]) {
            $present = $state.TpmPresent
            $hasUsableEvidence = $true
        }

        if ($state.TpmReady -is [bool]) {
            $ready = $state.TpmReady
            $hasUsableEvidence = $true
        }

        if ($state.RestartPending -is [bool]) {
            $restartPending = $state.RestartPending
            $hasUsableEvidence = $true
        }
    }
}
catch {
    # Keep these states Unknown. CIM may still provide
    # independent version and physical-presence evidence.
}

try {
    # Win32_Tpm exposes the specification version without
    # requiring any TPM ownership or configuration operation.
    $chip = Get-CimInstance `
        -Namespace "root\CIMV2\Security\MicrosoftTpm" `
        -ClassName Win32_Tpm `
        -ErrorAction Stop

    if ($null -ne $chip) {
        if ($chip.SpecVersion -is [string]) {
            if (-not [string]::IsNullOrWhiteSpace($chip.SpecVersion)) {
                $specVersion = $chip.SpecVersion.Trim()
                $hasUsableEvidence = $true
            }
        }

        try {
            # This method reads the pending request; it does
            # not submit or authorize a physical-presence action.
            $response = Invoke-CimMethod `
                -InputObject $chip `
                -MethodName GetPhysicalPresenceRequest `
                -ErrorAction Stop

            # ReturnValue describes method success.
            # Request = 0 is meaningful only after success.
            if (
                $null -ne $response -and
                $response.ReturnValue -eq 0
            ) {
                $request = $response.Request

                if (
                    $request -is [int] -or
                    $request -is [uint32] -or
                    $request -is [long]
                ) {
                    if ([long]$request -ge 0) {
                        $physicalPresenceRequest = [long]$request
                        $hasUsableEvidence = $true
                    }
                }
            }
        }
        catch {
            # Permission or method errors mean Unknown,
            # not a confirmed absence of pending operations.
        }
    }
}
catch {
    # CIM failures must not erase valid Get-Tpm evidence.
}

# If neither interface produced a valid observation,
# reporting a successful all-Unknown snapshot would conceal
# a coverage gap. The scan runner can record this failure
# separately without falsely declaring the TPM absent.
if (-not $hasUsableEvidence) {
    [Console]::Error.WriteLine(
        "TPM collection unavailable: no usable observations."
    )
    exit 1
}

# Explicit allowlist: no TPM authorization material,
# additional properties, or raw command objects.
[PSCustomObject]@{
    TpmPresent              = $present
    SpecVersion             = $specVersion
    TpmReady                = $ready
    RestartPending          = $restartPending
    PhysicalPresenceRequest = $physicalPresenceRequest
} | ConvertTo-Json -Depth 3 -Compress
"""


def collect_tpm(timeout_seconds: int = 30) -> TpmSnapshot:
    """Collect read-only TPM evidence from Windows PowerShell."""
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
        raise TpmCollectorError(
            "Unable to run the TPM collector."
        ) from exc

    if completed.returncode != 0:
        raise TpmCollectorError(
            "TPM collector process failed."
        )

    output = completed.stdout.strip()

    if not output:
        raise TpmCollectorError(
            "TPM collector returned no data."
        )

    try:
        record = json.loads(output)
    except json.JSONDecodeError as exc:
        raise TpmCollectorError(
            "TPM collector returned invalid JSON."
        ) from exc

    try:
        return tpm_from_record(record)
    except (TypeError, ValueError) as exc:
        raise TpmCollectorError(
            "TPM collector returned malformed evidence."
        ) from exc
