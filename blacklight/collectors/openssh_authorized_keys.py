import json
import subprocess

from blacklight.models.openssh import (
    OpenSshAuthorizedKeyFingerprintSnapshot,
    OpenSshAuthorizedKeyLocationSnapshot,
)


class OpenSshAuthorizedKeyCollectorError(Exception):
    """Raised when authorized-key collection fails."""


_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$candidates = @()

$profiles = @(
    Get-CimInstance Win32_UserProfile |
    Where-Object {
        -not $_.Special -and
        -not [string]::IsNullOrWhiteSpace(
            $_.LocalPath
        )
    }
)

foreach ($profile in $profiles) {
    $candidates += [PSCustomObject]@{
        Scope = 'User'
        UserSid = [string]$profile.SID
        Path = [string](
            Join-Path `
                $profile.LocalPath `
                '.ssh\authorized_keys'
        )
    }
}

$candidates += [PSCustomObject]@{
    Scope = 'Administrators'
    UserSid = $null
    Path = [string](
        Join-Path `
            $env:ProgramData `
            'ssh\administrators_authorized_keys'
    )
}

$sshKeygen = $null

$results = @(
    foreach (
        $candidate in (
            $candidates |
            Sort-Object Scope, UserSid, Path
        )
    ) {
        $present = Test-Path `
            -LiteralPath $candidate.Path `
            -PathType Leaf

        $fingerprints = @()

        if ($present) {
            if ($null -eq $sshKeygen) {
                $command = Get-Command `
                    ssh-keygen.exe `
                    -ErrorAction Stop

                $sshKeygen = [string]$command.Source
            }

            $output = @(
                & $sshKeygen `
                    -l `
                    -f $candidate.Path `
                    -E sha256 `
                    2>&1
            )

            $exitCode = $LASTEXITCODE

            if ($exitCode -ne 0) {
                throw (
                    "Unable to fingerprint authorized keys at " +
                    $candidate.Path + "."
                )
            }

            $fingerprints = @(
                foreach ($line in $output) {
                    $text = [string]$line

                    if (
                        [string]::IsNullOrWhiteSpace(
                            $text
                        )
                    ) {
                        continue
                    }

                    $match = [regex]::Match(
                        $text,
                        '^\s*(\d+)\s+(\S+)\s+.*\(([^()]+)\)\s*$'
                    )

                    if (-not $match.Success) {
                        throw (
                            "Unable to parse authorized-key " +
                            "fingerprint output."
                        )
                    }

                    [PSCustomObject]@{
                        Bits = [int]$match.Groups[1].Value
                        Fingerprint = (
                            [string]$match.Groups[2].Value
                        )
                        Algorithm = (
                            [string]$match.Groups[3].Value
                        )
                    }
                }
            )
        }

        [PSCustomObject]@{
            Scope = [string]$candidate.Scope
            Path = [string]$candidate.Path
            Present = [bool]$present
            UserSid = $candidate.UserSid
            Fingerprints = @($fingerprints)
        }
    }
)

[PSCustomObject]@{
    Locations = @($results)
} |
    ConvertTo-Json -Depth 6 -Compress
"""


def _required_string(
    value,
    field_name: str,
) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise OpenSshAuthorizedKeyCollectorError(
            f"{field_name} is required."
        )

    return value


def _optional_string(
    value,
    field_name: str,
) -> str | None:
    if value is None:
        return None

    if not isinstance(value, str):
        raise OpenSshAuthorizedKeyCollectorError(
            f"{field_name} must be a string or null."
        )

    if not value.strip():
        return None

    return value


def _required_bool(
    value,
    field_name: str,
) -> bool:
    if not isinstance(value, bool):
        raise OpenSshAuthorizedKeyCollectorError(
            f"{field_name} must be a boolean."
        )

    return value


def _required_positive_int(
    value,
    field_name: str,
) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value <= 0
    ):
        raise OpenSshAuthorizedKeyCollectorError(
            f"{field_name} must be a positive integer."
        )

    return value


def _record_list(
    value,
    field_name: str,
) -> list[dict]:
    if not isinstance(value, list):
        raise OpenSshAuthorizedKeyCollectorError(
            f"{field_name} must be an array."
        )

    if not all(
        isinstance(item, dict)
        for item in value
    ):
        raise OpenSshAuthorizedKeyCollectorError(
            f"{field_name} must contain objects."
        )

    return value


def _parse_fingerprint(
    record: dict,
) -> OpenSshAuthorizedKeyFingerprintSnapshot:
    return OpenSshAuthorizedKeyFingerprintSnapshot(
        algorithm=_required_string(
            record.get("Algorithm"),
            "Algorithm",
        ),
        bits=_required_positive_int(
            record.get("Bits"),
            "Bits",
        ),
        fingerprint=_required_string(
            record.get("Fingerprint"),
            "Fingerprint",
        ),
    )


def _parse_location(
    record: dict,
) -> OpenSshAuthorizedKeyLocationSnapshot:
    scope = _required_string(
        record.get("Scope"),
        "Scope",
    )

    if scope not in {
        "User",
        "Administrators",
    }:
        raise OpenSshAuthorizedKeyCollectorError(
            f"Unsupported authorized-key scope: {scope}."
        )

    user_sid = _optional_string(
        record.get("UserSid"),
        "UserSid",
    )

    if scope == "User" and user_sid is None:
        raise OpenSshAuthorizedKeyCollectorError(
            "User authorized-key evidence "
            "requires a SID."
        )

    if (
        scope == "Administrators"
        and user_sid is not None
    ):
        raise OpenSshAuthorizedKeyCollectorError(
            "Administrators authorized-key evidence "
            "cannot have a SID."
        )

    present = _required_bool(
        record.get("Present"),
        "Present",
    )

    fingerprints = tuple(
        _parse_fingerprint(item)
        for item in _record_list(
            record.get("Fingerprints"),
            "Fingerprints",
        )
    )

    if not present and fingerprints:
        raise OpenSshAuthorizedKeyCollectorError(
            "Absent authorized-key location "
            "cannot contain fingerprints."
        )

    return OpenSshAuthorizedKeyLocationSnapshot(
        scope=scope,
        path=_required_string(
            record.get("Path"),
            "Path",
        ),
        present=present,
        user_sid=user_sid,
        fingerprints=fingerprints,
    )


def _parse_collection(
    data,
) -> tuple[
    OpenSshAuthorizedKeyLocationSnapshot,
    ...
]:
    if not isinstance(data, dict):
        raise OpenSshAuthorizedKeyCollectorError(
            "Authorized-key collection "
            "must be an object."
        )

    locations = tuple(
        _parse_location(record)
        for record in _record_list(
            data.get("Locations"),
            "Locations",
        )
    )

    identities = [
        (
            item.scope.casefold(),
            (
                item.user_sid.casefold()
                if item.user_sid
                else ""
            ),
            item.path.casefold(),
        )
        for item in locations
    ]

    if len(identities) != len(set(identities)):
        raise OpenSshAuthorizedKeyCollectorError(
            "Authorized-key collection contains "
            "duplicate locations."
        )

    return tuple(
        sorted(
            locations,
            key=lambda item: (
                item.scope.casefold(),
                (
                    item.user_sid.casefold()
                    if item.user_sid
                    else ""
                ),
                item.path.casefold(),
            ),
        )
    )


def collect_openssh_authorized_keys(
) -> tuple[
    OpenSshAuthorizedKeyLocationSnapshot,
    ...
]:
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
        raise OpenSshAuthorizedKeyCollectorError(
            "Unable to launch authorized-key "
            "collection."
        ) from exc

    if result.returncode != 0:
        message = result.stderr.strip()

        raise OpenSshAuthorizedKeyCollectorError(
            message
            or "Authorized-key collection failed."
        )

    raw = result.stdout.strip()

    if not raw:
        raise OpenSshAuthorizedKeyCollectorError(
            "Authorized-key collection "
            "returned no data."
        )

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise OpenSshAuthorizedKeyCollectorError(
            "Authorized-key collection "
            "returned invalid JSON."
        ) from exc

    return _parse_collection(data)
