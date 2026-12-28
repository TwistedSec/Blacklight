import json
import subprocess

from blacklight.models.openssh import (
    OpenSshConfigDirectiveSnapshot,
    OpenSshServerConfigSnapshot,
)


class OpenSshConfigCollectorError(Exception):
    """Raised when OpenSSH server config collection fails."""


_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$configPath = Join-Path `
    $env:ProgramData `
    'ssh\sshd_config'

$present = Test-Path `
    -LiteralPath $configPath `
    -PathType Leaf

$lines = @()

if ($present) {
    $lines = @(
        Get-Content `
            -LiteralPath $configPath `
            -ErrorAction Stop
    )
}

[PSCustomObject]@{
    ConfigPath = [string]$configPath
    Present = [bool]$present
    Lines = @($lines)
} |
    ConvertTo-Json -Depth 4 -Compress
"""


def _required_string(
    value,
    field_name: str,
) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise OpenSshConfigCollectorError(
            f"{field_name} is required."
        )

    return value


def _required_bool(
    value,
    field_name: str,
) -> bool:
    if not isinstance(value, bool):
        raise OpenSshConfigCollectorError(
            f"{field_name} must be a boolean."
        )

    return value


def _parse_directives(
    lines: list[str],
) -> tuple[
    OpenSshConfigDirectiveSnapshot,
    ...
]:
    directives = []
    match_condition = None

    for line in lines:
        if not isinstance(line, str):
            raise OpenSshConfigCollectorError(
                "OpenSSH config lines must "
                "be strings."
            )

        stripped = line.strip()

        if (
            not stripped
            or stripped.startswith("#")
        ):
            continue

        parts = stripped.split(None, 1)

        keyword = parts[0]
        arguments = (
            parts[1].strip()
            if len(parts) == 2
            else ""
        )

        if keyword.casefold() == "match":
            match_condition = (
                arguments
                if arguments
                else None
            )
            continue

        directives.append(
            OpenSshConfigDirectiveSnapshot(
                keyword=keyword,
                arguments=arguments,
                match_condition=match_condition,
            )
        )

    return tuple(directives)


def _parse_collection(
    data,
) -> OpenSshServerConfigSnapshot:
    if not isinstance(data, dict):
        raise OpenSshConfigCollectorError(
            "OpenSSH server config collection "
            "must be an object."
        )

    config_path = _required_string(
        data.get("ConfigPath"),
        "ConfigPath",
    )

    present = _required_bool(
        data.get("Present"),
        "Present",
    )

    lines = data.get("Lines")

    if not isinstance(lines, list):
        raise OpenSshConfigCollectorError(
            "Lines must be an array."
        )

    if not present and lines:
        raise OpenSshConfigCollectorError(
            "Absent OpenSSH config cannot "
            "contain file lines."
        )

    return OpenSshServerConfigSnapshot(
        config_path=config_path,
        present=present,
        directives=(
            _parse_directives(lines)
            if present
            else ()
        ),
    )


def collect_openssh_server_config(
) -> OpenSshServerConfigSnapshot:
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
        raise OpenSshConfigCollectorError(
            "Unable to launch OpenSSH "
            "server config collection."
        ) from exc

    if result.returncode != 0:
        message = result.stderr.strip()

        raise OpenSshConfigCollectorError(
            message
            or "OpenSSH server config "
            "collection failed."
        )

    raw = result.stdout.strip()

    if not raw:
        raise OpenSshConfigCollectorError(
            "OpenSSH server config collection "
            "returned no data."
        )

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise OpenSshConfigCollectorError(
            "OpenSSH server config collection "
            "returned invalid JSON."
        ) from exc

    return _parse_collection(data)
