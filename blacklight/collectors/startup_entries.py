import json
import subprocess

from blacklight.models.startup_entry import (
    StartupEntrySnapshot,
)


class StartupEntryCollectorError(Exception):
    """Raised when Startup folder collection fails."""


_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$currentSid = (
    [System.Security.Principal.WindowsIdentity]::GetCurrent()
).User.Value

$targets = @(
    [PSCustomObject]@{
        Scope = 'CurrentUser'
        Path = [Environment]::GetFolderPath(
            [Environment+SpecialFolder]::Startup
        )
        UserSid = $currentSid
    },
    [PSCustomObject]@{
        Scope = 'Common'
        Path = [Environment]::GetFolderPath(
            [Environment+SpecialFolder]::CommonStartup
        )
        UserSid = $null
    }
)

$shell = New-Object -ComObject WScript.Shell

$results = foreach ($target in $targets) {
    if (
        [string]::IsNullOrWhiteSpace($target.Path) -or
        -not (Test-Path -LiteralPath $target.Path)
    ) {
        continue
    }

    foreach ($item in (
        Get-ChildItem `
            -LiteralPath $target.Path `
            -Force |
        Where-Object {
            -not $_.PSIsContainer -and
            $_.Name -ine 'desktop.ini'
        }
    )) {
        $shortcutTarget = $null
        $shortcutArguments = $null
        $shortcutWorkingDirectory = $null

        if ($item.Extension -ieq '.lnk') {
            $shortcut = $shell.CreateShortcut(
                $item.FullName
            )

            if (
                -not [string]::IsNullOrWhiteSpace(
                    $shortcut.TargetPath
                )
            ) {
                $shortcutTarget = [string]$shortcut.TargetPath
            }

            if (
                -not [string]::IsNullOrWhiteSpace(
                    $shortcut.Arguments
                )
            ) {
                $shortcutArguments = [string]$shortcut.Arguments
            }

            if (
                -not [string]::IsNullOrWhiteSpace(
                    $shortcut.WorkingDirectory
                )
            ) {
                $shortcutWorkingDirectory = (
                    [string]$shortcut.WorkingDirectory
                )
            }
        }

        [PSCustomObject]@{
            Scope = $target.Scope
            FolderPath = [string]$target.Path
            EntryName = [string]$item.Name
            EntryPath = [string]$item.FullName
            Extension = [string]$item.Extension
            UserSid = $target.UserSid
            ShortcutTarget = $shortcutTarget
            ShortcutArguments = $shortcutArguments
            ShortcutWorkingDirectory = (
                $shortcutWorkingDirectory
            )
        }
    }
}

$results |
    Sort-Object Scope, UserSid, EntryName |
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
        raise StartupEntryCollectorError(
            f"{field_name} is required."
        )

    return value


def _string(
    value,
    field_name: str,
) -> str:
    if not isinstance(value, str):
        raise StartupEntryCollectorError(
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
        raise StartupEntryCollectorError(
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
            raise StartupEntryCollectorError(
                "Startup folder collection "
                "must contain objects."
            )

        return value

    raise StartupEntryCollectorError(
        "Startup folder collection must be "
        "an object or array."
    )


def _parse_entry(
    record: dict,
) -> StartupEntrySnapshot:
    scope = _required_string(
        record.get("Scope"),
        "Scope",
    )

    if scope not in {
        "CurrentUser",
        "Common",
    }:
        raise StartupEntryCollectorError(
            f"Unsupported Startup scope: {scope}."
        )

    user_sid = _optional_string(
        record.get("UserSid"),
        "UserSid",
    )

    if scope == "CurrentUser" and user_sid is None:
        raise StartupEntryCollectorError(
            "CurrentUser Startup evidence "
            "requires a SID."
        )

    if scope == "Common" and user_sid is not None:
        raise StartupEntryCollectorError(
            "Common Startup evidence "
            "cannot have a SID."
        )

    return StartupEntrySnapshot(
        scope=scope,
        folder_path=_required_string(
            record.get("FolderPath"),
            "FolderPath",
        ),
        entry_name=_required_string(
            record.get("EntryName"),
            "EntryName",
        ),
        entry_path=_required_string(
            record.get("EntryPath"),
            "EntryPath",
        ),
        extension=_string(
            record.get("Extension"),
            "Extension",
        ),
        user_sid=user_sid,
        shortcut_target=_optional_string(
            record.get("ShortcutTarget"),
            "ShortcutTarget",
        ),
        shortcut_arguments=_optional_string(
            record.get("ShortcutArguments"),
            "ShortcutArguments",
        ),
        shortcut_working_directory=(
            _optional_string(
                record.get(
                    "ShortcutWorkingDirectory"
                ),
                "ShortcutWorkingDirectory",
            )
        ),
    )


def collect_startup_entries(
) -> tuple[StartupEntrySnapshot, ...]:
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
        raise StartupEntryCollectorError(
            "Unable to launch Startup folder collection."
        ) from exc

    if result.returncode != 0:
        message = result.stderr.strip()

        raise StartupEntryCollectorError(
            message
            or "Startup folder collection failed."
        )

    raw = result.stdout.strip()

    if not raw:
        return ()

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise StartupEntryCollectorError(
            "Startup folder collection "
            "returned invalid JSON."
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
                entry.entry_name.casefold(),
            ),
        )
    )
