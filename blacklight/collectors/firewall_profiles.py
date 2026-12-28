import json
import subprocess

from blacklight.models.firewall import FirewallProfileSnapshot


class FirewallProfileCollectorError(RuntimeError):
    """Raised when Windows Firewall profiles cannot be collected."""


_POWERSHELL_SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$ErrorActionPreference = "Stop"

try {
    $profiles =
        Get-NetFirewallProfile `
            -PolicyStore ActiveStore `
            -ErrorAction Stop |
        Sort-Object Name |
        ForEach-Object {
            [PSCustomObject]@{
                ProfileName =
                    [string]$_.Name

                Enabled =
                    [bool]$_.Enabled

                DefaultInboundAction =
                    [string]$_.DefaultInboundAction

                DefaultOutboundAction =
                    [string]$_.DefaultOutboundAction

                NotifyOnListen =
                    [bool]$_.NotifyOnListen

                LogAllowed =
                    [bool]$_.LogAllowed

                LogBlocked =
                    [bool]$_.LogBlocked

                LogFileName =
                    [string]$_.LogFileName

                LogMaxSizeKilobytes =
                    [int]$_.LogMaxSizeKilobytes

                DisabledInterfaceAliases =
                    @(
                        $_.DisabledInterfaceAliases |
                        ForEach-Object {
                            [string]$_
                        }
                    )
            }
        }

    @($profiles) |
        ConvertTo-Json `
            -Depth 4 `
            -Compress
}
catch {
    [Console]::Error.WriteLine(
        $_.Exception.Message
    )

    exit 1
}
"""


def _optional_string(
    record: dict[str, object],
    field_name: str,
) -> str | None:
    value = record.get(field_name)

    if value is None:
        return None

    if not isinstance(value, str):
        raise ValueError(
            f"Firewall profile field '{field_name}' "
            "must be a string or null."
        )

    stripped = value.strip()

    if not stripped:
        return None

    return stripped


def _optional_bool(
    record: dict[str, object],
    field_name: str,
) -> bool | None:
    value = record.get(field_name)

    if value is None:
        return None

    if not isinstance(value, bool):
        raise ValueError(
            f"Firewall profile field '{field_name}' "
            "must be boolean or null."
        )

    return value


def _optional_int(
    record: dict[str, object],
    field_name: str,
) -> int | None:
    value = record.get(field_name)

    if value is None:
        return None

    if (
        not isinstance(value, int)
        or isinstance(value, bool)
    ):
        raise ValueError(
            f"Firewall profile field '{field_name}' "
            "must be an integer or null."
        )

    return value


def _string_tuple(
    record: dict[str, object],
    field_name: str,
) -> tuple[str, ...]:
    value = record.get(field_name, [])

    if value is None:
        return ()

    if isinstance(value, str):
        raise ValueError(
            f"Firewall profile field '{field_name}' "
            "must be a collection."
        )

    if not isinstance(value, (list, tuple)):
        raise ValueError(
            f"Firewall profile field '{field_name}' "
            "must be a collection."
        )

    items = []

    for item in value:
        if not isinstance(item, str):
            raise ValueError(
                f"Firewall profile field '{field_name}' "
                "contains malformed data."
            )

        stripped = item.strip()

        if stripped:
            items.append(stripped)

    return tuple(items)


def firewall_profile_from_record(
    record: dict[str, object],
) -> FirewallProfileSnapshot:
    profile_name = record.get("ProfileName")
    enabled = record.get("Enabled")

    if (
        not isinstance(profile_name, str)
        or not profile_name.strip()
    ):
        raise ValueError(
            "Firewall profile name is required."
        )

    if not isinstance(enabled, bool):
        raise ValueError(
            "Firewall profile enabled state must be boolean."
        )

    return FirewallProfileSnapshot(
        profile_name=profile_name.strip(),
        enabled=enabled,
        default_inbound_action=_optional_string(
            record,
            "DefaultInboundAction",
        ),
        default_outbound_action=_optional_string(
            record,
            "DefaultOutboundAction",
        ),
        notify_on_listen=_optional_bool(
            record,
            "NotifyOnListen",
        ),
        log_allowed=_optional_bool(
            record,
            "LogAllowed",
        ),
        log_blocked=_optional_bool(
            record,
            "LogBlocked",
        ),
        log_file_name=_optional_string(
            record,
            "LogFileName",
        ),
        log_max_size_kilobytes=_optional_int(
            record,
            "LogMaxSizeKilobytes",
        ),
        disabled_interface_aliases=_string_tuple(
            record,
            "DisabledInterfaceAliases",
        ),
    )


def collect_firewall_profiles(
    timeout_seconds: int = 30,
) -> tuple[FirewallProfileSnapshot, ...]:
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
        raise FirewallProfileCollectorError(
            "Unable to run the firewall profile collector."
        ) from exc

    if completed.returncode != 0:
        message = completed.stderr.strip()

        if not message:
            message = "Firewall profile collection failed."

        raise FirewallProfileCollectorError(message)

    output = completed.stdout.strip()

    if not output:
        return ()

    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        raise FirewallProfileCollectorError(
            "Firewall profile collector returned invalid JSON."
        ) from exc

    if isinstance(data, dict):
        records = [data]
    elif isinstance(data, list):
        records = data
    else:
        raise FirewallProfileCollectorError(
            "Firewall profile collector returned malformed data."
        )

    profiles = []

    try:
        for record in records:
            if not isinstance(record, dict):
                raise ValueError(
                    "Firewall profile record must be an object."
                )

            profiles.append(
                firewall_profile_from_record(record)
            )
    except (TypeError, ValueError) as exc:
        raise FirewallProfileCollectorError(
            "Firewall profile record is malformed."
        ) from exc

    return tuple(
        sorted(
            profiles,
            key=lambda profile: profile.profile_name,
        )
    )
