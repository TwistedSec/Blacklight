import json
import subprocess
import xml.etree.ElementTree as ET

from blacklight.models.winrm import (
    PowerShellRemotingPluginSnapshot,
)


class PowerShellRemotingCollectorError(Exception):
    """Raised when PowerShell remoting plug-in collection fails."""


_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$pluginKey = (
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Plugin'
)

$records = @()

if (Test-Path -LiteralPath $pluginKey) {
    $records = @(
        Get-ChildItem `
            -LiteralPath $pluginKey `
            -ErrorAction Stop |
        ForEach-Object {
            $values = Get-ItemProperty `
                -LiteralPath $_.PSPath `
                -ErrorAction Stop

            $property = (
                $values.PSObject.Properties[
                    'ConfigXML'
                ]
            )

            $configXmlPresent = (
                $null -ne $property
            )

            $configXml = $null

            if ($configXmlPresent) {
                if ($null -ne $property.Value) {
                    $configXml = (
                        [string]$property.Value
                    )
                }
            }

            [PSCustomObject]@{
                RegistryName = (
                    [string]$_.PSChildName
                )
                ConfigXmlPresent = (
                    [bool]$configXmlPresent
                )
                ConfigXml = $configXml
            }
        } |
        Sort-Object RegistryName
    )
}

ConvertTo-Json `
    -InputObject $records `
    -Depth 4 `
    -Compress
"""


def _required_string(
    value,
    field_name: str,
) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise PowerShellRemotingCollectorError(
            f"{field_name} must be a non-empty "
            "string."
        )

    return value.strip()


def _required_bool(
    value,
    field_name: str,
) -> bool:
    if not isinstance(value, bool):
        raise PowerShellRemotingCollectorError(
            f"{field_name} must be a boolean."
        )

    return value


def _optional_attribute(
    value,
) -> str | None:
    if value is None:
        return None

    stripped = value.strip()

    return stripped if stripped else None


def _local_name(
    tag: str,
) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]

    return tag


def _parse_xml_bool(
    value: str | None,
    field_name: str,
) -> bool | None:
    if value is None:
        return None

    normalized = value.strip().casefold()

    if normalized == "true":
        return True

    if normalized == "false":
        return False

    raise PowerShellRemotingCollectorError(
        f"{field_name} must be true or false."
    )


def _is_powershell_plugin(
    *,
    registry_name: str,
    plugin_name: str | None,
    filename: str | None,
) -> bool:
    if (
        "powershell"
        in registry_name.casefold()
    ):
        return True

    if (
        plugin_name is not None
        and "powershell"
        in plugin_name.casefold()
    ):
        return True

    if filename is None:
        return False

    normalized = (
        filename
        .replace("/", "\\")
        .casefold()
    )

    return normalized.endswith(
        r"\pwrshplugin.dll"
    )


def _looks_like_powershell_plugin(
    registry_name: str,
    config_xml: str,
) -> bool:
    if (
        "powershell"
        in registry_name.casefold()
    ):
        return True

    normalized_xml = (
        config_xml
        .replace("/", "\\")
        .casefold()
    )

    return (
        "pwrshplugin.dll"
        in normalized_xml
    )


def _parse_plugin_xml(
    registry_name: str,
    config_xml: str,
) -> PowerShellRemotingPluginSnapshot | None:
    if not config_xml.strip():
        raise PowerShellRemotingCollectorError(
            "PowerShell remoting ConfigXML "
            "cannot be empty."
        )

    if not _looks_like_powershell_plugin(
        registry_name,
        config_xml,
    ):
        return None

    try:
        root = ET.fromstring(config_xml)
    except ET.ParseError as exc:
        raise PowerShellRemotingCollectorError(
            "PowerShell remoting ConfigXML "
            f"is malformed for {registry_name}."
        ) from exc

    plugin_name = _optional_attribute(
        root.attrib.get("Name")
    )

    filename = _optional_attribute(
        root.attrib.get("Filename")
    )

    if not _is_powershell_plugin(
        registry_name=registry_name,
        plugin_name=plugin_name,
        filename=filename,
    ):
        return None

    enabled = _parse_xml_bool(
        root.attrib.get("Enabled"),
        "Enabled",
    )

    architecture = _optional_attribute(
        root.attrib.get("Architecture")
    )

    ps_version = None
    resource_uris = []
    security_sddl = []

    for element in root.iter():
        local_name = _local_name(
            element.tag
        )

        if local_name == "Param":
            name = element.attrib.get("Name")

            if (
                isinstance(name, str)
                and name.casefold()
                == "psversion"
                and ps_version is None
            ):
                ps_version = _optional_attribute(
                    element.attrib.get("Value")
                )

        elif local_name == "Resource":
            resource_uri = _optional_attribute(
                element.attrib.get(
                    "ResourceUri"
                )
            )

            if (
                resource_uri is not None
                and resource_uri
                not in resource_uris
            ):
                resource_uris.append(
                    resource_uri
                )

        elif local_name == "Security":
            sddl = _optional_attribute(
                element.attrib.get("Sddl")
            )

            if (
                sddl is not None
                and sddl not in security_sddl
            ):
                security_sddl.append(sddl)

    return PowerShellRemotingPluginSnapshot(
        registry_name=registry_name,
        config_xml_present=True,
        plugin_name=plugin_name,
        enabled=enabled,
        filename=filename,
        ps_version=ps_version,
        architecture=architecture,
        resource_uris=tuple(
            resource_uris
        ),
        security_sddl=tuple(
            security_sddl
        ),
    )


def _parse_record(
    data,
) -> PowerShellRemotingPluginSnapshot | None:
    if not isinstance(data, dict):
        raise PowerShellRemotingCollectorError(
            "PowerShell remoting plug-in "
            "record is malformed."
        )

    registry_name = _required_string(
        data.get("RegistryName"),
        "RegistryName",
    )

    config_xml_present = _required_bool(
        data.get("ConfigXmlPresent"),
        "ConfigXmlPresent",
    )

    config_xml = data.get("ConfigXml")

    if not config_xml_present:
        if config_xml is not None:
            raise PowerShellRemotingCollectorError(
                "Absent ConfigXML cannot "
                "contain XML data."
            )

        if (
            "powershell"
            in registry_name.casefold()
        ):
            return PowerShellRemotingPluginSnapshot(
                registry_name=registry_name,
                config_xml_present=False,
            )

        return None

    if not isinstance(config_xml, str):
        raise PowerShellRemotingCollectorError(
            "Present ConfigXML must be a string."
        )

    return _parse_plugin_xml(
        registry_name,
        config_xml,
    )


def _parse_collection(
    data,
) -> tuple[
    PowerShellRemotingPluginSnapshot,
    ...
]:
    if isinstance(data, dict):
        records = [data]
    elif isinstance(data, list):
        records = data
    else:
        raise PowerShellRemotingCollectorError(
            "PowerShell remoting plug-in "
            "collection must be an array."
        )

    plugins = []

    for record in records:
        plugin = _parse_record(record)

        if plugin is not None:
            plugins.append(plugin)

    return tuple(
        sorted(
            plugins,
            key=lambda item: (
                item.registry_name.casefold()
            ),
        )
    )


def collect_powershell_remoting_plugins(
) -> tuple[
    PowerShellRemotingPluginSnapshot,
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
        raise PowerShellRemotingCollectorError(
            "Unable to launch PowerShell "
            "remoting plug-in collection."
        ) from exc

    if result.returncode != 0:
        message = result.stderr.strip()

        raise PowerShellRemotingCollectorError(
            message
            or "PowerShell remoting plug-in "
            "collection failed."
        )

    raw = result.stdout.strip()

    if not raw:
        return ()

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PowerShellRemotingCollectorError(
            "PowerShell remoting plug-in "
            "collection returned invalid JSON."
        ) from exc

    return _parse_collection(data)
