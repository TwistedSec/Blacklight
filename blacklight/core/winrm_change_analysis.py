from dataclasses import dataclass
from enum import Enum

from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.winrm import (
    PowerShellRemotingPluginComparison,
    WinRmConfigurationComparison,
    WinRmListenerComparison,
)


class WinRmChangeCategory(str, Enum):
    UNCHANGED = "Unchanged"
    RUNTIME_ONLY = "RuntimeOnly"
    CONFIGURATION = "Configuration"


_CONFIGURATION_FIELDS = {
    "service_present",
    "wsman_registry_present",
    "service_registry_present",
    "listener_registry_present",
    "policy_registry_present",
    "service_start_mode",
    "allow_remote_requests",
}

_RUNTIME_FIELDS = {
    "service_state",
}

_LISTENER_FIELDS = {
    "address",
    "transport",
    "port",
    "uri_prefix",
    "certificate_thumbprint",
}

_PLUGIN_FIELDS = {
    "config_xml_present",
    "plugin_name",
    "enabled",
    "filename",
    "ps_version",
    "architecture",
    "resource_uris",
    "security_sddl",
}


@dataclass(frozen=True)
class WinRmChangeAnalysis:
    status: ComparisonStatus
    category: WinRmChangeCategory

    runtime_changed: bool
    configuration_changed: bool


def analyze_winrm_configuration_change(
    comparison: WinRmConfigurationComparison,
) -> WinRmChangeAnalysis:
    if (
        comparison.status
        == ComparisonStatus.UNCHANGED
    ):
        return WinRmChangeAnalysis(
            status=comparison.status,
            category=WinRmChangeCategory.UNCHANGED,
            runtime_changed=False,
            configuration_changed=False,
        )

    if (
        comparison.status
        != ComparisonStatus.MODIFIED
    ):
        raise ValueError(
            "Unsupported WinRM configuration "
            "comparison status: "
            f"{comparison.status.value}"
        )

    changed_fields = set(
        comparison.changed_fields
    )

    runtime_changed = bool(
        changed_fields
        & _RUNTIME_FIELDS
    )

    configuration_changed = bool(
        changed_fields
        & _CONFIGURATION_FIELDS
    )

    recognized_fields = (
        _RUNTIME_FIELDS
        | _CONFIGURATION_FIELDS
    )

    unknown_fields = (
        changed_fields
        - recognized_fields
    )

    if unknown_fields:
        raise ValueError(
            "Modified WinRM configuration has "
            "unrecognized changed fields."
        )

    if configuration_changed:
        category = (
            WinRmChangeCategory.CONFIGURATION
        )
    elif runtime_changed:
        category = (
            WinRmChangeCategory.RUNTIME_ONLY
        )
    else:
        raise ValueError(
            "Modified WinRM configuration has no "
            "recognized changed fields."
        )

    return WinRmChangeAnalysis(
        status=comparison.status,
        category=category,
        runtime_changed=runtime_changed,
        configuration_changed=(
            configuration_changed
        ),
    )


def analyze_winrm_listener_change(
    comparison: WinRmListenerComparison,
) -> WinRmChangeAnalysis:
    if (
        comparison.status
        == ComparisonStatus.UNCHANGED
    ):
        return WinRmChangeAnalysis(
            status=comparison.status,
            category=WinRmChangeCategory.UNCHANGED,
            runtime_changed=False,
            configuration_changed=False,
        )

    if comparison.status in {
        ComparisonStatus.ADDED,
        ComparisonStatus.REMOVED,
    }:
        return WinRmChangeAnalysis(
            status=comparison.status,
            category=(
                WinRmChangeCategory.CONFIGURATION
            ),
            runtime_changed=False,
            configuration_changed=True,
        )

    if (
        comparison.status
        != ComparisonStatus.MODIFIED
    ):
        raise ValueError(
            "Unsupported WinRM listener "
            "comparison status: "
            f"{comparison.status.value}"
        )

    changed_fields = set(
        comparison.changed_fields
    )

    unknown_fields = (
        changed_fields
        - _LISTENER_FIELDS
    )

    if unknown_fields:
        raise ValueError(
            "Modified WinRM listener has "
            "unrecognized changed fields."
        )

    if not changed_fields:
        raise ValueError(
            "Modified WinRM listener has no "
            "recognized changed fields."
        )

    return WinRmChangeAnalysis(
        status=comparison.status,
        category=WinRmChangeCategory.CONFIGURATION,
        runtime_changed=False,
        configuration_changed=True,
    )


def analyze_powershell_remoting_plugin_change(
    comparison: PowerShellRemotingPluginComparison,
) -> WinRmChangeAnalysis:
    if (
        comparison.status
        == ComparisonStatus.UNCHANGED
    ):
        return WinRmChangeAnalysis(
            status=comparison.status,
            category=WinRmChangeCategory.UNCHANGED,
            runtime_changed=False,
            configuration_changed=False,
        )

    if comparison.status in {
        ComparisonStatus.ADDED,
        ComparisonStatus.REMOVED,
    }:
        return WinRmChangeAnalysis(
            status=comparison.status,
            category=(
                WinRmChangeCategory.CONFIGURATION
            ),
            runtime_changed=False,
            configuration_changed=True,
        )

    if (
        comparison.status
        != ComparisonStatus.MODIFIED
    ):
        raise ValueError(
            "Unsupported PowerShell remoting "
            "plugin comparison status: "
            f"{comparison.status.value}"
        )

    changed_fields = set(
        comparison.changed_fields
    )

    unknown_fields = (
        changed_fields
        - _PLUGIN_FIELDS
    )

    if unknown_fields:
        raise ValueError(
            "Modified PowerShell remoting plugin "
            "has unrecognized changed fields."
        )

    if not changed_fields:
        raise ValueError(
            "Modified PowerShell remoting plugin "
            "has no recognized changed fields."
        )

    return WinRmChangeAnalysis(
        status=comparison.status,
        category=WinRmChangeCategory.CONFIGURATION,
        runtime_changed=False,
        configuration_changed=True,
    )
