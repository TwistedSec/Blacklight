from dataclasses import dataclass, field

from blacklight.models.comparison import (
    ComparisonStatus,
)


@dataclass(frozen=True)
class WinRmListenerSnapshot:
    registry_name: str

    address: str | None = None
    transport: str | None = None
    port: int | None = None
    uri_prefix: str | None = None
    certificate_thumbprint: str | None = None


@dataclass(frozen=True)
class WinRmConfigurationSnapshot:
    service_present: bool

    wsman_registry_present: bool
    service_registry_present: bool
    listener_registry_present: bool
    policy_registry_present: bool

    service_state: str | None = None
    service_start_mode: str | None = None

    allow_remote_requests: int | None = None

    listeners: tuple[
        WinRmListenerSnapshot,
        ...
    ] = field(
        default_factory=tuple
    )


@dataclass(frozen=True)
class PowerShellRemotingPluginSnapshot:
    registry_name: str
    config_xml_present: bool

    plugin_name: str | None = None
    enabled: bool | None = None
    filename: str | None = None
    ps_version: str | None = None
    architecture: str | None = None

    resource_uris: tuple[
        str,
        ...
    ] = field(
        default_factory=tuple
    )

    security_sddl: tuple[
        str,
        ...
    ] = field(
        default_factory=tuple
    )


@dataclass(frozen=True)
class WinRmConfigurationComparison:
    status: ComparisonStatus
    baseline: (
        WinRmConfigurationSnapshot | None
    ) = None
    current: (
        WinRmConfigurationSnapshot | None
    ) = None
    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )


@dataclass(frozen=True)
class WinRmListenerComparison:
    status: ComparisonStatus
    registry_name: str
    baseline: (
        WinRmListenerSnapshot | None
    ) = None
    current: (
        WinRmListenerSnapshot | None
    ) = None
    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )


@dataclass(frozen=True)
class PowerShellRemotingPluginComparison:
    status: ComparisonStatus
    registry_name: str
    baseline: (
        PowerShellRemotingPluginSnapshot | None
    ) = None
    current: (
        PowerShellRemotingPluginSnapshot | None
    ) = None
    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )
