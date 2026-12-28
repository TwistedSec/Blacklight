from dataclasses import dataclass, field

from blacklight.models.platform_firmware import (
    PlatformFirmwareSnapshot,
)
from blacklight.models.tpm import TpmSnapshot
from blacklight.models.virtualization import VirtualizationSnapshot
from blacklight.models.wake_on_lan import (
    WakeOnLanAdapterSnapshot,
)

from blacklight.models.winrm import (
    PowerShellRemotingPluginSnapshot,
    WinRmConfigurationSnapshot,
)

from blacklight.models.firewall import (
    FirewallProfileSnapshot,
    FirewallRuleSnapshot,
)
from blacklight.models.network import (
    ListenerSnapshot,
    NetworkConnectionProfileSnapshot,
)
from blacklight.models.service import ServiceSnapshot
from blacklight.models.scheduled_task import ScheduledTaskSnapshot
from blacklight.models.run_key import RunKeySnapshot
from blacklight.models.openssh import (
    OpenSshAuthorizedKeyLocationSnapshot,
    OpenSshCapabilitySnapshot,
    OpenSshServerConfigSnapshot,
)
from blacklight.models.rdp import RdpConfigurationSnapshot
from blacklight.models.local_group import LocalGroupSnapshot
from blacklight.models.startup_entry import StartupEntrySnapshot
from blacklight.models.wmi_subscription import (
    WmiEventBindingSnapshot,
    WmiEventConsumerSnapshot,
    WmiEventFilterSnapshot,
)


SCAN_FORMAT_VERSION = 1


@dataclass(frozen=True)
class ScanMetadata:
    scan_id: str
    machine_id: str
    hostname: str

    started_at: str
    completed_at: str

    blacklight_version: str

    windows_name: str
    windows_version: str
    windows_build: str
    architecture: str

    is_elevated: bool
    scan_complete: bool
    user_account: str

    scan_format_version: int = SCAN_FORMAT_VERSION

    windows_product: str | None = None
    windows_edition: str | None = None
    supported_os: bool | None = None
    support_status: str | None = None


@dataclass(frozen=True)
class PackageInstallLocationSnapshot:
    package_family_name: str
    install_locations: tuple[str, ...] = field(
        default_factory=tuple
    )


@dataclass(frozen=True)
class CollectionErrorSnapshot:
    collector: str
    error_type: str
    message: str
    affects_completeness: bool = True


@dataclass(frozen=True)
class ScanSnapshot:
    metadata: ScanMetadata

    # Optional for backward compatibility with scans saved
    # before platform firmware collection was introduced.
    # None means no firmware evidence was collected.
    platform_firmware: PlatformFirmwareSnapshot | None = None

    # Older scans may not contain TPM evidence.
    # None means no TPM snapshot was collected, not that
    # the machine was confirmed to have no TPM.
    # Individual observations can also be Unknown.
    tpm: TpmSnapshot | None = None

    # Virtualization and VBS observations are optional.
    # None means evidence was unavailable or not collected,
    # not that virtualization or VBS was disabled.
    # Individual CIM query outcomes remain in the snapshot.
    virtualization: VirtualizationSnapshot | None = None

    # Older scans may not contain Wake-on-LAN evidence.
    # None means collection was unavailable or not performed.
    # An empty tuple means collection returned no adapters.
    # Neither condition establishes that Wake-on-LAN is disabled.
    wake_on_lan_adapters: (
        tuple[WakeOnLanAdapterSnapshot, ...] | None
    ) = None

    tcp_listeners: tuple[ListenerSnapshot, ...] = field(
        default_factory=tuple
    )
    firewall_rules: tuple[FirewallRuleSnapshot, ...] = field(
        default_factory=tuple
    )
    firewall_profiles: tuple[FirewallProfileSnapshot, ...] = field(
        default_factory=tuple
    )
    network_connection_profiles: tuple[
        NetworkConnectionProfileSnapshot,
        ...
    ] = field(
        default_factory=tuple
    )
    services: tuple[ServiceSnapshot, ...] = field(
        default_factory=tuple
    )
    scheduled_tasks: tuple[
        ScheduledTaskSnapshot,
        ...
    ] = field(
        default_factory=tuple
    )
    run_keys: tuple[
        RunKeySnapshot,
        ...
    ] = field(
        default_factory=tuple
    )
    startup_entries: tuple[
        StartupEntrySnapshot,
        ...
    ] = field(
        default_factory=tuple
    )
    openssh_capabilities: tuple[
        OpenSshCapabilitySnapshot,
        ...
    ] = field(
        default_factory=tuple
    )
    openssh_server_config: (
        OpenSshServerConfigSnapshot | None
    ) = None
    openssh_authorized_key_locations: tuple[
        OpenSshAuthorizedKeyLocationSnapshot,
        ...
    ] = field(
        default_factory=tuple
    )
    rdp_configuration: RdpConfigurationSnapshot | None = None
    winrm_configuration: (
        WinRmConfigurationSnapshot | None
    ) = None
    powershell_remoting_plugins: (
        tuple[
            PowerShellRemotingPluginSnapshot,
            ...,
        ]
        | None
    ) = None
    local_groups: (
        tuple[
            LocalGroupSnapshot,
            ...,
        ]
        | None
    ) = None
    wmi_event_filters: tuple[
        WmiEventFilterSnapshot,
        ...
    ] = field(
        default_factory=tuple
    )
    wmi_event_consumers: tuple[
        WmiEventConsumerSnapshot,
        ...
    ] = field(
        default_factory=tuple
    )
    wmi_event_bindings: tuple[
        WmiEventBindingSnapshot,
        ...
    ] = field(
        default_factory=tuple
    )
    system_addresses: tuple[str, ...] = field(
        default_factory=tuple
    )
    package_install_locations: tuple[
        PackageInstallLocationSnapshot,
        ...
    ] = field(
        default_factory=tuple
    )
    collection_errors: tuple[CollectionErrorSnapshot, ...] = field(
        default_factory=tuple
    )
