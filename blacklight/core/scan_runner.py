from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from uuid import uuid4

from blacklight.collectors.firewall_profiles import (
    FirewallProfileCollectorError,
    collect_firewall_profiles,
)
from blacklight.collectors.firewall_rules import (
    FirewallRuleCollectorError,
    collect_firewall_rules,
)
from blacklight.collectors.network_connection_profiles import (
    NetworkConnectionProfileCollectorError,
    collect_network_connection_profiles,
)
from blacklight.collectors.package_install_locations import (
    PackageInstallLocationCollectorError,
    collect_package_install_locations,
)
from blacklight.collectors.services import (
    ServiceCollectorError,
    collect_services,
)
from blacklight.collectors.run_keys import (
    RunKeyCollectorError,
    collect_run_keys,
)
from blacklight.collectors.openssh_authorized_keys import (
    OpenSshAuthorizedKeyCollectorError,
    collect_openssh_authorized_keys,
)
from blacklight.collectors.openssh_capabilities import (
    OpenSshCapabilityCollectorError,
    collect_openssh_capabilities,
)
from blacklight.collectors.openssh_config import (
    OpenSshConfigCollectorError,
    collect_openssh_server_config,
)
from blacklight.collectors.rdp import (
    RdpCollectorError,
    collect_rdp_configuration,
)
from blacklight.collectors.winrm import (
    WinRmCollectorError,
    collect_winrm_configuration,
)
from blacklight.collectors.powershell_remoting import (
    PowerShellRemotingCollectorError,
    collect_powershell_remoting_plugins,
)
from blacklight.collectors.local_groups import (
    LocalGroupCollectorError,
    collect_local_groups,
)
from blacklight.collectors.startup_entries import (
    StartupEntryCollectorError,
    collect_startup_entries,
)
from blacklight.collectors.wmi_subscriptions import (
    WmiSubscriptionCollectorError,
    collect_wmi_subscriptions,
)
from blacklight.collectors.scheduled_tasks import (
    ScheduledTaskCollectorError,
    collect_scheduled_tasks,
)
from blacklight.collectors.system_addresses import (
    SystemAddressCollectorError,
    collect_system_addresses,
)
from blacklight.collectors.system_context import (
    SystemContextCollectorError,
    collect_system_context,
)
from blacklight.collectors.platform_firmware import (
    PlatformFirmwareCollectorError,
    collect_platform_firmware,
)
from blacklight.collectors.tpm import (
    TpmCollectorError,
    collect_tpm,
)
from blacklight.collectors.wake_on_lan import (
    WakeOnLanCollectorError,
    collect_wake_on_lan,
)
from blacklight.collectors.virtualization import (
    VirtualizationCollectorError,
    collect_virtualization,
)
from blacklight.collectors.tcp_listeners import (
    TcpListenerCollectorError,
    collect_tcp_listeners,
)
from blacklight.core.machine_identity import (
    MachineIdentityError,
    get_machine_id,
)
from blacklight.models.scan import (
    CollectionErrorSnapshot,
    PackageInstallLocationSnapshot,
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.version import BLACKLIGHT_VERSION


@dataclass(frozen=True)
class ScanProgress:
    """Transient progress for an executing scan."""

    completed: int
    total: int
    stage: str

    @property
    def percentage(self) -> int:
        return round(
            self.completed
            / self.total
            * 100
        )


class ScanRunnerError(RuntimeError):
    """Raised when Blacklight cannot establish a trustworthy scan."""


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat()


def _collection_error(
    collector: str,
    error: Exception,
) -> CollectionErrorSnapshot:
    return CollectionErrorSnapshot(
        collector=collector,
        error_type=type(error).__name__,
        message=str(error),
        affects_completeness=True,
    )


def _package_snapshots(
    package_locations: dict[str, list[str]],
) -> tuple[PackageInstallLocationSnapshot, ...]:
    return tuple(
        PackageInstallLocationSnapshot(
            package_family_name=family_name,
            install_locations=tuple(
                sorted(set(locations))
            ),
        )
        for family_name, locations
        in sorted(package_locations.items())
    )


SCAN_PROGRESS_TOTAL = 25


def _report_progress(
    progress_callback: Callable[
        [ScanProgress],
        None,
    ] | None,
    completed: int,
    stage: str,
) -> None:
    if progress_callback is None:
        return

    progress_callback(
        ScanProgress(
            completed=completed,
            total=SCAN_PROGRESS_TOTAL,
            stage=stage,
        )
    )


def run_scan(
    *,
    progress_callback: Callable[
        [ScanProgress],
        None,
    ] | None = None,
) -> ScanSnapshot:
    started_at = _now_iso()

    _report_progress(
        progress_callback,
        0,
        "Establishing system context",
    )

    try:
        context = collect_system_context()
    except SystemContextCollectorError as exc:
        raise ScanRunnerError(
            "Blacklight could not establish system context."
        ) from exc

    _report_progress(
        progress_callback,
        1,
        "Establishing machine identity",
    )

    try:
        machine_id = get_machine_id()
    except MachineIdentityError as exc:
        raise ScanRunnerError(
            "Blacklight could not establish machine identity."
        ) from exc

    tcp_listeners = ()
    firewall_rules = ()
    firewall_profiles = ()
    network_connection_profiles = ()
    services = ()
    scheduled_tasks = ()
    run_keys = ()
    startup_entries = ()
    openssh_capabilities = ()
    openssh_server_config = None
    openssh_authorized_key_locations = ()
    rdp_configuration = None
    winrm_configuration = None
    powershell_remoting_plugins = None
    local_groups = None
    wmi_event_filters = ()
    wmi_event_consumers = ()
    wmi_event_bindings = ()
    system_addresses = ()
    package_install_locations = ()
    platform_firmware = None
    tpm = None
    wake_on_lan_adapters = None
    virtualization = None

    collection_errors = []

    _report_progress(
        progress_callback,
        2,
        "Collecting TCP listeners",
    )

    try:
        tcp_listeners = tuple(
            collect_tcp_listeners()
        )
    except TcpListenerCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "tcp_listeners",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        3,
        "Collecting firewall rules",
    )

    try:
        firewall_rules = tuple(
            collect_firewall_rules()
        )
    except FirewallRuleCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "firewall_rules",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        4,
        "Collecting firewall profiles",
    )

    try:
        firewall_profiles = tuple(
            collect_firewall_profiles()
        )
    except FirewallProfileCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "firewall_profiles",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        5,
        "Collecting network connection profiles",
    )

    try:
        network_connection_profiles = tuple(
            collect_network_connection_profiles()
        )
    except NetworkConnectionProfileCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "network_connection_profiles",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        6,
        "Collecting services",
    )

    try:
        services = tuple(
            collect_services()
        )
    except ServiceCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "services",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        7,
        "Collecting scheduled tasks",
    )

    try:
        scheduled_tasks = tuple(
            collect_scheduled_tasks()
        )
    except ScheduledTaskCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "scheduled_tasks",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        8,
        "Collecting Run keys",
    )

    try:
        run_keys = tuple(
            collect_run_keys()
        )
    except RunKeyCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "run_keys",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        9,
        "Collecting startup entries",
    )

    try:
        startup_entries = tuple(
            collect_startup_entries()
        )
    except StartupEntryCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "startup_entries",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        10,
        "Collecting OpenSSH capabilities",
    )

    try:
        openssh_capabilities = tuple(
            collect_openssh_capabilities()
        )
    except OpenSshCapabilityCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "openssh_capabilities",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        11,
        "Collecting OpenSSH server configuration",
    )

    try:
        openssh_server_config = (
            collect_openssh_server_config()
        )
    except OpenSshConfigCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "openssh_server_config",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        12,
        "Collecting OpenSSH authorized keys",
    )

    try:
        openssh_authorized_key_locations = tuple(
            collect_openssh_authorized_keys()
        )
    except OpenSshAuthorizedKeyCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "openssh_authorized_keys",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        13,
        "Collecting RDP configuration",
    )

    try:
        rdp_configuration = (
            collect_rdp_configuration()
        )
    except RdpCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "rdp_configuration",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        14,
        "Collecting WinRM configuration",
    )

    try:
        winrm_configuration = (
            collect_winrm_configuration()
        )
    except WinRmCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "winrm_configuration",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        15,
        "Collecting PowerShell remoting plugins",
    )

    try:
        powershell_remoting_plugins = (
            collect_powershell_remoting_plugins()
        )
    except PowerShellRemotingCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "powershell_remoting_plugins",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        16,
        "Collecting local groups",
    )

    try:
        local_groups = tuple(
            collect_local_groups()
        )

        unavailable_memberships = tuple(
            group
            for group in local_groups
            if not group.members_available
        )

        if unavailable_memberships:
            unavailable_labels = ", ".join(
                (
                    f"{group.group_name} "
                    f"({group.group_sid})"
                )
                for group in unavailable_memberships
            )

            collection_errors.append(
                CollectionErrorSnapshot(
                    collector="local_groups",
                    error_type=(
                        "LocalGroupMembershipUnavailable"
                    ),
                    message=(
                        "Local group membership evidence "
                        "unavailable for: "
                        f"{unavailable_labels}"
                    ),
                    affects_completeness=True,
                )
            )

    except LocalGroupCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "local_groups",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        17,
        "Collecting WMI subscriptions",
    )

    try:
        wmi_collection = (
            collect_wmi_subscriptions()
        )

        wmi_event_filters = tuple(
            wmi_collection.filters
        )
        wmi_event_consumers = tuple(
            wmi_collection.consumers
        )
        wmi_event_bindings = tuple(
            wmi_collection.bindings
        )
    except WmiSubscriptionCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "wmi_subscriptions",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        18,
        "Collecting system addresses",
    )

    try:
        system_addresses = tuple(
            collect_system_addresses()
        )
    except SystemAddressCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "system_addresses",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        19,
        "Collecting package install locations",
    )

    try:
        package_locations = (
            collect_package_install_locations()
        )

        package_install_locations = (
            _package_snapshots(
                package_locations
            )
        )
    except PackageInstallLocationCollectorError as exc:
        collection_errors.append(
            _collection_error(
                "package_install_locations",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        20,
        "Collecting platform firmware",
    )

    try:
        platform_firmware = collect_platform_firmware()
    except PlatformFirmwareCollectorError as exc:
        # A firmware query failure must not discard other
        # successfully collected forensic evidence.
        # Record the failure rather than inventing BIOS values.
        collection_errors.append(
            _collection_error(
                "platform_firmware",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        21,
        "Collecting TPM",
    )

    try:
        tpm = collect_tpm()
    except TpmCollectorError as exc:
        # A blocked or failed TPM query is a collection
        # failure, not evidence that the TPM is absent.
        # Preserve all other successfully collected evidence.
        collection_errors.append(
            _collection_error(
                "tpm",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        22,
        "Collecting Wake-on-LAN",
    )

    try:
        wake_on_lan_adapters = collect_wake_on_lan()

        # Preserve successful adapter evidence while recording
        # incomplete coverage when another adapter's query fails.
        # Unknown settings alone do not establish query failure.
        if any(
            adapter.power_management_query_status == "Failed"
            for adapter in wake_on_lan_adapters
        ):
            collection_errors.append(
                _collection_error(
                    "wake_on_lan",
                    WakeOnLanCollectorError(
                        "One or more adapter power-management "
                        "queries failed."
                    ),
                )
            )

    except WakeOnLanCollectorError as exc:
        # An unavailable adapter query does not establish
        # that Wake-on-LAN is disabled or unsupported.
        # Preserve other collectors' valid observations
        # and record the failure as incomplete coverage.
        collection_errors.append(
            _collection_error(
                "wake_on_lan",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        23,
        "Collecting virtualization",
    )

    try:
        virtualization = collect_virtualization()

        # Preserve usable evidence when one CIM query fails.
        # A failed query affects completeness, but an Unknown
        # observation by itself does not prove query failure.
        if virtualization is not None and any(
            status == "Failed"
            for status in (
                virtualization.computer_system_query_status,
                virtualization.processor_query_status,
                virtualization.device_guard_query_status,
            )
        ):
            collection_errors.append(
                _collection_error(
                    "virtualization",
                    VirtualizationCollectorError(
                        "One or more virtualization CIM "
                        "queries failed."
                    ),
                )
            )

    except VirtualizationCollectorError as exc:
        # Complete collection failure must not erase evidence
        # successfully obtained from other collectors.
        # Unavailable does not mean virtualization is disabled.
        collection_errors.append(
            _collection_error(
                "virtualization",
                exc,
            )
        )

    _report_progress(
        progress_callback,
        24,
        "Finalizing scan",
    )

    completed_at = _now_iso()

    scan_complete = (
        context.is_elevated
        and not any(
            error.affects_completeness
            for error in collection_errors
        )
    )

    metadata = ScanMetadata(
        scan_id=str(uuid4()),
        machine_id=machine_id,
        hostname=context.hostname,
        started_at=started_at,
        completed_at=completed_at,
        blacklight_version=BLACKLIGHT_VERSION,
        windows_name=context.windows_name,
        windows_version=context.windows_version,
        windows_build=context.windows_build,
        architecture=context.architecture,
        is_elevated=context.is_elevated,
        scan_complete=scan_complete,
        user_account=context.user_account,
        windows_product=context.windows_product,
        windows_edition=context.windows_edition,
        supported_os=context.supported_os,
        support_status=context.support_status,
    )

    scan = ScanSnapshot(
        metadata=metadata,
        tcp_listeners=tcp_listeners,
        firewall_rules=firewall_rules,
        firewall_profiles=firewall_profiles,
        network_connection_profiles=(
            network_connection_profiles
        ),
        services=services,
        scheduled_tasks=scheduled_tasks,
        run_keys=run_keys,
        startup_entries=startup_entries,
        openssh_capabilities=openssh_capabilities,
        openssh_server_config=openssh_server_config,
        openssh_authorized_key_locations=(
            openssh_authorized_key_locations
        ),
        rdp_configuration=rdp_configuration,
        winrm_configuration=(
            winrm_configuration
        ),
        powershell_remoting_plugins=(
            powershell_remoting_plugins
        ),
        local_groups=local_groups,
        wmi_event_filters=wmi_event_filters,
        wmi_event_consumers=wmi_event_consumers,
        wmi_event_bindings=wmi_event_bindings,
        system_addresses=system_addresses,
        package_install_locations=(
            package_install_locations
        ),
        platform_firmware=platform_firmware,
        tpm=tpm,
        wake_on_lan_adapters=wake_on_lan_adapters,
        virtualization=virtualization,
        collection_errors=tuple(
            collection_errors
        ),
    )

    _report_progress(
        progress_callback,
        25,
        "Scan complete",
    )

    return scan
