import hashlib
import json
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path

from blacklight.models.firewall import FirewallProfileSnapshot
from blacklight.models.network import (
    ListenerExposure,
    ListenerSnapshot,
    NetworkConnectionProfileSnapshot,
)
from blacklight.models.tpm import TpmSnapshot
from blacklight.models.virtualization import VirtualizationSnapshot
from blacklight.models.wake_on_lan import (
    WakeOnLanAdapterSnapshot,
)
from blacklight.models.platform_firmware import (
    PlatformFirmwareSnapshot,
)
from blacklight.models.scan import (
    SCAN_FORMAT_VERSION,
    CollectionErrorSnapshot,
    PackageInstallLocationSnapshot,
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.openssh import (
    OpenSshAuthorizedKeyFingerprintSnapshot,
    OpenSshAuthorizedKeyLocationSnapshot,
    OpenSshCapabilitySnapshot,
    OpenSshConfigDirectiveSnapshot,
    OpenSshServerConfigSnapshot,
)
from blacklight.models.rdp import RdpConfigurationSnapshot
from blacklight.models.local_group import (
    LocalGroupMemberSnapshot,
    LocalGroupSnapshot,
)
from blacklight.models.winrm import (
    PowerShellRemotingPluginSnapshot,
    WinRmConfigurationSnapshot,
    WinRmListenerSnapshot,
)
from blacklight.models.run_key import RunKeySnapshot
from blacklight.models.service import ServiceSnapshot
from blacklight.models.startup_entry import StartupEntrySnapshot
from blacklight.models.wmi_subscription import (
    WmiConsumerPropertySnapshot,
    WmiEventBindingSnapshot,
    WmiEventConsumerSnapshot,
    WmiEventFilterSnapshot,
)
from blacklight.models.scheduled_task import (
    ScheduledTaskActionSnapshot,
    ScheduledTaskRepetitionSnapshot,
    ScheduledTaskSnapshot,
    ScheduledTaskTriggerSnapshot,
    ScheduledTaskValueQuerySnapshot,
)
from blacklight.storage.firewall_data import (
    FirewallDataError,
    parse_firewall_rules,
)


class ScanIntegrityStatus(str, Enum):
    VERIFIED = "Verified"
    MISMATCH = "Mismatch"
    UNVERIFIED = "Unverified"


@dataclass(frozen=True)
class LoadedScanArtifact:
    scan: ScanSnapshot
    path: Path
    integrity_status: ScanIntegrityStatus
    stored_sha256: str | None
    computed_sha256: str


_ARTIFACT_HASH_FIELD = "artifact_sha256"


def _artifact_sha256(
    data: dict,
) -> str:
    payload = dict(data)
    payload.pop(
        _ARTIFACT_HASH_FIELD,
        None,
    )

    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    return hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


class ScanFileError(Exception):
    """Raised when a Blacklight saved scan file is invalid or unsupported."""


def _listener_to_dict(
    listener: ListenerSnapshot,
) -> dict:
    data = asdict(listener)
    data["exposure"] = listener.exposure.value

    return data


def scan_to_dict(snapshot: ScanSnapshot) -> dict:
    return {
        "metadata": asdict(snapshot.metadata),
        # Preserve firmware observations as part of the
        # scan's integrity-protected evidence payload.
        # Absence remains distinct from unknown field values.
        "platform_firmware": (
            asdict(snapshot.platform_firmware)
            if snapshot.platform_firmware is not None
            else None
        ),
        # Preserve TPM observations in the scan evidence.
        # A missing snapshot is not proof that a TPM is absent.
        # False, zero, and Unknown remain separate values.
        "tpm": (
            asdict(snapshot.tpm)
            if snapshot.tpm is not None
            else None
        ),
        # Preserve each adapter's observations independently.
        # None means collection was unavailable or not performed.
        # An empty list means no adapter records were returned.
        # Neither state establishes that wake is disabled.
        # Preserve virtualization observations and independent
        # CIM query outcomes. None means evidence was not
        # collected or was unavailable, never Disabled.
        "virtualization": (
            asdict(snapshot.virtualization)
            if snapshot.virtualization is not None
            else None
        ),
        "wake_on_lan_adapters": (
            [
                asdict(adapter)
                for adapter in snapshot.wake_on_lan_adapters
            ]
            if snapshot.wake_on_lan_adapters is not None
            else None
        ),
        "tcp_listeners": [
            _listener_to_dict(listener)
            for listener in snapshot.tcp_listeners
        ],
        "firewall_rules": [
            asdict(rule)
            for rule in snapshot.firewall_rules
        ],
        "firewall_profiles": [
            asdict(profile)
            for profile in snapshot.firewall_profiles
        ],
        "network_connection_profiles": [
            asdict(profile)
            for profile in snapshot.network_connection_profiles
        ],
        "services": [
            asdict(service)
            for service in snapshot.services
        ],
        "scheduled_tasks": [
            asdict(task)
            for task in snapshot.scheduled_tasks
        ],
        "run_keys": [
            asdict(entry)
            for entry in snapshot.run_keys
        ],
        "startup_entries": [
            asdict(entry)
            for entry in snapshot.startup_entries
        ],
        "openssh_capabilities": [
            asdict(item)
            for item in snapshot.openssh_capabilities
        ],
        "openssh_server_config": (
            asdict(snapshot.openssh_server_config)
            if snapshot.openssh_server_config
            is not None
            else None
        ),
        "openssh_authorized_key_locations": [
            asdict(item)
            for item in (
                snapshot
                .openssh_authorized_key_locations
            )
        ],
        "rdp_configuration": (
            asdict(snapshot.rdp_configuration)
            if snapshot.rdp_configuration
            is not None
            else None
        ),
        "winrm_configuration": (
            {
                "service_present": (
                    snapshot
                    .winrm_configuration
                    .service_present
                ),
                "wsman_registry_present": (
                    snapshot
                    .winrm_configuration
                    .wsman_registry_present
                ),
                "service_registry_present": (
                    snapshot
                    .winrm_configuration
                    .service_registry_present
                ),
                "listener_registry_present": (
                    snapshot
                    .winrm_configuration
                    .listener_registry_present
                ),
                "policy_registry_present": (
                    snapshot
                    .winrm_configuration
                    .policy_registry_present
                ),
                "service_state": (
                    snapshot
                    .winrm_configuration
                    .service_state
                ),
                "service_start_mode": (
                    snapshot
                    .winrm_configuration
                    .service_start_mode
                ),
                "allow_remote_requests": (
                    snapshot
                    .winrm_configuration
                    .allow_remote_requests
                ),
                "listeners": [
                    {
                        "registry_name": (
                            listener.registry_name
                        ),
                        "address": (
                            listener.address
                        ),
                        "transport": (
                            listener.transport
                        ),
                        "port": listener.port,
                        "uri_prefix": (
                            listener.uri_prefix
                        ),
                        "certificate_thumbprint": (
                            listener
                            .certificate_thumbprint
                        ),
                    }
                    for listener in (
                        snapshot
                        .winrm_configuration
                        .listeners
                    )
                ],
            }
            if snapshot.winrm_configuration
            is not None
            else None
        ),
        "powershell_remoting_plugins": (
            [
                {
                    "registry_name": (
                        item.registry_name
                    ),
                    "config_xml_present": (
                        item.config_xml_present
                    ),
                    "plugin_name": (
                        item.plugin_name
                    ),
                    "enabled": item.enabled,
                    "filename": item.filename,
                    "ps_version": (
                        item.ps_version
                    ),
                    "architecture": (
                        item.architecture
                    ),
                    "resource_uris": list(
                        item.resource_uris
                    ),
                    "security_sddl": list(
                        item.security_sddl
                    ),
                }
                for item in (
                    snapshot
                    .powershell_remoting_plugins
                )
            ]
            if (
                snapshot
                .powershell_remoting_plugins
                is not None
            )
            else None
        ),
        "local_groups": (
            [
                {
                    "group_name": group.group_name,
                    "group_sid": group.group_sid,
                    "description": group.description,
                    "members_available": (
                        group.members_available
                    ),
                    "member_error": (
                        group.member_error
                    ),
                    "members": [
                        {
                            "member_name": (
                                member.member_name
                            ),
                            "member_sid": (
                                member.member_sid
                            ),
                            "object_class": (
                                member.object_class
                            ),
                            "principal_source": (
                                member.principal_source
                            ),
                        }
                        for member in group.members
                    ],
                }
                for group in snapshot.local_groups
            ]
            if snapshot.local_groups is not None
            else None
        ),
        "wmi_event_filters": [
            asdict(item)
            for item in snapshot.wmi_event_filters
        ],
        "wmi_event_consumers": [
            asdict(item)
            for item in snapshot.wmi_event_consumers
        ],
        "wmi_event_bindings": [
            asdict(item)
            for item in snapshot.wmi_event_bindings
        ],
        "system_addresses": list(
            snapshot.system_addresses
        ),
        "package_install_locations": [
            {
                "package_family_name":
                    package.package_family_name,
                "install_locations": list(
                    package.install_locations
                ),
            }
            for package in snapshot.package_install_locations
        ],
        "collection_errors": [
            asdict(error)
            for error in snapshot.collection_errors
        ],
    }


def _validate_scan_format_version(data: dict) -> None:
    if not isinstance(data, dict):
        raise ScanFileError(
            "Saved scan file root must be a JSON object."
        )

    metadata = data.get("metadata")

    if not isinstance(metadata, dict):
        raise ScanFileError(
            "Saved scan file is missing valid metadata."
        )

    if "scan_format_version" not in metadata:
        raise ScanFileError(
            "Saved scan file is missing its format version."
        )

    version = metadata["scan_format_version"]

    if version != SCAN_FORMAT_VERSION:
        raise ScanFileError(
            f"Unsupported saved scan format version: {version}. "
            f"Supported version: {SCAN_FORMAT_VERSION}."
        )


def _parse_metadata(data: dict) -> ScanMetadata:
    try:
        return ScanMetadata(**data["metadata"])
    except (KeyError, TypeError) as exc:
        raise ScanFileError(
            "Saved scan metadata is malformed."
        ) from exc


def _parse_firewall_rules(data: dict):
    try:
        return parse_firewall_rules(
            data.get("firewall_rules", [])
        )
    except FirewallDataError as exc:
        raise ScanFileError(
            "Saved scan firewall data is malformed."
        ) from exc


def _parse_string_tuple(
    record: dict,
    field_name: str,
) -> tuple[str, ...]:
    value = record.get(field_name, [])

    if not isinstance(value, (list, tuple)):
        raise ScanFileError(
            f"Saved scan field '{field_name}' "
            "must be a collection."
        )

    items = []

    for item in value:
        if not isinstance(item, str):
            raise ScanFileError(
                f"Saved scan field '{field_name}' "
                "contains malformed data."
            )

        items.append(item)

    return tuple(items)


def _parse_tcp_listeners(
    data: dict,
) -> tuple[ListenerSnapshot, ...]:
    raw_listeners = data.get("tcp_listeners", [])

    if not isinstance(raw_listeners, (list, tuple)):
        raise ScanFileError(
            "Saved scan TCP listener data is malformed."
        )

    listeners = []

    for record in raw_listeners:
        if not isinstance(record, dict):
            raise ScanFileError(
                "Saved scan TCP listener record is malformed."
            )

        try:
            local_address = record["local_address"]
            local_port = record["local_port"]
            exposure = ListenerExposure(
                record["exposure"]
            )

            if not isinstance(local_address, str):
                raise TypeError

            if not isinstance(local_port, int):
                raise TypeError

            process_id = record.get("process_id")

            if (
                process_id is not None
                and not isinstance(process_id, int)
            ):
                raise TypeError

            for optional_string in (
                "process_name",
                "process_path",
                "process_user_sid",
            ):
                value = record.get(optional_string)

                if (
                    value is not None
                    and not isinstance(value, str)
                ):
                    raise TypeError

            listeners.append(
                ListenerSnapshot(
                    local_address=local_address,
                    local_port=local_port,
                    exposure=exposure,
                    process_id=process_id,
                    process_name=record.get(
                        "process_name"
                    ),
                    process_path=record.get(
                        "process_path"
                    ),
                    process_user_sid=record.get(
                        "process_user_sid"
                    ),
                    services=_parse_string_tuple(
                        record,
                        "services",
                    ),
                    profiles=_parse_string_tuple(
                        record,
                        "profiles",
                    ),
                    interfaces=_parse_string_tuple(
                        record,
                        "interfaces",
                    ),
                )
            )
        except (
            KeyError,
            TypeError,
            ValueError,
        ) as exc:
            raise ScanFileError(
                "Saved scan TCP listener record is malformed."
            ) from exc

    return tuple(listeners)


def _parse_firewall_profiles(
    data: dict,
) -> tuple[FirewallProfileSnapshot, ...]:
    raw_profiles = data.get(
        "firewall_profiles",
        [],
    )

    if not isinstance(raw_profiles, (list, tuple)):
        raise ScanFileError(
            "Saved scan firewall profile data is malformed."
        )

    profiles = []

    for record in raw_profiles:
        if not isinstance(record, dict):
            raise ScanFileError(
                "Saved scan firewall profile record is malformed."
            )

        profile_name = record.get("profile_name")
        enabled = record.get("enabled")

        if (
            not isinstance(profile_name, str)
            or not profile_name
            or not isinstance(enabled, bool)
        ):
            raise ScanFileError(
                "Saved scan firewall profile record is malformed."
            )

        optional_strings = {}

        for field_name in (
            "default_inbound_action",
            "default_outbound_action",
            "log_file_name",
        ):
            value = record.get(field_name)

            if value is not None and not isinstance(value, str):
                raise ScanFileError(
                    "Saved scan firewall profile record is malformed."
                )

            optional_strings[field_name] = value

        optional_bools = {}

        for field_name in (
            "notify_on_listen",
            "log_allowed",
            "log_blocked",
        ):
            value = record.get(field_name)

            if value is not None and not isinstance(value, bool):
                raise ScanFileError(
                    "Saved scan firewall profile record is malformed."
                )

            optional_bools[field_name] = value

        log_max_size = record.get(
            "log_max_size_kilobytes"
        )

        if (
            log_max_size is not None
            and (
                not isinstance(log_max_size, int)
                or isinstance(log_max_size, bool)
            )
        ):
            raise ScanFileError(
                "Saved scan firewall profile record is malformed."
            )

        disabled_interfaces = _parse_string_tuple(
            record,
            "disabled_interface_aliases",
        )

        profiles.append(
            FirewallProfileSnapshot(
                profile_name=profile_name,
                enabled=enabled,
                default_inbound_action=optional_strings[
                    "default_inbound_action"
                ],
                default_outbound_action=optional_strings[
                    "default_outbound_action"
                ],
                notify_on_listen=optional_bools[
                    "notify_on_listen"
                ],
                log_allowed=optional_bools[
                    "log_allowed"
                ],
                log_blocked=optional_bools[
                    "log_blocked"
                ],
                log_file_name=optional_strings[
                    "log_file_name"
                ],
                log_max_size_kilobytes=log_max_size,
                disabled_interface_aliases=disabled_interfaces,
            )
        )

    return tuple(profiles)


def _parse_network_connection_profiles(
    data: dict,
) -> tuple[NetworkConnectionProfileSnapshot, ...]:
    raw_profiles = data.get(
        "network_connection_profiles",
        [],
    )

    if not isinstance(raw_profiles, (list, tuple)):
        raise ScanFileError(
            "Saved scan network connection profile data is malformed."
        )

    profiles = []

    for record in raw_profiles:
        if not isinstance(record, dict):
            raise ScanFileError(
                "Saved scan network connection profile record is malformed."
            )

        interface_alias = record.get(
            "interface_alias"
        )
        interface_index = record.get(
            "interface_index"
        )
        network_category = record.get(
            "network_category"
        )
        network_name = record.get(
            "network_name"
        )

        if (
            not isinstance(interface_alias, str)
            or not interface_alias
            or not isinstance(interface_index, int)
            or isinstance(interface_index, bool)
            or not isinstance(network_category, str)
            or not network_category
            or (
                network_name is not None
                and not isinstance(network_name, str)
            )
        ):
            raise ScanFileError(
                "Saved scan network connection profile record is malformed."
            )

        profiles.append(
            NetworkConnectionProfileSnapshot(
                interface_alias=interface_alias,
                interface_index=interface_index,
                network_category=network_category,
                network_name=network_name,
            )
        )

    return tuple(profiles)


def _parse_services(
    data: dict,
) -> tuple[ServiceSnapshot, ...]:
    raw_services = data.get(
        "services",
        [],
    )

    if not isinstance(raw_services, (list, tuple)):
        raise ScanFileError(
            "Saved scan service data is malformed."
        )

    services = []

    for record in raw_services:
        if not isinstance(record, dict):
            raise ScanFileError(
                "Saved scan service record is malformed."
            )

        service_name = record.get(
            "service_name"
        )

        if (
            not isinstance(service_name, str)
            or not service_name.strip()
        ):
            raise ScanFileError(
                "Saved scan service record is malformed."
            )

        optional_strings = {}

        for field_name in (
            "display_name",
            "state",
            "start_mode",
            "path_name",
            "start_name",
            "service_type",
        ):
            value = record.get(field_name)

            if (
                value is not None
                and not isinstance(value, str)
            ):
                raise ScanFileError(
                    "Saved scan service record is malformed."
                )

            optional_strings[field_name] = value

        service_type_value = record.get(
            "service_type_value"
        )

        if (
            service_type_value is not None
            and (
                not isinstance(
                    service_type_value,
                    int,
                )
                or isinstance(
                    service_type_value,
                    bool,
                )
            )
        ):
            raise ScanFileError(
                "Saved scan service record is malformed."
            )

        process_id = record.get(
            "process_id"
        )

        if (
            process_id is not None
            and (
                not isinstance(process_id, int)
                or isinstance(process_id, bool)
            )
        ):
            raise ScanFileError(
                "Saved scan service record is malformed."
            )

        services.append(
            ServiceSnapshot(
                service_name=service_name,
                display_name=optional_strings[
                    "display_name"
                ],
                state=optional_strings[
                    "state"
                ],
                start_mode=optional_strings[
                    "start_mode"
                ],
                path_name=optional_strings[
                    "path_name"
                ],
                start_name=optional_strings[
                    "start_name"
                ],
                service_type=optional_strings[
                    "service_type"
                ],
                service_type_value=(
                    service_type_value
                ),
                process_id=process_id,
            )
        )

    return tuple(services)


def _scheduled_task_optional_string(
    value,
    field_name: str,
) -> str | None:
    if value is None:
        return None

    if not isinstance(value, str):
        raise ScanFileError(
            "Saved scan scheduled task "
            f"{field_name} is malformed."
        )

    return value


def _scheduled_task_required_string(
    value,
    field_name: str,
) -> str:
    result = _scheduled_task_optional_string(
        value,
        field_name,
    )

    if result is None or not result.strip():
        raise ScanFileError(
            "Saved scan scheduled task "
            f"{field_name} is malformed."
        )

    return result


def _scheduled_task_optional_bool(
    value,
    field_name: str,
) -> bool | None:
    if value is None:
        return None

    if not isinstance(value, bool):
        raise ScanFileError(
            "Saved scan scheduled task "
            f"{field_name} is malformed."
        )

    return value


def _scheduled_task_optional_int(
    value,
    field_name: str,
) -> int | None:
    if value is None:
        return None

    if (
        not isinstance(value, int)
        or isinstance(value, bool)
    ):
        raise ScanFileError(
            "Saved scan scheduled task "
            f"{field_name} is malformed."
        )

    return value


def _scheduled_task_records(
    value,
    field_name: str,
) -> tuple[dict, ...]:
    if value is None:
        return ()

    if not isinstance(value, (list, tuple)):
        raise ScanFileError(
            "Saved scan scheduled task "
            f"{field_name} is malformed."
        )

    if not all(
        isinstance(item, dict)
        for item in value
    ):
        raise ScanFileError(
            "Saved scan scheduled task "
            f"{field_name} is malformed."
        )

    return tuple(value)


def _parse_scheduled_task_action(
    record: dict,
) -> ScheduledTaskActionSnapshot:
    return ScheduledTaskActionSnapshot(
        action_type=(
            _scheduled_task_required_string(
                record.get("action_type"),
                "action_type",
            )
        ),
        action_id=(
            _scheduled_task_optional_string(
                record.get("action_id"),
                "action_id",
            )
        ),
        execute=_scheduled_task_optional_string(
            record.get("execute"),
            "execute",
        ),
        arguments=_scheduled_task_optional_string(
            record.get("arguments"),
            "arguments",
        ),
        working_directory=(
            _scheduled_task_optional_string(
                record.get("working_directory"),
                "working_directory",
            )
        ),
        class_id=_scheduled_task_optional_string(
            record.get("class_id"),
            "class_id",
        ),
        data=_scheduled_task_optional_string(
            record.get("data"),
            "data",
        ),
    )


def _parse_scheduled_task_repetition(
    record,
) -> ScheduledTaskRepetitionSnapshot | None:
    if record is None:
        return None

    if not isinstance(record, dict):
        raise ScanFileError(
            "Saved scan scheduled task "
            "repetition is malformed."
        )

    return ScheduledTaskRepetitionSnapshot(
        interval=_scheduled_task_optional_string(
            record.get("interval"),
            "repetition.interval",
        ),
        duration=_scheduled_task_optional_string(
            record.get("duration"),
            "repetition.duration",
        ),
        stop_at_duration_end=(
            _scheduled_task_optional_bool(
                record.get(
                    "stop_at_duration_end"
                ),
                "repetition.stop_at_duration_end",
            )
        ),
    )


def _parse_scheduled_task_value_query(
    record: dict,
) -> ScheduledTaskValueQuerySnapshot:
    return ScheduledTaskValueQuerySnapshot(
        name=_scheduled_task_required_string(
            record.get("name"),
            "value_query.name",
        ),
        value=_scheduled_task_required_string(
            record.get("value"),
            "value_query.value",
        ),
    )


def _parse_scheduled_task_trigger(
    record: dict,
) -> ScheduledTaskTriggerSnapshot:
    value_queries = tuple(
        _parse_scheduled_task_value_query(
            item
        )
        for item in _scheduled_task_records(
            record.get(
                "value_queries",
                (),
            ),
            "value_queries",
        )
    )

    return ScheduledTaskTriggerSnapshot(
        trigger_type=(
            _scheduled_task_required_string(
                record.get("trigger_type"),
                "trigger_type",
            )
        ),
        enabled=_scheduled_task_optional_bool(
            record.get("enabled"),
            "trigger.enabled",
        ),
        start_boundary=(
            _scheduled_task_optional_string(
                record.get("start_boundary"),
                "start_boundary",
            )
        ),
        end_boundary=(
            _scheduled_task_optional_string(
                record.get("end_boundary"),
                "end_boundary",
            )
        ),
        execution_time_limit=(
            _scheduled_task_optional_string(
                record.get(
                    "execution_time_limit"
                ),
                "execution_time_limit",
            )
        ),
        trigger_id=(
            _scheduled_task_optional_string(
                record.get("trigger_id"),
                "trigger_id",
            )
        ),
        repetition=(
            _parse_scheduled_task_repetition(
                record.get("repetition")
            )
        ),
        delay=_scheduled_task_optional_string(
            record.get("delay"),
            "delay",
        ),
        random_delay=(
            _scheduled_task_optional_string(
                record.get("random_delay"),
                "random_delay",
            )
        ),
        user_id=_scheduled_task_optional_string(
            record.get("user_id"),
            "user_id",
        ),
        subscription=(
            _scheduled_task_optional_string(
                record.get("subscription"),
                "subscription",
            )
        ),
        value_queries=value_queries,
        state_change=(
            _scheduled_task_optional_string(
                record.get("state_change"),
                "state_change",
            )
        ),
        days_interval=(
            _scheduled_task_optional_int(
                record.get("days_interval"),
                "days_interval",
            )
        ),
        days_of_week=(
            _scheduled_task_optional_int(
                record.get("days_of_week"),
                "days_of_week",
            )
        ),
        weeks_interval=(
            _scheduled_task_optional_int(
                record.get("weeks_interval"),
                "weeks_interval",
            )
        ),
    )


def _parse_scheduled_tasks(
    data: dict,
) -> tuple[ScheduledTaskSnapshot, ...]:
    raw_tasks = data.get(
        "scheduled_tasks",
        [],
    )

    if not isinstance(raw_tasks, (list, tuple)):
        raise ScanFileError(
            "Saved scan scheduled task data "
            "is malformed."
        )

    tasks = []

    for record in raw_tasks:
        if not isinstance(record, dict):
            raise ScanFileError(
                "Saved scan scheduled task "
                "record is malformed."
            )

        actions = tuple(
            _parse_scheduled_task_action(
                item
            )
            for item in _scheduled_task_records(
                record.get(
                    "actions",
                    (),
                ),
                "actions",
            )
        )

        triggers = tuple(
            _parse_scheduled_task_trigger(
                item
            )
            for item in _scheduled_task_records(
                record.get(
                    "triggers",
                    (),
                ),
                "triggers",
            )
        )

        tasks.append(
            ScheduledTaskSnapshot(
                task_path=(
                    _scheduled_task_required_string(
                        record.get("task_path"),
                        "task_path",
                    )
                ),
                task_name=(
                    _scheduled_task_required_string(
                        record.get("task_name"),
                        "task_name",
                    )
                ),
                state=(
                    _scheduled_task_optional_string(
                        record.get("state"),
                        "state",
                    )
                ),
                author=(
                    _scheduled_task_optional_string(
                        record.get("author"),
                        "author",
                    )
                ),
                principal_user=(
                    _scheduled_task_optional_string(
                        record.get(
                            "principal_user"
                        ),
                        "principal_user",
                    )
                ),
                logon_type=(
                    _scheduled_task_optional_string(
                        record.get("logon_type"),
                        "logon_type",
                    )
                ),
                run_level=(
                    _scheduled_task_optional_string(
                        record.get("run_level"),
                        "run_level",
                    )
                ),
                enabled=(
                    _scheduled_task_optional_bool(
                        record.get("enabled"),
                        "enabled",
                    )
                ),
                hidden=(
                    _scheduled_task_optional_bool(
                        record.get("hidden"),
                        "hidden",
                    )
                ),
                actions=actions,
                triggers=triggers,
            )
        )

    return tuple(tasks)


def _run_key_required_string(
    value,
    field_name: str,
) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise ScanFileError(
            "Saved scan Run key "
            f"{field_name} is malformed."
        )

    return value


def _run_key_string(
    value,
    field_name: str,
) -> str:
    if not isinstance(value, str):
        raise ScanFileError(
            "Saved scan Run key "
            f"{field_name} is malformed."
        )

    return value


def _run_key_optional_string(
    value,
    field_name: str,
) -> str | None:
    if value is None:
        return None

    if not isinstance(value, str):
        raise ScanFileError(
            "Saved scan Run key "
            f"{field_name} is malformed."
        )

    if not value.strip():
        return None

    return value


def _parse_run_keys(
    data: dict,
) -> tuple[RunKeySnapshot, ...]:
    raw_entries = data.get(
        "run_keys",
        [],
    )

    if not isinstance(raw_entries, (list, tuple)):
        raise ScanFileError(
            "Saved scan Run key data is malformed."
        )

    entries = []

    for record in raw_entries:
        if not isinstance(record, dict):
            raise ScanFileError(
                "Saved scan Run key record is malformed."
            )

        scope = _run_key_required_string(
            record.get("scope"),
            "scope",
        )

        user_sid = _run_key_optional_string(
            record.get("user_sid"),
            "user_sid",
        )

        if scope == "User" and user_sid is None:
            raise ScanFileError(
                "Saved scan user Run key "
                "requires a SID."
            )

        if scope == "Machine" and user_sid is not None:
            raise ScanFileError(
                "Saved scan machine Run key "
                "cannot have a SID."
            )

        entries.append(
            RunKeySnapshot(
                scope=scope,
                key_name=_run_key_required_string(
                    record.get("key_name"),
                    "key_name",
                ),
                value_name=_run_key_string(
                    record.get("value_name"),
                    "value_name",
                ),
                value_data=_run_key_string(
                    record.get("value_data"),
                    "value_data",
                ),
                value_type=_run_key_required_string(
                    record.get("value_type"),
                    "value_type",
                ),
                registry_view=_run_key_required_string(
                    record.get("registry_view"),
                    "registry_view",
                ),
                user_sid=user_sid,
            )
        )

    return tuple(entries)


def _startup_required_string(
    value,
    field_name: str,
) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise ScanFileError(
            "Saved scan Startup entry "
            f"{field_name} is malformed."
        )

    return value


def _startup_string(
    value,
    field_name: str,
) -> str:
    if not isinstance(value, str):
        raise ScanFileError(
            "Saved scan Startup entry "
            f"{field_name} is malformed."
        )

    return value


def _startup_optional_string(
    value,
    field_name: str,
) -> str | None:
    if value is None:
        return None

    if not isinstance(value, str):
        raise ScanFileError(
            "Saved scan Startup entry "
            f"{field_name} is malformed."
        )

    if not value.strip():
        return None

    return value


def _parse_startup_entries(
    data: dict,
) -> tuple[StartupEntrySnapshot, ...]:
    raw_entries = data.get(
        "startup_entries",
        [],
    )

    if not isinstance(raw_entries, (list, tuple)):
        raise ScanFileError(
            "Saved scan Startup entry data "
            "is malformed."
        )

    entries = []

    for record in raw_entries:
        if not isinstance(record, dict):
            raise ScanFileError(
                "Saved scan Startup entry record "
                "is malformed."
            )

        scope = _startup_required_string(
            record.get("scope"),
            "scope",
        )

        if scope not in {
            "CurrentUser",
            "Common",
        }:
            raise ScanFileError(
                "Saved scan Startup entry scope "
                "is malformed."
            )

        user_sid = _startup_optional_string(
            record.get("user_sid"),
            "user_sid",
        )

        if scope == "CurrentUser" and user_sid is None:
            raise ScanFileError(
                "Saved scan CurrentUser Startup "
                "entry requires a SID."
            )

        if scope == "Common" and user_sid is not None:
            raise ScanFileError(
                "Saved scan Common Startup entry "
                "cannot have a SID."
            )

        entries.append(
            StartupEntrySnapshot(
                scope=scope,
                folder_path=(
                    _startup_required_string(
                        record.get("folder_path"),
                        "folder_path",
                    )
                ),
                entry_name=(
                    _startup_required_string(
                        record.get("entry_name"),
                        "entry_name",
                    )
                ),
                entry_path=(
                    _startup_required_string(
                        record.get("entry_path"),
                        "entry_path",
                    )
                ),
                extension=_startup_string(
                    record.get("extension"),
                    "extension",
                ),
                user_sid=user_sid,
                shortcut_target=(
                    _startup_optional_string(
                        record.get(
                            "shortcut_target"
                        ),
                        "shortcut_target",
                    )
                ),
                shortcut_arguments=(
                    _startup_optional_string(
                        record.get(
                            "shortcut_arguments"
                        ),
                        "shortcut_arguments",
                    )
                ),
                shortcut_working_directory=(
                    _startup_optional_string(
                        record.get(
                            "shortcut_working_directory"
                        ),
                        "shortcut_working_directory",
                    )
                ),
            )
        )

    return tuple(entries)


def _openssh_required_string(
    value,
    field_name: str,
) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise ScanFileError(
            "Saved scan OpenSSH "
            f"{field_name} is malformed."
        )

    return value


def _openssh_optional_string(
    value,
    field_name: str,
) -> str | None:
    if value is None:
        return None

    if not isinstance(value, str):
        raise ScanFileError(
            "Saved scan OpenSSH "
            f"{field_name} is malformed."
        )

    if not value.strip():
        return None

    return value


def _openssh_required_bool(
    value,
    field_name: str,
) -> bool:
    if not isinstance(value, bool):
        raise ScanFileError(
            "Saved scan OpenSSH "
            f"{field_name} is malformed."
        )

    return value


def _openssh_positive_int(
    value,
    field_name: str,
) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value <= 0
    ):
        raise ScanFileError(
            "Saved scan OpenSSH "
            f"{field_name} is malformed."
        )

    return value


def _openssh_records(
    value,
    field_name: str,
) -> list | tuple:
    if not isinstance(value, (list, tuple)):
        raise ScanFileError(
            "Saved scan OpenSSH "
            f"{field_name} is malformed."
        )

    if not all(
        isinstance(item, dict)
        for item in value
    ):
        raise ScanFileError(
            "Saved scan OpenSSH "
            f"{field_name} contains malformed records."
        )

    return value


def _parse_openssh_capabilities(
    data: dict,
) -> tuple[OpenSshCapabilitySnapshot, ...]:
    records = _openssh_records(
        data.get(
            "openssh_capabilities",
            [],
        ),
        "capabilities",
    )

    return tuple(
        OpenSshCapabilitySnapshot(
            component=_openssh_required_string(
                record.get("component"),
                "capability component",
            ),
            capability_name=(
                _openssh_required_string(
                    record.get("capability_name"),
                    "capability name",
                )
            ),
            state=_openssh_required_string(
                record.get("state"),
                "capability state",
            ),
        )
        for record in records
    )


def _parse_openssh_server_config(
    data: dict,
) -> OpenSshServerConfigSnapshot | None:
    raw = data.get(
        "openssh_server_config"
    )

    if raw is None:
        return None

    if not isinstance(raw, dict):
        raise ScanFileError(
            "Saved scan OpenSSH server config "
            "is malformed."
        )

    present = _openssh_required_bool(
        raw.get("present"),
        "config present state",
    )

    directives = []

    for record in _openssh_records(
        raw.get("directives", []),
        "config directives",
    ):
        directives.append(
            OpenSshConfigDirectiveSnapshot(
                keyword=_openssh_required_string(
                    record.get("keyword"),
                    "directive keyword",
                ),
                arguments=(
                    record.get("arguments")
                    if isinstance(
                        record.get("arguments"),
                        str,
                    )
                    else _openssh_required_string(
                        None,
                        "directive arguments",
                    )
                ),
                match_condition=(
                    _openssh_optional_string(
                        record.get(
                            "match_condition"
                        ),
                        "directive match condition",
                    )
                ),
            )
        )

    if not present and directives:
        raise ScanFileError(
            "Saved scan absent OpenSSH config "
            "cannot contain directives."
        )

    return OpenSshServerConfigSnapshot(
        config_path=_openssh_required_string(
            raw.get("config_path"),
            "config path",
        ),
        present=present,
        directives=tuple(directives),
    )



def _rdp_required_bool(
    value,
    field_name: str,
) -> bool:
    if not isinstance(value, bool):
        raise ScanFileError(
            "Saved scan RDP "
            f"{field_name} must be a boolean."
        )

    return value


def _rdp_optional_int(
    value,
    field_name: str,
) -> int | None:
    if value is None:
        return None

    if (
        isinstance(value, bool)
        or not isinstance(value, int)
    ):
        raise ScanFileError(
            "Saved scan RDP "
            f"{field_name} must be an integer "
            "or null."
        )

    return value


def _rdp_optional_string(
    value,
    field_name: str,
) -> str | None:
    if value is None:
        return None

    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise ScanFileError(
            "Saved scan RDP "
            f"{field_name} must be a non-empty "
            "string or null."
        )

    return value


def _parse_rdp_configuration(
    data: dict,
) -> RdpConfigurationSnapshot | None:
    raw = data.get("rdp_configuration")

    if raw is None:
        return None

    if not isinstance(raw, dict):
        raise ScanFileError(
            "Saved scan RDP configuration "
            "is malformed."
        )

    terminal_server_key_present = (
        _rdp_required_bool(
            raw.get(
                "terminal_server_key_present"
            ),
            "Terminal Server key state",
        )
    )

    rdp_tcp_key_present = _rdp_required_bool(
        raw.get("rdp_tcp_key_present"),
        "RDP-Tcp key state",
    )

    f_deny_ts_connections = _rdp_optional_int(
        raw.get("f_deny_ts_connections"),
        "fDenyTSConnections",
    )

    user_authentication = _rdp_optional_int(
        raw.get("user_authentication"),
        "UserAuthentication",
    )

    port_number = _rdp_optional_int(
        raw.get("port_number"),
        "PortNumber",
    )

    termservice_present = _rdp_required_bool(
        raw.get("termservice_present"),
        "TermService present state",
    )

    termservice_state = _rdp_optional_string(
        raw.get("termservice_state"),
        "TermService state",
    )

    termservice_start_mode = (
        _rdp_optional_string(
            raw.get(
                "termservice_start_mode"
            ),
            "TermService start mode",
        )
    )

    if (
        not terminal_server_key_present
        and f_deny_ts_connections is not None
    ):
        raise ScanFileError(
            "Saved scan absent Terminal Server "
            "key cannot contain "
            "fDenyTSConnections."
        )

    if (
        not rdp_tcp_key_present
        and (
            user_authentication is not None
            or port_number is not None
        )
    ):
        raise ScanFileError(
            "Saved scan absent RDP-Tcp key "
            "cannot contain RDP-Tcp values."
        )

    if (
        not termservice_present
        and (
            termservice_state is not None
            or termservice_start_mode is not None
        )
    ):
        raise ScanFileError(
            "Saved scan absent TermService "
            "cannot contain service state."
        )

    return RdpConfigurationSnapshot(
        terminal_server_key_present=(
            terminal_server_key_present
        ),
        rdp_tcp_key_present=(
            rdp_tcp_key_present
        ),
        f_deny_ts_connections=(
            f_deny_ts_connections
        ),
        user_authentication=(
            user_authentication
        ),
        port_number=port_number,
        termservice_present=(
            termservice_present
        ),
        termservice_state=(
            termservice_state
        ),
        termservice_start_mode=(
            termservice_start_mode
        ),
    )


def _parse_openssh_authorized_key_locations(
    data: dict,
) -> tuple[
    OpenSshAuthorizedKeyLocationSnapshot,
    ...
]:
    records = _openssh_records(
        data.get(
            "openssh_authorized_key_locations",
            [],
        ),
        "authorized-key locations",
    )

    locations = []

    for record in records:
        scope = _openssh_required_string(
            record.get("scope"),
            "authorized-key scope",
        )

        if scope not in {
            "User",
            "Administrators",
        }:
            raise ScanFileError(
                "Saved scan OpenSSH authorized-key "
                "scope is malformed."
            )

        user_sid = _openssh_optional_string(
            record.get("user_sid"),
            "authorized-key user SID",
        )

        if scope == "User" and user_sid is None:
            raise ScanFileError(
                "Saved scan OpenSSH user "
                "authorized-key location requires "
                "a SID."
            )

        if (
            scope == "Administrators"
            and user_sid is not None
        ):
            raise ScanFileError(
                "Saved scan OpenSSH Administrators "
                "authorized-key location cannot "
                "have a SID."
            )

        present = _openssh_required_bool(
            record.get("present"),
            "authorized-key present state",
        )

        fingerprints = tuple(
            OpenSshAuthorizedKeyFingerprintSnapshot(
                algorithm=(
                    _openssh_required_string(
                        item.get("algorithm"),
                        "fingerprint algorithm",
                    )
                ),
                bits=_openssh_positive_int(
                    item.get("bits"),
                    "fingerprint bits",
                ),
                fingerprint=(
                    _openssh_required_string(
                        item.get("fingerprint"),
                        "fingerprint value",
                    )
                ),
            )
            for item in _openssh_records(
                record.get(
                    "fingerprints",
                    [],
                ),
                "authorized-key fingerprints",
            )
        )

        if not present and fingerprints:
            raise ScanFileError(
                "Saved scan absent OpenSSH "
                "authorized-key location cannot "
                "contain fingerprints."
            )

        locations.append(
            OpenSshAuthorizedKeyLocationSnapshot(
                scope=scope,
                path=_openssh_required_string(
                    record.get("path"),
                    "authorized-key path",
                ),
                present=present,
                user_sid=user_sid,
                fingerprints=fingerprints,
            )
        )

    return tuple(locations)


def _wmi_required_string(
    value,
    field_name: str,
) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise ScanFileError(
            "Saved scan WMI "
            f"{field_name} is malformed."
        )

    return value


def _wmi_string(
    value,
    field_name: str,
) -> str:
    if not isinstance(value, str):
        raise ScanFileError(
            "Saved scan WMI "
            f"{field_name} is malformed."
        )

    return value


def _wmi_optional_string(
    value,
    field_name: str,
) -> str | None:
    if value is None:
        return None

    if not isinstance(value, str):
        raise ScanFileError(
            "Saved scan WMI "
            f"{field_name} is malformed."
        )

    if not value.strip():
        return None

    return value


def _wmi_required_bool(
    value,
    field_name: str,
) -> bool:
    if not isinstance(value, bool):
        raise ScanFileError(
            "Saved scan WMI "
            f"{field_name} is malformed."
        )

    return value


def _wmi_optional_int(
    value,
    field_name: str,
) -> int | None:
    if value is None:
        return None

    if (
        not isinstance(value, int)
        or isinstance(value, bool)
    ):
        raise ScanFileError(
            "Saved scan WMI "
            f"{field_name} is malformed."
        )

    return value


def _wmi_records(
    value,
    field_name: str,
) -> list | tuple:
    if not isinstance(value, (list, tuple)):
        raise ScanFileError(
            "Saved scan WMI "
            f"{field_name} is malformed."
        )

    if not all(
        isinstance(item, dict)
        for item in value
    ):
        raise ScanFileError(
            "Saved scan WMI "
            f"{field_name} contains malformed records."
        )

    return value


def _winrm_required_bool(
    value,
    field_name: str,
) -> bool:
    if not isinstance(value, bool):
        raise ScanFileError(
            "Saved scan WinRM "
            f"{field_name} must be a boolean."
        )

    return value


def _winrm_optional_bool(
    value,
    field_name: str,
) -> bool | None:
    if value is None:
        return None

    if not isinstance(value, bool):
        raise ScanFileError(
            "Saved scan WinRM "
            f"{field_name} must be a boolean "
            "or null."
        )

    return value


def _winrm_required_string(
    value,
    field_name: str,
) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise ScanFileError(
            "Saved scan WinRM "
            f"{field_name} must be a non-empty "
            "string."
        )

    return value.strip()


def _winrm_optional_string(
    value,
    field_name: str,
) -> str | None:
    if value is None:
        return None

    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise ScanFileError(
            "Saved scan WinRM "
            f"{field_name} must be a non-empty "
            "string or null."
        )

    return value.strip()


def _winrm_optional_int(
    value,
    field_name: str,
) -> int | None:
    if value is None:
        return None

    if (
        isinstance(value, bool)
        or not isinstance(value, int)
    ):
        raise ScanFileError(
            "Saved scan WinRM "
            f"{field_name} must be an integer "
            "or null."
        )

    return value


def _winrm_string_tuple(
    value,
    field_name: str,
) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ScanFileError(
            "Saved scan WinRM "
            f"{field_name} must be an array."
        )

    return tuple(
        _winrm_required_string(
            item,
            field_name,
        )
        for item in value
    )


def _parse_winrm_configuration(
    data: dict,
) -> WinRmConfigurationSnapshot | None:
    raw = data.get("winrm_configuration")

    if raw is None:
        return None

    if not isinstance(raw, dict):
        raise ScanFileError(
            "Saved scan WinRM configuration "
            "is malformed."
        )

    service_present = _winrm_required_bool(
        raw.get("service_present"),
        "service presence",
    )

    wsman_registry_present = (
        _winrm_required_bool(
            raw.get("wsman_registry_present"),
            "WSMAN registry presence",
        )
    )

    service_registry_present = (
        _winrm_required_bool(
            raw.get(
                "service_registry_present"
            ),
            "service registry presence",
        )
    )

    listener_registry_present = (
        _winrm_required_bool(
            raw.get(
                "listener_registry_present"
            ),
            "listener registry presence",
        )
    )

    policy_registry_present = (
        _winrm_required_bool(
            raw.get(
                "policy_registry_present"
            ),
            "policy registry presence",
        )
    )

    service_state = _winrm_optional_string(
        raw.get("service_state"),
        "service state",
    )

    service_start_mode = (
        _winrm_optional_string(
            raw.get("service_start_mode"),
            "service start mode",
        )
    )

    allow_remote_requests = (
        _winrm_optional_int(
            raw.get("allow_remote_requests"),
            "allow_remote_requests",
        )
    )

    listener_records = raw.get("listeners")

    if not isinstance(
        listener_records,
        list,
    ):
        raise ScanFileError(
            "Saved scan WinRM listeners "
            "must be an array."
        )

    listeners = []

    for record in listener_records:
        if not isinstance(record, dict):
            raise ScanFileError(
                "Saved scan WinRM listener "
                "record is malformed."
            )

        listeners.append(
            WinRmListenerSnapshot(
                registry_name=(
                    _winrm_required_string(
                        record.get(
                            "registry_name"
                        ),
                        "listener registry name",
                    )
                ),
                address=_winrm_optional_string(
                    record.get("address"),
                    "listener address",
                ),
                transport=(
                    _winrm_optional_string(
                        record.get(
                            "transport"
                        ),
                        "listener transport",
                    )
                ),
                port=_winrm_optional_int(
                    record.get("port"),
                    "listener port",
                ),
                uri_prefix=(
                    _winrm_optional_string(
                        record.get(
                            "uri_prefix"
                        ),
                        "listener URI prefix",
                    )
                ),
                certificate_thumbprint=(
                    _winrm_optional_string(
                        record.get(
                            "certificate_thumbprint"
                        ),
                        (
                            "listener certificate "
                            "thumbprint"
                        ),
                    )
                ),
            )
        )

    if (
        not service_present
        and (
            service_state is not None
            or service_start_mode is not None
        )
    ):
        raise ScanFileError(
            "Saved scan absent WinRM service "
            "cannot contain service state."
        )

    if (
        not service_registry_present
        and allow_remote_requests is not None
    ):
        raise ScanFileError(
            "Saved scan absent WinRM service "
            "registry key cannot contain "
            "allow_remote_requests."
        )

    if (
        not listener_registry_present
        and listeners
    ):
        raise ScanFileError(
            "Saved scan absent WinRM listener "
            "registry key cannot contain "
            "listeners."
        )

    return WinRmConfigurationSnapshot(
        service_present=service_present,
        wsman_registry_present=(
            wsman_registry_present
        ),
        service_registry_present=(
            service_registry_present
        ),
        listener_registry_present=(
            listener_registry_present
        ),
        policy_registry_present=(
            policy_registry_present
        ),
        service_state=service_state,
        service_start_mode=(
            service_start_mode
        ),
        allow_remote_requests=(
            allow_remote_requests
        ),
        listeners=tuple(listeners),
    )


def _parse_powershell_remoting_plugins(
    data: dict,
) -> (
    tuple[
        PowerShellRemotingPluginSnapshot,
        ...,
    ]
    | None
):
    raw = data.get(
        "powershell_remoting_plugins"
    )

    if raw is None:
        return None

    if not isinstance(raw, list):
        raise ScanFileError(
            "Saved scan PowerShell remoting "
            "plugins must be an array or null."
        )

    plugins = []

    for record in raw:
        if not isinstance(record, dict):
            raise ScanFileError(
                "Saved scan PowerShell remoting "
                "plugin record is malformed."
            )

        config_xml_present = (
            _winrm_required_bool(
                record.get(
                    "config_xml_present"
                ),
                "ConfigXML presence",
            )
        )

        plugin_name = (
            _winrm_optional_string(
                record.get("plugin_name"),
                "plugin name",
            )
        )

        enabled = _winrm_optional_bool(
            record.get("enabled"),
            "plugin enabled state",
        )

        filename = _winrm_optional_string(
            record.get("filename"),
            "plugin filename",
        )

        ps_version = _winrm_optional_string(
            record.get("ps_version"),
            "PowerShell version",
        )

        architecture = (
            _winrm_optional_string(
                record.get("architecture"),
                "plugin architecture",
            )
        )

        resource_uris = _winrm_string_tuple(
            record.get("resource_uris"),
            "resource URIs",
        )

        security_sddl = _winrm_string_tuple(
            record.get("security_sddl"),
            "security SDDL",
        )

        if (
            not config_xml_present
            and (
                plugin_name is not None
                or enabled is not None
                or filename is not None
                or ps_version is not None
                or architecture is not None
                or resource_uris
                or security_sddl
            )
        ):
            raise ScanFileError(
                "Saved scan PowerShell remoting "
                "plugin without ConfigXML cannot "
                "contain parsed configuration."
            )

        plugins.append(
            PowerShellRemotingPluginSnapshot(
                registry_name=(
                    _winrm_required_string(
                        record.get(
                            "registry_name"
                        ),
                        (
                            "plugin registry "
                            "name"
                        ),
                    )
                ),
                config_xml_present=(
                    config_xml_present
                ),
                plugin_name=plugin_name,
                enabled=enabled,
                filename=filename,
                ps_version=ps_version,
                architecture=architecture,
                resource_uris=resource_uris,
                security_sddl=security_sddl,
            )
        )

    return tuple(plugins)


def _local_group_required_string(
    value,
    field_name: str,
) -> str:
    if not isinstance(value, str):
        raise ScanFileError(
            "Saved scan local group "
            f"{field_name} must be a string."
        )

    clean = value.strip()

    if not clean:
        raise ScanFileError(
            "Saved scan local group "
            f"{field_name} cannot be empty."
        )

    return clean


def _local_group_optional_string(
    value,
    field_name: str,
) -> str | None:
    if value is None:
        return None

    if not isinstance(value, str):
        raise ScanFileError(
            "Saved scan local group "
            f"{field_name} must be a string or null."
        )

    clean = value.strip()

    return clean or None


def _local_group_required_bool(
    value,
    field_name: str,
) -> bool:
    if not isinstance(value, bool):
        raise ScanFileError(
            "Saved scan local group "
            f"{field_name} must be a boolean."
        )

    return value


def _parse_local_group_member(
    record,
) -> LocalGroupMemberSnapshot:
    if not isinstance(record, dict):
        raise ScanFileError(
            "Saved scan local group member "
            "record is malformed."
        )

    return LocalGroupMemberSnapshot(
        member_name=_local_group_required_string(
            record.get("member_name"),
            "member name",
        ),
        member_sid=_local_group_required_string(
            record.get("member_sid"),
            "member SID",
        ),
        object_class=_local_group_required_string(
            record.get("object_class"),
            "object class",
        ),
        principal_source=(
            _local_group_optional_string(
                record.get("principal_source"),
                "principal source",
            )
        ),
    )


def _parse_local_groups(
    data: dict,
) -> tuple[LocalGroupSnapshot, ...] | None:
    if "local_groups" not in data:
        return None

    raw = data.get("local_groups")

    if raw is None:
        return None

    if not isinstance(raw, list):
        raise ScanFileError(
            "Saved scan local group evidence "
            "must be an array or null."
        )

    groups = []

    for record in raw:
        if not isinstance(record, dict):
            raise ScanFileError(
                "Saved scan local group record "
                "is malformed."
            )

        members_available = (
            _local_group_required_bool(
                record.get("members_available"),
                "members available state",
            )
        )

        member_error = (
            _local_group_optional_string(
                record.get("member_error"),
                "member error",
            )
        )

        raw_members = record.get("members")

        if not isinstance(raw_members, list):
            raise ScanFileError(
                "Saved scan local group members "
                "must be an array."
            )

        members = tuple(
            _parse_local_group_member(item)
            for item in raw_members
        )

        if (
            not members_available
            and members
        ):
            raise ScanFileError(
                "Saved scan unavailable local group "
                "membership evidence cannot contain "
                "members."
            )

        if (
            not members_available
            and member_error is None
        ):
            raise ScanFileError(
                "Saved scan unavailable local group "
                "membership evidence requires an "
                "error."
            )

        if (
            members_available
            and member_error is not None
        ):
            raise ScanFileError(
                "Saved scan available local group "
                "membership evidence cannot contain "
                "an error."
            )

        member_sids = [
            member.member_sid.casefold()
            for member in members
        ]

        if len(member_sids) != len(
            set(member_sids)
        ):
            raise ScanFileError(
                "Saved scan local group contains "
                "duplicate member SID evidence."
            )

        groups.append(
            LocalGroupSnapshot(
                group_name=(
                    _local_group_required_string(
                        record.get("group_name"),
                        "group name",
                    )
                ),
                group_sid=(
                    _local_group_required_string(
                        record.get("group_sid"),
                        "group SID",
                    )
                ),
                description=(
                    _local_group_optional_string(
                        record.get("description"),
                        "description",
                    )
                ),
                members_available=(
                    members_available
                ),
                members=tuple(
                    sorted(
                        members,
                        key=lambda item: (
                            item.member_sid.casefold(),
                            item.member_name.casefold(),
                        ),
                    )
                ),
                member_error=member_error,
            )
        )

    group_sids = [
        group.group_sid.casefold()
        for group in groups
    ]

    if len(group_sids) != len(
        set(group_sids)
    ):
        raise ScanFileError(
            "Saved scan contains duplicate "
            "local group SID evidence."
        )

    return tuple(
        sorted(
            groups,
            key=lambda item: (
                item.group_sid.casefold(),
                item.group_name.casefold(),
            ),
        )
    )


def _parse_wmi_event_filters(
    data: dict,
) -> tuple[WmiEventFilterSnapshot, ...]:
    raw_items = data.get(
        "wmi_event_filters",
        [],
    )

    records = _wmi_records(
        raw_items,
        "event filters",
    )

    return tuple(
        WmiEventFilterSnapshot(
            subscription_namespace=(
                _wmi_required_string(
                    record.get(
                        "subscription_namespace"
                    ),
                    "filter subscription namespace",
                )
            ),
            name=_wmi_required_string(
                record.get("name"),
                "filter name",
            ),
            event_namespace=_wmi_required_string(
                record.get("event_namespace"),
                "filter event namespace",
            ),
            query_language=_wmi_required_string(
                record.get("query_language"),
                "filter query language",
            ),
            query=_wmi_required_string(
                record.get("query"),
                "filter query",
            ),
            event_access=_wmi_optional_string(
                record.get("event_access"),
                "filter event access",
            ),
            creator_sid=_wmi_optional_string(
                record.get("creator_sid"),
                "filter creator SID",
            ),
        )
        for record in records
    )


def _parse_wmi_consumer_property(
    record: dict,
) -> WmiConsumerPropertySnapshot:
    return WmiConsumerPropertySnapshot(
        name=_wmi_required_string(
            record.get("name"),
            "consumer property name",
        ),
        value=_wmi_string(
            record.get("value"),
            "consumer property value",
        ),
        value_type=_wmi_required_string(
            record.get("value_type"),
            "consumer property type",
        ),
    )


def _parse_wmi_event_consumers(
    data: dict,
) -> tuple[WmiEventConsumerSnapshot, ...]:
    raw_items = data.get(
        "wmi_event_consumers",
        [],
    )

    records = _wmi_records(
        raw_items,
        "event consumers",
    )

    consumers = []

    for record in records:
        raw_properties = _wmi_records(
            record.get("properties", []),
            "consumer properties",
        )

        properties = tuple(
            _parse_wmi_consumer_property(item)
            for item in raw_properties
        )

        names = [
            item.name.casefold()
            for item in properties
        ]

        if len(names) != len(set(names)):
            raise ScanFileError(
                "Saved scan WMI consumer properties "
                "contain duplicate names."
            )

        consumers.append(
            WmiEventConsumerSnapshot(
                subscription_namespace=(
                    _wmi_required_string(
                        record.get(
                            "subscription_namespace"
                        ),
                        (
                            "consumer subscription "
                            "namespace"
                        ),
                    )
                ),
                consumer_class=_wmi_required_string(
                    record.get("consumer_class"),
                    "consumer class",
                ),
                name=_wmi_required_string(
                    record.get("name"),
                    "consumer name",
                ),
                creator_sid=_wmi_optional_string(
                    record.get("creator_sid"),
                    "consumer creator SID",
                ),
                properties=properties,
            )
        )

    return tuple(consumers)


def _parse_wmi_event_bindings(
    data: dict,
) -> tuple[WmiEventBindingSnapshot, ...]:
    raw_items = data.get(
        "wmi_event_bindings",
        [],
    )

    records = _wmi_records(
        raw_items,
        "event bindings",
    )

    return tuple(
        WmiEventBindingSnapshot(
            subscription_namespace=(
                _wmi_required_string(
                    record.get(
                        "subscription_namespace"
                    ),
                    "binding subscription namespace",
                )
            ),
            filter_reference=_wmi_required_string(
                record.get("filter_reference"),
                "binding filter reference",
            ),
            consumer_reference=_wmi_required_string(
                record.get("consumer_reference"),
                "binding consumer reference",
            ),
            creator_sid=_wmi_optional_string(
                record.get("creator_sid"),
                "binding creator SID",
            ),
            deliver_synchronously=(
                _wmi_required_bool(
                    record.get(
                        "deliver_synchronously"
                    ),
                    "binding DeliverSynchronously",
                )
            ),
            delivery_qos=_wmi_optional_int(
                record.get("delivery_qos"),
                "binding DeliveryQoS",
            ),
            maintain_security_context=(
                _wmi_required_bool(
                    record.get(
                        "maintain_security_context"
                    ),
                    (
                        "binding "
                        "MaintainSecurityContext"
                    ),
                )
            ),
            slow_down_providers=(
                _wmi_required_bool(
                    record.get(
                        "slow_down_providers"
                    ),
                    "binding SlowDownProviders",
                )
            ),
        )
        for record in records
    )


def _parse_system_addresses(
    data: dict,
) -> tuple[str, ...]:
    raw_addresses = data.get(
        "system_addresses",
        [],
    )

    if not isinstance(raw_addresses, (list, tuple)):
        raise ScanFileError(
            "Saved scan system address data is malformed."
        )

    addresses = []

    for address in raw_addresses:
        if not isinstance(address, str) or not address:
            raise ScanFileError(
                "Saved scan system address record is malformed."
            )

        addresses.append(address)

    return tuple(addresses)


def _parse_package_install_locations(
    data: dict,
) -> tuple[PackageInstallLocationSnapshot, ...]:
    raw_packages = data.get(
        "package_install_locations",
        [],
    )

    if not isinstance(raw_packages, (list, tuple)):
        raise ScanFileError(
            "Saved scan package location data is malformed."
        )

    packages = []

    for record in raw_packages:
        if not isinstance(record, dict):
            raise ScanFileError(
                "Saved scan package location record is malformed."
            )

        family_name = record.get(
            "package_family_name"
        )

        if (
            not isinstance(family_name, str)
            or not family_name
        ):
            raise ScanFileError(
                "Saved scan package location record is malformed."
            )

        install_locations = _parse_string_tuple(
            record,
            "install_locations",
        )

        packages.append(
            PackageInstallLocationSnapshot(
                package_family_name=family_name,
                install_locations=install_locations,
            )
        )

    return tuple(packages)


def _parse_collection_errors(
    data: dict,
) -> tuple[CollectionErrorSnapshot, ...]:
    raw_errors = data.get(
        "collection_errors",
        [],
    )

    if not isinstance(raw_errors, (list, tuple)):
        raise ScanFileError(
            "Saved scan collection error data is malformed."
        )

    errors = []

    for record in raw_errors:
        if not isinstance(record, dict):
            raise ScanFileError(
                "Saved scan collection error record is malformed."
            )

        collector = record.get("collector")
        error_type = record.get("error_type")
        message = record.get("message")
        affects_completeness = record.get(
            "affects_completeness",
            True,
        )

        if (
            not isinstance(collector, str)
            or not collector
            or not isinstance(error_type, str)
            or not error_type
            or not isinstance(message, str)
            or not message
            or not isinstance(affects_completeness, bool)
        ):
            raise ScanFileError(
                "Saved scan collection error record is malformed."
            )

        errors.append(
            CollectionErrorSnapshot(
                collector=collector,
                error_type=error_type,
                message=message,
                affects_completeness=affects_completeness,
            )
        )

    return tuple(errors)


def _parse_platform_firmware(
    data: dict,
) -> PlatformFirmwareSnapshot | None:
    """Reconstruct optional firmware evidence from saved scan data."""

    record = data.get("platform_firmware")

    # Older RC1 scans do not contain this section.
    # Missing collection is distinct from unknown BIOS values.
    if record is None:
        return None

    if not isinstance(record, dict):
        raise ScanFileError(
            "Platform firmware evidence must be an object or null."
        )

    def optional_string(field_name: str) -> str | None:
        value = record.get(field_name)

        # Null or blank means the individual observation
        # could not be determined.
        if value is None:
            return None

        # Reject malformed values rather than introducing
        # misleading information into loaded evidence.
        if not isinstance(value, str):
            raise ScanFileError(
                f"Platform firmware field '{field_name}' "
                "must be a string or null."
            )

        return value.strip() or None

    boot_mode = optional_string("boot_mode")

    # Accept only established boot-mode observations.
    # Unsupported or malformed values must not enter
    # the saved forensic evidence as valid states.
    if boot_mode not in (None, "UEFI", "Legacy BIOS"):
        raise ScanFileError(
            "Platform firmware field 'boot_mode' "
            "must be UEFI, Legacy BIOS, or null."
        )

    secure_boot_enabled = record.get(
        "secure_boot_enabled"
    )

    # False means Secure Boot was observed disabled.
    # None means its state could not be determined.
    # Strict boolean checking prevents 0, 1, or strings
    # from being silently accepted as valid evidence.
    if (
        secure_boot_enabled is not None
        and not isinstance(secure_boot_enabled, bool)
    ):
        raise ScanFileError(
            "Platform firmware field 'secure_boot_enabled' "
            "must be boolean or null."
        )

    return PlatformFirmwareSnapshot(
        bios_manufacturer=optional_string(
            "bios_manufacturer"
        ),
        bios_version=optional_string(
            "bios_version"
        ),
        bios_release_date=optional_string(
            "bios_release_date"
        ),
        boot_mode=boot_mode,
        secure_boot_enabled=secure_boot_enabled,
    )


def _parse_tpm(data: dict) -> TpmSnapshot | None:
    """Reconstruct validated TPM observations from saved evidence."""
    record = data.get("tpm")

    # Scans created before TPM collection have no TPM section.
    # Missing evidence must not imply that a TPM is absent.
    if record is None:
        return None

    if not isinstance(record, dict):
        raise ScanFileError(
            "TPM evidence must be an object or null."
        )

    def optional_boolean(field_name: str) -> bool | None:
        value = record.get(field_name)

        if value is None:
            return None

        # Reject integers and strings rather than silently
        # converting them into confirmed TPM states.
        if type(value) is not bool:
            raise ScanFileError(
                f"TPM field '{field_name}' "
                "must be boolean or null."
            )

        return value

    spec_version = record.get("spec_version")

    if spec_version is not None:
        if not isinstance(spec_version, str):
            raise ScanFileError(
                "TPM field 'spec_version' "
                "must be a string or null."
            )

        # Preserve reported revision details.
        # An empty value remains Unknown.
        spec_version = spec_version.strip() or None

    request = record.get("physical_presence_request")

    if request is not None:
        # Python treats bool as a subclass of int.
        # True must never be accepted as request code 1.
        # Zero is valid and distinct from Unknown.
        if type(request) is not int or request < 0:
            raise ScanFileError(
                "TPM field 'physical_presence_request' "
                "must be a nonnegative integer or null."
            )

    return TpmSnapshot(
        present=optional_boolean("present"),
        spec_version=spec_version,
        ready=optional_boolean("ready"),
        restart_pending=optional_boolean(
            "restart_pending"
        ),
        physical_presence_request=request,
    )


def _parse_wake_on_lan_adapters(
    data: dict,
) -> tuple[WakeOnLanAdapterSnapshot, ...] | None:
    """Reconstruct validated adapter wake observations."""
    records = data.get("wake_on_lan_adapters")

    # Older scans have no Wake-on-LAN evidence section.
    # Null means not collected; an empty list means that
    # the saved section contains no adapter records.
    if records is None:
        return None

    if not isinstance(records, list):
        raise ScanFileError(
            "Wake-on-LAN evidence must be an array or null."
        )

    def optional_string(
        record: dict,
        field_name: str,
    ) -> str | None:
        value = record.get(field_name)

        if value is None:
            return None

        if not isinstance(value, str):
            raise ScanFileError(
                f"Wake-on-LAN field '{field_name}' "
                "must be a string or null."
            )

        return value.strip() or None

    def wake_setting(
        record: dict,
        field_name: str,
    ) -> str | None:
        value = optional_string(record, field_name)

        # Saved evidence uses canonical states.
        # Unknown must not become Disabled or Unsupported,
        # and unrecognized values must not be accepted.
        if value not in (
            None,
            "Enabled",
            "Disabled",
            "Unsupported",
        ):
            raise ScanFileError(
                f"Wake-on-LAN field '{field_name}' "
                "must be Enabled, Disabled, "
                "Unsupported, or null."
            )

        return value

    adapters = []

    for record in records:
        if not isinstance(record, dict):
            raise ScanFileError(
                "Wake-on-LAN adapter must be an object."
            )

        alias = optional_string(
            record,
            "interface_alias",
        )

        # Every saved adapter needs an identity so its
        # evidence can be reviewed and compared reliably.
        if alias is None:
            raise ScanFileError(
                "Wake-on-LAN adapter requires "
                "an interface alias."
            )

        # Query failure is distinct from an unknown setting.
        # Missing status is allowed for historical scan files.
        query_status = record.get(
            "power_management_query_status"
        )

        if query_status is not None and (
            not isinstance(query_status, str)
            or query_status not in ("Succeeded", "Failed")
        ):
            raise ScanFileError(
                "Wake-on-LAN power-management query status "
                "must be Succeeded, Failed, or null."
            )

        adapters.append(
            WakeOnLanAdapterSnapshot(
                interface_alias=alias,
                interface_guid=optional_string(
                    record,
                    "interface_guid",
                ),
                wake_on_magic_packet=wake_setting(
                    record,
                    "wake_on_magic_packet",
                ),
                wake_on_pattern=wake_setting(
                    record,
                    "wake_on_pattern",
                ),
                power_management_query_status=query_status,
            )
        )

    return tuple(adapters)


def _parse_virtualization(
    data: dict,
) -> VirtualizationSnapshot | None:
    """Reconstruct validated virtualization evidence."""
    record = data.get("virtualization")

    # Older scans have no virtualization evidence.
    # Missing or null means unavailable, not disabled.
    if record is None:
        return None

    if not isinstance(record, dict):
        raise ScanFileError(
            "Virtualization evidence must be an object or null."
        )

    def optional_bool(field_name: str) -> bool | None:
        value = record.get(field_name)

        if value is None:
            return None

        # A string or integer is not a trustworthy boolean.
        if type(value) is not bool:
            raise ScanFileError(
                f"Virtualization field '{field_name}' "
                "must be a boolean or null."
            )

        return value

    def query_status(field_name: str) -> str | None:
        value = record.get(field_name)

        # Older evidence did not record CIM query outcomes.
        if value is None:
            return None

        if type(value) is not str or value not in (
            "Succeeded",
            "Failed",
        ):
            raise ScanFileError(
                f"Virtualization field '{field_name}' "
                "must be Succeeded, Failed, or null."
            )

        return value

    vbs_status = record.get("vbs_status")

    # bool is a subclass of int in Python, so reject it
    # explicitly. Unknown must never become VBS disabled.
    if vbs_status is not None and (
        type(vbs_status) is not int
        or vbs_status not in (0, 1, 2)
    ):
        raise ScanFileError(
            "Virtualization VBS status must be 0, 1, 2, or null."
        )

    return VirtualizationSnapshot(
        hypervisor_present=optional_bool(
            "hypervisor_present"
        ),
        virtualization_firmware_enabled=optional_bool(
            "virtualization_firmware_enabled"
        ),
        vm_monitor_mode_extensions=optional_bool(
            "vm_monitor_mode_extensions"
        ),
        vbs_status=vbs_status,
        computer_system_query_status=query_status(
            "computer_system_query_status"
        ),
        processor_query_status=query_status(
            "processor_query_status"
        ),
        device_guard_query_status=query_status(
            "device_guard_query_status"
        ),
    )


def scan_from_dict(data: dict) -> ScanSnapshot:
    _validate_scan_format_version(data)

    metadata = _parse_metadata(data)
    platform_firmware = _parse_platform_firmware(data)
    tpm = _parse_tpm(data)
    wake_on_lan_adapters = _parse_wake_on_lan_adapters(data)
    virtualization = _parse_virtualization(data)
    tcp_listeners = _parse_tcp_listeners(data)
    firewall_rules = _parse_firewall_rules(data)
    firewall_profiles = _parse_firewall_profiles(data)
    network_connection_profiles = (
        _parse_network_connection_profiles(data)
    )
    services = _parse_services(data)
    scheduled_tasks = _parse_scheduled_tasks(data)
    run_keys = _parse_run_keys(data)
    startup_entries = _parse_startup_entries(data)
    openssh_capabilities = (
        _parse_openssh_capabilities(data)
    )
    openssh_server_config = (
        _parse_openssh_server_config(data)
    )
    openssh_authorized_key_locations = (
        _parse_openssh_authorized_key_locations(
            data
        )
    )
    rdp_configuration = _parse_rdp_configuration(data)
    winrm_configuration = (
        _parse_winrm_configuration(data)
    )
    powershell_remoting_plugins = (
        _parse_powershell_remoting_plugins(
            data
        )
    )
    local_groups = _parse_local_groups(data)
    wmi_event_filters = _parse_wmi_event_filters(data)
    wmi_event_consumers = _parse_wmi_event_consumers(data)
    wmi_event_bindings = _parse_wmi_event_bindings(data)
    system_addresses = _parse_system_addresses(data)

    package_install_locations = (
        _parse_package_install_locations(data)
    )

    collection_errors = _parse_collection_errors(data)

    return ScanSnapshot(
        metadata=metadata,
        platform_firmware=platform_firmware,
        tpm=tpm,
        wake_on_lan_adapters=wake_on_lan_adapters,
        virtualization=virtualization,
        tcp_listeners=tcp_listeners,
        firewall_rules=firewall_rules,
        firewall_profiles=firewall_profiles,
        network_connection_profiles=network_connection_profiles,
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
        collection_errors=collection_errors,
    )


def save_scan(
    snapshot: ScanSnapshot,
    path: str | Path,
) -> None:
    file_path = Path(path)

    data = scan_to_dict(snapshot)
    data[_ARTIFACT_HASH_FIELD] = (
        _artifact_sha256(data)
    )

    with file_path.open("w", encoding="utf-8") as file:
        json.dump(
            data,
            file,
            indent=2,
        )


def _load_scan_data(
    path: str | Path,
) -> tuple[Path, dict]:
    file_path = Path(path)

    try:
        with file_path.open("r", encoding="utf-8") as file:
            data = json.load(file)
    except json.JSONDecodeError as exc:
        raise ScanFileError(
            "Saved scan file contains invalid JSON."
        ) from exc

    return file_path, data


def load_scan_artifact(
    path: str | Path,
) -> LoadedScanArtifact:
    file_path, data = _load_scan_data(
        path
    )

    stored_sha256 = data.get(
        _ARTIFACT_HASH_FIELD
    )

    computed_sha256 = _artifact_sha256(
        data
    )

    if stored_sha256 is None:
        integrity_status = (
            ScanIntegrityStatus.UNVERIFIED
        )
    elif stored_sha256 == computed_sha256:
        integrity_status = (
            ScanIntegrityStatus.VERIFIED
        )
    else:
        integrity_status = (
            ScanIntegrityStatus.MISMATCH
        )

    return LoadedScanArtifact(
        scan=scan_from_dict(data),
        path=file_path,
        integrity_status=integrity_status,
        stored_sha256=(
            stored_sha256
            if isinstance(stored_sha256, str)
            else None
        ),
        computed_sha256=computed_sha256,
    )


def load_scan(
    path: str | Path,
) -> ScanSnapshot:
    return load_scan_artifact(
        path
    ).scan
