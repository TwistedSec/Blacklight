from blacklight.core.privileged_access_current_state_analysis import (
    analyze_privileged_access_current_state,
)
from blacklight.models.scan import ScanSnapshot
from blacklight.reporting.models import (
    ReportDocument,
    ReportField,
    ReportGroup,
    ReportSection,
    ReportTable,
)


def _yes_no(value: bool) -> str:
    return "Yes" if value else "No"


def _build_scan_identity_section(
    scan: ScanSnapshot,
) -> ReportSection:
    metadata = scan.metadata

    return ReportSection(
        title="Scan Identity",
        fields=(
            ReportField(
                "Machine",
                metadata.hostname,
            ),
            ReportField(
                "Machine ID",
                metadata.machine_id,
            ),
            ReportField(
                "Observed under account",
                metadata.user_account,
            ),
            ReportField(
                "Started",
                metadata.started_at,
            ),
            ReportField(
                "Completed",
                metadata.completed_at,
            ),
            ReportField(
                "Elevated",
                _yes_no(
                    metadata.is_elevated
                ),
            ),
        ),
    )


def _build_system_section(
    scan: ScanSnapshot,
) -> ReportSection:
    metadata = scan.metadata

    fields = [
        ReportField(
            "Windows",
            metadata.windows_name,
        ),
        ReportField(
            "Version",
            metadata.windows_version,
        ),
        ReportField(
            "Build",
            metadata.windows_build,
        ),
        ReportField(
            "Architecture",
            metadata.architecture,
        ),
    ]

    if metadata.windows_product is not None:
        fields.append(
            ReportField(
                "Product",
                metadata.windows_product,
            )
        )

    if metadata.windows_edition is not None:
        fields.append(
            ReportField(
                "Edition",
                metadata.windows_edition,
            )
        )

    if metadata.support_status is not None:
        fields.append(
            ReportField(
                "Support status",
                metadata.support_status,
            )
        )

    return ReportSection(
        title="System",
        fields=tuple(fields),
    )


def _build_collection_section(
    scan: ScanSnapshot,
) -> ReportSection:
    metadata = scan.metadata

    fields = (
        ReportField(
            "Scan complete",
            _yes_no(
                metadata.scan_complete
            ),
        ),
        ReportField(
            "Collection errors",
            str(
                len(
                    scan.collection_errors
                )
            ),
        ),
    )

    if not scan.collection_errors:
        return ReportSection(
            title="Collection Status",
            fields=fields,
        )

    rows = tuple(
        (
            error.collector,
            error.error_type,
            error.message,
            _yes_no(
                error.affects_completeness
            ),
        )
        for error in scan.collection_errors
    )

    return ReportSection(
        title="Collection Status",
        fields=fields,
        tables=(
            ReportTable(
                columns=(
                    "Collector",
                    "Error type",
                    "Message",
                    "Affects completeness",
                ),
                rows=rows,
            ),
        ),
        notes=(
            "Unavailable evidence must not be interpreted as absence.",
        ),
    )


def _display_optional(
    value: str | None,
) -> str:
    if value is None:
        return "Unavailable"

    return value


def _display_collection(
    values: tuple[str, ...],
) -> str:
    if not values:
        return "None observed"

    return ", ".join(values)


def _build_tcp_listeners_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector == "tcp_listeners"
        for error in scan.collection_errors
    )

    if collector_failed:
        return ReportSection(
            title="TCP Listeners",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Listeners observed",
                    "Unavailable",
                ),
            ),
            notes=(
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    rows = tuple(
        (
            listener.local_address,
            str(listener.local_port),
            listener.exposure.value,
            (
                str(listener.process_id)
                if listener.process_id is not None
                else "Unavailable"
            ),
            _display_optional(
                listener.process_name
            ),
            _display_optional(
                listener.process_path
            ),
            _display_optional(
                listener.process_user_sid
            ),
            _display_collection(
                listener.services
            ),
            _display_collection(
                listener.profiles
            ),
            _display_collection(
                listener.interfaces
            ),
        )
        for listener in scan.tcp_listeners
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Local address",
                    "Port",
                    "Exposure",
                    "Process ID",
                    "Process",
                    "Process path",
                    "Process user SID",
                    "Services",
                    "Profiles",
                    "Interfaces",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title="TCP Listeners",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Listeners observed",
                str(len(scan.tcp_listeners)),
            ),
        ),
        tables=tables,
    )


def _build_network_connection_profiles_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector
        == "network_connection_profiles"
        for error in scan.collection_errors
    )

    if collector_failed:
        return ReportSection(
            title="Network Connection Profiles",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Profiles observed",
                    "Unavailable",
                ),
            ),
            notes=(
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    rows = tuple(
        (
            profile.interface_alias,
            str(profile.interface_index),
            profile.network_category,
            _display_optional(
                profile.network_name
            ),
        )
        for profile
        in scan.network_connection_profiles
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Interface",
                    "Interface index",
                    "Network category",
                    "Network name",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title="Network Connection Profiles",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Profiles observed",
                str(
                    len(
                        scan.network_connection_profiles
                    )
                ),
            ),
        ),
        tables=tables,
    )


def _build_firewall_profiles_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector == "firewall_profiles"
        for error in scan.collection_errors
    )

    if collector_failed:
        return ReportSection(
            title="Firewall Profiles",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Profiles observed",
                    "Unavailable",
                ),
            ),
            notes=(
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    rows = tuple(
        (
            profile.profile_name,
            _yes_no(
                profile.enabled
            ),
            _display_optional(
                profile.default_inbound_action
            ),
            _display_optional(
                profile.default_outbound_action
            ),
            (
                _yes_no(profile.notify_on_listen)
                if profile.notify_on_listen is not None
                else "Unavailable"
            ),
            (
                _yes_no(profile.log_allowed)
                if profile.log_allowed is not None
                else "Unavailable"
            ),
            (
                _yes_no(profile.log_blocked)
                if profile.log_blocked is not None
                else "Unavailable"
            ),
            _display_optional(
                profile.log_file_name
            ),
            (
                str(
                    profile.log_max_size_kilobytes
                )
                if profile.log_max_size_kilobytes
                is not None
                else "Unavailable"
            ),
            _display_collection(
                profile.disabled_interface_aliases
            ),
        )
        for profile in scan.firewall_profiles
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Profile",
                    "Enabled",
                    "Default inbound",
                    "Default outbound",
                    "Notify on listen",
                    "Log allowed",
                    "Log blocked",
                    "Log file",
                    "Log max size (KB)",
                    "Disabled interfaces",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title="Firewall Profiles",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Profiles observed",
                str(
                    len(
                        scan.firewall_profiles
                    )
                ),
            ),
        ),
        tables=tables,
    )


def _build_firewall_rules_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector == "firewall_rules"
        for error in scan.collection_errors
    )

    if collector_failed:
        return ReportSection(
            title="Firewall Rules",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Rules observed",
                    "Unavailable",
                ),
            ),
            notes=(
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    rows = tuple(
        (
            rule.rule_name,
            rule.display_name,
            rule.direction,
            rule.action,
            _yes_no(
                rule.enabled
            ),
            _display_collection(
                rule.profiles
            ),
            _display_optional(
                rule.protocol
            ),
            _display_collection(
                rule.local_ports
            ),
            _display_collection(
                rule.remote_ports
            ),
            _display_optional(
                rule.program
            ),
            _display_optional(
                rule.service
            ),
        )
        for rule in scan.firewall_rules
    )

    tables = ()

    if rows:
        detail_rows = tuple(
            (
                rule.rule_name,
                _display_collection(
                    rule.local_addresses
                ),
                _display_collection(
                    rule.remote_addresses
                ),
                _display_optional(
                    rule.package
                ),
                _display_optional(
                    rule.package_family_name
                ),
                _display_collection(
                    rule.interfaces
                ),
                _display_collection(
                    rule.interface_types
                ),
                _display_optional(
                    rule.owner
                ),
                _display_optional(
                    rule.authentication
                ),
                _display_optional(
                    rule.encryption
                ),
                (
                    _yes_no(
                        rule.override_block_rules
                    )
                    if rule.override_block_rules
                    is not None
                    else "Unavailable"
                ),
                _display_optional(
                    rule.local_user
                ),
                _display_optional(
                    rule.remote_user
                ),
                _display_optional(
                    rule.remote_machine
                ),
            )
            for rule in scan.firewall_rules
        )

        tables = (
            ReportTable(
                columns=(
                    "Rule",
                    "Display name",
                    "Direction",
                    "Action",
                    "Enabled",
                    "Profiles",
                    "Protocol",
                    "Local ports",
                    "Remote ports",
                    "Program",
                    "Service",
                ),
                rows=rows,
            ),
            ReportTable(
                columns=(
                    "Rule",
                    "Local addresses",
                    "Remote addresses",
                    "Package",
                    "Package family",
                    "Interfaces",
                    "Interface types",
                    "Owner",
                    "Authentication",
                    "Encryption",
                    "Override block rules",
                    "Local user",
                    "Remote user",
                    "Remote machine",
                ),
                rows=detail_rows,
            ),
        )

    return ReportSection(
        title="Firewall Rules",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Rules observed",
                str(
                    len(
                        scan.firewall_rules
                    )
                ),
            ),
        ),
        tables=tables,
    )


def _build_services_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector == "services"
        for error in scan.collection_errors
    )

    if collector_failed:
        return ReportSection(
            title="Services",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Services observed",
                    "Unavailable",
                ),
            ),
            notes=(
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    rows = tuple(
        (
            service.service_name,
            _display_optional(
                service.display_name
            ),
            _display_optional(
                service.state
            ),
            _display_optional(
                service.start_mode
            ),
            _display_optional(
                service.start_name
            ),
            _display_optional(
                service.service_type
            ),
            (
                str(
                    service.service_type_value
                )
                if service.service_type_value
                is not None
                else "Unavailable"
            ),
            (
                str(
                    service.process_id
                )
                if service.process_id is not None
                else "Unavailable"
            ),
            _display_optional(
                service.path_name
            ),
        )
        for service in scan.services
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Service",
                    "Display name",
                    "State",
                    "Start mode",
                    "Account",
                    "Type",
                    "Type value",
                    "Process ID",
                    "Executable path",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title="Services",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Services observed",
                str(
                    len(
                        scan.services
                    )
                ),
            ),
        ),
        tables=tables,
    )


def _build_scheduled_tasks_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector == "scheduled_tasks"
        for error in scan.collection_errors
    )

    if collector_failed:
        return ReportSection(
            title="Scheduled Tasks",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Tasks observed",
                    "Unavailable",
                ),
            ),
            notes=(
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    task_rows = tuple(
        (
            task.task_path,
            task.task_name,
            _display_optional(
                task.state
            ),
            _display_optional(
                task.author
            ),
            _display_optional(
                task.principal_user
            ),
            _display_optional(
                task.logon_type
            ),
            _display_optional(
                task.run_level
            ),
            (
                _yes_no(task.enabled)
                if task.enabled is not None
                else "Unavailable"
            ),
            (
                _yes_no(task.hidden)
                if task.hidden is not None
                else "Unavailable"
            ),
        )
        for task in scan.scheduled_tasks
    )

    action_rows = tuple(
        (
            (
                f"{task.task_path}{task.task_name}"
                if task.task_path.endswith("\\")
                else (
                    f"{task.task_path}\\"
                    f"{task.task_name}"
                )
            ),
            action.action_type,
            _display_optional(
                action.action_id
            ),
            _display_optional(
                action.execute
            ),
            _display_optional(
                action.arguments
            ),
            _display_optional(
                action.working_directory
            ),
            _display_optional(
                action.class_id
            ),
            _display_optional(
                action.data
            ),
        )
        for task in scan.scheduled_tasks
        for action in task.actions
    )

    trigger_rows = tuple(
        (
            (
                f"{task.task_path}{task.task_name}"
                if task.task_path.endswith("\\")
                else (
                    f"{task.task_path}\\"
                    f"{task.task_name}"
                )
            ),
            trigger.trigger_type,
            (
                _yes_no(trigger.enabled)
                if trigger.enabled is not None
                else "Unavailable"
            ),
            _display_optional(
                trigger.start_boundary
            ),
            _display_optional(
                trigger.end_boundary
            ),
            _display_optional(
                trigger.execution_time_limit
            ),
            _display_optional(
                trigger.trigger_id
            ),
            _display_optional(
                trigger.delay
            ),
            _display_optional(
                trigger.random_delay
            ),
            _display_optional(
                trigger.user_id
            ),
            _display_optional(
                trigger.state_change
            ),
            (
                str(trigger.days_interval)
                if trigger.days_interval is not None
                else "Unavailable"
            ),
            (
                str(trigger.days_of_week)
                if trigger.days_of_week is not None
                else "Unavailable"
            ),
            (
                str(trigger.weeks_interval)
                if trigger.weeks_interval is not None
                else "Unavailable"
            ),
            (
                _display_optional(
                    trigger.repetition.interval
                )
                if trigger.repetition is not None
                else "Unavailable"
            ),
            (
                _display_optional(
                    trigger.repetition.duration
                )
                if trigger.repetition is not None
                else "Unavailable"
            ),
            (
                (
                    _yes_no(
                        trigger.repetition.stop_at_duration_end
                    )
                    if (
                        trigger.repetition.stop_at_duration_end
                        is not None
                    )
                    else "Unavailable"
                )
                if trigger.repetition is not None
                else "Unavailable"
            ),
            _display_optional(
                trigger.subscription
            ),
            _display_collection(
                tuple(
                    (
                        f"{query.name}="
                        f"{query.value}"
                    )
                    for query in trigger.value_queries
                )
            ),
        )
        for task in scan.scheduled_tasks
        for trigger in task.triggers
    )

    tables = []

    if task_rows:
        tables.append(
            ReportTable(
                title="Task Inventory",
                columns=(
                    "Task path",
                    "Task name",
                    "State",
                    "Author",
                    "Principal",
                    "Logon type",
                    "Run level",
                    "Enabled",
                    "Hidden",
                ),
                rows=task_rows,
            )
        )

    if action_rows:
        tables.append(
            ReportTable(
                title="Task Actions",
                columns=(
                    "Task",
                    "Action type",
                    "Action ID",
                    "Execute",
                    "Arguments",
                    "Working directory",
                    "Class ID",
                    "Data",
                ),
                rows=action_rows,
            )
        )

    if trigger_rows:
        tables.append(
            ReportTable(
                title="Task Triggers",
                columns=(
                    "Task",
                    "Trigger type",
                    "Enabled",
                    "Start",
                    "End",
                    "Execution limit",
                    "Trigger ID",
                    "Delay",
                    "Random delay",
                    "User",
                    "State change",
                    "Days interval",
                    "Days of week",
                    "Weeks interval",
                    "Repetition interval",
                    "Repetition duration",
                    "Stop at duration end",
                    "Subscription",
                    "Value queries",
                ),
                rows=trigger_rows,
            )
        )

    return ReportSection(
        title="Scheduled Tasks",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Tasks observed",
                str(
                    len(
                        scan.scheduled_tasks
                    )
                ),
            ),
        ),
        tables=tuple(tables),
    )


def _build_run_keys_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector == "run_keys"
        for error in scan.collection_errors
    )

    if collector_failed:
        return ReportSection(
            title="Run Keys",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Run-key values observed",
                    "Unavailable",
                ),
            ),
            notes=(
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    rows = tuple(
        (
            run_key.scope,
            run_key.key_name,
            run_key.value_name,
            run_key.value_data,
            run_key.value_type,
            run_key.registry_view,
            _display_optional(
                run_key.user_sid
            ),
        )
        for run_key in scan.run_keys
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Scope",
                    "Registry key",
                    "Value name",
                    "Value data",
                    "Value type",
                    "Registry view",
                    "User SID",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title="Run Keys",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Run-key values observed",
                str(
                    len(
                        scan.run_keys
                    )
                ),
            ),
        ),
        tables=tables,
    )


def _build_startup_entries_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector == "startup_entries"
        for error in scan.collection_errors
    )

    if collector_failed:
        return ReportSection(
            title="Startup Entries",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Startup entries observed",
                    "Unavailable",
                ),
            ),
            notes=(
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    rows = tuple(
        (
            entry.scope,
            entry.folder_path,
            entry.entry_name,
            entry.entry_path,
            entry.extension,
            _display_optional(
                entry.user_sid
            ),
            _display_optional(
                entry.shortcut_target
            ),
            _display_optional(
                entry.shortcut_arguments
            ),
            _display_optional(
                entry.shortcut_working_directory
            ),
        )
        for entry in scan.startup_entries
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Scope",
                    "Folder",
                    "Entry name",
                    "Entry path",
                    "Extension",
                    "User SID",
                    "Shortcut target",
                    "Shortcut arguments",
                    "Shortcut working directory",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title="Startup Entries",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Startup entries observed",
                str(
                    len(
                        scan.startup_entries
                    )
                ),
            ),
        ),
        tables=tables,
    )


def _build_openssh_capabilities_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector == "openssh_capabilities"
        for error in scan.collection_errors
    )

    if collector_failed:
        return ReportSection(
            title="OpenSSH Capabilities",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Capabilities observed",
                    "Unavailable",
                ),
            ),
            notes=(
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    rows = tuple(
        (
            capability.component,
            capability.capability_name,
            capability.state,
        )
        for capability in scan.openssh_capabilities
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Component",
                    "Capability",
                    "State",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title="OpenSSH Capabilities",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Capabilities observed",
                str(
                    len(
                        scan.openssh_capabilities
                    )
                ),
            ),
        ),
        tables=tables,
    )


def _build_openssh_server_config_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector == "openssh_server_config"
        for error in scan.collection_errors
    )

    config = scan.openssh_server_config

    # A missing snapshot is not evidence that sshd_config
    # was absent. Only a successfully collected snapshot
    # with present=False can establish observed absence.
    if collector_failed or config is None:
        notes = [
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
        ]

        if (
            config is None
            and not collector_failed
        ):
            notes.append(
                (
                    "No OpenSSH server configuration "
                    "snapshot was recorded."
                )
            )

        return ReportSection(
            title="OpenSSH Server Configuration",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Configuration path",
                    "Unavailable",
                ),
                ReportField(
                    "Configuration file present",
                    "Unavailable",
                ),
                ReportField(
                    "Directives observed",
                    "Unavailable",
                ),
            ),
            notes=tuple(notes),
        )

    rows = tuple(
        (
            directive.keyword,
            directive.arguments,
            _display_optional(
                directive.match_condition
            ),
        )
        for directive in config.directives
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Keyword",
                    "Arguments",
                    "Match condition",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title="OpenSSH Server Configuration",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Configuration path",
                config.config_path,
            ),
            ReportField(
                "Configuration file present",
                _yes_no(config.present),
            ),
            ReportField(
                "Directives observed",
                str(
                    len(
                        config.directives
                    )
                ),
            ),
        ),
        tables=tables,
    )


def _build_openssh_authorized_keys_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector == "openssh_authorized_keys"
        for error in scan.collection_errors
    )

    if collector_failed:
        return ReportSection(
            title="OpenSSH Authorized Keys",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Locations observed",
                    "Unavailable",
                ),
                ReportField(
                    "Locations present",
                    "Unavailable",
                ),
                ReportField(
                    "Fingerprints observed",
                    "Unavailable",
                ),
            ),
            notes=(
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    locations = (
        scan.openssh_authorized_key_locations
    )

    location_rows = tuple(
        (
            location.scope,
            location.path,
            _yes_no(
                location.present
            ),
            _display_optional(
                location.user_sid
            ),
            str(
                len(
                    location.fingerprints
                )
            ),
        )
        for location in locations
    )

    fingerprint_rows = tuple(
        (
            location.scope,
            location.path,
            _display_optional(
                location.user_sid
            ),
            fingerprint.algorithm,
            str(
                fingerprint.bits
            ),
            fingerprint.fingerprint,
        )
        for location in locations
        for fingerprint in location.fingerprints
    )

    tables = []

    if location_rows:
        tables.append(
            ReportTable(
                columns=(
                    "Scope",
                    "Path",
                    "Present",
                    "User SID",
                    "Fingerprints",
                ),
                rows=location_rows,
            )
        )

    if fingerprint_rows:
        tables.append(
            ReportTable(
                columns=(
                    "Scope",
                    "Path",
                    "User SID",
                    "Algorithm",
                    "Bits",
                    "Fingerprint",
                ),
                rows=fingerprint_rows,
            )
        )

    return ReportSection(
        title="OpenSSH Authorized Keys",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Locations observed",
                str(
                    len(
                        locations
                    )
                ),
            ),
            ReportField(
                "Locations present",
                str(
                    sum(
                        1
                        for location in locations
                        if location.present
                    )
                ),
            ),
            ReportField(
                "Fingerprints observed",
                str(
                    sum(
                        len(
                            location.fingerprints
                        )
                        for location in locations
                    )
                ),
            ),
        ),
        tables=tuple(tables),
    )


def _build_rdp_configuration_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector == "rdp_configuration"
        for error in scan.collection_errors
    )

    configuration = scan.rdp_configuration

    # A missing snapshot is not proof that RDP-related
    # registry keys or services were absent.
    if collector_failed or configuration is None:
        notes = [
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
        ]

        if (
            configuration is None
            and not collector_failed
        ):
            notes.append(
                (
                    "No RDP configuration snapshot "
                    "was recorded."
                )
            )

        return ReportSection(
            title="RDP Configuration",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Terminal Server key present",
                    "Unavailable",
                ),
                ReportField(
                    "RDP-Tcp key present",
                    "Unavailable",
                ),
                ReportField(
                    "fDenyTSConnections",
                    "Unavailable",
                ),
                ReportField(
                    "UserAuthentication",
                    "Unavailable",
                ),
                ReportField(
                    "Port number",
                    "Unavailable",
                ),
                ReportField(
                    "TermService present",
                    "Unavailable",
                ),
                ReportField(
                    "TermService state",
                    "Unavailable",
                ),
                ReportField(
                    "TermService start mode",
                    "Unavailable",
                ),
            ),
            notes=tuple(notes),
        )

    return ReportSection(
        title="RDP Configuration",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Terminal Server key present",
                _yes_no(
                    configuration
                    .terminal_server_key_present
                ),
            ),
            ReportField(
                "RDP-Tcp key present",
                _yes_no(
                    configuration.rdp_tcp_key_present
                ),
            ),
            ReportField(
                "fDenyTSConnections",
                (
                    str(
                        configuration
                        .f_deny_ts_connections
                    )
                    if (
                        configuration
                        .f_deny_ts_connections
                        is not None
                    )
                    else "Unavailable"
                ),
            ),
            ReportField(
                "UserAuthentication",
                (
                    str(
                        configuration
                        .user_authentication
                    )
                    if (
                        configuration
                        .user_authentication
                        is not None
                    )
                    else "Unavailable"
                ),
            ),
            ReportField(
                "Port number",
                (
                    str(
                        configuration.port_number
                    )
                    if configuration.port_number
                    is not None
                    else "Unavailable"
                ),
            ),
            ReportField(
                "TermService present",
                _yes_no(
                    configuration.termservice_present
                ),
            ),
            ReportField(
                "TermService state",
                _display_optional(
                    configuration.termservice_state
                ),
            ),
            ReportField(
                "TermService start mode",
                _display_optional(
                    configuration
                    .termservice_start_mode
                ),
            ),
        ),
    )


def _build_winrm_configuration_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector == "winrm_configuration"
        for error in scan.collection_errors
    )

    configuration = scan.winrm_configuration

    # A missing snapshot is not evidence that WinRM
    # services, registry keys, or listeners were absent.
    if collector_failed or configuration is None:
        notes = [
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
        ]

        if (
            configuration is None
            and not collector_failed
        ):
            notes.append(
                (
                    "No WinRM configuration snapshot "
                    "was recorded."
                )
            )

        return ReportSection(
            title="WinRM Configuration",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "WinRM service present",
                    "Unavailable",
                ),
                ReportField(
                    "Service state",
                    "Unavailable",
                ),
                ReportField(
                    "Service start mode",
                    "Unavailable",
                ),
                ReportField(
                    "WSMan registry present",
                    "Unavailable",
                ),
                ReportField(
                    "Service registry present",
                    "Unavailable",
                ),
                ReportField(
                    "Listener registry present",
                    "Unavailable",
                ),
                ReportField(
                    "Policy registry present",
                    "Unavailable",
                ),
                ReportField(
                    "Allow remote requests",
                    "Unavailable",
                ),
                ReportField(
                    "Listeners observed",
                    "Unavailable",
                ),
            ),
            notes=tuple(notes),
        )

    listener_rows = tuple(
        (
            listener.registry_name,
            _display_optional(
                listener.address
            ),
            _display_optional(
                listener.transport
            ),
            (
                str(listener.port)
                if listener.port is not None
                else "Unavailable"
            ),
            _display_optional(
                listener.uri_prefix
            ),
            _display_optional(
                listener.certificate_thumbprint
            ),
        )
        for listener in configuration.listeners
    )

    tables = ()

    if listener_rows:
        tables = (
            ReportTable(
                columns=(
                    "Registry name",
                    "Address",
                    "Transport",
                    "Port",
                    "URI prefix",
                    "Certificate thumbprint",
                ),
                rows=listener_rows,
            ),
        )

    return ReportSection(
        title="WinRM Configuration",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "WinRM service present",
                _yes_no(
                    configuration.service_present
                ),
            ),
            ReportField(
                "Service state",
                _display_optional(
                    configuration.service_state
                ),
            ),
            ReportField(
                "Service start mode",
                _display_optional(
                    configuration.service_start_mode
                ),
            ),
            ReportField(
                "WSMan registry present",
                _yes_no(
                    configuration.wsman_registry_present
                ),
            ),
            ReportField(
                "Service registry present",
                _yes_no(
                    configuration.service_registry_present
                ),
            ),
            ReportField(
                "Listener registry present",
                _yes_no(
                    configuration.listener_registry_present
                ),
            ),
            ReportField(
                "Policy registry present",
                _yes_no(
                    configuration.policy_registry_present
                ),
            ),
            ReportField(
                "Allow remote requests",
                (
                    str(
                        configuration.allow_remote_requests
                    )
                    if (
                        configuration.allow_remote_requests
                        is not None
                    )
                    else "Unavailable"
                ),
            ),
            ReportField(
                "Listeners observed",
                str(
                    len(
                        configuration.listeners
                    )
                ),
            ),
        ),
        tables=tables,
    )


def _build_powershell_remoting_plugins_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector
        == "powershell_remoting_plugins"
        for error in scan.collection_errors
    )

    plugins = scan.powershell_remoting_plugins

    if collector_failed or plugins is None:
        notes = [
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
        ]

        if (
            plugins is None
            and not collector_failed
        ):
            notes.append(
                (
                    "No PowerShell remoting plug-in "
                    "snapshot was recorded."
                )
            )

        return ReportSection(
            title="PowerShell Remoting Plugins",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Plugins observed",
                    "Unavailable",
                ),
            ),
            notes=tuple(notes),
        )

    rows = tuple(
        (
            plugin.registry_name,
            _yes_no(
                plugin.config_xml_present
            ),
            _display_optional(
                plugin.plugin_name
            ),
            (
                _yes_no(plugin.enabled)
                if plugin.enabled is not None
                else "Unavailable"
            ),
            _display_optional(
                plugin.filename
            ),
            _display_optional(
                plugin.ps_version
            ),
            _display_optional(
                plugin.architecture
            ),
            _display_collection(
                plugin.resource_uris
            ),
            _display_collection(
                plugin.security_sddl
            ),
        )
        for plugin in plugins
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Registry name",
                    "Config XML present",
                    "Plugin name",
                    "Enabled",
                    "Filename",
                    "PowerShell version",
                    "Architecture",
                    "Resource URIs",
                    "Security SDDL",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title="PowerShell Remoting Plugins",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Plugins observed",
                str(
                    len(
                        plugins
                    )
                ),
            ),
        ),
        tables=tables,
    )


def _build_wmi_event_filters_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector == "wmi_subscriptions"
        for error in scan.collection_errors
    )

    if collector_failed:
        return ReportSection(
            title="WMI Event Filters",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Filters observed",
                    "Unavailable",
                ),
            ),
            notes=(
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    rows = tuple(
        (
            event_filter.subscription_namespace,
            event_filter.name,
            event_filter.event_namespace,
            event_filter.query_language,
            event_filter.query,
            _display_optional(
                event_filter.event_access
            ),
            _display_optional(
                event_filter.creator_sid
            ),
        )
        for event_filter in scan.wmi_event_filters
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Subscription namespace",
                    "Name",
                    "Event namespace",
                    "Query language",
                    "Query",
                    "Event access",
                    "Creator SID",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title="WMI Event Filters",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Filters observed",
                str(
                    len(
                        scan.wmi_event_filters
                    )
                ),
            ),
        ),
        tables=tables,
    )


def _build_wmi_event_consumers_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector == "wmi_subscriptions"
        for error in scan.collection_errors
    )

    if collector_failed:
        return ReportSection(
            title="WMI Event Consumers",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Consumers observed",
                    "Unavailable",
                ),
            ),
            notes=(
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    rows = tuple(
        (
            consumer.subscription_namespace,
            consumer.consumer_class,
            consumer.name,
            _display_optional(
                consumer.creator_sid
            ),
            _display_collection(
                tuple(
                    (
                        f"{property_snapshot.name}="
                        f"{property_snapshot.value} "
                        f"({property_snapshot.value_type})"
                    )
                    for property_snapshot
                    in consumer.properties
                )
            ),
        )
        for consumer in scan.wmi_event_consumers
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Subscription namespace",
                    "Consumer class",
                    "Name",
                    "Creator SID",
                    "Properties",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title="WMI Event Consumers",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Consumers observed",
                str(
                    len(
                        scan.wmi_event_consumers
                    )
                ),
            ),
        ),
        tables=tables,
    )


def _build_wmi_event_bindings_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector == "wmi_subscriptions"
        for error in scan.collection_errors
    )

    if collector_failed:
        return ReportSection(
            title="WMI Event Bindings",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Bindings observed",
                    "Unavailable",
                ),
            ),
            notes=(
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    rows = tuple(
        (
            binding.subscription_namespace,
            binding.filter_reference,
            binding.consumer_reference,
            _display_optional(
                binding.creator_sid
            ),
            _yes_no(
                binding.deliver_synchronously
            ),
            (
                str(binding.delivery_qos)
                if binding.delivery_qos is not None
                else "Unavailable"
            ),
            _yes_no(
                binding.maintain_security_context
            ),
            _yes_no(
                binding.slow_down_providers
            ),
        )
        for binding in scan.wmi_event_bindings
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Subscription namespace",
                    "Filter reference",
                    "Consumer reference",
                    "Creator SID",
                    "Deliver synchronously",
                    "Delivery QoS",
                    "Maintain security context",
                    "Slow down providers",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title="WMI Event Bindings",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Bindings observed",
                str(
                    len(
                        scan.wmi_event_bindings
                    )
                ),
            ),
        ),
        tables=tables,
    )


def _build_system_addresses_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector == "system_addresses"
        for error in scan.collection_errors
    )

    if collector_failed:
        return ReportSection(
            title="System Addresses",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Addresses observed",
                    "Unavailable",
                ),
            ),
            notes=(
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    rows = tuple(
        (
            address,
        )
        for address in scan.system_addresses
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Address",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title="System Addresses",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Addresses observed",
                str(
                    len(
                        scan.system_addresses
                    )
                ),
            ),
        ),
        tables=tables,
    )


def _build_package_install_locations_section(
    scan: ScanSnapshot,
) -> ReportSection:
    collector_failed = any(
        error.collector
        == "package_install_locations"
        for error in scan.collection_errors
    )

    if collector_failed:
        return ReportSection(
            title="Package Install Locations",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Package families observed",
                    "Unavailable",
                ),
                ReportField(
                    "Install locations observed",
                    "Unavailable",
                ),
            ),
            notes=(
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    packages = scan.package_install_locations

    rows = tuple(
        (
            package.package_family_name,
            _display_collection(
                package.install_locations
            ),
        )
        for package in packages
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Package family",
                    "Install locations",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title="Package Install Locations",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Package families observed",
                str(
                    len(
                        packages
                    )
                ),
            ),
            ReportField(
                "Install locations observed",
                str(
                    sum(
                        len(
                            package.install_locations
                        )
                        for package in packages
                    )
                ),
            ),
        ),
        tables=tables,
    )


def _build_privileged_access_section(
    scan: ScanSnapshot,
) -> ReportSection:
    analysis = (
        analyze_privileged_access_current_state(
            scan
        )
    )

    direct_only_note = (
        "Only direct local group membership is "
        "shown. Nested domain membership is not "
        "expanded."
    )

    if analysis.groups is None:
        return ReportSection(
            title="Privileged Access",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Privileged groups observed",
                    "Unavailable",
                ),
                ReportField(
                    "Direct memberships",
                    "Unavailable",
                ),
                ReportField(
                    "Membership queries unavailable",
                    "Unavailable",
                ),
            ),
            notes=(
                direct_only_note,
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    direct_memberships = (
        analysis.direct_memberships
        if analysis.direct_memberships
        is not None
        else ()
    )

    unavailable = (
        analysis.membership_unavailable
        if analysis.membership_unavailable
        is not None
        else ()
    )

    tables = []

    if direct_memberships:
        tables.append(
            ReportTable(
                columns=(
                    "Group",
                    "Group SID",
                    "Principal",
                    "Principal SID",
                    "Object class",
                    "Principal source",
                ),
                rows=tuple(
                    (
                        membership.group_name,
                        membership.group_sid,
                        membership.member.member_name,
                        membership.member.member_sid,
                        membership.member.object_class,
                        _display_optional(
                            membership
                            .member
                            .principal_source
                        ),
                    )
                    for membership
                    in direct_memberships
                ),
            )
        )

    if unavailable:
        tables.append(
            ReportTable(
                columns=(
                    "Group",
                    "Group SID",
                    "Membership evidence",
                    "Collection error",
                ),
                rows=tuple(
                    (
                        group.group_name,
                        group.group_sid,
                        "Unavailable",
                        _display_optional(
                            group.member_error
                        ),
                    )
                    for group in unavailable
                ),
            )
        )

    notes = [direct_only_note]

    if unavailable:
        notes.append(
            "Unavailable evidence must not "
            "be interpreted as absence."
        )

    return ReportSection(
        title="Privileged Access",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Privileged groups observed",
                str(len(analysis.groups)),
            ),
            ReportField(
                "Direct memberships",
                str(len(direct_memberships)),
            ),
            ReportField(
                "Membership queries unavailable",
                str(len(unavailable)),
            ),
        ),
        tables=tuple(tables),
        notes=tuple(notes),
    )


def _optional_text(value: object) -> str:
    """Display unavailable evidence without inventing a value."""
    return "Unknown" if value is None else str(value)


def _optional_yes_no(value: bool | None) -> str:
    if value is None:
        return "Unknown"
    return "Yes" if value else "No"


def _optional_enabled(value: bool | None) -> str:
    if value is None:
        return "Unknown"
    return "Enabled" if value else "Disabled"


def _query_status_text(value: str | None) -> str:
    if value is None:
        return "Unrecorded"
    return "Query Failed" if value == "Failed" else value


def _missing_platform_collection_status(
    scan: ScanSnapshot,
    collector: str,
) -> str:
    """Distinguish unavailable collection from legacy evidence."""

    # A recorded collector failure means Blacklight attempted
    # collection but could not obtain usable evidence.
    # Without a recorded error, an absent snapshot is simply
    # Not Collected; never interpret either as Disabled.
    if any(
        error.collector == collector
        for error in scan.collection_errors
    ):
        return "Collection Failed"

    return "Not Collected"


def _build_platform_firmware_section(
    scan: ScanSnapshot,
) -> ReportSection:
    firmware = scan.platform_firmware

    if firmware is None:
        return ReportSection(
            title="BIOS / UEFI & Secure Boot",
            fields=(
                ReportField(
                    "Collection",
                    _missing_platform_collection_status(
                        scan, "platform_firmware"
                    ),
                ),
            ),
        )

    return ReportSection(
        title="BIOS / UEFI & Secure Boot",
        fields=(
            ReportField(
                "BIOS manufacturer",
                _optional_text(firmware.bios_manufacturer),
            ),
            ReportField(
                "BIOS version",
                _optional_text(firmware.bios_version),
            ),
            ReportField(
                "BIOS release date",
                _optional_text(firmware.bios_release_date),
            ),
            ReportField(
                "Boot mode",
                _optional_text(firmware.boot_mode),
            ),
            ReportField(
                "Secure Boot",
                _optional_enabled(firmware.secure_boot_enabled),
            ),
        ),
    )


def _build_tpm_section(
    scan: ScanSnapshot,
) -> ReportSection:
    tpm = scan.tpm

    if tpm is None:
        return ReportSection(
            title="Trusted Platform Module (TPM)",
            fields=(
                ReportField(
                    "Collection",
                    _missing_platform_collection_status(
                        scan, "tpm"
                    ),
                ),
            ),
        )

    return ReportSection(
        title="Trusted Platform Module (TPM)",
        fields=(
            ReportField("Present", _optional_yes_no(tpm.present)),
            ReportField("Specification", _optional_text(tpm.spec_version)),
            ReportField("Ready", _optional_yes_no(tpm.ready)),
            ReportField(
                "Restart pending",
                _optional_yes_no(tpm.restart_pending),
            ),
            ReportField(
                "Physical presence request",
                _optional_text(tpm.physical_presence_request),
            ),
        ),
    )


def _build_virtualization_section(
    scan: ScanSnapshot,
) -> ReportSection:
    evidence = scan.virtualization

    if evidence is None:
        return ReportSection(
            title="Virtualization & VBS",
            fields=(
                ReportField(
                    "Collection",
                    _missing_platform_collection_status(
                        scan, "virtualization"
                    ),
                ),
            ),
        )

    vbs_states = {
        0: "Not enabled",
        1: "Enabled, not running",
        2: "Enabled and running",
    }

    return ReportSection(
        title="Virtualization & VBS",
        fields=(
            ReportField(
                "Hypervisor detected",
                _optional_yes_no(evidence.hypervisor_present),
            ),
            ReportField(
                "Virtualization enabled in firmware",
                _optional_yes_no(
                    evidence.virtualization_firmware_enabled
                ),
            ),
            ReportField(
                "VM monitor mode extensions",
                _optional_yes_no(
                    evidence.vm_monitor_mode_extensions
                ),
            ),
            ReportField(
                "VBS status",
                vbs_states.get(evidence.vbs_status, "Unknown"),
            ),
            ReportField(
                "ComputerSystem query",
                _query_status_text(
                    evidence.computer_system_query_status
                ),
            ),
            ReportField(
                "Processor query",
                _query_status_text(
                    evidence.processor_query_status
                ),
            ),
            ReportField(
                "Device Guard query",
                _query_status_text(
                    evidence.device_guard_query_status
                ),
            ),
        ),
        notes=(
            (
                "A detected hypervisor does not necessarily mean "
                "Windows is running inside a virtual machine."
            ),
        ),
    )


def _build_wake_on_lan_section(
    scan: ScanSnapshot,
) -> ReportSection:
    adapters = scan.wake_on_lan_adapters

    if adapters is None:
        return ReportSection(
            title="Wake-on-LAN",
            fields=(
                ReportField(
                    "Collection",
                    _missing_platform_collection_status(
                        scan, "wake_on_lan"
                    ),
                ),
            ),
        )

    rows = tuple(
        (
            adapter.interface_alias,
            _optional_text(adapter.interface_guid),
            _optional_text(adapter.wake_on_magic_packet),
            _optional_text(adapter.wake_on_pattern),
            _query_status_text(
                adapter.power_management_query_status
            ),
        )
        for adapter in adapters
    )

    return ReportSection(
        title="Wake-on-LAN",
        fields=(
            ReportField("Adapters reported", str(len(adapters))),
        ),
        tables=(
            ReportTable(
                columns=(
                    "Adapter",
                    "Interface GUID",
                    "Magic Packet",
                    "Wake Pattern",
                    "Query Status",
                ),
                rows=rows,
            ),
        ),
        notes=(
            (
                "Wake settings do not guarantee successful "
                "remote wake-up; firmware and power state also matter."
            ),
        ),
    )


def build_current_state_report(
    scan: ScanSnapshot,
) -> ReportDocument:
    return ReportDocument(
        title=(
            "Blacklight Windows "
            "Post-Compromise Configuration Audit"
        ),
        sections=(
            _build_scan_identity_section(
                scan
            ),
            _build_system_section(
                scan
            ),
            _build_collection_section(
                scan
            ),
            _build_platform_firmware_section(scan),
            _build_tpm_section(scan),
            _build_virtualization_section(scan),
            _build_wake_on_lan_section(scan),
            _build_tcp_listeners_section(
                scan
            ),
            _build_network_connection_profiles_section(
                scan
            ),
            _build_firewall_profiles_section(
                scan
            ),
            _build_firewall_rules_section(
                scan
            ),
            _build_services_section(
                scan
            ),
            _build_scheduled_tasks_section(
                scan
            ),
            _build_run_keys_section(
                scan
            ),
            _build_startup_entries_section(
                scan
            ),
            _build_openssh_capabilities_section(
                scan
            ),
            _build_openssh_server_config_section(
                scan
            ),
            _build_openssh_authorized_keys_section(
                scan
            ),
            _build_rdp_configuration_section(
                scan
            ),
            _build_winrm_configuration_section(
                scan
            ),
            _build_powershell_remoting_plugins_section(
                scan
            ),
            _build_wmi_event_filters_section(
                scan
            ),
            _build_wmi_event_consumers_section(
                scan
            ),
            _build_wmi_event_bindings_section(
                scan
            ),
            _build_system_addresses_section(
                scan
            ),
            _build_package_install_locations_section(
                scan
            ),
            _build_privileged_access_section(
                scan
            ),
        ),
        groups=(
            ReportGroup(
                title="Overview",
                section_titles=(
                    "Scan Identity",
                    "System",
                    "Collection Status",
                ),
            ),
            ReportGroup(
                title="Platform Security & Firmware",
                section_titles=(
                    "BIOS / UEFI & Secure Boot",
                    "Trusted Platform Module (TPM)",
                    "Virtualization & VBS",
                    "Wake-on-LAN",
                ),
            ),
            ReportGroup(
                title="Network & Firewall",
                section_titles=(
                    "TCP Listeners",
                    "Network Connection Profiles",
                    "Firewall Profiles",
                    "Firewall Rules",
                    "System Addresses",
                ),
            ),
            ReportGroup(
                title="Services & Persistence",
                section_titles=(
                    "Services",
                    "Scheduled Tasks",
                    "Run Keys",
                    "Startup Entries",
                    "WMI Event Filters",
                    "WMI Event Consumers",
                    "WMI Event Bindings",
                ),
            ),
            ReportGroup(
                title="Remote Access",
                section_titles=(
                    "OpenSSH Capabilities",
                    "OpenSSH Server Configuration",
                    "OpenSSH Authorized Keys",
                    "RDP Configuration",
                    "WinRM Configuration",
                    "PowerShell Remoting Plugins",
                ),
            ),
            ReportGroup(
                title="Access & Security",
                section_titles=(
                    "Privileged Access",
                ),
            ),
            ReportGroup(
                title="Applications",
                section_titles=(
                    "Package Install Locations",
                ),
            ),
        ),
    )
