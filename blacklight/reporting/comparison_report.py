from blacklight.core.platform_firmware_compare import (
    compare_platform_firmware,
)
from blacklight.core.tpm_compare import (
    compare_tpm,
)
from blacklight.core.virtualization_compare import (
    compare_virtualization,
)
from blacklight.core.wake_on_lan_compare import (
    DuplicateWakeOnLanGuidError,
    compare_wake_on_lan_adapter_sets,
)
from blacklight.core.openssh_scan_analysis import (
    analyze_openssh_scan_change,
    get_openssh_scan_changes,
)
from blacklight.core.privileged_access_scan_analysis import (
    analyze_privileged_access_change,
)
from blacklight.core.rdp_scan_analysis import (
    analyze_rdp_scan_change,
)
from blacklight.core.winrm_scan_analysis import (
    analyze_winrm_scan_change,
    get_winrm_scan_changes,
)
from blacklight.core.review_context import (
    validate_comparison_review,
)
from blacklight.models.local_group import (
    LocalGroupMemberSnapshot,
    LocalGroupSnapshot,
)
from blacklight.models.review import ComparisonReview
from blacklight.reporting.change_labels import (
    format_change_reference,
)
from blacklight.core.firewall_compare import (
    compare_firewall_profile_sets,
    compare_firewall_rule_sets,
    get_firewall_changes,
    get_firewall_profile_changes,
)
from blacklight.core.listener_scan_analysis import (
    analyze_listener_scan_change,
    get_listener_meaningful_changes,
)
from blacklight.core.network_connection_profile_compare import (
    compare_network_connection_profile_sets,
    get_network_connection_profile_changes,
)

from blacklight.core.wmi_subscription_scan_analysis import (
    analyze_wmi_subscription_scan_change,
    get_wmi_subscription_scan_changes,
)

from blacklight.core.scheduled_task_scan_analysis import (
    analyze_scheduled_task_scan_change,
    get_scheduled_task_configuration_changes,
    get_scheduled_task_meaningful_changes,
    get_scheduled_task_runtime_changes,
)

from blacklight.core.service_scan_analysis import (
    analyze_service_scan_change,
    get_service_configuration_changes,
    get_service_meaningful_changes,
    get_service_runtime_changes,
)

from blacklight.core.startup_entry_scan_analysis import (
    analyze_startup_entry_scan_change,
    get_startup_entry_scan_changes,
)

from blacklight.core.run_key_scan_analysis import (
    analyze_run_key_scan_change,
    get_run_key_scan_changes,
)

from blacklight.models.scan import ScanSnapshot
from blacklight.reporting.models import (
    ReportDocument,
    ReportField,
    ReportGroup,
    ReportSection,
    ReportTable,
)


def _optional_text(
    value: str | None,
) -> str:
    if value is None:
        return "Unavailable"

    return value


def _changed_fields(
    fields: tuple[str, ...],
) -> str:
    if not fields:
        return "?"

    return ", ".join(fields)


def _group_name(
    group: LocalGroupSnapshot | None,
) -> str:
    if group is None:
        return "Not present"

    return group.group_name


def _member_value(
    member: LocalGroupMemberSnapshot | None,
    field_name: str,
) -> str:
    if member is None:
        return "Not present"

    value = getattr(
        member,
        field_name,
    )

    if value is None:
        return "Unavailable"

    return str(value)


def _membership_state(
    group: LocalGroupSnapshot,
) -> str:
    if group.members_available:
        return "Available"

    return "Unavailable"


def _error_text(
    group: LocalGroupSnapshot,
) -> str:
    if group.member_error is None:
        return "?"

    return group.member_error


def _build_comparison_identity_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    return ReportSection(
        title="Comparison Identity",
        fields=(
            ReportField(
                "Machine",
                current.metadata.hostname,
            ),
            ReportField(
                "Machine ID",
                current.metadata.machine_id,
            ),
            ReportField(
                "Baseline scan ID",
                baseline.metadata.scan_id,
            ),
            ReportField(
                "Baseline observed under account",
                baseline.metadata.user_account,
            ),
            ReportField(
                "Baseline started",
                baseline.metadata.started_at,
            ),
            ReportField(
                "Baseline completed",
                baseline.metadata.completed_at,
            ),
            ReportField(
                "Current scan ID",
                current.metadata.scan_id,
            ),
            ReportField(
                "Current observed under account",
                current.metadata.user_account,
            ),
            ReportField(
                "Current started",
                current.metadata.started_at,
            ),
            ReportField(
                "Current completed",
                current.metadata.completed_at,
            ),
        ),
    )


def _build_privileged_access_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    analysis = analyze_privileged_access_change(
        baseline,
        current,
    )

    direct_only_note = (
        "Only direct local group membership is "
        "compared. Nested domain membership is "
        "not expanded."
    )

    change_only_note = (
        "Only changed Privileged Access evidence "
        "is shown."
    )

    if analysis.group_comparisons is None:
        return ReportSection(
            title="Privileged Access Changes",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Group changes",
                    "Unavailable",
                ),
                ReportField(
                    "Direct membership changes",
                    "Unavailable",
                ),
                ReportField(
                    "Membership queries unavailable",
                    "Unavailable",
                ),
            ),
            notes=(
                direct_only_note,
                change_only_note,
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
            ),
        )

    changes = (
        analysis.changes
        if analysis.changes is not None
        else ()
    )

    membership_changes = (
        analysis.membership_changes
        if analysis.membership_changes is not None
        else ()
    )

    unavailable = (
        analysis.membership_unavailable
        if analysis.membership_unavailable
        is not None
        else ()
    )

    tables = []

    if changes:
        tables.append(
            ReportTable(
                columns=(
                    "Status",
                    "Group SID",
                    "Before group",
                    "After group",
                    "Changed fields",
                ),
                rows=tuple(
                    (
                        change.status.value,
                        change.group_sid,
                        _group_name(
                            change.baseline
                        ),
                        _group_name(
                            change.current
                        ),
                        _changed_fields(
                            change.changed_fields
                        ),
                    )
                    for change in changes
                ),
            )
        )

    if membership_changes:
        tables.append(
            ReportTable(
                columns=(
                    "Status",
                    "Group",
                    "Group SID",
                    "Principal SID",
                    "Before principal",
                    "After principal",
                    "Before class",
                    "After class",
                    "Before source",
                    "After source",
                    "Changed fields",
                ),
                rows=tuple(
                    (
                        change.status.value,
                        change.group_name,
                        change.group_sid,
                        change.member_sid,
                        _member_value(
                            change.baseline,
                            "member_name",
                        ),
                        _member_value(
                            change.current,
                            "member_name",
                        ),
                        _member_value(
                            change.baseline,
                            "object_class",
                        ),
                        _member_value(
                            change.current,
                            "object_class",
                        ),
                        _member_value(
                            change.baseline,
                            "principal_source",
                        ),
                        _member_value(
                            change.current,
                            "principal_source",
                        ),
                        _changed_fields(
                            change.changed_fields
                        ),
                    )
                    for change
                    in membership_changes
                ),
            )
        )

    if unavailable:
        tables.append(
            ReportTable(
                columns=(
                    "Group",
                    "Group SID",
                    "Baseline membership",
                    "Current membership",
                    "Baseline error",
                    "Current error",
                ),
                rows=tuple(
                    (
                        comparison.group_name,
                        comparison.group_sid,
                        _membership_state(
                            comparison.baseline
                        ),
                        _membership_state(
                            comparison.current
                        ),
                        _error_text(
                            comparison.baseline
                        ),
                        _error_text(
                            comparison.current
                        ),
                    )
                    for comparison
                    in unavailable
                    if (
                        comparison.baseline
                        is not None
                        and comparison.current
                        is not None
                    )
                ),
            )
        )

    notes = [
        direct_only_note,
        change_only_note,
    ]

    if unavailable:
        notes.append(
            "Unavailable membership evidence was "
            "not interpreted as a removal."
        )
        notes.append(
            "Unavailable evidence must not be "
            "interpreted as absence."
        )

    return ReportSection(
        title="Privileged Access Changes",
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Group changes",
                str(len(changes)),
            ),
            ReportField(
                "Direct membership changes",
                str(
                    len(
                        membership_changes
                    )
                ),
            ),
            ReportField(
                "Membership queries unavailable",
                str(len(unavailable)),
            ),
        ),
        tables=tuple(tables),
        notes=tuple(notes),
    )


_OPENSSH_CAPABILITY_LABELS = {
    "component": "Component",
    "state": "State",
}


_OPENSSH_CONFIG_LABELS = {
    "config_path": "Configuration path",
    "present": "Configuration file present",
    "directives": "Configuration directives",
}


_OPENSSH_KEY_LABELS = {
    "present": "Authorized-key file present",
    "fingerprints": "Key fingerprints",
}


def _openssh_directives_value(value) -> str:
    if not value:
        return "[]"

    formatted = []

    for directive in value:
        item = (
            f"{directive.keyword} "
            f"{directive.arguments}"
        ).strip()

        if directive.match_condition is not None:
            item = (
                f"{item} "
                f"[Match {directive.match_condition}]"
            )

        formatted.append(item)

    return "; ".join(formatted)


def _openssh_fingerprints_value(value) -> str:
    if not value:
        return "[]"

    return "; ".join(
        (
            f"{item.algorithm} "
            f"{item.bits} "
            f"{item.fingerprint}"
        )
        for item in value
    )


def _openssh_value(value) -> str:
    if value is None:
        return "Unavailable"

    if isinstance(value, tuple):
        if not value:
            return "[]"

        first = value[0]

        if (
            hasattr(first, "keyword")
            and hasattr(first, "arguments")
        ):
            return _openssh_directives_value(
                value
            )

        if (
            hasattr(first, "algorithm")
            and hasattr(first, "fingerprint")
        ):
            return _openssh_fingerprints_value(
                value
            )

        return "; ".join(
            str(item)
            for item in value
        )

    return str(value)


def _openssh_capability_rows(
    comparison,
) -> tuple[tuple[str, ...], ...]:
    if comparison.baseline is None:
        snapshot = comparison.current

        return tuple(
            (
                comparison.status.value,
                comparison.capability_name,
                label,
                "Not present",
                _openssh_value(
                    getattr(
                        snapshot,
                        field_name,
                    )
                ),
            )
            for field_name, label
            in _OPENSSH_CAPABILITY_LABELS.items()
        )

    if comparison.current is None:
        snapshot = comparison.baseline

        return tuple(
            (
                comparison.status.value,
                comparison.capability_name,
                label,
                _openssh_value(
                    getattr(
                        snapshot,
                        field_name,
                    )
                ),
                "Not present",
            )
            for field_name, label
            in _OPENSSH_CAPABILITY_LABELS.items()
        )

    return tuple(
        (
            comparison.status.value,
            comparison.capability_name,
            _OPENSSH_CAPABILITY_LABELS.get(
                field_name,
                field_name,
            ),
            _openssh_value(
                getattr(
                    comparison.baseline,
                    field_name,
                )
            ),
            _openssh_value(
                getattr(
                    comparison.current,
                    field_name,
                )
            ),
        )
        for field_name
        in comparison.changed_fields
    )


def _openssh_key_rows(
    comparison,
) -> tuple[tuple[str, ...], ...]:
    user_sid = (
        comparison.user_sid
        if comparison.user_sid is not None
        else "?"
    )

    if comparison.baseline is None:
        snapshot = comparison.current

        return tuple(
            (
                comparison.status.value,
                comparison.scope,
                user_sid,
                comparison.path,
                label,
                "Not present",
                _openssh_value(
                    getattr(
                        snapshot,
                        field_name,
                    )
                ),
            )
            for field_name, label
            in _OPENSSH_KEY_LABELS.items()
        )

    if comparison.current is None:
        snapshot = comparison.baseline

        return tuple(
            (
                comparison.status.value,
                comparison.scope,
                user_sid,
                comparison.path,
                label,
                _openssh_value(
                    getattr(
                        snapshot,
                        field_name,
                    )
                ),
                "Not present",
            )
            for field_name, label
            in _OPENSSH_KEY_LABELS.items()
        )

    return tuple(
        (
            comparison.status.value,
            comparison.scope,
            user_sid,
            comparison.path,
            _OPENSSH_KEY_LABELS.get(
                field_name,
                field_name,
            ),
            _openssh_value(
                getattr(
                    comparison.baseline,
                    field_name,
                )
            ),
            _openssh_value(
                getattr(
                    comparison.current,
                    field_name,
                )
            ),
        )
        for field_name
        in comparison.changed_fields
    )


def _build_openssh_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    analysis = analyze_openssh_scan_change(
        baseline,
        current,
    )

    changes = get_openssh_scan_changes(
        analysis
    )

    capabilities_available = (
        analysis.capabilities is not None
    )

    config_available = (
        analysis.server_config is not None
    )

    keys_available = (
        analysis.authorized_key_locations
        is not None
    )

    capability_change_count = (
        str(len(changes.capabilities))
        if changes.capabilities is not None
        else "Unavailable"
    )

    if not config_available:
        config_changed = "Unavailable"
    elif changes.server_config is None:
        config_changed = "No"
    else:
        config_changed = "Yes"

    key_change_count = (
        str(
            len(
                changes
                .authorized_key_locations
            )
        )
        if (
            changes.authorized_key_locations
            is not None
        )
        else "Unavailable"
    )

    fields = (
        ReportField(
            "OpenSSH capability evidence",
            (
                "Yes"
                if capabilities_available
                else "No"
            ),
        ),
        ReportField(
            "OpenSSH capability changes",
            capability_change_count,
        ),
        ReportField(
            "sshd_config evidence",
            (
                "Yes"
                if config_available
                else "No"
            ),
        ),
        ReportField(
            "sshd_config changed",
            config_changed,
        ),
        ReportField(
            "Authorized-key evidence",
            (
                "Yes"
                if keys_available
                else "No"
            ),
        ),
        ReportField(
            "Authorized-key location changes",
            key_change_count,
        ),
    )

    tables = []

    if changes.capabilities:
        rows = tuple(
            row
            for comparison
            in changes.capabilities
            for row in _openssh_capability_rows(
                comparison
            )
        )

        tables.append(
            ReportTable(
                columns=(
                    "Status",
                    "Capability",
                    "Field",
                    "Before",
                    "After",
                ),
                rows=rows,
            )
        )

    if changes.server_config is not None:
        comparison = changes.server_config

        rows = tuple(
            (
                _OPENSSH_CONFIG_LABELS.get(
                    field_name,
                    field_name,
                ),
                _openssh_value(
                    getattr(
                        comparison.baseline,
                        field_name,
                    )
                ),
                _openssh_value(
                    getattr(
                        comparison.current,
                        field_name,
                    )
                ),
            )
            for field_name
            in comparison.changed_fields
        )

        tables.append(
            ReportTable(
                columns=(
                    "sshd_config field",
                    "Before",
                    "After",
                ),
                rows=rows,
            )
        )

    if changes.authorized_key_locations:
        rows = tuple(
            row
            for comparison
            in changes.authorized_key_locations
            for row in _openssh_key_rows(
                comparison
            )
        )

        tables.append(
            ReportTable(
                columns=(
                    "Status",
                    "Scope",
                    "User SID",
                    "Path",
                    "Field",
                    "Before",
                    "After",
                ),
                rows=rows,
            )
        )

    notes = [
        (
            "OpenSSH changes are reported from "
            "observed Windows capability state, "
            "sshd configuration evidence, and "
            "authorized-key locations or public-key "
            "fingerprints. Private key material is "
            "not collected or reported."
        ),
        (
            "No cause, intent, or security verdict "
            "is inferred from an OpenSSH change."
        ),
    ]

    if (
        not capabilities_available
        or not config_available
        or not keys_available
    ):
        notes.append(
            (
                "Unavailable evidence applies only "
                "to the affected OpenSSH channel and "
                "must not be interpreted as absence "
                "or removal."
            )
        )

    return ReportSection(
        title="Remote Access - OpenSSH",
        fields=fields,
        tables=tuple(tables),
        notes=tuple(notes),
    )


_RDP_FIELD_LABELS = {
    "terminal_server_key_present": (
        "Terminal Server registry key present"
    ),
    "rdp_tcp_key_present": (
        "RDP-Tcp registry key present"
    ),
    "f_deny_ts_connections": (
        "fDenyTSConnections"
    ),
    "user_authentication": (
        "UserAuthentication"
    ),
    "port_number": (
        "RDP port"
    ),
    "termservice_present": (
        "TermService present"
    ),
    "termservice_state": (
        "TermService state"
    ),
    "termservice_start_mode": (
        "TermService start mode"
    ),
}


def _rdp_value(value) -> str:
    if value is None:
        return "Unavailable"

    return str(value)


def _build_rdp_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    analysis = analyze_rdp_scan_change(
        baseline,
        current,
    )

    comparison = analysis.configuration

    if comparison is None:
        return ReportSection(
            title="Remote Access - RDP",
            fields=(
                ReportField(
                    "Evidence available",
                    "No",
                ),
                ReportField(
                    "Changed",
                    "Unavailable",
                ),
                ReportField(
                    "Change category",
                    "Unavailable",
                ),
                ReportField(
                    "Configuration changed",
                    "Unavailable",
                ),
                ReportField(
                    "Runtime state changed",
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

    change_analysis = analysis.change_analysis

    changed = bool(
        comparison.changed_fields
    )

    fields = (
        ReportField(
            "Evidence available",
            "Yes",
        ),
        ReportField(
            "Changed",
            "Yes" if changed else "No",
        ),
        ReportField(
            "Change category",
            change_analysis.category.value,
        ),
        ReportField(
            "Configuration changed",
            (
                "Yes"
                if change_analysis
                .configuration_changed
                else "No"
            ),
        ),
        ReportField(
            "Runtime state changed",
            (
                "Yes"
                if change_analysis.runtime_changed
                else "No"
            ),
        ),
    )

    if not changed:
        return ReportSection(
            title="Remote Access - RDP",
            fields=fields,
        )

    rows = tuple(
        (
            _RDP_FIELD_LABELS.get(
                field_name,
                field_name,
            ),
            _rdp_value(
                getattr(
                    comparison.baseline,
                    field_name,
                )
            ),
            _rdp_value(
                getattr(
                    comparison.current,
                    field_name,
                )
            ),
        )
        for field_name
        in comparison.changed_fields
    )

    return ReportSection(
        title="Remote Access - RDP",
        fields=fields,
        tables=(
            ReportTable(
                columns=(
                    "Field",
                    "Before",
                    "After",
                ),
                rows=rows,
            ),
        ),
        notes=(
            (
                "RDP changes are reported as "
                "observed configuration or "
                "runtime differences. No cause "
                "or intent is inferred."
            ),
        ),
    )


_WINRM_CONFIGURATION_LABELS = {
    "service_present": "WinRM service present",
    "wsman_registry_present": (
        "WSMan registry present"
    ),
    "service_registry_present": (
        "WinRM service registry present"
    ),
    "listener_registry_present": (
        "WinRM listener registry present"
    ),
    "policy_registry_present": (
        "WinRM policy registry present"
    ),
    "service_state": "WinRM service state",
    "service_start_mode": (
        "WinRM service start mode"
    ),
    "allow_remote_requests": (
        "AllowRemoteRequests"
    ),
}


_WINRM_LISTENER_LABELS = {
    "address": "Address",
    "transport": "Transport",
    "port": "Port",
    "uri_prefix": "URI prefix",
    "certificate_thumbprint": (
        "Certificate thumbprint"
    ),
}


_WINRM_PLUGIN_LABELS = {
    "config_xml_present": (
        "ConfigXML present"
    ),
    "plugin_name": "Plugin name",
    "enabled": "Enabled",
    "filename": "Filename",
    "ps_version": "PowerShell version",
    "architecture": "Architecture",
    "resource_uris": "Resource URIs",
    "security_sddl": "Security SDDL",
}


def _winrm_value(value) -> str:
    if value is None:
        return "Unavailable"

    if isinstance(value, tuple):
        if not value:
            return "[]"

        return "; ".join(
            str(item)
            for item in value
        )

    return str(value)


def _winrm_presence_rows(
    comparison,
    labels: dict[str, str],
) -> tuple[tuple[str, ...], ...]:
    if comparison.baseline is None:
        snapshot = comparison.current

        return tuple(
            (
                comparison.status.value,
                comparison.registry_name,
                label,
                "Not present",
                _winrm_value(
                    getattr(
                        snapshot,
                        field_name,
                    )
                ),
            )
            for field_name, label
            in labels.items()
        )

    if comparison.current is None:
        snapshot = comparison.baseline

        return tuple(
            (
                comparison.status.value,
                comparison.registry_name,
                label,
                _winrm_value(
                    getattr(
                        snapshot,
                        field_name,
                    )
                ),
                "Not present",
            )
            for field_name, label
            in labels.items()
        )

    return tuple(
        (
            comparison.status.value,
            comparison.registry_name,
            labels.get(
                field_name,
                field_name,
            ),
            _winrm_value(
                getattr(
                    comparison.baseline,
                    field_name,
                )
            ),
            _winrm_value(
                getattr(
                    comparison.current,
                    field_name,
                )
            ),
        )
        for field_name
        in comparison.changed_fields
    )


def _build_winrm_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    analysis = analyze_winrm_scan_change(
        baseline,
        current,
    )

    changes = get_winrm_scan_changes(
        analysis
    )

    configuration_available = (
        analysis.configuration is not None
    )

    listeners_available = (
        analysis.listeners is not None
    )

    plugins_available = (
        analysis
        .powershell_remoting_plugins
        is not None
    )

    if configuration_available:
        configuration_category = (
            analysis
            .configuration_change_analysis
            .category
            .value
        )
    else:
        configuration_category = (
            "Unavailable"
        )

    listener_change_count = (
        str(len(changes.listeners))
        if changes.listeners is not None
        else "Unavailable"
    )

    plugin_change_count = (
        str(
            len(
                changes
                .powershell_remoting_plugins
            )
        )
        if (
            changes
            .powershell_remoting_plugins
            is not None
        )
        else "Unavailable"
    )

    fields = (
        ReportField(
            "WinRM configuration evidence",
            (
                "Yes"
                if configuration_available
                else "No"
            ),
        ),
        ReportField(
            "WinRM configuration change",
            configuration_category,
        ),
        ReportField(
            "WinRM listener evidence",
            (
                "Yes"
                if listeners_available
                else "No"
            ),
        ),
        ReportField(
            "WinRM listener changes",
            listener_change_count,
        ),
        ReportField(
            (
                "PowerShell remoting "
                "plugin evidence"
            ),
            (
                "Yes"
                if plugins_available
                else "No"
            ),
        ),
        ReportField(
            (
                "PowerShell remoting "
                "plugin changes"
            ),
            plugin_change_count,
        ),
    )

    tables = []

    if changes.configuration is not None:
        rows = tuple(
            (
                _WINRM_CONFIGURATION_LABELS.get(
                    field_name,
                    field_name,
                ),
                _winrm_value(
                    getattr(
                        changes
                        .configuration
                        .baseline,
                        field_name,
                    )
                ),
                _winrm_value(
                    getattr(
                        changes
                        .configuration
                        .current,
                        field_name,
                    )
                ),
            )
            for field_name
            in (
                changes
                .configuration
                .changed_fields
            )
        )

        tables.append(
            ReportTable(
                columns=(
                    "WinRM field",
                    "Before",
                    "After",
                ),
                rows=rows,
            )
        )

    if changes.listeners:
        rows = tuple(
            row
            for comparison in changes.listeners
            for row in _winrm_presence_rows(
                comparison,
                _WINRM_LISTENER_LABELS,
            )
        )

        tables.append(
            ReportTable(
                columns=(
                    "Status",
                    "Listener",
                    "Listener field",
                    "Before",
                    "After",
                ),
                rows=rows,
            )
        )

    if changes.powershell_remoting_plugins:
        rows = tuple(
            row
            for comparison
            in (
                changes
                .powershell_remoting_plugins
            )
            for row in _winrm_presence_rows(
                comparison,
                _WINRM_PLUGIN_LABELS,
            )
        )

        tables.append(
            ReportTable(
                columns=(
                    "Status",
                    "Plugin",
                    "Plugin field",
                    "Before",
                    "After",
                ),
                rows=rows,
            )
        )

    notes = [
        (
            "WinRM and PowerShell remoting "
            "changes are reported as observed "
            "configuration or runtime "
            "differences. No cause or intent "
            "is inferred."
        ),
    ]

    if (
        not configuration_available
        or not listeners_available
        or not plugins_available
    ):
        notes.append(
            (
                "Unavailable evidence applies "
                "only to the affected WinRM or "
                "PowerShell remoting channel and "
                "must not be interpreted as "
                "absence."
            )
        )

    return ReportSection(
        title=(
            "Remote Access - WinRM / "
            "PowerShell Remoting"
        ),
        fields=fields,
        tables=tuple(tables),
        notes=tuple(notes),
    )


def _build_review_section(
    review: ComparisonReview | None,
    *,
    firewall_rules=(),
) -> ReportSection:
    judgment_note = (
        "Technician review annotations are "
        "separate from collected scan evidence "
        "and do not alter the saved scans."
    )

    if review is None:
        return ReportSection(
            title="Technician Review",
            fields=(
                ReportField(
                    "Review state available",
                    "No",
                ),
                ReportField(
                    "Review completed",
                    "Unavailable",
                ),
                ReportField(
                    "Investigation flags",
                    "Unavailable",
                ),
            ),
            notes=(
                judgment_note,
            ),
        )

    fields = [
        ReportField(
            "Review state available",
            "Yes",
        ),
        ReportField(
            "Review completed",
            (
                "Yes"
                if review.review_completed
                else "No"
            ),
        ),
        ReportField(
            "Investigation flags",
            str(
                review.investigation_count
            ),
        ),
    ]

    if review.review_completed:
        fields.extend(
            (
                ReportField(
                    "Reviewed by",
                    review.reviewed_by,
                ),
                ReportField(
                    "Reviewed at",
                    review.reviewed_at,
                ),
            )
        )

    tables = ()

    if review.investigation_annotations:
        tables = (
            ReportTable(
                columns=(
                    "Change",
                    "Technician note",
                ),
                rows=tuple(
                    (
                        format_change_reference(
                            annotation.change_reference,
                            firewall_rules=firewall_rules,
                        ),
                        (
                            annotation.note
                            if annotation.note
                            is not None
                            else "None"
                        ),
                    )
                    for annotation
                    in (
                        review
                        .investigation_annotations
                    )
                ),
            ),
        )

    notes = [judgment_note]

    if not review.review_completed:
        notes.append(
            "The comparison review is incomplete. "
            "Unflagged changes must not be "
            "interpreted as reviewed."
        )

    return ReportSection(
        title="Technician Review",
        fields=tuple(fields),
        tables=tables,
        notes=tuple(notes),
    )


def _comparison_collector_available(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
    collector: str,
) -> bool:
    return not any(
        error.collector == collector
        for error in (
            baseline.collection_errors
            + current.collection_errors
        )
    )


def _unavailable_change_section(
    title: str,
) -> ReportSection:
    # Missing collector evidence is not evidence that no change
    # occurred. Blacklight reports the channel as unavailable rather
    # than converting a collection failure into an observed zero.
    return ReportSection(
        title=title,
        fields=(
            ReportField(
                "Evidence available",
                "No",
            ),
            ReportField(
                "Changes observed",
                "Unavailable",
            ),
        ),
        notes=(
            (
                "Unavailable evidence must not "
                "be interpreted as no change."
            ),
        ),
    )


def _available_change_section(
    title: str,
    changes,
) -> ReportSection:
    return ReportSection(
        title=title,
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Changes observed",
                str(len(changes)),
            ),
        ),
    )


def _listener_observed_value(
    listener,
    field_name: str,
) -> str:
    if listener is None:
        # The collector succeeded, so a missing snapshot means the
        # endpoint was not observed on that side of the comparison.
        # This is different from unavailable collector evidence.
        return "Not observed"

    value = getattr(
        listener,
        field_name,
    )

    if value is None:
        return "Unavailable"

    return str(value)


def _listener_exposure_value(
    listener,
) -> str:
    if listener is None:
        return "Not observed"

    return listener.exposure.value


def _listener_sequence_value(
    listener,
    field_name: str,
) -> str:
    if listener is None:
        return "Not observed"

    values = getattr(
        listener,
        field_name,
    )

    # An empty tuple is an observed empty collection, not missing
    # evidence. Keep that distinction visible in the report.
    return (
        ", ".join(values)
        if values
        else "None observed"
    )


_LISTENER_FIELD_LABELS = {
    "exposure": "Exposure",
    "process_id": "Process ID",
    "process_name": "Process",
    "process_path": "Process path",
    "process_user_sid": "User SID",
    "services": "Services",
    "profiles": "Profiles",
    "interfaces": "Interfaces",
}


def _listener_endpoint(
    comparison,
) -> str:
    address = comparison.local_address
    port = comparison.local_port

    # Bracket IPv6 so the address/port boundary remains clear.
    if ":" in address:
        return f"[{address}]:{port}"

    return f"{address}:{port}"


def _listener_change_value(
    listener,
    field_name: str,
) -> str:
    if field_name == "exposure":
        return _listener_exposure_value(
            listener
        )

    if field_name in {
        "services",
        "profiles",
        "interfaces",
    }:
        return _listener_sequence_value(
            listener,
            field_name,
        )

    return _listener_observed_value(
        listener,
        field_name,
    )


def _listener_change_rows(
    changes,
) -> tuple:
    rows = []

    for change in changes:
        comparison = change.comparison
        endpoint = _listener_endpoint(
            comparison
        )

        # Added and removed listeners are presence changes. Repeating
        # every ownership field as "Not observed" adds no useful
        # evidence to the technician-facing report.
        if comparison.baseline is None:
            rows.append(
                (
                    comparison.status.value,
                    endpoint,
                    "Listener presence",
                    "Not observed",
                    "Observed",
                )
            )
            continue

        if comparison.current is None:
            rows.append(
                (
                    comparison.status.value,
                    endpoint,
                    "Listener presence",
                    "Observed",
                    "Not observed",
                )
            )
            continue

        for field_name in comparison.changed_fields:
            rows.append(
                (
                    comparison.status.value,
                    endpoint,
                    _LISTENER_FIELD_LABELS.get(
                        field_name,
                        field_name.replace(
                            "_",
                            " ",
                        ).capitalize(),
                    ),
                    _listener_change_value(
                        comparison.baseline,
                        field_name,
                    ),
                    _listener_change_value(
                        comparison.current,
                        field_name,
                    ),
                )
            )

    return tuple(rows)


def _build_tcp_listener_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    title = "TCP Listener Changes"

    if not _comparison_collector_available(
        baseline,
        current,
        "tcp_listeners",
    ):
        return _unavailable_change_section(
            title
        )

    changes = get_listener_meaningful_changes(
        analyze_listener_scan_change(
            baseline,
            current,
        )
    )

    rows = _listener_change_rows(
        changes
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Status",
                    "Endpoint",
                    "Field",
                    "Before",
                    "After",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title=title,
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Changes observed",
                str(len(changes)),
            ),
        ),
        tables=tables,
        notes=(
            (
                "TCP listener differences are "
                "reported as observed endpoint and "
                "ownership changes. No cause or "
                "intent is inferred."
            ),
        ),
    )


def _network_profile_value(
    profile,
    field_name: str,
) -> str:
    if profile is None:
        # The collector succeeded, so a missing snapshot means this
        # interface profile was not observed on that side. Do not
        # confuse observed absence with unavailable collector evidence.
        return "Not observed"

    value = getattr(
        profile,
        field_name,
    )

    if value is None:
        return "Unavailable"

    return str(value)


def _build_network_connection_profile_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    title = "Network Connection Profile Changes"

    if not _comparison_collector_available(
        baseline,
        current,
        "network_connection_profiles",
    ):
        return _unavailable_change_section(
            title
        )

    changes = (
        get_network_connection_profile_changes(
            compare_network_connection_profile_sets(
                baseline.network_connection_profiles,
                current.network_connection_profiles,
            )
        )
    )

    rows = tuple(
        (
            comparison.status.value,
            comparison.interface_alias,
            str(comparison.interface_index),
            _network_profile_value(
                comparison.baseline,
                "network_category",
            ),
            _network_profile_value(
                comparison.current,
                "network_category",
            ),
            _network_profile_value(
                comparison.baseline,
                "network_name",
            ),
            _network_profile_value(
                comparison.current,
                "network_name",
            ),
            ", ".join(
                comparison.changed_fields
            ),
        )
        for comparison in changes
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Status",
                    "Interface",
                    "Interface index",
                    "Before category",
                    "After category",
                    "Before network",
                    "After network",
                    "Changed fields",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title=title,
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Changes observed",
                str(len(changes)),
            ),
        ),
        tables=tables,
        notes=(
            (
                "Network connection profile differences "
                "are reported as observed Windows "
                "configuration changes. No cause or "
                "intent is inferred."
            ),
        ),
    )


def _firewall_profile_value(
    profile,
    field_name: str,
) -> str:
    if profile is None:
        # The profile collector succeeded, so a missing profile means
        # it was not observed on this side of the comparison. This is
        # distinct from unavailable evidence caused by collection
        # failure.
        return "Not observed"

    value = getattr(
        profile,
        field_name,
    )

    if value is None:
        return "Unavailable"

    if isinstance(value, bool):
        return "Yes" if value else "No"

    if isinstance(value, tuple):
        # An empty tuple is an observed empty collection, not missing
        # evidence.
        return (
            ", ".join(value)
            if value
            else "None observed"
        )

    return str(value)


def _build_firewall_profile_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    title = "Firewall Profile Changes"

    if not _comparison_collector_available(
        baseline,
        current,
        "firewall_profiles",
    ):
        return _unavailable_change_section(
            title
        )

    changes = get_firewall_profile_changes(
        compare_firewall_profile_sets(
            baseline.firewall_profiles,
            current.firewall_profiles,
        )
    )

    rows = tuple(
        (
            comparison.status.value,
            comparison.profile_name,
            _firewall_profile_value(
                comparison.baseline,
                "enabled",
            ),
            _firewall_profile_value(
                comparison.current,
                "enabled",
            ),
            _firewall_profile_value(
                comparison.baseline,
                "default_inbound_action",
            ),
            _firewall_profile_value(
                comparison.current,
                "default_inbound_action",
            ),
            _firewall_profile_value(
                comparison.baseline,
                "default_outbound_action",
            ),
            _firewall_profile_value(
                comparison.current,
                "default_outbound_action",
            ),
            _firewall_profile_value(
                comparison.baseline,
                "notify_on_listen",
            ),
            _firewall_profile_value(
                comparison.current,
                "notify_on_listen",
            ),
            _firewall_profile_value(
                comparison.baseline,
                "log_allowed",
            ),
            _firewall_profile_value(
                comparison.current,
                "log_allowed",
            ),
            _firewall_profile_value(
                comparison.baseline,
                "log_blocked",
            ),
            _firewall_profile_value(
                comparison.current,
                "log_blocked",
            ),
            _firewall_profile_value(
                comparison.baseline,
                "log_file_name",
            ),
            _firewall_profile_value(
                comparison.current,
                "log_file_name",
            ),
            _firewall_profile_value(
                comparison.baseline,
                "log_max_size_kilobytes",
            ),
            _firewall_profile_value(
                comparison.current,
                "log_max_size_kilobytes",
            ),
            _firewall_profile_value(
                comparison.baseline,
                "disabled_interface_aliases",
            ),
            _firewall_profile_value(
                comparison.current,
                "disabled_interface_aliases",
            ),
            ", ".join(
                comparison.changed_fields
            ),
        )
        for comparison in changes
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Status",
                    "Profile",
                    "Before enabled",
                    "After enabled",
                    "Before inbound action",
                    "After inbound action",
                    "Before outbound action",
                    "After outbound action",
                    "Before notify on listen",
                    "After notify on listen",
                    "Before log allowed",
                    "After log allowed",
                    "Before log blocked",
                    "After log blocked",
                    "Before log file",
                    "After log file",
                    "Before log max KB",
                    "After log max KB",
                    "Before disabled interfaces",
                    "After disabled interfaces",
                    "Changed fields",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title=title,
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Changes observed",
                str(len(changes)),
            ),
        ),
        tables=tables,
        notes=(
            (
                "Firewall profile differences are "
                "reported as observed configuration "
                "changes. No cause or intent is "
                "inferred."
            ),
        ),
    )


def _firewall_rule_value(
    rule,
    field_name: str,
) -> str:
    if rule is None:
        return "Not observed"

    value = getattr(
        rule,
        field_name,
    )

    if value is None:
        return "Unavailable"

    if isinstance(value, bool):
        return "Yes" if value else "No"

    if isinstance(value, tuple):
        # Empty rule collections are observed empty values, not
        # unavailable evidence.
        return (
            ", ".join(
                str(item)
                for item in value
            )
            if value
            else "None observed"
        )

    return str(value)


def _firewall_rule_field_label(
    field_name: str,
) -> str:
    return field_name.replace(
        "_",
        " ",
    ).capitalize()


def _firewall_rule_change_rows(
    changes,
) -> tuple:
    rows = []

    for comparison in changes:
        if comparison.changed_fields:
            # Modified rules retain the exact field-level evidence
            # that caused the comparator to classify them as changed.
            for field_name in comparison.changed_fields:
                rows.append(
                    (
                        comparison.status.value,
                        comparison.rule_name,
                        _firewall_rule_field_label(
                            field_name
                        ),
                        _firewall_rule_value(
                            comparison.baseline,
                            field_name,
                        ),
                        _firewall_rule_value(
                            comparison.current,
                            field_name,
                        ),
                    )
                )

            continue

        # Added and removed rules have no changed_fields because there
        # is no matching rule snapshot on the opposite side. Preserve
        # that observed presence/absence explicitly instead of
        # inventing field-by-field changes.
        if comparison.baseline is None:
            before = "Not observed"
            after = "Observed"
        else:
            before = "Observed"
            after = "Not observed"

        rows.append(
            (
                comparison.status.value,
                comparison.rule_name,
                "Rule presence",
                before,
                after,
            )
        )

    return tuple(rows)


def _build_firewall_rule_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    title = "Firewall Rule Changes"

    if not _comparison_collector_available(
        baseline,
        current,
        "firewall_rules",
    ):
        return _unavailable_change_section(
            title
        )

    changes = get_firewall_changes(
        compare_firewall_rule_sets(
            baseline.firewall_rules,
            current.firewall_rules,
        )
    )

    rows = _firewall_rule_change_rows(
        changes
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Status",
                    "Rule",
                    "Field",
                    "Before",
                    "After",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title=title,
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Changes observed",
                str(len(changes)),
            ),
        ),
        tables=tables,
        notes=(
            (
                "Firewall rule differences are "
                "reported as observed configuration "
                "changes. No cause or intent is "
                "inferred."
            ),
        ),
    )


def _run_key_value(
    entry,
    field_name: str,
) -> str:
    if entry is None:
        # A successful collector with no matching entry proves observed
        # absence. It must not be presented as unavailable evidence.
        return "Not observed"

    value = getattr(
        entry,
        field_name,
    )

    if value is None:
        return "Unavailable"

    return str(value)


def _startup_entry_value(
    entry,
    field_name: str,
) -> str:
    if entry is None:
        return "Not observed"

    value = getattr(
        entry,
        field_name,
    )

    if value is None:
        return "Unavailable"

    return str(value)


def _startup_entry_identity_value(
    value,
) -> str:
    if value is None:
        return "Unavailable"

    return str(value)


def _startup_entry_field_label(
    field_name: str,
) -> str:
    return field_name.replace(
        "_",
        " ",
    ).capitalize()


def _startup_entry_change_rows(
    changes,
) -> tuple:
    rows = []

    for change in changes:
        comparison = change.comparison

        if comparison.changed_fields:
            # Each changed property remains separately visible so the
            # technician can see the exact before/after evidence.
            for field_name in comparison.changed_fields:
                rows.append(
                    (
                        comparison.status.value,
                        comparison.scope,
                        comparison.entry_path,
                        _startup_entry_identity_value(
                            comparison.user_sid
                        ),
                        _startup_entry_field_label(
                            field_name
                        ),
                        _startup_entry_value(
                            comparison.baseline,
                            field_name,
                        ),
                        _startup_entry_value(
                            comparison.current,
                            field_name,
                        ),
                    )
                )

            continue

        # Added and removed entries have no matching snapshot on the
        # opposite side. Report observed presence/absence explicitly.
        if comparison.baseline is None:
            before = "Not observed"
            after = "Observed"
        else:
            before = "Observed"
            after = "Not observed"

        rows.append(
            (
                comparison.status.value,
                comparison.scope,
                comparison.entry_path,
                _startup_entry_identity_value(
                    comparison.user_sid
                ),
                "Entry presence",
                before,
                after,
            )
        )

    return tuple(rows)


_WMI_FILTER_FIELD_LABELS = {
    "event_namespace": "Event namespace",
    "query_language": "Query language",
    "query": "Query",
    "event_access": "Event access",
    "creator_sid": "Creator SID",
}

_WMI_CONSUMER_FIELD_LABELS = {
    "creator_sid": "Creator SID",
    "properties": "Properties",
}

_WMI_BINDING_FIELD_LABELS = {
    "creator_sid": "Creator SID",
    "deliver_synchronously": "Deliver synchronously",
    "delivery_qos": "Delivery QoS",
    "maintain_security_context": "Maintain security context",
    "slow_down_providers": "Slow down providers",
}


def _wmi_field_label(
    labels: dict[str, str],
    field_name: str,
) -> str:
    return labels.get(
        field_name,
        field_name.replace(
            "_",
            " ",
        ).capitalize(),
    )


def _wmi_consumer_properties_text(
    properties,
) -> str:
    if not properties:
        return "None observed"

    # The comparator treats property ordering as insignificant, so the
    # report also renders properties in a stable canonical order.
    ordered = sorted(
        properties,
        key=lambda item: item.name.casefold(),
    )

    return "; ".join(
        (
            f"{item.name}={item.value} "
            f"({item.value_type})"
        )
        for item in ordered
    )


def _wmi_value(
    item,
    field_name: str,
) -> str:
    if item is None:
        return "Not observed"

    value = getattr(
        item,
        field_name,
    )

    if value is None:
        return "Unavailable"

    if field_name == "properties":
        return _wmi_consumer_properties_text(
            value
        )

    if isinstance(value, bool):
        return "Yes" if value else "No"

    if isinstance(value, tuple):
        if not value:
            return "None observed"

        return "; ".join(
            str(entry)
            for entry in value
        )

    return str(value)


def _wmi_filter_rows(
    changes,
) -> tuple:
    rows = []

    for comparison in changes:
        if comparison.changed_fields:
            for field_name in comparison.changed_fields:
                rows.append(
                    (
                        comparison.status.value,
                        comparison.subscription_namespace,
                        comparison.name,
                        _wmi_field_label(
                            _WMI_FILTER_FIELD_LABELS,
                            field_name,
                        ),
                        _wmi_value(
                            comparison.baseline,
                            field_name,
                        ),
                        _wmi_value(
                            comparison.current,
                            field_name,
                        ),
                    )
                )

            continue

        if comparison.baseline is None:
            before = "Not observed"
            after = "Observed"
        else:
            before = "Observed"
            after = "Not observed"

        rows.append(
            (
                comparison.status.value,
                comparison.subscription_namespace,
                comparison.name,
                "Filter presence",
                before,
                after,
            )
        )

    return tuple(rows)


def _wmi_consumer_rows(
    changes,
) -> tuple:
    rows = []

    for comparison in changes:
        if comparison.changed_fields:
            for field_name in comparison.changed_fields:
                rows.append(
                    (
                        comparison.status.value,
                        comparison.subscription_namespace,
                        comparison.consumer_class,
                        comparison.name,
                        _wmi_field_label(
                            _WMI_CONSUMER_FIELD_LABELS,
                            field_name,
                        ),
                        _wmi_value(
                            comparison.baseline,
                            field_name,
                        ),
                        _wmi_value(
                            comparison.current,
                            field_name,
                        ),
                    )
                )

            continue

        if comparison.baseline is None:
            before = "Not observed"
            after = "Observed"
        else:
            before = "Observed"
            after = "Not observed"

        rows.append(
            (
                comparison.status.value,
                comparison.subscription_namespace,
                comparison.consumer_class,
                comparison.name,
                "Consumer presence",
                before,
                after,
            )
        )

    return tuple(rows)


def _wmi_binding_rows(
    changes,
) -> tuple:
    rows = []

    for comparison in changes:
        if comparison.changed_fields:
            for field_name in comparison.changed_fields:
                rows.append(
                    (
                        comparison.status.value,
                        comparison.subscription_namespace,
                        comparison.filter_reference,
                        comparison.consumer_reference,
                        _wmi_field_label(
                            _WMI_BINDING_FIELD_LABELS,
                            field_name,
                        ),
                        _wmi_value(
                            comparison.baseline,
                            field_name,
                        ),
                        _wmi_value(
                            comparison.current,
                            field_name,
                        ),
                    )
                )

            continue

        if comparison.baseline is None:
            before = "Not observed"
            after = "Observed"
        else:
            before = "Observed"
            after = "Not observed"

        rows.append(
            (
                comparison.status.value,
                comparison.subscription_namespace,
                comparison.filter_reference,
                comparison.consumer_reference,
                "Binding presence",
                before,
                after,
            )
        )

    return tuple(rows)


def _build_wmi_subscription_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    title = "WMI Subscription Changes"

    # Filters, consumers, and bindings come from one collector. If that
    # collector failed, empty tuples are unavailable evidence, not zero.
    if not _comparison_collector_available(
        baseline,
        current,
        "wmi_subscriptions",
    ):
        return _unavailable_change_section(
            title
        )

    changes = get_wmi_subscription_scan_changes(
        analyze_wmi_subscription_scan_change(
            baseline,
            current,
        )
    )

    filter_rows = _wmi_filter_rows(
        changes.filters
    )

    consumer_rows = _wmi_consumer_rows(
        changes.consumers
    )

    binding_rows = _wmi_binding_rows(
        changes.bindings
    )

    tables = []

    if filter_rows:
        tables.append(
            ReportTable(
                columns=(
                    "Status",
                    "Namespace",
                    "Filter",
                    "Field",
                    "Before",
                    "After",
                ),
                rows=filter_rows,
            )
        )

    if consumer_rows:
        tables.append(
            ReportTable(
                columns=(
                    "Status",
                    "Namespace",
                    "Class",
                    "Consumer",
                    "Field",
                    "Before",
                    "After",
                ),
                rows=consumer_rows,
            )
        )

    if binding_rows:
        tables.append(
            ReportTable(
                columns=(
                    "Status",
                    "Namespace",
                    "Filter reference",
                    "Consumer reference",
                    "Field",
                    "Before",
                    "After",
                ),
                rows=binding_rows,
            )
        )

    return ReportSection(
        title=title,
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Filters changed",
                str(len(changes.filters)),
            ),
            ReportField(
                "Consumers changed",
                str(len(changes.consumers)),
            ),
            ReportField(
                "Bindings changed",
                str(len(changes.bindings)),
            ),
        ),
        tables=tuple(tables),
        notes=(
            (
                "WMI permanent event subscription "
                "differences are reported as observed "
                "filter, consumer, and binding "
                "configuration changes."
            ),
            (
                "The presence or modification of a WMI "
                "subscription does not by itself establish "
                "malicious cause or intent."
            ),
        ),
    )


_SCHEDULED_TASK_FIELD_LABELS = {
    "state": "State",
    "author": "Author",
    "principal_user": "Principal user",
    "logon_type": "Logon type",
    "run_level": "Run level",
    "enabled": "Enabled",
    "hidden": "Hidden",
    "actions": "Actions",
    "triggers": "Triggers",
}


def _scheduled_task_value(
    task,
    field_name: str,
) -> str:
    if task is None:
        return "Not observed"

    value = getattr(
        task,
        field_name,
    )

    if value is None:
        return "Unavailable"

    if isinstance(value, bool):
        return "Yes" if value else "No"

    if isinstance(value, tuple):
        if not value:
            return "None observed"

        return "; ".join(
            str(item)
            for item in value
        )

    return str(value)


_SCHEDULED_TASK_ACTION_FIELD_LABELS = {
    "action_type": "Type",
    "action_id": "ID",
    "execute": "Execute",
    "arguments": "Arguments",
    "working_directory": "Working directory",
    "class_id": "Class ID",
    "data": "Data",
}


def _scheduled_task_action_change_rows(
    comparison,
    category: str,
) -> tuple:
    baseline = comparison.baseline
    current = comparison.current

    if baseline is None or current is None:
        return ()

    baseline_actions = baseline.actions
    current_actions = current.actions

    # Action position is the only deterministic relationship the
    # collected evidence currently provides. Structural changes fall
    # back to the existing whole-field representation rather than
    # inventing an action match.
    if len(baseline_actions) != len(current_actions):
        return ()

    rows = []

    for index, (
        baseline_action,
        current_action,
    ) in enumerate(
        zip(
            baseline_actions,
            current_actions,
        ),
        start=1,
    ):
        for (
            field_name,
            field_label,
        ) in _SCHEDULED_TASK_ACTION_FIELD_LABELS.items():
            before = getattr(
                baseline_action,
                field_name,
            )
            after = getattr(
                current_action,
                field_name,
            )

            if before == after:
                continue

            rows.append(
                (
                    comparison.status.value,
                    category,
                    comparison.task_path,
                    comparison.task_name,
                    (
                        f"Action {index} - "
                        f"{field_label}"
                    ),
                    _scheduled_task_trigger_value(
                        before
                    ),
                    _scheduled_task_trigger_value(
                        after
                    ),
                )
            )

    return tuple(rows)


_SCHEDULED_TASK_TRIGGER_FIELD_LABELS = {
    "trigger_type": "Type",
    "enabled": "Enabled",
    "start_boundary": "Start boundary",
    "end_boundary": "End boundary",
    "execution_time_limit": "Execution time limit",
    "trigger_id": "ID",
    "delay": "Delay",
    "random_delay": "Random delay",
    "user_id": "User ID",
    "subscription": "Subscription",
    "state_change": "State change",
    "days_interval": "Days interval",
    "days_of_week": "Days of week",
    "weeks_interval": "Weeks interval",
}


def _scheduled_task_trigger_value(
    value,
) -> str:
    if value is None:
        return "Unavailable"

    if isinstance(value, bool):
        return "Yes" if value else "No"

    return str(value)


_SCHEDULED_TASK_REPETITION_FIELD_LABELS = {
    "interval": "Repetition interval",
    "duration": "Repetition duration",
    "stop_at_duration_end": (
        "Repetition stop at duration end"
    ),
}


def _scheduled_task_trigger_set_rows(
    comparison,
    category: str,
) -> tuple:
    """Report structural trigger differences without inventing matches."""
    if comparison.baseline is None or comparison.current is None:
        return ()

    baseline_triggers = comparison.baseline.triggers
    current_triggers = comparison.current.triggers

    identity = (
        comparison.status.value,
        category,
        comparison.task_path,
        comparison.task_name,
    )

    rows = [
        identity + (
            "Trigger set - Count",
            str(len(baseline_triggers)),
            str(len(current_triggers)),
        )
    ]

    # Describe each observed set independently. Positions identify
    # records within a set, not relationships between the two sets.
    for side, triggers in (
        ("Baseline", baseline_triggers),
        ("Current", current_triggers),
    ):
        for index, trigger in enumerate(triggers, start=1):
            observations = []
            unavailable = []

            for field_name, label in (
                _SCHEDULED_TASK_TRIGGER_FIELD_LABELS.items()
            ):
                value = getattr(trigger, field_name)
                if value is None:
                    unavailable.append(label)
                else:
                    observations.append(
                        (label, _scheduled_task_trigger_value(value))
                    )

            repetition = trigger.repetition
            if repetition is None:
                unavailable.append("Repetition structure")
            else:
                observations.append(
                    ("Repetition structure", "Observed")
                )
                for field_name, label in (
                    _SCHEDULED_TASK_REPETITION_FIELD_LABELS.items()
                ):
                    value = getattr(repetition, field_name)
                    if value is None:
                        unavailable.append(label)
                    else:
                        observations.append(
                            (label, _scheduled_task_trigger_value(value))
                        )

            if not trigger.value_queries:
                observations.append(
                    ("Value queries", "None observed")
                )
            else:
                for query_index, query in enumerate(
                    trigger.value_queries,
                    start=1,
                ):
                    observations.append(
                        (
                            f"Value query {query_index} - {query.name}",
                            _scheduled_task_trigger_value(query.value),
                        )
                    )

            # Group unavailable properties instead of generating
            # numerous empty or repetitive rows.
            if unavailable:
                observations.append(
                    ("Unavailable properties", ", ".join(unavailable))
                )

            for label, value in observations:
                before, after = (
                    (value, "Not compared")
                    if side == "Baseline"
                    else ("Not compared", value)
                )
                rows.append(
                    identity + (
                        f"{side} trigger {index} - {label}",
                        before,
                        after,
                    )
                )

    return tuple(rows)



def _scheduled_task_trigger_change_rows(
    comparison,
    category: str,
) -> tuple:
    baseline = comparison.baseline
    current = comparison.current

    if baseline is None or current is None:
        return ()

    baseline_triggers = baseline.triggers
    current_triggers = current.triggers

    # Trigger position is the only deterministic relationship the
    # collected evidence currently provides. Structural changes fall
    # back to independent trigger-set details rather than
    # inventing a trigger match.
    if len(baseline_triggers) != len(current_triggers):
        return ()

    rows = []

    for index, (
        baseline_trigger,
        current_trigger,
    ) in enumerate(
        zip(
            baseline_triggers,
            current_triggers,
        ),
        start=1,
    ):
        baseline_queries = (
            baseline_trigger.value_queries
        )
        current_queries = (
            current_trigger.value_queries
        )

        # Value-query changes can only be expanded safely when the
        # observed query structure is identical on both sides.
        if len(baseline_queries) != len(current_queries):
            return ()

        if tuple(
            query.name
            for query in baseline_queries
        ) != tuple(
            query.name
            for query in current_queries
        ):
            return ()

        for (
            field_name,
            field_label,
        ) in _SCHEDULED_TASK_TRIGGER_FIELD_LABELS.items():
            before = getattr(
                baseline_trigger,
                field_name,
            )
            after = getattr(
                current_trigger,
                field_name,
            )

            if before == after:
                continue

            rows.append(
                (
                    comparison.status.value,
                    category,
                    comparison.task_path,
                    comparison.task_name,
                    (
                        f"Trigger {index} - "
                        f"{field_label}"
                    ),
                    _scheduled_task_trigger_value(
                        before
                    ),
                    _scheduled_task_trigger_value(
                        after
                    ),
                )
            )

        baseline_repetition = (
            baseline_trigger.repetition
        )
        current_repetition = (
            current_trigger.repetition
        )

        if (
            baseline_repetition
            != current_repetition
        ):
            # A repetition structure appearing or disappearing is a
            # structural difference. Use independent trigger-set
            # observations instead of inventing missing properties.
            if (
                baseline_repetition is None
                or current_repetition is None
            ):
                return ()

            for (
                field_name,
                field_label,
            ) in (
                _SCHEDULED_TASK_REPETITION_FIELD_LABELS.items()
            ):
                before = getattr(
                    baseline_repetition,
                    field_name,
                )
                after = getattr(
                    current_repetition,
                    field_name,
                )

                if before == after:
                    continue

                rows.append(
                    (
                        comparison.status.value,
                        category,
                        comparison.task_path,
                        comparison.task_name,
                        (
                            f"Trigger {index} - "
                            f"{field_label}"
                        ),
                        _scheduled_task_trigger_value(
                            before
                        ),
                        _scheduled_task_trigger_value(
                            after
                        ),
                    )
                )

        for (
            baseline_query,
            current_query,
        ) in zip(
            baseline_queries,
            current_queries,
        ):
            if (
                baseline_query.value
                == current_query.value
            ):
                continue

            rows.append(
                (
                    comparison.status.value,
                    category,
                    comparison.task_path,
                    comparison.task_name,
                    (
                        f"Trigger {index} - "
                        f"Value query "
                        f"{baseline_query.name}"
                    ),
                    _scheduled_task_trigger_value(
                        baseline_query.value
                    ),
                    _scheduled_task_trigger_value(
                        current_query.value
                    ),
                )
            )

    return tuple(rows)


def _scheduled_task_field_label(
    field_name: str,
) -> str:
    return _SCHEDULED_TASK_FIELD_LABELS.get(
        field_name,
        field_name.replace(
            "_",
            " ",
        ).capitalize(),
    )


def _scheduled_task_category_label(
    change,
) -> str:
    if change.analysis.category.value == "RuntimeOnly":
        return "Runtime only"

    # Added, removed, and configuration-modified tasks are all
    # configuration-level differences according to task analysis.
    return "Configuration"


def _scheduled_task_change_rows(
    changes,
) -> tuple:
    rows = []

    for change in changes:
        comparison = change.comparison
        category = _scheduled_task_category_label(
            change
        )

        if comparison.changed_fields:
            for field_name in comparison.changed_fields:
                if field_name == "actions":
                    action_rows = (
                        _scheduled_task_action_change_rows(
                            comparison,
                            category,
                        )
                    )

                    if action_rows:
                        rows.extend(
                            action_rows
                        )
                        continue

                if field_name == "triggers":
                    trigger_rows = (
                        _scheduled_task_trigger_change_rows(
                            comparison,
                            category,
                        )
                    )

                    if not trigger_rows:
                        trigger_rows = (
                            _scheduled_task_trigger_set_rows(
                                comparison,
                                category,
                            )
                        )

                    if trigger_rows:
                        rows.extend(
                            trigger_rows
                        )
                        continue

                rows.append(
                    (
                        comparison.status.value,
                        category,
                        comparison.task_path,
                        comparison.task_name,
                        _scheduled_task_field_label(
                            field_name
                        ),
                        _scheduled_task_value(
                            comparison.baseline,
                            field_name,
                        ),
                        _scheduled_task_value(
                            comparison.current,
                            field_name,
                        ),
                    )
                )

            continue

        # Added and removed tasks lack a matching observation on one
        # side. Presence is the evidence; no field value is invented.
        if comparison.baseline is None:
            before = "Not observed"
            after = "Observed"
        else:
            before = "Observed"
            after = "Not observed"

        rows.append(
            (
                comparison.status.value,
                category,
                comparison.task_path,
                comparison.task_name,
                "Task presence",
                before,
                after,
            )
        )

    return tuple(rows)


def _build_scheduled_task_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    title = "Scheduled Task Changes"

    if not _comparison_collector_available(
        baseline,
        current,
        "scheduled_tasks",
    ):
        return _unavailable_change_section(
            title
        )

    analysis = analyze_scheduled_task_scan_change(
        baseline,
        current,
    )

    changes = get_scheduled_task_meaningful_changes(
        analysis
    )

    configuration_changes = (
        get_scheduled_task_configuration_changes(
            analysis
        )
    )

    runtime_changes = (
        get_scheduled_task_runtime_changes(
            analysis
        )
    )

    rows = _scheduled_task_change_rows(
        changes
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Status",
                    "Category",
                    "Path",
                    "Task",
                    "Field",
                    "Before",
                    "After",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title=title,
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Tasks changed",
                str(len(changes)),
            ),
            ReportField(
                "Configuration changes",
                str(
                    len(
                        configuration_changes
                    )
                ),
            ),
            ReportField(
                "Runtime-only changes",
                str(len(runtime_changes)),
            ),
        ),
        tables=tables,
        notes=(
            (
                "Scheduled-task differences are reported "
                "from observed task state and configuration. "
                "Runtime-only changes represent task state "
                "transitions and do not by themselves "
                "establish a persistent configuration change."
            ),
            (
                "No cause or intent is inferred from an "
                "observed scheduled-task difference."
            ),
        ),
    )


_SERVICE_FIELD_LABELS = {
    "display_name": "Display name",
    "state": "State",
    "start_mode": "Start mode",
    "path_name": "Path",
    "start_name": "Start account",
    "service_type": "Service type",
    "service_type_value": "Service type value",
}


def _service_value(
    service,
    field_name: str,
) -> str:
    if service is None:
        return "Not observed"

    value = getattr(
        service,
        field_name,
    )

    if value is None:
        return "Unavailable"

    return str(value)


def _service_field_label(
    field_name: str,
) -> str:
    return _SERVICE_FIELD_LABELS.get(
        field_name,
        field_name.replace(
            "_",
            " ",
        ).capitalize(),
    )


def _service_change_category_label(
    change,
) -> str:
    if change.analysis.category.value == "RuntimeOnly":
        return "Runtime only"

    # Added, removed, and configuration-modified services all
    # represent configuration-level differences in scan analysis.
    return "Configuration"


def _service_change_rows(
    changes,
) -> tuple:
    rows = []

    for change in changes:
        comparison = change.comparison
        category = _service_change_category_label(
            change
        )

        if comparison.changed_fields:
            for field_name in comparison.changed_fields:
                rows.append(
                    (
                        comparison.status.value,
                        category,
                        comparison.service_name,
                        _service_field_label(
                            field_name
                        ),
                        _service_value(
                            comparison.baseline,
                            field_name,
                        ),
                        _service_value(
                            comparison.current,
                            field_name,
                        ),
                    )
                )

            continue

        # Added and removed services have no counterpart on one side.
        # Record observed presence instead of inventing field values.
        if comparison.baseline is None:
            before = "Not observed"
            after = "Observed"
        else:
            before = "Observed"
            after = "Not observed"

        rows.append(
            (
                comparison.status.value,
                category,
                comparison.service_name,
                "Service presence",
                before,
                after,
            )
        )

    return tuple(rows)


def _build_service_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    title = "Service Changes"

    if not _comparison_collector_available(
        baseline,
        current,
        "services",
    ):
        return _unavailable_change_section(
            title
        )

    analysis = analyze_service_scan_change(
        baseline,
        current,
    )

    changes = get_service_meaningful_changes(
        analysis
    )

    configuration_changes = (
        get_service_configuration_changes(
            analysis
        )
    )

    runtime_changes = get_service_runtime_changes(
        analysis
    )

    rows = _service_change_rows(
        changes
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Status",
                    "Category",
                    "Service",
                    "Field",
                    "Before",
                    "After",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title=title,
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Services changed",
                str(len(changes)),
            ),
            ReportField(
                "Configuration changes",
                str(
                    len(
                        configuration_changes
                    )
                ),
            ),
            ReportField(
                "Runtime-only changes",
                str(len(runtime_changes)),
            ),
        ),
        tables=tables,
        notes=(
            (
                "Service differences are reported from "
                "observed Windows service state and "
                "configuration. Runtime-only changes "
                "represent service state transitions and "
                "do not by themselves establish a "
                "persistent configuration change."
            ),
            (
                "No cause or intent is inferred from an "
                "observed service difference."
            ),
        ),
    )


def _build_startup_entry_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    title = "Startup Entry Changes"

    if not _comparison_collector_available(
        baseline,
        current,
        "startup_entries",
    ):
        return _unavailable_change_section(
            title
        )

    changes = get_startup_entry_scan_changes(
        analyze_startup_entry_scan_change(
            baseline,
            current,
        )
    )

    rows = _startup_entry_change_rows(
        changes
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Status",
                    "Scope",
                    "Entry",
                    "User SID",
                    "Field",
                    "Before",
                    "After",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title=title,
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Changes observed",
                str(len(changes)),
            ),
        ),
        tables=tables,
        notes=(
            (
                "Startup-entry differences are "
                "reported as observed persistence "
                "configuration changes. No cause or "
                "intent is inferred."
            ),
        ),
    )


def _build_run_key_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    title = "Run Key Changes"

    if not _comparison_collector_available(
        baseline,
        current,
        "run_keys",
    ):
        return _unavailable_change_section(
            title
        )

    changes = get_run_key_scan_changes(
        analyze_run_key_scan_change(
            baseline,
            current,
        )
    )

    rows = tuple(
        (
            change.comparison.status.value,
            change.comparison.scope,
            change.comparison.key_name,
            change.comparison.value_name,
            _run_key_value(
                change.comparison.baseline,
                "value_data",
            ),
            _run_key_value(
                change.comparison.current,
                "value_data",
            ),
            ", ".join(
                change.comparison.changed_fields
            ),
        )
        for change in changes
    )

    tables = ()

    if rows:
        tables = (
            ReportTable(
                columns=(
                    "Status",
                    "Scope",
                    "Key",
                    "Value",
                    "Before data",
                    "After data",
                    "Changed fields",
                ),
                rows=rows,
            ),
        )

    return ReportSection(
        title=title,
        fields=(
            ReportField(
                "Evidence available",
                "Yes",
            ),
            ReportField(
                "Changes observed",
                str(len(changes)),
            ),
        ),
        tables=tables,
        notes=(
            (
                "Run-key differences are reported as "
                "observed persistence configuration "
                "changes. No cause or intent is inferred."
            ),
        ),
    )


def _build_platform_firmware_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    """Report confirmed firmware changes without inferring unknown states."""

    title = "BIOS / UEFI & Secure Boot Changes"

    if (
        not _comparison_collector_available(
            baseline,
            current,
            "platform_firmware",
        )
        or baseline.platform_firmware is None
        or current.platform_firmware is None
    ):
        return _unavailable_change_section(title)

    comparison = compare_platform_firmware(
        baseline.platform_firmware,
        current.platform_firmware,
    )

    labels = {
        "bios_manufacturer": "BIOS manufacturer",
        "bios_version": "BIOS version",
        "bios_release_date": "BIOS release date",
        "boot_mode": "Boot mode",
        "secure_boot_enabled": "Secure Boot enabled",
    }

    def display(value: str | bool) -> str:
        if isinstance(value, bool):
            return "Yes" if value else "No"
        return str(value)

    rows = tuple(
        (
            labels[field_name],
            display(getattr(comparison.baseline, field_name)),
            display(getattr(comparison.current, field_name)),
        )
        for field_name in comparison.changed_fields
    )

    tables = ()
    if rows:
        tables = (
            ReportTable(
                columns=("Field", "Before", "After"),
                rows=rows,
            ),
        )

    notes = [
        (
            "Firmware differences are recorded observations. "
            "No cause or intent is inferred."
        ),
    ]

    if comparison.unavailable_fields:
        notes.append(
            "Unavailable comparisons: "
            + ", ".join(
                labels[field_name]
                for field_name in comparison.unavailable_fields
            )
            + ". Missing observations cannot establish changes."
        )

    return ReportSection(
        title=title,
        fields=(
            ReportField("Evidence available", "Yes"),
            ReportField(
                "Changes observed",
                str(len(comparison.changed_fields)),
            ),
            ReportField(
                "Comparisons unavailable",
                str(len(comparison.unavailable_fields)),
            ),
        ),
        tables=tables,
        notes=tuple(notes),
    )


def _build_tpm_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    """Report confirmed TPM changes without inferring missing states."""

    title = "TPM Changes"

    if (
        not _comparison_collector_available(
            baseline,
            current,
            "tpm",
        )
        or baseline.tpm is None
        or current.tpm is None
    ):
        return _unavailable_change_section(title)

    comparison = compare_tpm(
        baseline.tpm,
        current.tpm,
    )

    labels = {
        "present": "TPM present",
        "spec_version": "TPM specification version",
        "ready": "TPM ready",
        "restart_pending": "Restart pending",
        "physical_presence_request": "Physical presence request",
    }

    def display(value: str | bool | int) -> str:
        # Handle booleans before integers: bool subclasses int.
        if isinstance(value, bool):
            return "Yes" if value else "No"
        return str(value)

    rows = tuple(
        (
            labels[field_name],
            display(getattr(comparison.baseline, field_name)),
            display(getattr(comparison.current, field_name)),
        )
        for field_name in comparison.changed_fields
    )

    tables = ()
    if rows:
        tables = (
            ReportTable(
                columns=("Field", "Before", "After"),
                rows=rows,
            ),
        )

    notes = [
        (
            "TPM differences are recorded observations. "
            "Physical-presence request codes are reported as "
            "observed values, not executed operations. "
            "No cause or intent is inferred."
        ),
    ]

    if comparison.unavailable_fields:
        notes.append(
            "Unavailable comparisons: "
            + ", ".join(
                labels[field_name]
                for field_name in comparison.unavailable_fields
            )
            + ". Missing observations cannot establish changes."
        )

    return ReportSection(
        title=title,
        fields=(
            ReportField("Evidence available", "Yes"),
            ReportField(
                "Changes observed",
                str(len(comparison.changed_fields)),
            ),
            ReportField(
                "Comparisons unavailable",
                str(len(comparison.unavailable_fields)),
            ),
        ),
        tables=tables,
        notes=tuple(notes),
    )


def _build_virtualization_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    """Report observed virtualization changes, excluding failed queries."""

    title = "Virtualization & VBS Changes"

    if baseline.virtualization is None or current.virtualization is None:
        return _unavailable_change_section(title)

    # A partial CIM failure must not suppress observations
    # obtained successfully from independent query sources.
    partial = (
        not _comparison_collector_available(
            baseline,
            current,
            "virtualization",
        )
        or any(
            status == "Failed"
            for snapshot in (baseline.virtualization, current.virtualization)
            for status in (
                snapshot.computer_system_query_status,
                snapshot.processor_query_status,
                snapshot.device_guard_query_status,
            )
        )
    )

    comparison = compare_virtualization(
        baseline.virtualization,
        current.virtualization,
    )

    labels = {
        "hypervisor_present": "Hypervisor present",
        "virtualization_firmware_enabled": (
            "Virtualization enabled in firmware"
        ),
        "vm_monitor_mode_extensions": (
            "VM monitor mode extensions"
        ),
        "vbs_status": "VBS status",
    }

    def display(value: bool | int) -> str:
        # Preserve numeric VBS states; bool is a subclass of int.
        if isinstance(value, bool):
            return "Yes" if value else "No"
        return str(value)

    rows = tuple(
        (
            labels[field_name],
            display(getattr(comparison.baseline, field_name)),
            display(getattr(comparison.current, field_name)),
        )
        for field_name in comparison.changed_fields
    )

    tables = ()
    if rows:
        tables = (
            ReportTable(
                columns=("Field", "Before", "After"),
                rows=rows,
            ),
        )

    notes = [
        (
            "Virtualization and VBS differences are recorded "
            "Windows observations. VBS status codes are preserved "
            "as collected. No cause or intent is inferred."
        ),
    ]

    if comparison.unavailable_fields:
        notes.append(
            "Unavailable comparisons: "
            + ", ".join(
                labels[field_name]
                for field_name in comparison.unavailable_fields
            )
            + ". Missing observations or failed queries "
            "cannot establish configuration changes."
        )

    # Query outcomes explain collection reliability. They
    # are not themselves configuration changes.
    query_labels = {
        "computer_system_query_status": "Computer system",
        "processor_query_status": "Processor",
        "device_guard_query_status": "Device Guard",
    }

    for field_name, label in query_labels.items():
        before = getattr(comparison.baseline, field_name)
        after = getattr(comparison.current, field_name)

        if before == "Failed" or after == "Failed":
            notes.append(
                f"{label} query status: "
                f"baseline={before or 'Unknown'}, "
                f"current={after or 'Unknown'}."
            )

    if partial:
        notes.append(
            "Collection coverage was partial. Successful "
            "CIM observations remain available for comparison."
        )

    return ReportSection(
        title=title,
        fields=(
            ReportField("Evidence available", "Yes"),
            ReportField(
                "Collection coverage",
                "Partial" if partial else "Complete",
            ),
            ReportField(
                "Changes observed",
                str(len(comparison.changed_fields)),
            ),
            ReportField(
                "Comparisons unavailable",
                str(len(comparison.unavailable_fields)),
            ),
        ),
        tables=tables,
        notes=tuple(notes),
    )


def _build_wake_on_lan_comparison_section(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ReportSection:
    """Report confirmed adapter changes while preserving partial evidence."""

    title = "Wake-on-LAN Changes"
    before_adapters = baseline.wake_on_lan_adapters
    after_adapters = current.wake_on_lan_adapters

    # None means collection was unavailable. An empty tuple
    # is a valid collected result and must remain distinct.
    if before_adapters is None or after_adapters is None:
        return _unavailable_change_section(title)

    try:
        comparison = compare_wake_on_lan_adapter_sets(
            before_adapters,
            after_adapters,
        )
    except DuplicateWakeOnLanGuidError:
        # Ambiguous identity invalidates this comparison,
        # not the other evidence sections in the report.
        unavailable = _unavailable_change_section(title)

        return ReportSection(
            title=title,
            fields=unavailable.fields,
            tables=unavailable.tables,
            notes=unavailable.notes
            + (
                (
                    "Duplicate Wake-on-LAN adapter GUIDs "
                    "prevent reliable identity matching. "
                    "Original adapter evidence remains preserved; "
                    "no configuration changes are inferred."
                ),
            ),
        )

    # A failed adapter query does not invalidate successful
    # observations from other adapters.
    partial = (
        not _comparison_collector_available(
            baseline,
            current,
            "wake_on_lan",
        )
        or any(
            adapter.power_management_query_status == "Failed"
            for adapter in before_adapters + after_adapters
        )
    )

    labels = {
        "wake_on_magic_packet": "Wake on Magic Packet",
        "wake_on_pattern": "Wake on Pattern",
    }

    rows = []
    unavailable_count = 0
    notes = [
        (
            "Wake-on-LAN differences are recorded adapter "
            "configuration observations. No cause or intent "
            "is inferred."
        ),
    ]

    for adapter in comparison.adapter_comparisons:
        before_name = adapter.baseline.interface_alias
        after_name = adapter.current.interface_alias

        name = (
            before_name
            if before_name == after_name
            else f"{before_name} \u2192 {after_name}"
        )

        for field_name in adapter.changed_fields:
            rows.append(
                (
                    name,
                    labels[field_name],
                    str(getattr(adapter.baseline, field_name)),
                    str(getattr(adapter.current, field_name)),
                )
            )

        if adapter.unavailable_fields:
            unavailable_count += len(adapter.unavailable_fields)
            notes.append(
                f"Unavailable comparisons for {name}: "
                + ", ".join(
                    labels[field_name]
                    for field_name in adapter.unavailable_fields
                )
                + ". Missing observations or failed queries "
                "cannot establish changes."
            )

    for label, adapters in (
        ("baseline", comparison.unmatched_baseline),
        ("current", comparison.unmatched_current),
    ):
        if adapters:
            notes.append(
                f"Unmatched {label} adapter observations: "
                + ", ".join(
                    f"{adapter.interface_alias} "
                    f"({adapter.interface_guid or 'GUID unavailable'})"
                    for adapter in adapters
                )
                + ". Unmatched observations do not establish "
                "hardware addition or removal."
            )

    if partial:
        notes.append(
            "Collection coverage was partial. Successful "
            "adapter observations remain available for comparison."
        )

    tables = ()
    if rows:
        tables = (
            ReportTable(
                columns=("Adapter", "Field", "Before", "After"),
                rows=tuple(rows),
            ),
        )

    return ReportSection(
        title=title,
        fields=(
            ReportField("Evidence available", "Yes"),
            ReportField(
                "Collection coverage",
                "Partial" if partial else "Complete",
            ),
            ReportField("Changes observed", str(len(rows))),
            ReportField(
                "Comparisons unavailable",
                str(unavailable_count),
            ),
            ReportField(
                "Unmatched baseline adapters",
                str(len(comparison.unmatched_baseline)),
            ),
            ReportField(
                "Unmatched current adapters",
                str(len(comparison.unmatched_current)),
            ),
        ),
        tables=tables,
        notes=tuple(notes),
    )


def build_comparison_report(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
    review: ComparisonReview | None = None,
) -> ReportDocument:
    # Analysis performs the same-machine guard before
    # any comparison report is produced.
    platform_firmware = (
        _build_platform_firmware_comparison_section(
            baseline,
            current,
        )
    )

    tpm = _build_tpm_comparison_section(
        baseline,
        current,
    )

    virtualization = (
        _build_virtualization_comparison_section(
            baseline,
            current,
        )
    )

    wake_on_lan = _build_wake_on_lan_comparison_section(
        baseline,
        current,
    )

    tcp_listeners = (
        _build_tcp_listener_comparison_section(
            baseline,
            current,
        )
    )

    network_connection_profiles = (
        _build_network_connection_profile_comparison_section(
            baseline,
            current,
        )
    )

    firewall_profiles = (
        _build_firewall_profile_comparison_section(
            baseline,
            current,
        )
    )

    firewall_rules = (
        _build_firewall_rule_comparison_section(
            baseline,
            current,
        )
    )

    services = _build_service_comparison_section(
        baseline,
        current,
    )

    scheduled_tasks = (
        _build_scheduled_task_comparison_section(
            baseline,
            current,
        )
    )

    wmi_subscriptions = (
        _build_wmi_subscription_comparison_section(
            baseline,
            current,
        )
    )

    run_keys = _build_run_key_comparison_section(
        baseline,
        current,
    )

    startup_entries = (
        _build_startup_entry_comparison_section(
            baseline,
            current,
        )
    )

    privileged_access = (
        _build_privileged_access_comparison_section(
            baseline,
            current,
        )
    )

    openssh = _build_openssh_comparison_section(
        baseline,
        current,
    )

    rdp = _build_rdp_comparison_section(
        baseline,
        current,
    )

    winrm = _build_winrm_comparison_section(
        baseline,
        current,
    )

    if review is not None:
        validate_comparison_review(
            review,
            baseline,
            current,
        )

    technician_review = _build_review_section(
        review,
        firewall_rules=(
            current.firewall_rules
            + baseline.firewall_rules
        ),
    )

    return ReportDocument(
        title=(
            "Blacklight Windows "
            "Post-Compromise Configuration Comparison"
        ),
        sections=(
            _build_comparison_identity_section(
                baseline,
                current,
            ),
            platform_firmware,
            tpm,
            virtualization,
            wake_on_lan,
            tcp_listeners,
            network_connection_profiles,
            firewall_profiles,
            firewall_rules,
            services,
            scheduled_tasks,
            wmi_subscriptions,
            run_keys,
            startup_entries,
            privileged_access,
            openssh,
            rdp,
            winrm,
            technician_review,
        ),
        groups=(
            ReportGroup(
                title="Overview",
                section_titles=(
                    "Comparison Identity",
                ),
            ),
            ReportGroup(
                title="Platform Security & Firmware",
                section_titles=(
                    "BIOS / UEFI & Secure Boot Changes",
                    "TPM Changes",
                    "Virtualization & VBS Changes",
                    "Wake-on-LAN Changes",
                ),
            ),
            ReportGroup(
                title="Network & Firewall",
                section_titles=(
                    "TCP Listener Changes",
                    "Network Connection Profile Changes",
                    "Firewall Profile Changes",
                    "Firewall Rule Changes",
                ),
            ),
            ReportGroup(
                title="Services & Persistence",
                section_titles=(
                    "Service Changes",
                    "Scheduled Task Changes",
                    "WMI Subscription Changes",
                    "Run Key Changes",
                    "Startup Entry Changes",
                ),
            ),
            ReportGroup(
                title="Remote Access",
                section_titles=(
                    "Remote Access - OpenSSH",
                    "Remote Access - RDP",
                    (
                        "Remote Access - WinRM / "
                        "PowerShell Remoting"
                    ),
                ),
            ),
            ReportGroup(
                title="Access & Security",
                section_titles=(
                    "Privileged Access Changes",
                ),
            ),
            ReportGroup(
                title="Technician Review",
                section_titles=(
                    "Technician Review",
                ),
            ),
        ),
    )
