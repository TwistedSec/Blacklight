from dataclasses import dataclass

from blacklight.core.openssh_scan_analysis import (
    OpenSshScanAnalysis,
)
from blacklight.core.privileged_access_scan_analysis import (
    PrivilegedAccessScanAnalysis,
)
from blacklight.core.rdp_scan_analysis import (
    RdpScanAnalysis,
)
from blacklight.core.run_key_scan_analysis import (
    RunKeyScanChange,
)
from blacklight.core.startup_entry_scan_analysis import (
    StartupEntryScanChange,
)
from blacklight.core.service_scan_analysis import (
    ServiceScanChange,
)
from blacklight.core.scheduled_task_scan_analysis import (
    ScheduledTaskScanChange,
)
from blacklight.core.listener_scan_analysis import (
    ListenerScanChange,
)
from blacklight.models.wmi_subscription import (
    WmiEventBindingComparison,
    WmiEventConsumerComparison,
    WmiEventFilterComparison,
)
from blacklight.core.winrm_scan_analysis import (
    WinRmScanAnalysis,
)
from blacklight.models.firewall import (
    FirewallProfileComparison,
    FirewallRuleComparison,
)
from blacklight.models.local_group import (
    LocalGroupComparison,
    LocalGroupMemberComparison,
)
from blacklight.models.network import (
    NetworkConnectionProfileComparison,
)
from blacklight.models.review import (
    ChangeReference,
    ComparisonReview,
)


PRIVILEGED_ACCESS_GROUP_CATEGORY = (
    "privileged_access.group"
)

PRIVILEGED_ACCESS_MEMBERSHIP_CATEGORY = (
    "privileged_access.membership"
)

RDP_CONFIGURATION_CATEGORY = (
    "remote_access.rdp.configuration"
)

OPENSSH_CAPABILITY_CATEGORY = (
    "remote_access.openssh.capability"
)

OPENSSH_CONFIG_CATEGORY = (
    "remote_access.openssh.config"
)

OPENSSH_AUTHORIZED_KEY_CATEGORY = (
    "remote_access.openssh.authorized_key_location"
)

WINRM_CONFIGURATION_CATEGORY = (
    "remote_access.winrm.configuration"
)

WINRM_LISTENER_CATEGORY = (
    "remote_access.winrm.listener"
)

WINRM_PLUGIN_CATEGORY = (
    "remote_access.winrm.plugin"
)

FIREWALL_PROFILE_CATEGORY = (
    "firewall.profile"
)

FIREWALL_RULE_CATEGORY = (
    "firewall.rule"
)

NETWORK_CONNECTION_PROFILE_CATEGORY = (
    "network.connection_profile"
)

RUN_KEY_CATEGORY = (
    "persistence.run_key"
)

STARTUP_ENTRY_CATEGORY = (
    "persistence.startup_entry"
)

SERVICE_CATEGORY = (
    "system.service"
)

SCHEDULED_TASK_CATEGORY = (
    "persistence.scheduled_task"
)

TCP_LISTENER_CATEGORY = (
    "network.tcp_listener"
)

WMI_EVENT_FILTER_CATEGORY = (
    "persistence.wmi_event_filter"
)

WMI_EVENT_CONSUMER_CATEGORY = (
    "persistence.wmi_event_consumer"
)

WMI_EVENT_BINDING_CATEGORY = (
    "persistence.wmi_event_binding"
)


_PRIVILEGED_ACCESS_CATEGORIES = frozenset(
    {
        PRIVILEGED_ACCESS_GROUP_CATEGORY,
        PRIVILEGED_ACCESS_MEMBERSHIP_CATEGORY,
    }
)


@dataclass(frozen=True)
class ComparisonChangeReferences:
    privileged_access: (
        tuple[ChangeReference, ...] | None
    )
    rdp: tuple[ChangeReference, ...] | None

    openssh_capabilities: (
        tuple[ChangeReference, ...] | None
    ) = None

    openssh_config: (
        tuple[ChangeReference, ...] | None
    ) = None

    openssh_authorized_keys: (
        tuple[ChangeReference, ...] | None
    ) = None

    winrm_configuration: (
        tuple[ChangeReference, ...] | None
    ) = None

    winrm_listeners: (
        tuple[ChangeReference, ...] | None
    ) = None

    winrm_plugins: (
        tuple[ChangeReference, ...] | None
    ) = None

    firewall_profiles: (
        tuple[ChangeReference, ...] | None
    ) = None

    firewall_rules: (
        tuple[ChangeReference, ...] | None
    ) = None

    network_connection_profiles: (
        tuple[ChangeReference, ...] | None
    ) = None

    run_keys: (
        tuple[ChangeReference, ...] | None
    ) = None

    startup_entries: (
        tuple[ChangeReference, ...] | None
    ) = None

    services: (
        tuple[ChangeReference, ...] | None
    ) = None

    scheduled_tasks: (
        tuple[ChangeReference, ...] | None
    ) = None

    tcp_listeners: (
        tuple[ChangeReference, ...] | None
    ) = None

    wmi_event_filters: (
        tuple[ChangeReference, ...] | None
    ) = None

    wmi_event_consumers: (
        tuple[ChangeReference, ...] | None
    ) = None

    wmi_event_bindings: (
        tuple[ChangeReference, ...] | None
    ) = None

    def for_category(
        self,
        category: str,
    ) -> tuple[ChangeReference, ...] | None:
        if category in _PRIVILEGED_ACCESS_CATEGORIES:
            return self.privileged_access

        if category == RDP_CONFIGURATION_CATEGORY:
            return self.rdp

        if category == OPENSSH_CAPABILITY_CATEGORY:
            return self.openssh_capabilities

        if category == OPENSSH_CONFIG_CATEGORY:
            return self.openssh_config

        if category == OPENSSH_AUTHORIZED_KEY_CATEGORY:
            return self.openssh_authorized_keys

        if category == WINRM_CONFIGURATION_CATEGORY:
            return self.winrm_configuration

        if category == WINRM_LISTENER_CATEGORY:
            return self.winrm_listeners

        if category == WINRM_PLUGIN_CATEGORY:
            return self.winrm_plugins

        if category == FIREWALL_PROFILE_CATEGORY:
            return self.firewall_profiles

        if category == FIREWALL_RULE_CATEGORY:
            return self.firewall_rules

        if category == NETWORK_CONNECTION_PROFILE_CATEGORY:
            return self.network_connection_profiles

        if category == RUN_KEY_CATEGORY:
            return self.run_keys

        if category == STARTUP_ENTRY_CATEGORY:
            return self.startup_entries

        if category == SERVICE_CATEGORY:
            return self.services

        if category == SCHEDULED_TASK_CATEGORY:
            return self.scheduled_tasks

        if category == TCP_LISTENER_CATEGORY:
            return self.tcp_listeners

        if category == WMI_EVENT_FILTER_CATEGORY:
            return self.wmi_event_filters

        if category == WMI_EVENT_CONSUMER_CATEGORY:
            return self.wmi_event_consumers

        if category == WMI_EVENT_BINDING_CATEGORY:
            return self.wmi_event_bindings

        raise ValueError(
            "Unsupported review annotation "
            f"category: {category}"
        )


def privileged_access_group_reference(
    comparison: LocalGroupComparison,
) -> ChangeReference:
    return ChangeReference(
        category=PRIVILEGED_ACCESS_GROUP_CATEGORY,
        identity=(
            comparison.group_sid.upper(),
        ),
    )


def privileged_access_membership_reference(
    comparison: LocalGroupMemberComparison,
) -> ChangeReference:
    return ChangeReference(
        category=(
            PRIVILEGED_ACCESS_MEMBERSHIP_CATEGORY
        ),
        identity=(
            comparison.group_sid.upper(),
            comparison.member_sid.upper(),
        ),
    )


def privileged_access_change_references(
    analysis: PrivilegedAccessScanAnalysis,
) -> tuple[ChangeReference, ...] | None:
    if analysis.group_comparisons is None:
        return None

    group_changes = tuple(
        comparison
        for comparison in (
            analysis.changes
            if analysis.changes is not None
            else ()
        )
        if (
            comparison.baseline is None
            or comparison.current is None
            or comparison.changed_fields
        )
    )

    membership_changes = (
        analysis.membership_changes
        if analysis.membership_changes
        is not None
        else ()
    )

    return (
        tuple(
            privileged_access_group_reference(
                comparison
            )
            for comparison in group_changes
        )
        + tuple(
            privileged_access_membership_reference(
                comparison
            )
            for comparison
            in membership_changes
        )
    )


def rdp_change_references(
    analysis: RdpScanAnalysis,
) -> tuple[ChangeReference, ...] | None:
    comparison = analysis.configuration

    if comparison is None:
        return None

    if not comparison.changed_fields:
        return ()

    return (
        ChangeReference(
            category=RDP_CONFIGURATION_CATEGORY,
            identity=("configuration",),
        ),
    )


def openssh_capability_change_references(
    analysis: OpenSshScanAnalysis,
) -> tuple[ChangeReference, ...] | None:
    if analysis.capabilities is None:
        return None

    changes = tuple(
        comparison
        for comparison in analysis.capabilities
        if (
            comparison.baseline is None
            or comparison.current is None
            or comparison.changed_fields
        )
    )

    return tuple(
        ChangeReference(
            category=OPENSSH_CAPABILITY_CATEGORY,
            identity=(
                comparison
                .capability_name
                .casefold(),
            ),
        )
        for comparison in changes
    )


def openssh_config_change_references(
    analysis: OpenSshScanAnalysis,
) -> tuple[ChangeReference, ...] | None:
    comparison = analysis.server_config

    if comparison is None:
        return None

    if not comparison.changed_fields:
        return ()

    return (
        ChangeReference(
            category=OPENSSH_CONFIG_CATEGORY,
            identity=("sshd_config",),
        ),
    )


def openssh_authorized_key_change_references(
    analysis: OpenSshScanAnalysis,
) -> tuple[ChangeReference, ...] | None:
    if (
        analysis.authorized_key_locations
        is None
    ):
        return None

    changes = tuple(
        comparison
        for comparison
        in analysis.authorized_key_locations
        if (
            comparison.baseline is None
            or comparison.current is None
            or comparison.changed_fields
        )
    )

    return tuple(
        ChangeReference(
            category=(
                OPENSSH_AUTHORIZED_KEY_CATEGORY
            ),
            identity=(
                comparison.scope.casefold(),
                (
                    comparison.user_sid.casefold()
                    if comparison.user_sid
                    else "<none>"
                ),
                comparison.path.casefold(),
            ),
        )
        for comparison in changes
    )


def winrm_configuration_change_references(
    analysis: WinRmScanAnalysis,
) -> tuple[ChangeReference, ...] | None:
    comparison = analysis.configuration

    if comparison is None:
        return None

    if not comparison.changed_fields:
        return ()

    return (
        ChangeReference(
            category=WINRM_CONFIGURATION_CATEGORY,
            identity=("configuration",),
        ),
    )


def winrm_listener_change_references(
    analysis: WinRmScanAnalysis,
) -> tuple[ChangeReference, ...] | None:
    if analysis.listeners is None:
        return None

    changes = tuple(
        comparison
        for comparison in analysis.listeners
        if (
            comparison.baseline is None
            or comparison.current is None
            or comparison.changed_fields
        )
    )

    return tuple(
        ChangeReference(
            category=WINRM_LISTENER_CATEGORY,
            identity=(
                comparison.registry_name.casefold(),
            ),
        )
        for comparison in changes
    )


def winrm_plugin_change_references(
    analysis: WinRmScanAnalysis,
) -> tuple[ChangeReference, ...] | None:
    if (
        analysis.powershell_remoting_plugins
        is None
    ):
        return None

    changes = tuple(
        comparison
        for comparison
        in analysis.powershell_remoting_plugins
        if (
            comparison.baseline is None
            or comparison.current is None
            or comparison.changed_fields
        )
    )

    return tuple(
        ChangeReference(
            category=WINRM_PLUGIN_CATEGORY,
            identity=(
                comparison.registry_name.casefold(),
            ),
        )
        for comparison in changes
    )


def firewall_profile_change_references(
    comparisons: tuple[
        FirewallProfileComparison,
        ...
    ]
    | None,
) -> tuple[ChangeReference, ...] | None:
    if comparisons is None:
        return None

    return tuple(
        ChangeReference(
            category=FIREWALL_PROFILE_CATEGORY,
            identity=(
                comparison.profile_name.casefold(),
            ),
        )
        for comparison in comparisons
        if (
            comparison.baseline is None
            or comparison.current is None
            or comparison.changed_fields
        )
    )


def network_connection_profile_change_references(
    comparisons: tuple[
        NetworkConnectionProfileComparison,
        ...
    ]
    | None,
) -> tuple[ChangeReference, ...] | None:
    if comparisons is None:
        return None

    return tuple(
        ChangeReference(
            category=NETWORK_CONNECTION_PROFILE_CATEGORY,
            identity=(
                str(
                    comparison.interface_index
                ),
                comparison.interface_alias.casefold(),
            ),
        )
        for comparison in comparisons
    )


def run_key_change_references(
    changes: tuple[
        RunKeyScanChange,
        ...
    ]
    | None,
) -> tuple[ChangeReference, ...] | None:
    if changes is None:
        return None

    return tuple(
        ChangeReference(
            category=RUN_KEY_CATEGORY,
            identity=(
                change.comparison.scope.casefold(),
                (
                    change.comparison.user_sid.casefold()
                    if change.comparison.user_sid
                    else "<none>"
                ),
                change.comparison.registry_view.casefold(),
                change.comparison.key_name.casefold(),
                change.comparison.value_name.casefold(),
            ),
        )
        for change in changes
    )


def startup_entry_change_references(
    changes: tuple[
        StartupEntryScanChange,
        ...
    ]
    | None,
) -> tuple[ChangeReference, ...] | None:
    if changes is None:
        return None

    return tuple(
        ChangeReference(
            category=STARTUP_ENTRY_CATEGORY,
            identity=(
                change.comparison.scope.casefold(),
                (
                    change.comparison.user_sid.casefold()
                    if change.comparison.user_sid
                    else "<none>"
                ),
                change.comparison.entry_path.casefold(),
            ),
        )
        for change in changes
    )


def service_change_references(
    changes: tuple[
        ServiceScanChange,
        ...
    ]
    | None,
) -> tuple[ChangeReference, ...] | None:
    if changes is None:
        return None

    return tuple(
        ChangeReference(
            category=SERVICE_CATEGORY,
            identity=(
                change.comparison.service_name.casefold(),
            ),
        )
        for change in changes
    )


def scheduled_task_change_references(
    changes: tuple[
        ScheduledTaskScanChange,
        ...
    ]
    | None,
) -> tuple[ChangeReference, ...] | None:
    if changes is None:
        return None

    return tuple(
        ChangeReference(
            category=SCHEDULED_TASK_CATEGORY,
            identity=(
                change.comparison.task_path.casefold(),
                change.comparison.task_name.casefold(),
            ),
        )
        for change in changes
    )


def wmi_event_filter_change_references(
    changes: tuple[
        WmiEventFilterComparison,
        ...
    ]
    | None,
) -> tuple[ChangeReference, ...] | None:
    if changes is None:
        return None

    return tuple(
        ChangeReference(
            category=WMI_EVENT_FILTER_CATEGORY,
            identity=(
                change.subscription_namespace.casefold(),
                change.name.casefold(),
            ),
        )
        for change in changes
    )


def wmi_event_consumer_change_references(
    changes: tuple[
        WmiEventConsumerComparison,
        ...
    ]
    | None,
) -> tuple[ChangeReference, ...] | None:
    if changes is None:
        return None

    return tuple(
        ChangeReference(
            category=WMI_EVENT_CONSUMER_CATEGORY,
            identity=(
                change.subscription_namespace.casefold(),
                change.consumer_class.casefold(),
                change.name.casefold(),
            ),
        )
        for change in changes
    )


def wmi_event_binding_change_references(
    changes: tuple[
        WmiEventBindingComparison,
        ...
    ]
    | None,
) -> tuple[ChangeReference, ...] | None:
    if changes is None:
        return None

    return tuple(
        ChangeReference(
            category=WMI_EVENT_BINDING_CATEGORY,
            identity=(
                change.subscription_namespace.casefold(),
                change.filter_reference.casefold(),
                change.consumer_reference.casefold(),
            ),
        )
        for change in changes
    )


def tcp_listener_change_references(
    changes: tuple[
        ListenerScanChange,
        ...
    ]
    | None,
) -> tuple[ChangeReference, ...] | None:
    if changes is None:
        return None

    return tuple(
        ChangeReference(
            category=TCP_LISTENER_CATEGORY,
            identity=(
                change.comparison.local_address.casefold(),
                str(change.comparison.local_port),
            ),
        )
        for change in changes
    )


def firewall_rule_change_references(
    comparisons: tuple[
        FirewallRuleComparison,
        ...
    ]
    | None,
) -> tuple[ChangeReference, ...] | None:
    if comparisons is None:
        return None

    return tuple(
        ChangeReference(
            category=FIREWALL_RULE_CATEGORY,
            identity=(
                comparison.rule_name.casefold(),
            ),
        )
        for comparison in comparisons
    )


def validate_review_annotations(
    review: ComparisonReview,
    available_references: (
        tuple[ChangeReference, ...] | None
    ),
) -> None:
    if not review.annotations:
        return

    if available_references is None:
        raise ValueError(
            "Review annotations cannot be "
            "validated because comparison "
            "evidence is unavailable."
        )

    valid_references = set(
        available_references
    )

    for annotation in review.annotations:
        reference = (
            annotation.change_reference
        )

        if reference not in valid_references:
            raise ValueError(
                "Review annotation does not "
                "reference a current comparison "
                "change."
            )


def validate_categorized_review_annotations(
    review: ComparisonReview,
    references: ComparisonChangeReferences,
) -> None:
    for annotation in review.annotations:
        reference = annotation.change_reference

        channel_references = (
            references.for_category(
                reference.category
            )
        )

        if channel_references is None:
            raise ValueError(
                "Review annotation cannot be "
                "validated because evidence for "
                "its comparison category is "
                "unavailable."
            )

        if reference not in channel_references:
            raise ValueError(
                "Review annotation does not "
                "reference a current comparison "
                "change."
            )
