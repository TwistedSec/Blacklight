from blacklight.core.change_reference import (
    ComparisonChangeReferences,
    firewall_profile_change_references,
    firewall_rule_change_references,
    network_connection_profile_change_references,
    openssh_authorized_key_change_references,
    openssh_capability_change_references,
    openssh_config_change_references,
    privileged_access_change_references,
    rdp_change_references,
    run_key_change_references,
    startup_entry_change_references,
    service_change_references,
    scheduled_task_change_references,
    tcp_listener_change_references,
    wmi_event_binding_change_references,
    wmi_event_consumer_change_references,
    wmi_event_filter_change_references,
    validate_categorized_review_annotations,
    winrm_configuration_change_references,
    winrm_listener_change_references,
    winrm_plugin_change_references,
)
from blacklight.core.firewall_compare import (
    compare_firewall_profile_sets,
    compare_firewall_rule_sets,
    get_firewall_changes,
    get_firewall_profile_changes,
)
from blacklight.core.network_connection_profile_compare import (
    compare_network_connection_profile_sets,
    get_network_connection_profile_changes,
)
from blacklight.core.openssh_scan_analysis import (
    analyze_openssh_scan_change,
)
from blacklight.core.privileged_access_scan_analysis import (
    analyze_privileged_access_change,
)
from blacklight.core.rdp_scan_analysis import (
    analyze_rdp_scan_change,
)
from blacklight.core.run_key_scan_analysis import (
    analyze_run_key_scan_change,
    get_run_key_scan_changes,
)
from blacklight.core.startup_entry_scan_analysis import (
    analyze_startup_entry_scan_change,
    get_startup_entry_scan_changes,
)
from blacklight.core.service_scan_analysis import (
    analyze_service_scan_change,
    get_service_meaningful_changes,
)
from blacklight.core.scheduled_task_scan_analysis import (
    analyze_scheduled_task_scan_change,
    get_scheduled_task_meaningful_changes,
)
from blacklight.core.listener_scan_analysis import (
    analyze_listener_scan_change,
    get_listener_meaningful_changes,
)
from blacklight.core.wmi_subscription_scan_analysis import (
    analyze_wmi_subscription_scan_change,
    get_wmi_subscription_scan_changes,
)
from blacklight.core.winrm_scan_analysis import (
    analyze_winrm_scan_change,
)
from blacklight.models.review import (
    ComparisonReview,
)
from blacklight.models.scan import ScanSnapshot


def comparison_change_references(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ComparisonChangeReferences:
    if (
        baseline.metadata.machine_id
        != current.metadata.machine_id
    ):
        raise ValueError(
            "Comparison requires scans from "
            "the same machine."
        )

    firewall_rules = None

    firewall_rules_available = not any(
        error.collector == "firewall_rules"
        for error in (
            baseline.collection_errors
            + current.collection_errors
        )
    )

    if firewall_rules_available:
        firewall_rules = get_firewall_changes(
            compare_firewall_rule_sets(
                baseline.firewall_rules,
                current.firewall_rules,
            )
        )

    firewall_profiles = None

    firewall_profiles_available = not any(
        error.collector == "firewall_profiles"
        for error in (
            baseline.collection_errors
            + current.collection_errors
        )
    )

    if firewall_profiles_available:
        firewall_profiles = (
            get_firewall_profile_changes(
                compare_firewall_profile_sets(
                    baseline.firewall_profiles,
                    current.firewall_profiles,
                )
            )
        )

    network_connection_profiles = None

    network_connection_profiles_available = not any(
        error.collector
        == "network_connection_profiles"
        for error in (
            baseline.collection_errors
            + current.collection_errors
        )
    )

    if network_connection_profiles_available:
        network_connection_profiles = (
            get_network_connection_profile_changes(
                compare_network_connection_profile_sets(
                    baseline.network_connection_profiles,
                    current.network_connection_profiles,
                )
            )
        )

    run_keys = None

    run_keys_available = not any(
        error.collector == "run_keys"
        for error in (
            baseline.collection_errors
            + current.collection_errors
        )
    )

    if run_keys_available:
        run_keys = get_run_key_scan_changes(
            analyze_run_key_scan_change(
                baseline,
                current,
            )
        )

    startup_entries = None

    startup_entries_available = not any(
        error.collector == "startup_entries"
        for error in (
            baseline.collection_errors
            + current.collection_errors
        )
    )

    if startup_entries_available:
        startup_entries = (
            get_startup_entry_scan_changes(
                analyze_startup_entry_scan_change(
                    baseline,
                    current,
                )
            )
        )

    services = None

    services_available = not any(
        error.collector == "services"
        for error in (
            baseline.collection_errors
            + current.collection_errors
        )
    )

    if services_available:
        services = get_service_meaningful_changes(
            analyze_service_scan_change(
                baseline,
                current,
            )
        )

    scheduled_tasks = None

    scheduled_tasks_available = not any(
        error.collector == "scheduled_tasks"
        for error in (
            baseline.collection_errors
            + current.collection_errors
        )
    )

    if scheduled_tasks_available:
        scheduled_tasks = (
            get_scheduled_task_meaningful_changes(
                analyze_scheduled_task_scan_change(
                    baseline,
                    current,
                )
            )
        )

    wmi_event_filters = None
    wmi_event_consumers = None
    wmi_event_bindings = None

    wmi_subscriptions_available = not any(
        error.collector == "wmi_subscriptions"
        for error in (
            baseline.collection_errors
            + current.collection_errors
        )
    )

    if wmi_subscriptions_available:
        wmi_changes = (
            get_wmi_subscription_scan_changes(
                analyze_wmi_subscription_scan_change(
                    baseline,
                    current,
                )
            )
        )

        wmi_event_filters = wmi_changes.filters
        wmi_event_consumers = wmi_changes.consumers
        wmi_event_bindings = wmi_changes.bindings

    tcp_listeners = None

    tcp_listeners_available = not any(
        error.collector == "tcp_listeners"
        for error in (
            baseline.collection_errors
            + current.collection_errors
        )
    )

    if tcp_listeners_available:
        tcp_listeners = (
            get_listener_meaningful_changes(
                analyze_listener_scan_change(
                    baseline,
                    current,
                )
            )
        )

    openssh = analyze_openssh_scan_change(
        baseline,
        current,
    )

    privileged_access = (
        analyze_privileged_access_change(
            baseline,
            current,
        )
    )

    rdp = analyze_rdp_scan_change(
        baseline,
        current,
    )

    winrm = analyze_winrm_scan_change(
        baseline,
        current,
    )

    return ComparisonChangeReferences(
        privileged_access=(
            privileged_access_change_references(
                privileged_access
            )
        ),
        rdp=rdp_change_references(
            rdp
        ),
        openssh_capabilities=(
            openssh_capability_change_references(
                openssh
            )
        ),
        openssh_config=(
            openssh_config_change_references(
                openssh
            )
        ),
        openssh_authorized_keys=(
            openssh_authorized_key_change_references(
                openssh
            )
        ),
        winrm_configuration=(
            winrm_configuration_change_references(
                winrm
            )
        ),
        winrm_listeners=(
            winrm_listener_change_references(
                winrm
            )
        ),
        winrm_plugins=(
            winrm_plugin_change_references(
                winrm
            )
        ),
        firewall_profiles=(
            firewall_profile_change_references(
                firewall_profiles
            )
        ),
        firewall_rules=(
            firewall_rule_change_references(
                firewall_rules
            )
        ),
        network_connection_profiles=(
            network_connection_profile_change_references(
                network_connection_profiles
            )
        ),
        run_keys=(
            run_key_change_references(
                run_keys
            )
        ),
        startup_entries=(
            startup_entry_change_references(
                startup_entries
            )
        ),
        services=(
            service_change_references(
                services
            )
        ),
        scheduled_tasks=(
            scheduled_task_change_references(
                scheduled_tasks
            )
        ),
        tcp_listeners=(
            tcp_listener_change_references(
                tcp_listeners
            )
        ),
        wmi_event_filters=(
            wmi_event_filter_change_references(
                wmi_event_filters
            )
        ),
        wmi_event_consumers=(
            wmi_event_consumer_change_references(
                wmi_event_consumers
            )
        ),
        wmi_event_bindings=(
            wmi_event_binding_change_references(
                wmi_event_bindings
            )
        ),
    )


def validate_comparison_review(
    review: ComparisonReview,
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> None:
    if (
        baseline.metadata.machine_id
        != current.metadata.machine_id
    ):
        raise ValueError(
            "Comparison review requires scans "
            "from the same machine."
        )

    if (
        review.machine_id
        != baseline.metadata.machine_id
    ):
        raise ValueError(
            "Review machine ID does not match "
            "the comparison."
        )

    if (
        review.baseline_scan_id
        != baseline.metadata.scan_id
    ):
        raise ValueError(
            "Review baseline scan ID does not "
            "match the comparison."
        )

    if (
        review.current_scan_id
        != current.metadata.scan_id
    ):
        raise ValueError(
            "Review current scan ID does not "
            "match the comparison."
        )

    references = (
        comparison_change_references(
            baseline,
            current,
        )
    )

    validate_categorized_review_annotations(
        review,
        references,
    )
