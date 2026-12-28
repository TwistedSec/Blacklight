from blacklight.core.firewall_egress import (
    compare_outbound_firewall_rules,
)
from blacklight.core.firewall_egress_change_context import (
    OutboundRuleChangeContext,
    analyze_outbound_rule_change_context,
)
from blacklight.core.firewall_egress_context import (
    derive_outbound_policy_context,
)
from blacklight.models.scan import ScanSnapshot


def analyze_outbound_scan_change(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> tuple[OutboundRuleChangeContext, ...]:
    if (
        baseline.metadata.machine_id
        != current.metadata.machine_id
    ):
        raise ValueError(
            "Outbound scan comparison requires "
            "scans from the same machine."
        )

    baseline_contexts = derive_outbound_policy_context(
        baseline.firewall_profiles,
        baseline.network_connection_profiles,
    )

    current_contexts = derive_outbound_policy_context(
        current.firewall_profiles,
        current.network_connection_profiles,
    )

    comparisons = compare_outbound_firewall_rules(
        baseline.firewall_rules,
        current.firewall_rules,
    )

    return tuple(
        analyze_outbound_rule_change_context(
            comparison,
            baseline_contexts,
            current_contexts,
        )
        for comparison in comparisons
    )


def get_outbound_policy_context_changes(
    analyses: tuple[
        OutboundRuleChangeContext,
        ...
    ],
) -> tuple[OutboundRuleChangeContext, ...]:
    return tuple(
        analysis
        for analysis in analyses
        if analysis.policy_context_changed
    )



def get_outbound_scan_changes(
    analyses: tuple[
        OutboundRuleChangeContext,
        ...
    ],
) -> tuple[OutboundRuleChangeContext, ...]:
    return tuple(
        analysis
        for analysis in analyses
        if (
            analysis.status.value
            != "Unchanged"
            or analysis.policy_context_changed
        )
    )
