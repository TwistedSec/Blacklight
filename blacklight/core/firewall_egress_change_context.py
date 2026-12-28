from dataclasses import dataclass, field

from blacklight.core.firewall_egress_analysis import (
    analyze_outbound_rule_policy,
)
from blacklight.core.firewall_egress_change_analysis import (
    analyze_outbound_rule_change,
)
from blacklight.core.firewall_egress_context import (
    OutboundPolicyContext,
)
from blacklight.core.firewall_egress_relationship import (
    OutboundRuleContextRelationship,
    outbound_policy_relationship,
)
from blacklight.core.matching import MatchResult
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.firewall import FirewallRuleComparison


@dataclass(frozen=True)
class OutboundRuleChangeContext:
    status: ComparisonStatus
    rule_name: str

    baseline_applicability: MatchResult | None
    current_applicability: MatchResult | None

    baseline_enabled: bool | None
    current_enabled: bool | None

    baseline_relationships: tuple[
        OutboundRuleContextRelationship,
        ...
    ] = field(default_factory=tuple)

    current_relationships: tuple[
        OutboundRuleContextRelationship,
        ...
    ] = field(default_factory=tuple)

    policy_context_changed: bool = False


def _relationships_for_rule(
    rule,
    contexts: tuple[
        OutboundPolicyContext,
        ...
    ],
) -> tuple[
    OutboundRuleContextRelationship,
    ...
]:
    if rule is None:
        return ()

    analysis = analyze_outbound_rule_policy(
        rule,
        contexts,
    )

    relationships = tuple(
        outbound_policy_relationship(
            rule,
            context,
        )
        for context
        in analysis.applicable_contexts
    )

    return tuple(
        sorted(
            relationships,
            key=lambda item: (
                item.profile_name.casefold(),
                item.relationship.value,
            ),
        )
    )


def analyze_outbound_rule_change_context(
    comparison: FirewallRuleComparison,
    baseline_contexts: tuple[
        OutboundPolicyContext,
        ...
    ],
    current_contexts: tuple[
        OutboundPolicyContext,
        ...
    ],
) -> OutboundRuleChangeContext:
    change = analyze_outbound_rule_change(
        comparison,
        baseline_contexts,
        current_contexts,
    )

    baseline_relationships = (
        _relationships_for_rule(
            comparison.baseline,
            baseline_contexts,
        )
    )

    current_relationships = (
        _relationships_for_rule(
            comparison.current,
            current_contexts,
        )
    )

    baseline_signature = (
        change.baseline_applicability,
        change.baseline_enabled,
        baseline_relationships,
    )

    current_signature = (
        change.current_applicability,
        change.current_enabled,
        current_relationships,
    )

    return OutboundRuleChangeContext(
        status=change.status,
        rule_name=change.rule_name,
        baseline_applicability=(
            change.baseline_applicability
        ),
        current_applicability=(
            change.current_applicability
        ),
        baseline_enabled=(
            change.baseline_enabled
        ),
        current_enabled=(
            change.current_enabled
        ),
        baseline_relationships=(
            baseline_relationships
        ),
        current_relationships=(
            current_relationships
        ),
        policy_context_changed=(
            baseline_signature
            != current_signature
        ),
    )
