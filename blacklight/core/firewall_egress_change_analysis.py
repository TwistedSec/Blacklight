from dataclasses import dataclass

from blacklight.core.firewall_egress_applicability import (
    outbound_rule_profile_applicability,
)
from blacklight.core.firewall_egress_context import (
    OutboundPolicyContext,
)
from blacklight.core.matching import MatchResult
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.firewall import FirewallRuleComparison


@dataclass(frozen=True)
class OutboundRuleChangeAnalysis:
    status: ComparisonStatus
    rule_name: str

    baseline_applicability: MatchResult | None
    current_applicability: MatchResult | None

    baseline_enabled: bool | None
    current_enabled: bool | None


def analyze_outbound_rule_change(
    comparison: FirewallRuleComparison,
    baseline_contexts: tuple[
        OutboundPolicyContext,
        ...
    ],
    current_contexts: tuple[
        OutboundPolicyContext,
        ...
    ],
) -> OutboundRuleChangeAnalysis:
    baseline = comparison.baseline
    current = comparison.current

    if (
        baseline is not None
        and baseline.direction.casefold()
        != "outbound"
    ):
        raise ValueError(
            "Outbound change analysis requires "
            "outbound firewall rules."
        )

    if (
        current is not None
        and current.direction.casefold()
        != "outbound"
    ):
        raise ValueError(
            "Outbound change analysis requires "
            "outbound firewall rules."
        )

    baseline_applicability = None
    baseline_enabled = None

    if baseline is not None:
        baseline_applicability = (
            outbound_rule_profile_applicability(
                baseline,
                baseline_contexts,
            )
        )
        baseline_enabled = baseline.enabled

    current_applicability = None
    current_enabled = None

    if current is not None:
        current_applicability = (
            outbound_rule_profile_applicability(
                current,
                current_contexts,
            )
        )
        current_enabled = current.enabled

    return OutboundRuleChangeAnalysis(
        status=comparison.status,
        rule_name=comparison.rule_name,
        baseline_applicability=(
            baseline_applicability
        ),
        current_applicability=(
            current_applicability
        ),
        baseline_enabled=baseline_enabled,
        current_enabled=current_enabled,
    )
