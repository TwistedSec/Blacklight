from dataclasses import dataclass, field

from blacklight.core.firewall_egress_applicability import (
    outbound_rule_profile_applicability,
)
from blacklight.core.firewall_egress_context import (
    OutboundPolicyContext,
)
from blacklight.core.matching import MatchResult
from blacklight.models.firewall import FirewallRuleSnapshot


@dataclass(frozen=True)
class OutboundRulePolicyAnalysis:
    rule_name: str
    profile_applicability: MatchResult

    applicable_contexts: tuple[
        OutboundPolicyContext,
        ...
    ] = field(default_factory=tuple)


def _normalized_rule_profiles(
    rule: FirewallRuleSnapshot,
) -> set[str]:
    return {
        profile.strip().casefold()
        for profile in rule.profiles
        if profile.strip()
    }


def analyze_outbound_rule_policy(
    rule: FirewallRuleSnapshot,
    contexts: tuple[
        OutboundPolicyContext,
        ...
    ],
) -> OutboundRulePolicyAnalysis:
    if rule.direction.casefold() != "outbound":
        raise ValueError(
            "Outbound policy analysis requires "
            "an outbound firewall rule."
        )

    applicability = (
        outbound_rule_profile_applicability(
            rule,
            contexts,
        )
    )

    normalized_profiles = (
        _normalized_rule_profiles(rule)
    )

    applicable_contexts = []

    for context in contexts:
        if context.active is not True:
            continue

        if "any" in normalized_profiles:
            applicable_contexts.append(
                context
            )
            continue

        if (
            context.profile_name.casefold()
            in normalized_profiles
        ):
            applicable_contexts.append(
                context
            )

    return OutboundRulePolicyAnalysis(
        rule_name=rule.rule_name,
        profile_applicability=applicability,
        applicable_contexts=tuple(
            applicable_contexts
        ),
    )
