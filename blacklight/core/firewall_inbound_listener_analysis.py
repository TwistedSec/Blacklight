from dataclasses import dataclass, field

from blacklight.core.firewall_inbound_applicability import (
    inbound_rule_profile_applicability,
)
from blacklight.core.firewall_inbound_context import (
    InboundPolicyContext,
)
from blacklight.core.firewall_inbound_relationship import (
    InboundRuleContextRelationship,
    inbound_policy_relationship,
)
from blacklight.core.matching import MatchResult
from blacklight.models.correlation import (
    ListenerFirewallCorrelation,
)
from blacklight.models.firewall import FirewallRuleSnapshot
from blacklight.models.network import ListenerSnapshot


@dataclass(frozen=True)
class InboundMatchedRulePolicyAnalysis:
    rule: FirewallRuleSnapshot
    profile_applicability: MatchResult

    relationships: tuple[
        InboundRuleContextRelationship,
        ...
    ] = field(default_factory=tuple)


@dataclass(frozen=True)
class ListenerInboundPolicyAnalysis:
    listener: ListenerSnapshot

    matched_rule_analyses: tuple[
        InboundMatchedRulePolicyAnalysis,
        ...
    ] = field(default_factory=tuple)

    unresolved_rules: tuple[
        FirewallRuleSnapshot,
        ...
    ] = field(default_factory=tuple)


def _active_contexts_for_rule(
    rule: FirewallRuleSnapshot,
    contexts: tuple[
        InboundPolicyContext,
        ...
    ],
) -> tuple[InboundPolicyContext, ...]:
    normalized_profiles = {
        profile.strip().casefold()
        for profile in rule.profiles
        if profile.strip()
    }

    active_contexts = tuple(
        context
        for context in contexts
        if context.active is True
    )

    if "any" in normalized_profiles:
        return tuple(
            sorted(
                active_contexts,
                key=lambda item: item.profile_name.casefold(),
            )
        )

    return tuple(
        sorted(
            (
                context
                for context in active_contexts
                if (
                    context.profile_name.casefold()
                    in normalized_profiles
                )
            ),
            key=lambda item: item.profile_name.casefold(),
        )
    )


def analyze_listener_inbound_policy(
    correlation: ListenerFirewallCorrelation,
    contexts: tuple[
        InboundPolicyContext,
        ...
    ],
) -> ListenerInboundPolicyAnalysis:
    analyses = []

    for rule in correlation.condition_matched_rules:
        applicability = (
            inbound_rule_profile_applicability(
                rule,
                contexts,
            )
        )

        relationships = tuple(
            inbound_policy_relationship(
                rule,
                context,
            )
            for context in _active_contexts_for_rule(
                rule,
                contexts,
            )
        )

        analyses.append(
            InboundMatchedRulePolicyAnalysis(
                rule=rule,
                profile_applicability=applicability,
                relationships=relationships,
            )
        )

    return ListenerInboundPolicyAnalysis(
        listener=correlation.listener,
        matched_rule_analyses=tuple(analyses),
        unresolved_rules=correlation.unresolved_rules,
    )
