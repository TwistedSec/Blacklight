from blacklight.core.firewall_inbound_context import (
    InboundPolicyContext,
)
from blacklight.core.matching import MatchResult
from blacklight.models.firewall import FirewallRuleSnapshot


def inbound_rule_profile_applicability(
    rule: FirewallRuleSnapshot,
    contexts: tuple[
        InboundPolicyContext,
        ...
    ],
) -> MatchResult:
    if rule.direction.casefold() != "inbound":
        raise ValueError(
            "Inbound profile applicability requires "
            "an inbound firewall rule."
        )

    if not rule.profiles:
        return MatchResult.UNKNOWN

    normalized_profiles = {
        profile.strip().casefold()
        for profile in rule.profiles
        if profile.strip()
    }

    if not normalized_profiles:
        return MatchResult.UNKNOWN

    if not contexts:
        return MatchResult.UNKNOWN

    if "any" in normalized_profiles:
        if any(
            context.active is True
            for context in contexts
        ):
            return MatchResult.MATCH

        if any(
            context.active is None
            for context in contexts
        ):
            return MatchResult.UNKNOWN

        return MatchResult.NO_MATCH

    contexts_by_name = {
        context.profile_name.casefold(): context
        for context in contexts
    }

    saw_unknown = False
    saw_known_profile = False

    for profile_name in normalized_profiles:
        context = contexts_by_name.get(
            profile_name
        )

        if context is None:
            saw_unknown = True
            continue

        saw_known_profile = True

        if context.active is True:
            return MatchResult.MATCH

        if context.active is None:
            saw_unknown = True

    if saw_unknown:
        return MatchResult.UNKNOWN

    if saw_known_profile:
        return MatchResult.NO_MATCH

    return MatchResult.UNKNOWN
