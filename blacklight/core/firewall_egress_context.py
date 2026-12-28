from dataclasses import dataclass, field

from blacklight.core.firewall_profile_context import (
    derive_firewall_profile_usage,
)
from blacklight.models.firewall import FirewallProfileSnapshot
from blacklight.models.network import (
    NetworkConnectionProfileSnapshot,
)


@dataclass(frozen=True)
class OutboundPolicyContext:
    profile_name: str
    active: bool | None
    enabled: bool
    default_outbound_action: str | None

    interface_aliases: tuple[str, ...] = field(
        default_factory=tuple
    )


def derive_outbound_policy_context(
    firewall_profiles: tuple[
        FirewallProfileSnapshot,
        ...
    ],
    network_profiles: tuple[
        NetworkConnectionProfileSnapshot,
        ...
    ],
) -> tuple[OutboundPolicyContext, ...]:
    usage = derive_firewall_profile_usage(
        tuple(
            profile.profile_name
            for profile in firewall_profiles
        ),
        network_profiles,
    )

    usage_by_name = {
        item.profile_name.casefold(): item
        for item in usage
    }

    results = []

    for profile in firewall_profiles:
        profile_usage = usage_by_name.get(
            profile.profile_name.casefold()
        )

        if profile_usage is None:
            active = None
            interface_aliases = ()
        else:
            active = profile_usage.active
            interface_aliases = (
                profile_usage.interface_aliases
            )

        results.append(
            OutboundPolicyContext(
                profile_name=profile.profile_name,
                active=active,
                enabled=profile.enabled,
                default_outbound_action=(
                    profile.default_outbound_action
                ),
                interface_aliases=interface_aliases,
            )
        )

    return tuple(results)


def get_active_outbound_policy_context(
    contexts: tuple[
        OutboundPolicyContext,
        ...
    ],
) -> tuple[OutboundPolicyContext, ...]:
    return tuple(
        context
        for context in contexts
        if context.active is True
    )
