from dataclasses import dataclass, field

from blacklight.models.network import (
    NetworkConnectionProfileSnapshot,
)


@dataclass(frozen=True)
class FirewallProfileUsage:
    profile_name: str
    active: bool | None
    interface_aliases: tuple[str, ...] = field(
        default_factory=tuple
    )


_CATEGORY_TO_FIREWALL_PROFILE = {
    "public": "Public",
    "private": "Private",
    "domainauthenticated": "Domain",
}


def firewall_profile_name_for_network_category(
    network_category: str,
) -> str | None:
    return _CATEGORY_TO_FIREWALL_PROFILE.get(
        network_category.casefold()
    )


def derive_firewall_profile_usage(
    profile_names: tuple[str, ...],
    network_profiles: tuple[
        NetworkConnectionProfileSnapshot,
        ...
    ],
) -> tuple[FirewallProfileUsage, ...]:
    interfaces_by_profile: dict[
        str,
        list[str],
    ] = {}

    has_unknown_category = False

    for connection in network_profiles:
        profile_name = (
            firewall_profile_name_for_network_category(
                connection.network_category
            )
        )

        if profile_name is None:
            has_unknown_category = True
            continue

        interfaces_by_profile.setdefault(
            profile_name.casefold(),
            [],
        ).append(
            connection.interface_alias
        )

    results = []

    for profile_name in profile_names:
        aliases = tuple(
            sorted(
                set(
                    interfaces_by_profile.get(
                        profile_name.casefold(),
                        [],
                    )
                ),
                key=str.casefold,
            )
        )

        if aliases:
            active = True
        elif has_unknown_category:
            active = None
        else:
            active = False

        results.append(
            FirewallProfileUsage(
                profile_name=profile_name,
                active=active,
                interface_aliases=aliases,
            )
        )

    return tuple(results)
