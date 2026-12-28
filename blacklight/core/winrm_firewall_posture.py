from dataclasses import dataclass

from blacklight.core.matching import (
    MatchResult,
    port_match,
    protocol_match,
    remote_scope_is_broad,
    service_match,
)
from blacklight.models.firewall import (
    FirewallRuleSnapshot,
)
from blacklight.models.scan import ScanSnapshot
from blacklight.models.winrm import (
    WinRmListenerSnapshot,
)


@dataclass(frozen=True)
class WinRmFirewallRulePosture:
    rule: FirewallRuleSnapshot
    broad_remote_scope: bool


@dataclass(frozen=True)
class WinRmFirewallRuleRelationship:
    rule: FirewallRuleSnapshot
    endpoint_match: MatchResult
    broad_remote_scope: bool


@dataclass(frozen=True)
class WinRmConfiguredListenerFirewallPosture:
    configured_listener: WinRmListenerSnapshot

    rule_relationships: (
        tuple[
            WinRmFirewallRuleRelationship,
            ...,
        ]
        | None
    )


@dataclass(frozen=True)
class WinRmFirewallPosture:
    winrm_configuration_available: bool
    firewall_evidence_available: bool

    related_rules: (
        tuple[
            WinRmFirewallRulePosture,
            ...,
        ]
        | None
    )

    configured_listeners: (
        tuple[
            WinRmConfiguredListenerFirewallPosture,
            ...,
        ]
        | None
    )


def _join_values(
    values: tuple[str, ...],
) -> str | None:
    if not values:
        return None

    return ",".join(values)


def _collector_available(
    scan: ScanSnapshot,
    collector_name: str,
) -> bool:
    return not any(
        error.collector == collector_name
        for error in scan.collection_errors
    )


def _explicit_winrm_service(
    rule: FirewallRuleSnapshot,
) -> bool:
    if rule.service is None:
        return False

    return any(
        item.strip().casefold() == "winrm"
        for item in rule.service.split(",")
    )


def _is_named_winrm_rule(
    rule: FirewallRuleSnapshot,
) -> bool:
    rule_name = (
        rule.rule_name
        .strip()
        .casefold()
    )

    display_name = (
        rule.display_name
        .strip()
        .casefold()
    )

    return (
        rule_name.startswith("winrm-")
        or display_name.startswith(
            "windows remote management"
        )
        or _explicit_winrm_service(rule)
    )


def _remote_scope_is_broad(
    rule: FirewallRuleSnapshot,
) -> bool:
    if not rule.remote_addresses:
        return remote_scope_is_broad(None)

    return any(
        remote_scope_is_broad(address)
        for address in rule.remote_addresses
    )


def _endpoint_match(
    rule: FirewallRuleSnapshot,
    listener: WinRmListenerSnapshot,
) -> MatchResult:
    if (
        rule.direction
        .strip()
        .casefold()
        != "inbound"
    ):
        return MatchResult.NO_MATCH

    if listener.port is None:
        return MatchResult.UNKNOWN

    results = (
        protocol_match(rule.protocol),
        port_match(
            _join_values(rule.local_ports),
            listener.port,
        ),
        service_match(
            rule.service,
            ["WinRM"],
        ),
    )

    if MatchResult.NO_MATCH in results:
        return MatchResult.NO_MATCH

    if MatchResult.UNKNOWN in results:
        return MatchResult.UNKNOWN

    return MatchResult.MATCH


def _has_specific_endpoint_constraint(
    rule: FirewallRuleSnapshot,
    listener: WinRmListenerSnapshot,
) -> bool:
    service_result = service_match(
        rule.service,
        ["WinRM"],
    )

    if service_result == MatchResult.NO_MATCH:
        return False

    if _explicit_winrm_service(rule):
        return True

    if listener.port is None:
        return False

    local_ports = _join_values(
        rule.local_ports
    )

    if local_ports is None:
        return False

    if (
        local_ports
        .strip()
        .casefold()
        in {"any", "*"}
    ):
        return False

    if (
        port_match(
            local_ports,
            listener.port,
        )
        != MatchResult.MATCH
    ):
        return False

    return (
        protocol_match(rule.protocol)
        != MatchResult.NO_MATCH
    )


def _rule_is_related(
    rule: FirewallRuleSnapshot,
    listeners: tuple[
        WinRmListenerSnapshot,
        ...,
    ],
) -> bool:
    if _is_named_winrm_rule(rule):
        return True

    return any(
        _has_specific_endpoint_constraint(
            rule,
            listener,
        )
        for listener in listeners
    )


def analyze_winrm_firewall_posture(
    scan: ScanSnapshot,
) -> WinRmFirewallPosture:
    configuration = (
        scan.winrm_configuration
    )

    configuration_available = (
        configuration is not None
    )

    firewall_available = (
        _collector_available(
            scan,
            "firewall_rules",
        )
    )

    if not firewall_available:
        related_rules = None
    else:
        configured = (
            configuration.listeners
            if configuration is not None
            else ()
        )

        related_rules = tuple(
            WinRmFirewallRulePosture(
                rule=rule,
                broad_remote_scope=(
                    _remote_scope_is_broad(
                        rule
                    )
                ),
            )
            for rule in sorted(
                (
                    rule
                    for rule
                    in scan.firewall_rules
                    if _rule_is_related(
                        rule,
                        configured,
                    )
                ),
                key=lambda item: (
                    item.rule_name.casefold(),
                    item.display_name.casefold(),
                ),
            )
        )

    if configuration is None:
        configured_listeners = None
    else:
        listener_postures = []

        for listener in (
            configuration.listeners
        ):
            if related_rules is None:
                relationships = None
            else:
                relationships = tuple(
                    WinRmFirewallRuleRelationship(
                        rule=item.rule,
                        endpoint_match=(
                            _endpoint_match(
                                item.rule,
                                listener,
                            )
                        ),
                        broad_remote_scope=(
                            item.broad_remote_scope
                        ),
                    )
                    for item in related_rules
                )

            listener_postures.append(
                WinRmConfiguredListenerFirewallPosture(
                    configured_listener=listener,
                    rule_relationships=(
                        relationships
                    ),
                )
            )

        configured_listeners = tuple(
            listener_postures
        )

    return WinRmFirewallPosture(
        winrm_configuration_available=(
            configuration_available
        ),
        firewall_evidence_available=(
            firewall_available
        ),
        related_rules=related_rules,
        configured_listeners=(
            configured_listeners
        ),
    )
