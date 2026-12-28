from blacklight.core.matching import (
    MatchResult,
    interface_match,
    interface_type_constraint_match,
    local_address_match,
    package_constraint_match,
    port_match,
    profile_match,
    program_match,
    protocol_match,
    remote_scope_is_broad,
    rule_identity_constraint_match,
    security_constraint_match,
    service_match,
)
from blacklight.models.correlation import (
    ListenerAssessment,
    ListenerCorrelationSummary,
    ListenerFirewallCorrelation,
)
from blacklight.models.firewall import FirewallRuleSnapshot
from blacklight.models.network import ListenerExposure, ListenerSnapshot


def _join_rule_values(values: tuple[str, ...]) -> str | None:
    if not values:
        return None

    return ",".join(values)


def evaluate_firewall_rule_for_listener(
    listener: ListenerSnapshot,
    rule: FirewallRuleSnapshot,
    system_addresses: list[str] | None = None,
    package_install_locations: dict[str, list[str]] | None = None,
) -> MatchResult:
    if not rule.enabled:
        return MatchResult.NO_MATCH

    if rule.direction.lower() != "inbound":
        return MatchResult.NO_MATCH

    if rule.action.lower() != "allow":
        return MatchResult.NO_MATCH

    results = (
        protocol_match(rule.protocol),
        port_match(
            _join_rule_values(rule.local_ports),
            listener.local_port,
        ),
        program_match(
            rule.program,
            listener.process_path,
            listener.process_name,
        ),
        package_constraint_match(
            rule.package,
            rule.package_family_name,
            listener.process_path,
            package_install_locations,
        ),
        service_match(
            rule.service,
            list(listener.services),
        ),
        profile_match(
            _join_rule_values(rule.profiles),
            list(listener.profiles),
        ),
        local_address_match(
            _join_rule_values(rule.local_addresses),
            listener.local_address,
            system_addresses,
        ),
        interface_match(
            _join_rule_values(rule.interfaces),
            list(listener.interfaces),
        ),
        interface_type_constraint_match(
            _join_rule_values(rule.interface_types),
        ),
        rule_identity_constraint_match(
            rule.owner,
            listener.process_user_sid,
        ),
        security_constraint_match(
            rule.authentication,
            rule.encryption,
            rule.local_user,
            rule.remote_user,
            rule.remote_machine,
            rule.override_block_rules,
        ),
    )

    if MatchResult.NO_MATCH in results:
        return MatchResult.NO_MATCH

    if MatchResult.UNKNOWN in results:
        return MatchResult.UNKNOWN

    return MatchResult.MATCH



def correlate_listener_firewall_rules(
    listener: ListenerSnapshot,
    rules: tuple[FirewallRuleSnapshot, ...],
    system_addresses: list[str] | None = None,
    package_install_locations: dict[str, list[str]] | None = None,
) -> ListenerFirewallCorrelation:
    if listener.exposure == ListenerExposure.LOOPBACK_ONLY:
        return ListenerFirewallCorrelation(
            listener=listener,
        )

    matched_rules: list[FirewallRuleSnapshot] = []
    broad_scope_rules: list[FirewallRuleSnapshot] = []
    strong_process_rules: list[FirewallRuleSnapshot] = []
    unresolved_rules: list[FirewallRuleSnapshot] = []

    for rule in rules:
        result = evaluate_firewall_rule_for_listener(
            listener,
            rule,
            system_addresses=system_addresses,
            package_install_locations=package_install_locations,
        )

        if result == MatchResult.MATCH:
            matched_rules.append(rule)

            if remote_scope_is_broad(
                _join_rule_values(rule.remote_addresses)
            ):
                broad_scope_rules.append(rule)

            if (
                rule.program is not None
                and rule.program.strip()
                and rule.program.strip().lower()
                not in {"any", "*", "system"}
                and listener.process_path is not None
                and listener.process_path.strip()
                and listener.process_path.lower()
                not in {
                    "unavailable",
                    "access denied or unavailable",
                }
                and program_match(
                    rule.program,
                    listener.process_path,
                    listener.process_name,
                )
                == MatchResult.MATCH
            ):
                strong_process_rules.append(rule)

            continue

        if result == MatchResult.UNKNOWN:
            unresolved_rules.append(rule)
            continue

        if result == MatchResult.NO_MATCH:
            continue

        raise ValueError(
            f"Unsupported match result: {result}"
        )

    return ListenerFirewallCorrelation(
        listener=listener,
        condition_matched_rules=tuple(matched_rules),
        broad_scope_rules=tuple(broad_scope_rules),
        strong_process_rules=tuple(strong_process_rules),
        unresolved_rules=tuple(unresolved_rules),
    )






def classify_listener_correlation(
    correlation: ListenerFirewallCorrelation,
) -> ListenerAssessment:
    if correlation.listener.exposure == ListenerExposure.LOOPBACK_ONLY:
        return ListenerAssessment.NOT_EVALUATED

    if not correlation.condition_matched_rules:
        if correlation.unresolved_rules:
            return ListenerAssessment.UNRESOLVED

        return ListenerAssessment.NO_MATCH

    if correlation.broad_scope_rules:
        return ListenerAssessment.BROAD

    return ListenerAssessment.LIMITED




def summarize_listener_correlations(
    correlations: tuple[ListenerFirewallCorrelation, ...],
) -> ListenerCorrelationSummary:
    network_exposed = 0
    loopback = 0

    broad = 0
    limited = 0
    unresolved = 0
    no_match = 0

    strong_process = 0

    for correlation in correlations:
        assessment = classify_listener_correlation(
            correlation
        )

        if assessment == ListenerAssessment.NOT_EVALUATED:
            loopback += 1
            continue

        network_exposed += 1

        if assessment == ListenerAssessment.BROAD:
            broad += 1
        elif assessment == ListenerAssessment.LIMITED:
            limited += 1
        elif assessment == ListenerAssessment.UNRESOLVED:
            unresolved += 1
        elif assessment == ListenerAssessment.NO_MATCH:
            no_match += 1
        else:
            raise ValueError(
                f"Unsupported listener assessment: "
                f"{assessment.value}"
            )

        if correlation.strong_process_rules:
            strong_process += 1

    return ListenerCorrelationSummary(
        network_exposed=network_exposed,
        loopback=loopback,
        broad=broad,
        limited=limited,
        unresolved=unresolved,
        no_match=no_match,
        strong_process=strong_process,
    )
