from blacklight.core.firewall_compare import (
    compare_firewall_rule_sets,
)
from blacklight.models.firewall import (
    FirewallRuleComparison,
    FirewallRuleSnapshot,
)


def get_outbound_firewall_rules(
    rules: tuple[FirewallRuleSnapshot, ...],
) -> tuple[FirewallRuleSnapshot, ...]:
    return tuple(
        rule
        for rule in rules
        if rule.direction.casefold() == "outbound"
    )


def compare_outbound_firewall_rules(
    baseline_rules: tuple[FirewallRuleSnapshot, ...],
    current_rules: tuple[FirewallRuleSnapshot, ...],
) -> tuple[FirewallRuleComparison, ...]:
    return compare_firewall_rule_sets(
        get_outbound_firewall_rules(
            baseline_rules
        ),
        get_outbound_firewall_rules(
            current_rules
        ),
    )
