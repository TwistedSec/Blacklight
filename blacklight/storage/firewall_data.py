from blacklight.models.firewall import FirewallRuleSnapshot


FIREWALL_TUPLE_FIELDS = {
    "profiles",
    "local_ports",
    "remote_ports",
    "local_addresses",
    "remote_addresses",
    "interfaces",
    "interface_types",
}


class FirewallDataError(ValueError):
    """Raised when stored firewall snapshot data is malformed."""


def parse_firewall_rules(
    raw_rules: object,
) -> tuple[FirewallRuleSnapshot, ...]:
    if not isinstance(raw_rules, (list, tuple)):
        raise FirewallDataError(
            "Firewall rules must be a collection."
        )

    firewall_rules = []

    for rule_data in raw_rules:
        if not isinstance(rule_data, dict):
            raise FirewallDataError(
                "Firewall rule entry is malformed."
            )

        rule_data = dict(rule_data)

        for field_name in FIREWALL_TUPLE_FIELDS:
            if field_name not in rule_data:
                continue

            field_value = rule_data[field_name]

            if not isinstance(field_value, (list, tuple)):
                raise FirewallDataError(
                    f"Firewall field '{field_name}' must be a list."
                )

            rule_data[field_name] = tuple(field_value)

        try:
            firewall_rules.append(
                FirewallRuleSnapshot(**rule_data)
            )
        except (TypeError, KeyError) as exc:
            raise FirewallDataError(
                "Firewall rule entry is malformed."
            ) from exc

    return tuple(firewall_rules)
