import unittest

from blacklight.core.firewall_egress import (
    compare_outbound_firewall_rules,
    get_outbound_firewall_rules,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.firewall import FirewallRuleSnapshot


def _rule(
    name,
    *,
    direction="Outbound",
    action="Allow",
    enabled=True,
    program=None,
    remote_ports=(),
):
    return FirewallRuleSnapshot(
        rule_name=name,
        display_name=name,
        direction=direction,
        action=action,
        enabled=enabled,
        protocol="TCP",
        program=program,
        remote_ports=remote_ports,
    )


class FirewallEgressTests(unittest.TestCase):
    def test_only_outbound_rules_are_returned(self):
        outbound = _rule(
            "OutboundRule",
            direction="Outbound",
        )
        inbound = _rule(
            "InboundRule",
            direction="Inbound",
        )

        results = get_outbound_firewall_rules(
            (
                inbound,
                outbound,
            )
        )

        self.assertEqual(
            results,
            (outbound,),
        )

    def test_direction_match_is_case_insensitive(self):
        rule = _rule(
            "OutboundRule",
            direction="outBOUND",
        )

        results = get_outbound_firewall_rules(
            (rule,)
        )

        self.assertEqual(
            results,
            (rule,),
        )

    def test_added_outbound_rule_is_detected(self):
        current = _rule(
            "NewOutboundRule"
        )

        comparisons = (
            compare_outbound_firewall_rules(
                baseline_rules=(),
                current_rules=(current,),
            )
        )

        self.assertEqual(
            len(comparisons),
            1,
        )
        self.assertEqual(
            comparisons[0].status,
            ComparisonStatus.ADDED,
        )

    def test_modified_outbound_rule_is_detected(self):
        baseline = _rule(
            "ApplicationRule",
            program=r"C:\Old\app.exe",
            remote_ports=("443",),
        )
        current = _rule(
            "ApplicationRule",
            program=r"C:\New\app.exe",
            remote_ports=("8443",),
        )

        comparisons = (
            compare_outbound_firewall_rules(
                baseline_rules=(baseline,),
                current_rules=(current,),
            )
        )

        self.assertEqual(
            len(comparisons),
            1,
        )
        self.assertEqual(
            comparisons[0].status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            comparisons[0].changed_fields,
            (
                "remote_ports",
                "program",
            ),
        )

    def test_inbound_changes_do_not_appear_in_egress_comparison(self):
        baseline = _rule(
            "InboundRule",
            direction="Inbound",
            remote_ports=("80",),
        )
        current = _rule(
            "InboundRule",
            direction="Inbound",
            remote_ports=("443",),
        )

        comparisons = (
            compare_outbound_firewall_rules(
                baseline_rules=(baseline,),
                current_rules=(current,),
            )
        )

        self.assertEqual(
            comparisons,
            (),
        )


if __name__ == "__main__":
    unittest.main()
