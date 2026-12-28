import unittest

from blacklight.core.firewall_egress_context import (
    OutboundPolicyContext,
)
from blacklight.core.firewall_egress_relationship import (
    OutboundPolicyRelationship,
    outbound_policy_relationship,
)
from blacklight.models.firewall import FirewallRuleSnapshot


def _rule(
    action,
    *,
    direction="Outbound",
):
    return FirewallRuleSnapshot(
        rule_name="TestRule",
        display_name="Test Rule",
        direction=direction,
        action=action,
        enabled=True,
        profiles=("Public",),
    )


def _context(
    outbound,
    *,
    enabled=True,
    active=True,
):
    return OutboundPolicyContext(
        profile_name="Public",
        active=active,
        enabled=enabled,
        default_outbound_action=outbound,
    )


class FirewallEgressRelationshipTests(
    unittest.TestCase
):
    def test_allow_under_default_allow(self):
        result = outbound_policy_relationship(
            _rule("Allow"),
            _context("Allow"),
        )

        self.assertEqual(
            result.relationship,
            OutboundPolicyRelationship.
            EXPLICIT_ALLOW_DEFAULT_ALLOW,
        )

    def test_allow_under_default_block(self):
        result = outbound_policy_relationship(
            _rule("Allow"),
            _context("Block"),
        )

        self.assertEqual(
            result.relationship,
            OutboundPolicyRelationship.
            EXPLICIT_ALLOW_DEFAULT_BLOCK,
        )

    def test_block_under_default_allow(self):
        result = outbound_policy_relationship(
            _rule("Block"),
            _context("Allow"),
        )

        self.assertEqual(
            result.relationship,
            OutboundPolicyRelationship.
            EXPLICIT_BLOCK_DEFAULT_ALLOW,
        )

    def test_block_under_default_block(self):
        result = outbound_policy_relationship(
            _rule("Block"),
            _context("Block"),
        )

        self.assertEqual(
            result.relationship,
            OutboundPolicyRelationship.
            EXPLICIT_BLOCK_DEFAULT_BLOCK,
        )

    def test_disabled_firewall_is_preserved(self):
        result = outbound_policy_relationship(
            _rule("Allow"),
            _context(
                "Block",
                enabled=False,
            ),
        )

        self.assertEqual(
            result.relationship,
            OutboundPolicyRelationship.
            FIREWALL_DISABLED,
        )
        self.assertFalse(
            result.firewall_enabled
        )

    def test_unknown_default_action_is_unknown(self):
        result = outbound_policy_relationship(
            _rule("Allow"),
            _context(None),
        )

        self.assertEqual(
            result.relationship,
            OutboundPolicyRelationship.UNKNOWN,
        )

    def test_unknown_rule_action_is_unknown(self):
        result = outbound_policy_relationship(
            _rule("FutureAction"),
            _context("Allow"),
        )

        self.assertEqual(
            result.relationship,
            OutboundPolicyRelationship.UNKNOWN,
        )

    def test_inactive_context_is_rejected(self):
        with self.assertRaises(ValueError):
            outbound_policy_relationship(
                _rule("Allow"),
                _context(
                    "Allow",
                    active=False,
                ),
            )

    def test_inbound_rule_is_rejected(self):
        with self.assertRaises(ValueError):
            outbound_policy_relationship(
                _rule(
                    "Allow",
                    direction="Inbound",
                ),
                _context("Allow"),
            )


if __name__ == "__main__":
    unittest.main()
