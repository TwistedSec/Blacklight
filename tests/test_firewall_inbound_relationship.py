import unittest

from blacklight.core.firewall_inbound_context import (
    InboundPolicyContext,
)
from blacklight.core.firewall_inbound_relationship import (
    InboundPolicyRelationship,
    inbound_policy_relationship,
)
from blacklight.models.firewall import FirewallRuleSnapshot


def _rule(
    action,
    *,
    direction="Inbound",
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
    inbound,
    *,
    enabled=True,
    active=True,
):
    return InboundPolicyContext(
        profile_name="Public",
        active=active,
        enabled=enabled,
        default_inbound_action=inbound,
    )


class FirewallInboundRelationshipTests(
    unittest.TestCase
):
    def test_allow_under_default_allow(self):
        result = inbound_policy_relationship(
            _rule("Allow"),
            _context("Allow"),
        )

        self.assertEqual(
            result.relationship,
            InboundPolicyRelationship.
            EXPLICIT_ALLOW_DEFAULT_ALLOW,
        )

    def test_allow_under_default_block(self):
        result = inbound_policy_relationship(
            _rule("Allow"),
            _context("Block"),
        )

        self.assertEqual(
            result.relationship,
            InboundPolicyRelationship.
            EXPLICIT_ALLOW_DEFAULT_BLOCK,
        )

    def test_block_under_default_allow(self):
        result = inbound_policy_relationship(
            _rule("Block"),
            _context("Allow"),
        )

        self.assertEqual(
            result.relationship,
            InboundPolicyRelationship.
            EXPLICIT_BLOCK_DEFAULT_ALLOW,
        )

    def test_block_under_default_block(self):
        result = inbound_policy_relationship(
            _rule("Block"),
            _context("Block"),
        )

        self.assertEqual(
            result.relationship,
            InboundPolicyRelationship.
            EXPLICIT_BLOCK_DEFAULT_BLOCK,
        )

    def test_disabled_firewall_is_preserved(self):
        result = inbound_policy_relationship(
            _rule("Allow"),
            _context(
                "Block",
                enabled=False,
            ),
        )

        self.assertEqual(
            result.relationship,
            InboundPolicyRelationship.
            FIREWALL_DISABLED,
        )
        self.assertFalse(
            result.firewall_enabled
        )

    def test_unknown_default_action_is_unknown(self):
        result = inbound_policy_relationship(
            _rule("Allow"),
            _context(None),
        )

        self.assertEqual(
            result.relationship,
            InboundPolicyRelationship.UNKNOWN,
        )

    def test_unknown_rule_action_is_unknown(self):
        result = inbound_policy_relationship(
            _rule("FutureAction"),
            _context("Block"),
        )

        self.assertEqual(
            result.relationship,
            InboundPolicyRelationship.UNKNOWN,
        )

    def test_inactive_context_is_rejected(self):
        with self.assertRaises(ValueError):
            inbound_policy_relationship(
                _rule("Allow"),
                _context(
                    "Block",
                    active=False,
                ),
            )

    def test_outbound_rule_is_rejected(self):
        with self.assertRaises(ValueError):
            inbound_policy_relationship(
                _rule(
                    "Allow",
                    direction="Outbound",
                ),
                _context("Block"),
            )


if __name__ == "__main__":
    unittest.main()
