import unittest

from blacklight.core.firewall_egress_analysis import (
    analyze_outbound_rule_policy,
)
from blacklight.core.firewall_egress_context import (
    OutboundPolicyContext,
)
from blacklight.core.matching import MatchResult
from blacklight.models.firewall import FirewallRuleSnapshot


def _rule(
    profiles,
    *,
    direction="Outbound",
):
    return FirewallRuleSnapshot(
        rule_name="TestRule",
        display_name="Test Rule",
        direction=direction,
        action="Allow",
        enabled=True,
        profiles=profiles,
    )


def _context(
    name,
    active,
    *,
    enabled=True,
    outbound="Allow",
):
    return OutboundPolicyContext(
        profile_name=name,
        active=active,
        enabled=enabled,
        default_outbound_action=outbound,
    )


class FirewallEgressAnalysisTests(unittest.TestCase):
    def test_active_public_context_is_attached(self):
        result = analyze_outbound_rule_policy(
            _rule(("Public",)),
            (
                _context(
                    "Public",
                    True,
                ),
            ),
        )

        self.assertEqual(
            result.profile_applicability,
            MatchResult.MATCH,
        )
        self.assertEqual(
            len(result.applicable_contexts),
            1,
        )
        self.assertEqual(
            result.applicable_contexts[
                0
            ].profile_name,
            "Public",
        )

    def test_inactive_private_scope_has_no_context(self):
        result = analyze_outbound_rule_policy(
            _rule(("Private",)),
            (
                _context(
                    "Private",
                    False,
                ),
                _context(
                    "Public",
                    True,
                ),
            ),
        )

        self.assertEqual(
            result.profile_applicability,
            MatchResult.NO_MATCH,
        )
        self.assertEqual(
            result.applicable_contexts,
            (),
        )

    def test_any_scope_uses_active_context(self):
        result = analyze_outbound_rule_policy(
            _rule(("Any",)),
            (
                _context(
                    "Public",
                    True,
                ),
            ),
        )

        self.assertEqual(
            result.profile_applicability,
            MatchResult.MATCH,
        )
        self.assertEqual(
            result.applicable_contexts[
                0
            ].profile_name,
            "Public",
        )

    def test_only_matching_active_context_is_attached(self):
        result = analyze_outbound_rule_policy(
            _rule(("Public",)),
            (
                _context(
                    "Private",
                    True,
                    outbound="Block",
                ),
                _context(
                    "Public",
                    True,
                    outbound="Allow",
                ),
            ),
        )

        self.assertEqual(
            len(result.applicable_contexts),
            1,
        )
        self.assertEqual(
            result.applicable_contexts[
                0
            ].profile_name,
            "Public",
        )
        self.assertEqual(
            result.applicable_contexts[
                0
            ].default_outbound_action,
            "Allow",
        )

    def test_unknown_scope_preserves_unknown(self):
        result = analyze_outbound_rule_policy(
            _rule(("FutureProfile",)),
            (
                _context(
                    "Public",
                    True,
                ),
            ),
        )

        self.assertEqual(
            result.profile_applicability,
            MatchResult.UNKNOWN,
        )
        self.assertEqual(
            result.applicable_contexts,
            (),
        )

    def test_disabled_firewall_state_is_preserved(self):
        result = analyze_outbound_rule_policy(
            _rule(("Public",)),
            (
                _context(
                    "Public",
                    True,
                    enabled=False,
                ),
            ),
        )

        self.assertEqual(
            result.profile_applicability,
            MatchResult.MATCH,
        )
        self.assertFalse(
            result.applicable_contexts[
                0
            ].enabled
        )

    def test_inbound_rule_is_rejected(self):
        with self.assertRaises(ValueError):
            analyze_outbound_rule_policy(
                _rule(
                    ("Public",),
                    direction="Inbound",
                ),
                (
                    _context(
                        "Public",
                        True,
                    ),
                ),
            )


if __name__ == "__main__":
    unittest.main()
