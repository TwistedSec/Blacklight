import unittest

from blacklight.core.firewall_egress_applicability import (
    outbound_rule_profile_applicability,
)
from blacklight.core.firewall_egress_context import (
    OutboundPolicyContext,
)
from blacklight.core.matching import MatchResult
from blacklight.models.firewall import FirewallRuleSnapshot


def _rule(
    profiles,
):
    return FirewallRuleSnapshot(
        rule_name="TestRule",
        display_name="Test Rule",
        direction="Outbound",
        action="Allow",
        enabled=True,
        profiles=profiles,
    )


def _context(
    name,
    active,
    *,
    enabled=True,
):
    return OutboundPolicyContext(
        profile_name=name,
        active=active,
        enabled=enabled,
        default_outbound_action="Allow",
    )


class FirewallEgressApplicabilityTests(
    unittest.TestCase
):
    def test_specific_active_profile_matches(self):
        result = outbound_rule_profile_applicability(
            _rule(("Public",)),
            (
                _context(
                    "Public",
                    True,
                ),
            ),
        )

        self.assertEqual(
            result,
            MatchResult.MATCH,
        )

    def test_inactive_profile_does_not_match(self):
        result = outbound_rule_profile_applicability(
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
            result,
            MatchResult.NO_MATCH,
        )

    def test_multiple_scopes_match_when_one_is_active(self):
        result = outbound_rule_profile_applicability(
            _rule(
                (
                    "Domain",
                    "Public",
                )
            ),
            (
                _context(
                    "Domain",
                    False,
                ),
                _context(
                    "Public",
                    True,
                ),
            ),
        )

        self.assertEqual(
            result,
            MatchResult.MATCH,
        )

    def test_any_matches_when_a_profile_is_active(self):
        result = outbound_rule_profile_applicability(
            _rule(("Any",)),
            (
                _context(
                    "Public",
                    True,
                ),
            ),
        )

        self.assertEqual(
            result,
            MatchResult.MATCH,
        )

    def test_unknown_rule_profile_preserves_unknown(self):
        result = outbound_rule_profile_applicability(
            _rule(("FutureProfile",)),
            (
                _context(
                    "Public",
                    True,
                ),
            ),
        )

        self.assertEqual(
            result,
            MatchResult.UNKNOWN,
        )

    def test_empty_rule_profile_scope_is_unknown(self):
        result = outbound_rule_profile_applicability(
            _rule(()),
            (
                _context(
                    "Public",
                    True,
                ),
            ),
        )

        self.assertEqual(
            result,
            MatchResult.UNKNOWN,
        )

    def test_uncertain_active_state_preserves_unknown(self):
        result = outbound_rule_profile_applicability(
            _rule(("Public",)),
            (
                _context(
                    "Public",
                    None,
                ),
            ),
        )

        self.assertEqual(
            result,
            MatchResult.UNKNOWN,
        )

    def test_missing_policy_context_is_unknown(self):
        result = outbound_rule_profile_applicability(
            _rule(("Public",)),
            (),
        )

        self.assertEqual(
            result,
            MatchResult.UNKNOWN,
        )

    def test_profile_matching_is_case_insensitive(self):
        result = outbound_rule_profile_applicability(
            _rule(("pUbLiC",)),
            (
                _context(
                    "Public",
                    True,
                ),
            ),
        )

        self.assertEqual(
            result,
            MatchResult.MATCH,
        )


if __name__ == "__main__":
    unittest.main()
