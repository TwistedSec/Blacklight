import unittest

from blacklight.core.firewall_inbound_applicability import (
    inbound_rule_profile_applicability,
)
from blacklight.core.firewall_inbound_context import (
    InboundPolicyContext,
)
from blacklight.core.matching import MatchResult
from blacklight.models.firewall import FirewallRuleSnapshot


def _rule(
    profiles,
    *,
    direction="Inbound",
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
):
    return InboundPolicyContext(
        profile_name=name,
        active=active,
        enabled=enabled,
        default_inbound_action="Block",
    )


class FirewallInboundApplicabilityTests(
    unittest.TestCase
):
    def test_specific_active_profile_matches(self):
        result = inbound_rule_profile_applicability(
            _rule(("Public",)),
            (
                _context("Public", True),
            ),
        )

        self.assertEqual(
            result,
            MatchResult.MATCH,
        )

    def test_inactive_profile_does_not_match(self):
        result = inbound_rule_profile_applicability(
            _rule(("Private",)),
            (
                _context("Private", False),
                _context("Public", True),
            ),
        )

        self.assertEqual(
            result,
            MatchResult.NO_MATCH,
        )

    def test_multiple_scopes_match_when_one_is_active(self):
        result = inbound_rule_profile_applicability(
            _rule(
                (
                    "Domain",
                    "Public",
                )
            ),
            (
                _context("Domain", False),
                _context("Public", True),
            ),
        )

        self.assertEqual(
            result,
            MatchResult.MATCH,
        )

    def test_any_matches_when_profile_is_active(self):
        result = inbound_rule_profile_applicability(
            _rule(("Any",)),
            (
                _context("Public", True),
            ),
        )

        self.assertEqual(
            result,
            MatchResult.MATCH,
        )

    def test_unknown_rule_profile_preserves_unknown(self):
        result = inbound_rule_profile_applicability(
            _rule(("FutureProfile",)),
            (
                _context("Public", True),
            ),
        )

        self.assertEqual(
            result,
            MatchResult.UNKNOWN,
        )

    def test_empty_profile_scope_is_unknown(self):
        result = inbound_rule_profile_applicability(
            _rule(()),
            (
                _context("Public", True),
            ),
        )

        self.assertEqual(
            result,
            MatchResult.UNKNOWN,
        )

    def test_uncertain_active_state_preserves_unknown(self):
        result = inbound_rule_profile_applicability(
            _rule(("Public",)),
            (
                _context("Public", None),
            ),
        )

        self.assertEqual(
            result,
            MatchResult.UNKNOWN,
        )

    def test_matching_is_case_insensitive(self):
        result = inbound_rule_profile_applicability(
            _rule(("pUbLiC",)),
            (
                _context("Public", True),
            ),
        )

        self.assertEqual(
            result,
            MatchResult.MATCH,
        )

    def test_outbound_rule_is_rejected(self):
        with self.assertRaises(ValueError):
            inbound_rule_profile_applicability(
                _rule(
                    ("Public",),
                    direction="Outbound",
                ),
                (
                    _context("Public", True),
                ),
            )


if __name__ == "__main__":
    unittest.main()
