import unittest

from blacklight.core.firewall_inbound_context import (
    InboundPolicyContext,
)
from blacklight.core.firewall_inbound_listener_analysis import (
    analyze_listener_inbound_policy,
)
from blacklight.core.firewall_inbound_relationship import (
    InboundPolicyRelationship,
)
from blacklight.core.matching import MatchResult
from blacklight.models.correlation import (
    ListenerFirewallCorrelation,
)
from blacklight.models.firewall import FirewallRuleSnapshot
from blacklight.models.network import (
    ListenerExposure,
    ListenerSnapshot,
)


def _listener():
    return ListenerSnapshot(
        local_address="0.0.0.0",
        local_port=8080,
        exposure=ListenerExposure.ALL_INTERFACES,
        process_id=1000,
        process_name="example.exe",
    )


def _rule(
    name="TestRule",
    *,
    profiles=("Public",),
):
    return FirewallRuleSnapshot(
        rule_name=name,
        display_name=name,
        direction="Inbound",
        action="Allow",
        enabled=True,
        profiles=profiles,
        protocol="TCP",
        local_ports=("8080",),
    )


def _context(
    name,
    active,
    *,
    enabled=True,
    inbound="Block",
):
    return InboundPolicyContext(
        profile_name=name,
        active=active,
        enabled=enabled,
        default_inbound_action=inbound,
    )


def _correlation(
    *,
    matched=(),
    unresolved=(),
):
    return ListenerFirewallCorrelation(
        listener=_listener(),
        condition_matched_rules=matched,
        unresolved_rules=unresolved,
    )


class FirewallInboundListenerAnalysisTests(
    unittest.TestCase
):
    def test_public_matched_rule_gets_active_policy_context(self):
        rule = _rule()

        result = analyze_listener_inbound_policy(
            _correlation(
                matched=(rule,),
            ),
            (
                _context(
                    "Public",
                    True,
                ),
            ),
        )

        self.assertEqual(
            result.listener,
            _listener(),
        )
        self.assertEqual(
            len(result.matched_rule_analyses),
            1,
        )

        analysis = result.matched_rule_analyses[0]

        self.assertEqual(
            analysis.profile_applicability,
            MatchResult.MATCH,
        )
        self.assertEqual(
            analysis.relationships[0].relationship,
            InboundPolicyRelationship.
            EXPLICIT_ALLOW_DEFAULT_BLOCK,
        )

    def test_inactive_private_scope_does_not_match_active_public(self):
        rule = _rule(
            profiles=("Private",),
        )

        result = analyze_listener_inbound_policy(
            _correlation(
                matched=(rule,),
            ),
            (
                _context("Private", False),
                _context("Public", True),
            ),
        )

        analysis = result.matched_rule_analyses[0]

        self.assertEqual(
            analysis.profile_applicability,
            MatchResult.NO_MATCH,
        )
        self.assertEqual(
            analysis.relationships,
            (),
        )

    def test_any_scope_uses_all_active_profiles(self):
        rule = _rule(
            profiles=("Any",),
        )

        result = analyze_listener_inbound_policy(
            _correlation(
                matched=(rule,),
            ),
            (
                _context("Private", True),
                _context("Public", True),
            ),
        )

        relationships = (
            result.matched_rule_analyses[
                0
            ].relationships
        )

        self.assertEqual(
            tuple(
                item.profile_name
                for item in relationships
            ),
            (
                "Private",
                "Public",
            ),
        )

    def test_disabled_firewall_is_preserved(self):
        rule = _rule()

        result = analyze_listener_inbound_policy(
            _correlation(
                matched=(rule,),
            ),
            (
                _context(
                    "Public",
                    True,
                    enabled=False,
                ),
            ),
        )

        relationship = (
            result.matched_rule_analyses[
                0
            ].relationships[0]
        )

        self.assertEqual(
            relationship.relationship,
            InboundPolicyRelationship.
            FIREWALL_DISABLED,
        )

    def test_unknown_rule_profile_preserves_unknown(self):
        rule = _rule(
            profiles=("FutureProfile",),
        )

        result = analyze_listener_inbound_policy(
            _correlation(
                matched=(rule,),
            ),
            (
                _context("Public", True),
            ),
        )

        analysis = result.matched_rule_analyses[0]

        self.assertEqual(
            analysis.profile_applicability,
            MatchResult.UNKNOWN,
        )
        self.assertEqual(
            analysis.relationships,
            (),
        )

    def test_unresolved_rules_are_preserved_separately(self):
        unresolved = _rule(
            "UnresolvedRule"
        )

        result = analyze_listener_inbound_policy(
            _correlation(
                unresolved=(unresolved,),
            ),
            (
                _context("Public", True),
            ),
        )

        self.assertEqual(
            result.matched_rule_analyses,
            (),
        )
        self.assertEqual(
            result.unresolved_rules,
            (unresolved,),
        )

    def test_no_matched_rules_returns_empty_analysis(self):
        result = analyze_listener_inbound_policy(
            _correlation(),
            (
                _context("Public", True),
            ),
        )

        self.assertEqual(
            result.matched_rule_analyses,
            (),
        )
        self.assertEqual(
            result.unresolved_rules,
            (),
        )

    def test_multiple_matched_rules_are_preserved(self):
        first = _rule("RuleOne")
        second = _rule("RuleTwo")

        result = analyze_listener_inbound_policy(
            _correlation(
                matched=(
                    first,
                    second,
                ),
            ),
            (
                _context("Public", True),
            ),
        )

        self.assertEqual(
            tuple(
                item.rule.rule_name
                for item
                in result.matched_rule_analyses
            ),
            (
                "RuleOne",
                "RuleTwo",
            ),
        )


if __name__ == "__main__":
    unittest.main()
