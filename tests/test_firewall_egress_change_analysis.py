import unittest

from blacklight.core.firewall_egress_change_analysis import (
    analyze_outbound_rule_change,
)
from blacklight.core.firewall_egress_context import (
    OutboundPolicyContext,
)
from blacklight.core.matching import MatchResult
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.firewall import (
    FirewallRuleComparison,
    FirewallRuleSnapshot,
)


def _rule(
    name="Rule",
    *,
    profiles=("Public",),
    enabled=True,
    direction="Outbound",
):
    return FirewallRuleSnapshot(
        rule_name=name,
        display_name=name,
        direction=direction,
        action="Allow",
        enabled=enabled,
        profiles=profiles,
    )


def _context(
    name,
    active,
):
    return OutboundPolicyContext(
        profile_name=name,
        active=active,
        enabled=True,
        default_outbound_action="Allow",
    )


class FirewallEgressChangeAnalysisTests(
    unittest.TestCase
):
    def test_added_rule_has_current_state_only(self):
        current = _rule()

        comparison = FirewallRuleComparison(
            status=ComparisonStatus.ADDED,
            rule_name=current.rule_name,
            baseline=None,
            current=current,
        )

        result = analyze_outbound_rule_change(
            comparison,
            baseline_contexts=(),
            current_contexts=(
                _context("Public", True),
            ),
        )

        self.assertIsNone(
            result.baseline_applicability
        )
        self.assertEqual(
            result.current_applicability,
            MatchResult.MATCH,
        )
        self.assertIsNone(
            result.baseline_enabled
        )
        self.assertTrue(
            result.current_enabled
        )

    def test_removed_rule_has_baseline_state_only(self):
        baseline = _rule()

        comparison = FirewallRuleComparison(
            status=ComparisonStatus.REMOVED,
            rule_name=baseline.rule_name,
            baseline=baseline,
            current=None,
        )

        result = analyze_outbound_rule_change(
            comparison,
            baseline_contexts=(
                _context("Public", True),
            ),
            current_contexts=(),
        )

        self.assertEqual(
            result.baseline_applicability,
            MatchResult.MATCH,
        )
        self.assertIsNone(
            result.current_applicability
        )

    def test_profile_change_can_make_rule_applicable(self):
        baseline = _rule(
            profiles=("Private",),
        )
        current = _rule(
            profiles=("Public",),
        )

        comparison = FirewallRuleComparison(
            status=ComparisonStatus.MODIFIED,
            rule_name="Rule",
            baseline=baseline,
            current=current,
            changed_fields=("profiles",),
        )

        contexts = (
            _context("Private", False),
            _context("Public", True),
        )

        result = analyze_outbound_rule_change(
            comparison,
            baseline_contexts=contexts,
            current_contexts=contexts,
        )

        self.assertEqual(
            result.baseline_applicability,
            MatchResult.NO_MATCH,
        )
        self.assertEqual(
            result.current_applicability,
            MatchResult.MATCH,
        )

    def test_profile_change_can_make_rule_inapplicable(self):
        baseline = _rule(
            profiles=("Public",),
        )
        current = _rule(
            profiles=("Private",),
        )

        comparison = FirewallRuleComparison(
            status=ComparisonStatus.MODIFIED,
            rule_name="Rule",
            baseline=baseline,
            current=current,
            changed_fields=("profiles",),
        )

        contexts = (
            _context("Private", False),
            _context("Public", True),
        )

        result = analyze_outbound_rule_change(
            comparison,
            baseline_contexts=contexts,
            current_contexts=contexts,
        )

        self.assertEqual(
            result.baseline_applicability,
            MatchResult.MATCH,
        )
        self.assertEqual(
            result.current_applicability,
            MatchResult.NO_MATCH,
        )

    def test_enabled_change_is_preserved(self):
        baseline = _rule(
            enabled=False,
        )
        current = _rule(
            enabled=True,
        )

        comparison = FirewallRuleComparison(
            status=ComparisonStatus.MODIFIED,
            rule_name="Rule",
            baseline=baseline,
            current=current,
            changed_fields=("enabled",),
        )

        contexts = (
            _context("Public", True),
        )

        result = analyze_outbound_rule_change(
            comparison,
            baseline_contexts=contexts,
            current_contexts=contexts,
        )

        self.assertFalse(
            result.baseline_enabled
        )
        self.assertTrue(
            result.current_enabled
        )
        self.assertEqual(
            result.current_applicability,
            MatchResult.MATCH,
        )

    def test_unknown_context_is_preserved(self):
        baseline = _rule()
        current = _rule()

        comparison = FirewallRuleComparison(
            status=ComparisonStatus.UNCHANGED,
            rule_name="Rule",
            baseline=baseline,
            current=current,
        )

        contexts = (
            _context("Public", None),
        )

        result = analyze_outbound_rule_change(
            comparison,
            baseline_contexts=contexts,
            current_contexts=contexts,
        )

        self.assertEqual(
            result.baseline_applicability,
            MatchResult.UNKNOWN,
        )
        self.assertEqual(
            result.current_applicability,
            MatchResult.UNKNOWN,
        )

    def test_inbound_rule_is_rejected(self):
        current = _rule(
            direction="Inbound",
        )

        comparison = FirewallRuleComparison(
            status=ComparisonStatus.ADDED,
            rule_name=current.rule_name,
            baseline=None,
            current=current,
        )

        with self.assertRaises(ValueError):
            analyze_outbound_rule_change(
                comparison,
                baseline_contexts=(),
                current_contexts=(),
            )


if __name__ == "__main__":
    unittest.main()
