import unittest

from blacklight.core.firewall_egress_change_context import (
    analyze_outbound_rule_change_context,
)
from blacklight.core.firewall_egress_context import (
    OutboundPolicyContext,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.firewall import (
    FirewallRuleComparison,
    FirewallRuleSnapshot,
)


def _rule(
    *,
    profiles=("Public",),
    enabled=True,
    action="Allow",
    program=None,
):
    return FirewallRuleSnapshot(
        rule_name="TestRule",
        display_name="Test Rule",
        direction="Outbound",
        action=action,
        enabled=enabled,
        profiles=profiles,
        program=program,
    )


def _context(
    name,
    active,
    *,
    outbound="Allow",
    enabled=True,
):
    return OutboundPolicyContext(
        profile_name=name,
        active=active,
        enabled=enabled,
        default_outbound_action=outbound,
    )


def _comparison(
    baseline,
    current,
    *,
    status=ComparisonStatus.MODIFIED,
    changed_fields=(),
):
    return FirewallRuleComparison(
        status=status,
        rule_name="TestRule",
        baseline=baseline,
        current=current,
        changed_fields=changed_fields,
    )


class FirewallEgressChangeContextTests(
    unittest.TestCase
):
    def test_added_rule_changes_policy_context(self):
        result = analyze_outbound_rule_change_context(
            _comparison(
                None,
                _rule(),
                status=ComparisonStatus.ADDED,
            ),
            baseline_contexts=(),
            current_contexts=(
                _context("Public", True),
            ),
        )

        self.assertTrue(
            result.policy_context_changed
        )

    def test_removed_rule_changes_policy_context(self):
        result = analyze_outbound_rule_change_context(
            _comparison(
                _rule(),
                None,
                status=ComparisonStatus.REMOVED,
            ),
            baseline_contexts=(
                _context("Public", True),
            ),
            current_contexts=(),
        )

        self.assertTrue(
            result.policy_context_changed
        )

    def test_enabling_applicable_rule_changes_context(self):
        result = analyze_outbound_rule_change_context(
            _comparison(
                _rule(enabled=False),
                _rule(enabled=True),
                changed_fields=("enabled",),
            ),
            baseline_contexts=(
                _context("Public", True),
            ),
            current_contexts=(
                _context("Public", True),
            ),
        )

        self.assertTrue(
            result.policy_context_changed
        )

    def test_rule_becoming_applicable_changes_context(self):
        result = analyze_outbound_rule_change_context(
            _comparison(
                _rule(
                    profiles=("Private",)
                ),
                _rule(
                    profiles=("Public",)
                ),
                changed_fields=("profiles",),
            ),
            baseline_contexts=(
                _context("Private", False),
                _context("Public", True),
            ),
            current_contexts=(
                _context("Private", False),
                _context("Public", True),
            ),
        )

        self.assertTrue(
            result.policy_context_changed
        )

    def test_identical_rule_and_context_do_not_change(self):
        rule = _rule()

        result = analyze_outbound_rule_change_context(
            _comparison(
                rule,
                rule,
                status=ComparisonStatus.UNCHANGED,
            ),
            baseline_contexts=(
                _context("Public", True),
            ),
            current_contexts=(
                _context("Public", True),
            ),
        )

        self.assertFalse(
            result.policy_context_changed
        )

    def test_default_policy_change_changes_context(self):
        rule = _rule()

        result = analyze_outbound_rule_change_context(
            _comparison(
                rule,
                rule,
                status=ComparisonStatus.UNCHANGED,
            ),
            baseline_contexts=(
                _context(
                    "Public",
                    True,
                    outbound="Block",
                ),
            ),
            current_contexts=(
                _context(
                    "Public",
                    True,
                    outbound="Allow",
                ),
            ),
        )

        self.assertTrue(
            result.policy_context_changed
        )

    def test_active_profile_switch_changes_context(self):
        rule = _rule(
            profiles=("Any",)
        )

        result = analyze_outbound_rule_change_context(
            _comparison(
                rule,
                rule,
                status=ComparisonStatus.UNCHANGED,
            ),
            baseline_contexts=(
                _context("Private", True),
                _context("Public", False),
            ),
            current_contexts=(
                _context("Private", False),
                _context("Public", True),
            ),
        )

        self.assertTrue(
            result.policy_context_changed
        )

    def test_unrelated_rule_change_does_not_change_policy_context(self):
        result = analyze_outbound_rule_change_context(
            _comparison(
                _rule(
                    program=r"C:\Old\app.exe"
                ),
                _rule(
                    program=r"C:\New\app.exe"
                ),
                changed_fields=("program",),
            ),
            baseline_contexts=(
                _context("Public", True),
            ),
            current_contexts=(
                _context("Public", True),
            ),
        )

        self.assertFalse(
            result.policy_context_changed
        )


if __name__ == "__main__":
    unittest.main()
