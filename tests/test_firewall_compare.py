import unittest

from blacklight.core.firewall_compare import (
    compare_firewall_rule,
    compare_firewall_rule_sets,
    get_firewall_changes,
    summarize_firewall_comparisons,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.firewall import FirewallRuleSnapshot


class FirewallRuleComparisonTests(unittest.TestCase):
    def test_identical_rules_are_unchanged(self):
        baseline = FirewallRuleSnapshot(
            rule_name="WebRule",
            display_name="Web Rule",
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("8080",),
            remote_addresses=("LocalSubnet",),
        )

        current = FirewallRuleSnapshot(
            rule_name="WebRule",
            display_name="Web Rule",
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("8080",),
            remote_addresses=("LocalSubnet",),
        )

        result = compare_firewall_rule(baseline, current)

        self.assertEqual(result.status, ComparisonStatus.UNCHANGED)
        self.assertEqual(result.changed_fields, ())

    def test_remote_scope_change_is_modified(self):
        baseline = FirewallRuleSnapshot(
            rule_name="WebRule",
            display_name="Web Rule",
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("8080",),
            remote_addresses=("LocalSubnet",),
        )

        current = FirewallRuleSnapshot(
            rule_name="WebRule",
            display_name="Web Rule",
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("8080",),
            remote_addresses=("Any",),
        )

        result = compare_firewall_rule(baseline, current)

        self.assertEqual(result.status, ComparisonStatus.MODIFIED)
        self.assertEqual(result.changed_fields, ("remote_addresses",))
        self.assertEqual(
            result.baseline.remote_addresses,
            ("LocalSubnet",),
        )
        self.assertEqual(
            result.current.remote_addresses,
            ("Any",),
        )

    def test_different_rule_names_raise_error(self):
        baseline = FirewallRuleSnapshot(
            rule_name="RuleOne",
            display_name="Rule One",
            direction="Inbound",
            action="Allow",
            enabled=True,
        )

        current = FirewallRuleSnapshot(
            rule_name="RuleTwo",
            display_name="Rule Two",
            direction="Inbound",
            action="Allow",
            enabled=True,
        )

        with self.assertRaises(ValueError):
            compare_firewall_rule(baseline, current)


if __name__ == "__main__":
    unittest.main()


class FirewallRuleSetComparisonTests(unittest.TestCase):
    def test_new_rule_is_added(self):
        new_rule = FirewallRuleSnapshot(
            rule_name="NewWebRule",
            display_name="New Web Rule",
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("8080",),
            remote_addresses=("Any",),
        )

        results = compare_firewall_rule_sets(
            baseline_rules=(),
            current_rules=(new_rule,),
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].status, ComparisonStatus.ADDED)
        self.assertIsNone(results[0].baseline)
        self.assertEqual(results[0].current, new_rule)

    def test_missing_rule_is_removed(self):
        old_rule = FirewallRuleSnapshot(
            rule_name="OldRule",
            display_name="Old Rule",
            direction="Inbound",
            action="Allow",
            enabled=True,
        )

        results = compare_firewall_rule_sets(
            baseline_rules=(old_rule,),
            current_rules=(),
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].status, ComparisonStatus.REMOVED)
        self.assertEqual(results[0].baseline, old_rule)
        self.assertIsNone(results[0].current)

    def test_existing_changed_rule_is_modified(self):
        baseline_rule = FirewallRuleSnapshot(
            rule_name="WebRule",
            display_name="Web Rule",
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("8080",),
            remote_addresses=("LocalSubnet",),
        )

        current_rule = FirewallRuleSnapshot(
            rule_name="WebRule",
            display_name="Web Rule",
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("8080",),
            remote_addresses=("Any",),
        )

        results = compare_firewall_rule_sets(
            baseline_rules=(baseline_rule,),
            current_rules=(current_rule,),
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].status, ComparisonStatus.MODIFIED)
        self.assertEqual(
            results[0].changed_fields,
            ("remote_addresses",),
        )

    def test_existing_identical_rule_is_unchanged(self):
        rule = FirewallRuleSnapshot(
            rule_name="StableRule",
            display_name="Stable Rule",
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("443",),
            remote_addresses=("LocalSubnet",),
        )

        results = compare_firewall_rule_sets(
            baseline_rules=(rule,),
            current_rules=(rule,),
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].status, ComparisonStatus.UNCHANGED)
        self.assertEqual(results[0].changed_fields, ())



class FirewallComparisonSummaryTests(unittest.TestCase):
    @staticmethod
    def _rule(
        name,
        remote_addresses=("LocalSubnet",),
    ):
        return FirewallRuleSnapshot(
            rule_name=name,
            display_name=name,
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("8080",),
            remote_addresses=remote_addresses,
        )

    def test_mixed_firewall_changes_are_summarized(self):
        unchanged = tuple(
            self._rule(f"StableRule{i}")
            for i in range(5)
        )

        modified_before = self._rule(
            "ModifiedRule",
            remote_addresses=("LocalSubnet",),
        )
        modified_after = self._rule(
            "ModifiedRule",
            remote_addresses=("Any",),
        )

        removed = self._rule("RemovedRule")

        added_one = self._rule("AddedRule1")
        added_two = self._rule("AddedRule2")

        baseline_rules = (
            *unchanged,
            modified_before,
            removed,
        )

        current_rules = (
            *unchanged,
            modified_after,
            added_one,
            added_two,
        )

        comparisons = compare_firewall_rule_sets(
            baseline_rules,
            current_rules,
        )

        summary = summarize_firewall_comparisons(
            comparisons
        )

        self.assertEqual(summary.added, 2)
        self.assertEqual(summary.removed, 1)
        self.assertEqual(summary.modified, 1)
        self.assertEqual(summary.unchanged, 5)
        self.assertEqual(summary.total_changes, 4)
        self.assertTrue(summary.has_changes)

    def test_all_unchanged_firewall_rules_report_no_changes(self):
        rules = (
            self._rule("StableRule1"),
            self._rule("StableRule2"),
        )

        comparisons = compare_firewall_rule_sets(
            rules,
            rules,
        )

        summary = summarize_firewall_comparisons(
            comparisons
        )

        self.assertEqual(summary.added, 0)
        self.assertEqual(summary.removed, 0)
        self.assertEqual(summary.modified, 0)
        self.assertEqual(summary.unchanged, 2)
        self.assertEqual(summary.total_changes, 0)
        self.assertFalse(summary.has_changes)



class FirewallChangeFilterTests(unittest.TestCase):
    @staticmethod
    def _rule(
        name,
        remote_addresses=("LocalSubnet",),
    ):
        return FirewallRuleSnapshot(
            rule_name=name,
            display_name=name,
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("8080",),
            remote_addresses=remote_addresses,
        )

    def test_only_changed_rules_are_returned(self):
        unchanged = self._rule("StableRule")

        modified_before = self._rule(
            "ModifiedRule",
            remote_addresses=("LocalSubnet",),
        )
        modified_after = self._rule(
            "ModifiedRule",
            remote_addresses=("Any",),
        )

        removed = self._rule("RemovedRule")
        added = self._rule("AddedRule")

        comparisons = compare_firewall_rule_sets(
            (
                unchanged,
                modified_before,
                removed,
            ),
            (
                unchanged,
                modified_after,
                added,
            ),
        )

        changes = get_firewall_changes(comparisons)

        self.assertEqual(len(changes), 3)

        statuses = {
            change.status
            for change in changes
        }

        self.assertEqual(
            statuses,
            {
                ComparisonStatus.ADDED,
                ComparisonStatus.REMOVED,
                ComparisonStatus.MODIFIED,
            },
        )

    def test_all_unchanged_rules_return_empty_change_list(self):
        rules = (
            self._rule("StableRule1"),
            self._rule("StableRule2"),
        )

        comparisons = compare_firewall_rule_sets(
            rules,
            rules,
        )

        changes = get_firewall_changes(comparisons)

        self.assertEqual(changes, ())
