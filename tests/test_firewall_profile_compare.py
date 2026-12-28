import unittest

from blacklight.core.firewall_compare import (
    compare_firewall_profile,
    compare_firewall_profile_sets,
    get_firewall_profile_changes,
    summarize_firewall_profile_comparisons,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.firewall import FirewallProfileSnapshot


def _profile(
    name="Private",
    *,
    enabled=True,
    inbound="Block",
    outbound="Allow",
    log_blocked=False,
    interfaces=(),
):
    return FirewallProfileSnapshot(
        profile_name=name,
        enabled=enabled,
        default_inbound_action=inbound,
        default_outbound_action=outbound,
        log_blocked=log_blocked,
        disabled_interface_aliases=interfaces,
    )


class FirewallProfileComparisonTests(unittest.TestCase):
    def test_identical_profiles_are_unchanged(self):
        profile = _profile()

        result = compare_firewall_profile(
            profile,
            profile,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            result.changed_fields,
            (),
        )

    def test_outbound_policy_change_is_modified(self):
        baseline = _profile(
            outbound="Allow"
        )
        current = _profile(
            outbound="Block"
        )

        result = compare_firewall_profile(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("default_outbound_action",),
        )
        self.assertEqual(
            result.baseline.default_outbound_action,
            "Allow",
        )
        self.assertEqual(
            result.current.default_outbound_action,
            "Block",
        )

    def test_different_profile_names_raise_error(self):
        with self.assertRaises(ValueError):
            compare_firewall_profile(
                _profile("Private"),
                _profile("Public"),
            )

    def test_profile_names_are_case_insensitive(self):
        baseline = _profile("Private")
        current = _profile("private")

        result = compare_firewall_profile(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )

    def test_disabled_interface_order_is_ignored(self):
        baseline = _profile(
            interfaces=(
                "Ethernet 2",
                "Wi-Fi",
            )
        )
        current = _profile(
            interfaces=(
                "Wi-Fi",
                "Ethernet 2",
            )
        )

        result = compare_firewall_profile(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )

    def test_added_profile_is_detected(self):
        current = _profile("Public")

        results = compare_firewall_profile_sets(
            baseline_profiles=(),
            current_profiles=(current,),
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0].status,
            ComparisonStatus.ADDED,
        )
        self.assertIsNone(results[0].baseline)
        self.assertEqual(
            results[0].current,
            current,
        )

    def test_removed_profile_is_detected(self):
        baseline = _profile("Domain")

        results = compare_firewall_profile_sets(
            baseline_profiles=(baseline,),
            current_profiles=(),
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0].status,
            ComparisonStatus.REMOVED,
        )
        self.assertEqual(
            results[0].baseline,
            baseline,
        )
        self.assertIsNone(results[0].current)

    def test_profile_changes_are_summarized(self):
        stable = _profile("Domain")

        modified_before = _profile(
            "Private",
            outbound="Allow",
        )
        modified_after = _profile(
            "Private",
            outbound="Block",
        )

        removed = _profile("OldProfile")
        added = _profile("NewProfile")

        comparisons = compare_firewall_profile_sets(
            (
                stable,
                modified_before,
                removed,
            ),
            (
                stable,
                modified_after,
                added,
            ),
        )

        summary = (
            summarize_firewall_profile_comparisons(
                comparisons
            )
        )

        self.assertEqual(summary.added, 1)
        self.assertEqual(summary.removed, 1)
        self.assertEqual(summary.modified, 1)
        self.assertEqual(summary.unchanged, 1)
        self.assertEqual(summary.total_changes, 3)
        self.assertTrue(summary.has_changes)

    def test_change_filter_hides_unchanged_profiles(self):
        stable = _profile("Domain")

        baseline_private = _profile(
            "Private",
            log_blocked=False,
        )
        current_private = _profile(
            "Private",
            log_blocked=True,
        )

        comparisons = compare_firewall_profile_sets(
            (
                stable,
                baseline_private,
            ),
            (
                stable,
                current_private,
            ),
        )

        changes = get_firewall_profile_changes(
            comparisons
        )

        self.assertEqual(len(changes), 1)
        self.assertEqual(
            changes[0].profile_name,
            "Private",
        )
        self.assertEqual(
            changes[0].changed_fields,
            ("log_blocked",),
        )


if __name__ == "__main__":
    unittest.main()
