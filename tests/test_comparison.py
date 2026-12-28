import unittest

from blacklight.models.comparison import (
    ComparisonStatus,
    ComparisonSummary,
)


class ComparisonStatusTests(unittest.TestCase):
    def test_expected_values(self):
        self.assertEqual(ComparisonStatus.UNCHANGED.value, "Unchanged")
        self.assertEqual(ComparisonStatus.ADDED.value, "Added")
        self.assertEqual(ComparisonStatus.REMOVED.value, "Removed")
        self.assertEqual(ComparisonStatus.MODIFIED.value, "Modified")
        self.assertEqual(ComparisonStatus.NOT_BASELINED.value, "NotBaselined")
        self.assertEqual(ComparisonStatus.UNKNOWN.value, "Unknown")


class ComparisonSummaryTests(unittest.TestCase):
    def test_default_summary_has_no_changes(self):
        summary = ComparisonSummary()

        self.assertEqual(summary.added, 0)
        self.assertEqual(summary.removed, 0)
        self.assertEqual(summary.modified, 0)
        self.assertEqual(summary.unchanged, 0)
        self.assertEqual(summary.total_changes, 0)
        self.assertFalse(summary.has_changes)

    def test_total_changes_excludes_unchanged(self):
        summary = ComparisonSummary(
            added=3,
            removed=1,
            modified=2,
            unchanged=40,
        )

        self.assertEqual(summary.total_changes, 6)

    def test_has_changes_is_true_when_delta_exists(self):
        summary = ComparisonSummary(
            modified=1,
            unchanged=25,
        )

        self.assertTrue(summary.has_changes)


if __name__ == "__main__":
    unittest.main()
