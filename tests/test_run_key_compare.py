import unittest

from blacklight.core.run_key_compare import (
    compare_run_key,
    compare_run_key_sets,
    get_run_key_changes,
    summarize_run_key_comparisons,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.run_key import RunKeySnapshot


def _entry(
    name="Example",
    *,
    scope="Machine",
    key_name="Run",
    value_data=r"C:\Example.exe",
    value_type="String",
    registry_view="Registry64",
    user_sid=None,
):
    return RunKeySnapshot(
        scope=scope,
        key_name=key_name,
        value_name=name,
        value_data=value_data,
        value_type=value_type,
        registry_view=registry_view,
        user_sid=user_sid,
    )


class RunKeyComparisonTests(unittest.TestCase):
    def test_identical_entry_is_unchanged(self):
        entry = _entry()

        result = compare_run_key(
            entry,
            entry,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            result.changed_fields,
            (),
        )

    def test_value_data_change_is_modified(self):
        baseline = _entry(
            value_data=r"C:\Old.exe"
        )
        current = _entry(
            value_data=r"C:\New.exe"
        )

        result = compare_run_key(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("value_data",),
        )

    def test_value_type_change_is_modified(self):
        baseline = _entry(
            value_type="String"
        )
        current = _entry(
            value_type="ExpandString"
        )

        result = compare_run_key(
            baseline,
            current,
        )

        self.assertEqual(
            result.changed_fields,
            ("value_type",),
        )

    def test_added_entry_is_detected(self):
        results = compare_run_key_sets(
            (),
            (_entry(),),
        )

        self.assertEqual(
            results[0].status,
            ComparisonStatus.ADDED,
        )

    def test_removed_entry_is_detected(self):
        results = compare_run_key_sets(
            (_entry(),),
            (),
        )

        self.assertEqual(
            results[0].status,
            ComparisonStatus.REMOVED,
        )

    def test_mismatched_identity_is_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "identities must match",
        ):
            compare_run_key(
                _entry(name="One"),
                _entry(name="Two"),
            )

    def test_duplicate_identity_is_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "Duplicate Run key identity",
        ):
            compare_run_key_sets(
                (
                    _entry(
                        name="Example"
                    ),
                    _entry(
                        name="EXAMPLE"
                    ),
                ),
                (),
            )

    def test_user_sid_is_part_of_identity(self):
        before = _entry(
            scope="User",
            registry_view="Shared",
            user_sid="S-1-5-21-ONE",
        )

        after = _entry(
            scope="User",
            registry_view="Shared",
            user_sid="S-1-5-21-TWO",
        )

        results = compare_run_key_sets(
            (before,),
            (after,),
        )

        statuses = {
            result.status
            for result in results
        }

        self.assertEqual(
            statuses,
            {
                ComparisonStatus.ADDED,
                ComparisonStatus.REMOVED,
            },
        )

    def test_summary_and_change_filter(self):
        stable = _entry("Stable")
        removed = _entry("Removed")
        added = _entry("Added")

        before = _entry(
            "Modified",
            value_data=r"C:\Old.exe",
        )
        after = _entry(
            "Modified",
            value_data=r"C:\New.exe",
        )

        comparisons = compare_run_key_sets(
            (
                stable,
                removed,
                before,
            ),
            (
                stable,
                added,
                after,
            ),
        )

        summary = summarize_run_key_comparisons(
            comparisons
        )

        self.assertEqual(summary.added, 1)
        self.assertEqual(summary.removed, 1)
        self.assertEqual(summary.modified, 1)
        self.assertEqual(summary.unchanged, 1)

        changes = get_run_key_changes(
            comparisons
        )

        self.assertEqual(
            len(changes),
            3,
        )


if __name__ == "__main__":
    unittest.main()
