import unittest

from blacklight.core.startup_entry_compare import (
    compare_startup_entry,
    compare_startup_entry_sets,
    get_startup_entry_changes,
    summarize_startup_entry_comparisons,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.startup_entry import (
    StartupEntrySnapshot,
)


def _entry(
    name="Example.lnk",
    *,
    target=r"C:\Example.exe",
    arguments=None,
):
    path = (
        r"C:\ProgramData\Startup"
        + "\\"
        + name
    )

    return StartupEntrySnapshot(
        scope="Common",
        folder_path=r"C:\ProgramData\Startup",
        entry_name=name,
        entry_path=path,
        extension=".lnk",
        shortcut_target=target,
        shortcut_arguments=arguments,
    )


class StartupEntryComparisonTests(unittest.TestCase):
    def test_identical_entry_is_unchanged(self):
        entry = _entry()

        result = compare_startup_entry(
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

    def test_target_change_is_modified(self):
        baseline = _entry(
            target=r"C:\Old.exe"
        )
        current = _entry(
            target=r"C:\New.exe"
        )

        result = compare_startup_entry(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("shortcut_target",),
        )

    def test_argument_change_is_modified(self):
        baseline = _entry(
            arguments="/old"
        )
        current = _entry(
            arguments="/new"
        )

        result = compare_startup_entry(
            baseline,
            current,
        )

        self.assertEqual(
            result.changed_fields,
            ("shortcut_arguments",),
        )

    def test_added_entry_is_detected(self):
        results = compare_startup_entry_sets(
            (),
            (_entry(),),
        )

        self.assertEqual(
            results[0].status,
            ComparisonStatus.ADDED,
        )

    def test_removed_entry_is_detected(self):
        results = compare_startup_entry_sets(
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
            compare_startup_entry(
                _entry("One.lnk"),
                _entry("Two.lnk"),
            )

    def test_duplicate_identity_is_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "Duplicate Startup entry identity",
        ):
            compare_startup_entry_sets(
                (
                    _entry("Example.lnk"),
                    _entry("EXAMPLE.LNK"),
                ),
                (),
            )

    def test_summary_and_change_filter(self):
        stable = _entry("Stable.lnk")
        removed = _entry("Removed.lnk")
        added = _entry("Added.lnk")

        before = _entry(
            "Modified.lnk",
            target=r"C:\Old.exe",
        )
        after = _entry(
            "Modified.lnk",
            target=r"C:\New.exe",
        )

        comparisons = (
            compare_startup_entry_sets(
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
        )

        summary = (
            summarize_startup_entry_comparisons(
                comparisons
            )
        )

        self.assertEqual(summary.added, 1)
        self.assertEqual(summary.removed, 1)
        self.assertEqual(summary.modified, 1)
        self.assertEqual(summary.unchanged, 1)

        changes = get_startup_entry_changes(
            comparisons
        )

        self.assertEqual(
            len(changes),
            3,
        )


if __name__ == "__main__":
    unittest.main()
