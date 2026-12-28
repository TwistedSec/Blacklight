import unittest

from blacklight.core.run_key_scan_analysis import (
    analyze_run_key_scan_change,
    get_run_key_scan_changes,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.run_key import RunKeySnapshot
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)


def _metadata(
    scan_id,
    *,
    machine_id="bl-machine-test",
):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id=machine_id,
        hostname="TEST-PC",
        started_at="2026-09-28T20:00:00-04:00",
        completed_at="2026-09-28T20:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26200",
        windows_build="26200",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"TEST-PC\User",
    )


def _entry(
    name="Example",
    *,
    value_data=r"C:\Example.exe",
):
    return RunKeySnapshot(
        scope="Machine",
        key_name="Run",
        value_name=name,
        value_data=value_data,
        value_type="String",
        registry_view="Registry64",
    )


def _scan(
    scan_id,
    *,
    entries=(),
    machine_id="bl-machine-test",
):
    return ScanSnapshot(
        metadata=_metadata(
            scan_id,
            machine_id=machine_id,
        ),
        run_keys=entries,
    )


class RunKeyScanAnalysisTests(unittest.TestCase):
    def test_stable_entry_is_unchanged(self):
        entry = _entry()

        changes = analyze_run_key_scan_change(
            _scan(
                "baseline",
                entries=(entry,),
            ),
            _scan(
                "current",
                entries=(entry,),
            ),
        )

        self.assertEqual(
            changes[0].comparison.status,
            ComparisonStatus.UNCHANGED,
        )

    def test_value_change_is_modified(self):
        changes = analyze_run_key_scan_change(
            _scan(
                "baseline",
                entries=(
                    _entry(
                        value_data=r"C:\Old.exe"
                    ),
                ),
            ),
            _scan(
                "current",
                entries=(
                    _entry(
                        value_data=r"C:\New.exe"
                    ),
                ),
            ),
        )

        self.assertEqual(
            changes[0].comparison.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            changes[0].comparison.changed_fields,
            ("value_data",),
        )

    def test_added_entry_is_detected(self):
        changes = analyze_run_key_scan_change(
            _scan("baseline"),
            _scan(
                "current",
                entries=(_entry(),),
            ),
        )

        self.assertEqual(
            changes[0].comparison.status,
            ComparisonStatus.ADDED,
        )

    def test_removed_entry_is_detected(self):
        changes = analyze_run_key_scan_change(
            _scan(
                "baseline",
                entries=(_entry(),),
            ),
            _scan("current"),
        )

        self.assertEqual(
            changes[0].comparison.status,
            ComparisonStatus.REMOVED,
        )

    def test_change_filter_hides_unchanged(self):
        stable = _entry("Stable")
        added = _entry("Added")

        changes = analyze_run_key_scan_change(
            _scan(
                "baseline",
                entries=(stable,),
            ),
            _scan(
                "current",
                entries=(
                    stable,
                    added,
                ),
            ),
        )

        meaningful = get_run_key_scan_changes(
            changes
        )

        self.assertEqual(
            len(meaningful),
            1,
        )
        self.assertEqual(
            meaningful[0].comparison.value_name,
            "Added",
        )

    def test_different_machine_ids_are_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "same machine",
        ):
            analyze_run_key_scan_change(
                _scan(
                    "baseline",
                    machine_id="machine-one",
                ),
                _scan(
                    "current",
                    machine_id="machine-two",
                ),
            )


if __name__ == "__main__":
    unittest.main()
