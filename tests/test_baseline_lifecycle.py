import unittest

from blacklight.core.baseline_lifecycle import (
    create_baseline_record,
    update_baseline_record,
    validate_baseline_scan,
)
from blacklight.models.baseline import (
    BaselineRecord,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)


def _scan(
    scan_id,
    *,
    machine_id="machine-baseline-001",
):
    return ScanSnapshot(
        metadata=ScanMetadata(
            scan_id=scan_id,
            machine_id=machine_id,
            hostname="BASELINE-PC",
            started_at=(
                "2026-10-02T21:00:00-04:00"
            ),
            completed_at=(
                "2026-10-02T21:00:10-04:00"
            ),
            blacklight_version="0.1.0",
            windows_name="Windows 11 Pro",
            windows_version="10.0.26300",
            windows_build="26300",
            architecture="AMD64",
            is_elevated=True,
            scan_complete=True,
            user_account=(
                r"BASELINE-PC\Tech"
            ),
        ),
    )


class BaselineRecordTests(unittest.TestCase):
    def test_record_requires_non_empty_identity(
        self,
    ):
        with self.assertRaises(ValueError):
            BaselineRecord(
                baseline_id="",
                machine_id="machine-001",
                baseline_scan_id="scan-001",
                created_at="time-1",
                created_by="Tech",
                updated_at="time-1",
                updated_by="Tech",
            )

    def test_revision_must_be_positive_integer(
        self,
    ):
        for revision in (0, -1, True):
            with self.subTest(
                revision=revision
            ):
                with self.assertRaises(
                    ValueError
                ):
                    BaselineRecord(
                        baseline_id="baseline-001",
                        machine_id="machine-001",
                        baseline_scan_id="scan-001",
                        created_at="time-1",
                        created_by="Tech",
                        updated_at="time-1",
                        updated_by="Tech",
                        revision=revision,
                    )


class BaselineLifecycleTests(unittest.TestCase):
    def test_create_designates_existing_scan(
        self,
    ):
        scan = _scan("scan-001")

        baseline = create_baseline_record(
            scan,
            baseline_id="baseline-001",
            designated_by=(
                r"BASELINE-PC\Tech"
            ),
            designated_at=(
                "2026-10-02T22:00:00-04:00"
            ),
        )

        self.assertEqual(
            baseline.baseline_id,
            "baseline-001",
        )
        self.assertEqual(
            baseline.machine_id,
            scan.metadata.machine_id,
        )
        self.assertEqual(
            baseline.baseline_scan_id,
            scan.metadata.scan_id,
        )
        self.assertEqual(
            baseline.revision,
            1,
        )
        self.assertEqual(
            baseline.created_at,
            baseline.updated_at,
        )
        self.assertEqual(
            baseline.created_by,
            baseline.updated_by,
        )

    def test_update_preserves_baseline_identity(
        self,
    ):
        original_scan = _scan("scan-001")
        replacement_scan = _scan("scan-002")

        baseline = create_baseline_record(
            original_scan,
            baseline_id="baseline-001",
            designated_by="Tech One",
            designated_at="time-1",
        )

        updated = update_baseline_record(
            baseline,
            replacement_scan,
            designated_by="Tech Two",
            designated_at="time-2",
        )

        self.assertEqual(
            updated.baseline_id,
            baseline.baseline_id,
        )
        self.assertEqual(
            updated.machine_id,
            baseline.machine_id,
        )
        self.assertEqual(
            updated.baseline_scan_id,
            "scan-002",
        )
        self.assertEqual(
            updated.created_at,
            "time-1",
        )
        self.assertEqual(
            updated.created_by,
            "Tech One",
        )
        self.assertEqual(
            updated.updated_at,
            "time-2",
        )
        self.assertEqual(
            updated.updated_by,
            "Tech Two",
        )
        self.assertEqual(
            updated.revision,
            2,
        )

    def test_same_scan_update_is_no_op(
        self,
    ):
        scan = _scan("scan-001")

        baseline = create_baseline_record(
            scan,
            baseline_id="baseline-001",
            designated_by="Tech One",
            designated_at="time-1",
        )

        updated = update_baseline_record(
            baseline,
            scan,
            designated_by="Tech Two",
            designated_at="time-2",
        )

        self.assertIs(
            updated,
            baseline,
        )

    def test_update_rejects_other_machine(
        self,
    ):
        baseline = create_baseline_record(
            _scan(
                "scan-001",
                machine_id="machine-a",
            ),
            baseline_id="baseline-001",
            designated_by="Tech",
            designated_at="time-1",
        )

        with self.assertRaisesRegex(
            ValueError,
            "same machine",
        ):
            update_baseline_record(
                baseline,
                _scan(
                    "scan-002",
                    machine_id="machine-b",
                ),
                designated_by="Tech",
                designated_at="time-2",
            )

    def test_validate_accepts_designated_scan(
        self,
    ):
        scan = _scan("scan-001")

        baseline = create_baseline_record(
            scan,
            baseline_id="baseline-001",
            designated_by="Tech",
            designated_at="time-1",
        )

        validate_baseline_scan(
            baseline,
            scan,
        )

    def test_validate_rejects_wrong_scan(
        self,
    ):
        baseline = create_baseline_record(
            _scan("scan-001"),
            baseline_id="baseline-001",
            designated_by="Tech",
            designated_at="time-1",
        )

        with self.assertRaisesRegex(
            ValueError,
            "scan ID",
        ):
            validate_baseline_scan(
                baseline,
                _scan("scan-002"),
            )

    def test_validate_rejects_wrong_machine(
        self,
    ):
        baseline = create_baseline_record(
            _scan(
                "scan-001",
                machine_id="machine-a",
            ),
            baseline_id="baseline-001",
            designated_by="Tech",
            designated_at="time-1",
        )

        with self.assertRaisesRegex(
            ValueError,
            "machine ID",
        ):
            validate_baseline_scan(
                baseline,
                _scan(
                    "scan-001",
                    machine_id="machine-b",
                ),
            )


if __name__ == "__main__":
    unittest.main()
