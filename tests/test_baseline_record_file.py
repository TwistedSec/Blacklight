import json
import tempfile
import unittest
from pathlib import Path

from blacklight.models.baseline import (
    BASELINE_RECORD_FORMAT_VERSION,
    BaselineRecord,
)
from blacklight.storage.baseline_file import (
    BaselineFileError,
    baseline_record_from_dict,
    baseline_record_to_dict,
    load_baseline_record,
    save_baseline_record,
)


def _record():
    return BaselineRecord(
        baseline_id="baseline-001",
        machine_id="machine-001",
        baseline_scan_id="scan-001",
        created_at=(
            "2026-10-02T22:00:00-04:00"
        ),
        created_by=r"BASELINE-PC\Tech",
        updated_at=(
            "2026-10-02T22:30:00-04:00"
        ),
        updated_by=r"BASELINE-PC\Tech",
        revision=2,
    )


class BaselineRecordConversionTests(
    unittest.TestCase
):
    def test_record_round_trip(self):
        original = _record()

        data = baseline_record_to_dict(
            original
        )

        restored = baseline_record_from_dict(
            data
        )

        self.assertEqual(
            restored,
            original,
        )

    def test_serialized_record_contains_version(
        self,
    ):
        data = baseline_record_to_dict(
            _record()
        )

        self.assertEqual(
            data[
                "baseline_record_format_version"
            ],
            BASELINE_RECORD_FORMAT_VERSION,
        )

    def test_record_contains_scan_identity_only(
        self,
    ):
        data = baseline_record_to_dict(
            _record()
        )

        self.assertEqual(
            data["baseline_scan_id"],
            "scan-001",
        )

        self.assertNotIn(
            "firewall_rules",
            data,
        )
        self.assertNotIn(
            "services",
            data,
        )
        self.assertNotIn(
            "local_groups",
            data,
        )


class BaselineRecordFileIOTests(
    unittest.TestCase
):
    def test_save_and_load_record(self):
        original = _record()

        with tempfile.TemporaryDirectory() as temp_dir:
            path = (
                Path(temp_dir)
                / "baseline-record.json"
            )

            save_baseline_record(
                original,
                path,
            )

            restored = load_baseline_record(
                path
            )

            self.assertTrue(
                path.exists()
            )
            self.assertEqual(
                restored,
                original,
            )

    def test_saved_record_is_valid_json(
        self,
    ):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = (
                Path(temp_dir)
                / "baseline-record.json"
            )

            save_baseline_record(
                _record(),
                path,
            )

            with path.open(
                "r",
                encoding="utf-8",
            ) as file:
                data = json.load(file)

            self.assertEqual(
                data["baseline_id"],
                "baseline-001",
            )
            self.assertEqual(
                data["revision"],
                2,
            )


class BaselineRecordValidationTests(
    unittest.TestCase
):
    def test_root_must_be_object(self):
        with self.assertRaises(
            BaselineFileError
        ):
            baseline_record_from_dict(
                []
            )

    def test_missing_version_is_rejected(
        self,
    ):
        data = baseline_record_to_dict(
            _record()
        )

        del data[
            "baseline_record_format_version"
        ]

        with self.assertRaises(
            BaselineFileError
        ):
            baseline_record_from_dict(
                data
            )

    def test_unsupported_version_is_rejected(
        self,
    ):
        data = baseline_record_to_dict(
            _record()
        )

        data[
            "baseline_record_format_version"
        ] = 999

        with self.assertRaises(
            BaselineFileError
        ):
            baseline_record_from_dict(
                data
            )

    def test_boolean_version_is_rejected(
        self,
    ):
        data = baseline_record_to_dict(
            _record()
        )

        data[
            "baseline_record_format_version"
        ] = True

        with self.assertRaises(
            BaselineFileError
        ):
            baseline_record_from_dict(
                data
            )

    def test_missing_required_field_is_rejected(
        self,
    ):
        data = baseline_record_to_dict(
            _record()
        )

        del data["baseline_scan_id"]

        with self.assertRaises(
            BaselineFileError
        ):
            baseline_record_from_dict(
                data
            )

    def test_invalid_revision_is_rejected(
        self,
    ):
        data = baseline_record_to_dict(
            _record()
        )

        data["revision"] = 0

        with self.assertRaises(
            BaselineFileError
        ):
            baseline_record_from_dict(
                data
            )

    def test_legacy_baseline_is_not_silently_record(
        self,
    ):
        legacy = {
            "metadata": {
                "baseline_format_version": 1,
            },
            "firewall_rules": [],
        }

        with self.assertRaises(
            BaselineFileError
        ):
            baseline_record_from_dict(
                legacy
            )

    def test_invalid_json_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = (
                Path(temp_dir)
                / "broken-baseline.json"
            )

            path.write_text(
                "{ invalid json",
                encoding="utf-8",
            )

            with self.assertRaises(
                BaselineFileError
            ):
                load_baseline_record(
                    path
                )


if __name__ == "__main__":
    unittest.main()
