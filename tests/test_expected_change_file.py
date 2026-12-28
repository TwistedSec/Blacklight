import json
import tempfile
import unittest
from pathlib import Path

from blacklight.models.expected_change import (
    EXPECTED_CHANGE_FORMAT_VERSION,
    ExpectedChange,
    ExpectedChangeSet,
)
from blacklight.models.review import (
    ChangeReference,
)
from blacklight.storage.expected_change_file import (
    ExpectedChangeFileError,
    expected_change_set_from_dict,
    expected_change_set_to_dict,
    load_expected_change_set,
    save_expected_change_set,
)


def _reference():
    return ChangeReference(
        category=(
            "remote_access.rdp.configuration"
        ),
        identity=("configuration",),
    )


def _change():
    return ExpectedChange(
        change_reference=_reference(),
        reason="Approved RDP enablement",
        recorded_by=r"EXPECTED-PC\Tech",
        recorded_at=(
            "2026-10-02T22:45:00-04:00"
        ),
    )


def _expected():
    return ExpectedChangeSet(
        machine_id="machine-expected-001",
        baseline_scan_id="baseline-scan-001",
        changes=(_change(),),
    )


class ExpectedChangeFileConversionTests(
    unittest.TestCase
):
    def test_round_trip(self):
        original = _expected()

        data = (
            expected_change_set_to_dict(
                original
            )
        )

        restored = (
            expected_change_set_from_dict(
                data
            )
        )

        self.assertEqual(
            restored,
            original,
        )

    def test_format_version_is_serialized(
        self,
    ):
        data = (
            expected_change_set_to_dict(
                _expected()
            )
        )

        self.assertEqual(
            data[
                "expected_change_format_version"
            ],
            EXPECTED_CHANGE_FORMAT_VERSION,
        )

    def test_reference_identity_serializes_as_array(
        self,
    ):
        data = (
            expected_change_set_to_dict(
                _expected()
            )
        )

        identity = (
            data["changes"][0]
            ["change_reference"]
            ["identity"]
        )

        self.assertEqual(
            identity,
            ["configuration"],
        )


class ExpectedChangeFileIOTests(
    unittest.TestCase
):
    def test_save_and_load(self):
        original = _expected()

        with tempfile.TemporaryDirectory() as temp_dir:
            path = (
                Path(temp_dir)
                / "expected-changes.json"
            )

            save_expected_change_set(
                original,
                path,
            )

            restored = (
                load_expected_change_set(
                    path
                )
            )

            self.assertTrue(
                path.exists()
            )
            self.assertEqual(
                restored,
                original,
            )

    def test_saved_file_is_valid_json(
        self,
    ):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = (
                Path(temp_dir)
                / "expected-changes.json"
            )

            save_expected_change_set(
                _expected(),
                path,
            )

            with path.open(
                "r",
                encoding="utf-8",
            ) as file:
                data = json.load(file)

            self.assertEqual(
                data["machine_id"],
                "machine-expected-001",
            )


class ExpectedChangeFileValidationTests(
    unittest.TestCase
):
    def test_root_must_be_object(self):
        with self.assertRaises(
            ExpectedChangeFileError
        ):
            expected_change_set_from_dict(
                []
            )

    def test_missing_version_is_rejected(
        self,
    ):
        data = (
            expected_change_set_to_dict(
                _expected()
            )
        )

        del data[
            "expected_change_format_version"
        ]

        with self.assertRaises(
            ExpectedChangeFileError
        ):
            expected_change_set_from_dict(
                data
            )

    def test_unsupported_version_is_rejected(
        self,
    ):
        data = (
            expected_change_set_to_dict(
                _expected()
            )
        )

        data[
            "expected_change_format_version"
        ] = 999

        with self.assertRaises(
            ExpectedChangeFileError
        ):
            expected_change_set_from_dict(
                data
            )

    def test_boolean_version_is_rejected(
        self,
    ):
        data = (
            expected_change_set_to_dict(
                _expected()
            )
        )

        data[
            "expected_change_format_version"
        ] = True

        with self.assertRaises(
            ExpectedChangeFileError
        ):
            expected_change_set_from_dict(
                data
            )

    def test_changes_must_be_array(self):
        data = (
            expected_change_set_to_dict(
                _expected()
            )
        )

        data["changes"] = {}

        with self.assertRaises(
            ExpectedChangeFileError
        ):
            expected_change_set_from_dict(
                data
            )

    def test_reference_identity_must_be_array(
        self,
    ):
        data = (
            expected_change_set_to_dict(
                _expected()
            )
        )

        data["changes"][0][
            "change_reference"
        ]["identity"] = "configuration"

        with self.assertRaises(
            ExpectedChangeFileError
        ):
            expected_change_set_from_dict(
                data
            )

    def test_empty_reference_identity_is_rejected(
        self,
    ):
        data = (
            expected_change_set_to_dict(
                _expected()
            )
        )

        data["changes"][0][
            "change_reference"
        ]["identity"] = []

        with self.assertRaises(
            ExpectedChangeFileError
        ):
            expected_change_set_from_dict(
                data
            )

    def test_duplicate_reference_is_rejected(
        self,
    ):
        data = (
            expected_change_set_to_dict(
                _expected()
            )
        )

        data["changes"].append(
            data["changes"][0].copy()
        )

        with self.assertRaises(
            ExpectedChangeFileError
        ):
            expected_change_set_from_dict(
                data
            )

    def test_invalid_json_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = (
                Path(temp_dir)
                / "broken-expected.json"
            )

            path.write_text(
                "{ invalid json",
                encoding="utf-8",
            )

            with self.assertRaises(
                ExpectedChangeFileError
            ):
                load_expected_change_set(
                    path
                )


if __name__ == "__main__":
    unittest.main()
