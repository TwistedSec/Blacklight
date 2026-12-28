from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from blacklight.core.comparison_persistence import (
    build_comparison_destination,
    load_saved_comparison_review,
    save_comparison,
    save_comparison_under_parent,
)


def _write_artifact(
    value,
    path,
):
    Path(path).write_text(
        "test artifact",
        encoding="utf-8",
    )


class ComparisonPersistenceTests(
    unittest.TestCase
):
    def test_comparison_uses_existing_labeled_workspace(self):
        result = Mock()
        result.baseline_record.machine_id = "bl-test-machine"
        result.current.metadata.hostname = "RENAMED-PC"
        result.current.metadata.completed_at = (
            "2026-11-01T02:15:30-04:00"
        )
        review = Mock()

        with tempfile.TemporaryDirectory() as temp_dir:
            parent = Path(temp_dir)
            workspace = (
                parent / "Example Business" / "Office 01"
            )
            expected = (
                workspace / "comparison_2026-11-01_021530"
            )

            # This test represents an established workstation.
            workspace.mkdir(parents=True)
            (workspace / "machine-history.json").write_text(
                '{"machine_id": "bl-test-machine"}',
                encoding="utf-8",
            )

            # Isolate folder routing from the already-tested
            # comparison artifact writer.
            with (
                patch(
                    "blacklight.core.comparison_persistence."
                    "resolve_machine_workspace",
                    create=True,
                    return_value=workspace,
                ) as resolve,
                patch(
                    "blacklight.core.comparison_persistence."
                    "save_comparison",
                ) as save,
            ):
                save_comparison_under_parent(
                    result,
                    review,
                    parent,
                    "Example Business",
                )

            resolve.assert_called_once_with(
                parent,
                "Example Business",
                "bl-test-machine",
                hostname="RENAMED-PC",
            )
            save.assert_called_once_with(
                result,
                review,
                expected,
            )

    def test_new_comparison_workspace_records_machine_identity(self):
        import json

        result = Mock()
        result.baseline_record.machine_id = "bl-test-machine"
        result.current.metadata.hostname = "OFFICE-PC"
        result.current.metadata.completed_at = (
            "2026-12-05T21:40:00-05:00"
        )
        review = Mock()

        with tempfile.TemporaryDirectory() as temp_dir:
            workspace = (
                Path(temp_dir)
                / "Example Business"
                / "OFFICE-PC"
            )

            with (
                patch(
                    "blacklight.core.comparison_persistence."
                    "validate_comparison_review"
                ),
                patch(
                    "blacklight.core.comparison_persistence."
                    "save_scan",
                    side_effect=_write_artifact,
                ),
                patch(
                    "blacklight.core.comparison_persistence."
                    "save_review",
                    side_effect=_write_artifact,
                ),
            ):
                saved = save_comparison_under_parent(
                    result,
                    review,
                    temp_dir,
                    "Example Business",
                )

            self.assertTrue(saved.scan_path.is_file())
            self.assertTrue(saved.review_path.is_file())

            history_path = workspace / "machine-history.json"

            history = json.loads(
                history_path.read_text(encoding="utf-8")
            )

            self.assertEqual(
                history["machine_id"],
                "bl-test-machine",
            )

    def test_identity_record_failure_reports_preserved_evidence(self):
        result = Mock()
        result.baseline_record.machine_id = "bl-test-machine"
        result.current.metadata.hostname = "OFFICE-PC"
        result.current.metadata.completed_at = (
            "2026-12-05T21:40:00-05:00"
        )
        review = Mock()

        with tempfile.TemporaryDirectory() as temp_dir:
            workspace = (
                Path(temp_dir)
                / "Example Business"
                / "OFFICE-PC"
            )
            destination = (
                workspace / "comparison_2026-12-05_214000"
            )

            with (
                patch(
                    "blacklight.core.comparison_persistence."
                    "validate_comparison_review"
                ),
                patch(
                    "blacklight.core.comparison_persistence."
                    "save_scan",
                    side_effect=_write_artifact,
                ),
                patch(
                    "blacklight.core.comparison_persistence."
                    "save_review",
                    side_effect=_write_artifact,
                ),
                patch(
                    "blacklight.core.comparison_persistence."
                    "record_machine_workspace_identity",
                    side_effect=OSError(
                        "Simulated identity write failure"
                    ),
                ),
            ):
                with self.assertRaisesRegex(
                    RuntimeError,
                    "identity recording failed",
                ) as caught:
                    save_comparison_under_parent(
                        result,
                        review,
                        temp_dir,
                        "Example Business",
                    )

            # The error must identify where the evidence survived.
            self.assertIn(
                str(destination),
                str(caught.exception),
            )

            self.assertTrue(
                (destination / "scan.json").is_file()
            )
            self.assertTrue(
                (destination / "review.json").is_file()
            )
            self.assertFalse(
                (workspace / "machine-history.json").exists()
            )

    def test_build_comparison_destination_uses_workspace_identity(
        self,
    ):
        destination = build_comparison_destination(
            "C:/Blacklight Artifacts",
            "Example Business",
            "bl-test-machine",
            "2026-11-01T02:15:30-04:00",
        )

        self.assertEqual(
            destination,
            Path(
                "C:/Blacklight Artifacts/"
                "Example Business/"
                "bl-test-machine/"
                "comparison_2026-11-01_021530"
            ),
        )

    @patch(
        "blacklight.core.comparison_persistence."
        "validate_comparison_review"
    )
    @patch(
        "blacklight.core.comparison_persistence."
        "save_review"
    )
    @patch(
        "blacklight.core.comparison_persistence."
        "save_scan"
    )
    def test_save_comparison_writes_current_scan_and_review(
        self,
        save_scan_mock,
        save_review_mock,
        validate_review_mock,
    ):
        baseline = Mock()
        current = Mock()
        review = Mock()

        result = Mock()
        result.baseline = baseline
        result.current = current

        save_scan_mock.side_effect = _write_artifact
        save_review_mock.side_effect = _write_artifact

        with tempfile.TemporaryDirectory() as temp_dir:
            destination = Path(temp_dir)

            saved = save_comparison(
                result,
                review,
                destination,
            )

            validate_review_mock.assert_called_once_with(
                review,
                baseline,
                current,
            )

            save_scan_mock.assert_called_once()
            self.assertIs(
                save_scan_mock.call_args.args[0],
                current,
            )

            save_review_mock.assert_called_once()
            self.assertIs(
                save_review_mock.call_args.args[0],
                review,
            )

            self.assertEqual(
                saved.scan_path,
                destination / "scan.json",
            )
            self.assertEqual(
                saved.review_path,
                destination / "review.json",
            )

            self.assertTrue(
                saved.scan_path.exists()
            )
            self.assertTrue(
                saved.review_path.exists()
            )


    @patch(
        "blacklight.core.comparison_persistence."
        "validate_comparison_review"
    )
    @patch(
        "blacklight.core.comparison_persistence."
        "save_review"
    )
    @patch(
        "blacklight.core.comparison_persistence."
        "save_scan"
    )
    def test_save_comparison_rolls_back_scan_when_review_publish_fails(
        self,
        save_scan_mock,
        save_review_mock,
        validate_review_mock,
    ):
        baseline = Mock()
        current = Mock()
        review = Mock()

        result = Mock()
        result.baseline = baseline
        result.current = current

        save_scan_mock.side_effect = _write_artifact
        save_review_mock.side_effect = _write_artifact

        with tempfile.TemporaryDirectory() as temp_dir:
            destination = Path(temp_dir)

            original_replace = Path.replace

            def replace_with_review_failure(
                source,
                target,
            ):
                if Path(source).name == "review.json":
                    raise OSError(
                        "Simulated review publish failure."
                    )

                return original_replace(
                    source,
                    target,
                )

            with patch(
                "pathlib.Path.replace",
                replace_with_review_failure,
            ):
                with self.assertRaises(OSError):
                    save_comparison(
                        result,
                        review,
                        destination,
                    )

            self.assertFalse(
                (
                    destination / "scan.json"
                ).exists()
            )
            self.assertFalse(
                (
                    destination / "review.json"
                ).exists()
            )

            staging_directories = list(
                destination.glob(
                    ".blacklight-staging-*"
                )
            )

            self.assertEqual(
                staging_directories,
                [],
            )



    @patch(
        "blacklight.core.comparison_persistence."
        "validate_comparison_review"
    )
    @patch(
        "blacklight.core.comparison_persistence."
        "load_review"
    )
    def test_load_saved_comparison_review_validates_exact_binding(
        self,
        load_review_mock,
        validate_review_mock,
    ):
        baseline = Mock()
        current = Mock()
        review = Mock()

        result = Mock()
        result.baseline = baseline
        result.current = current

        load_review_mock.return_value = review

        review_path = Path(
            "saved-comparison/review.json"
        )

        loaded = load_saved_comparison_review(
            result,
            review_path,
        )

        load_review_mock.assert_called_once_with(
            review_path
        )

        validate_review_mock.assert_called_once_with(
            review,
            baseline,
            current,
        )

        self.assertIs(
            loaded,
            review,
        )



    @patch(
        "blacklight.core.comparison_persistence."
        "record_machine_workspace_identity"
    )
    @patch(
        "blacklight.core.comparison_persistence."
        "save_comparison"
    )
    @patch(
        "blacklight.core.comparison_persistence."
        "build_comparison_destination"
    )
    def test_save_comparison_under_parent_uses_workspace_identity(
        self,
        build_destination_mock,
        save_comparison_mock,
        record_identity_mock,
    ):
        result = Mock()
        result.baseline_record.machine_id = (
            "bl-test-machine"
        )
        result.current.metadata.completed_at = (
            "2026-11-01T02:15:30-04:00"
        )

        review = Mock()

        parent = Path(
            "C:/Blacklight Artifacts"
        )

        destination = (
            parent
            / "Example Business"
            / "bl-test-machine"
            / "comparison_2026-11-01_021530"
        )

        saved = Mock()

        build_destination_mock.return_value = (
            destination
        )
        save_comparison_mock.return_value = saved

        returned = save_comparison_under_parent(
            result,
            review,
            parent,
            "Example Business",
        )

        build_destination_mock.assert_called_once_with(
            parent,
            "Example Business",
            "bl-test-machine",
            "2026-11-01T02:15:30-04:00",
        )

        save_comparison_mock.assert_called_once_with(
            result,
            review,
            destination,
        )

        record_identity_mock.assert_called_once_with(
            destination.parent,
            "bl-test-machine",
        )

        self.assertIs(
            returned,
            saved,
        )



if __name__ == "__main__":
    unittest.main()
