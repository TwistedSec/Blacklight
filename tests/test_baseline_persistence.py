import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from blacklight.core.baseline_persistence import (
    build_baseline_destination,
    save_baseline,
    save_baseline_under_parent,
)
from blacklight.core.baseline_scan_workflow import (
    BaselineScanResult,
)


def _write_scan_file(
    snapshot,
    path,
):
    Path(path).write_text(
        "scan",
        encoding="utf-8",
    )


def _write_baseline_record_file(
    record,
    path,
):
    Path(path).write_text(
        "record",
        encoding="utf-8",
    )


class BaselinePersistenceTests(
    unittest.TestCase
):

    @patch(
        "blacklight.core.baseline_persistence."
        "validate_baseline_scan"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline_record",
        side_effect=_write_baseline_record_file,
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_scan",
        side_effect=_write_scan_file,
    )
    def test_explicit_replacement_replaces_both_artifacts(
        self,
        save_scan_mock,
        save_record_mock,
        validate_mock,
    ):
        result = BaselineScanResult(
            scan=unittest.mock.Mock(),
            baseline=unittest.mock.Mock(),
            report_context=unittest.mock.Mock(),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            destination = Path(temp_dir) / "baseline"
            destination.mkdir()

            scan_path = destination / "scan.json"
            record_path = destination / "baseline-record.json"

            scan_path.write_text(
                "old scan", encoding="utf-8"
            )
            record_path.write_text(
                "old record", encoding="utf-8"
            )

            save_baseline(
                result,
                destination,
                replace_existing=True,
            )

            self.assertEqual(
                scan_path.read_text(encoding="utf-8"),
                "scan",
            )
            self.assertEqual(
                record_path.read_text(encoding="utf-8"),
                "record",
            )


    def test_failed_replacement_preserves_original_artifacts(
        self,
    ):
        result = BaselineScanResult(
            scan=unittest.mock.Mock(),
            baseline=unittest.mock.Mock(),
            report_context=unittest.mock.Mock(),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            destination = Path(temp_dir) / "baseline"
            destination.mkdir()

            scan_path = destination / "scan.json"
            record_path = destination / "baseline-record.json"

            scan_path.write_text(
                "original scan",
                encoding="utf-8",
            )
            record_path.write_text(
                "original record",
                encoding="utf-8",
            )

            with (
                patch(
                    "blacklight.core.baseline_persistence."
                    "validate_baseline_scan"
                ),
                patch(
                    "blacklight.core.baseline_persistence."
                    "save_scan",
                    side_effect=_write_scan_file,
                ),
                patch(
                    "blacklight.core.baseline_persistence."
                    "save_baseline_record",
                    side_effect=OSError("Staging failed"),
                ),
            ):
                with self.assertRaisesRegex(
                    OSError,
                    "Staging failed",
                ):
                    save_baseline(
                        result,
                        destination,
                        replace_existing=True,
                    )

            self.assertEqual(
                scan_path.read_text(encoding="utf-8"),
                "original scan",
            )
            self.assertEqual(
                record_path.read_text(encoding="utf-8"),
                "original record",
            )


    def test_failed_replacement_publish_restores_original(
        self,
    ):
        result = BaselineScanResult(
            scan=unittest.mock.Mock(),
            baseline=unittest.mock.Mock(),
            report_context=unittest.mock.Mock(),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            destination = root / "baseline"
            destination.mkdir()

            scan_path = destination / "scan.json"
            record_path = destination / "baseline-record.json"

            scan_path.write_text(
                "original scan", encoding="utf-8"
            )
            record_path.write_text(
                "original record", encoding="utf-8"
            )

            original_rename = Path.rename

            def fail_replacement_publish(source, target):
                if (
                    source.name == "new"
                    and Path(target) == destination
                ):
                    raise OSError(
                        "Replacement publish failed"
                    )

                return original_rename(source, target)

            with (
                patch(
                    "blacklight.core.baseline_persistence."
                    "validate_baseline_scan"
                ),
                patch(
                    "blacklight.core.baseline_persistence."
                    "save_scan",
                    side_effect=_write_scan_file,
                ),
                patch(
                    "blacklight.core.baseline_persistence."
                    "save_baseline_record",
                    side_effect=_write_baseline_record_file,
                ),
                patch.object(
                    Path,
                    "rename",
                    fail_replacement_publish,
                ),
            ):
                with self.assertRaisesRegex(
                    OSError,
                    "Replacement publish failed",
                ):
                    save_baseline(
                        result,
                        destination,
                        replace_existing=True,
                    )

            self.assertEqual(
                scan_path.read_text(encoding="utf-8"),
                "original scan",
            )
            self.assertEqual(
                record_path.read_text(encoding="utf-8"),
                "original record",
            )
            self.assertEqual(
                list(root.glob(".blacklight-replacement-*")),
                [],
            )


    def test_failed_replacement_rollback_preserves_recovery_copy(
        self,
    ):
        result = BaselineScanResult(
            scan=unittest.mock.Mock(),
            baseline=unittest.mock.Mock(),
            report_context=unittest.mock.Mock(),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            destination = root / "baseline"
            destination.mkdir()

            (destination / "scan.json").write_text(
                "original scan", encoding="utf-8"
            )
            (destination / "baseline-record.json").write_text(
                "original record", encoding="utf-8"
            )

            original_rename = Path.rename

            def fail_publish_and_rollback(source, target):
                if (
                    source.name in ("new", "original")
                    and Path(target) == destination
                ):
                    raise OSError(
                        "Simulated rename failure"
                    )

                return original_rename(source, target)

            with (
                patch(
                    "blacklight.core.baseline_persistence."
                    "validate_baseline_scan"
                ),
                patch(
                    "blacklight.core.baseline_persistence."
                    "save_scan",
                    side_effect=_write_scan_file,
                ),
                patch(
                    "blacklight.core.baseline_persistence."
                    "save_baseline_record",
                    side_effect=_write_baseline_record_file,
                ),
                patch.object(
                    Path,
                    "rename",
                    fail_publish_and_rollback,
                ),
            ):
                with self.assertRaisesRegex(
                    RuntimeError,
                    "original preserved at",
                ) as error:
                    save_baseline(
                        result,
                        destination,
                        replace_existing=True,
                    )

            recovery_dirs = list(
                root.glob(".blacklight-replacement-*")
            )

            self.assertEqual(len(recovery_dirs), 1)

            original = recovery_dirs[0] / "original"

            self.assertEqual(
                (original / "scan.json").read_text(
                    encoding="utf-8"
                ),
                "original scan",
            )
            self.assertEqual(
                (original / "baseline-record.json").read_text(
                    encoding="utf-8"
                ),
                "original record",
            )
            self.assertIn(
                str(original),
                str(error.exception),
            )


    @patch(
        "blacklight.core.baseline_persistence."
        "validate_baseline_scan"
    )
    def test_replacement_refuses_partial_existing_baseline(
        self,
        validate_mock,
    ):
        result = BaselineScanResult(
            scan=unittest.mock.Mock(),
            baseline=unittest.mock.Mock(),
            report_context=unittest.mock.Mock(),
        )

        for existing_name in (
            "scan.json",
            "baseline-record.json",
        ):
            with self.subTest(existing_name=existing_name):
                with tempfile.TemporaryDirectory() as temp_dir:
                    destination = Path(temp_dir) / "baseline"
                    destination.mkdir()

                    existing = destination / existing_name
                    existing.write_text(
                        "original evidence",
                        encoding="utf-8",
                    )

                    with self.assertRaises(FileExistsError):
                        save_baseline(
                            result,
                            destination,
                            replace_existing=True,
                        )

                    self.assertEqual(
                        existing.read_text(encoding="utf-8"),
                        "original evidence",
                    )
                    self.assertEqual(
                        len(list(destination.iterdir())),
                        1,
                    )


    @patch(
        "blacklight.core.baseline_persistence."
        "validate_baseline_scan"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline_record",
        side_effect=_write_baseline_record_file,
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_scan",
        side_effect=_write_scan_file,
    )
    def test_replacement_archives_original_baseline(
        self,
        save_scan_mock,
        save_record_mock,
        validate_mock,
    ):
        result = BaselineScanResult(
            scan=unittest.mock.Mock(),
            baseline=unittest.mock.Mock(),
            report_context=unittest.mock.Mock(),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            machine = Path(temp_dir)
            destination = machine / "baseline"
            destination.mkdir()

            (destination / "scan.json").write_text(
                "original scan", encoding="utf-8"
            )
            (destination / "baseline-record.json").write_text(
                "original record", encoding="utf-8"
            )

            save_baseline(
                result,
                destination,
                replace_existing=True,
            )

            archives = list(
                machine.glob("archived_baseline_*")
            )

            self.assertEqual(len(archives), 1)

            self.assertEqual(
                (archives[0] / "scan.json").read_text(
                    encoding="utf-8"
                ),
                "original scan",
            )
            self.assertEqual(
                (archives[0] / "baseline-record.json").read_text(
                    encoding="utf-8"
                ),
                "original record",
            )

            self.assertEqual(
                (destination / "scan.json").read_text(
                    encoding="utf-8"
                ),
                "scan",
            )
            self.assertEqual(
                (destination / "baseline-record.json").read_text(
                    encoding="utf-8"
                ),
                "record",
            )


    def test_archive_failure_restores_original_active_baseline(
        self,
    ):
        result = BaselineScanResult(
            scan=unittest.mock.Mock(),
            baseline=unittest.mock.Mock(),
            report_context=unittest.mock.Mock(),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            destination = root / "baseline"
            destination.mkdir()

            scan_path = destination / "scan.json"
            record_path = destination / "baseline-record.json"

            scan_path.write_text(
                "original scan", encoding="utf-8"
            )
            record_path.write_text(
                "original record", encoding="utf-8"
            )

            original_rename = Path.rename

            def fail_archive(source, target):
                if (
                    source.name == "original"
                    and Path(target).name.startswith(
                        "archived_baseline_"
                    )
                ):
                    raise OSError("Archive move failed")

                return original_rename(source, target)

            with (
                patch(
                    "blacklight.core.baseline_persistence."
                    "validate_baseline_scan"
                ),
                patch(
                    "blacklight.core.baseline_persistence."
                    "save_scan",
                    side_effect=_write_scan_file,
                ),
                patch(
                    "blacklight.core.baseline_persistence."
                    "save_baseline_record",
                    side_effect=_write_baseline_record_file,
                ),
                patch.object(
                    Path,
                    "rename",
                    fail_archive,
                ),
            ):
                with self.assertRaisesRegex(
                    RuntimeError,
                    "archival failed",
                ):
                    save_baseline(
                        result,
                        destination,
                        replace_existing=True,
                    )

            self.assertEqual(
                scan_path.read_text(encoding="utf-8"),
                "original scan",
            )
            self.assertEqual(
                record_path.read_text(encoding="utf-8"),
                "original record",
            )
            self.assertEqual(
                list(root.glob("archived_baseline_*")),
                [],
            )
            self.assertEqual(
                list(root.glob(".blacklight-replacement-*")),
                [],
            )


    def test_archive_and_restore_failure_preserves_both_versions(
        self,
    ):
        result = BaselineScanResult(
            scan=unittest.mock.Mock(),
            baseline=unittest.mock.Mock(),
            report_context=unittest.mock.Mock(),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            destination = root / "baseline"
            destination.mkdir()

            (destination / "scan.json").write_text(
                "original scan", encoding="utf-8"
            )
            (destination / "baseline-record.json").write_text(
                "original record", encoding="utf-8"
            )

            original_rename = Path.rename

            def fail_archive_and_restore(source, target):
                if (
                    source.name == "original"
                    and (
                        Path(target) == destination
                        or Path(target).name.startswith(
                            "archived_baseline_"
                        )
                    )
                ):
                    raise OSError("Simulated recovery failure")

                return original_rename(source, target)

            with (
                patch(
                    "blacklight.core.baseline_persistence."
                    "validate_baseline_scan"
                ),
                patch(
                    "blacklight.core.baseline_persistence."
                    "save_scan",
                    side_effect=_write_scan_file,
                ),
                patch(
                    "blacklight.core.baseline_persistence."
                    "save_baseline_record",
                    side_effect=_write_baseline_record_file,
                ),
                patch.object(
                    Path,
                    "rename",
                    fail_archive_and_restore,
                ),
            ):
                with self.assertRaisesRegex(
                    RuntimeError,
                    "archival failed and rollback failed",
                ):
                    save_baseline(
                        result,
                        destination,
                        replace_existing=True,
                    )

            recovery_dirs = list(
                root.glob(".blacklight-replacement-*")
            )
            self.assertEqual(len(recovery_dirs), 1)

            recovery = recovery_dirs[0]

            self.assertEqual(
                (recovery / "original" / "scan.json").read_text(
                    encoding="utf-8"
                ),
                "original scan",
            )
            self.assertEqual(
                (recovery / "original" / "baseline-record.json").read_text(
                    encoding="utf-8"
                ),
                "original record",
            )
            self.assertEqual(
                (recovery / "new" / "scan.json").read_text(
                    encoding="utf-8"
                ),
                "scan",
            )
            self.assertEqual(
                (recovery / "new" / "baseline-record.json").read_text(
                    encoding="utf-8"
                ),
                "record",
            )


    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline"
    )
    def test_under_parent_forwards_replacement_authorization(
        self,
        save_baseline_mock,
    ):
        result = unittest.mock.Mock()
        result.baseline.machine_id = "bl-test-machine"

        parent = Path("EvidenceRoot")
        expected_destination = (
            parent
            / "Example Business"
            / "bl-test-machine"
            / "baseline"
        )

        saved = unittest.mock.Mock()
        save_baseline_mock.return_value = saved

        returned = save_baseline_under_parent(
            result,
            parent,
            "Example Business",
            replace_existing=True,
        )

        save_baseline_mock.assert_called_once_with(
            result,
            expected_destination,
            replace_existing=True,
        )
        self.assertIs(returned, saved)


    def test_replacement_refuses_existing_archive_destination(
        self,
    ):
        from datetime import datetime, timezone

        result = BaselineScanResult(
            scan=unittest.mock.Mock(),
            baseline=unittest.mock.Mock(),
            report_context=unittest.mock.Mock(),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            destination = root / "baseline"
            destination.mkdir()

            scan_path = destination / "scan.json"
            record_path = destination / "baseline-record.json"

            scan_path.write_text(
                "original scan", encoding="utf-8"
            )
            record_path.write_text(
                "original record", encoding="utf-8"
            )

            archive = root / (
                "archived_baseline_"
                "2026-11-08_040500_123456Z"
            )
            archive.mkdir()
            (archive / "scan.json").write_text(
                "archived scan", encoding="utf-8"
            )
            (archive / "baseline-record.json").write_text(
                "archived record", encoding="utf-8"
            )

            with (
                patch(
                    "blacklight.core.baseline_persistence."
                    "datetime"
                ) as clock,
                patch(
                    "blacklight.core.baseline_persistence."
                    "validate_baseline_scan"
                ),
                patch(
                    "blacklight.core.baseline_persistence."
                    "save_scan"
                ) as save_scan_mock,
                patch(
                    "blacklight.core.baseline_persistence."
                    "save_baseline_record"
                ) as save_record_mock,
            ):
                clock.now.return_value = datetime(
                    2026, 11, 8, 4, 5, 0, 123456,
                    tzinfo=timezone.utc,
                )

                with self.assertRaises(FileExistsError):
                    save_baseline(
                        result,
                        destination,
                        replace_existing=True,
                    )

            self.assertEqual(
                scan_path.read_text(encoding="utf-8"),
                "original scan",
            )
            self.assertEqual(
                record_path.read_text(encoding="utf-8"),
                "original record",
            )
            self.assertEqual(
                (archive / "scan.json").read_text(
                    encoding="utf-8"
                ),
                "archived scan",
            )
            self.assertEqual(
                (archive / "baseline-record.json").read_text(
                    encoding="utf-8"
                ),
                "archived record",
            )
            self.assertEqual(
                list(root.glob(".blacklight-replacement-*")),
                [],
            )
            save_scan_mock.assert_not_called()
            save_record_mock.assert_not_called()


    def test_build_baseline_destination_uses_owner_and_machine_id(
        self,
    ):
        destination = build_baseline_destination(
            Path(r"E:\Blacklight Test Evidence"),
            "Example Business",
            "bl-test-machine",
        )

        self.assertEqual(
            destination,
            Path(
                r"E:\Blacklight Test Evidence"
                r"\Example Business"
                r"\bl-test-machine"
                r"\baseline"
            ),
        )

    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline"
    )
    def test_save_baseline_under_parent_builds_destination(
        self,
        save_baseline_mock,
    ):
        result = unittest.mock.Mock()
        result.baseline.machine_id = (
            "bl-test-machine"
        )
        saved = unittest.mock.Mock()
        save_baseline_mock.return_value = saved

        returned = save_baseline_under_parent(
            result,
            Path(r"E:\Blacklight Test Evidence"),
            "Example Business",
        )

        save_baseline_mock.assert_called_once_with(
            result,
            Path(
                r"E:\Blacklight Test Evidence"
                r"\Example Business"
                r"\bl-test-machine"
                r"\baseline"
            ),
        )
        self.assertIs(
            returned,
            saved,
        )


    @patch(
        "blacklight.core.baseline_persistence."
        "validate_baseline_scan"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline_record"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_scan"
    )
    def test_save_baseline_writes_scan_and_record(
        self,
        save_scan_mock,
        save_baseline_record_mock,
        validate_mock,
    ):
        scan = unittest.mock.Mock()
        baseline = unittest.mock.Mock()
        report_context = unittest.mock.Mock()

        save_scan_mock.side_effect = (
            _write_scan_file
        )
        save_baseline_record_mock.side_effect = (
            _write_baseline_record_file
        )

        result = BaselineScanResult(
            scan=scan,
            baseline=baseline,
            report_context=report_context,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            destination = Path(temp_dir)

            saved = save_baseline(
                result,
                destination,
            )

            validate_mock.assert_called_once_with(
                baseline,
                scan,
            )
            save_scan_mock.assert_called_once()
            self.assertIs(
                save_scan_mock.call_args.args[0],
                scan,
            )

            save_baseline_record_mock.assert_called_once()
            self.assertIs(
                save_baseline_record_mock.call_args.args[0],
                baseline,
            )

            self.assertEqual(
                saved.scan_path,
                destination / "scan.json",
            )
            self.assertEqual(
                saved.baseline_record_path,
                destination / "baseline-record.json",
            )


    @patch(
        "blacklight.core.baseline_persistence."
        "validate_baseline_scan"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline_record"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_scan"
    )
    def test_save_baseline_validates_before_writing(
        self,
        save_scan_mock,
        save_baseline_record_mock,
        validate_mock,
    ):
        scan = unittest.mock.Mock()
        baseline = unittest.mock.Mock()

        result = BaselineScanResult(
            scan=scan,
            baseline=baseline,
            report_context=unittest.mock.Mock(),
        )

        validation_error = ValueError(
            "Baseline does not match scan."
        )
        validate_mock.side_effect = validation_error

        with tempfile.TemporaryDirectory() as temp_dir:
            with self.assertRaises(ValueError) as raised:
                from blacklight.core.baseline_persistence import (
                    save_baseline,
                )

                save_baseline(
                    result,
                    Path(temp_dir),
                )

        self.assertIs(
            raised.exception,
            validation_error,
        )
        validate_mock.assert_called_once_with(
            baseline,
            scan,
        )
        save_scan_mock.assert_not_called()
        save_baseline_record_mock.assert_not_called()



    @patch(
        "blacklight.core.baseline_persistence."
        "validate_baseline_scan"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline_record"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_scan"
    )
    def test_save_baseline_creates_destination_directory(
        self,
        save_scan_mock,
        save_baseline_record_mock,
        validate_mock,
    ):
        save_scan_mock.side_effect = (
            _write_scan_file
        )
        save_baseline_record_mock.side_effect = (
            _write_baseline_record_file
        )

        result = BaselineScanResult(
            scan=unittest.mock.Mock(),
            baseline=unittest.mock.Mock(),
            report_context=unittest.mock.Mock(),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            destination = (
                Path(temp_dir)
                / "Main Workstation"
                / "baseline"
            )

            self.assertFalse(
                destination.exists()
            )

            save_baseline(
                result,
                destination,
            )

            self.assertTrue(
                destination.is_dir()
            )



    @patch(
        "blacklight.core.baseline_persistence."
        "validate_baseline_scan"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline_record"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_scan"
    )
    def test_save_baseline_stages_before_publish(
        self,
        save_scan_mock,
        save_baseline_record_mock,
        validate_mock,
    ):
        save_scan_mock.side_effect = (
            _write_scan_file
        )
        save_baseline_record_mock.side_effect = (
            _write_baseline_record_file
        )

        result = BaselineScanResult(
            scan=unittest.mock.Mock(),
            baseline=unittest.mock.Mock(),
            report_context=unittest.mock.Mock(),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            destination = (
                Path(temp_dir) / "baseline"
            )

            save_baseline(
                result,
                destination,
            )

            scan_write_path = (
                save_scan_mock.call_args.args[1]
            )
            record_write_path = (
                save_baseline_record_mock
                .call_args.args[1]
            )

            self.assertNotEqual(
                scan_write_path,
                destination / "scan.json",
            )
            self.assertNotEqual(
                record_write_path,
                destination
                / "baseline-record.json",
            )

            self.assertEqual(
                scan_write_path.parent.parent,
                destination,
            )
            self.assertEqual(
                record_write_path.parent,
                scan_write_path.parent,
            )



    @patch(
        "blacklight.core.baseline_persistence."
        "validate_baseline_scan"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline_record"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_scan"
    )
    def test_save_baseline_publishes_pair_and_removes_staging(
        self,
        save_scan_mock,
        save_baseline_record_mock,
        validate_mock,
    ):
        result = BaselineScanResult(
            scan=unittest.mock.Mock(),
            baseline=unittest.mock.Mock(),
            report_context=unittest.mock.Mock(),
        )

        def write_scan(
            snapshot,
            path,
        ):
            Path(path).write_text(
                "scan",
                encoding="utf-8",
            )

        def write_record(
            record,
            path,
        ):
            Path(path).write_text(
                "record",
                encoding="utf-8",
            )

        save_scan_mock.side_effect = write_scan
        save_baseline_record_mock.side_effect = (
            write_record
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            destination = (
                Path(temp_dir) / "baseline"
            )

            saved = save_baseline(
                result,
                destination,
            )

            self.assertTrue(
                saved.scan_path.is_file()
            )
            self.assertTrue(
                saved.baseline_record_path.is_file()
            )
            self.assertEqual(
                saved.scan_path.read_text(
                    encoding="utf-8"
                ),
                "scan",
            )
            self.assertEqual(
                saved.baseline_record_path.read_text(
                    encoding="utf-8"
                ),
                "record",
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
        "blacklight.core.baseline_persistence."
        "validate_baseline_scan"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline_record"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_scan"
    )
    def test_save_baseline_cleans_staging_when_serialization_fails(
        self,
        save_scan_mock,
        save_baseline_record_mock,
        validate_mock,
    ):
        result = BaselineScanResult(
            scan=unittest.mock.Mock(),
            baseline=unittest.mock.Mock(),
            report_context=unittest.mock.Mock(),
        )

        save_scan_mock.side_effect = (
            _write_scan_file
        )
        save_baseline_record_mock.side_effect = (
            OSError("Baseline record write failed.")
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            destination = (
                Path(temp_dir) / "baseline"
            )

            with self.assertRaisesRegex(
                OSError,
                "Baseline record write failed",
            ):
                save_baseline(
                    result,
                    destination,
                )

            self.assertFalse(
                (destination / "scan.json").exists()
            )
            self.assertFalse(
                (
                    destination
                    / "baseline-record.json"
                ).exists()
            )

            self.assertEqual(
                list(
                    destination.glob(
                        ".blacklight-staging-*"
                    )
                ),
                [],
            )



    @patch(
        "blacklight.core.baseline_persistence."
        "validate_baseline_scan"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline_record"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_scan"
    )
    def test_save_baseline_refuses_existing_artifacts(
        self,
        save_scan_mock,
        save_baseline_record_mock,
        validate_mock,
    ):
        result = BaselineScanResult(
            scan=unittest.mock.Mock(),
            baseline=unittest.mock.Mock(),
            report_context=unittest.mock.Mock(),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            destination = Path(temp_dir)
            existing_scan = (
                destination / "scan.json"
            )
            existing_scan.write_text(
                "existing evidence",
                encoding="utf-8",
            )

            with self.assertRaises(
                FileExistsError
            ):
                save_baseline(
                    result,
                    destination,
                )

            self.assertEqual(
                existing_scan.read_text(
                    encoding="utf-8"
                ),
                "existing evidence",
            )
            save_scan_mock.assert_not_called()
            save_baseline_record_mock.assert_not_called()



    @patch(
        "blacklight.core.baseline_persistence."
        "validate_baseline_scan"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline_record"
    )
    @patch(
        "blacklight.core.baseline_persistence."
        "save_scan"
    )
    def test_save_baseline_rolls_back_partial_publish(
        self,
        save_scan_mock,
        save_baseline_record_mock,
        validate_mock,
    ):
        result = BaselineScanResult(
            scan=unittest.mock.Mock(),
            baseline=unittest.mock.Mock(),
            report_context=unittest.mock.Mock(),
        )

        save_scan_mock.side_effect = (
            _write_scan_file
        )
        save_baseline_record_mock.side_effect = (
            _write_baseline_record_file
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            destination = (
                Path(temp_dir) / "baseline"
            )

            original_replace = Path.replace

            def fail_record_publish(
                source,
                target,
            ):
                if (
                    Path(target).name
                    == "baseline-record.json"
                ):
                    raise OSError(
                        "Baseline record publish failed."
                    )

                return original_replace(
                    source,
                    target,
                )

            with patch.object(
                Path,
                "replace",
                fail_record_publish,
            ):
                with self.assertRaisesRegex(
                    OSError,
                    "Baseline record publish failed",
                ):
                    save_baseline(
                        result,
                        destination,
                    )

            self.assertFalse(
                (destination / "scan.json").exists()
            )
            self.assertFalse(
                (
                    destination
                    / "baseline-record.json"
                ).exists()
            )
            self.assertEqual(
                list(
                    destination.glob(
                        ".blacklight-staging-*"
                    )
                ),
                [],
            )



    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline"
    )
    def test_under_parent_uses_technician_device_label(
        self,
        save_baseline_mock,
    ):
        result = unittest.mock.Mock()
        result.baseline.machine_id = "bl-test-machine"
        result.report_context.device_label = "Front Desk"
        result.scan.metadata.hostname = "TEST-PC"

        with tempfile.TemporaryDirectory() as temp_dir:
            parent = Path(temp_dir)

            save_baseline_under_parent(
                result,
                parent,
                "Example Business",
            )

            expected_destination = (
                parent
                / "Example Business"
                / "Front Desk"
                / "baseline"
            )

            save_baseline_mock.assert_called_once_with(
                result,
                expected_destination,
            )


    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline"
    )
    def test_under_parent_records_machine_identity_after_labeled_save(
        self,
        save_baseline_mock,
    ):
        import json

        result = unittest.mock.Mock()
        result.baseline.machine_id = "bl-test-machine"
        result.report_context.device_label = "Front Desk"
        result.scan.metadata.hostname = "TEST-PC"

        def complete_save(_result, destination):
            destination.mkdir(parents=True)
            return unittest.mock.Mock(
                scan_path=destination / "scan.json",
                baseline_record_path=destination / "baseline-record.json",
            )

        save_baseline_mock.side_effect = complete_save

        with tempfile.TemporaryDirectory() as temp_dir:
            parent = Path(temp_dir)

            save_baseline_under_parent(
                result,
                parent,
                "Example Business",
            )

            history_path = (
                parent
                / "Example Business"
                / "Front Desk"
                / "machine-history.json"
            )

            self.assertTrue(history_path.is_file())

            history = json.loads(
                history_path.read_text(encoding="utf-8")
            )

            self.assertEqual(
                history["machine_id"],
                "bl-test-machine",
            )


    def test_existing_machine_ignores_hostname_change(self):
        import json

        result = unittest.mock.Mock()
        result.baseline.machine_id = "bl-test-machine"
        result.report_context.device_label = ""
        result.scan.metadata.hostname = "RENAMED-PC"

        with tempfile.TemporaryDirectory() as temp_dir:
            parent = Path(temp_dir)
            original = (
                parent / "Example Business" / "Front Desk"
            )
            original.mkdir(parents=True)

            history_path = original / "machine-history.json"
            history_path.write_text(
                json.dumps({"machine_id": "bl-test-machine"}),
                encoding="utf-8",
            )
            original_history = history_path.read_bytes()

            with patch(
                "blacklight.core.baseline_persistence.save_baseline"
            ) as save_baseline_mock:
                save_baseline_under_parent(
                    result,
                    parent,
                    "Example Business",
                )

            # Windows hostname changes must not alter the
            # technician-assigned workstation label.
            save_baseline_mock.assert_called_once_with(
                result,
                original / "baseline",
            )

            self.assertTrue(original.is_dir())
            self.assertEqual(
                history_path.read_bytes(),
                original_history,
            )
            self.assertFalse(
                (original.parent / "RENAMED-PC").exists()
            )


    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline"
    )
    def test_under_parent_uses_hostname_when_label_is_blank(
        self,
        save_baseline_mock,
    ):
        result = unittest.mock.Mock()
        result.baseline.machine_id = "bl-test-machine"
        result.report_context.device_label = ""
        result.scan.metadata.hostname = "DESKTOP-EXAMPLE"

        with tempfile.TemporaryDirectory() as temp_dir:
            parent = Path(temp_dir)

            save_baseline_under_parent(
                result,
                parent,
                "Example Business",
            )

            expected_destination = (
                parent
                / "Example Business"
                / "DESKTOP-EXAMPLE"
                / "baseline"
            )

            save_baseline_mock.assert_called_once_with(
                result,
                expected_destination,
            )


    @patch(
        "blacklight.core.baseline_persistence.save_baseline",
        side_effect=OSError("Simulated baseline save failure"),
    )
    def test_failed_labeled_save_does_not_create_machine_history(
        self,
        save_baseline_mock,
    ):
        result = unittest.mock.Mock()
        result.baseline.machine_id = "bl-test-machine"
        result.report_context.device_label = "Front Desk"
        result.scan.metadata.hostname = "TEST-PC"

        with tempfile.TemporaryDirectory() as temp_dir:
            parent = Path(temp_dir)
            workspace = parent / "Example Business" / "Front Desk"

            with self.assertRaisesRegex(
                OSError,
                "Simulated baseline save failure",
            ):
                save_baseline_under_parent(
                    result,
                    parent,
                    "Example Business",
                )

            self.assertFalse(
                (workspace / "machine-history.json").exists()
            )
            self.assertFalse(workspace.exists())

        save_baseline_mock.assert_called_once()



    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline"
    )
    def test_existing_machine_new_label_requires_confirmation(
        self,
        save_baseline_mock,
    ):
        import json

        result = unittest.mock.Mock()
        result.baseline.machine_id = "bl-test-machine"
        result.report_context.device_label = "Finance"
        result.scan.metadata.hostname = "TEST-PC"

        with tempfile.TemporaryDirectory() as temp_dir:
            parent = Path(temp_dir)
            original = (
                parent / "Example Business" / "Front Desk"
            )
            original.mkdir(parents=True)

            (original / "machine-history.json").write_text(
                json.dumps({"machine_id": "bl-test-machine"}),
                encoding="utf-8",
            )

            # A changed label requires explicit authorization.
            with self.assertRaisesRegex(
                ValueError,
                "confirmation",
            ):
                save_baseline_under_parent(
                    result,
                    parent,
                    "Example Business",
                )

            self.assertTrue(original.is_dir())
            self.assertFalse(
                (parent / "Example Business" / "Finance").exists()
            )

        save_baseline_mock.assert_not_called()



    @patch(
        "blacklight.core.baseline_persistence."
        "save_baseline"
    )
    def test_confirmed_label_change_preserves_evidence_and_history(
        self,
        save_baseline_mock,
    ):
        import json
        from blacklight.core.baseline_persistence import SavedBaseline

        result = unittest.mock.Mock()
        result.baseline.machine_id = "bl-test-machine"
        result.report_context.device_label = "Finance"
        result.scan.metadata.hostname = "TEST-PC"
        result.scan.metadata.completed_at = (
            "2026-12-01T21:23:00-05:00"
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            parent = Path(temp_dir)
            company = parent / "Example Business"
            original = company / "Front Desk"
            updated = company / "Finance"

            original.mkdir(parents=True)

            (original / "machine-history.json").write_text(
                json.dumps({"machine_id": "bl-test-machine"}),
                encoding="utf-8",
            )

            old_scan = (
                original
                / "scans"
                / "scan_2026-11-10_120000"
                / "scan.json"
            )
            old_scan.parent.mkdir(parents=True)
            old_scan.write_bytes(b"preserved historical evidence")

            def complete_save(_result, destination):
                # The save must occur before the folder is renamed.
                self.assertEqual(
                    destination,
                    original / "baseline",
                )
                destination.mkdir(parents=True)
                (destination / "scan.json").write_text(
                    "new scan", encoding="utf-8"
                )
                (destination / "baseline-record.json").write_text(
                    "new record", encoding="utf-8"
                )
                return SavedBaseline(
                    scan_path=destination / "scan.json",
                    baseline_record_path=(
                        destination / "baseline-record.json"
                    ),
                )

            save_baseline_mock.side_effect = complete_save

            saved = save_baseline_under_parent(
                result,
                parent,
                "Example Business",
                confirm_label_change=True,
            )

            self.assertFalse(original.exists())
            self.assertTrue(updated.is_dir())
            self.assertEqual(
                (
                    updated
                    / "scans"
                    / "scan_2026-11-10_120000"
                    / "scan.json"
                ).read_bytes(),
                b"preserved historical evidence",
            )

            self.assertEqual(
                saved.scan_path,
                updated / "baseline" / "scan.json",
            )

            history = json.loads(
                (updated / "machine-history.json").read_text(
                    encoding="utf-8"
                )
            )

            self.assertEqual(
                history["machine_id"],
                "bl-test-machine",
            )

            change = history["label_changes"][-1]
            self.assertEqual(change["previous_label"], "Front Desk")
            self.assertEqual(change["new_label"], "Finance")
            self.assertEqual(
                change["observed_at"],
                "2026-12-01T21:23:00-05:00",
            )


if __name__ == "__main__":
    unittest.main()
