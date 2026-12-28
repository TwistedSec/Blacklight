import unittest
from pathlib import Path

from PySide6.QtWidgets import QApplication

from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.storage.scan_file import (
    LoadedScanArtifact,
    ScanIntegrityStatus,
)
from blacklight.ui.saved_scan_workspace import (
    SavedScanWorkspaceWidget,
)


class SavedScanWorkspaceWidgetTests(
    unittest.TestCase
):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance()

        if cls.app is None:
            cls.app = QApplication([])

    def setUp(self):
        self.widget = SavedScanWorkspaceWidget()

    def tearDown(self):
        self.widget.close()

    def test_verified_artifact_displays_provenance(
        self,
    ):
        scan = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="scan-viewer-001",
                machine_id="machine-viewer-001",
                hostname="VIEWER-PC",
                started_at=(
                    "2026-10-06T20:00:00-04:00"
                ),
                completed_at=(
                    "2026-10-06T20:00:10-04:00"
                ),
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0.26300",
                windows_build="26300",
                architecture="AMD64",
                is_elevated=True,
                scan_complete=True,
                user_account=r"VIEWER-PC\Tech",
            )
        )

        artifact = LoadedScanArtifact(
            scan=scan,
            path=Path(r"E:\Evidence\scan.json"),
            integrity_status=(
                ScanIntegrityStatus.VERIFIED
            ),
            stored_sha256="a" * 64,
            computed_sha256="a" * 64,
        )

        self.widget.set_result(
            artifact
        )

        self.assertEqual(
            self.widget.artifact_group.title(),
            "Saved Artifact",
        )

        self.assertEqual(
            self.widget.integrity_value.text(),
            "Verified",
        )

        self.assertEqual(
            self.widget.stored_hash_value.text(),
            "a" * 64,
        )

        self.assertEqual(
            self.widget.computed_hash_value.text(),
            "a" * 64,
        )

    def test_saved_scan_uses_report_instead_of_duplicate_summary(
        self,
    ):
        self.assertFalse(
            hasattr(
                self.widget,
                "evidence_group",
            )
        )

    def test_saved_scan_builds_human_readable_report(
        self,
    ):
        scan = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="scan-report-001",
                machine_id="machine-report-001",
                hostname="REPORT-PC",
                started_at="2026-10-06T20:00:00-04:00",
                completed_at="2026-10-06T20:00:10-04:00",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0.26300",
                windows_build="26300",
                architecture="AMD64",
                is_elevated=True,
                scan_complete=True,
                user_account=r"REPORT-PC\Tech",
            )
        )

        artifact = LoadedScanArtifact(
            scan=scan,
            path=Path(r"E:\Evidence\scan.json"),
            integrity_status=(
                ScanIntegrityStatus.VERIFIED
            ),
            stored_sha256="a" * 64,
            computed_sha256="a" * 64,
        )

        self.widget.set_result(
            artifact
        )

        self.assertEqual(
            self.widget.report_widget
            .title_value.text(),
            (
                "Blacklight Windows "
                "Post-Compromise Configuration Audit"
            ),
        )

        self.assertIn(
            "Scan Identity",
            self.widget.report_widget.section_groups,
        )
        self.assertIn(
            "System",
            self.widget.report_widget.section_groups,
        )
        self.assertIn(
            "Collection Status",
            self.widget.report_widget.section_groups,
        )
        self.assertIn(
            "Privileged Access",
            self.widget.report_widget.section_groups,
        )


    def test_mismatch_artifact_displays_warning_state(
        self,
    ):
        scan = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="scan-viewer-002",
                machine_id="machine-viewer-001",
                hostname="VIEWER-PC",
                started_at="2026-10-06T20:00:00-04:00",
                completed_at="2026-10-06T20:00:10-04:00",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0.26300",
                windows_build="26300",
                architecture="AMD64",
                is_elevated=True,
                scan_complete=True,
                user_account=r"VIEWER-PC\Tech",
            )
        )

        artifact = LoadedScanArtifact(
            scan=scan,
            path=Path(r"E:\Evidence\scan.json"),
            integrity_status=(
                ScanIntegrityStatus.MISMATCH
            ),
            stored_sha256="a" * 64,
            computed_sha256="b" * 64,
        )

        self.widget.set_result(
            artifact
        )

        self.assertEqual(
            self.widget.integrity_value.text(),
            "Mismatch",
        )

        self.assertEqual(
            self.widget.stored_hash_value.text(),
            "a" * 64,
        )

        self.assertEqual(
            self.widget.computed_hash_value.text(),
            "b" * 64,
        )

    def test_unverified_artifact_displays_missing_hash(
        self,
    ):
        scan = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="scan-viewer-003",
                machine_id="machine-viewer-001",
                hostname="VIEWER-PC",
                started_at="2026-10-06T20:00:00-04:00",
                completed_at="2026-10-06T20:00:10-04:00",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0.26300",
                windows_build="26300",
                architecture="AMD64",
                is_elevated=False,
                scan_complete=False,
                user_account=r"VIEWER-PC\Tech",
            )
        )

        artifact = LoadedScanArtifact(
            scan=scan,
            path=Path(r"E:\Evidence\legacy.json"),
            integrity_status=(
                ScanIntegrityStatus.UNVERIFIED
            ),
            stored_sha256=None,
            computed_sha256="c" * 64,
        )

        self.widget.set_result(
            artifact
        )

        self.assertEqual(
            self.widget.integrity_value.text(),
            "Unverified",
        )

        self.assertEqual(
            self.widget.stored_hash_value.text(),
            "Not present",
        )

if __name__ == "__main__":
    unittest.main()
