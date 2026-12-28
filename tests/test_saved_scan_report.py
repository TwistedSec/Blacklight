import unittest
from pathlib import Path

from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.storage.scan_file import (
    LoadedScanArtifact,
    ScanIntegrityStatus,
)
from blacklight.reporting.current_state_report import (
    build_current_state_report,
)
from blacklight.reporting.saved_scan_report import (
    build_saved_scan_report,
)


class SavedScanReportTests(unittest.TestCase):
    def test_includes_artifact_provenance_and_current_state(
        self,
    ):
        scan = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="historical-scan",
                machine_id="historical-machine",
                hostname="HISTORICAL-PC",
                started_at="2026-10-05T20:35:00-04:00",
                completed_at="2026-10-05T20:36:00-04:00",
                blacklight_version="0.1.0",
                windows_name="Windows 11",
                windows_version="10.0",
                windows_build="26300",
                architecture="AMD64",
                is_elevated=True,
                scan_complete=True,
                user_account=r"HISTORICAL-PC\Technician",
            )
        )

        unverified = next(
            status
            for status in ScanIntegrityStatus
            if status.value == "Unverified"
        )

        artifact = LoadedScanArtifact(
            scan=scan,
            path=Path("historical/scan.json"),
            integrity_status=unverified,
            stored_sha256=None,
            computed_sha256="abc123",
        )

        document = build_saved_scan_report(artifact)
        current_state = build_current_state_report(scan)

        self.assertEqual(
            document.title,
            "Blacklight Full Saved Scan Report",
        )

        provenance = document.sections[0]
        self.assertEqual(
            provenance.title,
            "Saved Artifact",
        )

        fields = {
            field.label: field.value
            for field in provenance.fields
        }

        self.assertEqual(
            fields["Source file"],
            str(artifact.path),
        )
        self.assertEqual(
            fields["Integrity status"],
            "Unverified",
        )
        self.assertEqual(
            fields["Stored SHA-256"],
            "Not present",
        )
        self.assertEqual(
            fields["Computed SHA-256"],
            "abc123",
        )

        self.assertEqual(
            document.sections[1:],
            current_state.sections,
        )
        self.assertEqual(
            document.groups[1:],
            current_state.groups,
        )


if __name__ == "__main__":
    unittest.main()
