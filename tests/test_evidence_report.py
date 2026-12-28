import unittest

from blacklight.core.evidence_scan_workflow import (
    EvidenceScanResult,
)
from blacklight.models.report_context import ReportContext
from blacklight.models.scan import ScanMetadata, ScanSnapshot
from blacklight.reporting.current_state_report import (
    build_current_state_report,
)
from blacklight.reporting.evidence_report import (
    build_evidence_report,
)


class EvidenceReportTests(unittest.TestCase):
    def test_full_evidence_report_preserves_context_and_scan(self):
        scan = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="synthetic-evidence-001",
                machine_id="synthetic-machine-001",
                hostname="TEST-PC",
                started_at="2026-11-07T20:00:00-05:00",
                completed_at="2026-11-07T20:01:00-05:00",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0",
                windows_build="26300",
                architecture="AMD64",
                is_elevated=True,
                scan_complete=True,
                user_account=r"TEST-PC\\Technician",
            ),
        )

        result = EvidenceScanResult(
            scan=scan,
            report_context=ReportContext(
                organization="Test Organization",
                device_label="Lab Workstation",
                technician_name="Test Technician",
                technician_badge="1234",
                technician_badge_not_applicable=False,
            ),
        )

        document = build_evidence_report(result)
        current_state = build_current_state_report(scan)

        self.assertEqual(
            document.title,
            "Blacklight Full Evidence Report",
        )

        sections = {
            section.title: section
            for section in document.sections
        }

        self.assertIn("Report Context", sections)
        self.assertNotIn("Baseline Identification", sections)
        self.assertNotIn("Saved Artifact", sections)

        context = {
            field.label: field.value
            for field in sections["Report Context"].fields
        }

        self.assertEqual(
            context["Organization"],
            "Test Organization",
        )
        self.assertEqual(
            context["Device Label / Location"],
            "Lab Workstation",
        )
        self.assertEqual(
            context["Technician Name"],
            "Test Technician",
        )
        self.assertEqual(
            context["Badge / Employee Number"],
            "1234",
        )

        self.assertIn(
            "supplied by the operator",
            " ".join(sections["Report Context"].notes),
        )

        # Reuse every current-state evidence section and group.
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
