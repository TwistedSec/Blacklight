import unittest

from blacklight.core.baseline_scan_workflow import (
    BaselineScanResult,
)
from blacklight.models.baseline import BaselineRecord
from blacklight.models.report_context import ReportContext
from blacklight.models.scan import ScanMetadata, ScanSnapshot
from blacklight.reporting.baseline_report import (
    build_baseline_report,
)
from blacklight.reporting.current_state_report import (
    build_current_state_report,
)


class BaselineReportTests(unittest.TestCase):
    def test_includes_baseline_context_and_full_current_state(self):
        scan = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="scan-baseline-test",
                machine_id="bl-machine-test",
                hostname="BLACKLIGHT-TEST",
                started_at="2026-11-07T20:00:00-05:00",
                completed_at="2026-11-07T20:01:00-05:00",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0",
                windows_build="26300",
                architecture="AMD64",
                is_elevated=True,
                scan_complete=True,
                user_account=r"BLACKLIGHT-TEST\Technician",
            )
        )

        result = BaselineScanResult(
            scan=scan,
            baseline=BaselineRecord(
                baseline_id="baseline-test",
                machine_id="bl-machine-test",
                baseline_scan_id="scan-baseline-test",
                created_at="2026-11-07T20:01:00-05:00",
                created_by="Technician",
                updated_at="2026-11-07T20:01:00-05:00",
                updated_by="Technician",
                revision=1,
            ),
            report_context=ReportContext(
                organization="Test Organization",
                device_label="Front Office PC",
                technician_name="Test Technician",
                technician_badge="1234",
                technician_badge_not_applicable=False,
            ),
        )

        document = build_baseline_report(result)
        current_state = build_current_state_report(scan)

        self.assertEqual(
            document.title,
            "Blacklight Full Baseline Report",
        )

        sections = {
            section.title: section
            for section in document.sections
        }

        baseline_fields = {
            field.label: field.value
            for field in sections["Baseline Identification"].fields
        }
        self.assertEqual(
            baseline_fields["Baseline ID"],
            "baseline-test",
        )
        self.assertEqual(
            baseline_fields["Machine ID"],
            "bl-machine-test",
        )
        self.assertEqual(
            baseline_fields["Baseline Scan ID"],
            "scan-baseline-test",
        )
        self.assertEqual(
            baseline_fields["Revision"],
            "1",
        )

        context_fields = {
            field.label: field.value
            for field in sections["Report Context"].fields
        }
        self.assertEqual(
            context_fields["Organization"],
            "Test Organization",
        )
        self.assertEqual(
            context_fields["Device Label / Location"],
            "Front Office PC",
        )
        self.assertEqual(
            context_fields["Technician Name"],
            "Test Technician",
        )
        self.assertEqual(
            context_fields["Badge / Employee Number"],
            "1234",
        )

        self.assertEqual(
            document.sections[2:],
            current_state.sections,
        )
        self.assertEqual(
            document.groups[1:],
            current_state.groups,
        )


if __name__ == "__main__":
    unittest.main()
