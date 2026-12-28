from unittest import TestCase
from unittest.mock import patch

from blacklight.core.evidence_scan_workflow import (
    EvidenceScanResult,
    run_evidence_scan,
)
from blacklight.models.report_context import ReportContext


class EvidenceScanWorkflowTests(TestCase):
    def test_run_evidence_scan_keeps_report_context_separate(self):
        report_context = ReportContext(
            organization="Example Medical Clinic",
            device_label="Front Desk",
            technician_name="Alex",
            technician_badge="1234",
            technician_badge_not_applicable=False,
        )

        scan = object()

        with patch(
            "blacklight.core.evidence_scan_workflow.run_scan",
            return_value=scan,
        ) as run_scan_mock:
            result = run_evidence_scan(
                report_context
            )

        run_scan_mock.assert_called_once_with()

        self.assertIsInstance(
            result,
            EvidenceScanResult,
        )
        self.assertIs(
            result.scan,
            scan,
        )
        self.assertIs(
            result.report_context,
            report_context,
        )


    def test_run_evidence_scan_passes_progress_callback_to_scan(
        self,
    ):
        report_context = ReportContext(
            organization="Example Medical Clinic",
            device_label="Front Desk",
            technician_name="Alex",
            technician_badge=None,
            technician_badge_not_applicable=True,
        )

        scan = object()
        progress_callback = object()

        with patch(
            "blacklight.core.evidence_scan_workflow.run_scan",
            return_value=scan,
        ) as run_scan_mock:
            result = run_evidence_scan(
                report_context,
                progress_callback=progress_callback,
            )

        run_scan_mock.assert_called_once_with(
            progress_callback=progress_callback,
        )

        self.assertIs(
            result.scan,
            scan,
        )
        self.assertIs(
            result.report_context,
            report_context,
        )
