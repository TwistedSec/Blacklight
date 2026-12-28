import unittest
from unittest.mock import patch

from blacklight.models.report_context import (
    ReportContext,
)


class BaselineScanWorkflowTests(
    unittest.TestCase
):
    @patch(
        "blacklight.core.baseline_scan_workflow."
        "create_baseline_record"
    )
    @patch(
        "blacklight.core.baseline_scan_workflow."
        "run_scan"
    )
    def test_baseline_scan_collects_and_designates_scan(
        self,
        run_scan_mock,
        create_baseline_mock,
    ):
        from blacklight.core.baseline_scan_workflow import (
            run_baseline_scan,
        )

        scan = unittest.mock.Mock()
        baseline = unittest.mock.Mock()
        progress_callback = object()

        run_scan_mock.return_value = scan
        create_baseline_mock.return_value = (
            baseline
        )

        report_context = ReportContext(
            organization="Example Security",
            device_label="Main Workstation",
            technician_name="Alex Example",
            technician_badge="8675309",
            technician_badge_not_applicable=False,
        )

        result = run_baseline_scan(
            report_context,
            progress_callback=progress_callback,
            baseline_id="baseline-001",
            designated_at=(
                "2026-10-04T19:01:00-04:00"
            ),
        )

        run_scan_mock.assert_called_once_with(
            progress_callback=progress_callback,
        )

        create_baseline_mock.assert_called_once_with(
            scan,
            baseline_id="baseline-001",
            designated_by="Alex Example",
            designated_at=(
                "2026-10-04T19:01:00-04:00"
            ),
        )

        self.assertIs(
            result.scan,
            scan,
        )
        self.assertIs(
            result.baseline,
            baseline,
        )
        self.assertIs(
            result.report_context,
            report_context,
        )


    @patch(
        "blacklight.core.baseline_scan_workflow."
        "create_baseline_record"
    )
    @patch(
        "blacklight.core.baseline_scan_workflow."
        "run_scan"
    )
    @patch(
        "blacklight.core.baseline_scan_workflow."
        "uuid4"
    )
    @patch(
        "blacklight.core.baseline_scan_workflow."
        "_now_iso"
    )
    def test_baseline_scan_generates_designation_metadata(
        self,
        now_mock,
        uuid_mock,
        run_scan_mock,
        create_baseline_mock,
    ):
        from blacklight.core.baseline_scan_workflow import (
            run_baseline_scan,
        )

        scan = unittest.mock.Mock()
        baseline = unittest.mock.Mock()

        run_scan_mock.return_value = scan
        create_baseline_mock.return_value = baseline
        uuid_mock.return_value = "generated-baseline-id"
        now_mock.return_value = (
            "2026-10-04T19:02:00-04:00"
        )

        report_context = ReportContext(
            organization="Example Security",
            device_label="Main Workstation",
            technician_name="Alex Example",
            technician_badge=None,
            technician_badge_not_applicable=True,
        )

        result = run_baseline_scan(
            report_context
        )

        run_scan_mock.assert_called_once_with()

        create_baseline_mock.assert_called_once_with(
            scan,
            baseline_id="generated-baseline-id",
            designated_by="Alex Example",
            designated_at=(
                "2026-10-04T19:02:00-04:00"
            ),
        )

        self.assertIs(
            result.scan,
            scan,
        )
        self.assertIs(
            result.baseline,
            baseline,
        )
        self.assertIs(
            result.report_context,
            report_context,
        )



if __name__ == "__main__":
    unittest.main()
