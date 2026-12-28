import unittest
from pathlib import Path
from unittest.mock import patch

from blacklight.core.comparison_result import (
    ComparisonResult,
)
from blacklight.core.comparison_scan_workflow import (
    run_comparison_scan,
    run_comparison_scan_from_loaded_baseline,
)
from blacklight.core.comparison_setup import (
    LoadedComparisonBaseline,
)


class ComparisonScanWorkflowTests(
    unittest.TestCase
):
    def test_invalid_baseline_prevents_fresh_evidence_scan(
        self,
    ):
        baseline_record = object()
        baseline = object()
        report_context = object()

        with patch(
            "blacklight.core."
            "comparison_scan_workflow."
            "load_baseline_record",
            return_value=baseline_record,
        ), patch(
            "blacklight.core."
            "comparison_scan_workflow."
            "load_scan",
            return_value=baseline,
        ), patch(
            "blacklight.core."
            "comparison_scan_workflow."
            "validate_baseline_scan",
            side_effect=ValueError(
                "Baseline does not match scan."
            ),
        ), patch(
            "blacklight.core."
            "comparison_scan_workflow."
            "run_evidence_scan",
        ) as run_evidence_scan, patch(
            "blacklight.core."
            "comparison_scan_workflow."
            "build_comparison_workflow_state",
        ) as build_comparison:

            with self.assertRaisesRegex(
                ValueError,
                "Baseline does not match scan",
            ):
                run_comparison_scan(
                    r"E:\Saved Baseline",
                    report_context,
                )

        run_evidence_scan.assert_not_called()
        build_comparison.assert_not_called()


    def test_runs_fresh_scan_against_validated_baseline(
        self,
    ):
        baseline_record = object()
        baseline = object()
        current = object()
        comparison = object()
        report_context = object()
        progress_callback = object()

        evidence_result = unittest.mock.Mock()
        evidence_result.scan = current

        with patch(
            "blacklight.core."
            "comparison_scan_workflow."
            "load_baseline_record",
            return_value=baseline_record,
        ) as load_baseline_record, patch(
            "blacklight.core."
            "comparison_scan_workflow."
            "load_scan",
            return_value=baseline,
        ) as load_scan, patch(
            "blacklight.core."
            "comparison_scan_workflow."
            "validate_baseline_scan",
        ) as validate_baseline_scan, patch(
            "blacklight.core."
            "comparison_scan_workflow."
            "run_evidence_scan",
            return_value=evidence_result,
        ) as run_evidence_scan, patch(
            "blacklight.core."
            "comparison_scan_workflow."
            "build_comparison_workflow_state",
            return_value=comparison,
        ) as build_comparison:

            result = run_comparison_scan(
                r"E:\Saved Baseline",
                report_context,
                progress_callback=progress_callback,
            )

        self.assertIsInstance(
            result,
            ComparisonResult,
        )
        self.assertIs(
            result.baseline_record,
            baseline_record,
        )
        self.assertIs(
            result.baseline,
            baseline,
        )
        self.assertIs(
            result.current,
            current,
        )
        self.assertIs(
            result.comparison,
            comparison,
        )
        self.assertIs(
            result.report_context,
            report_context,
        )

        load_baseline_record.assert_called_once_with(
            Path(
                r"E:\Saved Baseline"
            ) / "baseline-record.json"
        )
        load_scan.assert_called_once_with(
            Path(
                r"E:\Saved Baseline"
            ) / "scan.json"
        )

        validate_baseline_scan.assert_called_once_with(
            baseline_record,
            baseline,
        )

        run_evidence_scan.assert_called_once_with(
            report_context,
            progress_callback=progress_callback,
        )

        build_comparison.assert_called_once_with(
            baseline,
            current,
        )


    def test_runs_fresh_scan_against_exact_loaded_baseline(
        self,
    ):
        baseline_record = object()
        baseline = object()
        current = object()
        comparison = object()
        report_context = object()
        progress_callback = object()

        loaded_baseline = LoadedComparisonBaseline(
            baseline_directory=Path(
                r"E:\Saved Baseline"
            ),
            baseline_record=baseline_record,
            baseline=baseline,
        )

        evidence_result = unittest.mock.Mock()
        evidence_result.scan = current

        with patch(
            "blacklight.core."
            "comparison_scan_workflow."
            "load_baseline_record",
        ) as load_baseline_record, patch(
            "blacklight.core."
            "comparison_scan_workflow."
            "load_scan",
        ) as load_scan, patch(
            "blacklight.core."
            "comparison_scan_workflow."
            "validate_baseline_scan",
        ) as validate_baseline_scan, patch(
            "blacklight.core."
            "comparison_scan_workflow."
            "run_evidence_scan",
            return_value=evidence_result,
        ) as run_evidence_scan, patch(
            "blacklight.core."
            "comparison_scan_workflow."
            "build_comparison_workflow_state",
            return_value=comparison,
        ) as build_comparison:

            result = (
                run_comparison_scan_from_loaded_baseline(
                    loaded_baseline,
                    report_context,
                    progress_callback=progress_callback,
                )
            )

        load_baseline_record.assert_not_called()
        load_scan.assert_not_called()
        validate_baseline_scan.assert_not_called()

        run_evidence_scan.assert_called_once_with(
            report_context,
            progress_callback=progress_callback,
        )
        build_comparison.assert_called_once_with(
            baseline,
            current,
        )

        self.assertIs(
            result.baseline_record,
            baseline_record,
        )
        self.assertIs(
            result.baseline,
            baseline,
        )
        self.assertIs(
            result.current,
            current,
        )
        self.assertIs(
            result.comparison,
            comparison,
        )
        self.assertIs(
            result.report_context,
            report_context,
        )



if __name__ == "__main__":
    unittest.main()
