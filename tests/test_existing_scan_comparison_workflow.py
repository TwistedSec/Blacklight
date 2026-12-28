import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

from blacklight.core.comparison_result import (
    ComparisonResult,
)
from blacklight.core.existing_scan_comparison_workflow import (
    compare_existing_scan_from_loaded_baseline,
    compare_existing_scans,
)
from blacklight.core.comparison_setup import (
    LoadedComparisonBaseline,
)


class ExistingScanComparisonWorkflowTests(
    unittest.TestCase
):
    def test_loads_validated_baseline_and_current_scan(
        self,
    ):
        baseline_record = object()
        baseline = object()
        current = object()
        comparison = object()

        with patch(
            "blacklight.core."
            "existing_scan_comparison_workflow."
            "load_baseline_record",
            return_value=baseline_record,
        ) as load_baseline_record, patch(
            "blacklight.core."
            "existing_scan_comparison_workflow."
            "load_scan",
            side_effect=[
                baseline,
                current,
            ],
        ) as load_scan, patch(
            "blacklight.core."
            "existing_scan_comparison_workflow."
            "validate_baseline_scan",
        ) as validate_baseline_scan, patch(
            "blacklight.core."
            "existing_scan_comparison_workflow."
            "build_comparison_workflow_state",
            return_value=comparison,
        ) as build_comparison:

            result = compare_existing_scans(
                r"E:\Saved Baseline",
                r"E:\Evidence\follow-up.json",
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

        load_baseline_record.assert_called_once_with(
            Path(
                r"E:\Saved Baseline"
            ) / "baseline-record.json"
        )

        self.assertEqual(
            load_scan.call_args_list,
            [
                call(
                    Path(
                        r"E:\Saved Baseline"
                    ) / "scan.json"
                ),
                call(
                    r"E:\Evidence\follow-up.json"
                ),
            ],
        )

        validate_baseline_scan.assert_called_once_with(
            baseline_record,
            baseline,
        )

        build_comparison.assert_called_once_with(
            baseline,
            current,
        )


    def test_compares_saved_scan_against_exact_loaded_baseline(
        self,
    ):
        baseline_record = object()
        baseline = object()
        current = object()
        comparison = object()

        loaded_baseline = LoadedComparisonBaseline(
            baseline_directory=Path(
                r"E:\Saved Baseline"
            ),
            baseline_record=baseline_record,
            baseline=baseline,
        )

        current_path = (
            r"E:\Evidence\follow-up.json"
        )

        with patch(
            "blacklight.core."
            "existing_scan_comparison_workflow."
            "load_baseline_record",
        ) as load_baseline_record, patch(
            "blacklight.core."
            "existing_scan_comparison_workflow."
            "load_scan",
            return_value=current,
        ) as load_scan, patch(
            "blacklight.core."
            "existing_scan_comparison_workflow."
            "validate_baseline_scan",
        ) as validate_baseline_scan, patch(
            "blacklight.core."
            "existing_scan_comparison_workflow."
            "build_comparison_workflow_state",
            return_value=comparison,
        ) as build_comparison:

            result = (
                compare_existing_scan_from_loaded_baseline(
                    loaded_baseline,
                    current_path,
                )
            )

        load_baseline_record.assert_not_called()
        validate_baseline_scan.assert_not_called()

        load_scan.assert_called_once_with(
            current_path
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



    def test_restores_sibling_review_for_saved_comparison(
        self,
    ):
        baseline_record = object()
        baseline = object()
        current = object()
        comparison = object()
        review = object()

        loaded_baseline = LoadedComparisonBaseline(
            baseline_directory=Path(
                r"E:\Saved Baseline"
            ),
            baseline_record=baseline_record,
            baseline=baseline,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            current_path = (
                Path(temp_dir) / "scan.json"
            )
            review_path = (
                Path(temp_dir) / "review.json"
            )

            review_path.write_text(
                "{}",
                encoding="utf-8",
            )

            with patch(
                "blacklight.core."
                "existing_scan_comparison_workflow."
                "load_scan",
                return_value=current,
            ), patch(
                "blacklight.core."
                "existing_scan_comparison_workflow."
                "build_comparison_workflow_state",
                return_value=comparison,
            ), patch(
                "blacklight.core."
                "existing_scan_comparison_workflow."
                "load_saved_comparison_review",
                return_value=review,
            ) as load_review:

                result = (
                    compare_existing_scan_from_loaded_baseline(
                        loaded_baseline,
                        current_path,
                    )
                )

        load_review.assert_called_once()

        called_result, called_path = (
            load_review.call_args.args
        )

        self.assertIs(
            called_result.baseline,
            baseline,
        )
        self.assertIs(
            called_result.current,
            current,
        )
        self.assertEqual(
            called_path,
            review_path,
        )

        self.assertIs(
            result.review,
            review,
        )



    def test_saved_scan_without_review_sidecar_keeps_review_none(
        self,
    ):
        baseline_record = object()
        baseline = object()
        current = object()
        comparison = object()

        loaded_baseline = LoadedComparisonBaseline(
            baseline_directory=Path(
                r"E:\Saved Baseline"
            ),
            baseline_record=baseline_record,
            baseline=baseline,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            current_path = (
                Path(temp_dir) / "scan.json"
            )

            with patch(
                "blacklight.core."
                "existing_scan_comparison_workflow."
                "load_scan",
                return_value=current,
            ), patch(
                "blacklight.core."
                "existing_scan_comparison_workflow."
                "build_comparison_workflow_state",
                return_value=comparison,
            ), patch(
                "blacklight.core."
                "existing_scan_comparison_workflow."
                "load_saved_comparison_review",
            ) as load_review:

                result = (
                    compare_existing_scan_from_loaded_baseline(
                        loaded_baseline,
                        current_path,
                    )
                )

        load_review.assert_not_called()

        self.assertIsNone(
            result.review
        )



if __name__ == "__main__":
    unittest.main()
