from pathlib import Path
import unittest
from unittest.mock import patch

from blacklight.core.comparison_setup import (
    load_comparison_baseline,
)
from blacklight.models.baseline import BaselineRecord
from blacklight.models.scan import ScanSnapshot


class ComparisonSetupTests(unittest.TestCase):
    def test_loads_and_validates_baseline_for_setup(
        self,
    ):
        baseline_directory = Path(
            r"E:\Blacklight Test Evidence\Saved Baseline"
        )
        baseline_record = BaselineRecord(
            baseline_id="baseline-001",
            machine_id="machine-001",
            baseline_scan_id="scan-baseline-001",
            created_at="2026-10-01T10:10:00-04:00",
            created_by="Alex",
            updated_at="2026-10-01T10:10:00-04:00",
            updated_by="Alex",
            revision=1,
        )
        baseline = unittest.mock.Mock(
            spec=ScanSnapshot
        )

        with patch(
            "blacklight.core.comparison_setup."
            "load_baseline_record",
            return_value=baseline_record,
        ) as load_record, patch(
            "blacklight.core.comparison_setup."
            "load_scan",
            return_value=baseline,
        ) as load_scan, patch(
            "blacklight.core.comparison_setup."
            "validate_baseline_scan",
        ) as validate:
            result = load_comparison_baseline(
                baseline_directory
            )

        load_record.assert_called_once_with(
            baseline_directory
            / "baseline-record.json"
        )
        load_scan.assert_called_once_with(
            baseline_directory
            / "scan.json"
        )
        validate.assert_called_once_with(
            baseline_record,
            baseline,
        )

        self.assertEqual(
            result.baseline_directory,
            baseline_directory,
        )
        self.assertIs(
            result.baseline_record,
            baseline_record,
        )
        self.assertIs(
            result.baseline,
            baseline,
        )


if __name__ == "__main__":
    unittest.main()
