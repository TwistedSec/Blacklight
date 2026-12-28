from pathlib import Path
import unittest

from PySide6.QtWidgets import QApplication

from blacklight.core.comparison_setup import (
    LoadedComparisonBaseline,
)
from blacklight.models.baseline import BaselineRecord
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.ui.comparison_setup_workspace import (
    ComparisonSetupMode,
    ComparisonSetupWorkspaceWidget,
)


def _loaded_baseline():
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

    baseline = ScanSnapshot(
        metadata=ScanMetadata(
            scan_id="scan-baseline-001",
            machine_id="machine-001",
            hostname="BASELINE-PC",
            started_at="2026-10-01T10:00:00-04:00",
            completed_at="2026-10-01T10:05:00-04:00",
            blacklight_version="0.1.0",
            windows_name="Windows 11 Pro",
            windows_version="10.0",
            windows_build="26100",
            architecture="AMD64",
            is_elevated=True,
            scan_complete=True,
            user_account=r"BASELINE-PC\Tech",
        )
    )

    return LoadedComparisonBaseline(
        baseline_directory=Path(
            r"E:\Blacklight Test Evidence\Saved Baseline"
        ),
        baseline_record=baseline_record,
        baseline=baseline,
    )


class ComparisonSetupWorkspaceWidgetTests(
    unittest.TestCase
):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance()

        if cls.app is None:
            cls.app = QApplication([])

    def test_live_scan_mode_waits_for_start_scan(
        self,
    ):
        widget = ComparisonSetupWorkspaceWidget(
            ComparisonSetupMode.LIVE_SCAN
        )

        try:
            widget.set_baseline(
                _loaded_baseline()
            )

            self.assertEqual(
                widget.title_value.text(),
                "Baseline Ready",
            )
            self.assertEqual(
                widget.machine_value.text(),
                "BASELINE-PC",
            )
            self.assertEqual(
                widget.baseline_id_value.text(),
                "baseline-001",
            )
            self.assertEqual(
                widget.revision_value.text(),
                "1",
            )
            self.assertEqual(
                widget.scan_id_value.text(),
                "scan-baseline-001",
            )
            self.assertEqual(
                widget.windows_value.text(),
                "Windows 11 Pro \u2014 Build 26100",
            )
            self.assertEqual(
                widget.completed_value.text(),
                "2026-10-01T10:05:00-04:00",
            )
            self.assertEqual(
                widget.instruction_value.text(),
                (
                    "Baseline ready. Start a new scan "
                    "to compare against this baseline."
                ),
            )
            self.assertEqual(
                widget.action_button.text(),
                "Start Scan",
            )
        finally:
            widget.close()

    def test_saved_scan_mode_waits_for_second_scan(
        self,
    ):
        widget = ComparisonSetupWorkspaceWidget(
            ComparisonSetupMode.SAVED_SCAN
        )

        try:
            widget.set_baseline(
                _loaded_baseline()
            )

            self.assertEqual(
                widget.instruction_value.text(),
                (
                    "Baseline ready. Select a saved scan "
                    "to compare against this baseline."
                ),
            )
            self.assertEqual(
                widget.action_button.text(),
                "Select Comparison Scan",
            )

            self.assertFalse(
                hasattr(
                    widget,
                    "change_count_value",
                )
            )
        finally:
            widget.close()


if __name__ == "__main__":
    unittest.main()
