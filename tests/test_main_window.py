from pathlib import Path
import unittest
from unittest.mock import patch

from blacklight.reporting.models import ReportDocument
from blacklight.ui.comparison_workspace import ComparisonWorkspaceWidget
from blacklight.ui.saved_scan_workspace import SavedScanWorkspaceWidget

from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QToolBar,
)

from blacklight.core.scan_runner import (
    ScanProgress,
)
from blacklight.ui.main_window import (
    BlacklightWindow,
)


class BlacklightMainWindowTests(
    unittest.TestCase
):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance()

        if cls.app is None:
            cls.app = QApplication([])

    def setUp(self):
        self.window = BlacklightWindow()

    def tearDown(self):
        self.window.close()

    def test_evidence_scan_cancel_does_not_run_scan(
        self,
    ):
        with patch(
            "blacklight.ui.main_window.ReportContextDialog"
        ) as dialog_class, patch(
            "blacklight.ui.main_window.run_evidence_scan"
        ) as run_scan_mock:
            dialog = dialog_class.return_value
            dialog.exec.return_value = QDialog.Rejected

            self.window.evidence_scan_button.click()

        dialog_class.assert_called_once_with(
            self.window
        )
        run_scan_mock.assert_not_called()

    def test_baseline_scan_accept_schedules_report_context(
        self,
    ):
        report_context = object()
        progress_callback = object()

        with patch(
            "blacklight.ui.main_window.ReportContextDialog"
        ) as dialog_class, patch.object(
            self.window,
            "_start_scan_operation",
        ) as start_mock:
            dialog = dialog_class.return_value
            dialog.exec.return_value = QDialog.Accepted
            dialog.report_context.return_value = (
                report_context
            )

            self.window.baseline_scan_button.click()

        dialog_class.assert_called_once_with(
            self.window
        )
        dialog.report_context.assert_called_once_with()
        start_mock.assert_called_once()

        operation = start_mock.call_args.args[0]

        with patch(
            "blacklight.ui.main_window.run_baseline_scan"
        ) as run_scan_mock:
            operation(
                progress_callback
            )

        run_scan_mock.assert_called_once_with(
            report_context,
            progress_callback=progress_callback,
        )


    def test_evidence_scan_accept_schedules_report_context(
        self,
    ):
        report_context = object()
        progress_callback = object()

        with patch(
            "blacklight.ui.main_window.ReportContextDialog"
        ) as dialog_class, patch.object(
            self.window,
            "_start_scan_operation",
        ) as start_mock:
            dialog = dialog_class.return_value
            dialog.exec.return_value = QDialog.Accepted
            dialog.report_context.return_value = (
                report_context
            )

            self.window.evidence_scan_button.click()

        dialog_class.assert_called_once_with(
            self.window
        )
        dialog.report_context.assert_called_once_with()
        start_mock.assert_called_once()

        operation = start_mock.call_args.args[0]

        with patch(
            "blacklight.ui.main_window.run_evidence_scan"
        ) as run_scan_mock:
            operation(
                progress_callback
            )

        run_scan_mock.assert_called_once_with(
            report_context,
            progress_callback=progress_callback,
        )

    def test_evidence_scan_does_not_replace_workspace_before_completion(
        self,
    ):
        existing_workspace = object()
        self.window.current_workspace = (
            existing_workspace
        )

        with patch(
            "blacklight.ui.main_window.ReportContextDialog"
        ) as dialog_class, patch.object(
            self.window,
            "_start_scan_operation",
        ):
            dialog = dialog_class.return_value
            dialog.exec.return_value = QDialog.Accepted
            dialog.report_context.return_value = object()

            self.window.evidence_scan_button.click()

        self.assertIs(
            self.window.current_workspace,
            existing_workspace,
        )

    def test_evidence_scan_cancel_preserves_current_workspace(
        self,
    ):
        existing_workspace = object()
        self.window.current_workspace = (
            existing_workspace
        )

        with patch(
            "blacklight.ui.main_window.ReportContextDialog"
        ) as dialog_class, patch(
            "blacklight.ui.main_window.run_evidence_scan"
        ) as run_scan_mock:
            dialog = dialog_class.return_value
            dialog.exec.return_value = QDialog.Rejected

            self.window.evidence_scan_button.click()

        self.assertIs(
            self.window.current_workspace,
            existing_workspace,
        )
        run_scan_mock.assert_not_called()

    def test_evidence_scan_does_not_update_workspace_before_completion(
        self,
    ):
        with patch(
            "blacklight.ui.main_window.ReportContextDialog"
        ) as dialog_class, patch.object(
            self.window,
            "_start_scan_operation",
        ):
            dialog = dialog_class.return_value
            dialog.exec.return_value = QDialog.Accepted
            dialog.report_context.return_value = object()

            self.window.evidence_scan_button.click()

        self.assertEqual(
            self.window.workspace_status_label.text(),
            "No scan loaded.",
        )
        self.assertFalse(
            self.window.generate_pdf_button.isEnabled()
        )

    def test_window_starts_with_workflow_shell(
        self,
    ):
        self.assertEqual(
            self.window.windowTitle(),
            "Blacklight",
        )

        self.assertEqual(
            self.window.workspace_group.title(),
            "Current Workspace",
        )

        self.assertEqual(
            self.window.workflow_button_layout.count(),
            4,
        )

        expected_buttons = (
            self.window.evidence_scan_button,
            self.window.baseline_scan_button,
            self.window.comparison_scan_button,
            self.window.compare_scans_button,
        )

        actual_buttons = tuple(
            self.window.workflow_button_layout
            .itemAt(index)
            .widget()
            for index in range(
                self.window.workflow_button_layout.count()
            )
        )

        self.assertEqual(
            actual_buttons,
            expected_buttons,
        )

    def test_open_existing_scan_starts_background_load(
        self,
    ):
        scan_path = r"E:\Evidence\scan.json"

        with patch.object(
            self.window,
            "_can_replace_current_workspace",
            return_value=True,
        ) as replace_guard, patch(
            "blacklight.ui.main_window."
            "QFileDialog.getOpenFileName",
            return_value=(
                scan_path,
                "JSON Files (*.json)",
            ),
        ) as file_dialog, patch.object(
            self.window,
            "_start_background_operation",
        ) as start_background:
            self.window.open_scan_button.click()

        replace_guard.assert_called_once_with()

        file_dialog.assert_called_once_with(
            self.window,
            "Open Existing Scan",
            "",
            "JSON Files (*.json)",
        )

        start_background.assert_called_once()

        operation = (
            start_background.call_args.args[0]
        )
        on_success = (
            start_background.call_args.args[1]
        )

        self.assertEqual(
            on_success,
            self.window._complete_open_scan,
        )

        self.assertEqual(
            start_background.call_args.kwargs[
                "operation_name"
            ],
            "Open scan",
        )

        with patch(
            "blacklight.ui.main_window."
            "load_scan_artifact",
            return_value=object(),
        ) as load_artifact:
            operation()

        load_artifact.assert_called_once_with(
            scan_path
        )


    def test_open_existing_scan_cancel_preserves_workspace(
        self,
    ):
        existing_workspace = object()
        self.window.current_workspace = (
            existing_workspace
        )

        with patch.object(
            self.window,
            "_can_replace_current_workspace",
            return_value=True,
        ), patch(
            "blacklight.ui.main_window."
            "QFileDialog.getOpenFileName",
            return_value=("", ""),
        ), patch.object(
            self.window,
            "_start_background_operation",
        ) as start_background:
            self.window.open_scan_button.click()

        self.assertIs(
            self.window.current_workspace,
            existing_workspace,
        )

        start_background.assert_not_called()

    def test_complete_open_scan_marks_workspace_saved(
        self,
    ):
        result = object()

        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_discard_label = (
            "Evidence Scan"
        )
        self.window._current_workspace_is_unsaved_baseline = (
            True
        )

        with patch(
            "blacklight.ui.main_window."
            "SavedScanWorkspaceWidget.set_result"
        ):
            self.window._complete_open_scan(
                result
            )

        self.assertIs(
            self.window.current_workspace,
            result,
        )

        self.assertFalse(
            self.window._current_workspace_is_unsaved
        )

        self.assertIsNone(
            self.window._current_workspace_discard_label
        )

        self.assertFalse(
            self.window._current_workspace_is_unsaved_baseline
        )

        self.assertEqual(
            self.window.workspace_status_label.text(),
            "Saved Scan",
        )

        self.assertFalse(
            self.window.save_baseline_button.isEnabled()
        )


    def test_open_existing_scan_respects_unsaved_workspace_guard(
        self,
    ):
        existing_workspace = object()
        self.window.current_workspace = (
            existing_workspace
        )

        with patch.object(
            self.window,
            "_can_replace_current_workspace",
            return_value=False,
        ) as replace_guard, patch(
            "blacklight.ui.main_window."
            "QFileDialog.getOpenFileName",
        ) as file_dialog, patch.object(
            self.window,
            "_start_background_operation",
        ) as start_background:
            self.window.open_scan_button.click()

        replace_guard.assert_called_once_with()
        file_dialog.assert_not_called()
        start_background.assert_not_called()

        self.assertIs(
            self.window.current_workspace,
            existing_workspace,
        )


    def test_workspace_open_action_state(self):
        self.assertTrue(
            self.window.open_scan_button
            .isEnabled()
        )
        self.assertEqual(
            self.window.open_scan_button.text(),
            "Open Existing Scan",
        )

        self.assertIsNone(
            self.window.findChild(
                QToolBar,
                "main_toolbar",
            )
        )

    def test_initial_workflow_button_state(
        self,
    ):
        self.assertTrue(
            self.window.evidence_scan_button
            .isEnabled()
        )

        self.assertTrue(
            self.window.baseline_scan_button
            .isEnabled()
        )

        self.assertTrue(
            self.window.comparison_scan_button
            .isEnabled()
        )

        self.assertTrue(
            self.window.compare_scans_button
            .isEnabled()
        )

        self.assertEqual(
            self.window.evidence_scan_button.text(),
            "Evidence Scan",
        )

        self.assertEqual(
            self.window.baseline_scan_button.text(),
            "Baseline Scan",
        )

        self.assertEqual(
            self.window.comparison_scan_button.text(),
            "Scan Against Baseline",
        )

        self.assertEqual(
            self.window.compare_scans_button.text(),
            "Compare Saved Scans",
        )

    def test_workspace_starts_empty(self):
        self.assertEqual(
            self.window.workspace_status_label
            .text(),
            "No scan loaded.",
        )

        self.assertEqual(
            self.window.statusBar()
            .currentMessage(),
            "Ready",
        )

        self.assertEqual(
            self.window.generate_pdf_button.text(),
            "Generate PDF",
        )
        self.assertFalse(
            self.window.generate_pdf_button
            .isEnabled()
        )

    @patch(
        "blacklight.ui.main_window."
        "EvidenceWorkspaceWidget.set_result"
    )
    def test_successful_evidence_scan_displays_workspace(
        self,
        set_result,
    ):
        result = object()

        self.window._complete_evidence_scan(
            result
        )

        set_result.assert_called_once_with(
            result
        )

        self.assertIsNotNone(
            self.window.current_workspace_widget
        )

        self.assertIs(
            self.window.current_workspace_widget.parent(),
            self.window.workspace_content,
        )

        self.assertEqual(
            self.window.workspace_content_layout.indexOf(
                self.window.current_workspace_widget
            ),
            0,
        )

    @patch(
        "blacklight.ui.main_window."
        "EvidenceWorkspaceWidget.set_result"
    )
    def test_second_evidence_scan_replaces_workspace(
        self,
        set_result_mock,
    ):
        first_result = object()
        second_result = object()

        self.window._complete_evidence_scan(
            first_result
        )

        first_widget = (
            self.window.current_workspace_widget
        )

        self.window._complete_evidence_scan(
            second_result
        )

        second_widget = (
            self.window.current_workspace_widget
        )

        self.assertIsNot(
            first_widget,
            second_widget,
        )
        self.assertEqual(
            self.window.workspace_content_layout.count(),
            1,
        )
        self.assertEqual(
            self.window.workspace_content_layout.indexOf(
                second_widget
            ),
            0,
        )
        self.assertEqual(
            self.window.workspace_content_layout.indexOf(
                first_widget
            ),
            -1,
        )
        self.assertIs(
            self.window.current_workspace,
            second_result,
        )

    def test_scan_busy_state_disables_workflow_actions(
        self,
    ):
        self.window._set_scan_busy(
            True
        )

        self.assertEqual(
            self.window.statusBar().currentMessage(),
            "Scanning...",
        )

        self.assertFalse(
            self.window.evidence_scan_button.isEnabled()
        )
        self.assertFalse(
            self.window.baseline_scan_button.isEnabled()
        )
        self.assertFalse(
            self.window.compare_scans_button.isEnabled()
        )
        self.assertFalse(
            self.window.comparison_scan_button.isEnabled()
        )
        self.assertFalse(
            self.window.open_scan_button.isEnabled()
        )
        self.assertFalse(
            self.window.generate_pdf_button.isEnabled()
        )


    def test_scan_busy_state_restores_actions(
        self,
    ):
        self.window._set_scan_busy(
            True
        )
        self.window._set_scan_busy(
            False
        )

        self.assertEqual(
            self.window.statusBar().currentMessage(),
            "Ready",
        )

        self.assertTrue(
            self.window.evidence_scan_button.isEnabled()
        )
        self.assertTrue(
            self.window.baseline_scan_button.isEnabled()
        )
        self.assertTrue(
            self.window.compare_scans_button.isEnabled()
        )
        self.assertTrue(
            self.window.comparison_scan_button.isEnabled()
        )
        self.assertTrue(
            self.window.open_scan_button.isEnabled()
        )
        self.assertFalse(
            self.window.generate_pdf_button.isEnabled()
        )

        self.window.current_workspace = object()

        self.window._set_scan_busy(
            True
        )
        self.window._set_scan_busy(
            False
        )

        # A non-comparison workspace must not gain PDF export
        # merely because the busy state has ended.
        self.assertFalse(
            self.window.generate_pdf_button.isEnabled()
        )


    def test_busy_state_restores_unsaved_baseline_save_action(
        self,
    ):
        self.window.current_workspace = object()
        self.window._current_workspace_is_unsaved_baseline = True
        self.window.save_baseline_button.setEnabled(
            True
        )

        self.window._set_scan_busy(
            True
        )

        self.assertFalse(
            self.window.save_baseline_button.isEnabled()
        )

        self.window._set_scan_busy(
            False
        )

        self.assertTrue(
            self.window.save_baseline_button.isEnabled()
        )


    def test_comparison_scan_respects_workspace_guard(
        self,
    ):
        workspace = object()
        self.window.current_workspace = workspace

        with patch.object(
            self.window,
            "_can_replace_current_workspace",
            return_value=False,
        ) as replacement_guard, patch(
            "blacklight.ui.main_window."
            "QFileDialog.getExistingDirectory",
        ) as baseline_dialog, patch(
            "blacklight.ui.main_window."
            "ReportContextDialog",
        ) as dialog_type, patch.object(
            self.window,
            "_start_scan_operation",
        ) as start_scan:

            self.window.comparison_scan_button.click()

        replacement_guard.assert_called_once_with()
        baseline_dialog.assert_not_called()
        dialog_type.assert_not_called()
        start_scan.assert_not_called()

        self.assertIs(
            self.window.current_workspace,
            workspace,
        )


    def test_comparison_scan_baseline_cancel_preserves_workspace(
        self,
    ):
        workspace = object()
        self.window.current_workspace = workspace

        with patch.object(
            self.window,
            "_can_replace_current_workspace",
            return_value=True,
        ), patch(
            "blacklight.ui.main_window."
            "QFileDialog.getExistingDirectory",
            return_value="",
        ) as baseline_dialog, patch(
            "blacklight.ui.main_window."
            "ReportContextDialog",
        ) as dialog_type, patch.object(
            self.window,
            "_start_scan_operation",
        ) as start_scan:

            self.window.comparison_scan_button.click()

        baseline_dialog.assert_called_once()
        dialog_type.assert_not_called()
        start_scan.assert_not_called()

        self.assertIs(
            self.window.current_workspace,
            workspace,
        )


    def test_comparison_scan_loads_baseline_before_requesting_context(
        self,
    ):
        workspace = object()
        self.window.current_workspace = workspace

        baseline_directory = (
            r"E:\Blacklight Test Evidence\Saved Baseline"
        )
        loaded_baseline = object()

        with patch.object(
            self.window,
            "_can_replace_current_workspace",
            return_value=True,
        ) as replacement_guard, patch(
            "blacklight.ui.main_window."
            "QFileDialog.getExistingDirectory",
            return_value=baseline_directory,
        ) as baseline_dialog, patch(
            "blacklight.ui.main_window."
            "ReportContextDialog",
        ) as dialog_type, patch.object(
            self.window,
            "_start_background_operation",
        ) as start_background, patch.object(
            self.window,
            "_start_scan_operation",
        ) as start_scan:

            self.window.comparison_scan_button.click()

        replacement_guard.assert_called_once_with()
        baseline_dialog.assert_called_once()

        # Selecting a baseline only prepares the comparison.
        # Technician context belongs to the later Start Scan action.
        dialog_type.assert_not_called()
        start_scan.assert_not_called()
        start_background.assert_called_once()

        operation = start_background.call_args.args[0]
        on_success = start_background.call_args.args[1]

        self.assertEqual(
            on_success.__name__,
            "_complete_live_comparison_setup",
        )
        self.assertEqual(
            start_background.call_args.kwargs[
                "operation_name"
            ],
            "Baseline load",
        )

        with patch(
            "blacklight.ui.main_window."
            "load_comparison_baseline",
            return_value=loaded_baseline,
        ) as load_baseline:
            result = operation()

        load_baseline.assert_called_once_with(
            baseline_directory
        )
        self.assertIs(
            result,
            loaded_baseline,
        )

        # The old workspace is not replaced until baseline loading
        # and validation complete successfully.
        self.assertIs(
            self.window.current_workspace,
            workspace,
        )

    def test_complete_live_comparison_setup_displays_ready_workspace(
        self,
    ):
        loaded_baseline = object()

        with patch.object(
            self.window,
            "_display_workspace",
        ) as display_workspace:
            self.window._complete_live_comparison_setup(
                loaded_baseline
            )

        display_workspace.assert_called_once()

        args = display_workspace.call_args.args
        kwargs = display_workspace.call_args.kwargs

        self.assertIs(
            args[0],
            loaded_baseline,
        )
        self.assertEqual(
            args[1],
            "Baseline Ready",
        )
        self.assertIn(
            "workspace_widget_type",
            kwargs,
        )
        self.assertFalse(
            kwargs["enable_pdf"]
        )

    def test_live_comparison_ready_button_starts_loaded_baseline(
        self,
    ):
        loaded_baseline = unittest.mock.Mock()

        loaded_baseline.baseline_record.baseline_id = (
            "baseline-001"
        )
        loaded_baseline.baseline_record.revision = 1

        metadata = (
            loaded_baseline.baseline.metadata
        )
        metadata.hostname = "BASELINE-PC"
        metadata.scan_id = "scan-baseline-001"
        metadata.windows_name = "Windows 11 Pro"
        metadata.windows_build = "26100"
        metadata.completed_at = (
            "2026-10-01T10:05:00-04:00"
        )

        with patch.object(
            self.window,
            "_start_live_comparison_from_loaded_baseline",
        ) as start_comparison:
            self.window._complete_live_comparison_setup(
                loaded_baseline
            )

            self.window.current_workspace_widget.action_button.click()

        start_comparison.assert_called_once_with(
            loaded_baseline
        )

        self.assertFalse(
            self.window.generate_pdf_button.isEnabled()
        )


    def test_comparison_setup_action_respects_busy_state(self):
        loaded = unittest.mock.Mock()
        loaded.baseline_record.baseline_id = "baseline-001"
        loaded.baseline_record.revision = 1

        metadata = loaded.baseline.metadata
        metadata.hostname = "BASELINE-PC"
        metadata.scan_id = "scan-baseline-001"
        metadata.windows_name = "Windows 11 Pro"
        metadata.windows_build = "26100"
        metadata.completed_at = "2026-10-01T10:05:00-04:00"

        for setup in (
            self.window._complete_live_comparison_setup,
            self.window._complete_saved_comparison_setup,
        ):
            with self.subTest(setup=setup.__name__):
                setup(loaded)
                button = self.window.current_workspace_widget.action_button

                self.assertTrue(button.isEnabled())
                self.window._set_scan_busy(True)
                try:
                    self.assertFalse(button.isEnabled())
                finally:
                    self.window._set_scan_busy(False)

                self.assertTrue(button.isEnabled())


    def test_comparison_setup_action_blocks_duplicate_operations(self):
        self.window._background_thread = object()

        try:
            with patch(
                "blacklight.ui.main_window.ReportContextDialog"
            ) as context_dialog, patch(
                "blacklight.ui.main_window.QFileDialog.getExistingDirectory",
                return_value="",
            ) as directory_dialog, patch.object(
                self.window, "_start_scan_operation"
            ) as start_scan:
                context_dialog.return_value.exec.return_value = QDialog.Rejected

                self.window._start_live_comparison_from_loaded_baseline(
                    object()
                )
                self.window._select_saved_comparison_scan(object())

                context_dialog.assert_not_called()
                directory_dialog.assert_not_called()
                start_scan.assert_not_called()
        finally:
            self.window._background_thread = None


    def test_live_comparison_start_cancel_preserves_ready_baseline(
        self,
    ):
        loaded_baseline = object()
        self.window.current_workspace = (
            loaded_baseline
        )

        with patch(
            "blacklight.ui.main_window."
            "ReportContextDialog",
        ) as dialog_type, patch.object(
            self.window,
            "_start_scan_operation",
        ) as start_scan:
            dialog = dialog_type.return_value
            dialog.exec.return_value = (
                QDialog.Rejected
            )

            self.window._start_live_comparison_from_loaded_baseline(
                loaded_baseline
            )

        dialog_type.assert_called_once_with(
            self.window
        )
        dialog.report_context.assert_not_called()
        start_scan.assert_not_called()

        self.assertIs(
            self.window.current_workspace,
            loaded_baseline,
        )


    def test_live_comparison_start_uses_exact_loaded_baseline(
        self,
    ):
        loaded_baseline = object()
        report_context = object()
        progress_callback = object()

        self.window.current_workspace = (
            loaded_baseline
        )

        with patch(
            "blacklight.ui.main_window."
            "ReportContextDialog",
        ) as dialog_type, patch.object(
            self.window,
            "_start_scan_operation",
        ) as start_scan:
            dialog = dialog_type.return_value
            dialog.exec.return_value = (
                QDialog.Accepted
            )
            dialog.report_context.return_value = (
                report_context
            )

            self.window._start_live_comparison_from_loaded_baseline(
                loaded_baseline
            )

        dialog_type.assert_called_once_with(
            self.window
        )
        dialog.report_context.assert_called_once_with()
        start_scan.assert_called_once()

        operation = start_scan.call_args.args[0]
        on_success = start_scan.call_args.args[1]

        self.assertEqual(
            on_success,
            self.window._complete_comparison,
        )

        with patch(
            "blacklight.ui.main_window."
            "run_comparison_scan_from_loaded_baseline",
            return_value=object(),
        ) as run_comparison:
            operation(progress_callback)

        run_comparison.assert_called_once_with(
            loaded_baseline,
            report_context,
            progress_callback=progress_callback,
        )


    def test_compare_existing_scans_respects_workspace_guard(
        self,
    ):
        workspace = object()
        self.window.current_workspace = workspace

        with patch.object(
            self.window,
            "_can_replace_current_workspace",
            return_value=False,
        ) as replacement_guard, patch(
            "blacklight.ui.main_window."
            "QFileDialog.getExistingDirectory",
        ) as baseline_dialog, patch(
            "blacklight.ui.main_window."
            "QFileDialog.getOpenFileName",
        ) as current_dialog, patch.object(
            self.window,
            "_start_background_operation",
        ) as start_background:

            self.window.compare_scans_button.click()

        replacement_guard.assert_called_once_with()
        baseline_dialog.assert_not_called()
        current_dialog.assert_not_called()
        start_background.assert_not_called()

        self.assertIs(
            self.window.current_workspace,
            workspace,
        )


    def test_compare_existing_scans_baseline_cancel_preserves_workspace(
        self,
    ):
        workspace = object()
        self.window.current_workspace = workspace

        with patch.object(
            self.window,
            "_can_replace_current_workspace",
            return_value=True,
        ), patch(
            "blacklight.ui.main_window."
            "QFileDialog.getExistingDirectory",
            return_value="",
        ) as baseline_dialog, patch(
            "blacklight.ui.main_window."
            "QFileDialog.getOpenFileName",
        ) as current_dialog, patch.object(
            self.window,
            "_start_background_operation",
        ) as start_background:

            self.window.compare_scans_button.click()

        baseline_dialog.assert_called_once()
        current_dialog.assert_not_called()
        start_background.assert_not_called()

        self.assertIs(
            self.window.current_workspace,
            workspace,
        )


    def test_compare_existing_scans_loads_baseline_before_selecting_second_scan(
        self,
    ):
        workspace = object()
        self.window.current_workspace = workspace

        baseline_directory = (
            r"E:\Blacklight Test Evidence\Saved Baseline"
        )
        loaded_baseline = object()

        with patch.object(
            self.window,
            "_can_replace_current_workspace",
            return_value=True,
        ) as replacement_guard, patch(
            "blacklight.ui.main_window."
            "QFileDialog.getExistingDirectory",
            return_value=baseline_directory,
        ) as baseline_dialog, patch(
            "blacklight.ui.main_window."
            "QFileDialog.getOpenFileName",
        ) as current_dialog, patch.object(
            self.window,
            "_start_background_operation",
        ) as start_background:

            self.window.compare_scans_button.click()

        replacement_guard.assert_called_once_with()
        baseline_dialog.assert_called_once()

        # Selecting the baseline prepares the workflow only.
        # A second observation is selected from the ready workspace.
        current_dialog.assert_not_called()
        start_background.assert_called_once()

        operation = start_background.call_args.args[0]
        on_success = start_background.call_args.args[1]

        self.assertEqual(
            on_success.__name__,
            "_complete_saved_comparison_setup",
        )
        self.assertEqual(
            start_background.call_args.kwargs[
                "operation_name"
            ],
            "Baseline load",
        )

        with patch(
            "blacklight.ui.main_window."
            "load_comparison_baseline",
            return_value=loaded_baseline,
        ) as load_baseline:
            result = operation()

        load_baseline.assert_called_once_with(
            baseline_directory
        )
        self.assertIs(
            result,
            loaded_baseline,
        )

        # Loading happens before replacement so a failed baseline
        # load cannot destroy the workspace already under review.
        self.assertIs(
            self.window.current_workspace,
            workspace,
        )


    def test_saved_comparison_ready_button_uses_loaded_baseline(
        self,
    ):
        loaded_baseline = unittest.mock.Mock()

        loaded_baseline.baseline_record.baseline_id = (
            "baseline-001"
        )
        loaded_baseline.baseline_record.revision = 1

        metadata = (
            loaded_baseline.baseline.metadata
        )
        metadata.hostname = "BASELINE-PC"
        metadata.scan_id = "scan-baseline-001"
        metadata.windows_name = "Windows 11 Pro"
        metadata.windows_build = "26100"
        metadata.completed_at = (
            "2026-10-01T10:05:00-04:00"
        )

        with patch.object(
            self.window,
            "_select_saved_comparison_scan",
        ) as select_scan:
            self.window._complete_saved_comparison_setup(
                loaded_baseline
            )

            self.window.current_workspace_widget.action_button.click()

        select_scan.assert_called_once_with(
            loaded_baseline
        )

        self.assertFalse(
            self.window.generate_pdf_button.isEnabled()
        )


    def test_saved_comparison_selection_cancel_preserves_ready_baseline(
        self,
    ):
        loaded_baseline = object()
        self.window.current_workspace = loaded_baseline

        with patch(
            "blacklight.ui.main_window."
            "QFileDialog.getExistingDirectory",
            return_value="",
        ) as current_dialog, patch(
            "blacklight.ui.main_window."
            "QFileDialog.getOpenFileName",
            return_value=("", ""),
        ) as old_dialog, patch.object(
            self.window,
            "_start_background_operation",
        ) as start_background:

            self.window._select_saved_comparison_scan(
                loaded_baseline
            )

        current_dialog.assert_called_once()
        old_dialog.assert_not_called()
        start_background.assert_not_called()

        self.assertIs(
            self.window.current_workspace,
            loaded_baseline,
        )


    def test_saved_comparison_selection_starts_background_comparison(
        self,
    ):
        loaded_baseline = object()
        current_directory = (
            r"E:\Blacklight Test Evidence\follow-up"
        )
        current_scan_path = (
            current_directory + r"\scan.json"
        )

        self.window.current_workspace = loaded_baseline

        with patch(
            "blacklight.ui.main_window."
            "QFileDialog.getExistingDirectory",
            return_value=current_directory,
        ) as current_dialog, patch(
            "blacklight.ui.main_window."
            "QFileDialog.getOpenFileName",
            return_value=("", ""),
        ) as old_dialog, patch(
            "blacklight.ui.main_window.Path.is_file",
            return_value=True,
        ), patch.object(
            self.window,
            "_start_background_operation",
        ) as start_background:

            self.window._select_saved_comparison_scan(
                loaded_baseline
            )

        current_dialog.assert_called_once()
        old_dialog.assert_not_called()
        start_background.assert_called_once()

        operation = start_background.call_args.args[0]
        on_success = start_background.call_args.args[1]

        self.assertEqual(
            on_success,
            self.window._complete_saved_comparison,
        )
        self.assertEqual(
            start_background.call_args.kwargs[
                "operation_name"
            ],
            "Comparison",
        )

        with patch(
            "blacklight.ui.main_window."
            "compare_existing_scan_from_loaded_baseline",
            return_value=object(),
        ) as compare_existing:
            operation()

        compare_existing.assert_called_once_with(
            loaded_baseline,
            current_scan_path,
        )


    def test_saved_comparison_selection_reports_missing_scan_file(
        self,
    ):
        loaded_baseline = object()
        current_directory = (
            r"E:\Blacklight Test Evidence\missing-scan"
        )

        self.window.current_workspace = loaded_baseline

        with patch(
            "blacklight.ui.main_window."
            "QFileDialog.getExistingDirectory",
            return_value=current_directory,
        ) as current_dialog, patch(
            "blacklight.ui.main_window.Path.is_file",
            return_value=False,
        ), patch(
            "blacklight.ui.main_window.QMessageBox.warning",
        ) as warning, patch.object(
            self.window,
            "_start_background_operation",
        ) as start_background:

            self.window._select_saved_comparison_scan(
                loaded_baseline
            )

        current_dialog.assert_called_once()
        warning.assert_called_once_with(
            self.window,
            "Scan file not found",
            (
                "Blacklight could not find scan.json in:\n"
                f"{current_directory}"
            ),
        )
        start_background.assert_not_called()

        self.assertIs(
            self.window.current_workspace,
            loaded_baseline,
        )


    def test_evidence_scan_completion_marks_workspace_unsaved(
        self,
    ):
        result = object()

        with patch(
            "blacklight.ui.main_window."
            "EvidenceWorkspaceWidget.set_result"
        ):
            self.window._complete_evidence_scan(
                result
            )

        self.assertTrue(
            self.window._current_workspace_is_unsaved
        )
        self.assertEqual(
            self.window._current_workspace_discard_label,
            "Evidence Scan",
        )

    def test_baseline_scan_completion_marks_workspace_unsaved(
        self,
    ):
        result = object()

        with patch(
            "blacklight.ui.main_window."
            "EvidenceWorkspaceWidget.set_result"
        ):
            self.window._complete_baseline_scan(
                result
            )

        self.assertTrue(
            self.window._current_workspace_is_unsaved
        )
        self.assertEqual(
            self.window._current_workspace_discard_label,
            "Baseline",
        )

    def test_evidence_scan_does_not_replace_unsaved_workspace(
        self,
    ):
        self.window.current_workspace = object()
        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_discard_label = (
            "Evidence Scan"
        )

        with patch(
            "blacklight.ui.main_window."
            "ReportContextDialog"
        ) as dialog_type, patch(
            "blacklight.ui.main_window."
            "QMessageBox"
        ) as message_box_type:
            message_box = message_box_type.return_value
            discard_button = object()
            cancel_button = object()
            message_box.addButton.side_effect = [
                discard_button,
                cancel_button,
            ]
            message_box.clickedButton.return_value = (
                cancel_button
            )

            self.window._run_evidence_scan()

        dialog_type.assert_not_called()

    def test_baseline_scan_does_not_replace_unsaved_workspace(
        self,
    ):
        self.window.current_workspace = object()
        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_discard_label = (
            "Evidence Scan"
        )

        with patch(
            "blacklight.ui.main_window."
            "ReportContextDialog"
        ) as dialog_type, patch(
            "blacklight.ui.main_window."
            "QMessageBox"
        ) as message_box_type:
            message_box = message_box_type.return_value
            discard_button = object()
            cancel_button = object()
            message_box.addButton.side_effect = [
                discard_button,
                cancel_button,
            ]
            message_box.clickedButton.return_value = (
                cancel_button
            )

            self.window._run_baseline_scan()

        dialog_type.assert_not_called()

    def test_workspace_replacement_cancel_preserves_unsaved_workspace(
        self,
    ):
        workspace = object()
        self.window.current_workspace = workspace
        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_discard_label = (
            "Evidence Scan"
        )

        with patch(
            "blacklight.ui.main_window."
            "QMessageBox"
        ) as message_box_type:
            message_box = message_box_type.return_value
            discard_button = object()
            cancel_button = object()

            message_box.addButton.side_effect = [
                discard_button,
                cancel_button,
            ]
            message_box.clickedButton.return_value = (
                cancel_button
            )

            allowed = (
                self.window._can_replace_current_workspace()
            )

        self.assertFalse(allowed)
        message_box_type.assert_called_once()
        message_box.setWindowTitle.assert_called_once_with(
            "Unsaved Evidence Scan"
        )
        message_box.setText.assert_called_once_with(
            (
                "An unsaved evidence scan is currently "
                "loaded. Replacing it will discard "
                "the unsaved evidence scan."
            )
        )
        message_box.addButton.assert_any_call(
            "Discard Evidence Scan",
            message_box_type.DestructiveRole,
        )
        message_box.exec.assert_called_once()
        message_box.clickedButton.assert_called_once()
        self.assertIs(
            self.window.current_workspace,
            workspace,
        )
        self.assertTrue(
            self.window._current_workspace_is_unsaved
        )

    def test_workspace_replacement_discard_allows_without_mutating_workspace(
        self,
    ):
        workspace = object()
        self.window.current_workspace = workspace
        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_discard_label = (
            "Baseline"
        )

        with patch(
            "blacklight.ui.main_window."
            "QMessageBox"
        ) as message_box_type:
            message_box = message_box_type.return_value
            discard_button = object()
            cancel_button = object()

            message_box.addButton.side_effect = [
                discard_button,
                cancel_button,
            ]
            message_box.clickedButton.return_value = (
                discard_button
            )

            allowed = (
                self.window._can_replace_current_workspace()
            )

        self.assertTrue(allowed)
        message_box.setWindowTitle.assert_called_once_with(
            "Unsaved Baseline"
        )
        message_box.addButton.assert_any_call(
            "Discard Baseline",
            message_box_type.DestructiveRole,
        )
        message_box.exec.assert_called_once()
        self.assertIs(
            self.window.current_workspace,
            workspace,
        )
        self.assertTrue(
            self.window._current_workspace_is_unsaved
        )

    def test_workspace_replacement_is_allowed_without_unsaved_workspace(
        self,
    ):
        self.window.current_workspace = object()
        self.window._current_workspace_is_unsaved = False

        with patch(
            "blacklight.ui.main_window."
            "QMessageBox"
        ) as message_box_type:
            allowed = (
                self.window._can_replace_current_workspace()
            )

        self.assertTrue(allowed)
        message_box_type.assert_not_called()

    def test_display_workspace_uses_requested_widget_type(
        self,
    ):
        from PySide6.QtWidgets import QWidget

        result = object()

        workspace_widget = QWidget(
            self.window.workspace_content
        )
        workspace_widget.set_result = (
            unittest.mock.Mock()
        )

        workspace_widget_type = unittest.mock.Mock(
            return_value=workspace_widget
        )

        self.window._display_workspace(
            result,
            "Comparison",
            workspace_widget_type=workspace_widget_type,
        )

        workspace_widget_type.assert_called_once_with(
            self.window.workspace_content
        )
        workspace_widget.set_result.assert_called_once_with(
            result
        )
        self.assertIs(
            self.window.current_workspace,
            result,
        )
        self.assertIs(
            self.window.current_workspace_widget,
            workspace_widget,
        )
        self.assertEqual(
            self.window.workspace_status_label.text(),
            "Comparison",
        )


    def test_display_workspace_clears_saved_location(
        self,
    ):
        self.window.workspace_status_label.setText(
            "Baseline Scan: Saved"
        )
        self.window.workspace_save_location_label.setText(
            r"Saved to: E:\Old Baseline"
        )
        self.window.workspace_save_location_label.show()

        result = unittest.mock.Mock()

        with patch(
            "blacklight.ui.main_window."
            "EvidenceWorkspaceWidget"
        ) as workspace_widget_type:
            from PySide6.QtWidgets import QWidget

            workspace_widget = QWidget(
                self.window.workspace_content
            )
            workspace_widget.set_result = (
                unittest.mock.Mock()
            )
            workspace_widget_type.return_value = (
                workspace_widget
            )

            self.window._display_workspace(
                result,
                "Evidence Scan",
            )

        self.assertEqual(
            self.window.workspace_status_label.text(),
            "Evidence Scan",
        )
        self.assertEqual(
            self.window.workspace_save_location_label.text(),
            "",
        )
        self.assertTrue(
            self.window.workspace_save_location_label.isHidden()
        )


    def test_complete_baseline_save_marks_workspace_saved(
        self,
    ):
        saved_baseline = unittest.mock.Mock()
        saved_baseline.scan_path = Path(
            r"E:\Blacklight Test Evidence"
            r"\baseline_2026-10-04_2130"
            r"\scan.json"
        )

        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_discard_label = (
            "Baseline"
        )
        self.window._current_workspace_is_unsaved_baseline = True
        self.window.save_baseline_button.setEnabled(
            True
        )

        self.window._complete_baseline_save(
            saved_baseline
        )

        self.assertIs(
            self.window.current_baseline_save,
            saved_baseline,
        )
        self.assertFalse(
            self.window._current_workspace_is_unsaved
        )
        self.assertFalse(
            self.window._current_workspace_is_unsaved_baseline
        )
        self.assertFalse(
            self.window.save_baseline_button.isEnabled()
        )


    def test_complete_baseline_save_displays_saved_location(
        self,
    ):
        saved_baseline = unittest.mock.Mock()
        saved_baseline.scan_path = Path(
            r"E:\Blacklight Test Evidence"
            r"\baseline_2026-10-04_2130"
            r"\scan.json"
        )

        self.window.workspace_status_label.setText(
            "Baseline Scan"
        )

        self.window._complete_baseline_save(
            saved_baseline
        )

        self.assertEqual(
            self.window.workspace_status_label.text(),
            "Baseline Scan: Saved",
        )
        self.assertEqual(
            self.window.workspace_save_location_label.text(),
            (
                "Saved to: "
                r"E:\Blacklight Test Evidence"
                r"\baseline_2026-10-04_2130"
            ),
        )
        self.assertFalse(
            self.window.workspace_save_location_label.isHidden()
        )


    def test_failed_baseline_save_remains_retryable(
        self,
    ):
        baseline_result = object()
        error = OSError(
            "destination unavailable"
        )

        self.window.current_workspace = (
            baseline_result
        )
        self.window._current_workspace_is_unsaved_baseline = True
        self.window.save_baseline_button.setEnabled(
            False
        )
        self.window._background_operation_name = (
            "Baseline save"
        )

        self.window._handle_background_failure(
            error
        )
        self.window._finish_background_operation()

        self.assertIs(
            self.window.current_workspace,
            baseline_result,
        )
        self.assertTrue(
            self.window._current_workspace_is_unsaved_baseline
        )
        self.assertTrue(
            self.window.save_baseline_button.isEnabled()
        )
        self.assertIsNone(
            self.window.current_baseline_save
        )
        self.assertEqual(
            self.window.statusBar().currentMessage(),
            (
                "Baseline save failed: "
                "destination unavailable"
            ),
        )


    @patch(
        "blacklight.ui.main_window.QInputDialog."
        "getItem",
        return_value=("  Example Business  ", True),
    )
    @patch(
        "blacklight.ui.main_window."
        "list_workspace_owners",
        return_value=(
            "Existing Business",
            "Sample User",
        ),
    )
    def test_select_workspace_owner_uses_editable_owner_list(
        self,
        list_owners_mock,
        input_dialog_mock,
    ):
        evidence_root = r"E:\Blacklight Test Evidence"

        selected = self.window._select_workspace_owner(
            evidence_root
        )

        list_owners_mock.assert_called_once_with(
            evidence_root
        )

        input_dialog_mock.assert_called_once()

        args = input_dialog_mock.call_args.args

        self.assertIs(args[0], self.window)
        self.assertEqual(
            args[1],
            "Evidence Owner",
        )
        self.assertEqual(
            args[2],
            "Business / Organization / User:",
        )
        self.assertEqual(
            args[3],
            [
                "Existing Business",
                "Sample User",
            ],
        )
        self.assertTrue(args[5])

        self.assertEqual(
            selected,
            "Example Business",
        )

    def test_workspace_owner_suggests_report_organization(self):
        from types import SimpleNamespace

        existing = ["Existing Business", "Sample User"]

        for name, expected, index in (
            ("sample user", existing, 1),
            ("New Business", existing + ["New Business"], 2),
        ):
            with self.subTest(name=name):
                self.window.current_workspace = SimpleNamespace(
                    report_context=SimpleNamespace(
                        organization=name,
                    ),
                )

                with patch(
                    "blacklight.ui.main_window.list_workspace_owners",
                    return_value=tuple(existing),
                ), patch(
                    "blacklight.ui.main_window.QInputDialog.getItem",
                    return_value=(expected[index], True),
                ) as dialog:
                    selected = self.window._select_workspace_owner(
                        r"E:\SyntheticEvidence"
                    )

                self.assertEqual(dialog.call_args.args[3], expected)
                self.assertEqual(dialog.call_args.args[4], index)
                self.assertTrue(dialog.call_args.args[5])
                self.assertEqual(selected, expected[index])


    def test_workspace_owner_rejects_nested_evidence_root(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as directory:
            root = Path(directory)
            owner = root / "Example Business"
            machine = owner / "Office 01"
            baseline = machine / "baseline"
            baseline.mkdir(parents=True)

            (machine / "machine-history.json").write_text(
                '{"machine_id": "bl-test-machine"}',
                encoding="utf-8",
            )
            (baseline / "baseline-record.json").write_text(
                "{}",
                encoding="utf-8",
            )

            with patch(
                "blacklight.ui.main_window.QInputDialog.getItem",
                return_value=("Example Business", True),
            ) as dialog, patch(
                "blacklight.ui.main_window.QMessageBox.warning",
            ) as warning:
                for invalid_root in (owner, machine, baseline):
                    with self.subTest(root=invalid_root.name):
                        self.assertIsNone(
                            self.window._select_workspace_owner(
                                invalid_root
                            )
                        )

                dialog.assert_not_called()
                self.assertEqual(warning.call_count, 3)


    @patch(
        "blacklight.ui.main_window.QInputDialog."
        "getItem",
        return_value=("Existing Business", False),
    )
    @patch(
        "blacklight.ui.main_window."
        "list_workspace_owners",
        return_value=("Existing Business",),
    )
    def test_select_workspace_owner_cancel_returns_none(
        self,
        list_owners_mock,
        input_dialog_mock,
    ):
        selected = self.window._select_workspace_owner(
            r"E:\Blacklight Test Evidence"
        )

        self.assertIsNone(selected)


    @patch.object(
        BlacklightWindow,
        "_select_workspace_owner",
        return_value="Example Business",
    )
    @patch(
        "blacklight.ui.main_window."
        "save_comparison_under_parent"
    )
    @patch(
        "blacklight.ui.main_window.QFileDialog."
        "getExistingDirectory",
        return_value=r"E:\Blacklight Test Evidence",
    )
    def test_save_comparison_starts_background_persistence(
        self,
        directory_dialog_mock,
        save_comparison_mock,
        owner_selector_mock,
    ):
        comparison_result = object()
        review = object()

        self.window.current_workspace = (
            comparison_result
        )
        self.window.current_workspace_widget = (
            unittest.mock.Mock()
        )
        self.window.current_workspace_widget.current_review = (
            review
        )
        self.window.save_comparison_button.setEnabled(
            True
        )

        with patch.object(
            self.window,
            "_start_background_operation",
        ) as start_operation_mock:
            self.window._save_current_comparison()

        directory_dialog_mock.assert_called_once()

        start_operation_mock.assert_called_once()

        args = start_operation_mock.call_args.args
        kwargs = start_operation_mock.call_args.kwargs

        self.assertEqual(
            kwargs["operation_name"],
            "Comparison save",
        )

        operation = args[0]
        operation()

        owner_selector_mock.assert_called_once_with(
            r"E:\Blacklight Test Evidence"
        )

        save_comparison_mock.assert_called_once_with(
            comparison_result,
            review,
            r"E:\Blacklight Test Evidence",
            "Example Business",
        )



    @patch.object(
        BlacklightWindow,
        "_select_workspace_owner",
        return_value=None,
    )
    @patch(
        "blacklight.ui.main_window.QFileDialog."
        "getExistingDirectory",
        return_value=r"E:\Blacklight Test Evidence",
    )
    def test_save_comparison_owner_cancel_preserves_unsaved_workspace(
        self,
        directory_dialog_mock,
        owner_selector_mock,
    ):
        comparison_result = object()

        self.window.current_workspace = (
            comparison_result
        )
        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_is_unsaved_comparison = True
        self.window.save_comparison_button.setEnabled(
            True
        )

        with patch.object(
            self.window,
            "_start_background_operation",
        ) as start_operation_mock:
            self.window._save_current_comparison()

        directory_dialog_mock.assert_called_once()
        owner_selector_mock.assert_called_once_with(
            r"E:\Blacklight Test Evidence"
        )
        start_operation_mock.assert_not_called()

        self.assertIs(
            self.window.current_workspace,
            comparison_result,
        )
        self.assertTrue(
            self.window._current_workspace_is_unsaved
        )
        self.assertTrue(
            self.window.save_comparison_button.isEnabled()
        )


    @patch.object(
        BlacklightWindow,
        "_select_workspace_owner",
        return_value="Example Business",
    )
    @patch(
        "blacklight.ui.main_window."
        "save_baseline_under_parent"
    )
    @patch(
        "blacklight.ui.main_window.QFileDialog."
        "getExistingDirectory",
        return_value=r"E:\\Blacklight Test Evidence",
    )
    def test_save_baseline_starts_background_persistence(
        self,
        directory_dialog_mock,
        save_baseline_mock,
        owner_selector_mock,
    ):
        baseline_result = object()

        self.window.current_workspace = (
            baseline_result
        )
        self.window._current_workspace_is_unsaved_baseline = True
        self.window.save_baseline_button.setEnabled(
            True
        )

        with patch.object(
            self.window,
            "_start_background_operation",
        ) as start_operation_mock:
            self.window._save_current_baseline()

        directory_dialog_mock.assert_called_once()

        start_operation_mock.assert_called_once()

        args = start_operation_mock.call_args.args
        kwargs = start_operation_mock.call_args.kwargs

        self.assertEqual(
            kwargs["operation_name"],
            "Baseline save",
        )
        self.assertEqual(
            args[1],
            self.window._complete_baseline_save,
        )

        operation = args[0]
        operation()

        owner_selector_mock.assert_called_once_with(
            r"E:\\Blacklight Test Evidence"
        )

        save_baseline_mock.assert_called_once_with(
            baseline_result,
            r"E:\\Blacklight Test Evidence",
            "Example Business",
        )

        self.assertTrue(
            self.window._current_workspace_is_unsaved_baseline
        )
        self.assertIsNone(
            self.window.current_baseline_save
        )


    @patch(
        "blacklight.ui.main_window.QFileDialog."
        "getExistingDirectory",
        return_value="",
    )
    def test_save_baseline_cancel_preserves_unsaved_workspace(
        self,
        directory_dialog_mock,
    ):
        baseline_result = object()

        self.window.current_workspace = baseline_result
        self.window._current_workspace_is_unsaved_baseline = True
        self.window.save_baseline_button.setEnabled(
            True
        )

        self.window._save_current_baseline()

        directory_dialog_mock.assert_called_once()

        self.assertIs(
            self.window.current_workspace,
            baseline_result,
        )
        self.assertTrue(
            self.window._current_workspace_is_unsaved_baseline
        )
        self.assertTrue(
            self.window.save_baseline_button.isEnabled()
        )
        self.assertIsNone(
            self.window.current_baseline_save
        )


    @patch.object(
        BlacklightWindow,
        "_select_workspace_owner",
        return_value=None,
    )
    @patch(
        "blacklight.ui.main_window.QFileDialog."
        "getExistingDirectory",
        return_value=r"E:\Blacklight Test Evidence",
    )
    def test_save_baseline_owner_cancel_preserves_unsaved_workspace(
        self,
        directory_dialog_mock,
        owner_selector_mock,
    ):
        baseline_result = object()

        self.window.current_workspace = baseline_result
        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_is_unsaved_baseline = True
        self.window.save_baseline_button.setEnabled(
            True
        )

        with patch.object(
            self.window,
            "_start_background_operation",
        ) as start_operation_mock:
            self.window._save_current_baseline()

        directory_dialog_mock.assert_called_once()
        owner_selector_mock.assert_called_once_with(
            r"E:\Blacklight Test Evidence"
        )
        start_operation_mock.assert_not_called()

        self.assertIs(
            self.window.current_workspace,
            baseline_result,
        )
        self.assertTrue(
            self.window._current_workspace_is_unsaved
        )
        self.assertTrue(
            self.window._current_workspace_is_unsaved_baseline
        )
        self.assertTrue(
            self.window.save_baseline_button.isEnabled()
        )
        self.assertIsNone(
            self.window.current_baseline_save
        )


    @patch(
        "blacklight.ui.main_window."
        "EvidenceWorkspaceWidget.set_result"
    )
    def test_complete_baseline_scan_updates_workspace(
        self,
        set_result_mock,
    ):
        from blacklight.core.baseline_scan_workflow import (
            BaselineScanResult,
        )

        baseline_result = BaselineScanResult(
            scan=object(),
            baseline=object(),
            report_context=object(),
        )

        self.window._complete_baseline_scan(
            baseline_result
        )

        self.assertIs(
            self.window.current_workspace,
            baseline_result,
        )
        self.assertEqual(
            self.window.workspace_status_label.text(),
            "Baseline Scan",
        )
        self.assertIsNotNone(
            self.window.current_workspace_widget
        )
        set_result_mock.assert_called_once_with(
            baseline_result
        )
        self.assertTrue(
            self.window.generate_pdf_button.isEnabled()
        )
        self.assertTrue(
            self.window.save_baseline_button.isEnabled()
        )


    @patch(
        "blacklight.ui.main_window."
        "EvidenceWorkspaceWidget.set_result"
    )
    def test_complete_evidence_scan_updates_workspace(
        self,
        set_result_mock,
    ):
        scan_result = object()

        self.window._complete_evidence_scan(
            scan_result
        )

        self.assertIs(
            self.window.current_workspace,
            scan_result,
        )
        self.assertEqual(
            self.window.workspace_status_label.text(),
            "Evidence Scan",
        )
        self.assertIsNotNone(
            self.window.current_workspace_widget
        )
        set_result_mock.assert_called_once_with(
            scan_result
        )
        self.assertFalse(
            self.window.generate_pdf_button.isEnabled()
        )
        self.assertFalse(
            self.window.save_baseline_button.isEnabled()
        )


    @patch(
        "blacklight.ui.main_window."
        "EvidenceWorkspaceWidget.set_result"
    )
    def test_complete_evidence_scan_enables_save_evidence(
        self,
        set_result_mock,
    ):
        from blacklight.core.evidence_scan_workflow import (
            EvidenceScanResult,
        )

        # Synthetic GUI result; no scan or disk writes.
        result = EvidenceScanResult(
            scan=object(),
            report_context=object(),
        )

        self.window._complete_evidence_scan(result)

        set_result_mock.assert_called_once_with(result)

        # Standalone evidence must be independently savable.
        self.assertTrue(
            self.window.save_evidence_button.isEnabled()
        )

        # Saving evidence must not create a baseline.
        self.assertFalse(
            self.window.save_baseline_button.isEnabled()
        )


    @patch(
        "blacklight.ui.main_window."
        "EvidenceWorkspaceWidget.set_result"
    )
    def test_save_evidence_uses_current_scan_without_rescanning(
        self,
        set_result_mock,
    ):
        from types import SimpleNamespace

        from blacklight.core.evidence_scan_workflow import (
            EvidenceScanResult,
        )

        scan = object()
        result = EvidenceScanResult(
            scan=scan,
            report_context=SimpleNamespace(
                device_label="Lab Workstation",
            ),
        )

        self.window._complete_evidence_scan(result)

        with patch(
            "blacklight.ui.main_window."
            "QFileDialog.getExistingDirectory",
            return_value=r"E:\SyntheticEvidence",
        ), patch.object(
            self.window,
            "_select_workspace_owner",
            return_value="Test Organization",
        ), patch.object(
            self.window,
            "_start_background_operation",
        ) as start_mock, patch(
            "blacklight.ui.main_window."
            "save_evidence_under_parent",
            return_value=Path(
                r"E:\SyntheticEvidence\scan.json"
            ),
        ) as save_mock:
            self.window.save_evidence_button.click()

            start_mock.assert_called_once()
            operation = start_mock.call_args.args[0]
            operation()

        save_mock.assert_called_once_with(
            scan,
            r"E:\SyntheticEvidence",
            "Test Organization",
            device_label="Lab Workstation",
        )
        self.assertEqual(
            start_mock.call_args.kwargs["operation_name"],
            "Evidence save",
        )
        set_result_mock.assert_called_once_with(result)


    @patch(
        "blacklight.ui.main_window."
        "EvidenceWorkspaceWidget.set_result"
    )
    def test_save_evidence_cancel_preserves_unsaved_workspace(
        self,
        set_result_mock,
    ):
        from blacklight.core.evidence_scan_workflow import (
            EvidenceScanResult,
        )

        result = EvidenceScanResult(
            scan=object(),
            report_context=object(),
        )

        self.window._complete_evidence_scan(result)

        with patch(
            "blacklight.ui.main_window."
            "QFileDialog.getExistingDirectory",
            return_value="",
        ), patch.object(
            self.window,
            "_select_workspace_owner",
        ) as owner_mock, patch.object(
            self.window,
            "_start_background_operation",
        ) as start_mock, patch(
            "blacklight.ui.main_window."
            "save_evidence_under_parent",
        ) as save_mock:
            self.window.save_evidence_button.click()

        owner_mock.assert_not_called()
        start_mock.assert_not_called()
        save_mock.assert_not_called()

        self.assertIs(
            self.window.current_workspace,
            result,
        )
        self.assertTrue(
            self.window._current_workspace_is_unsaved
        )
        self.assertTrue(
            self.window.save_evidence_button.isEnabled()
        )
        self.assertFalse(
            self.window.save_baseline_button.isEnabled()
        )


    @patch(
        "blacklight.ui.main_window."
        "EvidenceWorkspaceWidget.set_result"
    )
    def test_complete_evidence_save_updates_workspace_state(
        self,
        set_result_mock,
    ):
        from blacklight.core.evidence_scan_workflow import (
            EvidenceScanResult,
        )

        result = EvidenceScanResult(
            scan=object(),
            report_context=object(),
        )

        self.window._complete_evidence_scan(result)

        self.assertTrue(
            self.window.save_evidence_button.isEnabled()
        )

        saved_path = Path(
            r"E:\SyntheticEvidence\Test Organization"
            r"\Lab Workstation\scan_test\scan.json"
        )

        # Simulate successful completion; no disk operations.
        self.window._complete_evidence_save(saved_path)

        self.assertIs(
            self.window.current_workspace,
            result,
        )
        self.assertFalse(
            self.window._current_workspace_is_unsaved
        )
        self.assertIsNone(
            self.window._current_workspace_discard_label
        )
        self.assertFalse(
            self.window.save_evidence_button.isEnabled()
        )
        self.assertFalse(
            self.window.save_baseline_button.isEnabled()
        )
        self.assertEqual(
            self.window.workspace_status_label.text(),
            "Evidence Scan: Saved",
        )
        # The parent window is not shown during this unit test.
        # Check the label's explicit hidden state instead.
        self.assertFalse(
            self.window.workspace_save_location_label.isHidden()
        )
        self.assertIn(
            str(saved_path.parent),
            self.window.workspace_save_location_label.text(),
        )


    @patch(
        "blacklight.ui.main_window."
        "EvidenceWorkspaceWidget.set_result"
    )
    def test_evidence_scan_enables_full_pdf_and_obeys_busy_state(
        self,
        set_result_mock,
    ):
        from blacklight.core.evidence_scan_workflow import (
            EvidenceScanResult,
        )
        from blacklight.models.report_context import ReportContext
        from blacklight.models.scan import (
            ScanMetadata,
            ScanSnapshot,
        )

        scan = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="synthetic-evidence-pdf-001",
                machine_id="synthetic-machine-pdf-001",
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

        self.window._complete_evidence_scan(result)

        self.assertEqual(
            self.window.generate_pdf_button.text(),
            "Full Evidence PDF",
        )
        self.assertTrue(
            self.window.generate_pdf_button.isEnabled()
        )

        document = self.window._current_report_document()

        self.assertEqual(
            document.title,
            "Blacklight Full Evidence Report",
        )
        self.assertIn(
            "Report Context",
            [section.title for section in document.sections],
        )
        self.assertNotIn(
            "Baseline Identification",
            [section.title for section in document.sections],
        )
        self.assertNotIn(
            "Saved Artifact",
            [section.title for section in document.sections],
        )

        self.window._set_scan_busy(True)
        self.assertFalse(
            self.window.generate_pdf_button.isEnabled()
        )

        self.window._set_scan_busy(False)
        self.assertTrue(
            self.window.generate_pdf_button.isEnabled()
        )

        set_result_mock.assert_called_once_with(result)


    def test_scan_operation_resets_background_operation_name(
        self,
    ):
        self.window._background_operation_name = (
            "Baseline save"
        )

        with patch(
            "blacklight.ui.main_window.QThread"
        ), patch(
            "blacklight.ui.main_window.BackgroundWorker"
        ):
            self.window._start_scan_operation(
                unittest.mock.Mock(),
                unittest.mock.Mock(),
            )

        self.assertEqual(
            self.window._background_operation_name,
            "Scan",
        )


    def test_scan_operation_receives_worker_progress_emitter(
        self,
    ):
        operation = unittest.mock.Mock()
        on_success = unittest.mock.Mock()

        with patch(
            "blacklight.ui.main_window.QThread"
        ) as thread_class, patch(
            "blacklight.ui.main_window.BackgroundWorker"
        ) as worker_class:
            thread = thread_class.return_value
            worker = worker_class.return_value

            self.window._start_scan_operation(
                operation,
                on_success,
            )

            worker_class.assert_called_once()

            worker_operation = (
                worker_class.call_args.args[0]
            )

            worker_operation()

        operation.assert_called_once_with(
            worker.progress.emit
        )
        worker.moveToThread.assert_called_once_with(
            thread
        )
        thread.start.assert_called_once_with()

    @patch(
        "blacklight.ui.main_window.QThread"
    )
    @patch(
        "blacklight.ui.main_window.BackgroundWorker"
    )
    def test_background_operation_sets_operation_name(
        self,
        worker_class,
        thread_class,
    ):
        operation = unittest.mock.Mock()
        on_success = unittest.mock.Mock()

        self.window._start_background_operation(
            operation,
            on_success,
            operation_name="Baseline save",
        )

        self.assertEqual(
            self.window._background_operation_name,
            "Baseline save",
        )


    def test_background_operation_starts_asynchronously(
        self,
    ):
        operation = unittest.mock.Mock()
        on_success = unittest.mock.Mock()

        with patch(
            "blacklight.ui.main_window.QThread"
        ) as thread_class, patch(
            "blacklight.ui.main_window.BackgroundWorker"
        ) as worker_class:
            thread = thread_class.return_value
            worker = worker_class.return_value

            self.window._start_background_operation(
                operation,
                on_success,
            )

        operation.assert_not_called()

        worker_class.assert_called_once_with(
            operation
        )
        worker.moveToThread.assert_called_once_with(
            thread
        )
        thread.start.assert_called_once_with()


    def test_finish_background_operation_cleans_up_and_restores_ui(
        self,
    ):
        worker = unittest.mock.Mock()
        thread = unittest.mock.Mock()

        self.window._background_worker = worker
        self.window._background_thread = thread

        self.window._set_scan_busy(
            True
        )

        self.window._finish_background_operation()

        self.assertIsNone(
            self.window._background_worker
        )
        self.assertIsNone(
            self.window._background_thread
        )

        worker.deleteLater.assert_called_once_with()
        thread.deleteLater.assert_called_once_with()

        self.assertEqual(
            self.window.statusBar().currentMessage(),
            "Ready",
        )
        self.assertTrue(
            self.window.evidence_scan_button.isEnabled()
        )


    def test_background_operation_wires_thread_lifecycle(
        self,
    ):
        operation = unittest.mock.Mock()
        on_success = unittest.mock.Mock()

        with patch(
            "blacklight.ui.main_window.QThread"
        ) as thread_class, patch(
            "blacklight.ui.main_window.BackgroundWorker"
        ) as worker_class:
            thread = thread_class.return_value
            worker = worker_class.return_value

            self.window._start_background_operation(
                operation,
                on_success,
            )

        thread.started.connect.assert_called_once_with(
            worker.run
        )
        worker.succeeded.connect.assert_called_once_with(
            on_success
        )
        worker.progress.connect.assert_not_called()
        worker.failed.connect.assert_called_once_with(
            self.window._handle_background_failure
        )
        worker.finished.connect.assert_called_once_with(
            thread.quit
        )
        thread.finished.connect.assert_called_once_with(
            self.window._finish_background_operation
        )

        self.assertIs(
            self.window._background_thread,
            thread,
        )
        self.assertIs(
            self.window._background_worker,
            worker,
        )


    def test_background_failure_preserves_existing_workspace(
        self,
    ):
        existing_workspace = object()
        self.window.current_workspace = (
            existing_workspace
        )

        error = RuntimeError(
            "collection failed"
        )

        self.window._handle_background_failure(
            error
        )

        self.assertIs(
            self.window.current_workspace,
            existing_workspace,
        )
        self.assertEqual(
            self.window.statusBar().currentMessage(),
            "Scan failed: collection failed",
        )


    def test_background_failure_uses_operation_name(
        self,
    ):
        self.window._background_operation_name = (
            "Baseline save"
        )

        self.window._handle_background_failure(
            RuntimeError(
                "destination unavailable"
            )
        )

        self.assertEqual(
            self.window.statusBar().currentMessage(),
            (
                "Baseline save failed: "
                "destination unavailable"
            ),
        )


    def test_failed_background_operation_keeps_failure_status_after_cleanup(
        self,
    ):
        worker = unittest.mock.Mock()
        thread = unittest.mock.Mock()

        self.window._background_worker = worker
        self.window._background_thread = thread

        self.window._set_scan_busy(
            True
        )

        self.window._handle_background_failure(
            RuntimeError(
                "collection failed"
            )
        )

        self.window._finish_background_operation()

        self.assertEqual(
            self.window.statusBar().currentMessage(),
            "Scan failed: collection failed",
        )

        self.assertTrue(
            self.window.evidence_scan_button.isEnabled()
        )
        self.assertIsNone(
            self.window._background_worker
        )
        self.assertIsNone(
            self.window._background_thread
        )


    def test_new_background_operation_clears_previous_error(
        self,
    ):
        self.window._background_error = RuntimeError(
            "previous failure"
        )

        operation = unittest.mock.Mock()
        on_success = unittest.mock.Mock()

        with patch(
            "blacklight.ui.main_window.QThread"
        ), patch(
            "blacklight.ui.main_window.BackgroundWorker"
        ):
            self.window._start_background_operation(
                operation,
                on_success,
            )

        self.assertIsNone(
            self.window._background_error
        )
        self.assertEqual(
            self.window.statusBar().currentMessage(),
            "Scanning...",
        )


    def test_scan_progress_starts_hidden(
        self,
    ):
        self.assertTrue(
            self.window.scan_progress_bar.isHidden()
        )


    def test_scan_progress_updates_bar_and_status(
        self,
    ):
        progress = ScanProgress(
            completed=7,
            total=21,
            stage="Collecting scheduled tasks",
        )

        self.window._update_scan_progress(
            progress
        )

        self.assertEqual(
            self.window.scan_progress_bar.minimum(),
            0,
        )
        self.assertEqual(
            self.window.scan_progress_bar.maximum(),
            21,
        )
        self.assertEqual(
            self.window.scan_progress_bar.value(),
            7,
        )
        self.assertEqual(
            self.window.statusBar().currentMessage(),
            "Scanning: Collecting scheduled tasks",
        )


    def test_scan_busy_state_controls_progress_bar(
        self,
    ):
        self.window.scan_progress_bar.setRange(
            0,
            21,
        )
        self.window.scan_progress_bar.setValue(
            21
        )

        self.window._set_scan_busy(
            True
        )

        self.assertFalse(
            self.window.scan_progress_bar.isHidden()
        )
        self.assertEqual(
            self.window.scan_progress_bar.minimum(),
            0,
        )
        self.assertEqual(
            self.window.scan_progress_bar.maximum(),
            0,
        )

        self.window._set_scan_busy(
            False
        )

        self.assertTrue(
            self.window.scan_progress_bar.isHidden()
        )


    def test_replacement_and_label_change_require_two_approvals(
        self,
    ):
        import tempfile
        from PySide6.QtWidgets import QMessageBox

        result = unittest.mock.Mock()
        result.baseline.machine_id = "bl-test-machine"
        result.report_context.device_label = "Finance"
        result.scan.metadata.hostname = "OFFICE-PC"

        self.window.current_workspace = result
        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_is_unsaved_baseline = True

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            original = root / "Example Business" / "Front Desk"
            baseline = original / "baseline"
            baseline.mkdir(parents=True)

            # An established RC2 workstation must have
            # a machine-history record identifying its machine.
            (original / "machine-history.json").write_text(
                '{"machine_id": "bl-test-machine"}',
                encoding="utf-8",
            )

            scan = baseline / "scan.json"
            record = baseline / "baseline-record.json"
            scan.write_bytes(b"original scan")
            record.write_bytes(b"original record")

            with (
                patch(
                    "blacklight.ui.main_window."
                    "QFileDialog.getExistingDirectory",
                    return_value=str(root),
                ),
                patch.object(
                    self.window,
                    "_select_workspace_owner",
                    return_value="Example Business",
                ),
                patch(
                    "blacklight.ui.main_window."
                    "find_machine_workspace",
                    return_value=original,
                ),
                patch(
                    "blacklight.ui.main_window."
                    "QMessageBox.question",
                    side_effect=[
                        QMessageBox.StandardButton.Yes,
                        QMessageBox.StandardButton.Yes,
                    ],
                ) as confirmation,
                patch(
                    "blacklight.ui.main_window."
                    "save_baseline_under_parent",
                ) as save_mock,
                patch.object(
                    self.window,
                    "_start_background_operation",
                ) as start_operation,
            ):
                self.window._save_current_baseline()

                self.assertEqual(
                    confirmation.call_count,
                    2,
                )
                self.assertIn(
                    "label",
                    str(
                        confirmation.call_args_list[0]
                    ).lower(),
                )
                self.assertIn(
                    "baseline",
                    str(
                        confirmation.call_args_list[1]
                    ).lower(),
                )

                start_operation.assert_called_once()
                operation = start_operation.call_args.args[0]
                operation()

            save_mock.assert_called_once_with(
                result,
                str(root),
                "Example Business",
                replace_existing=True,
                confirm_label_change=True,
            )

            # Authorization alone must not modify evidence.
            self.assertEqual(scan.read_bytes(), b"original scan")
            self.assertEqual(
                record.read_bytes(),
                b"original record",
            )


    def test_approved_label_change_forwards_confirmation(self):
        import json
        import tempfile
        from PySide6.QtWidgets import QMessageBox

        result = unittest.mock.Mock()
        result.baseline.machine_id = "bl-test-machine"
        result.report_context.device_label = "Finance"
        result.scan.metadata.hostname = "OFFICE-PC"

        self.window.current_workspace = result
        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_is_unsaved_baseline = True

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            original = root / "Example Business" / "Front Desk"
            original.mkdir(parents=True)

            (original / "machine-history.json").write_text(
                json.dumps({"machine_id": "bl-test-machine"}),
                encoding="utf-8",
            )

            with (
                patch(
                    "blacklight.ui.main_window."
                    "QFileDialog.getExistingDirectory",
                    return_value=str(root),
                ),
                patch.object(
                    self.window,
                    "_select_workspace_owner",
                    return_value="Example Business",
                ),
                patch(
                    "blacklight.ui.main_window."
                    "QMessageBox.question",
                    return_value=QMessageBox.StandardButton.Yes,
                ) as confirmation,
                patch(
                    "blacklight.ui.main_window."
                    "save_baseline_under_parent",
                ) as save_mock,
                patch.object(
                    self.window,
                    "_start_background_operation",
                ) as start_operation,
            ):
                self.window._save_current_baseline()

                confirmation.assert_called_once()
                self.assertIn(
                    "label",
                    str(confirmation.call_args).lower(),
                )
                start_operation.assert_called_once()

                operation = start_operation.call_args.args[0]
                operation()

            save_mock.assert_called_once_with(
                result,
                str(root),
                "Example Business",
                confirm_label_change=True,
            )

            # The GUI only authorizes the change.
            # Evidence is not moved until backend saving succeeds.
            self.assertTrue(original.is_dir())
            self.assertFalse(
                (original.parent / "Finance").exists()
            )


    def test_workstation_label_change_declined_prevents_baseline_save(
        self,
    ):
        import json
        import tempfile
        from PySide6.QtWidgets import QMessageBox

        result = unittest.mock.Mock()
        result.baseline.machine_id = "bl-test-machine"
        result.report_context.device_label = "Finance"
        result.scan.metadata.hostname = "OFFICE-PC"

        self.window.current_workspace = result
        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_is_unsaved_baseline = True
        self.window.save_baseline_button.setEnabled(True)

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            original = root / "Example Business" / "Front Desk"
            original.mkdir(parents=True)

            history_path = original / "machine-history.json"
            history_path.write_text(
                json.dumps({"machine_id": "bl-test-machine"}),
                encoding="utf-8",
            )
            original_history = history_path.read_bytes()

            with (
                patch(
                    "blacklight.ui.main_window."
                    "QFileDialog.getExistingDirectory",
                    return_value=str(root),
                ),
                patch.object(
                    self.window,
                    "_select_workspace_owner",
                    return_value="Example Business",
                ),
                patch(
                    "blacklight.ui.main_window."
                    "QMessageBox.question",
                    return_value=QMessageBox.StandardButton.No,
                ) as confirmation,
                patch.object(
                    self.window,
                    "_start_background_operation",
                ) as start_operation,
            ):
                self.window._save_current_baseline()

            confirmation.assert_called_once()
            self.assertIn(
                "label",
                str(confirmation.call_args).lower(),
            )
            start_operation.assert_not_called()

            self.assertEqual(
                history_path.read_bytes(),
                original_history,
            )
            self.assertFalse(
                (original.parent / "Finance").exists()
            )
            self.assertTrue(
                self.window._current_workspace_is_unsaved_baseline
            )


    def test_labeled_workstation_baseline_decline_preserves_evidence(
        self,
    ):
        import tempfile
        from PySide6.QtWidgets import QMessageBox

        result = unittest.mock.Mock()
        result.baseline.machine_id = "bl-test-machine"
        result.report_context.device_label = "Front Desk"
        result.scan.metadata.hostname = "OFFICE-PC"

        self.window.current_workspace = result
        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_is_unsaved_baseline = True
        self.window.save_baseline_button.setEnabled(True)

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace = root / "Example Business" / "Front Desk"
            baseline = workspace / "baseline"
            baseline.mkdir(parents=True)

            scan = baseline / "scan.json"
            record = baseline / "baseline-record.json"
            scan.write_bytes(b"original scan evidence")
            record.write_bytes(b"original baseline record")

            with (
                patch(
                    "blacklight.ui.main_window."
                    "QFileDialog.getExistingDirectory",
                    return_value=str(root),
                ),
                patch.object(
                    self.window,
                    "_select_workspace_owner",
                    return_value="Example Business",
                ),
                patch(
                    "blacklight.ui.main_window."
                    "find_machine_workspace",
                    create=True,
                    return_value=workspace,
                ) as find_workspace,
                patch(
                    "blacklight.ui.main_window."
                    "QMessageBox.question",
                    return_value=QMessageBox.StandardButton.No,
                ) as confirmation,
                patch.object(
                    self.window,
                    "_start_background_operation",
                ) as start_operation,
            ):
                self.window._save_current_baseline()

            find_workspace.assert_called_once_with(
                root,
                "Example Business",
                "bl-test-machine",
            )
            confirmation.assert_called_once()
            start_operation.assert_not_called()

            self.assertEqual(
                scan.read_bytes(),
                b"original scan evidence",
            )
            self.assertEqual(
                record.read_bytes(),
                b"original baseline record",
            )
            self.assertTrue(
                self.window._current_workspace_is_unsaved_baseline
            )
            self.assertTrue(
                self.window.save_baseline_button.isEnabled()
            )


    def test_existing_baseline_declined_preserves_unsaved_scan(
        self,
    ):
        import tempfile
        from PySide6.QtWidgets import QMessageBox

        baseline_result = unittest.mock.Mock()
        baseline_result.baseline.machine_id = (
            "bl-test-machine"
        )

        self.window.current_workspace = baseline_result
        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_is_unsaved_baseline = True
        self.window.save_baseline_button.setEnabled(True)

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            destination = (
                root / "Example Business"
                / "bl-test-machine" / "baseline"
            )
            destination.mkdir(parents=True)

            scan_path = destination / "scan.json"
            scan_path.write_text(
                "original scan", encoding="utf-8"
            )
            record_path = destination / "baseline-record.json"
            record_path.write_text(
                "original record", encoding="utf-8"
            )

            with (
                patch(
                    "blacklight.ui.main_window."
                    "QFileDialog.getExistingDirectory",
                    return_value=str(root),
                ),
                patch.object(
                    self.window,
                    "_select_workspace_owner",
                    return_value="Example Business",
                ),
                patch(
                    "blacklight.ui.main_window."
                    "QMessageBox.question",
                    return_value=QMessageBox.StandardButton.No,
                ) as confirmation,
                patch.object(
                    self.window,
                    "_start_background_operation",
                ) as start_operation,
            ):
                self.window._save_current_baseline()

            confirmation.assert_called_once()
            start_operation.assert_not_called()

            self.assertIs(
                self.window.current_workspace,
                baseline_result,
            )
            self.assertTrue(
                self.window._current_workspace_is_unsaved_baseline
            )
            self.assertTrue(
                self.window.save_baseline_button.isEnabled()
            )
            self.assertEqual(
                scan_path.read_text(encoding="utf-8"),
                "original scan",
            )
            self.assertEqual(
                record_path.read_text(encoding="utf-8"),
                "original record",
            )


    def test_existing_baseline_approved_authorizes_replacement(
        self,
    ):
        import tempfile
        from PySide6.QtWidgets import QMessageBox

        baseline_result = unittest.mock.Mock()
        baseline_result.baseline.machine_id = "bl-test-machine"
        self.window.current_workspace = baseline_result
        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_is_unsaved_baseline = True

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            destination = (
                root / "Example Business"
                / "bl-test-machine" / "baseline"
            )
            destination.mkdir(parents=True)
            (destination / "scan.json").touch()
            (destination / "baseline-record.json").touch()

            with (
                patch(
                    "blacklight.ui.main_window."
                    "QFileDialog.getExistingDirectory",
                    return_value=str(root),
                ),
                patch.object(
                    self.window,
                    "_select_workspace_owner",
                    return_value="Example Business",
                ),
                patch(
                    "blacklight.ui.main_window."
                    "QMessageBox.question",
                    return_value=QMessageBox.StandardButton.Yes,
                ) as confirmation,
                patch(
                    "blacklight.ui.main_window."
                    "save_baseline_under_parent",
                ) as save_mock,
                patch.object(
                    self.window,
                    "_start_background_operation",
                ) as start_operation,
            ):
                self.window._save_current_baseline()

                confirmation.assert_called_once()
                start_operation.assert_called_once()

                operation = start_operation.call_args.args[0]
                operation()

                save_mock.assert_called_once_with(
                    baseline_result,
                    str(root),
                    "Example Business",
                    replace_existing=True,
                )


    def test_save_baseline_button_invokes_save_handler(
        self,
    ):
        with patch.object(
            self.window,
            "_save_current_baseline",
        ) as save_mock:
            self.window.save_baseline_button.setEnabled(
                True
            )
            self.window.save_baseline_button.click()

        save_mock.assert_called_once_with()


    def test_save_comparison_button_invokes_save_handler(
        self,
    ):
        with patch.object(
            self.window,
            "_save_current_comparison",
        ) as save_mock:
            self.window.save_comparison_button.setEnabled(
                True
            )
            self.window.save_comparison_button.click()

        save_mock.assert_called_once_with()



    def test_current_report_document_returns_none_for_evidence_workspace(
        self,
    ):
        class EvidenceResult:
            pass

        result = EvidenceResult()
        result.scan = object()

        self.window.current_workspace = result
        self.window.current_workspace_widget = object()

        self.assertIsNone(
            self.window._current_report_document()
        )

    def test_current_report_document_uses_full_baseline_report(
        self,
    ):
        from unittest.mock import patch

        from blacklight.core.baseline_scan_workflow import (
            BaselineScanResult,
        )
        from blacklight.ui.evidence_workspace import (
            EvidenceWorkspaceWidget,
        )

        result = BaselineScanResult(
            scan=object(),
            baseline=object(),
            report_context=object(),
        )
        document = ReportDocument(
            title="Blacklight Full Baseline Report",
        )
        workspace = EvidenceWorkspaceWidget()

        self.window.current_workspace = result
        self.window.current_workspace_widget = workspace

        try:
            with patch(
                "blacklight.ui.main_window.build_baseline_report",
                return_value=document,
                create=True,
            ) as build_mock:
                self.assertIs(
                    self.window._current_report_document(),
                    document,
                )
                build_mock.assert_called_once_with(result)
        finally:
            workspace.close()

    def test_baseline_pdf_disables_while_busy_and_restores(
        self,
    ):
        from blacklight.core.baseline_scan_workflow import (
            BaselineScanResult,
        )
        from blacklight.ui.evidence_workspace import (
            EvidenceWorkspaceWidget,
        )

        workspace = EvidenceWorkspaceWidget()
        self.window.current_workspace = BaselineScanResult(
            scan=object(),
            baseline=object(),
            report_context=object(),
        )
        self.window.current_workspace_widget = workspace
        self.window._current_workspace_is_unsaved_baseline = False

        try:
            self.window._set_scan_busy(False)
            self.assertTrue(
                self.window.generate_pdf_button.isEnabled()
            )

            self.window._set_scan_busy(True)
            self.assertFalse(
                self.window.generate_pdf_button.isEnabled()
            )

            self.window._set_scan_busy(False)
            self.assertTrue(
                self.window.generate_pdf_button.isEnabled()
            )
        finally:
            workspace.close()


    def test_saved_scan_uses_full_saved_scan_report(
        self,
    ):
        from pathlib import Path
        from blacklight.storage.scan_file import (
            LoadedScanArtifact,
            ScanIntegrityStatus,
        )

        artifact = LoadedScanArtifact(
            scan=object(),
            path=Path("historical/scan.json"),
            integrity_status=next(
                status
                for status in ScanIntegrityStatus
                if status.value == "Unverified"
            ),
            stored_sha256=None,
            computed_sha256="abc123",
        )
        document = ReportDocument(
            title="Blacklight Full Saved Scan Report",
        )

        workspace = SavedScanWorkspaceWidget()
        self.window.current_workspace = artifact
        self.window.current_workspace_widget = workspace

        try:
            with patch(
                "blacklight.ui.main_window.build_saved_scan_report",
                return_value=document,
                create=True,
            ) as builder:
                self.assertIs(
                    self.window._current_report_document(),
                    document,
                )
                builder.assert_called_once_with(artifact)
        finally:
            workspace.close()

    @patch(
        "blacklight.ui.main_window."
        "SavedScanWorkspaceWidget.set_result"
    )
    def test_open_saved_scan_enables_full_pdf_and_obeys_busy_state(
        self,
        set_result_mock,
    ):
        from pathlib import Path
        from blacklight.storage.scan_file import (
            LoadedScanArtifact,
            ScanIntegrityStatus,
        )

        artifact = LoadedScanArtifact(
            scan=object(),
            path=Path("historical/scan.json"),
            integrity_status=next(
                status
                for status in ScanIntegrityStatus
                if status.value == "Unverified"
            ),
            stored_sha256=None,
            computed_sha256="abc123",
        )

        self.window._complete_open_scan(artifact)

        set_result_mock.assert_called_once_with(artifact)

        self.assertEqual(
            self.window.generate_pdf_button.text(),
            "Full Saved Scan PDF",
        )
        self.assertTrue(
            self.window.generate_pdf_button.isEnabled()
        )

        self.window._set_scan_busy(True)
        self.assertFalse(
            self.window.generate_pdf_button.isEnabled()
        )

        self.window._set_scan_busy(False)
        self.assertTrue(
            self.window.generate_pdf_button.isEnabled()
        )


    def test_current_report_document_returns_none_for_saved_scan_workspace(
        self,
    ):
        document = ReportDocument(
            title="Saved Scan Report",
        )

        workspace = SavedScanWorkspaceWidget()
        workspace.report_widget.current_document = document

        self.window.current_workspace_widget = workspace

        self.assertIsNone(
            self.window._current_report_document()
        )

        workspace.close()

    def test_current_report_document_uses_comparison_report_widget(
        self,
    ):
        document = ReportDocument(
            title="Comparison Report",
        )

        workspace = ComparisonWorkspaceWidget()
        workspace.report_widget.current_document = document

        self.window.current_workspace_widget = workspace

        self.assertIs(
            self.window._current_report_document(),
            document,
        )

        workspace.close()

    @patch(
        "blacklight.ui.main_window."
        "EvidenceWorkspaceWidget.set_result"
    )
    def test_baseline_workspace_labels_full_pdf(
        self,
        set_result_mock,
    ):
        from blacklight.core.baseline_scan_workflow import (
            BaselineScanResult,
        )

        result = BaselineScanResult(
            scan=object(),
            baseline=object(),
            report_context=object(),
        )

        self.window._display_workspace(
            result,
            "Baseline Scan",
        )

        self.assertEqual(
            self.window.generate_pdf_button.text(),
            "Full Baseline PDF",
        )
        self.assertTrue(
            self.window.generate_pdf_button.isEnabled()
        )

    @patch(
        "blacklight.ui.main_window."
        "ComparisonWorkspaceWidget.set_result"
    )
    def test_comparison_workspace_labels_pdf(
        self,
        set_result_mock,
    ):
        self.window._display_workspace(
            object(),
            "Comparison",
            workspace_widget_type=ComparisonWorkspaceWidget,
        )

        self.assertEqual(
            self.window.generate_pdf_button.text(),
            "Comparison PDF",
        )
        self.assertTrue(
            self.window.generate_pdf_button.isEnabled()
        )


    def test_generate_pdf_disabled_for_non_comparison_workspace(
        self,
    ):
        self.window.current_workspace = object()
        self.window.current_workspace_widget = object()

        self.window._set_scan_busy(
            False
        )

        self.assertFalse(
            self.window.generate_pdf_button.isEnabled()
        )

    def test_generate_pdf_disables_while_busy_and_restores_for_comparison(
        self,
    ):
        workspace = ComparisonWorkspaceWidget()

        self.window.current_workspace = object()
        self.window.current_workspace_widget = workspace

        self.window._set_scan_busy(
            False
        )
        self.assertTrue(
            self.window.generate_pdf_button.isEnabled()
        )

        self.window._set_scan_busy(
            True
        )
        self.assertFalse(
            self.window.generate_pdf_button.isEnabled()
        )

        self.window._set_scan_busy(
            False
        )
        self.assertTrue(
            self.window.generate_pdf_button.isEnabled()
        )

        workspace.close()



    def test_generate_pdf_enabled_for_comparison_workspace(
        self,
    ):
        workspace = ComparisonWorkspaceWidget()

        self.window.current_workspace = object()
        self.window.current_workspace_widget = workspace

        self.window._set_scan_busy(
            False
        )

        self.assertTrue(
            self.window.generate_pdf_button.isEnabled()
        )

        workspace.close()



    def test_generate_pdf_cancel_does_not_start_export(
        self,
    ):
        document = ReportDocument(
            title="Blacklight Test Report",
        )

        with patch(
            "blacklight.ui.main_window."
            "QFileDialog.getSaveFileName",
            return_value=(
                "",
                "",
            ),
        ), patch.object(
            self.window,
            "_current_report_document",
            return_value=document,
        ), patch.object(
            self.window,
            "_start_background_operation",
        ) as start_mock:
            self.window._generate_current_pdf()

        start_mock.assert_not_called()

    def test_generate_pdf_operation_exports_current_document(
        self,
    ):
        document = ReportDocument(
            title="Blacklight Test Report",
        )
        destination = (
            r"E:\Reports\blacklight-report.pdf"
        )

        with patch(
            "blacklight.ui.main_window."
            "QFileDialog.getSaveFileName",
            return_value=(
                destination,
                "PDF Files (*.pdf)",
            ),
        ), patch.object(
            self.window,
            "_current_report_document",
            return_value=document,
        ), patch.object(
            self.window,
            "_start_background_operation",
        ) as start_mock, patch(
            "blacklight.ui.main_window."
            "export_report_pdf",
        ) as export_mock:
            self.window._generate_current_pdf()

            operation = (
                start_mock.call_args.args[0]
            )
            result = operation()

        export_mock.assert_called_once_with(
            document,
            destination,
        )
        self.assertEqual(
            result,
            destination,
        )



    def test_generate_pdf_starts_background_export(
        self,
    ):
        document = ReportDocument(
            title="Blacklight Test Report",
        )
        destination = (
            r"E:\Reports\blacklight-report.pdf"
        )

        with patch(
            "blacklight.ui.main_window."
            "QFileDialog.getSaveFileName",
            return_value=(
                destination,
                "PDF Files (*.pdf)",
            ),
        ), patch.object(
            self.window,
            "_current_report_document",
            return_value=document,
        ), patch.object(
            self.window,
            "_start_background_operation",
        ) as start_mock:
            self.window._generate_current_pdf()

        start_mock.assert_called_once()

        self.assertEqual(
            start_mock.call_args.kwargs[
                "operation_name"
            ],
            "PDF export",
        )



    def test_generate_pdf_button_invokes_handler(
        self,
    ):
        with patch.object(
            self.window,
            "_generate_current_pdf",
        ) as generate_mock:
            self.window.generate_pdf_button.setEnabled(
                True
            )
            self.window.generate_pdf_button.click()

        generate_mock.assert_called_once_with()



    def test_save_baseline_button_starts_disabled(
        self,
    ):
        window = BlacklightWindow()

        self.assertEqual(
            window.save_baseline_button.text(),
            "Save Baseline",
        )
        self.assertFalse(
            window.save_baseline_button.isEnabled()
        )



    def test_save_comparison_button_starts_disabled(
        self,
    ):
        window = BlacklightWindow()

        self.assertEqual(
            window.save_comparison_button.text(),
            "Save Comparison",
        )
        self.assertFalse(
            window.save_comparison_button.isEnabled()
        )



    def test_saved_comparison_warns_for_reversed_dates(
        self,
    ):
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        from PySide6.QtWidgets import QMessageBox
        from blacklight.ui.main_window import BlacklightWindow

        result = SimpleNamespace(
            baseline=SimpleNamespace(
                metadata=SimpleNamespace(
                    completed_at="2026-10-18T20:00:00-04:00",
                ),
            ),
            current=SimpleNamespace(
                metadata=SimpleNamespace(
                    completed_at="2026-10-05T20:00:00-04:00",
                ),
            ),
        )

        for choice, should_continue in (
            (QMessageBox.StandardButton.No, False),
            (QMessageBox.StandardButton.Yes, True),
        ):
            with self.subTest(choice=choice):
                window = Mock()

                with patch(
                    "blacklight.ui.main_window.QMessageBox.question",
                    return_value=choice,
                ) as question:
                    BlacklightWindow._complete_saved_comparison(
                        window,
                        result,
                    )

                question.assert_called_once()
                self.assertEqual(
                    question.call_args.args[-1],
                    QMessageBox.StandardButton.No,
                )

                if should_continue:
                    window._complete_comparison.assert_called_once_with(
                        result
                    )
                else:
                    window._complete_comparison.assert_not_called()
                    window._display_workspace.assert_not_called()

    def test_saved_comparison_correct_dates_do_not_warn(
        self,
    ):
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        from blacklight.ui.main_window import BlacklightWindow

        result = SimpleNamespace(
            baseline=SimpleNamespace(
                metadata=SimpleNamespace(
                    completed_at="2026-10-05T20:00:00-04:00",
                ),
            ),
            current=SimpleNamespace(
                metadata=SimpleNamespace(
                    completed_at="2026-10-18T20:00:00-04:00",
                ),
            ),
        )

        window = Mock()

        with patch(
            "blacklight.ui.main_window.QMessageBox.question",
        ) as question:
            BlacklightWindow._complete_saved_comparison(
                window,
                result,
            )

        question.assert_not_called()
        window._complete_comparison.assert_called_once_with(
            result
        )


    @patch(
        "blacklight.ui.main_window."
        "ComparisonWorkspaceWidget.set_result"
    )
    def test_complete_comparison_enables_save_comparison(
        self,
        set_result_mock,
    ):
        result = object()

        self.window._complete_comparison(
            result
        )

        self.assertTrue(
            self.window.save_comparison_button.isEnabled()
        )



    def test_complete_comparison_save_marks_workspace_saved(
        self,
    ):
        saved_comparison = unittest.mock.Mock()
        saved_comparison.scan_path = Path(
            r"E:\Blacklight Test Evidence"
            r"\TEST-PC_comparison_2026-11-01_021530"
            r"\scan.json"
        )

        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_discard_label = (
            "Comparison"
        )
        self.window.save_comparison_button.setEnabled(
            True
        )

        self.window._complete_comparison_save(
            saved_comparison
        )

        self.assertFalse(
            self.window._current_workspace_is_unsaved
        )
        self.assertFalse(
            self.window.save_comparison_button.isEnabled()
        )
        self.assertEqual(
            self.window.workspace_status_label.text(),
            "Comparison: Saved",
        )
        self.assertEqual(
            self.window.workspace_save_location_label.text(),
            (
                "Saved to: "
                r"E:\Blacklight Test Evidence"
                r"\TEST-PC_comparison_2026-11-01_021530"
            ),
        )
        self.assertFalse(
            self.window.workspace_save_location_label.isHidden()
        )



    @patch(
        "blacklight.ui.main_window.QFileDialog."
        "getExistingDirectory",
        return_value="",
    )
    def test_save_comparison_cancel_preserves_unsaved_workspace(
        self,
        directory_dialog_mock,
    ):
        comparison_result = object()

        self.window.current_workspace = (
            comparison_result
        )
        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_discard_label = (
            "Comparison"
        )
        self.window.save_comparison_button.setEnabled(
            True
        )

        self.window._save_current_comparison()

        directory_dialog_mock.assert_called_once()

        self.assertIs(
            self.window.current_workspace,
            comparison_result,
        )
        self.assertTrue(
            self.window._current_workspace_is_unsaved
        )
        self.assertTrue(
            self.window.save_comparison_button.isEnabled()
        )



    def test_failed_comparison_save_remains_retryable(
        self,
    ):
        comparison_result = object()
        error = OSError(
            "destination unavailable"
        )

        self.window.current_workspace = (
            comparison_result
        )
        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_is_unsaved_comparison = True
        self.window._current_workspace_discard_label = (
            "Comparison"
        )
        self.window.save_comparison_button.setEnabled(
            False
        )
        self.window._background_operation_name = (
            "Comparison save"
        )

        self.window._handle_background_failure(
            error
        )
        self.window._finish_background_operation()

        self.assertIs(
            self.window.current_workspace,
            comparison_result,
        )
        self.assertTrue(
            self.window._current_workspace_is_unsaved
        )
        self.assertTrue(
            self.window.save_comparison_button.isEnabled()
        )
        self.assertEqual(
            self.window.statusBar().currentMessage(),
            (
                "Comparison save failed: "
                "destination unavailable"
            ),
        )



    def test_unsaved_evidence_scan_does_not_enable_save_comparison(
        self,
    ):
        self.window._current_workspace_is_unsaved = True
        self.window._current_workspace_is_unsaved_baseline = False
        self.window._current_workspace_is_unsaved_comparison = False
        self.window.current_workspace = object()

        self.window.save_comparison_button.setEnabled(
            False
        )

        self.window._set_scan_busy(
            False
        )

        self.assertFalse(
            self.window.save_comparison_button.isEnabled()
        )



if __name__ == "__main__":
    unittest.main()
