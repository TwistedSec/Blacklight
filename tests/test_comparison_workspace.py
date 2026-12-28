import unittest
from unittest.mock import Mock

from PySide6.QtWidgets import QApplication

from blacklight.core.comparison_result import (
    ComparisonResult,
)
from blacklight.core.comparison_workflow import (
    build_comparison_workflow_state,
)
from blacklight.models.baseline import BaselineRecord
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.review import (
    ComparisonReview,
)
from blacklight.models.firewall import (
    FirewallRuleSnapshot,
)
from blacklight.models.service import (
    ServiceSnapshot,
)
from blacklight.ui.comparison_workspace import (
    ComparisonWorkspaceWidget,
)


def _scan(
    scan_id,
    *,
    windows_name,
    completed_at,
    windows_build="test-build",
    services=(),
    firewall_rules=(),
):
    return ScanSnapshot(
        metadata=ScanMetadata(
            scan_id=scan_id,
            machine_id="machine-comparison-001",
            hostname="COMPARE-PC",
            started_at="2026-10-04T01:00:00-04:00",
            completed_at=completed_at,
            blacklight_version="0.1.0",
            windows_name=windows_name,
            windows_version="10.0",
            windows_build=windows_build,
            architecture="AMD64",
            is_elevated=True,
            scan_complete=True,
            user_account=r"COMPARE-PC\Tech",
        ),
        services=services,
        firewall_rules=firewall_rules,
    )


class ComparisonWorkspaceWidgetTests(
    unittest.TestCase
):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance()

        if cls.app is None:
            cls.app = QApplication([])

    def setUp(self):
        self.widget = ComparisonWorkspaceWidget()

    def tearDown(self):
        self.widget.close()

    def test_starts_with_compact_comparison_header_and_report(
        self,
    ):
        self.assertFalse(
            hasattr(
                self.widget,
                "sources_group",
            )
        )

        self.assertFalse(
            hasattr(
                self.widget,
                "summary_group",
            )
        )

        self.assertIsNotNone(
            self.widget.report_widget
        )

    def test_displays_compact_comparison_header(
        self,
    ):
        baseline = _scan(
            "scan-baseline-001",
            windows_name="Windows 10 Pro",
            completed_at="2026-10-01T10:05:00-04:00",
            windows_build="19045",
        )

        current = _scan(
            "scan-current-002",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-05T18:30:00-04:00",
            windows_build="26100",
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-001",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-001",
            created_at="2026-10-01T10:10:00-04:00",
            created_by="Alex",
            updated_at="2026-10-01T10:10:00-04:00",
            updated_by="Alex",
            revision=1,
        )

        comparison = Mock()
        comparison.change_count = 7
        comparison.investigation_count = 2

        result = ComparisonResult(
            baseline_record=baseline_record,
            baseline=baseline,
            current=current,
            comparison=comparison,
        )

        self.widget.set_result(
            result
        )

        self.assertEqual(
            self.widget.baseline_summary_value.text(),
            "Baseline: baseline-001  Rev 1",
        )

        self.assertEqual(
            self.widget.change_count_value.text(),
            "Changes: 7",
        )

        self.assertEqual(
            self.widget.investigation_count_value.text(),
            "Needs Investigation: 2",
        )

        self.assertEqual(
            self.widget.windows_transition_value.text(),
            "Windows 10 Pro \u2014 Build 19045 \u2192 Windows 11 Pro \u2014 Build 26100",
        )

    def test_displays_detailed_comparison_report(
        self,
    ):
        baseline = _scan(
            "scan-baseline-001",
            windows_name="Windows 10 Pro",
            completed_at="2026-10-01T10:05:00-04:00",
        )

        current = _scan(
            "scan-current-002",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-05T18:30:00-04:00",
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-001",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-001",
            created_at="2026-10-01T10:10:00-04:00",
            created_by="Alex",
            updated_at="2026-10-01T10:10:00-04:00",
            updated_by="Alex",
            revision=1,
        )

        comparison = Mock()
        comparison.change_count = 7
        comparison.investigation_count = 2

        result = ComparisonResult(
            baseline_record=baseline_record,
            baseline=baseline,
            current=current,
            comparison=comparison,
        )

        self.widget.set_result(
            result
        )

        self.assertEqual(
            self.widget.report_widget
            .title_value.text(),
            (
                "Blacklight Windows "
                "Post-Compromise Configuration Comparison"
            ),
        )

        self.assertEqual(
            self.widget.report_widget
            .navigation_list.count(),
            7,
        )

        self.assertEqual(
            self.widget.report_widget
            .navigation_list.item(0).text(),
            "Overview",
        )

        self.assertEqual(
            self.widget.report_widget
            .navigation_list.item(1).text(),
            "Platform Security & Firmware",
        )

        self.assertIn(
            "Comparison Identity",
            self.widget.report_widget.section_groups,
        )

        self.assertIn(
            "Privileged Access Changes",
            self.widget.report_widget.section_groups,
        )

        self.assertIn(
            "Remote Access - OpenSSH",
            self.widget.report_widget.section_groups,
        )

    def test_same_windows_and_build_are_shown_once(
        self,
    ):
        baseline = _scan(
            "scan-baseline-001",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-01T10:05:00-04:00",
            windows_build="26100",
        )
        current = _scan(
            "scan-current-002",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-05T18:30:00-04:00",
            windows_build="26100",
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-001",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-001",
            created_at="2026-10-01T10:10:00-04:00",
            created_by="Alex",
            updated_at="2026-10-01T10:10:00-04:00",
            updated_by="Alex",
            revision=1,
        )

        comparison = Mock()
        comparison.change_count = 0
        comparison.investigation_count = 0

        self.widget.set_result(
            ComparisonResult(
                baseline_record=baseline_record,
                baseline=baseline,
                current=current,
                comparison=comparison,
            )
        )

        self.assertEqual(
            self.widget.windows_transition_value.text(),
            "Windows 11 Pro \u2014 Build 26100",
        )

    def test_same_windows_with_changed_build_shows_build_transition(
        self,
    ):
        baseline = _scan(
            "scan-baseline-001",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-01T10:05:00-04:00",
            windows_build="26100",
        )
        current = _scan(
            "scan-current-002",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-05T18:30:00-04:00",
            windows_build="26200",
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-001",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-001",
            created_at="2026-10-01T10:10:00-04:00",
            created_by="Alex",
            updated_at="2026-10-01T10:10:00-04:00",
            updated_by="Alex",
            revision=1,
        )

        comparison = Mock()
        comparison.change_count = 1
        comparison.investigation_count = 0

        self.widget.set_result(
            ComparisonResult(
                baseline_record=baseline_record,
                baseline=baseline,
                current=current,
                comparison=comparison,
            )
        )

        self.assertEqual(
            self.widget.windows_transition_value.text(),
            (
                "Windows 11 Pro \u2014 Build 26100 "
                "\u2192 26200"
            ),
        )



    def test_comparison_opens_with_review_bound_to_exact_scans(
        self,
    ):
        baseline = _scan(
            "scan-baseline-review",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-20T10:05:00-04:00",
            windows_build="26100",
        )

        current = _scan(
            "scan-current-review",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-22T18:30:00-04:00",
            windows_build="26100",
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-review",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-review",
            created_at="2026-10-20T10:10:00-04:00",
            created_by="Alex",
            updated_at="2026-10-20T10:10:00-04:00",
            updated_by="Alex",
            revision=1,
        )

        comparison = Mock()
        comparison.change_count = 0
        comparison.investigation_count = 0

        self.widget.set_result(
            ComparisonResult(
                baseline_record=baseline_record,
                baseline=baseline,
                current=current,
                comparison=comparison,
            )
        )

        review = self.widget.current_review

        self.assertEqual(
            review.machine_id,
            "machine-comparison-001",
        )
        self.assertEqual(
            review.baseline_scan_id,
            "scan-baseline-review",
        )
        self.assertEqual(
            review.current_scan_id,
            "scan-current-review",
        )
        self.assertFalse(
            review.review_completed
        )
        self.assertEqual(
            review.annotations,
            (),
        )

        fields = (
            self.widget.report_widget
            .section_field_values[
                "Technician Review"
            ]
        )

        self.assertEqual(
            fields[
                "Review state available"
            ].text(),
            "Yes",
        )
        self.assertEqual(
            fields[
                "Review completed"
            ].text(),
            "No",
        )
        self.assertEqual(
            fields[
                "Investigation flags"
            ].text(),
            "0",
        )


    def test_flags_current_change_for_investigation_and_refreshes_review(
        self,
    ):
        baseline = _scan(
            "scan-baseline-flag",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-20T10:05:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="ExampleService",
                    state="Running",
                ),
            ),
        )

        current = _scan(
            "scan-current-flag",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-22T18:30:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="ExampleService",
                    state="Stopped",
                ),
            ),
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-flag",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-flag",
            created_at="2026-10-20T10:10:00-04:00",
            created_by="Alex",
            updated_at="2026-10-20T10:10:00-04:00",
            updated_by="Alex",
            revision=1,
        )

        comparison = build_comparison_workflow_state(
            baseline,
            current,
        )

        self.assertEqual(
            comparison.change_count,
            1,
        )

        reference = comparison.changes[0].reference

        self.widget.set_result(
            ComparisonResult(
                baseline_record=baseline_record,
                baseline=baseline,
                current=current,
                comparison=comparison,
            )
        )

        self.widget.set_investigation_flag(
            reference,
            True,
        )

        annotation = (
            self.widget.current_review.annotation_for(
                reference
            )
        )

        self.assertIsNotNone(
            annotation
        )
        self.assertTrue(
            annotation.needs_investigation
        )

        self.assertEqual(
            self.widget.investigation_count_value.text(),
            "Needs Investigation: 1",
        )

        fields = (
            self.widget.report_widget
            .section_field_values[
                "Technician Review"
            ]
        )

        self.assertEqual(
            fields[
                "Investigation flags"
            ].text(),
            "1",
        )


    def test_adds_review_note_and_preserves_investigation_flag(
        self,
    ):
        baseline = _scan(
            "scan-baseline-note",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-20T10:05:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="ExampleService",
                    state="Running",
                ),
            ),
        )

        current = _scan(
            "scan-current-note",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-22T18:30:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="ExampleService",
                    state="Stopped",
                ),
            ),
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-note",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-note",
            created_at="2026-10-20T10:10:00-04:00",
            created_by="Alex",
            updated_at="2026-10-20T10:10:00-04:00",
            updated_by="Alex",
            revision=1,
        )

        comparison = build_comparison_workflow_state(
            baseline,
            current,
        )

        reference = comparison.changes[0].reference

        self.widget.set_result(
            ComparisonResult(
                baseline_record=baseline_record,
                baseline=baseline,
                current=current,
                comparison=comparison,
            )
        )

        self.widget.set_investigation_flag(
            reference,
            True,
        )

        self.widget.set_review_note(
            reference,
            "Verify whether the service stop was authorized.",
        )

        annotation = (
            self.widget.current_review.annotation_for(
                reference
            )
        )

        self.assertIsNotNone(
            annotation
        )
        self.assertTrue(
            annotation.needs_investigation
        )
        self.assertEqual(
            annotation.note,
            "Verify whether the service stop was authorized.",
        )

        self.assertEqual(
            self.widget.investigation_count_value.text(),
            "Needs Investigation: 1",
        )

        review_tables = (
            self.widget.report_widget.section_tables[
                "Technician Review"
            ]
        )

        self.assertEqual(
            len(review_tables),
            1,
        )

        table = review_tables[0]

        self.assertEqual(
            table.rowCount(),
            1,
        )
        self.assertEqual(
            table.item(0, 0).text(),
            "Windows Service \N{EM DASH} exampleservice",
        )

        self.assertEqual(
            table.item(0, 1).text(),
            "Verify whether the service stop was authorized.",
        )


    def test_populates_review_controls_from_current_changes(
        self,
    ):
        baseline = _scan(
            "scan-baseline-controls",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-20T10:05:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="ExampleService",
                    state="Running",
                ),
            ),
        )

        current = _scan(
            "scan-current-controls",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-22T18:30:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="ExampleService",
                    state="Stopped",
                ),
            ),
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-controls",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-controls",
            created_at="2026-10-20T10:10:00-04:00",
            created_by="Alex",
            updated_at="2026-10-20T10:10:00-04:00",
            updated_by="Alex",
            revision=1,
        )

        comparison = build_comparison_workflow_state(
            baseline,
            current,
        )

        self.widget.set_result(
            ComparisonResult(
                baseline_record=baseline_record,
                baseline=baseline,
                current=current,
                comparison=comparison,
            )
        )

        self.assertEqual(
            self.widget.review_change_selector.count(),
            1,
        )

        self.assertEqual(
            self.widget.review_change_selector.itemData(0),
            comparison.changes[0].reference,
        )

        self.assertIsNotNone(
            self.widget.review_investigation_checkbox
        )
        self.assertIsNotNone(
            self.widget.review_note_editor
        )


    def test_selecting_change_loads_existing_review_state(
        self,
    ):
        baseline = _scan(
            "scan-baseline-select",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-20T10:05:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="ExampleService",
                    state="Running",
                ),
            ),
        )

        current = _scan(
            "scan-current-select",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-22T18:30:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="ExampleService",
                    state="Stopped",
                ),
            ),
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-select",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-select",
            created_at="2026-10-20T10:10:00-04:00",
            created_by="Alex",
            updated_at="2026-10-20T10:10:00-04:00",
            updated_by="Alex",
            revision=1,
        )

        comparison = build_comparison_workflow_state(
            baseline,
            current,
        )

        reference = comparison.changes[0].reference

        self.widget.set_result(
            ComparisonResult(
                baseline_record=baseline_record,
                baseline=baseline,
                current=current,
                comparison=comparison,
            )
        )

        self.widget.set_investigation_flag(
            reference,
            True,
        )

        self.widget.set_review_note(
            reference,
            "Confirm whether this service stop was expected.",
        )

        # Force a real selection change after review state exists.
        self.widget.review_change_selector.setCurrentIndex(
            -1
        )
        self.widget.review_change_selector.setCurrentIndex(
            0
        )

        self.assertTrue(
            self.widget.review_investigation_checkbox.isChecked()
        )

        self.assertEqual(
            self.widget.review_note_editor.text(),
            "Confirm whether this service stop was expected.",
        )


    def test_checkbox_updates_selected_change_investigation_state(
        self,
    ):
        baseline = _scan(
            "scan-baseline-checkbox",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-20T10:05:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="ExampleService",
                    state="Running",
                ),
            ),
        )

        current = _scan(
            "scan-current-checkbox",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-22T18:30:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="ExampleService",
                    state="Stopped",
                ),
            ),
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-checkbox",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-checkbox",
            created_at="2026-10-20T10:10:00-04:00",
            created_by="Alex",
            updated_at="2026-10-20T10:10:00-04:00",
            updated_by="Alex",
            revision=1,
        )

        comparison = build_comparison_workflow_state(
            baseline,
            current,
        )

        reference = comparison.changes[0].reference

        self.widget.set_result(
            ComparisonResult(
                baseline_record=baseline_record,
                baseline=baseline,
                current=current,
                comparison=comparison,
            )
        )

        self.widget.review_change_selector.setCurrentIndex(
            0
        )

        self.widget.review_investigation_checkbox.setChecked(
            True
        )

        annotation = (
            self.widget.current_review.annotation_for(
                reference
            )
        )

        self.assertIsNotNone(
            annotation
        )
        self.assertTrue(
            annotation.needs_investigation
        )

        self.assertEqual(
            self.widget.investigation_count_value.text(),
            "Needs Investigation: 1",
        )

        self.widget.review_investigation_checkbox.setChecked(
            False
        )

        self.assertIsNone(
            self.widget.current_review.annotation_for(
                reference
            )
        )

        self.assertEqual(
            self.widget.investigation_count_value.text(),
            "Needs Investigation: 0",
        )


    def test_note_editor_updates_selected_change_review_note(
        self,
    ):
        baseline = _scan(
            "scan-baseline-note-editor",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-20T10:05:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="ExampleService",
                    state="Running",
                ),
            ),
        )

        current = _scan(
            "scan-current-note-editor",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-22T18:30:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="ExampleService",
                    state="Stopped",
                ),
            ),
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-note-editor",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-note-editor",
            created_at="2026-10-20T10:10:00-04:00",
            created_by="Alex",
            updated_at="2026-10-20T10:10:00-04:00",
            updated_by="Alex",
            revision=1,
        )

        comparison = build_comparison_workflow_state(
            baseline,
            current,
        )

        reference = comparison.changes[0].reference

        self.widget.set_result(
            ComparisonResult(
                baseline_record=baseline_record,
                baseline=baseline,
                current=current,
                comparison=comparison,
            )
        )

        self.widget.review_change_selector.setCurrentIndex(
            0
        )

        self.widget.review_note_editor.setText(
            "Confirm whether this service stop was expected."
        )
        self.widget.review_note_editor.editingFinished.emit()

        annotation = (
            self.widget.current_review.annotation_for(
                reference
            )
        )

        self.assertIsNotNone(
            annotation
        )
        self.assertFalse(
            annotation.needs_investigation
        )
        self.assertEqual(
            annotation.note,
            "Confirm whether this service stop was expected.",
        )

        self.widget.review_note_editor.clear()
        self.widget.review_note_editor.editingFinished.emit()

        self.assertIsNone(
            self.widget.current_review.annotation_for(
                reference
            )
        )


    def test_switching_changes_preserves_independent_review_state(
        self,
    ):
        baseline = _scan(
            "scan-baseline-switch",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-20T10:05:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="ServiceOne",
                    state="Running",
                ),
                ServiceSnapshot(
                    service_name="ServiceTwo",
                    state="Running",
                ),
            ),
        )

        current = _scan(
            "scan-current-switch",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-22T18:30:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="ServiceOne",
                    state="Stopped",
                ),
                ServiceSnapshot(
                    service_name="ServiceTwo",
                    state="Stopped",
                ),
            ),
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-switch",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-switch",
            created_at="2026-10-20T10:10:00-04:00",
            created_by="Alex",
            updated_at="2026-10-20T10:10:00-04:00",
            updated_by="Alex",
            revision=1,
        )

        comparison = build_comparison_workflow_state(
            baseline,
            current,
        )

        self.assertEqual(
            comparison.change_count,
            2,
        )

        first_reference = comparison.changes[0].reference
        second_reference = comparison.changes[1].reference

        self.widget.set_result(
            ComparisonResult(
                baseline_record=baseline_record,
                baseline=baseline,
                current=current,
                comparison=comparison,
            )
        )

        self.widget.review_change_selector.setCurrentIndex(0)

        self.widget.review_investigation_checkbox.setChecked(
            True
        )
        self.widget.review_note_editor.setText(
            "First service needs investigation."
        )
        self.widget.review_note_editor.editingFinished.emit()

        self.widget.review_change_selector.setCurrentIndex(1)

        self.assertFalse(
            self.widget.review_investigation_checkbox.isChecked()
        )
        self.assertEqual(
            self.widget.review_note_editor.text(),
            "",
        )

        self.widget.review_note_editor.setText(
            "Second service note only."
        )
        self.widget.review_note_editor.editingFinished.emit()

        self.widget.review_change_selector.setCurrentIndex(0)

        self.assertTrue(
            self.widget.review_investigation_checkbox.isChecked()
        )
        self.assertEqual(
            self.widget.review_note_editor.text(),
            "First service needs investigation.",
        )

        first_annotation = (
            self.widget.current_review.annotation_for(
                first_reference
            )
        )
        second_annotation = (
            self.widget.current_review.annotation_for(
                second_reference
            )
        )

        self.assertIsNotNone(first_annotation)
        self.assertTrue(
            first_annotation.needs_investigation
        )
        self.assertEqual(
            first_annotation.note,
            "First service needs investigation.",
        )

        self.assertIsNotNone(second_annotation)
        self.assertFalse(
            second_annotation.needs_investigation
        )
        self.assertEqual(
            second_annotation.note,
            "Second service note only.",
        )


    def test_completes_review_for_exact_loaded_comparison(
        self,
    ):
        baseline = _scan(
            "scan-baseline-complete",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-20T10:05:00-04:00",
            windows_build="26100",
        )

        current = _scan(
            "scan-current-complete",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-22T18:30:00-04:00",
            windows_build="26100",
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-complete",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-complete",
            created_at="2026-10-20T10:10:00-04:00",
            created_by="Alex",
            updated_at="2026-10-20T10:10:00-04:00",
            updated_by="Alex",
            revision=1,
        )

        comparison = build_comparison_workflow_state(
            baseline,
            current,
        )

        self.widget.set_result(
            ComparisonResult(
                baseline_record=baseline_record,
                baseline=baseline,
                current=current,
                comparison=comparison,
            )
        )

        self.widget.complete_review(
            reviewed_by="Alex",
            reviewed_at="2026-10-22T19:00:00-04:00",
        )

        self.assertTrue(
            self.widget.current_review.review_completed
        )
        self.assertEqual(
            self.widget.current_review.reviewed_by,
            "Alex",
        )
        self.assertEqual(
            self.widget.current_review.reviewed_at,
            "2026-10-22T19:00:00-04:00",
        )

        review_fields = (
            self.widget.report_widget.section_field_values[
                "Technician Review"
            ]
        )

        self.assertEqual(
            review_fields["Review completed"].text(),
            "Yes",
        )
        self.assertEqual(
            review_fields["Reviewed by"].text(),
            "Alex",
        )
        self.assertEqual(
            review_fields["Reviewed at"].text(),
            "2026-10-22T19:00:00-04:00",
        )


    def test_editing_completed_review_reopens_it(
        self,
    ):
        baseline = _scan(
            "scan-baseline-reopen",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-20T10:05:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="ExampleService",
                    state="Running",
                ),
            ),
        )

        current = _scan(
            "scan-current-reopen",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-22T18:30:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="ExampleService",
                    state="Stopped",
                ),
            ),
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-reopen",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-reopen",
            created_at="2026-10-20T10:10:00-04:00",
            created_by="Alex",
            updated_at="2026-10-20T10:10:00-04:00",
            updated_by="Alex",
            revision=1,
        )

        comparison = build_comparison_workflow_state(
            baseline,
            current,
        )

        reference = comparison.changes[0].reference

        self.widget.set_result(
            ComparisonResult(
                baseline_record=baseline_record,
                baseline=baseline,
                current=current,
                comparison=comparison,
            )
        )

        self.widget.complete_review(
            reviewed_by="Alex",
            reviewed_at="2026-10-22T19:00:00-04:00",
        )

        self.assertTrue(
            self.widget.current_review.review_completed
        )

        self.widget.set_review_note(
            reference,
            "Review changed after completion.",
        )

        self.assertFalse(
            self.widget.current_review.review_completed
        )
        self.assertIsNone(
            self.widget.current_review.reviewed_by
        )
        self.assertIsNone(
            self.widget.current_review.reviewed_at
        )

        review_fields = (
            self.widget.report_widget.section_field_values[
                "Technician Review"
            ]
        )

        self.assertEqual(
            review_fields["Review completed"].text(),
            "No",
        )


    def test_exposes_review_completion_controls(
        self,
    ):
        self.assertIsNotNone(
            self.widget.reviewed_by_editor
        )
        self.assertIsNotNone(
            self.widget.complete_review_button
        )

        self.assertEqual(
            self.widget.reviewed_by_editor.text(),
            "",
        )
        self.assertEqual(
            self.widget.complete_review_button.text(),
            "Complete Review",
        )


    def test_complete_review_requires_technician_name(
        self,
    ):
        self.assertFalse(
            self.widget.complete_review_button.isEnabled()
        )

        self.widget.reviewed_by_editor.setText(
            "   "
        )

        self.assertFalse(
            self.widget.complete_review_button.isEnabled()
        )

        self.widget.reviewed_by_editor.setText(
            "Test Technician"
        )

        self.assertTrue(
            self.widget.complete_review_button.isEnabled()
        )

        self.widget.reviewed_by_editor.clear()

        self.assertFalse(
            self.widget.complete_review_button.isEnabled()
        )


    def test_complete_review_button_completes_loaded_review(
        self,
    ):
        baseline = _scan(
            "scan-baseline-button-complete",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-20T10:05:00-04:00",
            windows_build="26100",
        )

        current = _scan(
            "scan-current-button-complete",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-22T18:30:00-04:00",
            windows_build="26100",
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-button-complete",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-button-complete",
            created_at="2026-10-20T10:10:00-04:00",
            created_by="Test Technician",
            updated_at="2026-10-20T10:10:00-04:00",
            updated_by="Test Technician",
            revision=1,
        )

        comparison = build_comparison_workflow_state(
            baseline,
            current,
        )

        self.widget.set_result(
            ComparisonResult(
                baseline_record=baseline_record,
                baseline=baseline,
                current=current,
                comparison=comparison,
            )
        )

        self.widget.reviewed_by_editor.setText(
            "Test Technician"
        )

        self.widget.complete_review_button.click()

        self.assertTrue(
            self.widget.current_review.review_completed
        )
        self.assertEqual(
            self.widget.current_review.reviewed_by,
            "Test Technician",
        )
        self.assertIsNotNone(
            self.widget.current_review.reviewed_at
        )
        self.assertNotEqual(
            self.widget.current_review.reviewed_at,
            "",
        )

        review_fields = (
            self.widget.report_widget.section_field_values[
                "Technician Review"
            ]
        )

        self.assertEqual(
            review_fields["Review completed"].text(),
            "Yes",
        )
        self.assertEqual(
            review_fields["Reviewed by"].text(),
            "Test Technician",
        )


    def test_review_selector_uses_friendly_change_label(
        self,
    ):
        baseline = _scan(
            "scan-baseline-friendly-label",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-20T10:05:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="wuauserv",
                    state="Running",
                ),
            ),
        )

        current = _scan(
            "scan-current-friendly-label",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-22T18:30:00-04:00",
            windows_build="26100",
            services=(
                ServiceSnapshot(
                    service_name="wuauserv",
                    state="Stopped",
                ),
            ),
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-friendly-label",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-friendly-label",
            created_at="2026-10-20T10:10:00-04:00",
            created_by="Test Technician",
            updated_at="2026-10-20T10:10:00-04:00",
            updated_by="Test Technician",
            revision=1,
        )

        comparison = build_comparison_workflow_state(
            baseline,
            current,
        )

        self.widget.set_result(
            ComparisonResult(
                baseline_record=baseline_record,
                baseline=baseline,
                current=current,
                comparison=comparison,
            )
        )

        self.assertEqual(
            self.widget.review_change_selector.itemText(0),
            "Windows Service \N{EM DASH} wuauserv",
        )

        self.assertEqual(
            self.widget.review_change_selector.itemData(0),
            comparison.changes[0].reference,
        )


    def test_review_selector_uses_firewall_rule_evidence(
        self,
    ):
        baseline = _scan(
            "scan-baseline-firewall-friendly",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-20T10:05:00-04:00",
            windows_build="26100",
            firewall_rules=(),
        )

        current = _scan(
            "scan-current-firewall-friendly",
            windows_name="Windows 11 Pro",
            completed_at="2026-10-22T18:30:00-04:00",
            windows_build="26100",
            firewall_rules=(
                FirewallRuleSnapshot(
                    rule_name="generated-firewall-rule-id",
                    display_name="Cisco Packet Tracer",
                    direction="Outbound",
                    action="Allow",
                    enabled=True,
                    program=(
                        r"C:\Program Files\Cisco Packet Tracer 9.0.0"
                        r"\bin\PacketTracer.exe"
                    ),
                ),
            ),
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-firewall-friendly",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-firewall-friendly",
            created_at="2026-10-20T10:10:00-04:00",
            created_by="Test Technician",
            updated_at="2026-10-20T10:10:00-04:00",
            updated_by="Test Technician",
            revision=1,
        )

        comparison = build_comparison_workflow_state(
            baseline,
            current,
        )

        self.widget.set_result(
            ComparisonResult(
                baseline_record=baseline_record,
                baseline=baseline,
                current=current,
                comparison=comparison,
            )
        )

        self.assertEqual(
            self.widget.review_change_selector.itemText(0),
            (
                "Firewall Rule \N{EM DASH} "
                "Cisco Packet Tracer "
                "\N{EM DASH} Outbound / Allow"
            ),
        )


    def test_set_result_uses_restored_review_when_present(
        self,
    ):
        baseline = _scan(
            "scan-baseline-001",
            windows_name="Windows 10 Pro",
            completed_at="2026-10-01T10:05:00-04:00",
        )

        current = _scan(
            "scan-current-002",
            windows_name="Windows 10 Pro",
            completed_at="2026-10-05T18:30:00-04:00",
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-001",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-001",
            created_at="2026-10-01T10:10:00-04:00",
            created_by="Test Technician",
            updated_at="2026-10-01T10:10:00-04:00",
            updated_by="Test Technician",
            revision=1,
        )

        comparison = build_comparison_workflow_state(
            baseline,
            current,
        )

        restored_review = ComparisonReview(
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-001",
            current_scan_id="scan-current-002",
        )

        result = ComparisonResult(
            baseline_record=baseline_record,
            baseline=baseline,
            current=current,
            comparison=comparison,
            review=restored_review,
        )

        self.widget.set_result(
            result
        )

        self.assertIs(
            self.widget.current_review,
            restored_review,
        )



    def test_set_result_creates_fresh_review_when_none_restored(
        self,
    ):
        baseline = _scan(
            "scan-baseline-001",
            windows_name="Windows 10 Pro",
            completed_at="2026-10-01T10:05:00-04:00",
        )

        current = _scan(
            "scan-current-002",
            windows_name="Windows 10 Pro",
            completed_at="2026-10-05T18:30:00-04:00",
        )

        baseline_record = BaselineRecord(
            baseline_id="baseline-001",
            machine_id="machine-comparison-001",
            baseline_scan_id="scan-baseline-001",
            created_at="2026-10-01T10:10:00-04:00",
            created_by="Test Technician",
            updated_at="2026-10-01T10:10:00-04:00",
            updated_by="Test Technician",
            revision=1,
        )

        comparison = build_comparison_workflow_state(
            baseline,
            current,
        )

        result = ComparisonResult(
            baseline_record=baseline_record,
            baseline=baseline,
            current=current,
            comparison=comparison,
            review=None,
        )

        self.widget.set_result(
            result
        )

        self.assertIsNotNone(
            self.widget.current_review
        )
        self.assertEqual(
            self.widget.current_review.machine_id,
            "machine-comparison-001",
        )
        self.assertEqual(
            self.widget.current_review.baseline_scan_id,
            "scan-baseline-001",
        )
        self.assertEqual(
            self.widget.current_review.current_scan_id,
            "scan-current-002",
        )



if __name__ == "__main__":
    unittest.main()
