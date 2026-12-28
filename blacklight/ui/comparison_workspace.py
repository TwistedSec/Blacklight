from datetime import datetime

from PySide6.QtCore import QSignalBlocker

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from blacklight.core.comparison_result import (
    ComparisonResult,
)
from blacklight.core.review_workflow import (
    complete_validated_comparison_review,
    create_comparison_review,
    set_comparison_investigation_flag,
    set_comparison_review_note,
)
from blacklight.reporting.comparison_report import (
    build_comparison_report,
)
from blacklight.reporting.change_labels import (
    format_change_reference,
)
from blacklight.ui.report_document_widget import (
    ReportDocumentWidget,
)


def _format_windows_transition(
    baseline_metadata,
    current_metadata,
) -> str:
    # OS/build information provides observed comparison context only.
    # It must not imply that an operating-system change caused any
    # other configuration differences reported by Blacklight.
    baseline_name = baseline_metadata.windows_name
    current_name = current_metadata.windows_name
    baseline_build = baseline_metadata.windows_build
    current_build = current_metadata.windows_build

    if baseline_name == current_name:
        if baseline_build == current_build:
            return (
                f"{current_name} "
                f"\u2014 Build {current_build}"
            )

        return (
            f"{current_name} "
            f"\u2014 Build {baseline_build} "
            f"\u2192 {current_build}"
        )

    return (
        f"{baseline_name} "
        f"\u2014 Build {baseline_build} "
        f"\u2192 "
        f"{current_name} "
        f"\u2014 Build {current_build}"
    )


class ComparisonWorkspaceWidget(QWidget):
    """Displays comparison context and detailed report evidence."""

    def __init__(
        self,
        parent=None,
    ):
        super().__init__(parent)

        layout = QVBoxLayout(self)

        # Keep comparison-specific context visible without
        # duplicating the detailed identity evidence below.
        header_layout = QHBoxLayout()

        self.baseline_summary_value = QLabel()
        self.change_count_value = QLabel()
        self.investigation_count_value = QLabel()

        header_layout.addWidget(
            self.baseline_summary_value
        )
        header_layout.addSpacing(16)
        header_layout.addWidget(
            self.change_count_value
        )
        header_layout.addSpacing(16)
        header_layout.addWidget(
            self.investigation_count_value
        )
        header_layout.addStretch()

        self.windows_transition_value = QLabel()

        self.review_controls_group = QGroupBox(
            "Technician Review Controls"
        )
        review_controls_layout = QFormLayout(
            self.review_controls_group
        )

        self.review_change_selector = QComboBox()
        self.review_investigation_checkbox = QCheckBox(
            "Needs Investigation"
        )
        self.review_note_editor = QLineEdit()

        self.reviewed_by_editor = QLineEdit()
        self.complete_review_button = QPushButton(
            "Complete Review"
        )
        self.complete_review_button.setEnabled(
            False
        )

        self.reviewed_by_editor.textChanged.connect(
            self._update_complete_review_button_state
        )
        self.complete_review_button.clicked.connect(
            self._handle_complete_review_clicked
        )

        self.review_change_selector.currentIndexChanged.connect(
            self._load_selected_review_state
        )
        self.review_investigation_checkbox.toggled.connect(
            self._handle_investigation_checkbox_toggled
        )
        self.review_note_editor.editingFinished.connect(
            self._handle_review_note_finished
        )

        review_controls_layout.addRow(
            "Change:",
            self.review_change_selector,
        )
        review_controls_layout.addRow(
            self.review_investigation_checkbox
        )
        review_controls_layout.addRow(
            "Technician Note:",
            self.review_note_editor,
        )
        review_controls_layout.addRow(
            "Reviewed By:",
            self.reviewed_by_editor,
        )
        review_controls_layout.addRow(
            self.complete_review_button
        )

        self.report_widget = ReportDocumentWidget()

        self.current_review = None
        self.current_result = None

        layout.addLayout(
            header_layout
        )
        layout.addWidget(
            self.windows_transition_value
        )
        layout.addWidget(
            self.review_controls_group
        )
        layout.addWidget(
            self.report_widget,
            1,
        )

    def _handle_complete_review_clicked(
        self,
        checked: bool = False,
    ) -> None:
        del checked

        reviewed_by = (
            self.reviewed_by_editor.text().strip()
        )

        if not reviewed_by:
            return

        reviewed_at = (
            datetime.now()
            .astimezone()
            .isoformat(timespec="seconds")
        )

        self.complete_review(
            reviewed_by=reviewed_by,
            reviewed_at=reviewed_at,
        )


    def _update_complete_review_button_state(
        self,
        reviewed_by: str,
    ) -> None:
        self.complete_review_button.setEnabled(
            bool(reviewed_by.strip())
        )


    def _handle_review_note_finished(
        self,
    ) -> None:
        reference = (
            self.review_change_selector.currentData()
        )

        if reference is None:
            return

        note = self.review_note_editor.text().strip()

        self.set_review_note(
            reference,
            note or None,
        )


    def _handle_investigation_checkbox_toggled(
        self,
        checked: bool,
    ) -> None:
        reference = (
            self.review_change_selector.currentData()
        )

        if reference is None:
            return

        self.set_investigation_flag(
            reference,
            checked,
        )


    def _load_selected_review_state(
        self,
        index: int,
    ) -> None:
        checkbox_blocker = QSignalBlocker(
            self.review_investigation_checkbox
        )
        note_blocker = QSignalBlocker(
            self.review_note_editor
        )

        try:
            if (
                index < 0
                or self.current_review is None
            ):
                self.review_investigation_checkbox.setChecked(
                    False
                )
                self.review_note_editor.clear()
                return

            reference = (
                self.review_change_selector.itemData(
                    index
                )
            )

            if reference is None:
                self.review_investigation_checkbox.setChecked(
                    False
                )
                self.review_note_editor.clear()
                return

            annotation = (
                self.current_review.annotation_for(
                    reference
                )
            )

            if annotation is None:
                self.review_investigation_checkbox.setChecked(
                    False
                )
                self.review_note_editor.clear()
                return

            self.review_investigation_checkbox.setChecked(
                annotation.needs_investigation
            )
            self.review_note_editor.setText(
                annotation.note or ""
            )
        finally:
            del note_blocker
            del checkbox_blocker


    def complete_review(
        self,
        reviewed_by: str,
        reviewed_at: str,
    ) -> None:
        if (
            self.current_result is None
            or self.current_review is None
        ):
            raise RuntimeError(
                "A comparison must be loaded before "
                "the review can be completed."
            )

        result = self.current_result

        self.current_review = (
            complete_validated_comparison_review(
                self.current_review,
                result.baseline,
                result.current,
                reviewed_by=reviewed_by,
                reviewed_at=reviewed_at,
            )
        )

        document = build_comparison_report(
            result.baseline,
            result.current,
            review=self.current_review,
        )

        self.report_widget.set_document(
            document
        )


    def set_review_note(
        self,
        reference,
        note: str | None,
    ) -> None:
        if (
            self.current_result is None
            or self.current_review is None
        ):
            raise RuntimeError(
                "A comparison must be loaded before "
                "review state can be changed."
            )

        result = self.current_result

        self.current_review = (
            set_comparison_review_note(
                self.current_review,
                result.baseline,
                result.current,
                reference,
                note,
            )
        )

        self.investigation_count_value.setText(
            (
                "Needs Investigation: "
                f"{self.current_review.investigation_count}"
            )
        )

        document = build_comparison_report(
            result.baseline,
            result.current,
            review=self.current_review,
        )

        self.report_widget.set_document(
            document
        )


    def set_investigation_flag(
        self,
        reference,
        needs_investigation: bool,
    ) -> None:
        if (
            self.current_result is None
            or self.current_review is None
        ):
            raise RuntimeError(
                "A comparison must be loaded before "
                "review state can be changed."
            )

        result = self.current_result

        # The workflow validates that this reference belongs to a
        # current change before any technician judgment is recorded.
        self.current_review = (
            set_comparison_investigation_flag(
                self.current_review,
                result.baseline,
                result.current,
                reference,
                needs_investigation,
            )
        )

        self.investigation_count_value.setText(
            (
                "Needs Investigation: "
                f"{self.current_review.investigation_count}"
            )
        )

        document = build_comparison_report(
            result.baseline,
            result.current,
            review=self.current_review,
        )

        self.report_widget.set_document(
            document
        )


    def set_result(
        self,
        result: ComparisonResult,
    ) -> None:
        baseline_record = result.baseline_record
        baseline_metadata = result.baseline.metadata
        current_metadata = result.current.metadata
        comparison = result.comparison

        self.current_result = result

        # A saved comparison may already carry technician review
        # state that was validated against these exact observations.
        # Only create a fresh review when no restored review exists.
        if result.review is not None:
            self.current_review = result.review
        else:
            self.current_review = create_comparison_review(
                result.baseline,
                result.current,
            )

        self.baseline_summary_value.setText(
            (
                f"Baseline: "
                f"{baseline_record.baseline_id}"
                f"  Rev {baseline_record.revision}"
            )
        )

        self.change_count_value.setText(
            f"Changes: {comparison.change_count}"
        )

        self.investigation_count_value.setText(
            (
                "Needs Investigation: "
                f"{comparison.investigation_count}"
            )
        )

        self.windows_transition_value.setText(
            _format_windows_transition(
                baseline_metadata,
                current_metadata,
            )
        )

        self.review_change_selector.clear()

        try:
            review_changes = tuple(
                comparison.changes
            )
        except TypeError:
            # Some display-only callers use a comparison test double
            # without concrete change records. The detailed report can
            # still be shown; there is simply nothing to review here.
            review_changes = ()

        for change in review_changes:
            reference = change.reference

            self.review_change_selector.addItem(
                format_change_reference(
                    reference,
                    firewall_rules=(
                        result.current.firewall_rules
                        + result.baseline.firewall_rules
                    ),
                ),
                reference,
            )

        document = build_comparison_report(
            result.baseline,
            result.current,
            review=self.current_review,
        )

        self.report_widget.set_document(
            document
        )
