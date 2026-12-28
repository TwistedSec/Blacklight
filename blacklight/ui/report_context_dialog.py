from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QVBoxLayout,
)

from blacklight.models.report_context import ReportContext


class ReportContextDialog(QDialog):
    """Collects human-supplied context for review and reporting."""

    def __init__(self, parent=None):
        super().__init__(parent)

        self.setWindowTitle(
            "Scan Information"
        )

        self.organization_edit = QLineEdit()
        self.device_label_edit = QLineEdit()
        self.technician_name_edit = QLineEdit()
        self.technician_badge_edit = QLineEdit()

        self.badge_not_applicable_checkbox = QCheckBox(
            "N/A"
        )

        self.badge_not_applicable_checkbox.toggled.connect(
            self._set_badge_not_applicable
        )

        form_layout = QFormLayout()
        form_layout.addRow(
            "Company / Organization / User:",
            self.organization_edit,
        )
        form_layout.addRow(
            "Device Label / Location:",
            self.device_label_edit,
        )
        form_layout.addRow(
            "Technician Name:",
            self.technician_name_edit,
        )
        badge_layout = QHBoxLayout()
        badge_layout.setContentsMargins(
            0,
            0,
            0,
            0,
        )
        badge_layout.addWidget(
            self.technician_badge_edit
        )
        badge_layout.addWidget(
            self.badge_not_applicable_checkbox
        )

        form_layout.addRow(
            "Badge / Employee Number:",
            badge_layout,
        )

        self.validation_label = QLabel()
        self.validation_label.setWordWrap(True)

        self.button_box = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok
            | QDialogButtonBox.StandardButton.Cancel
        )
        self.button_box.accepted.connect(
            self.accept
        )
        self.button_box.rejected.connect(
            self.reject
        )

        layout = QVBoxLayout(self)
        layout.addLayout(form_layout)
        layout.addWidget(
            self.validation_label
        )
        layout.addWidget(
            self.button_box
        )

    def accept(self) -> None:
        try:
            self.report_context()
        except ValueError as error:
            self.validation_label.setText(
                str(error)
            )
            return

        self.validation_label.clear()
        super().accept()

    def _set_badge_not_applicable(
        self,
        checked: bool,
    ) -> None:
        if checked:
            self.technician_badge_edit.clear()

        self.technician_badge_edit.setEnabled(
            not checked
        )

    def report_context(self) -> ReportContext:
        return ReportContext(
            organization=self.organization_edit.text(),
            device_label=self.device_label_edit.text(),
            technician_name=self.technician_name_edit.text(),
            technician_badge=(
                self.technician_badge_edit.text()
            ),
            technician_badge_not_applicable=(
                self.badge_not_applicable_checkbox.isChecked()
            ),
        )
