from PySide6.QtWidgets import (
    QFormLayout,
    QGroupBox,
    QLabel,
    QVBoxLayout,
    QWidget,
)

from blacklight.core.evidence_scan_workflow import (
    EvidenceScanResult,
)


class EvidenceWorkspaceWidget(QWidget):
    """Displays an evidence scan for technician review."""

    def __init__(
        self,
        parent=None,
    ):
        super().__init__(parent)

        layout = QVBoxLayout(self)

        self.report_context_group = QGroupBox(
            "Report Context"
        )
        report_context_layout = QFormLayout(
            self.report_context_group
        )

        self.organization_value = QLabel()
        self.device_label_value = QLabel()
        self.technician_value = QLabel()
        self.badge_value = QLabel()

        report_context_layout.addRow(
            "Company / Organization / User:",
            self.organization_value,
        )
        report_context_layout.addRow(
            "Device Label / Location:",
            self.device_label_value,
        )
        report_context_layout.addRow(
            "Technician Name:",
            self.technician_value,
        )
        report_context_layout.addRow(
            "Badge / Employee Number:",
            self.badge_value,
        )

        self.collected_evidence_group = QGroupBox(
            "Collected Evidence"
        )
        evidence_layout = QFormLayout(
            self.collected_evidence_group
        )

        self.hostname_value = QLabel()
        self.windows_value = QLabel()
        self.machine_id_value = QLabel()
        self.observed_account_value = QLabel()
        self.elevation_value = QLabel()
        self.collection_value = QLabel()
        self.collection_errors_value = QLabel()
        self.started_value = QLabel()
        self.completed_value = QLabel()

        evidence_layout.addRow(
            "Hostname:",
            self.hostname_value,
        )
        evidence_layout.addRow(
            "Operating System:",
            self.windows_value,
        )
        evidence_layout.addRow(
            "Machine ID:",
            self.machine_id_value,
        )
        evidence_layout.addRow(
            "Observed Account:",
            self.observed_account_value,
        )
        evidence_layout.addRow(
            "Elevation:",
            self.elevation_value,
        )
        evidence_layout.addRow(
            "Collection:",
            self.collection_value,
        )
        evidence_layout.addRow(
            "Collection Errors:",
            self.collection_errors_value,
        )
        evidence_layout.addRow(
            "Started:",
            self.started_value,
        )
        evidence_layout.addRow(
            "Completed:",
            self.completed_value,
        )

        layout.addWidget(
            self.report_context_group
        )
        layout.addWidget(
            self.collected_evidence_group
        )
        layout.addStretch()

    def set_result(
        self,
        result: EvidenceScanResult,
    ) -> None:
        context = result.report_context

        self.organization_value.setText(
            context.organization
        )
        self.device_label_value.setText(
            context.device_label
        )
        self.technician_value.setText(
            context.technician_name
        )

        if context.technician_badge_not_applicable:
            badge_text = "N/A"
        else:
            badge_text = context.technician_badge

        self.badge_value.setText(
            badge_text
        )

        metadata = result.scan.metadata

        self.hostname_value.setText(
            metadata.hostname
        )
        self.windows_value.setText(
            metadata.windows_name
        )
        self.machine_id_value.setText(
            metadata.machine_id
        )
        self.observed_account_value.setText(
            metadata.user_account
        )

        self.elevation_value.setText(
            "Elevated"
            if metadata.is_elevated
            else "Not Elevated"
        )

        self.collection_value.setText(
            "Complete"
            if metadata.scan_complete
            else "Incomplete"
        )

        self.collection_errors_value.setText(
            str(
                len(
                    result.scan.collection_errors
                )
            )
        )

        self.started_value.setText(
            metadata.started_at
        )
        self.completed_value.setText(
            metadata.completed_at
        )
