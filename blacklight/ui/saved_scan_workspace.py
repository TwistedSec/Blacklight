from PySide6.QtWidgets import (
    QFormLayout,
    QGroupBox,
    QLabel,
    QVBoxLayout,
    QWidget,
)

from blacklight.reporting.current_state_report import (
    build_current_state_report,
)
from blacklight.ui.report_document_widget import (
    ReportDocumentWidget,
)
from blacklight.storage.scan_file import (
    LoadedScanArtifact,
)


class SavedScanWorkspaceWidget(QWidget):
    """Displays a saved scan artifact for review."""

    def __init__(
        self,
        parent=None,
    ):
        super().__init__(parent)

        layout = QVBoxLayout(self)

        self.artifact_group = QGroupBox(
            "Saved Artifact"
        )
        artifact_layout = QFormLayout(
            self.artifact_group
        )

        self.path_value = QLabel()
        self.integrity_value = QLabel()
        self.stored_hash_value = QLabel()
        self.computed_hash_value = QLabel()

        self.path_value.setWordWrap(True)
        self.stored_hash_value.setWordWrap(True)
        self.computed_hash_value.setWordWrap(True)

        artifact_layout.addRow(
            "Path:",
            self.path_value,
        )
        artifact_layout.addRow(
            "Integrity:",
            self.integrity_value,
        )
        artifact_layout.addRow(
            "Stored SHA-256:",
            self.stored_hash_value,
        )
        artifact_layout.addRow(
            "Computed SHA-256:",
            self.computed_hash_value,
        )

        layout.addWidget(
            self.artifact_group
        )

        self.report_widget = (
            ReportDocumentWidget()
        )

        layout.addWidget(
            self.report_widget,
            1,
        )

    def set_result(
        self,
        result: LoadedScanArtifact,
    ) -> None:
        self.path_value.setText(
            str(result.path)
        )

        self.integrity_value.setText(
            result.integrity_status.value
        )

        self.stored_hash_value.setText(
            result.stored_sha256
            if result.stored_sha256 is not None
            else "Not present"
        )

        self.computed_hash_value.setText(
            result.computed_sha256
        )

        self.report_widget.set_document(
            build_current_state_report(
                result.scan
            )
        )
