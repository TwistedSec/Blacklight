from enum import Enum

from PySide6.QtWidgets import (
    QFormLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from blacklight.core.comparison_setup import (
    LoadedComparisonBaseline,
)


class ComparisonSetupMode(Enum):
    LIVE_SCAN = "live_scan"
    SAVED_SCAN = "saved_scan"


class ComparisonSetupWorkspaceWidget(QWidget):
    """Displays a validated baseline while awaiting comparison input."""

    def __init__(
        self,
        mode: ComparisonSetupMode,
        parent=None,
    ):
        super().__init__(parent)

        self.mode = mode
        self.loaded_baseline = None

        layout = QVBoxLayout(self)

        self.title_value = QLabel("Baseline Ready")

        baseline_layout = QFormLayout()

        self.machine_value = QLabel()
        self.baseline_id_value = QLabel()
        self.revision_value = QLabel()
        self.scan_id_value = QLabel()
        self.windows_value = QLabel()
        self.completed_value = QLabel()

        baseline_layout.addRow(
            "Machine:",
            self.machine_value,
        )
        baseline_layout.addRow(
            "Baseline ID:",
            self.baseline_id_value,
        )
        baseline_layout.addRow(
            "Revision:",
            self.revision_value,
        )
        baseline_layout.addRow(
            "Baseline Scan:",
            self.scan_id_value,
        )
        baseline_layout.addRow(
            "Windows:",
            self.windows_value,
        )
        baseline_layout.addRow(
            "Completed:",
            self.completed_value,
        )

        self.instruction_value = QLabel()
        self.instruction_value.setWordWrap(True)

        self.action_button = QPushButton()

        if mode is ComparisonSetupMode.LIVE_SCAN:
            self.instruction_value.setText(
                (
                    "Baseline ready. Start a new scan "
                    "to compare against this baseline."
                )
            )
            self.action_button.setText(
                "Start Scan"
            )
        elif mode is ComparisonSetupMode.SAVED_SCAN:
            self.instruction_value.setText(
                (
                    "Baseline ready. Select a saved scan "
                    "to compare against this baseline."
                )
            )
            self.action_button.setText(
                "Select Comparison Scan"
            )
        else:
            raise ValueError(
                "Unsupported comparison setup mode."
            )

        layout.addWidget(
            self.title_value
        )
        layout.addLayout(
            baseline_layout
        )
        layout.addWidget(
            self.instruction_value
        )
        layout.addWidget(
            self.action_button
        )
        layout.addStretch()

    def set_result(
        self,
        loaded_baseline: LoadedComparisonBaseline,
    ) -> None:
        self.set_baseline(
            loaded_baseline
        )

    def set_baseline(
        self,
        loaded_baseline: LoadedComparisonBaseline,
    ) -> None:
        # Keep the exact validated baseline represented by this
        # workspace so the next workflow step cannot silently switch
        # to a different artifact before comparison begins.
        self.loaded_baseline = loaded_baseline

        record = loaded_baseline.baseline_record
        metadata = loaded_baseline.baseline.metadata

        self.machine_value.setText(
            metadata.hostname
        )
        self.baseline_id_value.setText(
            record.baseline_id
        )
        self.revision_value.setText(
            str(record.revision)
        )
        self.scan_id_value.setText(
            metadata.scan_id
        )
        self.windows_value.setText(
            (
                f"{metadata.windows_name} "
                f"\u2014 Build "
                f"{metadata.windows_build}"
            )
        )
        self.completed_value.setText(
            metadata.completed_at
        )
