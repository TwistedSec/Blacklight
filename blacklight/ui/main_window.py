from pathlib import Path

from PySide6.QtCore import (
    QThread,
    Qt,
)
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QProgressBar,
    QVBoxLayout,
    QWidget,
)

from blacklight.core.baseline_scan_workflow import (
    BaselineScanResult,
)
from blacklight.reporting.baseline_report import (
    build_baseline_report,
)
from blacklight.reporting.saved_scan_report import (
    build_saved_scan_report,
)
from blacklight.reporting.evidence_report import (
    build_evidence_report,
)
from blacklight.models.scan import (
    ScanSnapshot,
)
from blacklight.storage.scan_file import (
    LoadedScanArtifact,
)
from blacklight.core.evidence_workspace import (
    find_machine_workspace,
    sanitize_folder_component,
)
from blacklight.core.baseline_persistence import (
    build_baseline_destination,
    save_baseline_under_parent,
)
from blacklight.core.comparison_persistence import (
    save_comparison_under_parent,
)
from blacklight.core.baseline_scan_workflow import (
    run_baseline_scan,
)
from blacklight.core.comparison_scan_workflow import (
    run_comparison_scan_from_loaded_baseline,
)
from blacklight.core.comparison_date_order import (
    is_reversed_comparison_order,
)
from blacklight.core.comparison_setup import (
    load_comparison_baseline,
)
from blacklight.core.evidence_scan_workflow import (
    EvidenceScanResult,
    run_evidence_scan,
)
from blacklight.core.evidence_save_workflow import (
    save_evidence_under_parent,
)
from blacklight.core.evidence_workspace import (
    list_workspace_owners,
)
from blacklight.core.existing_scan_comparison_workflow import (
    compare_existing_scan_from_loaded_baseline,
)
from blacklight.storage.scan_file import (
    load_scan_artifact,
)
from blacklight.ui.background_worker import (
    BackgroundWorker,
)
from blacklight.reporting.pdf_export import (
    export_report_pdf,
)
from blacklight.ui.comparison_workspace import (
    ComparisonWorkspaceWidget,
)
from blacklight.ui.comparison_setup_workspace import (
    ComparisonSetupMode,
    ComparisonSetupWorkspaceWidget,
)
from blacklight.ui.evidence_workspace import (
    EvidenceWorkspaceWidget,
)
from blacklight.ui.saved_scan_workspace import (
    SavedScanWorkspaceWidget,
)
from blacklight.ui.report_context_dialog import (
    ReportContextDialog,
)


class BlacklightWindow(QMainWindow):
    def __init__(self):
        super().__init__()

        self.setWindowTitle("Blacklight")
        self.resize(1000, 650)

        self.current_workspace = None
        self.current_baseline_save = None
        self._current_workspace_is_unsaved = False
        self._current_workspace_discard_label = None
        self._current_workspace_is_unsaved_baseline = False
        self._current_workspace_is_unsaved_comparison = False
        self._background_thread = None
        self._background_worker = None
        self._background_error = None
        self._background_operation_name = "Scan"

        self._build_central_widget()

        self.statusBar().showMessage("Ready")

    def _build_central_widget(self) -> None:
        central = QWidget(self)

        layout = QVBoxLayout(central)

        self._build_workflow_actions(
            layout
        )

        self._build_workspace_section(
            layout
        )

        self.setCentralWidget(central)

    def _build_workflow_actions(
        self,
        outer_layout: QVBoxLayout,
    ) -> None:
        self.workflow_button_layout = QHBoxLayout()

        self.evidence_scan_button = QPushButton(
            "Evidence Scan"
        )
        self.evidence_scan_button.clicked.connect(
            self._run_evidence_scan
        )

        self.baseline_scan_button = QPushButton(
            "Baseline Scan"
        )
        self.baseline_scan_button.clicked.connect(
            self._run_baseline_scan
        )

        self.comparison_scan_button = QPushButton(
            "Scan Against Baseline"
        )
        self.comparison_scan_button.clicked.connect(
            self._run_comparison_scan
        )

        self.compare_scans_button = QPushButton(
            "Compare Saved Scans"
        )
        self.compare_scans_button.clicked.connect(
            self._compare_existing_scans
        )

        # Keep the visible actions in the same order as the normal
        # technician workflow from evidence collection through comparison.
        workflow_buttons = (
            self.evidence_scan_button,
            self.baseline_scan_button,
            self.comparison_scan_button,
            self.compare_scans_button,
        )

        for button in workflow_buttons:
            self.workflow_button_layout.addWidget(
                button,
                1,
            )

        outer_layout.addLayout(
            self.workflow_button_layout
        )

    def _can_replace_current_workspace(
        self,
    ) -> bool:
        if not self._current_workspace_is_unsaved:
            return True

        discard_label = (
            self._current_workspace_discard_label
            or "Workspace"
        )
        description = discard_label.lower()

        message_box = QMessageBox(self)
        message_box.setWindowTitle(
            f"Unsaved {discard_label}"
        )
        message_box.setText(
            (
                f"An unsaved {description} is currently "
                f"loaded. Replacing it will discard "
                f"the unsaved {description}."
            )
        )

        discard_button = message_box.addButton(
            f"Discard {discard_label}",
            QMessageBox.DestructiveRole,
        )
        message_box.addButton(
            "Cancel",
            QMessageBox.RejectRole,
        )

        message_box.exec()

        return (
            message_box.clickedButton()
            is discard_button
        )

    def _run_baseline_scan(self) -> None:
        if not self._can_replace_current_workspace():
            return

        dialog = ReportContextDialog(self)

        if dialog.exec() != QDialog.Accepted:
            return

        report_context = (
            dialog.report_context()
        )

        self._start_scan_operation(
            lambda progress_callback: run_baseline_scan(
                report_context,
                progress_callback=progress_callback,
            ),
            self._complete_baseline_scan,
        )

    def _run_evidence_scan(self) -> None:
        if not self._can_replace_current_workspace():
            return

        dialog = ReportContextDialog(self)

        if dialog.exec() != QDialog.Accepted:
            return

        report_context = (
            dialog.report_context()
        )

        self._start_scan_operation(
            lambda progress_callback: run_evidence_scan(
                report_context,
                progress_callback=progress_callback,
            ),
            self._complete_evidence_scan,
        )

    def _open_existing_scan(
        self,
    ) -> None:
        if not self._can_replace_current_workspace():
            return

        scan_path, _ = QFileDialog.getOpenFileName(
            self,
            "Open Existing Scan",
            "",
            "JSON Files (*.json)",
        )

        if not scan_path:
            return

        self._start_background_operation(
            lambda: load_scan_artifact(
                scan_path
            ),
            self._complete_open_scan,
            operation_name="Open scan",
        )

    def _compare_existing_scans(
        self,
    ) -> None:
        if not self._can_replace_current_workspace():
            return

        baseline_directory = (
            QFileDialog.getExistingDirectory(
                self,
                "Choose Saved Baseline",
            )
        )

        if not baseline_directory:
            return

        # Loading the first saved observation prepares the workflow.
        # A comparison does not exist until a distinct second
        # observation is explicitly selected.
        self._start_background_operation(
            lambda: load_comparison_baseline(
                baseline_directory
            ),
            self._complete_saved_comparison_setup,
            operation_name="Baseline load",
        )

    def _complete_saved_comparison_setup(
        self,
        loaded_baseline,
    ) -> None:
        self.current_baseline_save = None
        self._current_workspace_is_unsaved = False
        self._current_workspace_discard_label = None
        self._current_workspace_is_unsaved_baseline = False

        self._display_workspace(
            loaded_baseline,
            "Baseline Ready",
            workspace_widget_type=(
                lambda parent:
                ComparisonSetupWorkspaceWidget(
                    ComparisonSetupMode.SAVED_SCAN,
                    parent,
                )
            ),
            enable_pdf=False,
        )

        self.save_baseline_button.setEnabled(
            False
        )

        # A comparison does not exist merely because a baseline was
        # loaded. The technician must explicitly select a distinct
        # second observation before comparison results can exist.
        if hasattr(
            self,
            "current_workspace_widget",
        ):
            self.current_workspace_widget.action_button.clicked.connect(
                lambda checked=False: (
                    self._select_saved_comparison_scan(
                        loaded_baseline
                    )
                )
            )

    def _select_saved_comparison_scan(
        self,
        loaded_baseline,
    ) -> None:
        if self._background_thread is not None:
            return

        current_directory = (
            QFileDialog.getExistingDirectory(
                self,
                "Choose Follow-Up Scan or Saved Comparison",
            )
        )

        if not current_directory:
            return

        current_scan_path = (
            Path(current_directory) / "scan.json"
        )

        if not current_scan_path.is_file():
            QMessageBox.warning(
                self,
                "Scan file not found",
                (
                    "Blacklight could not find scan.json in:\n"
                    f"{current_directory}"
                ),
            )
            return

        current_scan_path = str(current_scan_path)

        self._start_background_operation(
            lambda: (
                compare_existing_scan_from_loaded_baseline(
                    loaded_baseline,
                    current_scan_path,
                )
            ),
            self._complete_saved_comparison,
            operation_name="Comparison",
        )

    def _complete_saved_comparison(
        self,
        result,
    ) -> None:
        if is_reversed_comparison_order(
            result.baseline.metadata.completed_at,
            result.current.metadata.completed_at,
        ):
            answer = QMessageBox.question(
                self,
                "Scan dates are reversed",
                (
                    "The selected baseline is newer than "
                    "the follow-up scan.\n\n"
                    "This reverses the interpretation of "
                    "Added and Removed changes.\n\n"
                    "Continue with the selected order?"
                ),
                (
                    QMessageBox.StandardButton.Yes
                    | QMessageBox.StandardButton.No
                ),
                QMessageBox.StandardButton.No,
            )

            if answer != QMessageBox.StandardButton.Yes:
                return

        self._complete_comparison(result)

    def _run_comparison_scan(
        self,
    ) -> None:
        if not self._can_replace_current_workspace():
            return

        baseline_directory = (
            QFileDialog.getExistingDirectory(
                self,
                "Choose Saved Baseline",
            )
        )

        if not baseline_directory:
            return

        # Loading a baseline prepares a comparison; it does not
        # create one. Technician context is requested only after
        # the technician explicitly chooses Start Scan.
        self._start_background_operation(
            lambda: load_comparison_baseline(
                baseline_directory
            ),
            self._complete_live_comparison_setup,
            operation_name="Baseline load",
        )

    def _complete_live_comparison_setup(
        self,
        loaded_baseline,
    ) -> None:
        self.current_baseline_save = None
        self._current_workspace_is_unsaved = False
        self._current_workspace_discard_label = None
        self._current_workspace_is_unsaved_baseline = False

        self._display_workspace(
            loaded_baseline,
            "Baseline Ready",
            workspace_widget_type=(
                lambda parent:
                ComparisonSetupWorkspaceWidget(
                    ComparisonSetupMode.LIVE_SCAN,
                    parent,
                )
            ),
            enable_pdf=False,
        )

        self.save_baseline_button.setEnabled(
            False
        )

        # A loaded baseline is preparation only. New evidence is
        # collected only after the technician explicitly starts it.
        #
        # _display_workspace() normally creates this widget. Keeping
        # the signal hookup conditional also allows the presentation
        # boundary to be replaced cleanly in tests.
        if hasattr(
            self,
            "current_workspace_widget",
        ):
            self.current_workspace_widget.action_button.clicked.connect(
                lambda checked=False: (
                    self._start_live_comparison_from_loaded_baseline(
                        loaded_baseline
                    )
                )
            )

    def _start_live_comparison_from_loaded_baseline(
        self,
        loaded_baseline,
    ) -> None:
        # Never start another operation while a worker is active.
        if self._background_thread is not None:
            return

        dialog = ReportContextDialog(self)

        if dialog.exec() != QDialog.Accepted:
            return

        report_context = (
            dialog.report_context()
        )

        self._start_scan_operation(
            lambda progress_callback: (
                run_comparison_scan_from_loaded_baseline(
                    loaded_baseline,
                    report_context,
                    progress_callback=progress_callback,
                )
            ),
            self._complete_comparison,
        )

    def _start_scan_operation(
        self,
        operation,
        on_success,
    ) -> None:
        self._background_error = None
        self._background_operation_name = "Scan"
        self._set_scan_busy(True)

        thread = QThread(self)

        worker = None

        def run_operation():
            return operation(
                worker.progress.emit
            )

        worker = BackgroundWorker(
            run_operation
        )

        self._background_thread = thread
        self._background_worker = worker

        worker.moveToThread(
            thread
        )

        thread.started.connect(
            worker.run
        )
        worker.succeeded.connect(
            on_success
        )
        worker.progress.connect(
            self._update_scan_progress
        )
        worker.failed.connect(
            self._handle_background_failure
        )
        worker.finished.connect(
            thread.quit
        )

        thread.finished.connect(
            self._finish_background_operation
        )

        thread.start()

    def _start_background_operation(
        self,
        operation,
        on_success,
        *,
        operation_name="Scan",
    ) -> None:
        self._background_error = None
        self._background_operation_name = (
            operation_name
        )
        self._set_scan_busy(True)

        thread = QThread(self)
        worker = BackgroundWorker(
            operation
        )

        self._background_thread = thread
        self._background_worker = worker

        worker.moveToThread(
            thread
        )

        thread.started.connect(
            worker.run
        )
        worker.succeeded.connect(
            on_success
        )
        worker.failed.connect(
            self._handle_background_failure
        )
        worker.finished.connect(
            thread.quit
        )

        thread.finished.connect(
            self._finish_background_operation
        )

        thread.start()

    def _handle_background_failure(
        self,
        error,
    ) -> None:
        self._background_error = error

        self.statusBar().showMessage(
            (
                f"{self._background_operation_name} "
                f"failed: {error}"
            )
        )

    def _finish_background_operation(
        self,
    ) -> None:
        worker = self._background_worker
        thread = self._background_thread

        self._background_worker = None
        self._background_thread = None

        if worker is not None:
            worker.deleteLater()

        if thread is not None:
            thread.deleteLater()

        error = self._background_error

        self._set_scan_busy(False)

        if error is not None:
            self.statusBar().showMessage(
                (
                f"{self._background_operation_name} "
                f"failed: {error}"
            )
            )

    def _select_workspace_owner(
        self,
        evidence_root: str | Path,
    ) -> str | None:
        root = Path(evidence_root)
        markers = (
            "machine-history.json",
            "baseline-record.json",
            "scan.json",
        )

        try:
            # Do not treat saved evidence or its workspace as
            # a new storage root. Preserve existing artifacts.
            nested = any(
                (directory / marker).exists()
                for directory in (root, *root.parents)
                for marker in markers
            )

            if not nested and root.is_dir():
                nested = any(
                    child.is_dir()
                    and (
                        (child / "machine-history.json").exists()
                        or (
                            child / "baseline" / "baseline-record.json"
                        ).exists()
                        or (child / "baseline" / "scan.json").exists()
                    )
                    for child in root.iterdir()
                )

            if nested:
                QMessageBox.warning(
                    self,
                    "Choose Evidence Storage Root",
                    (
                        "Select the storage root containing organization "
                        "folders, not an existing organization, machine, "
                        "baseline, or saved scan directory."
                    ),
                )
                return None

            owners = list(
                list_workspace_owners(evidence_root)
            )
        except OSError as exc:
            QMessageBox.warning(
                self,
                "Evidence Storage Unavailable",
                str(exc),
            )
            return None

        # Report context suggests ownership but does not
        # override the operator's explicit storage selection.
        context = getattr(
            getattr(self, "current_workspace", None),
            "report_context",
            None,
        )
        organization = getattr(context, "organization", None)
        selected_index = 0

        if isinstance(organization, str) and organization.strip():
            suggested_owner = sanitize_folder_component(
                organization.strip()
            )

            for index, owner in enumerate(owners):
                if owner.casefold() == suggested_owner.casefold():
                    selected_index = index
                    break
            else:
                owners.append(suggested_owner)
                selected_index = len(owners) - 1

        owner_name, accepted = QInputDialog.getItem(
            self,
            "Evidence Owner",
            "Business / Organization / User:",
            owners,
            selected_index,
            True,
        )

        if not accepted:
            return None

        owner_name = owner_name.strip()

        if not owner_name:
            return None

        return owner_name


    def _save_current_comparison(
        self,
    ) -> None:
        parent_directory = (
            QFileDialog.getExistingDirectory(
                self,
                "Choose Evidence Storage Root",
            )
        )

        if not parent_directory:
            return

        owner_name = self._select_workspace_owner(
            parent_directory
        )

        if owner_name is None:
            return

        comparison_result = (
            self.current_workspace
        )
        review = (
            self.current_workspace_widget
            .current_review
        )

        self._start_background_operation(
            lambda: save_comparison_under_parent(
                comparison_result,
                review,
                parent_directory,
                owner_name,
            ),
            self._complete_comparison_save,
            operation_name="Comparison save",
        )


    def _complete_comparison_save(
        self,
        saved_comparison,
    ) -> None:
        self._current_workspace_is_unsaved = False
        self._current_workspace_is_unsaved_comparison = False
        self.save_comparison_button.setEnabled(
            False
        )

        self.workspace_status_label.setText(
            "Comparison: Saved"
        )
        self.workspace_save_location_label.setText(
            "Saved to: "
            f"{saved_comparison.scan_path.parent}"
        )
        self.workspace_save_location_label.show()


    def _save_current_evidence(
        self,
    ) -> None:
        result = self.current_workspace

        if (
            not isinstance(result, EvidenceScanResult)
            or not self._current_workspace_is_unsaved
        ):
            return

        parent_directory = QFileDialog.getExistingDirectory(
            self,
            "Choose Evidence Storage Root",
        )
        if not parent_directory:
            return

        owner_name = self._select_workspace_owner(
            parent_directory
        )
        if owner_name is None:
            return

        device_label = getattr(
            result.report_context,
            "device_label",
            None,
        )

        # Persist the existing observation, never run a new scan.
        self._start_background_operation(
            lambda: save_evidence_under_parent(
                result.scan,
                parent_directory,
                owner_name,
                device_label=device_label,
            ),
            self._complete_evidence_save,
            operation_name="Evidence save",
        )

    def _complete_evidence_save(
        self,
        saved_path,
    ) -> None:
        self._current_workspace_is_unsaved = False
        self._current_workspace_discard_label = None
        self.save_evidence_button.setEnabled(False)

        self.workspace_status_label.setText(
            "Evidence Scan: Saved"
        )
        self.workspace_save_location_label.setText(
            f"Saved to: {Path(saved_path).parent}"
        )
        self.workspace_save_location_label.show()

    def _save_current_baseline(
        self,
    ) -> None:
        parent_directory = (
            QFileDialog.getExistingDirectory(
                self,
                "Choose Evidence Storage Root",
            )
        )

        if not parent_directory:
            return

        owner_name = self._select_workspace_owner(
            parent_directory
        )

        if owner_name is None:
            return

        baseline_result = self.current_workspace
        replace_existing = False
        confirm_label_change = False

        machine_id = getattr(
            getattr(baseline_result, "baseline", None),
            "machine_id",
            None,
        )

        if isinstance(machine_id, str) and machine_id:
            destination = build_baseline_destination(
                parent_directory,
                owner_name,
                machine_id,
            )

            # Preserve RC1 baseline detection. If no baseline
            # exists there, look for the machine's established
            # human-readable RC2 workspace.
            legacy_baseline_exists = (
                (destination / "scan.json").exists()
                or (destination / "baseline-record.json").exists()
            )

            if not legacy_baseline_exists:
                workspace = find_machine_workspace(
                    Path(parent_directory),
                    owner_name,
                    machine_id,
                )

                if workspace is not None:
                    destination = workspace / "baseline"

                    # Only an explicit technician label may
                    # request a workstation reassignment.
                    manual_label = getattr(
                        getattr(
                            baseline_result,
                            "report_context",
                            None,
                        ),
                        "device_label",
                        None,
                    )

                    if (
                        isinstance(manual_label, str)
                        and manual_label.strip()
                        and (workspace / "machine-history.json").is_file()
                        and workspace.name.casefold()
                        != sanitize_folder_component(
                            manual_label
                        ).casefold()
                    ):
                        answer = QMessageBox.question(
                            self,
                            "Confirm Workstation Label Change?",
                            (
                                f"This machine is currently labeled "
                                f"'{workspace.name}'.\n\n"
                                f"Change its workstation label to "
                                f"'{manual_label.strip()}'?\n\n"
                                "The existing machine evidence "
                                "will remain associated with "
                                "the same physical machine."
                            ),
                            (
                                QMessageBox.StandardButton.Yes
                                | QMessageBox.StandardButton.No
                            ),
                            QMessageBox.StandardButton.No,
                        )

                        if answer != QMessageBox.StandardButton.Yes:
                            return

                        confirm_label_change = True

            if (
                (destination / "scan.json").exists()
                or (destination / "baseline-record.json").exists()
            ):
                answer = QMessageBox.question(
                    self,
                    "Replace Existing Baseline?",
                    (
                        "A baseline already exists for this machine.\n\n"
                        "The existing baseline will be preserved "
                        "in a dated archive.\n\n"
                        "The replacement will become the active "
                        "reference for future comparisons.\n\n"
                        "Continue?"
                    ),
                    (
                        QMessageBox.StandardButton.Yes
                        | QMessageBox.StandardButton.No
                    ),
                    QMessageBox.StandardButton.No,
                )

                if answer != QMessageBox.StandardButton.Yes:
                    return

                replace_existing = True

        save_kwargs = {}
        if replace_existing:
            save_kwargs["replace_existing"] = True
        if confirm_label_change:
            save_kwargs["confirm_label_change"] = True

        self._start_background_operation(
            lambda: save_baseline_under_parent(
                baseline_result,
                parent_directory,
                owner_name,
                **save_kwargs,
            ),
            self._complete_baseline_save,
            operation_name="Baseline save",
        )

    def _complete_baseline_save(
        self,
        saved_baseline,
    ) -> None:
        self.current_baseline_save = (
            saved_baseline
        )
        self._current_workspace_is_unsaved = False
        self._current_workspace_is_unsaved_baseline = False
        self.save_baseline_button.setEnabled(
            False
        )

        self.workspace_status_label.setText(
            "Baseline Scan: Saved"
        )
        self.workspace_save_location_label.setText(
            "Saved to: "
            f"{saved_baseline.scan_path.parent}"
        )
        self.workspace_save_location_label.show()


    def _complete_baseline_scan(
        self,
        result,
    ) -> None:
        self.current_baseline_save = None
        self._current_workspace_is_unsaved = True
        self._current_workspace_discard_label = (
            "Baseline"
        )
        self._current_workspace_is_unsaved_baseline = True

        self._display_workspace(
            result,
            "Baseline Scan",
        )

        self.save_baseline_button.setEnabled(
            True
        )

    def _complete_open_scan(
        self,
        result,
    ) -> None:
        self.current_baseline_save = None
        self._current_workspace_is_unsaved = False
        self._current_workspace_discard_label = None
        self._current_workspace_is_unsaved_baseline = False

        self._display_workspace(
            result,
            "Saved Scan",
            workspace_widget_type=(
                SavedScanWorkspaceWidget
            ),
        )

        self.save_baseline_button.setEnabled(
            False
        )

    def _complete_evidence_scan(
        self,
        result,
    ) -> None:
        self.current_baseline_save = None
        self._current_workspace_is_unsaved = True
        self._current_workspace_discard_label = (
            "Evidence Scan"
        )
        self._current_workspace_is_unsaved_baseline = False

        self._display_workspace(
            result,
            "Evidence Scan",
        )

        self.save_baseline_button.setEnabled(
            False
        )

    def _complete_comparison(
        self,
        result,
    ) -> None:
        self.current_baseline_save = None
        self._current_workspace_is_unsaved = True
        self._current_workspace_discard_label = (
            "Comparison"
        )
        self._current_workspace_is_unsaved_baseline = False
        self._current_workspace_is_unsaved_comparison = True

        self._display_workspace(
            result,
            "Comparison",
            workspace_widget_type=(
                ComparisonWorkspaceWidget
            ),
        )

        self.save_baseline_button.setEnabled(
            False
        )
        self.save_comparison_button.setEnabled(
            True
        )

    def _display_workspace(
        self,
        result,
        workspace_label: str,
        *,
        workspace_widget_type=None,
        enable_pdf=True,
    ) -> None:
        if workspace_widget_type is None:
            workspace_widget_type = (
                EvidenceWorkspaceWidget
            )

        self.current_workspace = result

        self.workspace_status_label.setText(
            workspace_label
        )
        self.workspace_save_location_label.clear()
        self.workspace_save_location_label.hide()

        if hasattr(
            self,
            "current_workspace_widget",
        ):
            old_workspace_widget = (
                self.current_workspace_widget
            )
            self.workspace_content_layout.removeWidget(
                old_workspace_widget
            )
            old_workspace_widget.deleteLater()

        self.current_workspace_widget = (
            workspace_widget_type(
                self.workspace_content
            )
        )
        self.current_workspace_widget.set_result(
            self.current_workspace
        )
        self.workspace_content_layout.addWidget(
            self.current_workspace_widget
        )

        if isinstance(result, BaselineScanResult):
            pdf_label = "Full Baseline PDF"
        elif isinstance(result, EvidenceScanResult):
            pdf_label = "Full Evidence PDF"
        elif (
            isinstance(result, LoadedScanArtifact)
            and isinstance(
                self.current_workspace_widget,
                SavedScanWorkspaceWidget,
            )
        ):
            pdf_label = "Full Saved Scan PDF"
        elif isinstance(
            self.current_workspace_widget,
            ComparisonWorkspaceWidget,
        ):
            pdf_label = "Comparison PDF"
        else:
            pdf_label = "Generate PDF"

        self.generate_pdf_button.setText(
            pdf_label
        )
        self.generate_pdf_button.setEnabled(
            enable_pdf and self._supports_pdf_export()
        )
        self.save_evidence_button.setEnabled(
            isinstance(result, EvidenceScanResult)
            and self._current_workspace_is_unsaved
        )

    def _update_scan_progress(
        self,
        progress,
    ) -> None:
        self.scan_progress_bar.setRange(
            0,
            progress.total,
        )
        self.scan_progress_bar.setValue(
            progress.completed
        )

        self.statusBar().showMessage(
            f"Scanning: {progress.stage}"
        )

    def _supports_pdf_export(
        self,
    ) -> bool:
        workspace = getattr(
            self,
            "current_workspace_widget",
            None,
        )

        if isinstance(
            workspace,
            ComparisonWorkspaceWidget,
        ):
            return True

        result = getattr(
            self,
            "current_workspace",
            None,
        )

        return (
            isinstance(result, BaselineScanResult)
            or (
                isinstance(result, EvidenceScanResult)
                and isinstance(result.scan, ScanSnapshot)
            )
            or (
                isinstance(
                    workspace,
                    SavedScanWorkspaceWidget,
                )
                and isinstance(
                    result,
                    LoadedScanArtifact,
                )
            )
        )

    def _current_report_document(
        self,
    ):
        workspace = getattr(
            self,
            "current_workspace_widget",
            None,
        )

        if isinstance(
            workspace,
            ComparisonWorkspaceWidget,
        ):
            return workspace.report_widget.current_document

        result = getattr(
            self,
            "current_workspace",
            None,
        )

        if isinstance(result, BaselineScanResult):
            return build_baseline_report(result)

        if (
            isinstance(result, EvidenceScanResult)
            and isinstance(result.scan, ScanSnapshot)
        ):
            return build_evidence_report(result)

        if (
            isinstance(workspace, SavedScanWorkspaceWidget)
            and isinstance(result, LoadedScanArtifact)
        ):
            return build_saved_scan_report(result)

        return None

    def _generate_current_pdf(
        self,
    ) -> None:
        document = self._current_report_document()

        if document is None:
            return

        destination, _ = QFileDialog.getSaveFileName(
            self,
            "Generate PDF",
            "",
            "PDF Files (*.pdf)",
        )

        if not destination:
            return

        if not destination.lower().endswith(
            ".pdf"
        ):
            destination += ".pdf"

        def export_pdf():
            export_report_pdf(
                document,
                destination,
            )
            return destination

        self._start_background_operation(
            export_pdf,
            self._complete_pdf_export,
            operation_name="PDF export",
        )

    def _complete_pdf_export(
        self,
        destination,
    ) -> None:
        self.statusBar().showMessage(
            f"PDF exported: {destination}"
        )


    def _set_scan_busy(
        self,
        busy: bool,
    ) -> None:
        enabled = not busy

        # A comparison setup has its own workflow action.
        # Disable it during collection or background processing.
        widget = getattr(
            self, "current_workspace_widget", None
        )
        if isinstance(widget, ComparisonSetupWorkspaceWidget):
            widget.action_button.setEnabled(enabled)

        self.evidence_scan_button.setEnabled(
            enabled
        )
        self.baseline_scan_button.setEnabled(
            enabled
        )
        self.compare_scans_button.setEnabled(
            enabled
        )
        self.comparison_scan_button.setEnabled(
            enabled
        )
        self.open_scan_button.setEnabled(
            enabled
        )

        self.save_evidence_button.setEnabled(
            enabled
            and self._current_workspace_is_unsaved
            and isinstance(
                self.current_workspace,
                EvidenceScanResult,
            )
        )

        self.save_baseline_button.setEnabled(
            enabled
            and self._current_workspace_is_unsaved_baseline
        )

        self.save_comparison_button.setEnabled(
            enabled
            and self._current_workspace_is_unsaved_comparison
        )

        self.generate_pdf_button.setEnabled(
            enabled and self._supports_pdf_export()
        )

        if busy:
            self.scan_progress_bar.setRange(
                0,
                0,
            )

        self.scan_progress_bar.setVisible(
            busy
        )

        self.statusBar().showMessage(
            "Scanning..."
            if busy
            else "Ready"
        )

    def _build_workspace_section(
        self,
        outer_layout: QVBoxLayout,
    ) -> None:
        self.workspace_group = QGroupBox(
            "Current Workspace"
        )

        layout = QVBoxLayout(
            self.workspace_group
        )

        self.workspace_status_label = QLabel(
            "No scan loaded."
        )

        layout.addWidget(
            self.workspace_status_label
        )

        self.workspace_save_location_label = QLabel()
        self.workspace_save_location_label.hide()

        layout.addWidget(
            self.workspace_save_location_label
        )

        self.scan_progress_bar = QProgressBar()
        self.scan_progress_bar.setRange(
            0,
            0,
        )
        self.scan_progress_bar.hide()

        layout.addWidget(
            self.scan_progress_bar
        )

        self.workspace_content = QWidget()
        self.workspace_content_layout = QVBoxLayout(
            self.workspace_content
        )
        self.workspace_content_layout.setContentsMargins(
            0,
            0,
            0,
            0,
        )

        layout.addWidget(
            self.workspace_content,
            1,
        )

        button_layout = QHBoxLayout()

        self.open_scan_button = QPushButton(
            "Open Existing Scan"
        )
        self.open_scan_button.clicked.connect(
            self._open_existing_scan
        )

        self.save_evidence_button = QPushButton(
            "Save Evidence"
        )
        self.save_evidence_button.setEnabled(False)
        self.save_evidence_button.clicked.connect(
            self._save_current_evidence
        )

        self.save_baseline_button = QPushButton(
            "Save Baseline"
        )
        self.save_baseline_button.setEnabled(
            False
        )
        self.save_baseline_button.clicked.connect(
            lambda: self._save_current_baseline()
        )

        self.save_comparison_button = QPushButton(
            "Save Comparison"
        )
        self.save_comparison_button.setEnabled(
            False
        )
        self.save_comparison_button.clicked.connect(
            lambda: self._save_current_comparison()
        )

        self.generate_pdf_button = QPushButton(
            "Generate PDF"
        )
        self.generate_pdf_button.clicked.connect(
            self._generate_current_pdf
        )
        self.generate_pdf_button.setEnabled(
            False
        )

        button_layout.addWidget(
            self.open_scan_button
        )
        button_layout.addStretch()
        button_layout.addWidget(
            self.save_evidence_button
        )
        button_layout.addWidget(
            self.save_baseline_button
        )
        button_layout.addWidget(
            self.save_comparison_button
        )
        button_layout.addWidget(
            self.generate_pdf_button
        )

        layout.addLayout(
            button_layout
        )

        outer_layout.addWidget(
            self.workspace_group,
            1,
        )
