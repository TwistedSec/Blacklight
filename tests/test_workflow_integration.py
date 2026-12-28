import tempfile
import unittest
from pathlib import Path

from blacklight.core.baseline_lifecycle import (
    create_baseline_record,
    validate_baseline_scan,
)
from blacklight.core.change_reference import (
    RDP_CONFIGURATION_CATEGORY,
)
from blacklight.core.expected_change import (
    create_expected_change_set,
    evaluate_expected_changes,
    set_expected_change,
)
from blacklight.core.review_context import (
    comparison_change_references,
    validate_comparison_review,
)
from blacklight.core.review_workflow import (
    create_comparison_review,
    set_review_annotation,
)
from blacklight.models.rdp import (
    RdpConfigurationSnapshot,
)
from blacklight.models.review import (
    ChangeReference,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.storage.baseline_file import (
    load_baseline_record,
    save_baseline_record,
)
from blacklight.storage.expected_change_file import (
    load_expected_change_set,
    save_expected_change_set,
)
from blacklight.storage.review_file import (
    load_review,
    save_review,
)
from blacklight.storage.scan_file import (
    load_scan,
    save_scan,
)


def _metadata(
    scan_id,
):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id="machine-integration-001",
        hostname="INTEGRATION-PC",
        started_at=(
            "2026-10-02T23:00:00-04:00"
        ),
        completed_at=(
            "2026-10-02T23:00:10-04:00"
        ),
        blacklight_version="0.1.0",
        windows_name="Windows 11 Pro",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=(
            r"INTEGRATION-PC\Tech"
        ),
    )


def _rdp(
    *,
    deny_connections,
):
    return RdpConfigurationSnapshot(
        terminal_server_key_present=True,
        rdp_tcp_key_present=True,
        f_deny_ts_connections=(
            deny_connections
        ),
        user_authentication=1,
        port_number=3389,
        termservice_present=True,
        termservice_state="Stopped",
        termservice_start_mode="Manual",
    )


def _scan(
    scan_id,
    *,
    deny_connections,
):
    return ScanSnapshot(
        metadata=_metadata(scan_id),
        local_groups=None,
        rdp_configuration=_rdp(
            deny_connections=(
                deny_connections
            )
        ),
    )


def _rdp_reference():
    return ChangeReference(
        category=(
            RDP_CONFIGURATION_CATEGORY
        ),
        identity=("configuration",),
    )


class WorkflowIntegrationTests(
    unittest.TestCase
):
    def test_baseline_expected_change_and_review_round_trip(
        self,
    ):
        baseline = _scan(
            "scan-baseline-001",
            deny_connections=1,
        )

        current = _scan(
            "scan-current-001",
            deny_connections=0,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)

            baseline_scan_path = (
                root / "baseline-scan.json"
            )

            current_scan_path = (
                root / "current-scan.json"
            )

            baseline_record_path = (
                root / "baseline-record.json"
            )

            expected_path = (
                root / "expected-changes.json"
            )

            review_path = (
                root / "review.json"
            )

            # ---------------------------------
            # Persist both scan snapshots.
            # ---------------------------------

            save_scan(
                baseline,
                baseline_scan_path,
            )

            save_scan(
                current,
                current_scan_path,
            )

            loaded_baseline = load_scan(
                baseline_scan_path
            )

            loaded_current = load_scan(
                current_scan_path
            )

            self.assertEqual(
                loaded_baseline,
                baseline,
            )

            self.assertEqual(
                loaded_current,
                current,
            )

            # ---------------------------------
            # Designate the saved baseline.
            # ---------------------------------

            baseline_record = (
                create_baseline_record(
                    loaded_baseline,
                    baseline_id=(
                        "baseline-record-001"
                    ),
                    designated_by=(
                        r"INTEGRATION-PC\Tech"
                    ),
                    designated_at=(
                        "2026-10-02T23:01:00-04:00"
                    ),
                )
            )

            save_baseline_record(
                baseline_record,
                baseline_record_path,
            )

            loaded_record = (
                load_baseline_record(
                    baseline_record_path
                )
            )

            self.assertEqual(
                loaded_record,
                baseline_record,
            )

            validate_baseline_scan(
                loaded_record,
                loaded_baseline,
            )

            self.assertEqual(
                loaded_record.baseline_scan_id,
                loaded_baseline.metadata.scan_id,
            )

            # ---------------------------------
            # Record an expected RDP change.
            # ---------------------------------

            reference = _rdp_reference()

            expected = (
                create_expected_change_set(
                    loaded_baseline
                )
            )

            expected = set_expected_change(
                expected,
                reference,
                reason=(
                    "Approved RDP enablement "
                    "for integration testing."
                ),
                recorded_by=(
                    r"INTEGRATION-PC\Tech"
                ),
                recorded_at=(
                    "2026-10-02T23:02:00-04:00"
                ),
            )

            save_expected_change_set(
                expected,
                expected_path,
            )

            loaded_expected = (
                load_expected_change_set(
                    expected_path
                )
            )

            self.assertEqual(
                loaded_expected,
                expected,
            )

            self.assertEqual(
                loaded_expected.baseline_scan_id,
                loaded_record.baseline_scan_id,
            )

            # ---------------------------------
            # Compare baseline to current.
            # ---------------------------------

            references = (
                comparison_change_references(
                    loaded_baseline,
                    loaded_current,
                )
            )

            self.assertIsNotNone(
                references.rdp
            )

            self.assertIn(
                reference,
                references.rdp,
            )

            # ---------------------------------
            # Evaluate expected changes.
            # ---------------------------------

            evaluation = (
                evaluate_expected_changes(
                    loaded_expected,
                    loaded_baseline,
                    loaded_current,
                )
            )

            self.assertEqual(
                len(evaluation.matched),
                1,
            )

            self.assertEqual(
                evaluation.not_observed,
                (),
            )

            self.assertEqual(
                evaluation.evidence_unavailable,
                (),
            )

            self.assertEqual(
                evaluation.matched[0]
                .change_reference,
                reference,
            )

            # ---------------------------------
            # Create technician review.
            # ---------------------------------

            review = (
                create_comparison_review(
                    loaded_baseline,
                    loaded_current,
                )
            )

            review = set_review_annotation(
                review,
                reference,
                needs_investigation=False,
                note=(
                    "Expected RDP change "
                    "observed and verified."
                ),
            )

            validate_comparison_review(
                review,
                loaded_baseline,
                loaded_current,
            )

            save_review(
                review,
                review_path,
            )

            loaded_review = load_review(
                review_path
            )

            self.assertEqual(
                loaded_review,
                review,
            )

            validate_comparison_review(
                loaded_review,
                loaded_baseline,
                loaded_current,
            )

            # ---------------------------------
            # Verify all bindings survived.
            # ---------------------------------

            self.assertEqual(
                loaded_review.machine_id,
                loaded_record.machine_id,
            )

            self.assertEqual(
                loaded_review.baseline_scan_id,
                loaded_record.baseline_scan_id,
            )

            self.assertEqual(
                loaded_review.current_scan_id,
                loaded_current.metadata.scan_id,
            )

            annotation = (
                loaded_review.annotation_for(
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
                (
                    "Expected RDP change "
                    "observed and verified."
                ),
            )

            # ---------------------------------
            # Verify the files really existed.
            # ---------------------------------

            self.assertTrue(
                baseline_scan_path.exists()
            )

            self.assertTrue(
                current_scan_path.exists()
            )

            self.assertTrue(
                baseline_record_path.exists()
            )

            self.assertTrue(
                expected_path.exists()
            )

            self.assertTrue(
                review_path.exists()
            )


if __name__ == "__main__":
    unittest.main()
