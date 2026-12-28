from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from blacklight.core.baseline_lifecycle import (
    create_baseline_record,
    validate_baseline_scan,
)
from blacklight.core.change_reference import (
    FIREWALL_PROFILE_CATEGORY,
)
from blacklight.core.expected_change import (
    create_expected_change_set,
    evaluate_expected_changes,
    set_expected_change,
)
from blacklight.core.firewall_compare import (
    compare_firewall_profile_sets,
    get_firewall_profile_changes,
)
from blacklight.core.review_context import (
    comparison_change_references,
    validate_comparison_review,
)
from blacklight.core.review_workflow import (
    create_comparison_review,
    set_review_annotation,
)
from blacklight.models.firewall import (
    FirewallProfileSnapshot,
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


def _metadata(scan_id):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id="machine-firewall-workflow-001",
        hostname="FIREWALL-PC",
        started_at="2026-10-03T20:00:00-04:00",
        completed_at="2026-10-03T20:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11 Pro",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"FIREWALL-PC\Tech",
    )


def _profile(outbound):
    return FirewallProfileSnapshot(
        profile_name="Private",
        enabled=True,
        default_inbound_action="Block",
        default_outbound_action=outbound,
    )


def _scan(scan_id, outbound):
    return ScanSnapshot(
        metadata=_metadata(scan_id),
        firewall_profiles=(
            _profile(outbound),
        ),
        local_groups=None,
    )


class FirewallProfileWorkflowIntegrationTests(
    unittest.TestCase
):
    def test_expected_firewall_profile_change_round_trip(
        self,
    ):
        baseline = _scan(
            "scan-firewall-baseline-001",
            "Allow",
        )

        current = _scan(
            "scan-firewall-current-001",
            "Block",
        )

        reference = ChangeReference(
            category=FIREWALL_PROFILE_CATEGORY,
            identity=("private",),
        )

        with TemporaryDirectory() as temp_dir:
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

            save_scan(
                baseline,
                baseline_scan_path,
            )
            save_scan(
                current,
                current_scan_path,
            )

            baseline = load_scan(
                baseline_scan_path
            )
            current = load_scan(
                current_scan_path
            )

            record = create_baseline_record(
                baseline,
                baseline_id=(
                    "baseline-firewall-001"
                ),
                designated_by=(
                    r"FIREWALL-PC\Tech"
                ),
                designated_at=(
                    "2026-10-03T20:01:00-04:00"
                ),
            )

            save_baseline_record(
                record,
                baseline_record_path,
            )

            record = load_baseline_record(
                baseline_record_path
            )

            validate_baseline_scan(
                record,
                baseline,
            )

            expected = (
                create_expected_change_set(
                    baseline
                )
            )

            expected = set_expected_change(
                expected,
                reference,
                reason=(
                    "Approved Private firewall "
                    "outbound default change."
                ),
                recorded_by=(
                    r"FIREWALL-PC\Tech"
                ),
                recorded_at=(
                    "2026-10-03T20:02:00-04:00"
                ),
            )

            save_expected_change_set(
                expected,
                expected_path,
            )

            expected = (
                load_expected_change_set(
                    expected_path
                )
            )

            comparisons = (
                compare_firewall_profile_sets(
                    baseline.firewall_profiles,
                    current.firewall_profiles,
                )
            )

            changes = (
                get_firewall_profile_changes(
                    comparisons
                )
            )

            self.assertEqual(
                len(changes),
                1,
            )

            change = changes[0]

            self.assertEqual(
                change.profile_name,
                "Private",
            )

            self.assertEqual(
                change.changed_fields,
                (
                    "default_outbound_action",
                ),
            )

            self.assertEqual(
                change.baseline
                .default_outbound_action,
                "Allow",
            )

            self.assertEqual(
                change.current
                .default_outbound_action,
                "Block",
            )

            references = (
                comparison_change_references(
                    baseline,
                    current,
                )
            )

            self.assertEqual(
                references.firewall_profiles,
                (reference,),
            )

            evaluation = (
                evaluate_expected_changes(
                    expected,
                    baseline,
                    current,
                )
            )

            self.assertEqual(
                len(evaluation.matched),
                1,
            )

            self.assertEqual(
                evaluation
                .matched[0]
                .change_reference,
                reference,
            )

            self.assertEqual(
                evaluation.not_observed,
                (),
            )

            self.assertEqual(
                evaluation.evidence_unavailable,
                (),
            )

            review = create_comparison_review(
                baseline,
                current,
            )

            review = set_review_annotation(
                review,
                reference,
                needs_investigation=False,
                note=(
                    "Expected Private outbound "
                    "default change observed."
                ),
            )

            validate_comparison_review(
                review,
                baseline,
                current,
            )

            save_review(
                review,
                review_path,
            )

            review = load_review(
                review_path
            )

            validate_comparison_review(
                review,
                baseline,
                current,
            )

            annotation = review.annotation_for(
                reference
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
                    "Expected Private outbound "
                    "default change observed."
                ),
            )

            self.assertEqual(
                record.machine_id,
                baseline.metadata.machine_id,
            )

            self.assertEqual(
                record.baseline_scan_id,
                baseline.metadata.scan_id,
            )

            self.assertEqual(
                review.current_scan_id,
                current.metadata.scan_id,
            )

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
