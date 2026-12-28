import unittest

from blacklight.core.review_context import (
    comparison_change_references,
)
from blacklight.core.review_workflow import (
    complete_validated_comparison_review,
    create_comparison_review,
    set_comparison_investigation_flag,
    set_comparison_review_note,
)
from blacklight.models.local_group import (
    LocalGroupMemberSnapshot,
    LocalGroupSnapshot,
)
from blacklight.models.review import (
    ChangeReference,
    ComparisonReview,
    ReviewAnnotation,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)


def _metadata(scan_id):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id="machine-safe-review-001",
        hostname="SAFE-REVIEW-PC",
        started_at=(
            "2026-10-02T21:00:00-04:00"
        ),
        completed_at=(
            "2026-10-02T21:00:10-04:00"
        ),
        blacklight_version="0.1.0",
        windows_name="Windows 11 Pro",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"SAFE-REVIEW-PC\Tech",
    )


def _member():
    return LocalGroupMemberSnapshot(
        member_name=r"SAFE-REVIEW-PC\Alex",
        member_sid="S-1-5-21-1-2-3-1001",
        object_class="User",
        principal_source="Local",
    )


def _group(
    *,
    members=(),
    available=True,
    error=None,
):
    return LocalGroupSnapshot(
        group_name="Administrators",
        group_sid="S-1-5-32-544",
        description=None,
        members_available=available,
        members=tuple(members),
        member_error=error,
    )


def _scan(
    scan_id,
    groups,
):
    return ScanSnapshot(
        metadata=_metadata(scan_id),
        local_groups=groups,
    )


def _comparison():
    baseline = _scan(
        "baseline-001",
        (_group(),),
    )

    current = _scan(
        "current-001",
        (
            _group(
                members=(_member(),)
            ),
        ),
    )

    return baseline, current


def _review(
    baseline,
    current,
):
    return create_comparison_review(
        baseline,
        current,
    )


def _reference(
    baseline,
    current,
):
    references = (
        comparison_change_references(
            baseline,
            current,
        )
    )

    return references.privileged_access[0]


class ComparisonReviewWorkflowTests(
    unittest.TestCase
):
    def test_comparison_returns_real_change_reference(
        self,
    ):
        baseline, current = _comparison()

        references = (
            comparison_change_references(
                baseline,
                current,
            )
        )

        self.assertIsNotNone(
            references.privileged_access
        )

        self.assertEqual(
            len(
                references.privileged_access
            ),
            1,
        )

        self.assertEqual(
            references
            .privileged_access[0]
            .category,
            (
                "privileged_access."
                "membership"
            ),
        )

    def test_unavailable_evidence_returns_none(
        self,
    ):
        baseline = _scan(
            "baseline-001",
            None,
        )

        current = _scan(
            "current-001",
            (),
        )

        references = (
            comparison_change_references(
                baseline,
                current,
            )
        )

        self.assertIsNone(
            references.privileged_access
        )
        self.assertIsNone(
            references.rdp
        )

    def test_safe_flag_accepts_real_change(
        self,
    ):
        baseline, current = _comparison()

        review = _review(
            baseline,
            current,
        )

        reference = _reference(
            baseline,
            current,
        )

        review = (
            set_comparison_investigation_flag(
                review,
                baseline,
                current,
                reference,
                True,
            )
        )

        self.assertEqual(
            review.investigation_count,
            1,
        )

    def test_safe_flag_rejects_stale_reference(
        self,
    ):
        baseline, current = _comparison()

        review = _review(
            baseline,
            current,
        )

        stale = ChangeReference(
            category=(
                "privileged_access.membership"
            ),
            identity=(
                "S-1-5-32-544",
                "S-1-5-21-1-2-3-9999",
            ),
        )

        with self.assertRaises(ValueError):
            set_comparison_investigation_flag(
                review,
                baseline,
                current,
                stale,
                True,
            )

    def test_safe_note_accepts_real_change(
        self,
    ):
        baseline, current = _comparison()

        review = _review(
            baseline,
            current,
        )

        reference = _reference(
            baseline,
            current,
        )

        review = set_comparison_review_note(
            review,
            baseline,
            current,
            reference,
            "Confirm account purpose.",
        )

        annotation = review.annotation_for(
            reference
        )

        self.assertEqual(
            annotation.note,
            "Confirm account purpose.",
        )

    def test_safe_note_rejects_stale_reference(
        self,
    ):
        baseline, current = _comparison()

        review = _review(
            baseline,
            current,
        )

        stale = ChangeReference(
            category=(
                "privileged_access.group"
            ),
            identity=(
                "S-1-5-32-580",
            ),
        )

        with self.assertRaises(ValueError):
            set_comparison_review_note(
                review,
                baseline,
                current,
                stale,
                "Stale.",
            )

    def test_safe_flag_reopens_completed_review(
        self,
    ):
        baseline, current = _comparison()

        review = _review(
            baseline,
            current,
        )

        reference = _reference(
            baseline,
            current,
        )

        review = (
            complete_validated_comparison_review(
                review,
                baseline,
                current,
                reviewed_by=(
                    r"SAFE-REVIEW-PC\Tech"
                ),
                reviewed_at=(
                    "2026-10-02T21:30:00-04:00"
                ),
            )
        )

        review = (
            set_comparison_investigation_flag(
                review,
                baseline,
                current,
                reference,
                True,
            )
        )

        self.assertFalse(
            review.review_completed
        )
        self.assertIsNone(
            review.reviewed_by
        )

    def test_safe_completion_accepts_valid_annotation(
        self,
    ):
        baseline, current = _comparison()

        review = _review(
            baseline,
            current,
        )

        reference = _reference(
            baseline,
            current,
        )

        review = (
            set_comparison_investigation_flag(
                review,
                baseline,
                current,
                reference,
                True,
            )
        )

        review = (
            complete_validated_comparison_review(
                review,
                baseline,
                current,
                reviewed_by=(
                    r"SAFE-REVIEW-PC\Tech"
                ),
                reviewed_at=(
                    "2026-10-02T21:30:00-04:00"
                ),
            )
        )

        self.assertTrue(
            review.review_completed
        )

    def test_safe_completion_rejects_stale_annotation(
        self,
    ):
        baseline, current = _comparison()

        stale = ChangeReference(
            category=(
                "privileged_access.membership"
            ),
            identity=(
                "S-1-5-32-544",
                "S-1-5-21-1-2-3-9999",
            ),
        )

        review = ComparisonReview(
            machine_id=(
                baseline.metadata.machine_id
            ),
            baseline_scan_id=(
                baseline.metadata.scan_id
            ),
            current_scan_id=(
                current.metadata.scan_id
            ),
            annotations=(
                ReviewAnnotation(
                    change_reference=stale,
                    needs_investigation=True,
                ),
            ),
        )

        with self.assertRaises(ValueError):
            complete_validated_comparison_review(
                review,
                baseline,
                current,
                reviewed_by=(
                    r"SAFE-REVIEW-PC\Tech"
                ),
                reviewed_at=(
                    "2026-10-02T21:30:00-04:00"
                ),
            )

    def test_unavailable_evidence_cannot_be_flagged(
        self,
    ):
        baseline = _scan(
            "baseline-001",
            None,
        )

        current = _scan(
            "current-001",
            (),
        )

        review = _review(
            baseline,
            current,
        )

        reference = ChangeReference(
            category=(
                "privileged_access.group"
            ),
            identity=(
                "S-1-5-32-544",
            ),
        )

        with self.assertRaises(ValueError):
            set_comparison_investigation_flag(
                review,
                baseline,
                current,
                reference,
                True,
            )


if __name__ == "__main__":
    unittest.main()
