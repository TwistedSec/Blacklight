import unittest

from blacklight.core.review_workflow import (
    complete_comparison_review,
    create_comparison_review,
    remove_review_annotation,
    reopen_comparison_review,
    set_investigation_flag,
    set_review_annotation,
    set_review_note,
)
from blacklight.models.review import (
    ChangeReference,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)


def _metadata(
    scan_id,
    *,
    machine_id="machine-workflow-001",
):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id=machine_id,
        hostname="WORKFLOW-PC",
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
        user_account=r"WORKFLOW-PC\Tech",
    )


def _scan(
    scan_id,
    *,
    machine_id="machine-workflow-001",
):
    return ScanSnapshot(
        metadata=_metadata(
            scan_id,
            machine_id=machine_id,
        ),
        local_groups=(),
    )


def _reference(
    *,
    member_sid="S-1-5-21-1-2-3-1001",
):
    return ChangeReference(
        category=(
            "privileged_access.membership"
        ),
        identity=(
            "S-1-5-32-544",
            member_sid,
        ),
    )


def _review():
    return create_comparison_review(
        _scan("baseline-001"),
        _scan("current-001"),
    )


def _completed_review():
    return complete_comparison_review(
        _review(),
        reviewed_by=r"WORKFLOW-PC\Tech",
        reviewed_at=(
            "2026-10-02T21:30:00-04:00"
        ),
    )


class ReviewWorkflowTests(unittest.TestCase):
    def test_create_review_uses_scan_context(
        self,
    ):
        review = _review()

        self.assertEqual(
            review.machine_id,
            "machine-workflow-001",
        )
        self.assertEqual(
            review.baseline_scan_id,
            "baseline-001",
        )
        self.assertEqual(
            review.current_scan_id,
            "current-001",
        )
        self.assertFalse(
            review.review_completed
        )

    def test_create_review_rejects_different_machine(
        self,
    ):
        baseline = _scan(
            "baseline-001",
            machine_id="machine-one",
        )

        current = _scan(
            "current-001",
            machine_id="machine-two",
        )

        with self.assertRaises(ValueError):
            create_comparison_review(
                baseline,
                current,
            )

    def test_flag_adds_annotation(self):
        reference = _reference()

        review = set_investigation_flag(
            _review(),
            reference,
            True,
        )

        annotation = review.annotation_for(
            reference
        )

        self.assertIsNotNone(annotation)
        self.assertTrue(
            annotation.needs_investigation
        )
        self.assertEqual(
            review.investigation_count,
            1,
        )

    def test_setting_note_creates_unflagged_annotation(
        self,
    ):
        reference = _reference()

        review = set_review_note(
            _review(),
            reference,
            "Reviewed with customer.",
        )

        annotation = review.annotation_for(
            reference
        )

        self.assertFalse(
            annotation.needs_investigation
        )
        self.assertEqual(
            annotation.note,
            "Reviewed with customer.",
        )

    def test_flag_change_preserves_note(self):
        reference = _reference()

        review = set_review_note(
            _review(),
            reference,
            "Verify account purpose.",
        )

        review = set_investigation_flag(
            review,
            reference,
            True,
        )

        annotation = review.annotation_for(
            reference
        )

        self.assertTrue(
            annotation.needs_investigation
        )
        self.assertEqual(
            annotation.note,
            "Verify account purpose.",
        )

    def test_clearing_flag_preserves_note(
        self,
    ):
        reference = _reference()

        review = set_review_annotation(
            _review(),
            reference,
            needs_investigation=True,
            note="Keep note.",
        )

        review = set_investigation_flag(
            review,
            reference,
            False,
        )

        annotation = review.annotation_for(
            reference
        )

        self.assertFalse(
            annotation.needs_investigation
        )
        self.assertEqual(
            annotation.note,
            "Keep note.",
        )

    def test_clearing_last_note_removes_empty_annotation(
        self,
    ):
        reference = _reference()

        review = set_review_note(
            _review(),
            reference,
            "Temporary note.",
        )

        review = set_review_note(
            review,
            reference,
            None,
        )

        self.assertIsNone(
            review.annotation_for(
                reference
            )
        )
        self.assertEqual(
            review.annotations,
            (),
        )

    def test_remove_annotation(self):
        reference = _reference()

        review = set_investigation_flag(
            _review(),
            reference,
            True,
        )

        review = remove_review_annotation(
            review,
            reference,
        )

        self.assertEqual(
            review.annotations,
            (),
        )

    def test_remove_missing_annotation_is_no_op(
        self,
    ):
        review = _review()

        result = remove_review_annotation(
            review,
            _reference(),
        )

        self.assertIs(
            result,
            review,
        )

    def test_update_replaces_instead_of_duplicates(
        self,
    ):
        reference = _reference()

        review = set_review_note(
            _review(),
            reference,
            "First note.",
        )

        review = set_review_note(
            review,
            reference,
            "Second note.",
        )

        self.assertEqual(
            len(review.annotations),
            1,
        )

        self.assertEqual(
            review.annotations[0].note,
            "Second note.",
        )

    def test_annotation_order_remains_stable(
        self,
    ):
        first = _reference(
            member_sid=(
                "S-1-5-21-1-2-3-1001"
            )
        )

        second = _reference(
            member_sid=(
                "S-1-5-21-1-2-3-1002"
            )
        )

        review = set_review_note(
            _review(),
            first,
            "First",
        )

        review = set_review_note(
            review,
            second,
            "Second",
        )

        review = set_review_note(
            review,
            first,
            "Updated first",
        )

        self.assertEqual(
            tuple(
                annotation.change_reference
                for annotation
                in review.annotations
            ),
            (
                first,
                second,
            ),
        )

    def test_complete_review_records_attribution(
        self,
    ):
        review = _completed_review()

        self.assertTrue(
            review.review_completed
        )
        self.assertEqual(
            review.reviewed_by,
            r"WORKFLOW-PC\Tech",
        )
        self.assertEqual(
            review.reviewed_at,
            "2026-10-02T21:30:00-04:00",
        )

    def test_annotation_change_reopens_completed_review(
        self,
    ):
        reference = _reference()

        review = set_investigation_flag(
            _completed_review(),
            reference,
            True,
        )

        self.assertFalse(
            review.review_completed
        )
        self.assertIsNone(
            review.reviewed_by
        )
        self.assertIsNone(
            review.reviewed_at
        )

    def test_identical_annotation_update_keeps_completion(
        self,
    ):
        reference = _reference()

        review = set_review_annotation(
            _review(),
            reference,
            needs_investigation=True,
            note="Verify.",
        )

        review = complete_comparison_review(
            review,
            reviewed_by=(
                r"WORKFLOW-PC\Tech"
            ),
            reviewed_at=(
                "2026-10-02T21:30:00-04:00"
            ),
        )

        result = set_review_annotation(
            review,
            reference,
            needs_investigation=True,
            note="Verify.",
        )

        self.assertIs(
            result,
            review,
        )
        self.assertTrue(
            result.review_completed
        )

    def test_reopen_clears_completion_attribution(
        self,
    ):
        review = reopen_comparison_review(
            _completed_review()
        )

        self.assertFalse(
            review.review_completed
        )
        self.assertIsNone(
            review.reviewed_by
        )
        self.assertIsNone(
            review.reviewed_at
        )

    def test_reopen_incomplete_review_is_no_op(
        self,
    ):
        review = _review()

        result = reopen_comparison_review(
            review
        )

        self.assertIs(
            result,
            review,
        )


if __name__ == "__main__":
    unittest.main()
