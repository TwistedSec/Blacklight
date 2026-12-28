import unittest

from blacklight.models.review import (
    ChangeReference,
    ComparisonReview,
    ReviewAnnotation,
)


def _reference():
    return ChangeReference(
        category=(
            "privileged_access.membership"
        ),
        identity=(
            "S-1-5-32-544",
            "S-1-5-21-1-2-3-1001",
        ),
    )


class ReviewModelTests(unittest.TestCase):
    def test_valid_change_reference(self):
        reference = _reference()

        self.assertEqual(
            reference.category,
            "privileged_access.membership",
        )
        self.assertEqual(
            len(reference.identity),
            2,
        )

    def test_empty_category_is_rejected(self):
        with self.assertRaises(ValueError):
            ChangeReference(
                category="",
                identity=("item",),
            )

    def test_empty_identity_is_rejected(self):
        with self.assertRaises(ValueError):
            ChangeReference(
                category="category",
                identity=(),
            )

    def test_blank_identity_part_is_rejected(
        self,
    ):
        with self.assertRaises(ValueError):
            ChangeReference(
                category="category",
                identity=("valid", " "),
            )

    def test_incomplete_review_is_valid(self):
        review = ComparisonReview(
            machine_id="machine-001",
            baseline_scan_id="baseline-001",
            current_scan_id="current-001",
        )

        self.assertFalse(
            review.review_completed
        )
        self.assertIsNone(
            review.reviewed_by
        )
        self.assertEqual(
            review.annotations,
            (),
        )

    def test_completed_review_requires_reviewer(
        self,
    ):
        with self.assertRaises(ValueError):
            ComparisonReview(
                machine_id="machine-001",
                baseline_scan_id="baseline-001",
                current_scan_id="current-001",
                review_completed=True,
                reviewed_at=(
                    "2026-10-02T21:00:00-04:00"
                ),
            )

    def test_completed_review_requires_timestamp(
        self,
    ):
        with self.assertRaises(ValueError):
            ComparisonReview(
                machine_id="machine-001",
                baseline_scan_id="baseline-001",
                current_scan_id="current-001",
                review_completed=True,
                reviewed_by=(
                    r"TEST-PC\Tech"
                ),
            )

    def test_incomplete_review_rejects_completion_metadata(
        self,
    ):
        with self.assertRaises(ValueError):
            ComparisonReview(
                machine_id="machine-001",
                baseline_scan_id="baseline-001",
                current_scan_id="current-001",
                reviewed_by=(
                    r"TEST-PC\Tech"
                ),
            )

    def test_duplicate_change_annotations_are_rejected(
        self,
    ):
        annotation = ReviewAnnotation(
            change_reference=_reference(),
            needs_investigation=True,
        )

        with self.assertRaises(ValueError):
            ComparisonReview(
                machine_id="machine-001",
                baseline_scan_id="baseline-001",
                current_scan_id="current-001",
                annotations=(
                    annotation,
                    annotation,
                ),
            )

    def test_investigation_count_only_counts_flags(
        self,
    ):
        first = ReviewAnnotation(
            change_reference=_reference(),
            needs_investigation=True,
            note="Verify this membership.",
        )

        second = ReviewAnnotation(
            change_reference=ChangeReference(
                category=(
                    "privileged_access.group"
                ),
                identity=(
                    "S-1-5-32-580",
                ),
            ),
            needs_investigation=False,
        )

        review = ComparisonReview(
            machine_id="machine-001",
            baseline_scan_id="baseline-001",
            current_scan_id="current-001",
            annotations=(
                first,
                second,
            ),
        )

        self.assertEqual(
            review.investigation_count,
            1,
        )
        self.assertEqual(
            review.investigation_annotations,
            (first,),
        )
        self.assertEqual(
            review.annotation_for(
                first.change_reference
            ),
            first,
        )


if __name__ == "__main__":
    unittest.main()
