import json
import tempfile
import unittest
from pathlib import Path

from blacklight.models.review import (
    ChangeReference,
    ComparisonReview,
    ReviewAnnotation,
)
from blacklight.storage.review_file import (
    ReviewFileError,
    load_review,
    review_from_dict,
    review_to_dict,
    save_review,
)


def _review():
    return ComparisonReview(
        machine_id="machine-001",
        baseline_scan_id="baseline-001",
        current_scan_id="current-001",
        annotations=(
            ReviewAnnotation(
                change_reference=(
                    ChangeReference(
                        category=(
                            "privileged_access."
                            "membership"
                        ),
                        identity=(
                            "S-1-5-32-544",
                            (
                                "S-1-5-21-"
                                "1-2-3-1001"
                            ),
                        ),
                    )
                ),
                needs_investigation=True,
                note=(
                    "Confirm this account "
                    "should be an administrator."
                ),
            ),
        ),
    )


class ReviewFileTests(unittest.TestCase):
    def test_empty_review_round_trip(self):
        review = ComparisonReview(
            machine_id="machine-001",
            baseline_scan_id="baseline-001",
            current_scan_id="current-001",
        )

        restored = review_from_dict(
            review_to_dict(review)
        )

        self.assertEqual(
            restored,
            review,
        )

    def test_flagged_annotation_round_trip(
        self,
    ):
        review = _review()

        restored = review_from_dict(
            review_to_dict(review)
        )

        self.assertEqual(
            restored,
            review,
        )
        self.assertEqual(
            restored.investigation_count,
            1,
        )

    def test_save_and_load_review_file(self):
        review = _review()

        with tempfile.TemporaryDirectory() as temp:
            path = (
                Path(temp)
                / "comparison-review.json"
            )

            save_review(
                review,
                path,
            )

            restored = load_review(path)

        self.assertEqual(
            restored,
            review,
        )

    def test_root_must_be_object(self):
        with self.assertRaises(
            ReviewFileError
        ):
            review_from_dict([])

    def test_missing_version_is_rejected(
        self,
    ):
        data = review_to_dict(_review())

        del data["review_format_version"]

        with self.assertRaises(
            ReviewFileError
        ):
            review_from_dict(data)

    def test_unsupported_version_is_rejected(
        self,
    ):
        data = review_to_dict(_review())

        data["review_format_version"] = 999

        with self.assertRaises(
            ReviewFileError
        ):
            review_from_dict(data)

    def test_annotations_must_be_array(self):
        data = review_to_dict(_review())

        data["annotations"] = {}

        with self.assertRaises(
            ReviewFileError
        ):
            review_from_dict(data)

    def test_change_identity_must_be_array(
        self,
    ):
        data = review_to_dict(_review())

        data["annotations"][0][
            "change_reference"
        ]["identity"] = "not-an-array"

        with self.assertRaises(
            ReviewFileError
        ):
            review_from_dict(data)

    def test_boolean_fields_are_strict(
        self,
    ):
        data = review_to_dict(_review())

        data["annotations"][0][
            "needs_investigation"
        ] = 1

        with self.assertRaises(
            ReviewFileError
        ):
            review_from_dict(data)

    def test_invalid_json_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = (
                Path(temp)
                / "broken-review.json"
            )

            path.write_text(
                "{ definitely not json",
                encoding="utf-8",
            )

            with self.assertRaises(
                ReviewFileError
            ):
                load_review(path)


if __name__ == "__main__":
    unittest.main()
