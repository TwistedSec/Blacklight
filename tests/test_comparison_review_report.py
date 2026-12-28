import unittest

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
from blacklight.reporting.comparison_report import (
    build_comparison_report,
)


def _metadata(
    scan_id,
    *,
    machine_id="machine-review-001",
):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id=machine_id,
        hostname="REVIEW-PC",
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
        user_account=r"REVIEW-PC\Tech",
    )


def _scan(
    scan_id,
    *,
    machine_id="machine-review-001",
    groups=(),
):
    return ScanSnapshot(
        metadata=_metadata(
            scan_id,
            machine_id=machine_id,
        ),
        local_groups=groups,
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


def _review(
    *,
    machine_id="machine-review-001",
    baseline_scan_id="baseline-001",
    current_scan_id="current-001",
    completed=False,
    annotations=(),
):
    return ComparisonReview(
        machine_id=machine_id,
        baseline_scan_id=baseline_scan_id,
        current_scan_id=current_scan_id,
        review_completed=completed,
        reviewed_by=(
            r"REVIEW-PC\Tech"
            if completed
            else None
        ),
        reviewed_at=(
            "2026-10-02T21:30:00-04:00"
            if completed
            else None
        ),
        annotations=annotations,
    )


def _document(review=None):
    return build_comparison_report(
        _scan("baseline-001"),
        _scan("current-001"),
        review,
    )


def _document_with_membership_change(
    review=None,
):
    member = LocalGroupMemberSnapshot(
        member_name=r"REVIEW-PC\Alex",
        member_sid=(
            "S-1-5-21-1-2-3-1001"
        ),
        object_class="User",
        principal_source="Local",
    )

    baseline_group = LocalGroupSnapshot(
        group_name="Administrators",
        group_sid="S-1-5-32-544",
        description=None,
        members_available=True,
        members=(),
        member_error=None,
    )

    current_group = LocalGroupSnapshot(
        group_name="Administrators",
        group_sid="S-1-5-32-544",
        description=None,
        members_available=True,
        members=(member,),
        member_error=None,
    )

    return build_comparison_report(
        _scan(
            "baseline-001",
            groups=(baseline_group,),
        ),
        _scan(
            "current-001",
            groups=(current_group,),
        ),
        review,
    )


def _section(document):
    return next(
        section
        for section in document.sections
        if section.title
        == "Technician Review"
    )


def _fields(section):
    return {
        field.label: field.value
        for field in section.fields
    }


class ComparisonReviewReportTests(
    unittest.TestCase
):
    def test_missing_review_state_is_explicit(
        self,
    ):
        section = _section(
            _document()
        )

        fields = _fields(section)

        self.assertEqual(
            fields["Review state available"],
            "No",
        )
        self.assertEqual(
            fields["Review completed"],
            "Unavailable",
        )
        self.assertEqual(
            fields["Investigation flags"],
            "Unavailable",
        )

    def test_review_machine_must_match(
        self,
    ):
        with self.assertRaises(ValueError):
            _document(
                _review(
                    machine_id="other-machine"
                )
            )

    def test_review_baseline_scan_must_match(
        self,
    ):
        with self.assertRaises(ValueError):
            _document(
                _review(
                    baseline_scan_id=(
                        "wrong-baseline"
                    )
                )
            )

    def test_review_current_scan_must_match(
        self,
    ):
        with self.assertRaises(ValueError):
            _document(
                _review(
                    current_scan_id=(
                        "wrong-current"
                    )
                )
            )

    def test_incomplete_review_is_reported(
        self,
    ):
        section = _section(
            _document(
                _review()
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields["Review state available"],
            "Yes",
        )
        self.assertEqual(
            fields["Review completed"],
            "No",
        )

    def test_incomplete_review_warns_about_unflagged_changes(
        self,
    ):
        section = _section(
            _document(
                _review()
            )
        )

        self.assertIn(
            (
                "The comparison review is "
                "incomplete. Unflagged changes "
                "must not be interpreted as "
                "reviewed."
            ),
            section.notes,
        )

    def test_completed_review_has_attribution(
        self,
    ):
        section = _section(
            _document(
                _review(
                    completed=True
                )
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields["Review completed"],
            "Yes",
        )
        self.assertEqual(
            fields["Reviewed by"],
            r"REVIEW-PC\Tech",
        )
        self.assertEqual(
            fields["Reviewed at"],
            "2026-10-02T21:30:00-04:00",
        )

    def test_flag_count_is_reported(self):
        annotation = ReviewAnnotation(
            change_reference=_reference(),
            needs_investigation=True,
        )

        section = _section(
            _document_with_membership_change(
                _review(
                    annotations=(
                        annotation,
                    )
                )
            )
        )

        self.assertEqual(
            _fields(section)[
                "Investigation flags"
            ],
            "1",
        )

    def test_flagged_change_is_shown_with_note(
        self,
    ):
        annotation = ReviewAnnotation(
            change_reference=_reference(),
            needs_investigation=True,
            note=(
                "Confirm administrator "
                "membership."
            ),
        )

        section = _section(
            _document_with_membership_change(
                _review(
                    annotations=(
                        annotation,
                    )
                )
            )
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "Privileged Access Membership \u2014 "
                    "Group SID S-1-5-32-544 \u2192 "
                    "Member SID S-1-5-21-1-2-3-1001",
                    "Confirm administrator membership.",
                ),
            ),
        )

    def test_unflagged_annotation_is_not_in_flag_table(
        self,
    ):
        annotation = ReviewAnnotation(
            change_reference=_reference(),
            needs_investigation=False,
            note="Reviewed during comparison.",
        )

        section = _section(
            _document_with_membership_change(
                _review(
                    annotations=(
                        annotation,
                    )
                )
            )
        )

        self.assertEqual(
            _fields(section)[
                "Investigation flags"
            ],
            "0",
        )
        self.assertEqual(
            section.tables,
            (),
        )

    def test_review_note_explains_evidence_boundary(
        self,
    ):
        section = _section(
            _document(
                _review()
            )
        )

        self.assertIn(
            (
                "Technician review annotations "
                "are separate from collected "
                "scan evidence and do not alter "
                "the saved scans."
            ),
            section.notes,
        )


if __name__ == "__main__":
    unittest.main()
