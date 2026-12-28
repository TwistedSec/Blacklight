import unittest

from blacklight.core.change_reference import (
    PRIVILEGED_ACCESS_GROUP_CATEGORY,
    privileged_access_change_references,
)
from blacklight.core.privileged_access_scan_analysis import (
    analyze_privileged_access_change,
)
from blacklight.core.review_context import (
    validate_comparison_review,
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
        machine_id="machine-context-001",
        hostname="CONTEXT-PC",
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
        user_account=r"CONTEXT-PC\Tech",
    )


def _scan(
    scan_id,
    groups,
):
    return ScanSnapshot(
        metadata=_metadata(scan_id),
        local_groups=groups,
    )


def _member(
    sid="S-1-5-21-1-2-3-1001",
):
    return LocalGroupMemberSnapshot(
        member_name=r"CONTEXT-PC\Alex",
        member_sid=sid,
        object_class="User",
        principal_source="Local",
    )


def _group(
    *,
    members=(),
):
    return LocalGroupSnapshot(
        group_name="Administrators",
        group_sid="S-1-5-32-544",
        description=None,
        members_available=True,
        members=tuple(members),
        member_error=None,
    )


def _review(
    annotations=(),
):
    return ComparisonReview(
        machine_id="machine-context-001",
        baseline_scan_id="baseline-001",
        current_scan_id="current-001",
        annotations=annotations,
    )


class ReviewContextTests(unittest.TestCase):
    def test_real_change_reference_is_accepted(
        self,
    ):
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

        analysis = (
            analyze_privileged_access_change(
                baseline,
                current,
            )
        )

        reference = (
            privileged_access_change_references(
                analysis
            )[0]
        )

        review = _review(
            (
                ReviewAnnotation(
                    change_reference=reference,
                    needs_investigation=True,
                ),
            )
        )

        validate_comparison_review(
            review,
            baseline,
            current,
        )

    def test_stale_change_reference_is_rejected(
        self,
    ):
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

        stale_reference = ChangeReference(
            category=(
                "privileged_access.membership"
            ),
            identity=(
                "S-1-5-32-544",
                "S-1-5-21-1-2-3-9999",
            ),
        )

        review = _review(
            (
                ReviewAnnotation(
                    change_reference=(
                        stale_reference
                    ),
                    needs_investigation=True,
                ),
            )
        )

        with self.assertRaises(ValueError):
            validate_comparison_review(
                review,
                baseline,
                current,
            )

    def test_unavailable_evidence_rejects_annotation(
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

        reference = ChangeReference(
            category=(
                PRIVILEGED_ACCESS_GROUP_CATEGORY
            ),
            identity=(
                "S-1-5-32-544",
            ),
        )

        review = _review(
            (
                ReviewAnnotation(
                    change_reference=reference,
                    needs_investigation=True,
                ),
            )
        )

        with self.assertRaises(ValueError):
            validate_comparison_review(
                review,
                baseline,
                current,
            )

    def test_unknown_category_is_rejected(
        self,
    ):
        baseline = _scan(
            "baseline-001",
            (),
        )

        current = _scan(
            "current-001",
            (),
        )

        reference = ChangeReference(
            category="unknown.category",
            identity=("item-001",),
        )

        review = _review(
            (
                ReviewAnnotation(
                    change_reference=reference,
                    needs_investigation=True,
                ),
            )
        )

        with self.assertRaises(ValueError):
            validate_comparison_review(
                review,
                baseline,
                current,
            )

    def test_unavailable_evidence_allows_empty_review(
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

        validate_comparison_review(
            _review(),
            baseline,
            current,
        )


if __name__ == "__main__":
    unittest.main()
