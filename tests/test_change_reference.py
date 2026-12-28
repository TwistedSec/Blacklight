import unittest

from blacklight.core.change_reference import (
    PRIVILEGED_ACCESS_GROUP_CATEGORY,
    PRIVILEGED_ACCESS_MEMBERSHIP_CATEGORY,
    privileged_access_change_references,
    privileged_access_group_reference,
    privileged_access_membership_reference,
    validate_review_annotations,
)
from blacklight.core.privileged_access_scan_analysis import (
    analyze_privileged_access_change,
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


def _metadata(
    scan_id,
    *,
    machine_id="machine-reference-001",
):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id=machine_id,
        hostname="REFERENCE-PC",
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
        user_account=r"REFERENCE-PC\Tech",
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
    *,
    sid="S-1-5-21-1-2-3-1001",
    name=r"REFERENCE-PC\Alex",
):
    return LocalGroupMemberSnapshot(
        member_name=name,
        member_sid=sid,
        object_class="User",
        principal_source="Local",
    )


def _group(
    *,
    sid="S-1-5-32-544",
    name="Administrators",
    members=(),
    available=True,
    error=None,
):
    return LocalGroupSnapshot(
        group_name=name,
        group_sid=sid,
        description=None,
        members_available=available,
        members=tuple(members),
        member_error=error,
    )


def _analysis(
    baseline_groups,
    current_groups,
):
    return analyze_privileged_access_change(
        _scan(
            "baseline-001",
            baseline_groups,
        ),
        _scan(
            "current-001",
            current_groups,
        ),
    )


def _review(
    annotations=(),
):
    return ComparisonReview(
        machine_id="machine-reference-001",
        baseline_scan_id="baseline-001",
        current_scan_id="current-001",
        annotations=annotations,
    )


class ChangeReferenceTests(unittest.TestCase):
    def test_group_reference_uses_group_sid(
        self,
    ):
        analysis = _analysis(
            (_group(),),
            (
                _group(
                    name="Administrateurs",
                ),
            ),
        )

        comparison = analysis.changes[0]

        reference = (
            privileged_access_group_reference(
                comparison
            )
        )

        self.assertEqual(
            reference.category,
            PRIVILEGED_ACCESS_GROUP_CATEGORY,
        )
        self.assertEqual(
            reference.identity,
            ("S-1-5-32-544",),
        )

    def test_group_reference_does_not_depend_on_name(
        self,
    ):
        analysis = _analysis(
            (
                _group(
                    name="Administrators"
                ),
            ),
            (
                _group(
                    name="Administrateurs"
                ),
            ),
        )

        reference = (
            privileged_access_group_reference(
                analysis.changes[0]
            )
        )

        self.assertNotIn(
            "Administrators",
            reference.identity,
        )
        self.assertNotIn(
            "Administrateurs",
            reference.identity,
        )

    def test_membership_reference_uses_both_sids(
        self,
    ):
        member = _member()

        analysis = _analysis(
            (_group(),),
            (
                _group(
                    members=(member,)
                ),
            ),
        )

        comparison = (
            analysis.membership_changes[0]
        )

        reference = (
            privileged_access_membership_reference(
                comparison
            )
        )

        self.assertEqual(
            reference.category,
            (
                PRIVILEGED_ACCESS_MEMBERSHIP_CATEGORY
            ),
        )

        self.assertEqual(
            reference.identity,
            (
                "S-1-5-32-544",
                "S-1-5-21-1-2-3-1001",
            ),
        )

    def test_membership_reference_does_not_use_name(
        self,
    ):
        member = _member(
            name=r"DOMAIN\ChangedName"
        )

        analysis = _analysis(
            (_group(),),
            (
                _group(
                    members=(member,)
                ),
            ),
        )

        reference = (
            privileged_access_membership_reference(
                analysis.membership_changes[0]
            )
        )

        self.assertNotIn(
            r"DOMAIN\ChangedName",
            reference.identity,
        )

    def test_reference_sids_are_canonicalized(
        self,
    ):
        member = _member(
            sid="s-1-5-21-1-2-3-1001",
        )

        analysis = _analysis(
            (_group(),),
            (
                _group(
                    sid="s-1-5-32-544",
                    members=(member,),
                ),
            ),
        )

        reference = (
            privileged_access_membership_reference(
                analysis.membership_changes[0]
            )
        )

        self.assertEqual(
            reference.identity,
            (
                "S-1-5-32-544",
                "S-1-5-21-1-2-3-1001",
            ),
        )

    def test_unavailable_channel_returns_none(
        self,
    ):
        analysis = _analysis(
            None,
            (),
        )

        references = (
            privileged_access_change_references(
                analysis
            )
        )

        self.assertIsNone(references)

    def test_available_no_changes_returns_empty_tuple(
        self,
    ):
        group = _group()

        analysis = _analysis(
            (group,),
            (group,),
        )

        references = (
            privileged_access_change_references(
                analysis
            )
        )

        self.assertEqual(
            references,
            (),
        )

    def test_membership_only_change_has_one_reference(
        self,
    ):
        member = _member()

        references = (
            privileged_access_change_references(
                _analysis(
                    (_group(),),
                    (
                        _group(
                            members=(member,)
                        ),
                    ),
                )
            )
        )

        self.assertEqual(
            len(references),
            1,
        )

        self.assertEqual(
            references[0].category,
            (
                PRIVILEGED_ACCESS_MEMBERSHIP_CATEGORY
            ),
        )

    def test_group_and_membership_changes_get_references(
        self,
    ):
        member = _member()

        baseline = _group(
            name="Administrators",
        )

        current = _group(
            name="Administrateurs",
            members=(member,),
        )

        references = (
            privileged_access_change_references(
                _analysis(
                    (baseline,),
                    (current,),
                )
            )
        )

        self.assertEqual(
            len(references),
            2,
        )

        self.assertEqual(
            {
                reference.category
                for reference in references
            },
            {
                PRIVILEGED_ACCESS_GROUP_CATEGORY,
                (
                    PRIVILEGED_ACCESS_MEMBERSHIP_CATEGORY
                ),
            },
        )

    def test_unavailable_membership_does_not_create_change_reference(
        self,
    ):
        member = _member()

        analysis = _analysis(
            (
                _group(
                    members=(member,)
                ),
            ),
            (
                _group(
                    available=False,
                    error="Access denied.",
                ),
            ),
        )

        references = (
            privileged_access_change_references(
                analysis
            )
        )

        self.assertEqual(
            references,
            (),
        )

    def test_validator_accepts_real_change_reference(
        self,
    ):
        member = _member()

        analysis = _analysis(
            (_group(),),
            (
                _group(
                    members=(member,)
                ),
            ),
        )

        references = (
            privileged_access_change_references(
                analysis
            )
        )

        review = _review(
            (
                ReviewAnnotation(
                    change_reference=(
                        references[0]
                    ),
                    needs_investigation=True,
                ),
            )
        )

        validate_review_annotations(
            review,
            references,
        )

    def test_validator_rejects_stale_reference(
        self,
    ):
        references = ()

        review = _review(
            (
                ReviewAnnotation(
                    change_reference=(
                        ChangeReference(
                            category=(
                                PRIVILEGED_ACCESS_GROUP_CATEGORY
                            ),
                            identity=(
                                "S-1-5-32-544",
                            ),
                        )
                    ),
                    needs_investigation=True,
                ),
            )
        )

        with self.assertRaises(ValueError):
            validate_review_annotations(
                review,
                references,
            )

    def test_unavailable_evidence_accepts_empty_review(
        self,
    ):
        validate_review_annotations(
            _review(),
            None,
        )

    def test_unavailable_evidence_rejects_annotations(
        self,
    ):
        review = _review(
            (
                ReviewAnnotation(
                    change_reference=(
                        ChangeReference(
                            category=(
                                PRIVILEGED_ACCESS_GROUP_CATEGORY
                            ),
                            identity=(
                                "S-1-5-32-544",
                            ),
                        )
                    ),
                    needs_investigation=True,
                ),
            )
        )

        with self.assertRaises(ValueError):
            validate_review_annotations(
                review,
                None,
            )


if __name__ == "__main__":
    unittest.main()
