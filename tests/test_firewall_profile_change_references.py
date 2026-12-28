import unittest

from blacklight.core.change_reference import (
    FIREWALL_PROFILE_CATEGORY,
)
from blacklight.core.review_context import (
    comparison_change_references,
    validate_comparison_review,
)
from blacklight.core.review_workflow import (
    create_comparison_review,
    set_comparison_investigation_flag,
)
from blacklight.models.firewall import (
    FirewallProfileSnapshot,
)
from blacklight.models.review import (
    ChangeReference,
)
from blacklight.models.scan import (
    CollectionErrorSnapshot,
    ScanMetadata,
    ScanSnapshot,
)


def _metadata(
    scan_id,
    *,
    complete=True,
):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id="machine-firewall-profile-001",
        hostname="FIREWALL-PC",
        started_at=(
            "2026-10-03T19:00:00-04:00"
        ),
        completed_at=(
            "2026-10-03T19:00:10-04:00"
        ),
        blacklight_version="0.1.0",
        windows_name="Windows 11 Pro",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=complete,
        user_account=r"FIREWALL-PC\Tech",
    )


def _profile(
    *,
    outbound="Allow",
):
    return FirewallProfileSnapshot(
        profile_name="Private",
        enabled=True,
        default_inbound_action="Block",
        default_outbound_action=outbound,
    )


def _scan(
    scan_id,
    *,
    outbound="Allow",
    collection_errors=(),
    complete=True,
):
    return ScanSnapshot(
        metadata=_metadata(
            scan_id,
            complete=complete,
        ),
        firewall_profiles=(
            _profile(
                outbound=outbound,
            ),
        ),
        collection_errors=collection_errors,
    )


class FirewallProfileChangeReferenceTests(
    unittest.TestCase
):
    def test_modified_profile_has_stable_reference(
        self,
    ):
        baseline = _scan(
            "baseline",
            outbound="Allow",
        )
        current = _scan(
            "current",
            outbound="Block",
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        expected = ChangeReference(
            category=FIREWALL_PROFILE_CATEGORY,
            identity=("private",),
        )

        self.assertEqual(
            references.firewall_profiles,
            (expected,),
        )

        self.assertEqual(
            references.for_category(
                FIREWALL_PROFILE_CATEGORY
            ),
            (expected,),
        )

    def test_unchanged_profile_has_no_reference(
        self,
    ):
        baseline = _scan(
            "baseline",
        )
        current = _scan(
            "current",
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertEqual(
            references.firewall_profiles,
            (),
        )

    def test_failed_collection_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="firewall_profiles",
            error_type=(
                "FirewallProfileCollectorError"
            ),
            message="Profile query failed.",
            affects_completeness=True,
        )

        baseline = _scan(
            "baseline",
        )

        current = ScanSnapshot(
            metadata=_metadata(
                "current",
                complete=False,
            ),
            firewall_profiles=(),
            collection_errors=(error,),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertIsNone(
            references.firewall_profiles
        )

    def test_review_accepts_profile_change(
        self,
    ):
        baseline = _scan(
            "baseline",
            outbound="Allow",
        )
        current = _scan(
            "current",
            outbound="Block",
        )

        reference = ChangeReference(
            category=FIREWALL_PROFILE_CATEGORY,
            identity=("private",),
        )

        review = create_comparison_review(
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

        validate_comparison_review(
            review,
            baseline,
            current,
        )

        annotation = review.annotation_for(
            reference
        )

        self.assertIsNotNone(annotation)
        self.assertTrue(
            annotation.needs_investigation
        )


if __name__ == "__main__":
    unittest.main()
