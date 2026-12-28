import unittest

from blacklight.core.change_reference import (
    FIREWALL_PROFILE_CATEGORY,
)
from blacklight.core.comparison_workflow import (
    build_comparison_workflow_state,
)
from blacklight.core.expected_change import (
    create_expected_change_set,
    set_expected_change,
)
from blacklight.core.review_workflow import (
    create_comparison_review,
    set_comparison_investigation_flag,
    set_comparison_review_note,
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
        machine_id="machine-workflow-state-001",
        hostname="WORKFLOW-PC",
        started_at=(
            "2026-10-03T20:30:00-04:00"
        ),
        completed_at=(
            "2026-10-03T20:30:10-04:00"
        ),
        blacklight_version="0.1.0",
        windows_name="Windows 11 Pro",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=complete,
        user_account=r"WORKFLOW-PC\Tech",
    )


def _profile(outbound):
    return FirewallProfileSnapshot(
        profile_name="Private",
        enabled=True,
        default_inbound_action="Block",
        default_outbound_action=outbound,
    )


def _scan(
    scan_id,
    outbound,
    *,
    collection_errors=(),
    complete=True,
):
    return ScanSnapshot(
        metadata=_metadata(
            scan_id,
            complete=complete,
        ),
        firewall_profiles=(
            _profile(outbound),
        ),
        local_groups=None,
        collection_errors=collection_errors,
    )


class ComparisonWorkflowStateTests(
    unittest.TestCase
):
    def test_rejects_same_scan_identity(
        self,
    ):
        baseline = _scan(
            "same-scan",
            "Allow",
        )
        current = _scan(
            "same-scan",
            "Block",
        )

        with self.assertRaisesRegex(
            ValueError,
            "two distinct scan observations",
        ):
            build_comparison_workflow_state(
                baseline,
                current,
            )

    def test_change_combines_expected_and_review_state(
        self,
    ):
        baseline = _scan(
            "baseline",
            "Allow",
        )
        current = _scan(
            "current",
            "Block",
        )

        reference = ChangeReference(
            category=FIREWALL_PROFILE_CATEGORY,
            identity=("private",),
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
                "Approved outbound default change."
            ),
            recorded_by=r"WORKFLOW-PC\Tech",
            recorded_at=(
                "2026-10-03T20:31:00-04:00"
            ),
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

        review = set_comparison_review_note(
            review,
            baseline,
            current,
            reference,
            "Verify application connectivity.",
        )

        state = build_comparison_workflow_state(
            baseline,
            current,
            expected=expected,
            review=review,
        )

        self.assertEqual(
            state.change_count,
            1,
        )
        self.assertEqual(
            state.investigation_count,
            1,
        )

        change = state.changes[0]

        self.assertEqual(
            change.reference,
            reference,
        )
        self.assertTrue(
            change.expectation_recorded
        )
        self.assertTrue(
            change.needs_investigation
        )
        self.assertEqual(
            change.note,
            "Verify application connectivity.",
        )
        self.assertEqual(
            change.expected_change.reason,
            "Approved outbound default change.",
        )

        self.assertEqual(
            state.expected_not_observed,
            (),
        )
        self.assertEqual(
            state.expected_evidence_unavailable,
            (),
        )

    def test_available_channel_with_no_change_is_empty(
        self,
    ):
        baseline = _scan(
            "baseline",
            "Allow",
        )
        current = _scan(
            "current",
            "Allow",
        )

        state = build_comparison_workflow_state(
            baseline,
            current,
        )

        firewall = next(
            channel
            for channel in state.channels
            if channel.name
            == "firewall_profiles"
        )

        self.assertTrue(
            firewall.available
        )
        self.assertEqual(
            firewall.changes,
            (),
        )

    def test_failed_collection_marks_channel_unavailable(
        self,
    ):
        baseline = _scan(
            "baseline",
            "Allow",
        )

        error = CollectionErrorSnapshot(
            collector="firewall_profiles",
            error_type=(
                "FirewallProfileCollectorError"
            ),
            message="Profile query failed.",
            affects_completeness=True,
        )

        current = ScanSnapshot(
            metadata=_metadata(
                "current",
                complete=False,
            ),
            firewall_profiles=(),
            local_groups=None,
            collection_errors=(error,),
        )

        state = build_comparison_workflow_state(
            baseline,
            current,
        )

        firewall = next(
            channel
            for channel in state.channels
            if channel.name
            == "firewall_profiles"
        )

        self.assertFalse(
            firewall.available
        )
        self.assertEqual(
            firewall.changes,
            (),
        )


if __name__ == "__main__":
    unittest.main()
