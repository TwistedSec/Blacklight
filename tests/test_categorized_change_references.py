import unittest

from blacklight.core.change_reference import (
    RDP_CONFIGURATION_CATEGORY,
)
from blacklight.core.review_context import (
    comparison_change_references,
    validate_comparison_review,
)
from blacklight.core.review_workflow import (
    create_comparison_review,
    set_comparison_investigation_flag,
)
from blacklight.models.local_group import (
    LocalGroupMemberSnapshot,
    LocalGroupSnapshot,
)
from blacklight.models.rdp import (
    RdpConfigurationSnapshot,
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
        machine_id="machine-channels-001",
        hostname="CHANNELS-PC",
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
        user_account=r"CHANNELS-PC\Tech",
    )


def _member():
    return LocalGroupMemberSnapshot(
        member_name=r"CHANNELS-PC\Alex",
        member_sid="S-1-5-21-1-2-3-1001",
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


def _rdp(
    *,
    f_deny=1,
):
    return RdpConfigurationSnapshot(
        terminal_server_key_present=True,
        rdp_tcp_key_present=True,
        f_deny_ts_connections=f_deny,
        user_authentication=1,
        port_number=3389,
        termservice_present=True,
        termservice_state="Stopped",
        termservice_start_mode="Manual",
    )


def _scan(
    scan_id,
    *,
    groups=(),
    rdp=None,
):
    return ScanSnapshot(
        metadata=_metadata(scan_id),
        local_groups=groups,
        rdp_configuration=rdp,
    )


class CategorizedChangeReferenceTests(
    unittest.TestCase
):
    def test_channels_track_availability_independently(
        self,
    ):
        baseline = _scan(
            "baseline-001",
            groups=(_group(),),
        )

        current = _scan(
            "current-001",
            groups=(
                _group(
                    members=(_member(),)
                ),
            ),
        )

        references = (
            comparison_change_references(
                baseline,
                current,
            )
        )

        self.assertEqual(
            len(
                references.privileged_access
            ),
            1,
        )
        self.assertIsNone(
            references.rdp
        )

    def test_rdp_change_has_stable_reference(
        self,
    ):
        baseline = _scan(
            "baseline-001",
            groups=None,
            rdp=_rdp(f_deny=1),
        )

        current = _scan(
            "current-001",
            groups=None,
            rdp=_rdp(f_deny=0),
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

        self.assertEqual(
            references.rdp,
            (
                ChangeReference(
                    category=(
                        RDP_CONFIGURATION_CATEGORY
                    ),
                    identity=(
                        "configuration",
                    ),
                ),
            ),
        )

    def test_unchanged_rdp_is_empty_not_unavailable(
        self,
    ):
        configuration = _rdp()

        references = (
            comparison_change_references(
                _scan(
                    "baseline-001",
                    groups=None,
                    rdp=configuration,
                ),
                _scan(
                    "current-001",
                    groups=None,
                    rdp=configuration,
                ),
            )
        )

        self.assertEqual(
            references.rdp,
            (),
        )

    def test_rdp_unavailable_does_not_block_privileged_review(
        self,
    ):
        baseline = _scan(
            "baseline-001",
            groups=(_group(),),
            rdp=None,
        )

        current = _scan(
            "current-001",
            groups=(
                _group(
                    members=(_member(),)
                ),
            ),
            rdp=None,
        )

        references = (
            comparison_change_references(
                baseline,
                current,
            )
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
                    change_reference=(
                        references
                        .privileged_access[0]
                    ),
                    needs_investigation=True,
                ),
            ),
        )

        validate_comparison_review(
            review,
            baseline,
            current,
        )

    def test_privileged_unavailable_does_not_block_rdp_review(
        self,
    ):
        baseline = _scan(
            "baseline-001",
            groups=None,
            rdp=_rdp(f_deny=1),
        )

        current = _scan(
            "current-001",
            groups=None,
            rdp=_rdp(f_deny=0),
        )

        references = (
            comparison_change_references(
                baseline,
                current,
            )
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
                    change_reference=(
                        references.rdp[0]
                    ),
                    needs_investigation=True,
                ),
            ),
        )

        validate_comparison_review(
            review,
            baseline,
            current,
        )

    def test_stale_rdp_reference_is_rejected(
        self,
    ):
        baseline = _scan(
            "baseline-001",
            groups=None,
            rdp=_rdp(f_deny=1),
        )

        current = _scan(
            "current-001",
            groups=None,
            rdp=_rdp(f_deny=0),
        )

        stale = ChangeReference(
            category=(
                RDP_CONFIGURATION_CATEGORY
            ),
            identity=("other",),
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
            validate_comparison_review(
                review,
                baseline,
                current,
            )

    def test_safe_workflow_can_flag_rdp_change(
        self,
    ):
        baseline = _scan(
            "baseline-001",
            groups=None,
            rdp=_rdp(f_deny=1),
        )

        current = _scan(
            "current-001",
            groups=None,
            rdp=_rdp(f_deny=0),
        )

        review = create_comparison_review(
            baseline,
            current,
        )

        reference = (
            comparison_change_references(
                baseline,
                current,
            ).rdp[0]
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

        self.assertEqual(
            review.annotations[
                0
            ].change_reference,
            reference,
        )

    def test_unavailable_rdp_rejects_only_rdp_reference(
        self,
    ):
        baseline = _scan(
            "baseline-001",
            groups=(_group(),),
            rdp=None,
        )

        current = _scan(
            "current-001",
            groups=(
                _group(
                    members=(_member(),)
                ),
            ),
            rdp=None,
        )

        review = create_comparison_review(
            baseline,
            current,
        )

        rdp_reference = ChangeReference(
            category=(
                RDP_CONFIGURATION_CATEGORY
            ),
            identity=("configuration",),
        )

        with self.assertRaises(ValueError):
            set_comparison_investigation_flag(
                review,
                baseline,
                current,
                rdp_reference,
                True,
            )

        privileged_reference = (
            comparison_change_references(
                baseline,
                current,
            ).privileged_access[0]
        )

        updated = (
            set_comparison_investigation_flag(
                review,
                baseline,
                current,
                privileged_reference,
                True,
            )
        )

        self.assertEqual(
            updated.investigation_count,
            1,
        )


if __name__ == "__main__":
    unittest.main()
