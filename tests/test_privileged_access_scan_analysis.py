import unittest

from blacklight.core.privileged_access_scan_analysis import (
    analyze_privileged_access_change,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.local_group import (
    LocalGroupMemberSnapshot,
    LocalGroupSnapshot,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)


def _metadata(
    *,
    machine_id="machine-test-001",
):
    return ScanMetadata(
        scan_id="scan-test",
        machine_id=machine_id,
        hostname="TEST-PC",
        started_at=(
            "2026-10-02T20:00:00-04:00"
        ),
        completed_at=(
            "2026-10-02T20:00:10-04:00"
        ),
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"TEST-PC\Alex",
    )


def _member(
    sid,
    *,
    name=r"TEST-PC\Alex",
    object_class="User",
    source="Local",
):
    return LocalGroupMemberSnapshot(
        member_name=name,
        member_sid=sid,
        object_class=object_class,
        principal_source=source,
    )


def _group(
    *,
    sid="S-1-5-32-544",
    name="Administrators",
    available=True,
    members=(),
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


def _scan(
    groups,
    *,
    machine_id="machine-test-001",
):
    return ScanSnapshot(
        metadata=_metadata(
            machine_id=machine_id
        ),
        local_groups=groups,
    )


class PrivilegedAccessScanAnalysisTests(
    unittest.TestCase
):
    def test_same_machine_is_required(self):
        baseline = _scan(
            (),
            machine_id="machine-a",
        )
        current = _scan(
            (),
            machine_id="machine-b",
        )

        with self.assertRaisesRegex(
            ValueError,
            "same machine",
        ):
            analyze_privileged_access_change(
                baseline,
                current,
            )

    def test_baseline_unavailable_makes_channel_unavailable(
        self,
    ):
        baseline = _scan(None)
        current = _scan(())

        result = (
            analyze_privileged_access_change(
                baseline,
                current,
            )
        )

        self.assertIsNone(
            result.group_comparisons
        )
        self.assertIsNone(
            result.membership_changes
        )

    def test_current_unavailable_makes_channel_unavailable(
        self,
    ):
        baseline = _scan(())
        current = _scan(None)

        result = (
            analyze_privileged_access_change(
                baseline,
                current,
            )
        )

        self.assertIsNone(
            result.changes
        )
        self.assertIsNone(
            result.membership_unavailable
        )

    def test_non_privileged_group_is_ignored(
        self,
    ):
        users = _group(
            sid="S-1-5-32-545",
            name="Users",
        )

        result = (
            analyze_privileged_access_change(
                _scan(()),
                _scan((users,)),
            )
        )

        self.assertEqual(
            result.group_comparisons,
            (),
        )
        self.assertEqual(
            result.changes,
            (),
        )

    def test_administrator_member_addition_is_surfaced(
        self,
    ):
        sid = "S-1-5-21-1-2-3-1001"

        baseline = _group()
        current = _group(
            members=(
                _member(
                    sid,
                    name=r"TEST-PC\Alex",
                ),
            )
        )

        result = (
            analyze_privileged_access_change(
                _scan((baseline,)),
                _scan((current,)),
            )
        )

        self.assertEqual(
            len(result.membership_changes),
            1,
        )

        change = result.membership_changes[0]

        self.assertEqual(
            change.status,
            ComparisonStatus.ADDED,
        )
        self.assertEqual(
            change.group_sid,
            "S-1-5-32-544",
        )
        self.assertEqual(
            change.member_sid,
            sid,
        )

    def test_privileged_member_removal_is_surfaced(
        self,
    ):
        sid = "S-1-5-21-1-2-3-1001"

        baseline = _group(
            members=(
                _member(sid),
            )
        )
        current = _group()

        result = (
            analyze_privileged_access_change(
                _scan((baseline,)),
                _scan((current,)),
            )
        )

        self.assertEqual(
            result.membership_changes[
                0
            ].status,
            ComparisonStatus.REMOVED,
        )

    def test_unavailable_membership_is_not_inferred_as_change(
        self,
    ):
        sid = "S-1-5-21-1-2-3-1001"

        baseline = _group(
            members=(
                _member(sid),
            )
        )

        current = _group(
            available=False,
            error="Access denied.",
        )

        result = (
            analyze_privileged_access_change(
                _scan((baseline,)),
                _scan((current,)),
            )
        )

        self.assertEqual(
            result.membership_changes,
            (),
        )
        self.assertEqual(
            len(
                result.membership_unavailable
            ),
            1,
        )
        self.assertEqual(
            result.membership_unavailable[
                0
            ].group_sid,
            "S-1-5-32-544",
        )

    def test_group_matching_uses_sid_not_name(
        self,
    ):
        baseline = _group(
            name="Administrators",
        )
        current = _group(
            name="Administrateurs",
        )

        result = (
            analyze_privileged_access_change(
                _scan((baseline,)),
                _scan((current,)),
            )
        )

        self.assertEqual(
            len(result.group_comparisons),
            1,
        )
        self.assertEqual(
            result.group_comparisons[
                0
            ].status,
            ComparisonStatus.MODIFIED,
        )

    def test_direct_domain_group_membership_is_preserved_without_recursion(
        self,
    ):
        domain_group = _member(
            "S-1-5-21-9-8-7-2001",
            name=r"DOMAIN\IT-Admins",
            object_class="Group",
            source="ActiveDirectory",
        )

        baseline = _group()
        current = _group(
            members=(domain_group,)
        )

        result = (
            analyze_privileged_access_change(
                _scan((baseline,)),
                _scan((current,)),
            )
        )

        change = result.membership_changes[0]

        self.assertEqual(
            change.status,
            ComparisonStatus.ADDED,
        )
        self.assertEqual(
            change.current.object_class,
            "Group",
        )
        self.assertEqual(
            change.current.principal_source,
            "ActiveDirectory",
        )

    def test_remote_management_group_is_in_scope(
        self,
    ):
        sid = "S-1-5-21-1-2-3-1001"

        baseline = _group(
            sid="S-1-5-32-580",
            name="Remote Management Users",
        )
        current = _group(
            sid="S-1-5-32-580",
            name="Remote Management Users",
            members=(
                _member(sid),
            ),
        )

        result = (
            analyze_privileged_access_change(
                _scan((baseline,)),
                _scan((current,)),
            )
        )

        self.assertEqual(
            len(result.membership_changes),
            1,
        )
        self.assertEqual(
            result.membership_changes[
                0
            ].group_sid,
            "S-1-5-32-580",
        )


if __name__ == "__main__":
    unittest.main()
