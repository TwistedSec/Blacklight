import unittest

from blacklight.core.privileged_access_current_state_analysis import (
    analyze_privileged_access_current_state,
)
from blacklight.models.local_group import (
    LocalGroupMemberSnapshot,
    LocalGroupSnapshot,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)


def _metadata():
    return ScanMetadata(
        scan_id="scan-current-001",
        machine_id="machine-test-001",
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
    sid="S-1-5-21-1-2-3-1001",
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


def _scan(groups):
    return ScanSnapshot(
        metadata=_metadata(),
        local_groups=groups,
    )


class PrivilegedAccessCurrentStateTests(
    unittest.TestCase
):
    def test_unavailable_channel_remains_unknown(
        self,
    ):
        result = (
            analyze_privileged_access_current_state(
                _scan(None)
            )
        )

        self.assertIsNone(result.groups)
        self.assertIsNone(
            result.direct_memberships
        )
        self.assertIsNone(
            result.membership_unavailable
        )

    def test_successful_empty_collection_is_empty(
        self,
    ):
        result = (
            analyze_privileged_access_current_state(
                _scan(())
            )
        )

        self.assertEqual(result.groups, ())
        self.assertEqual(
            result.direct_memberships,
            (),
        )
        self.assertEqual(
            result.membership_unavailable,
            (),
        )

    def test_non_privileged_group_is_filtered(
        self,
    ):
        users = _group(
            sid="S-1-5-32-545",
            name="Users",
        )

        result = (
            analyze_privileged_access_current_state(
                _scan((users,))
            )
        )

        self.assertEqual(result.groups, ())
        self.assertEqual(
            result.direct_memberships,
            (),
        )

    def test_administrators_membership_is_preserved(
        self,
    ):
        member = _member()

        administrators = _group(
            members=(member,)
        )

        result = (
            analyze_privileged_access_current_state(
                _scan((administrators,))
            )
        )

        self.assertEqual(
            len(result.groups),
            1,
        )
        self.assertEqual(
            len(result.direct_memberships),
            1,
        )

        membership = (
            result.direct_memberships[0]
        )

        self.assertEqual(
            membership.group_sid,
            "S-1-5-32-544",
        )
        self.assertEqual(
            membership.member,
            member,
        )

    def test_group_selection_uses_sid_not_name(
        self,
    ):
        administrators = _group(
            name="Administrateurs",
        )

        result = (
            analyze_privileged_access_current_state(
                _scan((administrators,))
            )
        )

        self.assertEqual(
            len(result.groups),
            1,
        )
        self.assertEqual(
            result.groups[0].group_sid,
            "S-1-5-32-544",
        )

    def test_unavailable_membership_is_separate(
        self,
    ):
        administrators = _group(
            available=False,
            error="Access denied.",
        )

        result = (
            analyze_privileged_access_current_state(
                _scan((administrators,))
            )
        )

        self.assertEqual(
            result.direct_memberships,
            (),
        )
        self.assertEqual(
            len(result.membership_unavailable),
            1,
        )
        self.assertEqual(
            result.membership_unavailable[
                0
            ].member_error,
            "Access denied.",
        )

    def test_domain_group_is_preserved_as_direct_member(
        self,
    ):
        domain_group = _member(
            sid="S-1-5-21-9-8-7-2001",
            name=r"DOMAIN\IT-Admins",
            object_class="Group",
            source="ActiveDirectory",
        )

        administrators = _group(
            members=(domain_group,)
        )

        result = (
            analyze_privileged_access_current_state(
                _scan((administrators,))
            )
        )

        membership = (
            result.direct_memberships[0]
        )

        self.assertEqual(
            membership.member.member_name,
            r"DOMAIN\IT-Admins",
        )
        self.assertEqual(
            membership.member.object_class,
            "Group",
        )
        self.assertEqual(
            membership.member.principal_source,
            "ActiveDirectory",
        )

    def test_remote_management_users_is_in_scope(
        self,
    ):
        group = _group(
            sid="S-1-5-32-580",
            name="Remote Management Users",
            members=(_member(),),
        )

        result = (
            analyze_privileged_access_current_state(
                _scan((group,))
            )
        )

        self.assertEqual(
            result.groups[0].group_sid,
            "S-1-5-32-580",
        )
        self.assertEqual(
            result.direct_memberships[
                0
            ].group_sid,
            "S-1-5-32-580",
        )


if __name__ == "__main__":
    unittest.main()
