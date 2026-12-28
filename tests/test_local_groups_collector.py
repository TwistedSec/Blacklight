import unittest

from blacklight.collectors.local_groups import (
    LocalGroupCollectorError,
    _parse_collection,
)


def _member(
    *,
    name=r"DESKTOP-TEST\Alex",
    sid="S-1-5-21-1-2-3-1001",
    object_class="User",
    source="MicrosoftAccount",
):
    return {
        "MemberName": name,
        "MemberSid": sid,
        "ObjectClass": object_class,
        "PrincipalSource": source,
    }


def _group(
    *,
    name="Administrators",
    sid="S-1-5-32-544",
    available=True,
    members=None,
    error=None,
):
    if members is None:
        members = []

    return {
        "GroupName": name,
        "GroupSid": sid,
        "Description": "Test group",
        "MembersAvailable": available,
        "MemberError": error,
        "Members": members,
    }


class LocalGroupCollectorTests(
    unittest.TestCase
):
    def test_parses_member_identity_and_source(
        self,
    ):
        groups = _parse_collection(
            {
                "Groups": [
                    _group(
                        members=[
                            _member()
                        ]
                    )
                ]
            }
        )

        member = groups[0].members[0]

        self.assertEqual(
            member.member_name,
            r"DESKTOP-TEST\Alex",
        )
        self.assertEqual(
            member.member_sid,
            "S-1-5-21-1-2-3-1001",
        )
        self.assertEqual(
            member.object_class,
            "User",
        )
        self.assertEqual(
            member.principal_source,
            "MicrosoftAccount",
        )

    def test_empty_membership_is_available_empty(
        self,
    ):
        groups = _parse_collection(
            {
                "Groups": [
                    _group()
                ]
            }
        )

        self.assertTrue(
            groups[0].members_available
        )
        self.assertEqual(
            groups[0].members,
            (),
        )
        self.assertIsNone(
            groups[0].member_error
        )

    def test_member_failure_is_preserved(
        self,
    ):
        groups = _parse_collection(
            {
                "Groups": [
                    _group(
                        available=False,
                        error="Access denied.",
                    )
                ]
            }
        )

        group = groups[0]

        self.assertFalse(
            group.members_available
        )
        self.assertEqual(
            group.members,
            (),
        )
        self.assertEqual(
            group.member_error,
            "Access denied.",
        )

    def test_unavailable_members_cannot_contain_members(
        self,
    ):
        with self.assertRaises(
            LocalGroupCollectorError
        ):
            _parse_collection(
                {
                    "Groups": [
                        _group(
                            available=False,
                            members=[
                                _member()
                            ],
                            error="Failure",
                        )
                    ]
                }
            )

    def test_unavailable_members_require_error(
        self,
    ):
        with self.assertRaises(
            LocalGroupCollectorError
        ):
            _parse_collection(
                {
                    "Groups": [
                        _group(
                            available=False,
                        )
                    ]
                }
            )

    def test_available_members_reject_error(
        self,
    ):
        with self.assertRaises(
            LocalGroupCollectorError
        ):
            _parse_collection(
                {
                    "Groups": [
                        _group(
                            error="Unexpected",
                        )
                    ]
                }
            )

    def test_duplicate_group_sid_rejected(
        self,
    ):
        with self.assertRaises(
            LocalGroupCollectorError
        ):
            _parse_collection(
                {
                    "Groups": [
                        _group(
                            name="One"
                        ),
                        _group(
                            name="Two"
                        ),
                    ]
                }
            )

    def test_duplicate_member_sid_rejected(
        self,
    ):
        member = _member()

        with self.assertRaises(
            LocalGroupCollectorError
        ):
            _parse_collection(
                {
                    "Groups": [
                        _group(
                            members=[
                                member,
                                dict(member),
                            ]
                        )
                    ]
                }
            )

    def test_missing_member_sid_rejected(
        self,
    ):
        member = _member()
        member["MemberSid"] = None

        with self.assertRaises(
            LocalGroupCollectorError
        ):
            _parse_collection(
                {
                    "Groups": [
                        _group(
                            members=[
                                member
                            ]
                        )
                    ]
                }
            )


if __name__ == "__main__":
    unittest.main()
