import unittest

from blacklight.models.local_group import (
    LocalGroupMemberSnapshot,
    LocalGroupSnapshot,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.reporting.current_state_report import (
    build_current_state_report,
)


def _metadata():
    return ScanMetadata(
        scan_id="scan-report-privileged",
        machine_id="machine-report-001",
        hostname="REPORT-PC",
        started_at=(
            "2026-10-02T20:00:00-04:00"
        ),
        completed_at=(
            "2026-10-02T20:00:10-04:00"
        ),
        blacklight_version="0.1.0",
        windows_name="Windows 11 Pro",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"REPORT-PC\Tech",
    )


def _member(
    *,
    sid="S-1-5-21-1-2-3-1001",
    name=r"REPORT-PC\Alex",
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


def _report(groups):
    return build_current_state_report(
        ScanSnapshot(
            metadata=_metadata(),
            local_groups=groups,
        )
    )


def _section(document):
    return next(
        section
        for section in document.sections
        if section.title
        == "Privileged Access"
    )


def _fields(section):
    return {
        field.label: field.value
        for field in section.fields
    }


class PrivilegedAccessReportTests(
    unittest.TestCase
):
    def test_section_is_present(self):
        section = _section(
            _report(())
        )

        self.assertEqual(
            section.title,
            "Privileged Access",
        )

    def test_unavailable_channel_is_not_empty_state(
        self,
    ):
        section = _section(
            _report(None)
        )
        fields = _fields(section)

        self.assertEqual(
            fields["Evidence available"],
            "No",
        )
        self.assertEqual(
            fields["Direct memberships"],
            "Unavailable",
        )

    def test_unavailable_channel_has_no_tables(
        self,
    ):
        section = _section(
            _report(None)
        )

        self.assertEqual(
            section.tables,
            (),
        )

    def test_unavailable_channel_has_absence_warning(
        self,
    ):
        section = _section(
            _report(None)
        )

        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )

    def test_successful_empty_collection_reports_zero(
        self,
    ):
        section = _section(
            _report(())
        )
        fields = _fields(section)

        self.assertEqual(
            fields["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            fields["Privileged groups observed"],
            "0",
        )
        self.assertEqual(
            fields["Direct memberships"],
            "0",
        )

    def test_direct_administrator_member_is_reported(
        self,
    ):
        group = _group(
            members=(_member(),)
        )

        section = _section(
            _report((group,))
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].rows[0],
            (
                "Administrators",
                "S-1-5-32-544",
                r"REPORT-PC\Alex",
                "S-1-5-21-1-2-3-1001",
                "User",
                "Local",
            ),
        )

    def test_principal_source_unavailable_is_explicit(
        self,
    ):
        group = _group(
            members=(
                _member(
                    source=None
                ),
            )
        )

        section = _section(
            _report((group,))
        )

        self.assertEqual(
            section.tables[0].rows[0][-1],
            "Unavailable",
        )

    def test_domain_group_is_preserved_as_direct_principal(
        self,
    ):
        member = _member(
            sid="S-1-5-21-9-8-7-2001",
            name=r"DOMAIN\IT-Admins",
            object_class="Group",
            source="ActiveDirectory",
        )

        section = _section(
            _report(
                (
                    _group(
                        members=(member,)
                    ),
                )
            )
        )

        row = section.tables[0].rows[0]

        self.assertEqual(
            row[2],
            r"DOMAIN\IT-Admins",
        )
        self.assertEqual(
            row[4],
            "Group",
        )
        self.assertEqual(
            row[5],
            "ActiveDirectory",
        )

    def test_non_privileged_group_is_not_reported(
        self,
    ):
        users = _group(
            sid="S-1-5-32-545",
            name="Users",
            members=(_member(),),
        )

        section = _section(
            _report((users,))
        )
        fields = _fields(section)

        self.assertEqual(
            fields["Privileged groups observed"],
            "0",
        )
        self.assertEqual(
            section.tables,
            (),
        )

    def test_remote_management_users_is_reported(
        self,
    ):
        group = _group(
            sid="S-1-5-32-580",
            name="Remote Management Users",
            members=(_member(),),
        )

        section = _section(
            _report((group,))
        )

        self.assertEqual(
            section.tables[0].rows[0][1],
            "S-1-5-32-580",
        )

    def test_membership_query_failure_is_separate_table(
        self,
    ):
        group = _group(
            available=False,
            error="Access denied.",
        )

        section = _section(
            _report((group,))
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Group",
                "Group SID",
                "Membership evidence",
                "Collection error",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "Administrators",
                    "S-1-5-32-544",
                    "Unavailable",
                    "Access denied.",
                ),
            ),
        )

    def test_available_and_unavailable_membership_tables_coexist(
        self,
    ):
        administrators = _group(
            members=(_member(),)
        )

        remote = _group(
            sid="S-1-5-32-580",
            name="Remote Management Users",
            available=False,
            error="Access denied.",
        )

        section = _section(
            _report(
                (
                    administrators,
                    remote,
                )
            )
        )

        self.assertEqual(
            len(section.tables),
            2,
        )

        fields = _fields(section)

        self.assertEqual(
            fields["Direct memberships"],
            "1",
        )
        self.assertEqual(
            fields[
                "Membership queries unavailable"
            ],
            "1",
        )

    def test_report_states_direct_only_scope(
        self,
    ):
        section = _section(
            _report(())
        )

        self.assertIn(
            (
                "Only direct local group membership "
                "is shown. Nested domain membership "
                "is not expanded."
            ),
            section.notes,
        )


if __name__ == "__main__":
    unittest.main()
