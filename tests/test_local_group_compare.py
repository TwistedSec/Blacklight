import unittest

from blacklight.core.local_group_compare import (
    compare_local_group,
    compare_local_group_member,
    compare_local_group_sets,
    get_local_group_changes,
    get_local_group_member_changes,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.local_group import (
    LocalGroupMemberSnapshot,
    LocalGroupSnapshot,
)


def _member(
    sid: str,
    *,
    name: str = r"TEST-PC\User",
    object_class: str = "User",
    source: str | None = "Local",
):
    return LocalGroupMemberSnapshot(
        member_name=name,
        member_sid=sid,
        object_class=object_class,
        principal_source=source,
    )


def _group(
    *,
    sid: str = "S-1-5-32-544",
    name: str = "Administrators",
    description: str | None = "Administrators",
    available: bool = True,
    members=(),
    error: str | None = None,
):
    return LocalGroupSnapshot(
        group_name=name,
        group_sid=sid,
        description=description,
        members_available=available,
        members=tuple(members),
        member_error=error,
    )


class LocalGroupComparisonTests(
    unittest.TestCase
):
    def test_identical_group_is_unchanged(self):
        member = _member(
            "S-1-5-21-1-2-3-1001"
        )

        baseline = _group(
            members=(member,)
        )
        current = _group(
            members=(member,)
        )

        result = compare_local_group(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            get_local_group_member_changes(
                result
            ),
            (),
        )

    def test_added_member_is_reported(self):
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

        result = compare_local_group(
            baseline,
            current,
        )

        changes = (
            get_local_group_member_changes(
                result
            )
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            len(changes),
            1,
        )
        self.assertEqual(
            changes[0].status,
            ComparisonStatus.ADDED,
        )
        self.assertEqual(
            changes[0].member_sid,
            sid,
        )

    def test_removed_member_is_reported(self):
        sid = "S-1-5-21-1-2-3-1001"

        baseline = _group(
            members=(
                _member(sid),
            )
        )
        current = _group()

        result = compare_local_group(
            baseline,
            current,
        )

        changes = (
            get_local_group_member_changes(
                result
            )
        )

        self.assertEqual(
            changes[0].status,
            ComparisonStatus.REMOVED,
        )

    def test_same_sid_detail_change_is_modified(
        self,
    ):
        sid = "S-1-5-21-1-2-3-1001"

        baseline = _member(
            sid,
            name=r"TEST-PC\OldName",
            source="Local",
        )
        current = _member(
            sid,
            name=r"TEST-PC\NewName",
            source="Local",
        )

        result = compare_local_group_member(
            baseline,
            current,
            group_sid="S-1-5-32-544",
            group_name="Administrators",
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("member_name",),
        )

    def test_member_identity_is_sid_not_name(
        self,
    ):
        sid = "S-1-5-21-1-2-3-1001"

        baseline = _group(
            members=(
                _member(
                    sid,
                    name=r"TEST-PC\Before",
                ),
            )
        )
        current = _group(
            members=(
                _member(
                    sid,
                    name=r"TEST-PC\After",
                ),
            )
        )

        result = compare_local_group(
            baseline,
            current,
        )

        changes = (
            get_local_group_member_changes(
                result
            )
        )

        self.assertEqual(
            len(changes),
            1,
        )
        self.assertEqual(
            changes[0].status,
            ComparisonStatus.MODIFIED,
        )

    def test_unavailable_baseline_membership_does_not_infer_changes(
        self,
    ):
        baseline = _group(
            available=False,
            error="Access denied.",
        )
        current = _group(
            members=(
                _member(
                    "S-1-5-21-1-2-3-1001"
                ),
            )
        )

        result = compare_local_group(
            baseline,
            current,
        )

        self.assertIsNone(
            result.member_comparisons
        )
        self.assertIsNone(
            get_local_group_member_changes(
                result
            )
        )

    def test_unavailable_current_membership_does_not_infer_removals(
        self,
    ):
        baseline = _group(
            members=(
                _member(
                    "S-1-5-21-1-2-3-1001"
                ),
            )
        )
        current = _group(
            available=False,
            error="Access denied.",
        )

        result = compare_local_group(
            baseline,
            current,
        )

        self.assertIsNone(
            result.member_comparisons
        )
        self.assertNotEqual(
            result.status,
            ComparisonStatus.REMOVED,
        )

    def test_added_group_uses_group_sid_identity(
        self,
    ):
        group = _group()

        results = compare_local_group_sets(
            (),
            (group,),
        )

        self.assertEqual(
            results[0].status,
            ComparisonStatus.ADDED,
        )
        self.assertEqual(
            results[0].group_sid,
            "S-1-5-32-544",
        )

    def test_removed_group_is_reported(
        self,
    ):
        group = _group()

        results = compare_local_group_sets(
            (group,),
            (),
        )

        self.assertEqual(
            results[0].status,
            ComparisonStatus.REMOVED,
        )

    def test_group_rename_is_modified_not_remove_add(
        self,
    ):
        baseline = _group(
            name="Administrators",
        )
        current = _group(
            name="Renamed Administrators",
        )

        results = compare_local_group_sets(
            (baseline,),
            (current,),
        )

        self.assertEqual(
            len(results),
            1,
        )
        self.assertEqual(
            results[0].status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            results[0].changed_fields,
            ("group_name",),
        )

    def test_get_changes_hides_unchanged_groups(
        self,
    ):
        unchanged = _group(
            sid="S-1-5-32-544",
            name="Administrators",
        )
        added = _group(
            sid="S-1-5-32-580",
            name="Remote Management Users",
        )

        comparisons = (
            compare_local_group_sets(
                (unchanged,),
                (unchanged, added),
            )
        )

        changes = get_local_group_changes(
            comparisons
        )

        self.assertEqual(
            len(changes),
            1,
        )
        self.assertEqual(
            changes[0].group_sid,
            "S-1-5-32-580",
        )


if __name__ == "__main__":
    unittest.main()
