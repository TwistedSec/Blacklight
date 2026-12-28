import unittest

from blacklight.core.scheduled_task_compare import (
    compare_scheduled_task,
    compare_scheduled_task_sets,
    get_scheduled_task_changes,
    summarize_scheduled_task_comparisons,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.scheduled_task import (
    ScheduledTaskActionSnapshot,
    ScheduledTaskSnapshot,
    ScheduledTaskTriggerSnapshot,
)


def _task(
    name="ExampleTask",
    *,
    path="\\Example\\",
    state="Ready",
    principal_user="SYSTEM",
    run_level="Highest",
    enabled=True,
    hidden=False,
    actions=(),
    triggers=(),
):
    return ScheduledTaskSnapshot(
        task_path=path,
        task_name=name,
        state=state,
        author="Example",
        principal_user=principal_user,
        logon_type="ServiceAccount",
        run_level=run_level,
        enabled=enabled,
        hidden=hidden,
        actions=actions,
        triggers=triggers,
    )


class ScheduledTaskComparisonTests(
    unittest.TestCase
):
    def test_identical_task_is_unchanged(self):
        task = _task()

        result = compare_scheduled_task(
            task,
            task,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            result.changed_fields,
            (),
        )

    def test_state_change_is_preserved(self):
        baseline = _task(
            state="Ready"
        )
        current = _task(
            state="Running"
        )

        result = compare_scheduled_task(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("state",),
        )

    def test_action_change_is_detected(self):
        baseline = _task(
            actions=(
                ScheduledTaskActionSnapshot(
                    action_type=(
                        "MSFT_TaskExecAction"
                    ),
                    execute=r"C:\Old.exe",
                ),
            )
        )

        current = _task(
            actions=(
                ScheduledTaskActionSnapshot(
                    action_type=(
                        "MSFT_TaskExecAction"
                    ),
                    execute=r"C:\New.exe",
                ),
            )
        )

        result = compare_scheduled_task(
            baseline,
            current,
        )

        self.assertEqual(
            result.changed_fields,
            ("actions",),
        )

    def test_trigger_change_is_detected(self):
        baseline = _task(
            triggers=(
                ScheduledTaskTriggerSnapshot(
                    trigger_type=(
                        "MSFT_TaskLogonTrigger"
                    ),
                    user_id="UserA",
                ),
            )
        )

        current = _task(
            triggers=(
                ScheduledTaskTriggerSnapshot(
                    trigger_type=(
                        "MSFT_TaskLogonTrigger"
                    ),
                    user_id="UserB",
                ),
            )
        )

        result = compare_scheduled_task(
            baseline,
            current,
        )

        self.assertEqual(
            result.changed_fields,
            ("triggers",),
        )

    def test_security_change_is_detected(self):
        baseline = _task(
            principal_user="Alex",
            run_level="Limited",
        )
        current = _task(
            principal_user="SYSTEM",
            run_level="Highest",
        )

        result = compare_scheduled_task(
            baseline,
            current,
        )

        self.assertEqual(
            result.changed_fields,
            (
                "principal_user",
                "run_level",
            ),
        )

    def test_added_task_is_detected(self):
        current = _task()

        results = compare_scheduled_task_sets(
            (),
            (current,),
        )

        self.assertEqual(
            results[0].status,
            ComparisonStatus.ADDED,
        )

    def test_removed_task_is_detected(self):
        baseline = _task()

        results = compare_scheduled_task_sets(
            (baseline,),
            (),
        )

        self.assertEqual(
            results[0].status,
            ComparisonStatus.REMOVED,
        )

    def test_duplicate_identity_is_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "Duplicate scheduled task identity",
        ):
            compare_scheduled_task_sets(
                (
                    _task(
                        name="Example"
                    ),
                    _task(
                        name="EXAMPLE"
                    ),
                ),
                (),
            )

    def test_mismatched_identity_is_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "identities must match",
        ):
            compare_scheduled_task(
                _task(name="One"),
                _task(name="Two"),
            )

    def test_summary_and_change_filter(self):
        stable = _task("Stable")
        removed = _task("Removed")
        added = _task("Added")

        before = _task(
            "Modified",
            enabled=False,
        )
        after = _task(
            "Modified",
            enabled=True,
        )

        comparisons = (
            compare_scheduled_task_sets(
                (
                    stable,
                    removed,
                    before,
                ),
                (
                    stable,
                    added,
                    after,
                ),
            )
        )

        summary = (
            summarize_scheduled_task_comparisons(
                comparisons
            )
        )

        self.assertEqual(summary.added, 1)
        self.assertEqual(summary.removed, 1)
        self.assertEqual(summary.modified, 1)
        self.assertEqual(summary.unchanged, 1)

        changes = get_scheduled_task_changes(
            comparisons
        )

        self.assertEqual(
            len(changes),
            3,
        )


if __name__ == "__main__":
    unittest.main()
