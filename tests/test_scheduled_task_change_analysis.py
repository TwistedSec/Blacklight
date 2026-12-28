import unittest

from blacklight.core.scheduled_task_change_analysis import (
    ScheduledTaskChangeCategory,
    analyze_scheduled_task_change,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.scheduled_task import (
    ScheduledTaskComparison,
    ScheduledTaskSnapshot,
)


def _task(
    name="ExampleTask",
    *,
    state="Ready",
    enabled=True,
    principal_user="SYSTEM",
    run_level="Highest",
):
    return ScheduledTaskSnapshot(
        task_path="\\Example\\",
        task_name=name,
        state=state,
        author="Example",
        principal_user=principal_user,
        logon_type="ServiceAccount",
        run_level=run_level,
        enabled=enabled,
        hidden=False,
    )


def _comparison(
    status,
    *,
    baseline=None,
    current=None,
    changed_fields=(),
):
    task = current or baseline

    return ScheduledTaskComparison(
        status=status,
        task_path=task.task_path,
        task_name=task.task_name,
        baseline=baseline,
        current=current,
        changed_fields=changed_fields,
    )


class ScheduledTaskChangeAnalysisTests(
    unittest.TestCase
):
    def test_unchanged_task_is_unchanged(self):
        task = _task()

        result = analyze_scheduled_task_change(
            _comparison(
                ComparisonStatus.UNCHANGED,
                baseline=task,
                current=task,
            )
        )

        self.assertEqual(
            result.category,
            ScheduledTaskChangeCategory.UNCHANGED,
        )
        self.assertFalse(
            result.runtime_changed
        )
        self.assertFalse(
            result.configuration_changed
        )

    def test_added_task_is_configuration_relevant(self):
        task = _task()

        result = analyze_scheduled_task_change(
            _comparison(
                ComparisonStatus.ADDED,
                current=task,
            )
        )

        self.assertEqual(
            result.category,
            ScheduledTaskChangeCategory.ADDED,
        )
        self.assertTrue(
            result.configuration_changed
        )

    def test_removed_task_is_configuration_relevant(self):
        task = _task()

        result = analyze_scheduled_task_change(
            _comparison(
                ComparisonStatus.REMOVED,
                baseline=task,
            )
        )

        self.assertEqual(
            result.category,
            ScheduledTaskChangeCategory.REMOVED,
        )
        self.assertTrue(
            result.configuration_changed
        )

    def test_state_change_is_runtime_only(self):
        baseline = _task(
            state="Ready"
        )
        current = _task(
            state="Running"
        )

        result = analyze_scheduled_task_change(
            _comparison(
                ComparisonStatus.MODIFIED,
                baseline=baseline,
                current=current,
                changed_fields=("state",),
            )
        )

        self.assertEqual(
            result.category,
            ScheduledTaskChangeCategory.RUNTIME_ONLY,
        )
        self.assertTrue(
            result.runtime_changed
        )
        self.assertFalse(
            result.configuration_changed
        )

    def test_enabled_change_is_configuration(self):
        baseline = _task(
            enabled=False
        )
        current = _task(
            enabled=True
        )

        result = analyze_scheduled_task_change(
            _comparison(
                ComparisonStatus.MODIFIED,
                baseline=baseline,
                current=current,
                changed_fields=("enabled",),
            )
        )

        self.assertEqual(
            result.category,
            ScheduledTaskChangeCategory.CONFIGURATION,
        )
        self.assertTrue(
            result.configuration_changed
        )

    def test_security_change_is_configuration(self):
        baseline = _task(
            principal_user="Alex",
            run_level="Limited",
        )
        current = _task(
            principal_user="SYSTEM",
            run_level="Highest",
        )

        result = analyze_scheduled_task_change(
            _comparison(
                ComparisonStatus.MODIFIED,
                baseline=baseline,
                current=current,
                changed_fields=(
                    "principal_user",
                    "run_level",
                ),
            )
        )

        self.assertEqual(
            result.category,
            ScheduledTaskChangeCategory.CONFIGURATION,
        )

    def test_mixed_runtime_and_configuration_preserves_both(self):
        baseline = _task(
            state="Ready",
            enabled=False,
        )
        current = _task(
            state="Running",
            enabled=True,
        )

        result = analyze_scheduled_task_change(
            _comparison(
                ComparisonStatus.MODIFIED,
                baseline=baseline,
                current=current,
                changed_fields=(
                    "state",
                    "enabled",
                ),
            )
        )

        self.assertEqual(
            result.category,
            ScheduledTaskChangeCategory.CONFIGURATION,
        )
        self.assertTrue(
            result.runtime_changed
        )
        self.assertTrue(
            result.configuration_changed
        )


if __name__ == "__main__":
    unittest.main()
