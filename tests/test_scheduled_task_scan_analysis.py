import unittest

from blacklight.core.scheduled_task_change_analysis import (
    ScheduledTaskChangeCategory,
)
from blacklight.core.scheduled_task_scan_analysis import (
    analyze_scheduled_task_scan_change,
    get_scheduled_task_configuration_changes,
    get_scheduled_task_meaningful_changes,
    get_scheduled_task_runtime_changes,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.scheduled_task import (
    ScheduledTaskActionSnapshot,
    ScheduledTaskSnapshot,
)


def _metadata(
    scan_id,
    *,
    machine_id="bl-machine-test",
):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id=machine_id,
        hostname="TEST-PC",
        started_at="2026-09-28T20:00:00-04:00",
        completed_at="2026-09-28T20:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26200",
        windows_build="26200",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"TEST-PC\User",
    )


def _task(
    name="ExampleTask",
    *,
    state="Ready",
    enabled=True,
    actions=(),
):
    return ScheduledTaskSnapshot(
        task_path="\\Example\\",
        task_name=name,
        state=state,
        author="Example",
        principal_user="SYSTEM",
        logon_type="ServiceAccount",
        run_level="Highest",
        enabled=enabled,
        hidden=False,
        actions=actions,
    )


def _scan(
    scan_id,
    *,
    tasks=(),
    machine_id="bl-machine-test",
):
    return ScanSnapshot(
        metadata=_metadata(
            scan_id,
            machine_id=machine_id,
        ),
        scheduled_tasks=tasks,
    )


class ScheduledTaskScanAnalysisTests(
    unittest.TestCase
):
    def test_stable_task_is_unchanged(self):
        task = _task()

        changes = analyze_scheduled_task_scan_change(
            _scan(
                "baseline",
                tasks=(task,),
            ),
            _scan(
                "current",
                tasks=(task,),
            ),
        )

        self.assertEqual(
            changes[0].analysis.category,
            ScheduledTaskChangeCategory.UNCHANGED,
        )

    def test_state_change_is_runtime_only(self):
        changes = analyze_scheduled_task_scan_change(
            _scan(
                "baseline",
                tasks=(
                    _task(
                        state="Ready"
                    ),
                ),
            ),
            _scan(
                "current",
                tasks=(
                    _task(
                        state="Running"
                    ),
                ),
            ),
        )

        runtime = (
            get_scheduled_task_runtime_changes(
                changes
            )
        )

        self.assertEqual(len(runtime), 1)
        self.assertEqual(
            runtime[0].comparison.changed_fields,
            ("state",),
        )

    def test_enabled_change_is_configuration(self):
        changes = analyze_scheduled_task_scan_change(
            _scan(
                "baseline",
                tasks=(
                    _task(
                        enabled=False
                    ),
                ),
            ),
            _scan(
                "current",
                tasks=(
                    _task(
                        enabled=True
                    ),
                ),
            ),
        )

        configuration = (
            get_scheduled_task_configuration_changes(
                changes
            )
        )

        self.assertEqual(
            len(configuration),
            1,
        )
        self.assertEqual(
            configuration[0].analysis.category,
            ScheduledTaskChangeCategory.CONFIGURATION,
        )

    def test_action_change_is_configuration(self):
        before_action = ScheduledTaskActionSnapshot(
            action_type="MSFT_TaskExecAction",
            execute=r"C:\Old.exe",
        )

        after_action = ScheduledTaskActionSnapshot(
            action_type="MSFT_TaskExecAction",
            execute=r"C:\New.exe",
        )

        changes = analyze_scheduled_task_scan_change(
            _scan(
                "baseline",
                tasks=(
                    _task(
                        actions=(before_action,)
                    ),
                ),
            ),
            _scan(
                "current",
                tasks=(
                    _task(
                        actions=(after_action,)
                    ),
                ),
            ),
        )

        configuration = (
            get_scheduled_task_configuration_changes(
                changes
            )
        )

        self.assertEqual(
            len(configuration),
            1,
        )
        self.assertEqual(
            configuration[0].comparison.changed_fields,
            ("actions",),
        )

    def test_added_task_is_configuration_change(self):
        task = _task()

        changes = analyze_scheduled_task_scan_change(
            _scan("baseline"),
            _scan(
                "current",
                tasks=(task,),
            ),
        )

        configuration = (
            get_scheduled_task_configuration_changes(
                changes
            )
        )

        self.assertEqual(
            configuration[0].analysis.category,
            ScheduledTaskChangeCategory.ADDED,
        )

    def test_meaningful_filter_hides_unchanged(self):
        stable = _task("Stable")
        added = _task("Added")

        changes = analyze_scheduled_task_scan_change(
            _scan(
                "baseline",
                tasks=(stable,),
            ),
            _scan(
                "current",
                tasks=(
                    stable,
                    added,
                ),
            ),
        )

        meaningful = (
            get_scheduled_task_meaningful_changes(
                changes
            )
        )

        self.assertEqual(
            len(meaningful),
            1,
        )
        self.assertEqual(
            meaningful[0].comparison.task_name,
            "Added",
        )

    def test_different_machine_ids_are_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "same machine",
        ):
            analyze_scheduled_task_scan_change(
                _scan(
                    "baseline",
                    machine_id="machine-one",
                ),
                _scan(
                    "current",
                    machine_id="machine-two",
                ),
            )


if __name__ == "__main__":
    unittest.main()
