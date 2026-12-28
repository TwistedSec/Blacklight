import unittest

from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.scheduled_task import (
    ScheduledTaskActionSnapshot,
    ScheduledTaskSnapshot,
)


def _metadata() -> ScanMetadata:
    return ScanMetadata(
        scan_id="scheduled-task-test",
        machine_id="machine-test-001",
        hostname="BLACKLIGHT-TEST",
        started_at="2026-09-27T20:00:00-04:00",
        completed_at="2026-09-27T20:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26200",
        windows_build="26200",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"BLACKLIGHT-TEST\Alex",
    )


class ScanScheduledTaskTests(unittest.TestCase):
    def test_scheduled_tasks_default_to_empty_tuple(self):
        scan = ScanSnapshot(
            metadata=_metadata()
        )

        self.assertEqual(
            scan.scheduled_tasks,
            (),
        )

    def test_scheduled_tasks_are_stored(self):
        action = ScheduledTaskActionSnapshot(
            action_type="MSFT_TaskExecAction",
            execute=r"C:\Tools\example.exe",
            arguments="/silent",
        )

        task = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="ExampleTask",
            state="Ready",
            principal_user="SYSTEM",
            logon_type="ServiceAccount",
            run_level="Highest",
            enabled=True,
            hidden=False,
            actions=(action,),
        )

        scan = ScanSnapshot(
            metadata=_metadata(),
            scheduled_tasks=(task,),
        )

        self.assertEqual(
            scan.scheduled_tasks,
            (task,),
        )


if __name__ == "__main__":
    unittest.main()
