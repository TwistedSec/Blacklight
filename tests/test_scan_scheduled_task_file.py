import unittest

from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.scheduled_task import (
    ScheduledTaskActionSnapshot,
    ScheduledTaskRepetitionSnapshot,
    ScheduledTaskSnapshot,
    ScheduledTaskTriggerSnapshot,
    ScheduledTaskValueQuerySnapshot,
)
from blacklight.storage.scan_file import (
    ScanFileError,
    scan_from_dict,
    scan_to_dict,
)


def _metadata():
    return ScanMetadata(
        scan_id="task-file-test",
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


class ScanScheduledTaskFileTests(unittest.TestCase):
    def test_exec_task_round_trip(self):
        task = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="ExampleTask",
            state="Ready",
            principal_user="SYSTEM",
            logon_type="ServiceAccount",
            run_level="Highest",
            enabled=True,
            hidden=False,
            actions=(
                ScheduledTaskActionSnapshot(
                    action_type=(
                        "MSFT_TaskExecAction"
                    ),
                    execute=(
                        r"C:\Tools\example.exe"
                    ),
                    arguments="/silent",
                ),
            ),
        )

        original = ScanSnapshot(
            metadata=_metadata(),
            scheduled_tasks=(task,),
        )

        restored = scan_from_dict(
            scan_to_dict(original)
        )

        self.assertEqual(
            restored,
            original,
        )

    def test_com_handler_task_round_trip(self):
        task = ScheduledTaskSnapshot(
            task_path="\\Microsoft\\",
            task_name="ComTask",
            actions=(
                ScheduledTaskActionSnapshot(
                    action_type=(
                        "MSFT_TaskComHandlerAction"
                    ),
                    class_id="{TEST-CLSID}",
                    data="/RuntimeWide",
                ),
            ),
        )

        original = ScanSnapshot(
            metadata=_metadata(),
            scheduled_tasks=(task,),
        )

        restored = scan_from_dict(
            scan_to_dict(original)
        )

        self.assertEqual(
            restored.scheduled_tasks,
            (task,),
        )

    def test_nested_trigger_round_trip(self):
        repetition = (
            ScheduledTaskRepetitionSnapshot(
                interval="PT15M",
                duration="PT1H",
                stop_at_duration_end=False,
            )
        )

        query = ScheduledTaskValueQuerySnapshot(
            name="EventRecordID",
            value="Event/System/EventRecordID",
        )

        trigger = ScheduledTaskTriggerSnapshot(
            trigger_type=(
                "MSFT_TaskEventTrigger"
            ),
            enabled=True,
            start_boundary=(
                "2026-09-27T20:00:00"
            ),
            execution_time_limit="PT1H",
            trigger_id="EventTrigger",
            repetition=repetition,
            delay="PT1S",
            subscription="<QueryList />",
            value_queries=(query,),
        )

        task = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="EventTask",
            triggers=(trigger,),
        )

        original = ScanSnapshot(
            metadata=_metadata(),
            scheduled_tasks=(task,),
        )

        restored = scan_from_dict(
            scan_to_dict(original)
        )

        self.assertEqual(
            restored.scheduled_tasks,
            (task,),
        )

    def test_legacy_scan_defaults_tasks_to_empty(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        del data["scheduled_tasks"]

        restored = scan_from_dict(data)

        self.assertEqual(
            restored.scheduled_tasks,
            (),
        )

    def test_scheduled_tasks_must_be_collection(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        data["scheduled_tasks"] = "Task"

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_missing_task_name_is_rejected(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        data["scheduled_tasks"] = [
            {
                "task_path": "\\",
                "task_name": "",
            }
        ]

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_boolean_days_interval_is_rejected(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        data["scheduled_tasks"] = [
            {
                "task_path": "\\",
                "task_name": "BadTask",
                "triggers": [
                    {
                        "trigger_type":
                            "MSFT_TaskDailyTrigger",
                        "days_interval": True,
                    }
                ],
            }
        ]

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)


if __name__ == "__main__":
    unittest.main()
