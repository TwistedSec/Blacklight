import json
import unittest
from unittest.mock import patch

from blacklight.collectors.scheduled_tasks import (
    ScheduledTaskCollectorError,
    collect_scheduled_tasks,
)


def _result(
    stdout="",
    *,
    stderr="",
    returncode=0,
):
    class Result:
        pass

    result = Result()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode

    return result


def _task(**overrides):
    data = {
        "TaskPath": "\\Example\\",
        "TaskName": "ExampleTask",
        "State": "Ready",
        "Author": "Example Author",
        "PrincipalUser": "SYSTEM",
        "LogonType": "ServiceAccount",
        "RunLevel": "Highest",
        "Enabled": True,
        "Hidden": False,
        "Actions": [],
        "Triggers": [],
    }

    data.update(overrides)
    return data


class ScheduledTaskCollectorTests(unittest.TestCase):
    @patch(
        "blacklight.collectors.scheduled_tasks."
        "subprocess.run"
    )
    def test_exec_action_is_converted(
        self,
        mock_run,
    ):
        record = _task(
            Actions=[
                {
                    "ActionType": "MSFT_TaskExecAction",
                    "ActionId": "Action1",
                    "Execute": r"C:\Tools\example.exe",
                    "Arguments": "/silent",
                    "WorkingDirectory": r"C:\Tools",
                    "ClassId": None,
                    "Data": None,
                }
            ]
        )

        mock_run.return_value = _result(
            json.dumps(record)
        )

        task = collect_scheduled_tasks()[0]
        action = task.actions[0]

        self.assertEqual(
            action.execute,
            r"C:\Tools\example.exe",
        )
        self.assertEqual(
            action.arguments,
            "/silent",
        )

    @patch(
        "blacklight.collectors.scheduled_tasks."
        "subprocess.run"
    )
    def test_com_handler_action_is_converted(
        self,
        mock_run,
    ):
        record = _task(
            Actions=[
                {
                    "ActionType":
                        "MSFT_TaskComHandlerAction",
                    "ActionId": None,
                    "Execute": None,
                    "Arguments": None,
                    "WorkingDirectory": None,
                    "ClassId": "{TEST-CLSID}",
                    "Data": "Example",
                }
            ]
        )

        mock_run.return_value = _result(
            json.dumps(record)
        )

        action = (
            collect_scheduled_tasks()[0]
            .actions[0]
        )

        self.assertEqual(
            action.class_id,
            "{TEST-CLSID}",
        )
        self.assertEqual(
            action.data,
            "Example",
        )

    @patch(
        "blacklight.collectors.scheduled_tasks."
        "subprocess.run"
    )
    def test_trigger_repetition_is_converted(
        self,
        mock_run,
    ):
        record = _task(
            Triggers=[
                {
                    "TriggerType":
                        "MSFT_TaskTimeTrigger",
                    "Enabled": True,
                    "StartBoundary":
                        "2026-09-27T20:00:00",
                    "EndBoundary": None,
                    "ExecutionTimeLimit": "PT1H",
                    "TriggerId": "Trigger1",
                    "Repetition": {
                        "Interval": "PT15M",
                        "Duration": "PT1H",
                        "StopAtDurationEnd": True,
                    },
                    "Delay": None,
                    "RandomDelay": "PT5M",
                    "UserId": None,
                    "Subscription": None,
                    "ValueQueries": [],
                    "StateChange": None,
                    "DaysInterval": None,
                    "DaysOfWeek": None,
                    "WeeksInterval": None,
                }
            ]
        )

        mock_run.return_value = _result(
            json.dumps(record)
        )

        trigger = (
            collect_scheduled_tasks()[0]
            .triggers[0]
        )

        self.assertEqual(
            trigger.repetition.interval,
            "PT15M",
        )
        self.assertTrue(
            trigger.repetition.stop_at_duration_end
        )
        self.assertEqual(
            trigger.random_delay,
            "PT5M",
        )

    @patch(
        "blacklight.collectors.scheduled_tasks."
        "subprocess.run"
    )
    def test_event_value_query_is_converted(
        self,
        mock_run,
    ):
        record = _task(
            Triggers=[
                {
                    "TriggerType":
                        "MSFT_TaskEventTrigger",
                    "ValueQueries": [
                        {
                            "Name": "EventRecordID",
                            "Value":
                                "Event/System/EventRecordID",
                        }
                    ],
                }
            ]
        )

        mock_run.return_value = _result(
            json.dumps(record)
        )

        trigger = (
            collect_scheduled_tasks()[0]
            .triggers[0]
        )

        self.assertEqual(
            trigger.value_queries[0].name,
            "EventRecordID",
        )

    @patch(
        "blacklight.collectors.scheduled_tasks."
        "subprocess.run"
    )
    def test_blank_optional_strings_become_none(
        self,
        mock_run,
    ):
        record = _task(
            Author="",
            PrincipalUser=" ",
        )

        mock_run.return_value = _result(
            json.dumps(record)
        )

        task = collect_scheduled_tasks()[0]

        self.assertIsNone(task.author)
        self.assertIsNone(task.principal_user)

    @patch(
        "blacklight.collectors.scheduled_tasks."
        "subprocess.run"
    )
    def test_missing_task_path_is_rejected(
        self,
        mock_run,
    ):
        record = _task()
        record["TaskPath"] = None

        mock_run.return_value = _result(
            json.dumps(record)
        )

        with self.assertRaises(
            ScheduledTaskCollectorError
        ):
            collect_scheduled_tasks()

    @patch(
        "blacklight.collectors.scheduled_tasks."
        "subprocess.run"
    )
    def test_missing_task_name_is_rejected(
        self,
        mock_run,
    ):
        record = _task()
        record["TaskName"] = ""

        mock_run.return_value = _result(
            json.dumps(record)
        )

        with self.assertRaises(
            ScheduledTaskCollectorError
        ):
            collect_scheduled_tasks()

    @patch(
        "blacklight.collectors.scheduled_tasks."
        "subprocess.run"
    )
    def test_boolean_days_interval_is_rejected(
        self,
        mock_run,
    ):
        record = _task(
            Triggers=[
                {
                    "TriggerType":
                        "MSFT_TaskDailyTrigger",
                    "DaysInterval": True,
                }
            ]
        )

        mock_run.return_value = _result(
            json.dumps(record)
        )

        with self.assertRaises(
            ScheduledTaskCollectorError
        ):
            collect_scheduled_tasks()

    @patch(
        "blacklight.collectors.scheduled_tasks."
        "subprocess.run"
    )
    def test_non_boolean_enabled_is_rejected(
        self,
        mock_run,
    ):
        record = _task(
            Enabled="True"
        )

        mock_run.return_value = _result(
            json.dumps(record)
        )

        with self.assertRaises(
            ScheduledTaskCollectorError
        ):
            collect_scheduled_tasks()

    @patch(
        "blacklight.collectors.scheduled_tasks."
        "subprocess.run"
    )
    def test_multiple_tasks_are_sorted(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            json.dumps(
                [
                    _task(
                        TaskPath="\\Z\\",
                        TaskName="Second",
                    ),
                    _task(
                        TaskPath="\\A\\",
                        TaskName="First",
                    ),
                ]
            )
        )

        tasks = collect_scheduled_tasks()

        self.assertEqual(
            tasks[0].task_name,
            "First",
        )
        self.assertEqual(
            tasks[1].task_name,
            "Second",
        )

    @patch(
        "blacklight.collectors.scheduled_tasks."
        "subprocess.run"
    )
    def test_empty_output_returns_empty_tuple(
        self,
        mock_run,
    ):
        mock_run.return_value = _result("")

        self.assertEqual(
            collect_scheduled_tasks(),
            (),
        )

    @patch(
        "blacklight.collectors.scheduled_tasks."
        "subprocess.run"
    )
    def test_invalid_json_is_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            "not-json"
        )

        with self.assertRaises(
            ScheduledTaskCollectorError
        ):
            collect_scheduled_tasks()

    @patch(
        "blacklight.collectors.scheduled_tasks."
        "subprocess.run"
    )
    def test_nonzero_exit_is_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _result(
            "",
            stderr="Get-ScheduledTask failed",
            returncode=1,
        )

        with self.assertRaisesRegex(
            ScheduledTaskCollectorError,
            "Get-ScheduledTask failed",
        ):
            collect_scheduled_tasks()

    @patch(
        "blacklight.collectors.scheduled_tasks."
        "subprocess.run",
        side_effect=OSError("missing"),
    )
    def test_launch_failure_is_wrapped(
        self,
        mock_run,
    ):
        with self.assertRaises(
            ScheduledTaskCollectorError
        ):
            collect_scheduled_tasks()


if __name__ == "__main__":
    unittest.main()
