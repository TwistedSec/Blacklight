import unittest

from blacklight.models.scheduled_task import (
    ScheduledTaskActionSnapshot,
    ScheduledTaskRepetitionSnapshot,
    ScheduledTaskSnapshot,
    ScheduledTaskTriggerSnapshot,
    ScheduledTaskValueQuerySnapshot,
)


class ScheduledTaskModelTests(unittest.TestCase):
    def test_task_requires_path_and_name(self):
        task = ScheduledTaskSnapshot(
            task_path="\\",
            task_name="ExampleTask",
        )

        self.assertEqual(
            task.task_path,
            "\\",
        )
        self.assertEqual(
            task.task_name,
            "ExampleTask",
        )
        self.assertEqual(
            task.actions,
            (),
        )
        self.assertEqual(
            task.triggers,
            (),
        )

    def test_exec_action_preserves_command_data(self):
        action = ScheduledTaskActionSnapshot(
            action_type="MSFT_TaskExecAction",
            action_id="Action1",
            execute=r"C:\Tools\example.exe",
            arguments="/silent",
            working_directory=r"C:\Tools",
        )

        self.assertEqual(
            action.execute,
            r"C:\Tools\example.exe",
        )
        self.assertEqual(
            action.arguments,
            "/silent",
        )
        self.assertIsNone(
            action.class_id
        )

    def test_com_handler_action_preserves_com_data(self):
        action = ScheduledTaskActionSnapshot(
            action_type=(
                "MSFT_TaskComHandlerAction"
            ),
            action_id="ComAction",
            class_id=(
                "{00000000-0000-0000-0000-000000000001}"
            ),
            data="ExampleData",
        )

        self.assertEqual(
            action.class_id,
            "{00000000-0000-0000-0000-000000000001}",
        )
        self.assertEqual(
            action.data,
            "ExampleData",
        )
        self.assertIsNone(
            action.execute
        )

    def test_trigger_preserves_common_fields(self):
        repetition = (
            ScheduledTaskRepetitionSnapshot(
                interval="PT15M",
                duration="PT1H",
                stop_at_duration_end=True,
            )
        )

        trigger = ScheduledTaskTriggerSnapshot(
            trigger_type="MSFT_TaskTimeTrigger",
            enabled=True,
            start_boundary=(
                "2026-09-27T20:00:00"
            ),
            execution_time_limit="PT1H",
            trigger_id="Trigger1",
            repetition=repetition,
            random_delay="PT5M",
        )

        self.assertTrue(
            trigger.enabled
        )
        self.assertEqual(
            trigger.repetition,
            repetition,
        )
        self.assertEqual(
            trigger.random_delay,
            "PT5M",
        )

    def test_event_trigger_preserves_value_queries(self):
        value_query = (
            ScheduledTaskValueQuerySnapshot(
                name="EventRecordID",
                value=(
                    "Event/System/EventRecordID"
                ),
            )
        )

        trigger = ScheduledTaskTriggerSnapshot(
            trigger_type="MSFT_TaskEventTrigger",
            subscription=(
                "<QueryList>...</QueryList>"
            ),
            value_queries=(value_query,),
        )

        self.assertEqual(
            trigger.value_queries,
            (value_query,),
        )
        self.assertEqual(
            trigger.subscription,
            "<QueryList>...</QueryList>",
        )

    def test_task_preserves_security_and_nested_evidence(self):
        action = ScheduledTaskActionSnapshot(
            action_type="MSFT_TaskExecAction",
            execute=r"C:\Example\task.exe",
        )

        trigger = ScheduledTaskTriggerSnapshot(
            trigger_type="MSFT_TaskLogonTrigger",
            enabled=True,
            user_id="Alex",
        )

        task = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="ExampleTask",
            state="Ready",
            author="Example Author",
            principal_user="SYSTEM",
            logon_type="ServiceAccount",
            run_level="Highest",
            enabled=True,
            hidden=False,
            actions=(action,),
            triggers=(trigger,),
        )

        self.assertEqual(
            task.principal_user,
            "SYSTEM",
        )
        self.assertEqual(
            task.run_level,
            "Highest",
        )
        self.assertEqual(
            task.actions,
            (action,),
        )
        self.assertEqual(
            task.triggers,
            (trigger,),
        )


if __name__ == "__main__":
    unittest.main()
