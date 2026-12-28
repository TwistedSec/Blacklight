import unittest

from blacklight.core.change_reference import (
    SCHEDULED_TASK_CATEGORY,
)
from blacklight.core.comparison_workflow import (
    build_comparison_workflow_state,
)
from blacklight.core.review_context import (
    comparison_change_references,
)
from blacklight.models.review import (
    ChangeReference,
)
from blacklight.models.scan import (
    CollectionErrorSnapshot,
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.scheduled_task import (
    ScheduledTaskSnapshot,
)


def _metadata(scan_id):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id="bl-machine-test",
        hostname="TEST-PC",
        started_at="2026-10-05T20:00:00-04:00",
        completed_at="2026-10-05T20:01:00-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"TEST-PC\User",
    )


def _task(
    *,
    state="Ready",
    enabled=True,
):
    return ScheduledTaskSnapshot(
        task_path="\\Example\\",
        task_name="ExampleTask",
        state=state,
        author="Example",
        principal_user="SYSTEM",
        logon_type="ServiceAccount",
        run_level="Highest",
        enabled=enabled,
        hidden=False,
    )


def _scan(scan_id, task):
    return ScanSnapshot(
        metadata=_metadata(scan_id),
        scheduled_tasks=(task,),
    )


class ScheduledTaskChangeReferenceTests(
    unittest.TestCase
):
    def test_configuration_change_creates_reference(
        self,
    ):
        baseline = _scan(
            "baseline",
            _task(enabled=False),
        )
        current = _scan(
            "current",
            _task(enabled=True),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertEqual(
            references.scheduled_tasks,
            (
                ChangeReference(
                    category=SCHEDULED_TASK_CATEGORY,
                    identity=(
                        "\\example\\",
                        "exampletask",
                    ),
                ),
            ),
        )

        state = build_comparison_workflow_state(
            baseline,
            current,
        )

        self.assertEqual(
            state.change_count,
            1,
        )


    def test_runtime_only_change_also_counts(
        self,
    ):
        baseline = _scan(
            "baseline",
            _task(state="Ready"),
        )
        current = _scan(
            "current",
            _task(state="Running"),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertEqual(
            len(references.scheduled_tasks),
            1,
        )

        state = build_comparison_workflow_state(
            baseline,
            current,
        )

        self.assertEqual(
            state.change_count,
            1,
        )


    def test_failed_scheduled_task_collection_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="scheduled_tasks",
            error_type="CollectorError",
            message="Collection failed.",
        )

        baseline = ScanSnapshot(
            metadata=_metadata("baseline"),
            scheduled_tasks=(
                _task(),
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata("current"),
            scheduled_tasks=(),
            collection_errors=(error,),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertIsNone(
            references.scheduled_tasks
        )

        state = build_comparison_workflow_state(
            baseline,
            current,
        )

        channels = {
            channel.name: channel
            for channel in state.channels
        }

        self.assertFalse(
            channels["scheduled_tasks"].available
        )


if __name__ == "__main__":
    unittest.main()
