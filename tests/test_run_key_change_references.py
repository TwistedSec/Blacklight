import unittest

from blacklight.core.change_reference import (
    RUN_KEY_CATEGORY,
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
from blacklight.models.run_key import (
    RunKeySnapshot,
)
from blacklight.models.scan import (
    CollectionErrorSnapshot,
    ScanMetadata,
    ScanSnapshot,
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


def _entry(value_data):
    return RunKeySnapshot(
        scope="Machine",
        key_name="Run",
        value_name="Example",
        value_data=value_data,
        value_type="String",
        registry_view="Registry64",
    )


def _scan(scan_id, entry):
    return ScanSnapshot(
        metadata=_metadata(scan_id),
        run_keys=(entry,),
    )


class RunKeyChangeReferenceTests(
    unittest.TestCase
):
    def test_modified_run_key_creates_change_reference(
        self,
    ):
        baseline = _scan(
            "baseline",
            _entry(r"C:\Old.exe"),
        )
        current = _scan(
            "current",
            _entry(r"C:\New.exe"),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertEqual(
            references.run_keys,
            (
                ChangeReference(
                    category=RUN_KEY_CATEGORY,
                    identity=(
                        "machine",
                        "<none>",
                        "registry64",
                        "run",
                        "example",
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


    def test_failed_run_key_collection_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="run_keys",
            error_type="CollectorError",
            message="Collection failed.",
        )

        baseline = ScanSnapshot(
            metadata=_metadata("baseline"),
            run_keys=(
                _entry(r"C:\Old.exe"),
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata("current"),
            run_keys=(),
            collection_errors=(error,),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertIsNone(
            references.run_keys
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
            channels["run_keys"].available
        )


if __name__ == "__main__":
    unittest.main()
