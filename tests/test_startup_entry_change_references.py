import unittest

from blacklight.core.change_reference import (
    STARTUP_ENTRY_CATEGORY,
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
from blacklight.models.startup_entry import (
    StartupEntrySnapshot,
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


def _entry(target):
    return StartupEntrySnapshot(
        scope="Common",
        folder_path=r"C:\ProgramData\Startup",
        entry_name="Example.lnk",
        entry_path=r"C:\ProgramData\Startup\Example.lnk",
        extension=".lnk",
        shortcut_target=target,
    )


def _scan(scan_id, entry):
    return ScanSnapshot(
        metadata=_metadata(scan_id),
        startup_entries=(entry,),
    )


class StartupEntryChangeReferenceTests(
    unittest.TestCase
):
    def test_modified_startup_entry_creates_change_reference(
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
            references.startup_entries,
            (
                ChangeReference(
                    category=STARTUP_ENTRY_CATEGORY,
                    identity=(
                        "common",
                        "<none>",
                        r"c:\programdata\startup\example.lnk",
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


    def test_failed_startup_collection_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="startup_entries",
            error_type="CollectorError",
            message="Collection failed.",
        )

        baseline = ScanSnapshot(
            metadata=_metadata("baseline"),
            startup_entries=(
                _entry(r"C:\Old.exe"),
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata("current"),
            startup_entries=(),
            collection_errors=(error,),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertIsNone(
            references.startup_entries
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
            channels["startup_entries"].available
        )


if __name__ == "__main__":
    unittest.main()
