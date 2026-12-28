import unittest

from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.startup_entry import (
    StartupEntrySnapshot,
)
from blacklight.storage.scan_file import (
    ScanFileError,
    scan_from_dict,
    scan_to_dict,
)


def _metadata():
    return ScanMetadata(
        scan_id="startup-file-test",
        machine_id="machine-test-001",
        hostname="BLACKLIGHT-TEST",
        started_at="2026-09-28T20:00:00-04:00",
        completed_at="2026-09-28T20:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26200",
        windows_build="26200",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"BLACKLIGHT-TEST\Alex",
    )


class ScanStartupEntryFileTests(
    unittest.TestCase
):
    def test_common_shortcut_round_trip(self):
        entry = StartupEntrySnapshot(
            scope="Common",
            folder_path=r"C:\ProgramData\Startup",
            entry_name="Example.lnk",
            entry_path=(
                r"C:\ProgramData\Startup"
                r"\Example.lnk"
            ),
            extension=".lnk",
            shortcut_target=r"C:\Example.exe",
            shortcut_arguments="/silent",
            shortcut_working_directory=r"C:\Example",
        )

        original = ScanSnapshot(
            metadata=_metadata(),
            startup_entries=(entry,),
        )

        restored = scan_from_dict(
            scan_to_dict(original)
        )

        self.assertEqual(
            restored,
            original,
        )

    def test_current_user_entry_round_trip(self):
        entry = StartupEntrySnapshot(
            scope="CurrentUser",
            folder_path=r"C:\Users\Test\Startup",
            entry_name="Example.cmd",
            entry_path=(
                r"C:\Users\Test\Startup"
                r"\Example.cmd"
            ),
            extension=".cmd",
            user_sid="S-1-5-21-TEST-1001",
        )

        restored = scan_from_dict(
            scan_to_dict(
                ScanSnapshot(
                    metadata=_metadata(),
                    startup_entries=(entry,),
                )
            )
        )

        self.assertEqual(
            restored.startup_entries,
            (entry,),
        )

    def test_legacy_scan_defaults_entries_to_empty(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        del data["startup_entries"]

        restored = scan_from_dict(data)

        self.assertEqual(
            restored.startup_entries,
            (),
        )

    def test_startup_entries_must_be_collection(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        data["startup_entries"] = "Example.lnk"

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_current_user_without_sid_is_rejected(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        data["startup_entries"] = [
            {
                "scope": "CurrentUser",
                "folder_path": r"C:\Startup",
                "entry_name": "Example.cmd",
                "entry_path": (
                    r"C:\Startup\Example.cmd"
                ),
                "extension": ".cmd",
                "user_sid": None,
            }
        ]

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)


if __name__ == "__main__":
    unittest.main()
