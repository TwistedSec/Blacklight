import unittest

from blacklight.models.run_key import RunKeySnapshot
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.storage.scan_file import (
    ScanFileError,
    scan_from_dict,
    scan_to_dict,
)


def _metadata():
    return ScanMetadata(
        scan_id="run-key-file-test",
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


class ScanRunKeyFileTests(unittest.TestCase):
    def test_machine_entry_round_trip(self):
        entry = RunKeySnapshot(
            scope="Machine",
            key_name="Run",
            value_name="SecurityHealth",
            value_data=(
                r"%windir%\system32"
                r"\SecurityHealthSystray.exe"
            ),
            value_type="ExpandString",
            registry_view="Registry64",
        )

        original = ScanSnapshot(
            metadata=_metadata(),
            run_keys=(entry,),
        )

        restored = scan_from_dict(
            scan_to_dict(original)
        )

        self.assertEqual(
            restored,
            original,
        )
        self.assertIn(
            "%windir%",
            restored.run_keys[0].value_data,
        )

    def test_user_entry_round_trip(self):
        entry = RunKeySnapshot(
            scope="User",
            key_name="Run",
            value_name="OneDrive",
            value_data=(
                r'"C:\Program Files\Microsoft OneDrive'
                r'\OneDrive.exe" /background'
            ),
            value_type="String",
            registry_view="Shared",
            user_sid="S-1-5-21-TEST-1001",
        )

        restored = scan_from_dict(
            scan_to_dict(
                ScanSnapshot(
                    metadata=_metadata(),
                    run_keys=(entry,),
                )
            )
        )

        self.assertEqual(
            restored.run_keys,
            (entry,),
        )

    def test_legacy_scan_defaults_run_keys_to_empty(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        del data["run_keys"]

        restored = scan_from_dict(data)

        self.assertEqual(
            restored.run_keys,
            (),
        )

    def test_run_keys_must_be_collection(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        data["run_keys"] = "Run"

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_user_entry_without_sid_is_rejected(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        data["run_keys"] = [
            {
                "scope": "User",
                "key_name": "Run",
                "value_name": "Example",
                "value_data": r"C:\Example.exe",
                "value_type": "String",
                "registry_view": "Shared",
                "user_sid": None,
            }
        ]

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)


if __name__ == "__main__":
    unittest.main()
