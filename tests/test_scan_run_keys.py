import unittest

from blacklight.models.run_key import RunKeySnapshot
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)


def _metadata() -> ScanMetadata:
    return ScanMetadata(
        scan_id="run-key-test",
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


class ScanRunKeyTests(unittest.TestCase):
    def test_run_keys_default_to_empty_tuple(self):
        scan = ScanSnapshot(
            metadata=_metadata()
        )

        self.assertEqual(
            scan.run_keys,
            (),
        )

    def test_run_keys_are_stored(self):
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

        scan = ScanSnapshot(
            metadata=_metadata(),
            run_keys=(entry,),
        )

        self.assertEqual(
            scan.run_keys,
            (entry,),
        )


if __name__ == "__main__":
    unittest.main()
