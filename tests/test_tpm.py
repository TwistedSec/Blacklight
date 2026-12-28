import unittest

from blacklight.models.tpm import TpmSnapshot


class TpmTests(unittest.TestCase):
    def test_tpm_evidence_preserves_known_states(self):
        # All observations are synthetic.
        # False and zero must remain distinct from Unknown.
        snapshot = TpmSnapshot(
            present=True,
            spec_version="2.0",
            ready=True,
            restart_pending=False,
            physical_presence_request=0,
        )

        self.assertIs(snapshot.present, True)
        self.assertEqual(snapshot.spec_version, "2.0")
        self.assertIs(snapshot.ready, True)
        self.assertIs(snapshot.restart_pending, False)
        self.assertEqual(snapshot.physical_presence_request, 0)

    def test_tpm_evidence_preserves_unknown_states(self):
        # A failed or unavailable query cannot establish
        # absence, unreadiness, or a pending operation.
        snapshot = TpmSnapshot(
            present=None,
            spec_version=None,
            ready=None,
            restart_pending=None,
            physical_presence_request=None,
        )

        self.assertIsNone(snapshot.present)
        self.assertIsNone(snapshot.spec_version)
        self.assertIsNone(snapshot.ready)
        self.assertIsNone(snapshot.restart_pending)
        self.assertIsNone(snapshot.physical_presence_request)


    def test_tpm_record_preserves_independent_observations(self):
        from blacklight.collectors.tpm import tpm_from_record

        # Synthetic Windows observations only.
        # A present TPM can still be unready, and zero means
        # no pending physical-presence request was reported.
        snapshot = tpm_from_record({
            "TpmPresent": True,
            "SpecVersion": "2.0, 0, 1.38",
            "TpmReady": False,
            "RestartPending": True,
            "PhysicalPresenceRequest": 0,
        })

        self.assertIs(snapshot.present, True)
        self.assertEqual(snapshot.spec_version, "2.0, 0, 1.38")
        self.assertIs(snapshot.ready, False)
        self.assertIs(snapshot.restart_pending, True)
        self.assertEqual(snapshot.physical_presence_request, 0)


    def test_collect_tpm_parses_synthetic_windows_output(self):
        import subprocess
        from unittest.mock import patch

        from blacklight.collectors.tpm import collect_tpm

        # Simulated Windows output only. This test must never
        # contact the real TPM or capture authorization data.
        result = subprocess.CompletedProcess(
            args=["powershell.exe"],
            returncode=0,
            stdout=(
                '{"TpmPresent":true,'
                '"SpecVersion":"2.0, 0, 1.38",'
                '"TpmReady":false,'
                '"RestartPending":true,'
                '"PhysicalPresenceRequest":0}'
            ),
            stderr="",
        )

        with patch(
            "blacklight.collectors.tpm.subprocess.run",
            return_value=result,
        ) as mock_run:
            snapshot = collect_tpm()

        self.assertIs(snapshot.present, True)
        self.assertEqual(snapshot.spec_version, "2.0, 0, 1.38")
        self.assertIs(snapshot.ready, False)
        self.assertIs(snapshot.restart_pending, True)
        self.assertEqual(snapshot.physical_presence_request, 0)

        mock_run.assert_called_once()
        args, kwargs = mock_run.call_args
        self.assertEqual(args[0][0], "powershell.exe")
        self.assertTrue(kwargs["capture_output"])
        self.assertFalse(kwargs["check"])


    def test_tpm_collector_reports_complete_access_denial(self):
        import os
        import subprocess

        from blacklight.collectors.tpm import _POWERSHELL_SCRIPT

        if os.name != "nt":
            self.skipTest("Requires Windows PowerShell")

        # Mock the actual non-admin behavior observed on Windows.
        # Neither mocked command accesses the machine's real TPM.
        fake_sources = """
function Get-Tpm {
    [CmdletBinding()]
    param()

    "Administrator privilege is required to execute this command."
}

function Get-CimInstance {
    [CmdletBinding()]
    param(
        [string]$Namespace,
        [string]$ClassName
    )

    throw "Access denied."
}
"""

        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                fake_sources + _POWERSHELL_SCRIPT,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
            check=False,
        )

        # A completely blocked collection must be reported
        # as a failure, not as a successful all-Unknown scan.
        self.assertNotEqual(
            completed.returncode,
            0,
            "Both TPM sources were blocked, but the "
            "collector reported success.",
        )


    def test_tpm_collector_preserves_partial_cim_evidence(self):
        import json
        import os
        import subprocess

        from blacklight.collectors.tpm import (
            _POWERSHELL_SCRIPT,
            tpm_from_record,
        )

        if os.name != "nt":
            self.skipTest("Requires Windows PowerShell")

        # Both Windows interfaces are mocked. The Get-Tpm
        # privilege message must not prevent valid CIM evidence
        # from being preserved.
        fake_sources = r"""
function Get-Tpm {
    [CmdletBinding()]
    param()

    "Administrator privilege is required to execute this command."
}

function Get-CimInstance {
    [CmdletBinding()]
    param(
        [string]$Namespace,
        [string]$ClassName
    )

    [PSCustomObject]@{
        SpecVersion = "2.0"
    }
}

function Invoke-CimMethod {
    [CmdletBinding()]
    param(
        [object]$InputObject,
        [string]$MethodName
    )

    [PSCustomObject]@{
        ReturnValue = 0
        Request = 0
    }
}
"""

        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                fake_sources + _POWERSHELL_SCRIPT,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
            check=False,
        )

        self.assertEqual(
            completed.returncode,
            0,
            completed.stderr,
        )

        record = json.loads(completed.stdout)
        snapshot = tpm_from_record(record)

        # Get-Tpm provided no valid state information.
        # The independent CIM evidence must survive.
        self.assertIsNone(snapshot.present)
        self.assertIsNone(snapshot.ready)
        self.assertIsNone(snapshot.restart_pending)
        self.assertEqual(snapshot.spec_version, "2.0")
        self.assertEqual(snapshot.physical_presence_request, 0)

        # Verify the collector's explicit evidence allowlist.
        # No unexpected TPM properties may enter the output.
        self.assertEqual(
            set(record),
            {
                "TpmPresent",
                "SpecVersion",
                "TpmReady",
                "RestartPending",
                "PhysicalPresenceRequest",
            },
        )


    def test_tpm_evidence_survives_scan_round_trip(self):
        from blacklight.models.scan import ScanMetadata, ScanSnapshot
        from blacklight.storage.scan_file import (
            scan_from_dict,
            scan_to_dict,
        )

        metadata = ScanMetadata(
            scan_id="synthetic-tpm-roundtrip",
            machine_id="bl-test-machine",
            hostname="TEST-PC",
            started_at="2024-01-15T10:00:00+00:00",
            completed_at="2024-01-15T10:01:00+00:00",
            blacklight_version="1.0",
            windows_name="Windows 11",
            windows_version="10.0.26100",
            windows_build="26100",
            architecture="AMD64",
            is_elevated=False,
            scan_complete=True,
            user_account="TEST-PC\\Technician",
        )

        tpm = TpmSnapshot(
            present=True,
            spec_version="2.0",
            ready=False,
            restart_pending=None,
            physical_presence_request=0,
        )

        original = ScanSnapshot(
            metadata=metadata,
            tpm=tpm,
        )

        # TPM observations must survive both serialization
        # and reconstruction, not just exist in memory.
        data = scan_to_dict(original)

        self.assertEqual(
            data["tpm"],
            {
                "present": True,
                "spec_version": "2.0",
                "ready": False,
                "restart_pending": None,
                "physical_presence_request": 0,
            },
        )

        restored = scan_from_dict(data)

        # False, zero, and Unknown have distinct meanings
        # and must remain unchanged in saved evidence.
        self.assertEqual(restored.tpm, tpm)


    def test_tpm_saved_scan_handles_legacy_and_malformed_evidence(self):
        from blacklight.models.scan import ScanMetadata, ScanSnapshot
        from blacklight.storage.scan_file import (
            ScanFileError,
            scan_from_dict,
            scan_to_dict,
        )

        metadata = ScanMetadata(
            scan_id="synthetic-tpm-compatibility",
            machine_id="bl-test-machine",
            hostname="TEST-PC",
            started_at="2024-01-15T10:00:00+00:00",
            completed_at="2024-01-15T10:01:00+00:00",
            blacklight_version="1.0",
            windows_name="Windows 11",
            windows_version="10.0.26100",
            windows_build="26100",
            architecture="AMD64",
            is_elevated=False,
            scan_complete=True,
            user_account="TEST-PC\\Technician",
        )

        data = scan_to_dict(ScanSnapshot(metadata=metadata))

        # Existing scans predate TPM collection. An absent
        # section must not be interpreted as TPM absence.
        legacy_data = dict(data)
        legacy_data.pop("tpm")

        self.assertIsNone(scan_from_dict(legacy_data).tpm)

        # An explicit null section also means that no TPM
        # snapshot was collected.
        self.assertIsNone(scan_from_dict(data).tpm)

        malformed_records = (
            [],
            {"present": 1},
            {"ready": "False"},
            {"restart_pending": 0},
            {"spec_version": 2.0},
            {"physical_presence_request": True},
            {"physical_presence_request": -1},
        )

        for record in malformed_records:
            with self.subTest(record=record):
                # Malformed saved evidence must not be
                # reconstructed as a trusted observation.
                invalid_data = dict(data)
                invalid_data["tpm"] = record

                with self.assertRaises(ScanFileError):
                    scan_from_dict(invalid_data)


if __name__ == "__main__":
    unittest.main()
