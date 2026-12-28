import unittest

from blacklight.models.virtualization import VirtualizationSnapshot


class VirtualizationTests(unittest.TestCase):
    def test_virtualization_observations_remain_independent(self):
        # Synthetic observations only. Never use the
        # development machine's actual security settings.
        snapshot = VirtualizationSnapshot(
            hypervisor_present=True,
            virtualization_firmware_enabled=None,
            vm_monitor_mode_extensions=None,
            vbs_status=2,
        )

        self.assertIs(snapshot.hypervisor_present, True)
        self.assertIsNone(snapshot.virtualization_firmware_enabled)
        self.assertIsNone(snapshot.vm_monitor_mode_extensions)
        self.assertEqual(snapshot.vbs_status, 2)

        # Missing evidence must remain Unknown rather
        # than being interpreted as disabled.
        unknown = VirtualizationSnapshot()

        self.assertIsNone(unknown.hypervisor_present)
        self.assertIsNone(unknown.virtualization_firmware_enabled)
        self.assertIsNone(unknown.vm_monitor_mode_extensions)
        self.assertIsNone(unknown.vbs_status)


    def test_virtualization_parser_preserves_windows_observations(self):
        from blacklight.collectors.virtualization import (
            virtualization_from_record,
        )

        # Synthetic CIM results. Never collect actual hardware
        # evidence during unit tests.
        record = {
            "HypervisorPresent": True,
            "VirtualizationFirmwareEnabled": False,
            "VMMonitorModeExtensions": None,
            "VirtualizationBasedSecurityStatus": 2,
        }

        snapshot = virtualization_from_record(record)

        self.assertIs(snapshot.hypervisor_present, True)
        self.assertIs(
            snapshot.virtualization_firmware_enabled,
            False,
        )
        self.assertIsNone(snapshot.vm_monitor_mode_extensions)
        self.assertEqual(snapshot.vbs_status, 2)

        # Missing observations must not be fabricated
        # as False or as VBS status zero.
        unknown = virtualization_from_record({})

        self.assertIsNone(unknown.hypervisor_present)
        self.assertIsNone(
            unknown.virtualization_firmware_enabled
        )
        self.assertIsNone(unknown.vm_monitor_mode_extensions)
        self.assertIsNone(unknown.vbs_status)


    def test_virtualization_parser_rejects_malformed_evidence(self):
        from blacklight.collectors.virtualization import (
            virtualization_from_record,
        )

        # Synthetic malformed CIM observations.
        # Invalid values must never become trusted evidence.
        invalid_records = (
            {"HypervisorPresent": "False"},
            {"HypervisorPresent": 0},
            {"VirtualizationFirmwareEnabled": "Enabled"},
            {"VirtualizationFirmwareEnabled": 1},
            {"VMMonitorModeExtensions": "True"},
            {"VMMonitorModeExtensions": []},
            {"VirtualizationBasedSecurityStatus": True},
            {"VirtualizationBasedSecurityStatus": "2"},
            {"VirtualizationBasedSecurityStatus": 3},
            {"VirtualizationBasedSecurityStatus": -1},
            {"VirtualizationBasedSecurityStatus": 1.5},
        )

        for record in invalid_records:
            with self.subTest(record=record):
                with self.assertRaises(ValueError):
                    virtualization_from_record(record)

        # A non-object response is also invalid.
        for record in (None, [], "invalid"):
            with self.subTest(record=record):
                with self.assertRaises(TypeError):
                    virtualization_from_record(record)


    def test_virtualization_collector_preserves_mocked_windows_observations(self):
        import json
        import subprocess
        from unittest.mock import patch

        from blacklight.collectors.virtualization import (
            collect_virtualization,
        )

        # Completely synthetic Windows CIM evidence.
        # subprocess.run is mocked, so no hardware is queried.
        record = {
            "HypervisorPresent": True,
            "VirtualizationFirmwareEnabled": False,
            "VMMonitorModeExtensions": True,
            "VirtualizationBasedSecurityStatus": 2,
        }

        completed = subprocess.CompletedProcess(
            args=["powershell.exe"],
            returncode=0,
            stdout=json.dumps(record),
            stderr="",
        )

        with patch(
            "blacklight.collectors.virtualization.subprocess.run",
            return_value=completed,
        ) as mock_run:
            snapshot = collect_virtualization()

        mock_run.assert_called_once()

        self.assertIs(snapshot.hypervisor_present, True)
        self.assertIs(
            snapshot.virtualization_firmware_enabled,
            False,
        )
        self.assertIs(snapshot.vm_monitor_mode_extensions, True)
        self.assertEqual(snapshot.vbs_status, 2)


    def test_powershell_virtualization_collects_synthetic_cim_evidence(self):
        import json
        import os
        import subprocess

        from blacklight.collectors.virtualization import (
            _POWERSHELL_SCRIPT,
            virtualization_from_record,
        )

        if os.name != "nt":
            self.skipTest("Requires Windows PowerShell")

        # Replace CIM access with fictional Windows responses.
        # No real system configuration is queried or modified.
        fake_sources = r"""
function Get-CimInstance {
    [CmdletBinding()]
    param(
        [string]$ClassName,
        [string]$Namespace
    )

    switch ($ClassName) {
        "Win32_ComputerSystem" {
            [PSCustomObject]@{
                HypervisorPresent = $true
            }
        }
        "Win32_Processor" {
            [PSCustomObject]@{
                VirtualizationFirmwareEnabled = $true
                VMMonitorModeExtensions = $true
            }
        }
        "Win32_DeviceGuard" {
            [PSCustomObject]@{
                VirtualizationBasedSecurityStatus = [uint32]2
            }
        }
        default {
            throw "Unexpected synthetic CIM class"
        }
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
        snapshot = virtualization_from_record(record)

        self.assertIs(snapshot.hypervisor_present, True)
        self.assertIs(
            snapshot.virtualization_firmware_enabled,
            True,
        )
        self.assertIs(
            snapshot.vm_monitor_mode_extensions,
            True,
        )
        self.assertEqual(snapshot.vbs_status, 2)


    def test_powershell_virtualization_preserves_partial_evidence(self):
        import json
        import os
        import subprocess

        from blacklight.collectors.virtualization import (
            _POWERSHELL_SCRIPT,
            virtualization_from_record,
        )

        if os.name != "nt":
            self.skipTest("Requires Windows PowerShell")

        # All CIM results are synthetic. Device Guard fails,
        # but valid observations from other sources survive.
        fake_sources = r"""
function Get-CimInstance {
    [CmdletBinding()]
    param(
        [string]$ClassName,
        [string]$Namespace
    )

    switch ($ClassName) {
        "Win32_ComputerSystem" {
            [PSCustomObject]@{
                HypervisorPresent = $true
            }
        }
        "Win32_Processor" {
            [PSCustomObject]@{
                VirtualizationFirmwareEnabled = $true
                VMMonitorModeExtensions = $false
            }
        }
        "Win32_DeviceGuard" {
            throw "Simulated access denied"
        }
        default {
            throw "Unexpected synthetic CIM class"
        }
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
        snapshot = virtualization_from_record(record)

        # Successful observations remain intact.
        self.assertIs(snapshot.hypervisor_present, True)
        self.assertIs(
            snapshot.virtualization_firmware_enabled,
            True,
        )
        self.assertIs(
            snapshot.vm_monitor_mode_extensions,
            False,
        )

        # Access denied is Unknown, never VBS disabled.
        self.assertIsNone(snapshot.vbs_status)


    def test_powershell_virtualization_reports_complete_failure(self):
        import os
        import subprocess

        from blacklight.collectors.virtualization import (
            _POWERSHELL_SCRIPT,
        )

        if os.name != "nt":
            self.skipTest("Requires Windows PowerShell")

        # Every CIM query fails in this synthetic environment.
        # No actual Windows hardware or security settings
        # are queried or modified.
        fake_sources = r"""
function Get-CimInstance {
    [CmdletBinding()]
    param(
        [string]$ClassName,
        [string]$Namespace
    )

    throw "Simulated access denied"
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

        # A completely unsuccessful collection must be
        # reported as a failure, not as valid evidence.
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn(
            "no usable observations",
            completed.stderr,
        )


    def test_virtualization_distinguishes_query_failure_from_unknown(self):
        # Successful collection may still produce an
        # unknown observation. Failed queries must be
        # identifiable independently of their values.
        snapshot = VirtualizationSnapshot(
            hypervisor_present=True,
            virtualization_firmware_enabled=None,
            vm_monitor_mode_extensions=None,
            vbs_status=None,
            computer_system_query_status="Succeeded",
            processor_query_status="Succeeded",
            device_guard_query_status="Failed",
        )

        self.assertEqual(
            snapshot.computer_system_query_status,
            "Succeeded",
        )
        self.assertEqual(
            snapshot.processor_query_status,
            "Succeeded",
        )
        self.assertEqual(
            snapshot.device_guard_query_status,
            "Failed",
        )

        # Device Guard failed, but its VBS value must
        # remain Unknown rather than becoming disabled.
        self.assertIsNone(snapshot.vbs_status)

        # Older evidence contains no query status.
        legacy = VirtualizationSnapshot()

        self.assertIsNone(legacy.computer_system_query_status)
        self.assertIsNone(legacy.processor_query_status)
        self.assertIsNone(legacy.device_guard_query_status)


    def test_virtualization_parser_preserves_query_statuses(self):
        from blacklight.collectors.virtualization import (
            virtualization_from_record,
        )

        # Synthetic CIM results with independent query outcomes.
        # A failed query must not erase successful evidence.
        record = {
            "HypervisorPresent": True,
            "VirtualizationFirmwareEnabled": False,
            "VMMonitorModeExtensions": True,
            "VirtualizationBasedSecurityStatus": None,
            "ComputerSystemQueryStatus": "Succeeded",
            "ProcessorQueryStatus": "Succeeded",
            "DeviceGuardQueryStatus": "Failed",
        }

        snapshot = virtualization_from_record(record)

        self.assertEqual(
            snapshot.computer_system_query_status,
            "Succeeded",
        )
        self.assertEqual(
            snapshot.processor_query_status,
            "Succeeded",
        )
        self.assertEqual(
            snapshot.device_guard_query_status,
            "Failed",
        )

        # Preserve observations despite partial failure.
        self.assertIs(snapshot.hypervisor_present, True)
        self.assertIs(
            snapshot.virtualization_firmware_enabled,
            False,
        )
        self.assertIsNone(snapshot.vbs_status)

        # Older records did not include query statuses.
        # Their status must remain unrecorded, not successful.
        legacy = virtualization_from_record({})

        self.assertIsNone(
            legacy.computer_system_query_status
        )
        self.assertIsNone(
            legacy.processor_query_status
        )
        self.assertIsNone(
            legacy.device_guard_query_status
        )


    def test_powershell_virtualization_reports_query_statuses(self):
        import json
        import os
        import subprocess

        from blacklight.collectors.virtualization import (
            _POWERSHELL_SCRIPT,
            virtualization_from_record,
        )

        if os.name != "nt":
            self.skipTest("Requires Windows PowerShell")

        # Substitute synthetic CIM responses. This test
        # never queries actual Windows security settings.
        fake_sources = r"""
function Get-CimInstance {
    [CmdletBinding()]
    param(
        [string]$ClassName,
        [string]$Namespace
    )

    switch ($ClassName) {
        "Win32_ComputerSystem" {
            [PSCustomObject]@{
                HypervisorPresent = $true
            }
        }
        "Win32_Processor" {
            [PSCustomObject]@{
                VirtualizationFirmwareEnabled = $true
                VMMonitorModeExtensions = $false
            }
        }
        "Win32_DeviceGuard" {
            throw "Simulated access denied"
        }
        default {
            throw "Unexpected synthetic CIM class"
        }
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

        self.assertEqual(completed.returncode, 0, completed.stderr)

        snapshot = virtualization_from_record(
            json.loads(completed.stdout)
        )

        self.assertEqual(
            snapshot.computer_system_query_status,
            "Succeeded",
        )
        self.assertEqual(
            snapshot.processor_query_status,
            "Succeeded",
        )
        self.assertEqual(
            snapshot.device_guard_query_status,
            "Failed",
        )

        # A failed query must not erase valid evidence.
        self.assertIs(snapshot.hypervisor_present, True)
        self.assertIs(
            snapshot.virtualization_firmware_enabled,
            True,
        )
        self.assertIs(
            snapshot.vm_monitor_mode_extensions,
            False,
        )
        self.assertIsNone(snapshot.vbs_status)


    def test_virtualization_parser_rejects_invalid_query_statuses(self):
        from blacklight.collectors.virtualization import (
            virtualization_from_record,
        )

        # All inputs are synthetic. Every CIM query status
        # must be Succeeded, Failed, or unrecorded (None).
        fields = (
            "ComputerSystemQueryStatus",
            "ProcessorQueryStatus",
            "DeviceGuardQueryStatus",
        )

        for field in fields:
            for invalid in ("Maybe", True, 0, []):
                with self.subTest(field=field, invalid=invalid):
                    with self.assertRaises(ValueError):
                        virtualization_from_record({
                            field: invalid,
                        })


    def test_virtualization_evidence_survives_scan_round_trip(self):
        from blacklight.models.scan import ScanMetadata, ScanSnapshot
        from blacklight.storage.scan_file import (
            scan_from_dict,
            scan_to_dict,
        )

        # All identifiers and observations are synthetic.
        metadata = ScanMetadata(
            scan_id="synthetic-virtualization-roundtrip",
            machine_id="bl-test-machine",
            hostname="TEST-PC",
            started_at="2024-01-15T10:00:00+00:00",
            completed_at="2024-01-15T10:01:00+00:00",
            blacklight_version="1.0",
            windows_name="Windows 11",
            windows_version="10.0.26100",
            windows_build="26100",
            architecture="AMD64",
            is_elevated=True,
            scan_complete=True,
            user_account=r"TEST-PC\Technician",
        )

        evidence = VirtualizationSnapshot(
            hypervisor_present=True,
            virtualization_firmware_enabled=False,
            vm_monitor_mode_extensions=True,
            vbs_status=None,
            computer_system_query_status="Succeeded",
            processor_query_status="Succeeded",
            device_guard_query_status="Failed",
        )

        original = ScanSnapshot(
            metadata=metadata,
            virtualization=evidence,
        )

        data = scan_to_dict(original)

        # False is an actual observation, not Unknown.
        # A failed Device Guard query must remain explicit.
        self.assertEqual(
            data["virtualization"],
            {
                "hypervisor_present": True,
                "virtualization_firmware_enabled": False,
                "vm_monitor_mode_extensions": True,
                "vbs_status": None,
                "computer_system_query_status": "Succeeded",
                "processor_query_status": "Succeeded",
                "device_guard_query_status": "Failed",
            },
        )

        restored = scan_from_dict(data)

        self.assertEqual(
            restored.virtualization,
            evidence,
        )


    def test_virtualization_saved_scan_handles_legacy_and_malformed_evidence(self):
        from blacklight.models.scan import ScanMetadata, ScanSnapshot
        from blacklight.storage.scan_file import (
            ScanFileError,
            scan_from_dict,
            scan_to_dict,
        )

        # All metadata is synthetic. No local system or
        # customer identifiers are used.
        metadata = ScanMetadata(
            scan_id="synthetic-virtualization-compatibility",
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
            user_account=r"TEST-PC\Technician",
        )

        data = scan_to_dict(ScanSnapshot(metadata=metadata))

        # Older scans have no virtualization section.
        # Missing and null both mean not collected.
        legacy = dict(data)
        legacy.pop("virtualization")

        self.assertIsNone(
            scan_from_dict(legacy).virtualization
        )
        self.assertIsNone(
            scan_from_dict(data).virtualization
        )

        # An existing section with unknown observations
        # must not be interpreted as disabled.
        unknown = dict(data)
        unknown["virtualization"] = {}

        self.assertEqual(
            scan_from_dict(unknown).virtualization,
            VirtualizationSnapshot(),
        )

        malformed = (
            [],
            "invalid",
            0,
            {"hypervisor_present": 1},
            {"hypervisor_present": "False"},
            {"virtualization_firmware_enabled": "Disabled"},
            {"vm_monitor_mode_extensions": 0},
            {"vbs_status": True},
            {"vbs_status": 3},
            {"vbs_status": "2"},
            {"computer_system_query_status": "Maybe"},
            {"processor_query_status": False},
            {"device_guard_query_status": []},
        )

        for record in malformed:
            with self.subTest(record=record):
                invalid = dict(data)
                invalid["virtualization"] = record

                # Invalid evidence must never be silently
                # accepted into a forensic scan.
                with self.assertRaises(ScanFileError):
                    scan_from_dict(invalid)


if __name__ == "__main__":
    unittest.main()
