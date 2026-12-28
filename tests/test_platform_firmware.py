import unittest

from blacklight.models.platform_firmware import (
    PlatformFirmwareSnapshot,
)


class PlatformFirmwareTests(unittest.TestCase):

    def test_preserves_bios_identification(self):
        firmware = PlatformFirmwareSnapshot(
            bios_manufacturer="Example Firmware Vendor",
            bios_version="1836",
            bios_release_date="2025-08-12",
        )

        self.assertEqual(
            firmware.bios_manufacturer,
            "Example Firmware Vendor",
        )
        self.assertEqual(firmware.bios_version, "1836")
        self.assertEqual(
            firmware.bios_release_date,
            "2025-08-12",
        )

    def test_unknown_bios_values_are_not_invented(self):
        firmware = PlatformFirmwareSnapshot(
            bios_manufacturer=None,
            bios_version=None,
            bios_release_date=None,
        )

        self.assertIsNone(firmware.bios_manufacturer)
        self.assertIsNone(firmware.bios_version)
        self.assertIsNone(firmware.bios_release_date)


    def test_bios_record_maps_windows_cim_values(self):
        from blacklight.collectors.platform_firmware import (
            platform_firmware_from_record,
        )

        snapshot = platform_firmware_from_record({
            "BiosManufacturer": "Example Firmware Vendor",
            "BiosVersion": "1836",
            "BiosReleaseDate": "2025-08-12",
        })

        self.assertEqual(
            snapshot.bios_manufacturer,
            "Example Firmware Vendor",
        )
        self.assertEqual(snapshot.bios_version, "1836")
        self.assertEqual(
            snapshot.bios_release_date,
            "2025-08-12",
        )

    def test_bios_record_preserves_unknown_values(self):
        from blacklight.collectors.platform_firmware import (
            platform_firmware_from_record,
        )

        snapshot = platform_firmware_from_record({
            "BiosManufacturer": "",
            "BiosVersion": None,
            "BiosReleaseDate": None,
        })

        self.assertIsNone(snapshot.bios_manufacturer)
        self.assertIsNone(snapshot.bios_version)
        self.assertIsNone(snapshot.bios_release_date)

    def test_bios_record_rejects_malformed_values(self):
        from blacklight.collectors.platform_firmware import (
            platform_firmware_from_record,
        )

        with self.assertRaisesRegex(
            ValueError,
            "BiosVersion",
        ):
            platform_firmware_from_record({
                "BiosManufacturer": "Example Firmware Vendor",
                "BiosVersion": True,
                "BiosReleaseDate": "2025-08-12",
            })


    def test_collect_platform_firmware_reads_windows_bios(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from blacklight.collectors.platform_firmware import (
            collect_platform_firmware,
        )

        # Simulate CIM output without querying or changing
        # the development machine's actual firmware.
        completed = SimpleNamespace(
            returncode=0,
            stdout=(
                '{"BiosManufacturer":"Example Firmware Vendor",'
                '"BiosVersion":"1836",'
                '"BiosReleaseDate":"2025-08-12"}'
            ),
            stderr="",
        )

        with patch(
            "blacklight.collectors.platform_firmware.subprocess.run",
            return_value=completed,
        ) as runner:
            snapshot = collect_platform_firmware()

        self.assertEqual(
            snapshot.bios_manufacturer,
            "Example Firmware Vendor",
        )
        self.assertEqual(snapshot.bios_version, "1836")
        self.assertEqual(
            snapshot.bios_release_date,
            "2025-08-12",
        )

        runner.assert_called_once()
        command = runner.call_args.args[0]

        # Collection must query Windows rather than invoke
        # any operation that changes firmware settings.
        self.assertEqual(command[0], "powershell.exe")
        self.assertIn("-NoProfile", command)
        self.assertIn("-NonInteractive", command)
        self.assertIn("Get-CimInstance", command[-1])
        self.assertIn("Win32_BIOS", command[-1])
        self.assertEqual(
            runner.call_args.kwargs["timeout"],
            30,
        )


    def test_bios_collector_reports_cim_failure(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from blacklight.collectors.platform_firmware import (
            PlatformFirmwareCollectorError,
            collect_platform_firmware,
        )

        # A Windows CIM failure must be reported, not
        # mistaken for an unknown firmware observation.
        with patch(
            "blacklight.collectors.platform_firmware.subprocess.run",
            return_value=SimpleNamespace(
                returncode=1,
                stdout="",
                stderr="Access denied",
            ),
        ):
            with self.assertRaisesRegex(
                PlatformFirmwareCollectorError,
                "Access denied",
            ):
                collect_platform_firmware()

    def test_bios_collector_rejects_invalid_json(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from blacklight.collectors.platform_firmware import (
            PlatformFirmwareCollectorError,
            collect_platform_firmware,
        )

        # Malformed collection output must never become
        # trusted evidence in a saved scan.
        with patch(
            "blacklight.collectors.platform_firmware.subprocess.run",
            return_value=SimpleNamespace(
                returncode=0,
                stdout='{"BiosManufacturer":',
                stderr="",
            ),
        ):
            with self.assertRaisesRegex(
                PlatformFirmwareCollectorError,
                "invalid JSON",
            ):
                collect_platform_firmware()

    def test_bios_collector_handles_powershell_timeout(self):
        import subprocess
        from unittest.mock import patch
        from blacklight.collectors.platform_firmware import (
            PlatformFirmwareCollectorError,
            collect_platform_firmware,
        )

        # A stalled Windows query must not hang the
        # entire Blacklight scan indefinitely.
        with patch(
            "blacklight.collectors.platform_firmware.subprocess.run",
            side_effect=subprocess.TimeoutExpired(
                cmd="powershell.exe",
                timeout=30,
            ),
        ):
            with self.assertRaisesRegex(
                PlatformFirmwareCollectorError,
                "Unable to run",
            ):
                collect_platform_firmware()


    def test_firmware_evidence_is_serialized_with_scan(self):
        from blacklight.models.scan import (
            ScanMetadata,
            ScanSnapshot,
        )
        from blacklight.storage.scan_file import scan_to_dict

        metadata = ScanMetadata(
            scan_id="firmware-test-scan",
            machine_id="bl-test-machine",
            hostname="TEST-PC",
            started_at="2026-12-06T00:50:00-05:00",
            completed_at="2026-12-06T00:51:00-05:00",
            blacklight_version="1.0",
            windows_name="Windows 11",
            windows_version="10.0.26100",
            windows_build="26100",
            architecture="AMD64",
            is_elevated=False,
            scan_complete=True,
            user_account="TEST-PC\\Technician",
        )

        firmware = PlatformFirmwareSnapshot(
            bios_manufacturer="Example Firmware Vendor",
            bios_version="TEST-BIOS-001",
            bios_release_date="2024-01-15",
        )

        scan = ScanSnapshot(
            metadata=metadata,
            platform_firmware=firmware,
        )

        data = scan_to_dict(scan)

        # Firmware observations must be part of the saved
        # evidence, not merely displayed during collection.
        self.assertEqual(
            data["platform_firmware"],
            {
                "bios_manufacturer": "Example Firmware Vendor",
                "bios_version": "TEST-BIOS-001",
                "bios_release_date": "2024-01-15",
                # These observations have not been collected yet.
                # Explicit null values must not imply Disabled.
                "boot_mode": None,
                "secure_boot_enabled": None,
            },
        )


    def test_firmware_survives_scan_serialization_round_trip(self):
        from blacklight.models.scan import ScanMetadata, ScanSnapshot
        from blacklight.storage.scan_file import (
            scan_from_dict,
            scan_to_dict,
        )

        metadata = ScanMetadata(
            scan_id="firmware-roundtrip",
            machine_id="bl-test-machine",
            hostname="TEST-PC",
            started_at="2026-12-06T00:50:00-05:00",
            completed_at="2026-12-06T00:51:00-05:00",
            blacklight_version="1.0",
            windows_name="Windows 11",
            windows_version="10.0.26100",
            windows_build="26100",
            architecture="AMD64",
            is_elevated=False,
            scan_complete=True,
            user_account="TEST-PC\\Technician",
        )

        firmware = PlatformFirmwareSnapshot(
            bios_manufacturer="Example Firmware Vendor",
            bios_version="TEST-BIOS-001",
            bios_release_date="2024-01-15",
            # These are separate, known observations.
            # False must survive loading as False, not Unknown.
            boot_mode="UEFI",
            secure_boot_enabled=False,
        )

        original = ScanSnapshot(
            metadata=metadata,
            platform_firmware=firmware,
        )

        # Saved firmware evidence must survive reconstruction,
        # not just conversion into a JSON dictionary.
        restored = scan_from_dict(scan_to_dict(original))

        self.assertEqual(restored.platform_firmware, firmware)

    def test_legacy_scan_without_firmware_field_still_loads(self):
        from blacklight.models.scan import ScanMetadata, ScanSnapshot
        from blacklight.storage.scan_file import (
            scan_from_dict,
            scan_to_dict,
        )

        metadata = ScanMetadata(
            scan_id="legacy-firmware-test",
            machine_id="bl-test-machine",
            hostname="TEST-PC",
            started_at="2026-11-01T10:00:00-04:00",
            completed_at="2026-11-01T10:01:00-04:00",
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

        # RC1 artifacts predate this optional evidence section.
        # A missing field must remain distinct from a snapshot
        # containing individual Unknown firmware observations.
        data.pop("platform_firmware")

        restored = scan_from_dict(data)

        self.assertIsNone(restored.platform_firmware)


    def test_saved_firmware_evidence_passes_integrity_verification(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        from blacklight.models.scan import ScanMetadata, ScanSnapshot
        from blacklight.storage.scan_file import (
            ScanIntegrityStatus,
            load_scan_artifact,
            save_scan,
        )

        metadata = ScanMetadata(
            scan_id="firmware-integrity-test",
            machine_id="bl-test-machine",
            hostname="TEST-PC",
            started_at="2026-12-06T00:50:00-05:00",
            completed_at="2026-12-06T00:51:00-05:00",
            blacklight_version="1.0",
            windows_name="Windows 11",
            windows_version="10.0.26100",
            windows_build="26100",
            architecture="AMD64",
            is_elevated=False,
            scan_complete=True,
            user_account="TEST-PC\\Technician",
        )

        firmware = PlatformFirmwareSnapshot(
            bios_manufacturer="Example Firmware Vendor",
            bios_version="TEST-BIOS-001",
            bios_release_date="2024-01-15",
        )

        with TemporaryDirectory() as temp_dir:
            scan_path = Path(temp_dir) / "scan.json"

            save_scan(
                ScanSnapshot(
                    metadata=metadata,
                    platform_firmware=firmware,
                ),
                scan_path,
            )

            loaded = load_scan_artifact(scan_path)

            # Firmware must survive an actual disk write/read.
            self.assertEqual(
                loaded.scan.platform_firmware,
                firmware,
            )

            # BIOS observations must be covered by the same
            # integrity verification as existing scan evidence.
            self.assertEqual(
                loaded.integrity_status,
                ScanIntegrityStatus.VERIFIED,
            )


    def test_boot_mode_and_secure_boot_are_independent_observations(self):
        # Secure Boot disabled is a confirmed observation.
        # It must not be confused with an unavailable query.
        firmware = PlatformFirmwareSnapshot(
            bios_manufacturer="Example Firmware Vendor",
            bios_version="TEST-BIOS-001",
            bios_release_date="2024-01-15",
            boot_mode="UEFI",
            secure_boot_enabled=False,
        )

        self.assertEqual(firmware.boot_mode, "UEFI")
        self.assertIs(firmware.secure_boot_enabled, False)

        # Unknown values remain unknown; we must not invent
        # a boot mode or infer a Secure Boot state.
        unknown = PlatformFirmwareSnapshot(
            bios_manufacturer=None,
            bios_version=None,
            bios_release_date=None,
            boot_mode=None,
            secure_boot_enabled=None,
        )

        self.assertIsNone(unknown.boot_mode)
        self.assertIsNone(unknown.secure_boot_enabled)


    def test_bios_record_preserves_boot_configuration(self):
        from blacklight.collectors.platform_firmware import (
            platform_firmware_from_record,
        )

        # Simulate observations returned by Windows.
        # False is a confirmed disabled state, not Unknown.
        snapshot = platform_firmware_from_record({
            "BiosManufacturer": "Example Firmware Vendor",
            "BiosVersion": "TEST-BIOS-001",
            "BiosReleaseDate": "2024-01-15",
            "BootMode": "UEFI",
            "SecureBootEnabled": False,
        })

        self.assertEqual(snapshot.boot_mode, "UEFI")
        self.assertIs(snapshot.secure_boot_enabled, False)


    def test_windows_uefi_value_preserves_unknown_secure_boot(self):
        from blacklight.collectors.platform_firmware import (
            platform_firmware_from_record,
        )

        # Get-ComputerInfo reports "Uefi", not "UEFI".
        # Normalize the spelling without changing its meaning.
        #
        # A non-elevated Secure Boot query can fail with
        # access denied. That result is Unknown, not False.
        snapshot = platform_firmware_from_record({
            "BiosManufacturer": "Example Firmware Vendor",
            "BiosVersion": "TEST-BIOS-001",
            "BiosReleaseDate": "2024-01-15",
            "BootMode": "Uefi",
            "SecureBootEnabled": None,
        })

        self.assertEqual(snapshot.boot_mode, "UEFI")
        self.assertIsNone(snapshot.secure_boot_enabled)


    def test_powershell_collector_queries_boot_configuration(self):
        from blacklight.collectors.platform_firmware import (
            _POWERSHELL_SCRIPT,
        )

        # Both observations require independent Windows queries.
        # Reading BIOS identification alone cannot establish
        # boot mode or the Secure Boot configuration.
        self.assertIn("Get-ComputerInfo", _POWERSHELL_SCRIPT)
        self.assertIn("BiosFirmwareType", _POWERSHELL_SCRIPT)
        self.assertIn("Confirm-SecureBootUEFI", _POWERSHELL_SCRIPT)


    def test_powershell_secure_boot_outcomes_are_independent(self):
        import json
        import os
        import subprocess

        from blacklight.collectors.platform_firmware import (
            _POWERSHELL_SCRIPT,
            platform_firmware_from_record,
        )

        if os.name != "nt":
            self.skipTest("Requires Windows PowerShell")

        # Shadow Windows cmdlets with synthetic observations.
        # These tests must never query real machine firmware.
        fake_sources = """
function Get-CimInstance {
    [CmdletBinding()]
    param([string]$ClassName)

    [PSCustomObject]@{
        Manufacturer = "Example Firmware Vendor"
        SMBIOSBIOSVersion = "TEST-BIOS-001"
        ReleaseDate = [datetime]"2024-01-15"
    }
}
function Get-ComputerInfo {
    [CmdletBinding()]
    param([string]$Property)

    [PSCustomObject]@{
        BiosFirmwareType = "Uefi"
    }
}
"""

        outcomes = (
            ("return $true", True),
            ("return $false", False),
            ('throw "Access denied"', None),
        )

        for behavior, expected in outcomes:
            with self.subTest(expected=expected):
                fake_secure_boot = (
                    "function Confirm-SecureBootUEFI {\\n"
                    "    [CmdletBinding()]\\n"
                    "    param()\\n"
                    f"    {behavior}\\n"
                    "}\\n"
                ).replace("\\n", "\n")

                script = (
                    fake_sources
                    + fake_secure_boot
                    + _POWERSHELL_SCRIPT
                )

                completed = subprocess.run(
                    [
                        "powershell.exe",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        script,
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
                snapshot = platform_firmware_from_record(record)

                # Firmware identification and boot mode must
                # survive even when Secure Boot is inaccessible.
                self.assertEqual(
                    snapshot.bios_manufacturer,
                    "Example Firmware Vendor",
                )
                self.assertEqual(snapshot.boot_mode, "UEFI")
                self.assertIs(
                    snapshot.secure_boot_enabled,
                    expected,
                )


    def test_bios_query_failure_preserves_independent_boot_evidence(self):
        import json
        import os
        import subprocess

        from blacklight.collectors.platform_firmware import (
            _POWERSHELL_SCRIPT,
            platform_firmware_from_record,
        )

        if os.name != "nt":
            self.skipTest("Requires Windows PowerShell")

        # Synthetic cmdlets only: never inspect real firmware.
        # A BIOS failure must not discard independent evidence.
        fake_sources = """
function Get-CimInstance {
    [CmdletBinding()]
    param([string]$ClassName)
    throw "Synthetic Win32_BIOS failure"
}
function Get-ComputerInfo {
    [CmdletBinding()]
    param([string]$Property)
    [PSCustomObject]@{
        BiosFirmwareType = "Uefi"
    }
}
function Confirm-SecureBootUEFI {
    [CmdletBinding()]
    param()
    return $false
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

        snapshot = platform_firmware_from_record(
            json.loads(completed.stdout)
        )

        self.assertIsNone(snapshot.bios_manufacturer)
        self.assertIsNone(snapshot.bios_version)
        self.assertIsNone(snapshot.bios_release_date)
        self.assertEqual(snapshot.boot_mode, "UEFI")
        self.assertIs(snapshot.secure_boot_enabled, False)


    def test_firmware_collector_rejects_all_unknown_evidence(self):
        import os
        import subprocess

        from blacklight.collectors.platform_firmware import (
            _POWERSHELL_SCRIPT,
        )

        if os.name != "nt":
            self.skipTest("Requires Windows PowerShell")

        # Synthetic failures only; never inspect real firmware.
        # No usable evidence must be reported as collection failure.
        fake_sources = """
function Get-CimInstance {
    [CmdletBinding()]
    param([string]$ClassName)
    return $null
}
function Get-ComputerInfo {
    [CmdletBinding()]
    param([string]$Property)
    throw "Synthetic boot-mode failure"
}
function Confirm-SecureBootUEFI {
    [CmdletBinding()]
    param()
    throw "Synthetic Secure Boot failure"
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

        self.assertNotEqual(
            completed.returncode,
            0,
            "All-Unknown firmware evidence must not succeed.",
        )
        self.assertIn(
            "no usable observations",
            completed.stderr.lower(),
        )


    def test_secure_boot_false_alone_is_usable_firmware_evidence(self):
        import json
        import os
        import subprocess

        from blacklight.collectors.platform_firmware import (
            _POWERSHELL_SCRIPT,
            platform_firmware_from_record,
        )

        if os.name != "nt":
            self.skipTest("Requires Windows PowerShell")

        # Only Secure Boot succeeds. False is evidence, not Unknown.
        # All cmdlets are synthetic; no real firmware is queried.
        fake_sources = """
function Get-CimInstance {
    [CmdletBinding()]
    param([string]$ClassName)
    throw "Synthetic BIOS failure"
}
function Get-ComputerInfo {
    [CmdletBinding()]
    param([string]$Property)
    throw "Synthetic boot-mode failure"
}
function Confirm-SecureBootUEFI {
    [CmdletBinding()]
    param()
    return $false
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

        snapshot = platform_firmware_from_record(
            json.loads(completed.stdout)
        )

        self.assertIsNone(snapshot.bios_manufacturer)
        self.assertIsNone(snapshot.bios_version)
        self.assertIsNone(snapshot.bios_release_date)
        self.assertIsNone(snapshot.boot_mode)
        self.assertIs(snapshot.secure_boot_enabled, False)


if __name__ == "__main__":
    unittest.main()
