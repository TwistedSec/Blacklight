import unittest

from blacklight.models.wake_on_lan import WakeOnLanAdapterSnapshot


class WakeOnLanTests(unittest.TestCase):
    def test_adapter_preserves_independent_wake_settings(self):
        # Synthetic adapter identity and observations only.
        # Unsupported is distinct from Disabled or Unknown.
        adapter = WakeOnLanAdapterSnapshot(
            interface_alias="TEST-ETHERNET",
            interface_guid="00000000-0000-4000-8000-000000000001",
            wake_on_magic_packet="Enabled",
            wake_on_pattern="Unsupported",
        )

        self.assertEqual(adapter.wake_on_magic_packet, "Enabled")
        self.assertEqual(adapter.wake_on_pattern, "Unsupported")

    def test_adapter_preserves_unknown_wake_settings(self):
        # A blocked query cannot establish whether a feature
        # is disabled or unsupported.
        adapter = WakeOnLanAdapterSnapshot(
            interface_alias="TEST-WIFI",
            interface_guid=None,
            wake_on_magic_packet=None,
            wake_on_pattern=None,
        )

        self.assertIsNone(adapter.wake_on_magic_packet)
        self.assertIsNone(adapter.wake_on_pattern)


    def test_wake_on_lan_record_preserves_adapter_observations(self):
        from blacklight.collectors.wake_on_lan import (
            wake_on_lan_from_record,
        )

        # Synthetic adapter information only.
        # Disabled, Unsupported, and Unknown must remain
        # separate observations during collection.
        adapter = wake_on_lan_from_record({
            "InterfaceAlias": "TEST-ETHERNET",
            "InterfaceGuid": "00000000-0000-4000-8000-000000000001",
            "WakeOnMagicPacket": "Enabled",
            "WakeOnPattern": "Disabled",
        })

        self.assertEqual(adapter.interface_alias, "TEST-ETHERNET")
        self.assertEqual(adapter.wake_on_magic_packet, "Enabled")
        self.assertEqual(adapter.wake_on_pattern, "Disabled")


    def test_wake_on_lan_record_preserves_unknown_observations(self):
        from blacklight.collectors.wake_on_lan import (
            wake_on_lan_from_record,
        )

        # A known adapter may have unavailable wake settings.
        # Missing fields must not become Disabled or Unsupported.
        adapter = wake_on_lan_from_record({
            "InterfaceAlias": "TEST-ETHERNET",
        })

        self.assertEqual(adapter.interface_alias, "TEST-ETHERNET")
        self.assertIsNone(adapter.interface_guid)
        self.assertIsNone(adapter.wake_on_magic_packet)
        self.assertIsNone(adapter.wake_on_pattern)

        # Normalize recognized Windows states without
        # changing the underlying observation.
        adapter = wake_on_lan_from_record({
            "InterfaceAlias": "TEST-WIFI",
            "WakeOnMagicPacket": "enabled",
            "WakeOnPattern": "UNSUPPORTED",
        })

        self.assertEqual(adapter.wake_on_magic_packet, "Enabled")
        self.assertEqual(adapter.wake_on_pattern, "Unsupported")

    def test_wake_on_lan_record_rejects_malformed_evidence(self):
        from blacklight.collectors.wake_on_lan import (
            wake_on_lan_from_record,
        )

        malformed = (
            {},
            {"InterfaceAlias": "  "},
            {"InterfaceAlias": 123},
            {
                "InterfaceAlias": "TEST-ETHERNET",
                "InterfaceGuid": 123,
            },
            {
                "InterfaceAlias": "TEST-ETHERNET",
                "WakeOnMagicPacket": True,
            },
            {
                "InterfaceAlias": "TEST-ETHERNET",
                "WakeOnMagicPacket": "On",
            },
            {
                "InterfaceAlias": "TEST-ETHERNET",
                "WakeOnPattern": "UnknownState",
            },
        )

        for record in malformed:
            with self.subTest(record=record):
                # Invalid data is not trustworthy evidence.
                with self.assertRaises(ValueError):
                    wake_on_lan_from_record(record)

        with self.assertRaises(TypeError):
            wake_on_lan_from_record([])


    def test_collect_wake_on_lan_preserves_multiple_adapters(self):
        import json
        import subprocess
        from unittest.mock import patch

        from blacklight.collectors.wake_on_lan import (
            collect_wake_on_lan,
        )

        # Synthetic Windows observations only.
        # The subprocess is mocked, so no actual network
        # adapters or power-management settings are queried.
        records = [
            {
                "InterfaceAlias": "TEST-ETHERNET",
                "InterfaceGuid": (
                    "00000000-0000-4000-8000-000000000001"
                ),
                "WakeOnMagicPacket": "Enabled",
                "WakeOnPattern": "Disabled",
            },
            {
                "InterfaceAlias": "TEST-WIFI",
                "InterfaceGuid": (
                    "00000000-0000-4000-8000-000000000002"
                ),
                "WakeOnMagicPacket": "Unsupported",
                "WakeOnPattern": None,
            },
        ]

        completed = subprocess.CompletedProcess(
            args=["powershell.exe"],
            returncode=0,
            stdout=json.dumps(records),
            stderr="",
        )

        with patch(
            "blacklight.collectors.wake_on_lan.subprocess.run",
            return_value=completed,
        ) as mock_run:
            adapters = collect_wake_on_lan()

        # Each adapter retains its own observations.
        # An unavailable setting on one adapter must not
        # alter evidence collected from another.
        self.assertEqual(len(adapters), 2)
        self.assertEqual(
            adapters[0].interface_alias,
            "TEST-ETHERNET",
        )
        self.assertEqual(
            adapters[0].wake_on_magic_packet,
            "Enabled",
        )
        self.assertEqual(
            adapters[0].wake_on_pattern,
            "Disabled",
        )
        self.assertEqual(
            adapters[1].wake_on_magic_packet,
            "Unsupported",
        )
        self.assertIsNone(adapters[1].wake_on_pattern)

        mock_run.assert_called_once()
        args, kwargs = mock_run.call_args
        self.assertEqual(args[0][0], "powershell.exe")
        self.assertTrue(kwargs["capture_output"])
        self.assertFalse(kwargs["check"])


    def test_powershell_wake_on_lan_preserves_partial_evidence(self):
        import json
        import os
        import subprocess

        from blacklight.collectors.wake_on_lan import (
            _POWERSHELL_SCRIPT,
            wake_on_lan_from_record,
        )

        if os.name != "nt":
            self.skipTest("Requires Windows PowerShell")

        # Shadow Windows cmdlets with entirely synthetic adapters.
        # No actual network hardware or settings are accessed.
        fake_sources = r"""
function Get-NetAdapter {
    [CmdletBinding()]
    param([switch]$Physical)

    [PSCustomObject]@{
        Name = "TEST-ETHERNET"
        InterfaceGuid = "00000000-0000-4000-8000-000000000001"
    }

    [PSCustomObject]@{
        Name = "TEST-WIFI"
        InterfaceGuid = "00000000-0000-4000-8000-000000000002"
    }
}

function Get-NetAdapterPowerManagement {
    [CmdletBinding()]
    param([string]$Name)

    if ($Name -eq "TEST-WIFI") {
        throw "Simulated access denied"
    }

    [PSCustomObject]@{
        WakeOnMagicPacket = "Enabled"
        WakeOnPattern = "Disabled"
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

        records = json.loads(completed.stdout)
        self.assertIsInstance(records, list)
        self.assertEqual(len(records), 2)

        adapters = tuple(
            wake_on_lan_from_record(record)
            for record in records
        )

        # A successful adapter must retain its evidence.
        self.assertEqual(
            adapters[0].interface_alias,
            "TEST-ETHERNET",
        )
        self.assertEqual(
            adapters[0].wake_on_magic_packet,
            "Enabled",
        )
        self.assertEqual(
            adapters[0].wake_on_pattern,
            "Disabled",
        )

        # A failed adapter query must not be represented
        # as Disabled or Unsupported.
        self.assertEqual(
            adapters[1].interface_alias,
            "TEST-WIFI",
        )
        self.assertIsNone(
            adapters[1].wake_on_magic_packet
        )
        self.assertIsNone(
            adapters[1].wake_on_pattern
        )


    def test_powershell_wake_on_lan_reports_complete_failure(self):
        import os
        import subprocess

        from blacklight.collectors.wake_on_lan import (
            _POWERSHELL_SCRIPT,
        )

        if os.name != "nt":
            self.skipTest("Requires Windows PowerShell")

        # Simulate two adapters whose settings cannot be read.
        # No actual adapters are accessed or modified.
        fake_sources = r"""
function Get-NetAdapter {
    [CmdletBinding()]
    param([switch]$Physical)

    [PSCustomObject]@{
        Name = "TEST-ETHERNET"
        InterfaceGuid = "00000000-0000-4000-8000-000000000001"
    }

    [PSCustomObject]@{
        Name = "TEST-WIFI"
        InterfaceGuid = "00000000-0000-4000-8000-000000000002"
    }
}

function Get-NetAdapterPowerManagement {
    [CmdletBinding()]
    param([string]$Name)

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

        # No adapter supplied usable observations.
        # This must be reported as a collection failure,
        # not as a successful all-Unknown result.
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn(
            "no usable observations",
            completed.stderr,
        )


    def test_wake_on_lan_evidence_survives_scan_round_trip(self):
        from blacklight.models.scan import ScanMetadata, ScanSnapshot
        from blacklight.storage.scan_file import (
            scan_from_dict,
            scan_to_dict,
        )

        metadata = ScanMetadata(
            scan_id="synthetic-wol-roundtrip",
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

        adapters = (
            WakeOnLanAdapterSnapshot(
                interface_alias="TEST-ETHERNET",
                interface_guid="00000000-0000-4000-8000-000000000001",
                wake_on_magic_packet="Enabled",
                wake_on_pattern="Disabled",
                power_management_query_status="Succeeded",
            ),
            WakeOnLanAdapterSnapshot(
                interface_alias="TEST-WIFI",
                interface_guid="00000000-0000-4000-8000-000000000002",
                wake_on_magic_packet="Unsupported",
                wake_on_pattern=None,
                power_management_query_status="Succeeded",
            ),
        )

        original = ScanSnapshot(
            metadata=metadata,
            wake_on_lan_adapters=adapters,
        )

        data = scan_to_dict(original)

        # Saved evidence must preserve each adapter's identity
        # and the distinction between Disabled, Unsupported,
        # and Unknown.
        self.assertEqual(
            data["wake_on_lan_adapters"],
            [
                {
                    "interface_alias": "TEST-ETHERNET",
                    "interface_guid":
                        "00000000-0000-4000-8000-000000000001",
                    "wake_on_magic_packet": "Enabled",
                    "wake_on_pattern": "Disabled",
                    "power_management_query_status": "Succeeded",
                },
                {
                    "interface_alias": "TEST-WIFI",
                    "interface_guid":
                        "00000000-0000-4000-8000-000000000002",
                    "wake_on_magic_packet": "Unsupported",
                    "wake_on_pattern": None,
                    "power_management_query_status": "Succeeded",
                },
            ],
        )

        restored = scan_from_dict(data)

        self.assertEqual(restored.wake_on_lan_adapters, adapters)


    def test_wake_on_lan_saved_scan_handles_legacy_and_malformed_evidence(self):
        from blacklight.models.scan import ScanMetadata, ScanSnapshot
        from blacklight.storage.scan_file import (
            ScanFileError,
            scan_from_dict,
            scan_to_dict,
        )

        metadata = ScanMetadata(
            scan_id="synthetic-wol-compatibility",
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

        # Legacy scans have no Wake-on-LAN section.
        # Neither a missing section nor null establishes
        # that Wake-on-LAN is disabled or unsupported.
        legacy = dict(data)
        legacy.pop("wake_on_lan_adapters")

        self.assertIsNone(
            scan_from_dict(legacy).wake_on_lan_adapters
        )
        self.assertIsNone(
            scan_from_dict(data).wake_on_lan_adapters
        )

        # An explicitly empty array remains distinct
        # from a collection that was never performed.
        empty = dict(data)
        empty["wake_on_lan_adapters"] = []

        self.assertEqual(
            scan_from_dict(empty).wake_on_lan_adapters,
            (),
        )

        malformed = (
            {},
            "Enabled",
            [None],
            [{}],
            [{"interface_alias": ""}],
            [{"interface_alias": 123}],
            [{
                "interface_alias": "TEST-ETHERNET",
                "interface_guid": True,
            }],
            [{
                "interface_alias": "TEST-ETHERNET",
                "wake_on_magic_packet": "UnknownState",
            }],
            [{
                "interface_alias": "TEST-ETHERNET",
                "wake_on_pattern": False,
            }],
            [{
                "interface_alias": "TEST-ETHERNET",
                "power_management_query_status": "Maybe",
            }],
            [{
                "interface_alias": "TEST-ETHERNET",
                "power_management_query_status": True,
            }],
            [{
                "interface_alias": "TEST-ETHERNET",
                "power_management_query_status": [],
            }],
        )

        for record in malformed:
            with self.subTest(record=record):
                # Malformed saved evidence must not become
                # a trusted adapter observation.
                invalid = dict(data)
                invalid["wake_on_lan_adapters"] = record

                with self.assertRaises(ScanFileError):
                    scan_from_dict(invalid)


    def test_adapter_distinguishes_query_failure_from_unknown_settings(self):
        from blacklight.models.wake_on_lan import (
            WakeOnLanAdapterSnapshot,
        )

        # Both adapters have unknown wake settings, but
        # only one experienced a failed Windows query.
        failed = WakeOnLanAdapterSnapshot(
            interface_alias="TEST-ETHERNET",
            interface_guid=None,
            wake_on_magic_packet=None,
            wake_on_pattern=None,
            power_management_query_status="Failed",
        )

        succeeded = WakeOnLanAdapterSnapshot(
            interface_alias="TEST-WIFI",
            interface_guid=None,
            wake_on_magic_packet=None,
            wake_on_pattern=None,
            power_management_query_status="Succeeded",
        )

        self.assertEqual(
            failed.power_management_query_status,
            "Failed",
        )
        self.assertEqual(
            succeeded.power_management_query_status,
            "Succeeded",
        )

        # Older saved evidence has no query-status field.
        # Missing status must not be interpreted as success.
        legacy = WakeOnLanAdapterSnapshot(
            interface_alias="TEST-LEGACY",
            interface_guid=None,
            wake_on_magic_packet=None,
            wake_on_pattern=None,
        )

        self.assertIsNone(
            legacy.power_management_query_status
        )


    def test_parser_preserves_power_management_query_status(self):
        from blacklight.collectors.wake_on_lan import (
            wake_on_lan_from_record,
        )

        # Synthetic records represent the PowerShell output.
        # Query failure and unknown settings are not equivalent.
        for status in ("Succeeded", "Failed"):
            with self.subTest(status=status):
                record = {
                    "InterfaceAlias": "TEST-ETHERNET",
                    "InterfaceGuid": None,
                    "WakeOnMagicPacket": None,
                    "WakeOnPattern": None,
                    "PowerManagementQueryStatus": status,
                }

                adapter = wake_on_lan_from_record(record)

                self.assertEqual(
                    adapter.power_management_query_status,
                    status,
                )

        # Historical collector records did not include
        # query status. Do not invent successful collection.
        legacy = wake_on_lan_from_record({
            "InterfaceAlias": "TEST-LEGACY",
            "InterfaceGuid": None,
            "WakeOnMagicPacket": None,
            "WakeOnPattern": None,
        })

        self.assertIsNone(
            legacy.power_management_query_status
        )


    def test_powershell_reports_per_adapter_query_status(self):
        import json
        import os
        import subprocess

        from blacklight.collectors.wake_on_lan import (
            _POWERSHELL_SCRIPT,
            wake_on_lan_from_record,
        )

        if os.name != "nt":
            self.skipTest("Requires Windows PowerShell")

        # Override the Windows commands with synthetic
        # results. No real adapters are queried or modified.
        fake_sources = r"""
function Get-NetAdapter {
    [CmdletBinding()]
    param([switch]$Physical)

    [PSCustomObject]@{
        Name = "TEST-ETHERNET"
        InterfaceGuid = "00000000-0000-4000-8000-000000000001"
    }

    [PSCustomObject]@{
        Name = "TEST-WIFI"
        InterfaceGuid = "00000000-0000-4000-8000-000000000002"
    }
}

function Get-NetAdapterPowerManagement {
    [CmdletBinding()]
    param([string]$Name)

    if ($Name -eq "TEST-WIFI") {
        throw "Simulated access denied"
    }

    [PSCustomObject]@{
        WakeOnMagicPacket = "Enabled"
        WakeOnPattern = "Disabled"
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

        records = json.loads(completed.stdout)
        self.assertEqual(len(records), 2)

        adapters = tuple(
            wake_on_lan_from_record(record)
            for record in records
        )

        self.assertEqual(
            adapters[0].power_management_query_status,
            "Succeeded",
        )
        self.assertEqual(
            adapters[0].wake_on_magic_packet,
            "Enabled",
        )

        self.assertEqual(
            adapters[1].power_management_query_status,
            "Failed",
        )
        self.assertIsNone(
            adapters[1].wake_on_magic_packet
        )
        self.assertIsNone(
            adapters[1].wake_on_pattern
        )


if __name__ == "__main__":
    unittest.main()
