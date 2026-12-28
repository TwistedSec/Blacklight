import json
import tempfile
import unittest
from pathlib import Path

from blacklight.models.firewall import FirewallRuleSnapshot
from blacklight.models.network import (
    ListenerExposure,
    ListenerSnapshot,
)
from blacklight.models.scan import (
    CollectionErrorSnapshot,
    PackageInstallLocationSnapshot,
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.storage.scan_file import (
    ScanFileError,
    load_scan,
    save_scan,
    scan_from_dict,
    scan_to_dict,
)


class ScanFileConversionTests(unittest.TestCase):
    def test_scan_round_trip_without_firewall_rules(self):
        original = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="scan-001",
                hostname="BLACKLIGHT-TEST",
                machine_id="machine-test-001",
            started_at="2026-09-21T19:44:30-04:00",
            completed_at="2026-09-21T19:45:00-04:00",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0",
                windows_build="26100",
                architecture="AMD64",
                is_elevated=True,
                scan_complete=True,
                user_account=r"BLACKLIGHT-TEST\Alex",
            )
        )

        data = scan_to_dict(original)
        restored = scan_from_dict(data)

        self.assertEqual(restored, original)

    def test_scan_round_trip_with_firewall_rule(self):
        rule = FirewallRuleSnapshot(
            rule_name="Allow8080",
            display_name="Allow TCP 8080",
            direction="Inbound",
            action="Allow",
            enabled=True,
            profiles=("Private",),
            protocol="TCP",
            local_ports=("8080",),
            remote_addresses=("Any",),
            interfaces=("Ethernet",),
        )

        original = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="scan-002",
                hostname="BLACKLIGHT-TEST",
                machine_id="machine-test-001",
            started_at="2026-09-21T19:44:30-04:00",
            completed_at="2026-09-21T19:45:00-04:00",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0",
                windows_build="26100",
                architecture="AMD64",
                is_elevated=True,
                scan_complete=True,
                user_account=r"BLACKLIGHT-TEST\Alex",
            ),
            firewall_rules=(rule,),
        )

        data = scan_to_dict(original)
        restored = scan_from_dict(data)

        self.assertEqual(restored, original)
        self.assertIsInstance(restored.firewall_rules, tuple)
        self.assertIsInstance(
            restored.firewall_rules[0].local_ports,
            tuple,
        )


class ScanFileIOTests(unittest.TestCase):
    def test_save_and_load_scan_file(self):
        rule = FirewallRuleSnapshot(
            rule_name="Allow8080",
            display_name="Allow TCP 8080",
            direction="Inbound",
            action="Allow",
            enabled=True,
            protocol="TCP",
            local_ports=("8080",),
            remote_addresses=("Any",),
        )

        original = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="scan-003",
                hostname="BLACKLIGHT-TEST",
                machine_id="machine-test-001",
            started_at="2026-09-21T19:44:30-04:00",
            completed_at="2026-09-21T19:45:00-04:00",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0",
                windows_build="26100",
                architecture="AMD64",
                is_elevated=True,
                scan_complete=True,
                user_account=r"BLACKLIGHT-TEST\Alex",
            ),
            firewall_rules=(rule,),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "test-scan.json"

            save_scan(original, path)
            restored = load_scan(path)

            self.assertTrue(path.exists())
            self.assertEqual(restored, original)

    def test_saved_scan_is_valid_json(self):
        snapshot = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="scan-004",
                hostname="BLACKLIGHT-TEST",
                machine_id="machine-test-001",
            started_at="2026-09-21T19:44:30-04:00",
            completed_at="2026-09-21T19:45:00-04:00",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0",
                windows_build="26100",
                architecture="AMD64",
                is_elevated=False,
                scan_complete=False,
                user_account=r"BLACKLIGHT-TEST\Alex",
            )
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "test-scan.json"

            save_scan(snapshot, path)

            with path.open("r", encoding="utf-8") as file:
                data = json.load(file)

            self.assertEqual(
                data["metadata"]["scan_id"],
                "scan-004",
            )
            self.assertEqual(
                data["metadata"]["scan_format_version"],
                1,
            )
            self.assertFalse(
                data["metadata"]["is_elevated"],
            )
            self.assertFalse(
                data["metadata"]["scan_complete"],
            )
            self.assertEqual(data["firewall_rules"], [])


if __name__ == "__main__":
    unittest.main()



class ScanFileValidationTests(unittest.TestCase):
    def test_missing_format_version_is_rejected(self):
        data = {
            "metadata": {
                "scan_id": "scan-001",
                "hostname": "BLACKLIGHT-TEST",
                "machine_id": "machine-test-001",
                "started_at": "2026-09-21T19:44:30-04:00",
                "completed_at": "2026-09-21T19:45:00-04:00",
                "blacklight_version": "0.1.0",
                "windows_name": "Windows 11 Pro",
                "windows_version": "10.0",
                "windows_build": "26100",
                "architecture": "AMD64",
                "is_elevated": True,
                "scan_complete": True,
            },
            "firewall_rules": [],
        }

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_unsupported_format_version_is_rejected(self):
        data = {
            "metadata": {
                "scan_id": "scan-001",
                "hostname": "BLACKLIGHT-TEST",
                "machine_id": "machine-test-001",
                "started_at": "2026-09-21T19:44:30-04:00",
                "completed_at": "2026-09-21T19:45:00-04:00",
                "blacklight_version": "0.1.0",
                "windows_name": "Windows 11 Pro",
                "windows_version": "10.0",
                "windows_build": "26100",
                "architecture": "AMD64",
                "is_elevated": True,
                "scan_complete": True,
                "scan_format_version": 999,
            },
            "firewall_rules": [],
        }

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)



class ScanMetadataValidationTests(unittest.TestCase):
    def test_root_must_be_json_object(self):
        data = []

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_missing_metadata_is_rejected(self):
        data = {
            "firewall_rules": [],
        }

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_malformed_metadata_is_rejected(self):
        data = {
            "metadata": {
                "scan_format_version": 1,
                "scan_id": "scan-001",
            },
            "firewall_rules": [],
        }

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)


class ScanInvalidJSONTests(unittest.TestCase):
    def test_invalid_json_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "invalid-scan.json"

            path.write_text(
                "{ this is not valid json",
                encoding="utf-8",
            )

            with self.assertRaises(ScanFileError):
                load_scan(path)


class ScanFirewallValidationTests(unittest.TestCase):
    def test_firewall_rules_must_be_collection(self):
        data = {
            "metadata": {
                "scan_id": "scan-001",
                "hostname": "BLACKLIGHT-TEST",
                "machine_id": "machine-test-001",
                "started_at": "2026-09-21T19:44:30-04:00",
                "completed_at": "2026-09-21T19:45:00-04:00",
                "blacklight_version": "0.1.0",
                "windows_name": "Windows 11 Pro",
                "windows_version": "10.0",
                "windows_build": "26100",
                "architecture": "AMD64",
                "is_elevated": True,
                "scan_complete": True,
                "user_account": r"BLACKLIGHT-TEST\Alex",
                "scan_format_version": 1,
            },
            "firewall_rules": "not-a-rule-list",
        }

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_firewall_rule_entry_must_be_object(self):
        data = {
            "metadata": {
                "scan_id": "scan-001",
                "hostname": "BLACKLIGHT-TEST",
                "machine_id": "machine-test-001",
                "started_at": "2026-09-21T19:44:30-04:00",
                "completed_at": "2026-09-21T19:45:00-04:00",
                "blacklight_version": "0.1.0",
                "windows_name": "Windows 11 Pro",
                "windows_version": "10.0",
                "windows_build": "26100",
                "architecture": "AMD64",
                "is_elevated": True,
                "scan_complete": True,
                "user_account": r"BLACKLIGHT-TEST\Alex",
                "scan_format_version": 1,
            },
            "firewall_rules": [
                "not-a-rule-object",
            ],
        }

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_firewall_rule_missing_required_fields_is_rejected(self):
        data = {
            "metadata": {
                "scan_id": "scan-001",
                "hostname": "BLACKLIGHT-TEST",
                "machine_id": "machine-test-001",
                "started_at": "2026-09-21T19:44:30-04:00",
                "completed_at": "2026-09-21T19:45:00-04:00",
                "blacklight_version": "0.1.0",
                "windows_name": "Windows 11 Pro",
                "windows_version": "10.0",
                "windows_build": "26100",
                "architecture": "AMD64",
                "is_elevated": True,
                "scan_complete": True,
                "user_account": r"BLACKLIGHT-TEST\Alex",
                "scan_format_version": 1,
            },
            "firewall_rules": [
                {
                    "rule_name": "BrokenRule",
                }
            ],
        }

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_firewall_tuple_field_cannot_be_string(self):
        data = {
            "metadata": {
                "scan_id": "scan-001",
                "hostname": "BLACKLIGHT-TEST",
                "machine_id": "machine-test-001",
                "started_at": "2026-09-21T19:44:30-04:00",
                "completed_at": "2026-09-21T19:45:00-04:00",
                "blacklight_version": "0.1.0",
                "windows_name": "Windows 11 Pro",
                "windows_version": "10.0",
                "windows_build": "26100",
                "architecture": "AMD64",
                "is_elevated": True,
                "scan_complete": True,
                "user_account": r"BLACKLIGHT-TEST\Alex",
                "scan_format_version": 1,
            },
            "firewall_rules": [
                {
                    "rule_name": "Allow8080",
                    "display_name": "Allow TCP 8080",
                    "direction": "Inbound",
                    "action": "Allow",
                    "enabled": True,
                    "protocol": "TCP",
                    "local_ports": "8080",
                }
            ],
        }

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)



class ScanCompleteStateTests(unittest.TestCase):
    def _metadata(self):
        return ScanMetadata(
            scan_id="scan-complete-001",
            hostname="BLACKLIGHT-TEST",
            machine_id="machine-test-001",
            started_at="2026-09-21T19:44:30-04:00",
            completed_at="2026-09-21T19:45:00-04:00",
            blacklight_version="0.1.0",
            windows_name="Windows 11",
            windows_version="10.0.26200",
            windows_build="26200",
            architecture="AMD64",
            is_elevated=True,
            scan_complete=False,
            user_account=r"BLACKLIGHT-TEST\Alex",
        )

    def test_complete_collected_state_round_trip(self):
        listener = ListenerSnapshot(
            local_address="0.0.0.0",
            local_port=8080,
            exposure=ListenerExposure.ALL_INTERFACES,
            process_id=4242,
            process_name="example",
            process_path=r"C:\Example\example.exe",
            process_user_sid="S-1-5-18",
            services=("ExampleService",),
            profiles=("Private",),
            interfaces=("Ethernet",),
        )

        rule = FirewallRuleSnapshot(
            rule_name="Allow8080",
            display_name="Allow TCP 8080",
            direction="Inbound",
            action="Allow",
            enabled=True,
            profiles=("Private",),
            protocol="TCP",
            local_ports=("8080",),
            remote_addresses=("Any",),
            program=r"C:\Example\example.exe",
        )

        package = PackageInstallLocationSnapshot(
            package_family_name="Example.App_abc",
            install_locations=(
                r"C:\Program Files\WindowsApps\Example",
            ),
        )

        error = CollectionErrorSnapshot(
            collector="package_install_locations",
            error_type="ExampleCollectorError",
            message="Example partial collection.",
            affects_completeness=True,
        )

        original = ScanSnapshot(
            metadata=self._metadata(),
            tcp_listeners=(listener,),
            firewall_rules=(rule,),
            system_addresses=(
                "192.168.1.50",
                "::1",
            ),
            package_install_locations=(package,),
            collection_errors=(error,),
        )

        data = scan_to_dict(original)
        restored = scan_from_dict(data)

        self.assertEqual(restored, original)
        self.assertIsInstance(
            restored.tcp_listeners,
            tuple,
        )
        self.assertIsInstance(
            restored.tcp_listeners[0].services,
            tuple,
        )
        self.assertIsInstance(
            restored.system_addresses,
            tuple,
        )
        self.assertIsInstance(
            restored.package_install_locations,
            tuple,
        )
        self.assertIsInstance(
            restored.package_install_locations[
                0
            ].install_locations,
            tuple,
        )
        self.assertIsInstance(
            restored.collection_errors,
            tuple,
        )

    def test_legacy_v1_shape_defaults_new_state_to_empty(self):
        data = {
            "metadata": {
                "scan_id": "scan-old-001",
                "machine_id": "machine-test-001",
                "hostname": "BLACKLIGHT-TEST",
                "started_at":
                    "2026-09-21T19:44:30-04:00",
                "completed_at":
                    "2026-09-21T19:45:00-04:00",
                "blacklight_version": "0.1.0",
                "windows_name": "Windows 11",
                "windows_version": "10.0.26200",
                "windows_build": "26200",
                "architecture": "AMD64",
                "is_elevated": True,
                "scan_complete": True,
                "user_account":
                    r"BLACKLIGHT-TEST\Alex",
                "scan_format_version": 1,
            },
            "firewall_rules": [],
        }

        restored = scan_from_dict(data)

        self.assertEqual(restored.tcp_listeners, ())
        self.assertEqual(restored.system_addresses, ())
        self.assertEqual(
            restored.package_install_locations,
            (),
        )
        self.assertEqual(
            restored.collection_errors,
            (),
        )
        self.assertIsNone(
            restored.local_groups
        )

    def test_tcp_listeners_must_be_collection(self):
        data = scan_to_dict(
            ScanSnapshot(metadata=self._metadata())
        )
        data["tcp_listeners"] = "not-a-list"

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_system_addresses_must_be_collection(self):
        data = scan_to_dict(
            ScanSnapshot(metadata=self._metadata())
        )
        data["system_addresses"] = "192.168.1.50"

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_package_install_locations_reject_string_locations(self):
        data = scan_to_dict(
            ScanSnapshot(metadata=self._metadata())
        )
        data["package_install_locations"] = [
            {
                "package_family_name":
                    "Example.App_abc",
                "install_locations":
                    r"C:\Program Files\WindowsApps\Example",
            }
        ]

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_collection_error_requires_boolean_completeness(self):
        data = scan_to_dict(
            ScanSnapshot(metadata=self._metadata())
        )
        data["collection_errors"] = [
            {
                "collector": "firewall_rules",
                "error_type":
                    "FirewallRuleCollectorError",
                "message": "Example failure.",
                "affects_completeness": "yes",
            }
        ]

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)


class LocalGroupScanFileTests(unittest.TestCase):
    def _metadata(self):
        return ScanMetadata(
            scan_id="local-group-scan-001",
            machine_id="machine-test-001",
            hostname="BLACKLIGHT-TEST",
            started_at=(
                "2026-10-02T20:00:00-04:00"
            ),
            completed_at=(
                "2026-10-02T20:00:10-04:00"
            ),
            blacklight_version="0.1.0",
            windows_name="Windows 11",
            windows_version="10.0.26300",
            windows_build="26300",
            architecture="AMD64",
            is_elevated=True,
            scan_complete=True,
            user_account=r"BLACKLIGHT-TEST\Alex",
        )

    def test_local_group_round_trip(self):
        from blacklight.models.local_group import (
            LocalGroupMemberSnapshot,
            LocalGroupSnapshot,
        )

        member = LocalGroupMemberSnapshot(
            member_name=r"BLACKLIGHT-TEST\Alex",
            member_sid=(
                "S-1-5-21-1-2-3-1001"
            ),
            object_class="User",
            principal_source="MicrosoftAccount",
        )

        group = LocalGroupSnapshot(
            group_name="Administrators",
            group_sid="S-1-5-32-544",
            description="Administrators",
            members_available=True,
            members=(member,),
        )

        original = ScanSnapshot(
            metadata=self._metadata(),
            local_groups=(group,),
        )

        data = scan_to_dict(original)
        restored = scan_from_dict(data)

        self.assertEqual(
            restored.local_groups,
            (group,),
        )
        self.assertIsInstance(
            restored.local_groups,
            tuple,
        )
        self.assertIsInstance(
            restored.local_groups[0].members,
            tuple,
        )

    def test_empty_local_groups_is_available_empty(
        self,
    ):
        original = ScanSnapshot(
            metadata=self._metadata(),
            local_groups=(),
        )

        data = scan_to_dict(original)

        self.assertEqual(
            data["local_groups"],
            [],
        )

        restored = scan_from_dict(data)

        self.assertEqual(
            restored.local_groups,
            (),
        )
        self.assertIsNotNone(
            restored.local_groups
        )

    def test_unavailable_local_groups_round_trip_as_null(
        self,
    ):
        original = ScanSnapshot(
            metadata=self._metadata(),
            local_groups=None,
        )

        data = scan_to_dict(original)

        self.assertIsNone(
            data["local_groups"]
        )

        restored = scan_from_dict(data)

        self.assertIsNone(
            restored.local_groups
        )

    def test_legacy_missing_local_groups_is_unavailable(
        self,
    ):
        original = ScanSnapshot(
            metadata=self._metadata(),
            local_groups=None,
        )

        data = scan_to_dict(original)

        del data["local_groups"]

        restored = scan_from_dict(data)

        self.assertIsNone(
            restored.local_groups
        )

    def test_unavailable_membership_round_trip(
        self,
    ):
        from blacklight.models.local_group import (
            LocalGroupSnapshot,
        )

        group = LocalGroupSnapshot(
            group_name="Administrators",
            group_sid="S-1-5-32-544",
            description="Administrators",
            members_available=False,
            members=(),
            member_error="Access denied.",
        )

        original = ScanSnapshot(
            metadata=self._metadata(),
            local_groups=(group,),
        )

        restored = scan_from_dict(
            scan_to_dict(original)
        )

        restored_group = (
            restored.local_groups[0]
        )

        self.assertFalse(
            restored_group.members_available
        )
        self.assertEqual(
            restored_group.members,
            (),
        )
        self.assertEqual(
            restored_group.member_error,
            "Access denied.",
        )

    def test_invalid_membership_state_is_rejected(
        self,
    ):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=self._metadata(),
                local_groups=(),
            )
        )

        data["local_groups"] = [
            {
                "group_name": "Administrators",
                "group_sid": "S-1-5-32-544",
                "description": None,
                "members_available": False,
                "member_error": None,
                "members": [],
            }
        ]

        with self.assertRaises(
            ScanFileError
        ):
            scan_from_dict(data)
