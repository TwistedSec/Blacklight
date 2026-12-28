import json
import tempfile
import unittest
from pathlib import Path

from blacklight.models.baseline import BaselineMetadata, BaselineSnapshot
from blacklight.models.firewall import FirewallRuleSnapshot
from blacklight.storage.baseline_file import (
    BaselineFileError,
    legacy_baseline_from_dict,
    legacy_baseline_to_dict,
    load_legacy_baseline,
    save_legacy_baseline,
)


class BaselineFileConversionTests(unittest.TestCase):
    def test_baseline_round_trip_without_firewall_rules(self):
        original = BaselineSnapshot(
            metadata=BaselineMetadata(
                baseline_id="baseline-test-001",
            machine_id="machine-test-001",
            hostname="BLACKLIGHT-TEST",
                captured_at="2026-09-21T17:30:00-04:00",
            user_account=r"BLACKLIGHT-TEST\Alex",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0",
                windows_build="26100",
                architecture="AMD64",
            )
        )

        data = legacy_baseline_to_dict(original)
        restored = legacy_baseline_from_dict(data)

        self.assertEqual(restored, original)

    def test_baseline_round_trip_with_firewall_rule(self):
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

        original = BaselineSnapshot(
            metadata=BaselineMetadata(
                baseline_id="baseline-test-001",
            machine_id="machine-test-001",
            hostname="BLACKLIGHT-TEST",
                captured_at="2026-09-21T17:30:00-04:00",
            user_account=r"BLACKLIGHT-TEST\Alex",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0",
                windows_build="26100",
                architecture="AMD64",
            ),
            firewall_rules=(rule,),
        )

        data = legacy_baseline_to_dict(original)
        restored = legacy_baseline_from_dict(data)

        self.assertEqual(restored, original)
        self.assertIsInstance(restored.firewall_rules, tuple)
        self.assertIsInstance(restored.firewall_rules[0].local_ports, tuple)


class BaselineFileIOTests(unittest.TestCase):
    def test_save_and_load_legacy_baseline_file(self):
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

        original = BaselineSnapshot(
            metadata=BaselineMetadata(
                baseline_id="baseline-test-001",
            machine_id="machine-test-001",
            hostname="BLACKLIGHT-TEST",
                captured_at="2026-09-21T17:30:00-04:00",
            user_account=r"BLACKLIGHT-TEST\Alex",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0",
                windows_build="26100",
                architecture="AMD64",
            ),
            firewall_rules=(rule,),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "test-baseline.json"

            save_legacy_baseline(original, path)
            restored = load_legacy_baseline(path)

            self.assertTrue(path.exists())
            self.assertEqual(restored, original)

    def test_saved_baseline_is_valid_json(self):
        snapshot = BaselineSnapshot(
            metadata=BaselineMetadata(
                baseline_id="baseline-test-001",
            machine_id="machine-test-001",
            hostname="BLACKLIGHT-TEST",
                captured_at="2026-09-21T17:30:00-04:00",
            user_account=r"BLACKLIGHT-TEST\Alex",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0",
                windows_build="26100",
                architecture="AMD64",
            )
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "test-baseline.json"

            save_legacy_baseline(snapshot, path)

            with path.open("r", encoding="utf-8") as file:
                data = json.load(file)

            self.assertEqual(
                data["metadata"]["hostname"],
                "BLACKLIGHT-TEST",
            )
            self.assertEqual(
                data["metadata"]["baseline_format_version"],
                1,
            )
            self.assertEqual(data["firewall_rules"], [])


if __name__ == "__main__":
    unittest.main()



class BaselineFileValidationTests(unittest.TestCase):
    def test_missing_format_version_is_rejected(self):
        data = {
            "metadata": {
                "baseline_id": "baseline-test-001",
                "machine_id": "machine-test-001",
                "hostname": "BLACKLIGHT-TEST",
                "captured_at": "2026-09-21T17:30:00-04:00",
                "user_account": "BLACKLIGHT-TEST\\Alex",
                "blacklight_version": "0.1.0",
                "windows_name": "Windows 11 Pro",
                "windows_version": "10.0",
                "windows_build": "26100",
                "architecture": "AMD64",
            },
            "firewall_rules": [],
        }

        with self.assertRaises(BaselineFileError):
            legacy_baseline_from_dict(data)

    def test_unsupported_format_version_is_rejected(self):
        data = {
            "metadata": {
                "baseline_id": "baseline-test-001",
                "machine_id": "machine-test-001",
                "hostname": "BLACKLIGHT-TEST",
                "captured_at": "2026-09-21T17:30:00-04:00",
                "user_account": "BLACKLIGHT-TEST\\Alex",
                "blacklight_version": "0.1.0",
                "windows_name": "Windows 11 Pro",
                "windows_version": "10.0",
                "windows_build": "26100",
                "architecture": "AMD64",
                "baseline_format_version": 999,
            },
            "firewall_rules": [],
        }

        with self.assertRaises(BaselineFileError):
            legacy_baseline_from_dict(data)


class BaselineInvalidJSONTests(unittest.TestCase):
    def test_invalid_json_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "invalid-baseline.json"

            path.write_text(
                "{ this is not valid json",
                encoding="utf-8",
            )

            with self.assertRaises(BaselineFileError):
                load_legacy_baseline(path)


class BaselineMetadataValidationTests(unittest.TestCase):
    def test_root_must_be_json_object(self):
        data = []

        with self.assertRaises(BaselineFileError):
            legacy_baseline_from_dict(data)

    def test_missing_metadata_is_rejected(self):
        data = {
            "firewall_rules": [],
        }

        with self.assertRaises(BaselineFileError):
            legacy_baseline_from_dict(data)

    def test_malformed_metadata_is_rejected(self):
        data = {
            "metadata": {
                "baseline_format_version": 1,
                "baseline_id": "baseline-test-001",
                "machine_id": "machine-test-001",
                "hostname": "BLACKLIGHT-TEST",
            },
            "firewall_rules": [],
        }

        with self.assertRaises(BaselineFileError):
            legacy_baseline_from_dict(data)


class BaselineFirewallValidationTests(unittest.TestCase):
    def test_firewall_rules_must_be_collection(self):
        data = {
            "metadata": {
                "baseline_id": "baseline-test-001",
                "machine_id": "machine-test-001",
                "hostname": "BLACKLIGHT-TEST",
                "captured_at": "2026-09-21T17:30:00-04:00",
                "user_account": "BLACKLIGHT-TEST\\Alex",
                "blacklight_version": "0.1.0",
                "windows_name": "Windows 11 Pro",
                "windows_version": "10.0",
                "windows_build": "26100",
                "architecture": "AMD64",
                "baseline_format_version": 1,
            },
            "firewall_rules": "not-a-rule-list",
        }

        with self.assertRaises(BaselineFileError):
            legacy_baseline_from_dict(data)

    def test_firewall_rule_entry_must_be_object(self):
        data = {
            "metadata": {
                "baseline_id": "baseline-test-001",
                "machine_id": "machine-test-001",
                "hostname": "BLACKLIGHT-TEST",
                "captured_at": "2026-09-21T17:30:00-04:00",
                "user_account": "BLACKLIGHT-TEST\\Alex",
                "blacklight_version": "0.1.0",
                "windows_name": "Windows 11 Pro",
                "windows_version": "10.0",
                "windows_build": "26100",
                "architecture": "AMD64",
                "baseline_format_version": 1,
            },
            "firewall_rules": [
                "not-a-rule-object",
            ],
        }

        with self.assertRaises(BaselineFileError):
            legacy_baseline_from_dict(data)

    def test_firewall_rule_missing_required_fields_is_rejected(self):
        data = {
            "metadata": {
                "baseline_id": "baseline-test-001",
                "machine_id": "machine-test-001",
                "hostname": "BLACKLIGHT-TEST",
                "captured_at": "2026-09-21T17:30:00-04:00",
                "user_account": "BLACKLIGHT-TEST\\Alex",
                "blacklight_version": "0.1.0",
                "windows_name": "Windows 11 Pro",
                "windows_version": "10.0",
                "windows_build": "26100",
                "architecture": "AMD64",
                "baseline_format_version": 1,
            },
            "firewall_rules": [
                {
                    "rule_name": "BrokenRule",
                }
            ],
        }

        with self.assertRaises(BaselineFileError):
            legacy_baseline_from_dict(data)

    def test_firewall_tuple_field_cannot_be_string(self):
        data = {
            "metadata": {
                "baseline_id": "baseline-test-001",
                "machine_id": "machine-test-001",
                "hostname": "BLACKLIGHT-TEST",
                "captured_at": "2026-09-21T17:30:00-04:00",
                "user_account": "BLACKLIGHT-TEST\\Alex",
                "blacklight_version": "0.1.0",
                "windows_name": "Windows 11 Pro",
                "windows_version": "10.0",
                "windows_build": "26100",
                "architecture": "AMD64",
                "baseline_format_version": 1,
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

        with self.assertRaises(BaselineFileError):
            legacy_baseline_from_dict(data)
