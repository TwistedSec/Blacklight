import unittest
from unittest.mock import patch

from blacklight.collectors.firewall_rules import (
    FirewallRuleCollectorError,
    collect_firewall_rules,
    firewall_rule_from_record,
)


class FirewallRuleRecordConversionTests(unittest.TestCase):
    def test_complete_record_becomes_firewall_snapshot(self):
        record = {
            "Name": "TestRule",
            "DisplayName": "Test Rule",
            "Direction": "Inbound",
            "Action": "Allow",
            "Enabled": True,
            "Profiles": ["Private", "Domain"],
            "Protocol": "TCP",
            "LocalPorts": ["443", "8443"],
            "RemotePorts": ["Any"],
            "LocalAddresses": ["Any"],
            "RemoteAddresses": ["LocalSubnet"],
            "Program": r"C:\Program Files\Example\example.exe",
            "Service": "ExampleService",
            "Package": "Any",
            "PackageFamilyName": None,
            "Interfaces": ["Ethernet"],
            "InterfaceTypes": ["Wired"],
            "Owner": "S-1-5-18",
            "Authentication": "NotRequired",
            "Encryption": "NotRequired",
            "OverrideBlockRules": False,
            "LocalUser": "Any",
            "RemoteUser": "Any",
            "RemoteMachine": "Any",
        }

        rule = firewall_rule_from_record(record)

        self.assertEqual(rule.rule_name, "TestRule")
        self.assertEqual(rule.display_name, "Test Rule")
        self.assertEqual(rule.direction, "Inbound")
        self.assertEqual(rule.action, "Allow")
        self.assertTrue(rule.enabled)

        self.assertEqual(
            rule.profiles,
            ("Private", "Domain"),
        )
        self.assertEqual(rule.protocol, "TCP")
        self.assertEqual(
            rule.local_ports,
            ("443", "8443"),
        )
        self.assertEqual(
            rule.remote_addresses,
            ("LocalSubnet",),
        )

        self.assertEqual(
            rule.program,
            r"C:\Program Files\Example\example.exe",
        )
        self.assertEqual(
            rule.service,
            "ExampleService",
        )
        self.assertEqual(
            rule.interfaces,
            ("Ethernet",),
        )

        self.assertEqual(rule.owner, "S-1-5-18")
        self.assertFalse(rule.override_block_rules)
        self.assertEqual(rule.local_user, "Any")
        self.assertEqual(rule.remote_user, "Any")
        self.assertEqual(rule.remote_machine, "Any")

    def test_missing_optional_values_use_safe_defaults(self):
        record = {
            "Name": "MinimalRule",
            "DisplayName": "Minimal Rule",
            "Direction": "Outbound",
            "Action": "Block",
            "Enabled": False,
        }

        rule = firewall_rule_from_record(record)

        self.assertFalse(rule.enabled)
        self.assertEqual(rule.profiles, ())
        self.assertIsNone(rule.protocol)
        self.assertEqual(rule.local_ports, ())
        self.assertEqual(rule.remote_ports, ())
        self.assertEqual(rule.local_addresses, ())
        self.assertEqual(rule.remote_addresses, ())
        self.assertIsNone(rule.program)
        self.assertIsNone(rule.service)
        self.assertIsNone(rule.override_block_rules)

    def test_common_boolean_representations_are_accepted(self):
        cases = (
            (True, True),
            (False, False),
            ("True", True),
            ("False", False),
            (1, True),
            (0, False),
        )

        for raw_value, expected in cases:
            with self.subTest(raw_value=raw_value):
                record = {
                    "Name": "BooleanRule",
                    "DisplayName": "Boolean Rule",
                    "Direction": "Inbound",
                    "Action": "Allow",
                    "Enabled": raw_value,
                }

                rule = firewall_rule_from_record(record)

                self.assertEqual(
                    rule.enabled,
                    expected,
                )

    def test_missing_required_field_is_rejected(self):
        record = {
            "DisplayName": "Missing Name",
            "Direction": "Inbound",
            "Action": "Allow",
            "Enabled": True,
        }

        with self.assertRaises(KeyError):
            firewall_rule_from_record(record)

    def test_malformed_boolean_is_rejected(self):
        record = {
            "Name": "BadBoolean",
            "DisplayName": "Bad Boolean",
            "Direction": "Inbound",
            "Action": "Allow",
            "Enabled": "Maybe",
        }

        with self.assertRaisesRegex(
            ValueError,
            "boolean value is malformed",
        ):
            firewall_rule_from_record(record)


if __name__ == "__main__":
    unittest.main()



class FirewallRuleCollectorTests(unittest.TestCase):
    @patch("blacklight.collectors.firewall_rules.subprocess.run")
    def test_valid_json_records_become_firewall_rules(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        [
            {
                "Name": "InboundRule",
                "DisplayName": "Inbound Rule",
                "Direction": "Inbound",
                "Action": "Allow",
                "Enabled": "True",
                "Profiles": ["Private"],
                "Protocol": "TCP",
                "LocalPorts": ["443"],
                "RemotePorts": ["Any"],
                "LocalAddresses": ["Any"],
                "RemoteAddresses": ["LocalSubnet"],
                "Program": "Any",
                "Service": "Any",
                "Package": "Any",
                "Interfaces": ["Any"],
                "InterfaceTypes": ["Any"]
            },
            {
                "Name": "OutboundRule",
                "DisplayName": "Outbound Rule",
                "Direction": "Outbound",
                "Action": "Block",
                "Enabled": "False"
            }
        ]
        """

        rules = collect_firewall_rules()

        self.assertEqual(len(rules), 2)

        self.assertEqual(
            rules[0].rule_name,
            "InboundRule",
        )
        self.assertTrue(rules[0].enabled)
        self.assertEqual(
            rules[0].local_ports,
            ("443",),
        )

        self.assertEqual(
            rules[1].rule_name,
            "OutboundRule",
        )
        self.assertFalse(rules[1].enabled)

    @patch("blacklight.collectors.firewall_rules.subprocess.run")
    def test_single_json_object_is_accepted(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        {
            "Name": "SingleRule",
            "DisplayName": "Single Rule",
            "Direction": "Inbound",
            "Action": "Allow",
            "Enabled": "True"
        }
        """

        rules = collect_firewall_rules()

        self.assertEqual(len(rules), 1)
        self.assertEqual(
            rules[0].rule_name,
            "SingleRule",
        )

    @patch("blacklight.collectors.firewall_rules.subprocess.run")
    def test_empty_output_returns_empty_tuple(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = ""

        rules = collect_firewall_rules()

        self.assertEqual(rules, ())

    @patch("blacklight.collectors.firewall_rules.subprocess.run")
    def test_nonzero_exit_raises_collector_error(self, mock_run):
        mock_run.return_value.returncode = 1
        mock_run.return_value.stderr = "Firewall access denied"
        mock_run.return_value.stdout = ""

        with self.assertRaisesRegex(
            FirewallRuleCollectorError,
            "Firewall access denied",
        ):
            collect_firewall_rules()

    @patch("blacklight.collectors.firewall_rules.subprocess.run")
    def test_invalid_json_raises_collector_error(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = "not-json"

        with self.assertRaisesRegex(
            FirewallRuleCollectorError,
            "invalid JSON",
        ):
            collect_firewall_rules()

    @patch("blacklight.collectors.firewall_rules.subprocess.run")
    def test_malformed_record_raises_collector_error(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        [
            {
                "Name": "IncompleteRule"
            }
        ]
        """

        with self.assertRaisesRegex(
            FirewallRuleCollectorError,
            "record is malformed",
        ):
            collect_firewall_rules()

    @patch("blacklight.collectors.firewall_rules.subprocess.run")
    def test_powershell_launch_failure_is_wrapped(self, mock_run):
        mock_run.side_effect = OSError("PowerShell unavailable")

        with self.assertRaisesRegex(
            FirewallRuleCollectorError,
            "Unable to run",
        ):
            collect_firewall_rules()
