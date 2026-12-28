import unittest

from blacklight.models.firewall import (
    FirewallProfileSnapshot,
    FirewallRuleSnapshot,
)


class FirewallRuleSnapshotTests(unittest.TestCase):
    def test_required_fields_are_stored(self):
        rule = FirewallRuleSnapshot(
            rule_name="TestRule",
            display_name="Test Rule",
            direction="Inbound",
            action="Allow",
            enabled=True,
        )

        self.assertEqual(rule.rule_name, "TestRule")
        self.assertEqual(rule.direction, "Inbound")
        self.assertEqual(rule.action, "Allow")
        self.assertTrue(rule.enabled)

    def test_optional_collections_default_to_empty_tuples(self):
        rule = FirewallRuleSnapshot(
            rule_name="TestRule",
            display_name="Test Rule",
            direction="Inbound",
            action="Allow",
            enabled=True,
        )

        self.assertEqual(rule.profiles, ())
        self.assertEqual(rule.local_ports, ())
        self.assertEqual(rule.remote_ports, ())
        self.assertEqual(rule.local_addresses, ())
        self.assertEqual(rule.remote_addresses, ())
        self.assertEqual(rule.interfaces, ())
        self.assertEqual(rule.interface_types, ())

    def test_security_relevant_values_are_stored(self):
        rule = FirewallRuleSnapshot(
            rule_name="WebRule",
            display_name="Web Rule",
            direction="Inbound",
            action="Allow",
            enabled=True,
            profiles=("Private",),
            protocol="TCP",
            local_ports=("8080",),
            remote_addresses=("Any",),
            program=r"C:\Example\server.exe",
        )

        self.assertEqual(rule.protocol, "TCP")
        self.assertEqual(rule.local_ports, ("8080",))
        self.assertEqual(rule.remote_addresses, ("Any",))
        self.assertEqual(rule.program, r"C:\Example\server.exe")

    def test_snapshot_is_immutable(self):
        rule = FirewallRuleSnapshot(
            rule_name="TestRule",
            display_name="Test Rule",
            direction="Inbound",
            action="Allow",
            enabled=True,
        )

        with self.assertRaises(Exception):
            rule.enabled = False


if __name__ == "__main__":
    unittest.main()


class FirewallSecurityIdentityFieldTests(unittest.TestCase):
    def test_security_identity_fields_are_stored(self):
        rule = FirewallRuleSnapshot(
            rule_name="SecurityRule",
            display_name="Security Rule",
            direction="Inbound",
            action="Allow",
            enabled=True,
            local_user="S-1-5-21-LOCAL",
            remote_user="S-1-5-21-REMOTE",
            remote_machine="S-1-5-21-MACHINE",
        )

        self.assertEqual(rule.local_user, "S-1-5-21-LOCAL")
        self.assertEqual(rule.remote_user, "S-1-5-21-REMOTE")
        self.assertEqual(
            rule.remote_machine,
            "S-1-5-21-MACHINE",
        )


class FirewallProfileSnapshotTests(unittest.TestCase):
    def test_required_profile_fields_are_stored(self):
        profile = FirewallProfileSnapshot(
            profile_name="Private",
            enabled=True,
        )

        self.assertEqual(
            profile.profile_name,
            "Private",
        )
        self.assertTrue(profile.enabled)

    def test_profile_policy_context_is_stored(self):
        profile = FirewallProfileSnapshot(
            profile_name="Public",
            enabled=True,
            default_inbound_action="Block",
            default_outbound_action="Allow",
            notify_on_listen=True,
            log_allowed=False,
            log_blocked=True,
            log_file_name=(
                r"C:\Windows\System32\LogFiles\Firewall\pfirewall.log"
            ),
            log_max_size_kilobytes=4096,
            disabled_interface_aliases=(
                "Ethernet 2",
            ),
        )

        self.assertEqual(
            profile.default_inbound_action,
            "Block",
        )
        self.assertEqual(
            profile.default_outbound_action,
            "Allow",
        )
        self.assertTrue(profile.notify_on_listen)
        self.assertFalse(profile.log_allowed)
        self.assertTrue(profile.log_blocked)
        self.assertEqual(
            profile.disabled_interface_aliases,
            ("Ethernet 2",),
        )

    def test_optional_profile_values_default_safely(self):
        profile = FirewallProfileSnapshot(
            profile_name="Domain",
            enabled=False,
        )

        self.assertIsNone(
            profile.default_inbound_action
        )
        self.assertIsNone(
            profile.default_outbound_action
        )
        self.assertIsNone(profile.notify_on_listen)
        self.assertIsNone(profile.log_allowed)
        self.assertIsNone(profile.log_blocked)
        self.assertIsNone(profile.log_file_name)
        self.assertIsNone(
            profile.log_max_size_kilobytes
        )
        self.assertEqual(
            profile.disabled_interface_aliases,
            (),
        )


if __name__ == "__main__":
    unittest.main()
