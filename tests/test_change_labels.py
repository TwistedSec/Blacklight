import unittest

from blacklight.models.firewall import (
    FirewallRuleSnapshot,
)
from blacklight.models.review import ChangeReference
from blacklight.reporting.change_labels import format_change_reference


class ChangeLabelTests(unittest.TestCase):
    def test_formats_windows_service_reference(self):
        reference = ChangeReference(
            category="system.service",
            identity=("wuauserv",),
        )

        self.assertEqual(
            format_change_reference(reference),
            "Windows Service \N{EM DASH} wuauserv",
        )

    def test_formats_firewall_rule_reference(self):
        reference = ChangeReference(
            category="firewall.rule",
            identity=(
                "tcp query user{00000000-0000-4000-8000-000000000099}"
                "c:\\program files\\cisco packet tracer 9.0.0"
                "\\bin\\packettracer.exe",
            ),
        )

        label = format_change_reference(reference)

        self.assertTrue(
            label.startswith("Firewall Rule \N{EM DASH} ")
        )
        self.assertIn(
            "PacketTracer",
            label,
        )
        self.assertNotIn(
            "9b55d443",
            label,
        )

    def test_formats_known_category_labels(self):
        cases = {
            "privileged_access.group": (
                "Privileged Access Group"
            ),
            "privileged_access.membership": (
                "Privileged Access Membership"
            ),
            "remote_access.rdp.configuration": (
                "RDP Configuration"
            ),
            "remote_access.openssh.capability": (
                "OpenSSH Capability"
            ),
            "remote_access.openssh.config": (
                "OpenSSH Configuration"
            ),
            "remote_access.openssh.authorized_key_location": (
                "OpenSSH Authorized Key Location"
            ),
            "remote_access.winrm.configuration": (
                "WinRM Configuration"
            ),
            "remote_access.winrm.listener": (
                "WinRM Listener"
            ),
            "remote_access.winrm.plugin": (
                "WinRM Plugin"
            ),
            "firewall.profile": (
                "Firewall Profile"
            ),
            "firewall.rule": (
                "Firewall Rule"
            ),
            "network.connection_profile": (
                "Network Profile"
            ),
            "persistence.run_key": (
                "Startup Run Key"
            ),
            "persistence.startup_entry": (
                "Startup Entry"
            ),
            "system.service": (
                "Windows Service"
            ),
            "persistence.scheduled_task": (
                "Scheduled Task"
            ),
            "network.tcp_listener": (
                "TCP Listener"
            ),
            "persistence.wmi_event_filter": (
                "WMI Event Filter"
            ),
            "persistence.wmi_event_consumer": (
                "WMI Event Consumer"
            ),
            "persistence.wmi_event_binding": (
                "WMI Event Binding"
            ),
        }

        for category, expected_label in cases.items():
            with self.subTest(category=category):
                reference = ChangeReference(
                    category=category,
                    identity=("Example",),
                )

                self.assertEqual(
                    format_change_reference(reference),
                    f"{expected_label} \N{EM DASH} Example",
                )


    def test_formats_friendly_known_identities(self):
        cases = (
            (
                ChangeReference(
                    category="remote_access.rdp.configuration",
                    identity=("configuration",),
                ),
                "RDP Configuration",
            ),
            (
                ChangeReference(
                    category="remote_access.winrm.configuration",
                    identity=("configuration",),
                ),
                "WinRM Configuration",
            ),
            (
                ChangeReference(
                    category="network.connection_profile",
                    identity=("7", "wi-fi"),
                ),
                "Network Profile \N{EM DASH} wi-fi (Interface 7)",
            ),
            (
                ChangeReference(
                    category="persistence.scheduled_task",
                    identity=(
                        r"\microsoft\windows\updateorchestrator\\",
                        "reboot",
                    ),
                ),
                (
                    "Scheduled Task \N{EM DASH} "
                    r"\microsoft\windows\updateorchestrator\reboot"
                ),
            ),
            (
                ChangeReference(
                    category="network.tcp_listener",
                    identity=("0.0.0.0", "3389"),
                ),
                "TCP Listener \N{EM DASH} Port 3389 on all interfaces",
            ),
            (
                ChangeReference(
                    category="privileged_access.membership",
                    identity=(
                        "S-1-5-32-544",
                        "S-1-5-21-1000",
                    ),
                ),
                (
                    "Privileged Access Membership \N{EM DASH} "
                    "Group SID S-1-5-32-544 \N{RIGHTWARDS ARROW} "
                    "Member SID S-1-5-21-1000"
                ),
            ),
        )

        for reference, expected in cases:
            with self.subTest(
                category=reference.category
            ):
                self.assertEqual(
                    format_change_reference(reference),
                    expected,
                )


    def test_firewall_rule_uses_observed_rule_evidence(self):
        reference = ChangeReference(
            category="firewall.rule",
            identity=("generated-firewall-rule-id",),
        )

        rule = FirewallRuleSnapshot(
            rule_name="generated-firewall-rule-id",
            display_name="Cisco Packet Tracer",
            direction="Outbound",
            action="Allow",
            enabled=True,
            program=(
                r"C:\Program Files\Cisco Packet Tracer 9.0.0"
                r"\bin\PacketTracer.exe"
            ),
        )

        self.assertEqual(
            format_change_reference(
                reference,
                firewall_rules=(rule,),
            ),
            (
                "Firewall Rule \N{EM DASH} "
                "Cisco Packet Tracer "
                "\N{EM DASH} Outbound / Allow"
            ),
        )


    def test_firewall_rule_skips_indirect_resource_display_name(
        self,
    ):
        reference = ChangeReference(
            category="firewall.rule",
            identity=("generated-firewall-rule-id",),
        )

        rule = FirewallRuleSnapshot(
            rule_name="generated-firewall-rule-id",
            display_name=(
                "@{MicrosoftWindows.60909653.Filons_1000.26100.9549.0_x64"
                "__cw5n1h2txyewy?"
                "ms-resource://MicrosoftWindows.60909653.Filons/"
                "Resources/ProductPkgDisplayName}"
            ),
            direction="Outbound",
            action="Allow",
            enabled=True,
            package_family_name=(
                "MicrosoftWindows.60909653.Filons_cw5n1h2txyewy"
            ),
        )

        self.assertEqual(
            format_change_reference(
                reference,
                firewall_rules=(rule,),
            ),
            (
                "Firewall Rule \N{EM DASH} "
                "MicrosoftWindows.60909653.Filons_cw5n1h2txyewy "
                "\N{EM DASH} Outbound / Allow"
            ),
        )


    def test_unknown_category_preserves_readable_identity(self):
        reference = ChangeReference(
            category="example.future_category",
            identity=("ExampleThing",),
        )

        self.assertEqual(
            format_change_reference(reference),
            "example.future_category \N{EM DASH} ExampleThing",
        )


if __name__ == "__main__":
    unittest.main()
