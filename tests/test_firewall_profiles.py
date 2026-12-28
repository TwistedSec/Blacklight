import unittest
from unittest.mock import patch

from blacklight.collectors.firewall_profiles import (
    FirewallProfileCollectorError,
    collect_firewall_profiles,
    firewall_profile_from_record,
)


class FirewallProfileConversionTests(unittest.TestCase):
    def test_complete_record_becomes_profile(self):
        profile = firewall_profile_from_record(
            {
                "ProfileName": "Private",
                "Enabled": True,
                "DefaultInboundAction": "Block",
                "DefaultOutboundAction": "Allow",
                "NotifyOnListen": True,
                "LogAllowed": False,
                "LogBlocked": True,
                "LogFileName":
                    r"C:\Windows\firewall.log",
                "LogMaxSizeKilobytes": 4096,
                "DisabledInterfaceAliases": [
                    "Ethernet 2",
                ],
            }
        )

        self.assertEqual(
            profile.profile_name,
            "Private",
        )
        self.assertTrue(profile.enabled)
        self.assertEqual(
            profile.default_outbound_action,
            "Allow",
        )
        self.assertTrue(profile.log_blocked)
        self.assertEqual(
            profile.disabled_interface_aliases,
            ("Ethernet 2",),
        )

    def test_optional_values_can_be_empty(self):
        profile = firewall_profile_from_record(
            {
                "ProfileName": "Domain",
                "Enabled": False,
                "DefaultInboundAction": "",
                "DefaultOutboundAction": "",
                "NotifyOnListen": None,
                "LogAllowed": None,
                "LogBlocked": None,
                "LogFileName": "",
                "LogMaxSizeKilobytes": None,
                "DisabledInterfaceAliases": [],
            }
        )

        self.assertIsNone(
            profile.default_inbound_action
        )
        self.assertIsNone(
            profile.default_outbound_action
        )
        self.assertEqual(
            profile.disabled_interface_aliases,
            (),
        )

    def test_string_interface_collection_is_rejected(self):
        with self.assertRaises(ValueError):
            firewall_profile_from_record(
                {
                    "ProfileName": "Public",
                    "Enabled": True,
                    "DisabledInterfaceAliases":
                        "Ethernet",
                }
            )


class FirewallProfileCollectorTests(unittest.TestCase):
    @patch(
        "blacklight.collectors.firewall_profiles."
        "subprocess.run"
    )
    def test_multiple_profiles_are_returned_sorted(
        self,
        mock_run,
    ):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        [
            {
                "ProfileName": "Public",
                "Enabled": true
            },
            {
                "ProfileName": "Domain",
                "Enabled": true
            },
            {
                "ProfileName": "Private",
                "Enabled": true
            }
        ]
        """

        profiles = collect_firewall_profiles()

        self.assertEqual(
            tuple(
                profile.profile_name
                for profile in profiles
            ),
            (
                "Domain",
                "Private",
                "Public",
            ),
        )

    @patch(
        "blacklight.collectors.firewall_profiles."
        "subprocess.run"
    )
    def test_singleton_object_is_supported(
        self,
        mock_run,
    ):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        {
            "ProfileName": "Private",
            "Enabled": true
        }
        """

        profiles = collect_firewall_profiles()

        self.assertEqual(len(profiles), 1)
        self.assertEqual(
            profiles[0].profile_name,
            "Private",
        )

    @patch(
        "blacklight.collectors.firewall_profiles."
        "subprocess.run"
    )
    def test_empty_output_returns_empty_tuple(
        self,
        mock_run,
    ):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = ""

        self.assertEqual(
            collect_firewall_profiles(),
            (),
        )

    @patch(
        "blacklight.collectors.firewall_profiles."
        "subprocess.run"
    )
    def test_invalid_json_is_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = "not-json"

        with self.assertRaisesRegex(
            FirewallProfileCollectorError,
            "invalid JSON",
        ):
            collect_firewall_profiles()

    @patch(
        "blacklight.collectors.firewall_profiles."
        "subprocess.run"
    )
    def test_nonzero_exit_is_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value.returncode = 1
        mock_run.return_value.stderr = (
            "Firewall query failed"
        )
        mock_run.return_value.stdout = ""

        with self.assertRaisesRegex(
            FirewallProfileCollectorError,
            "Firewall query failed",
        ):
            collect_firewall_profiles()

    @patch(
        "blacklight.collectors.firewall_profiles."
        "subprocess.run"
    )
    def test_launch_failure_is_wrapped(
        self,
        mock_run,
    ):
        mock_run.side_effect = OSError(
            "PowerShell unavailable"
        )

        with self.assertRaisesRegex(
            FirewallProfileCollectorError,
            "Unable to run",
        ):
            collect_firewall_profiles()


if __name__ == "__main__":
    unittest.main()
