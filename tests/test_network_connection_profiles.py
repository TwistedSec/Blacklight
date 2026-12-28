import json
import subprocess
import unittest
from unittest.mock import patch

from blacklight.collectors.network_connection_profiles import (
    NetworkConnectionProfileCollectorError,
    collect_network_connection_profiles,
    network_connection_profile_from_record,
)


class NetworkConnectionProfileRecordTests(unittest.TestCase):
    def test_complete_record_is_converted(self):
        profile = network_connection_profile_from_record(
            {
                "InterfaceAlias": "Ethernet",
                "InterfaceIndex": 12,
                "NetworkCategory": "Private",
                "NetworkName": "Home Network",
            }
        )

        self.assertEqual(
            profile.interface_alias,
            "Ethernet",
        )
        self.assertEqual(
            profile.interface_index,
            12,
        )
        self.assertEqual(
            profile.network_category,
            "Private",
        )
        self.assertEqual(
            profile.network_name,
            "Home Network",
        )

    def test_blank_network_name_becomes_none(self):
        profile = network_connection_profile_from_record(
            {
                "InterfaceAlias": "Wi-Fi",
                "InterfaceIndex": 7,
                "NetworkCategory": "Public",
                "NetworkName": "",
            }
        )

        self.assertIsNone(
            profile.network_name
        )

    def test_boolean_interface_index_is_rejected(self):
        with self.assertRaises(
            NetworkConnectionProfileCollectorError
        ):
            network_connection_profile_from_record(
                {
                    "InterfaceAlias": "Ethernet",
                    "InterfaceIndex": True,
                    "NetworkCategory": "Private",
                    "NetworkName": "Home",
                }
            )


class NetworkConnectionProfileCollectorTests(
    unittest.TestCase
):
    @patch(
        "blacklight.collectors."
        "network_connection_profiles.subprocess.run"
    )
    def test_multiple_profiles_are_sorted(
        self,
        mock_run,
    ):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=json.dumps(
                [
                    {
                        "InterfaceAlias": "Wi-Fi",
                        "InterfaceIndex": 18,
                        "NetworkCategory": "Public",
                        "NetworkName": "Guest",
                    },
                    {
                        "InterfaceAlias": "Ethernet",
                        "InterfaceIndex": 5,
                        "NetworkCategory": "Private",
                        "NetworkName": "Home",
                    },
                ]
            ),
            stderr="",
        )

        profiles = (
            collect_network_connection_profiles()
        )

        self.assertEqual(
            tuple(
                profile.interface_alias
                for profile in profiles
            ),
            (
                "Ethernet",
                "Wi-Fi",
            ),
        )

    @patch(
        "blacklight.collectors."
        "network_connection_profiles.subprocess.run"
    )
    def test_singleton_record_is_supported(
        self,
        mock_run,
    ):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=json.dumps(
                {
                    "InterfaceAlias": "Ethernet",
                    "InterfaceIndex": 5,
                    "NetworkCategory": "DomainAuthenticated",
                    "NetworkName": "corp.example",
                }
            ),
            stderr="",
        )

        profiles = (
            collect_network_connection_profiles()
        )

        self.assertEqual(len(profiles), 1)
        self.assertEqual(
            profiles[0].network_category,
            "DomainAuthenticated",
        )

    @patch(
        "blacklight.collectors."
        "network_connection_profiles.subprocess.run"
    )
    def test_empty_output_returns_empty_tuple(
        self,
        mock_run,
    ):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="",
            stderr="",
        )

        self.assertEqual(
            collect_network_connection_profiles(),
            (),
        )

    @patch(
        "blacklight.collectors."
        "network_connection_profiles.subprocess.run"
    )
    def test_invalid_json_raises_error(
        self,
        mock_run,
    ):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="{bad json",
            stderr="",
        )

        with self.assertRaises(
            NetworkConnectionProfileCollectorError
        ):
            collect_network_connection_profiles()

    @patch(
        "blacklight.collectors."
        "network_connection_profiles.subprocess.run"
    )
    def test_nonzero_exit_raises_error(
        self,
        mock_run,
    ):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=1,
            stdout="",
            stderr="Access denied",
        )

        with self.assertRaisesRegex(
            NetworkConnectionProfileCollectorError,
            "Access denied",
        ):
            collect_network_connection_profiles()

    @patch(
        "blacklight.collectors."
        "network_connection_profiles.subprocess.run",
        side_effect=OSError("PowerShell unavailable"),
    )
    def test_launch_failure_is_wrapped(
        self,
        mock_run,
    ):
        with self.assertRaises(
            NetworkConnectionProfileCollectorError
        ):
            collect_network_connection_profiles()


if __name__ == "__main__":
    unittest.main()
