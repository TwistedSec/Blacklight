import unittest

from blacklight.models.network import (
    NetworkConnectionProfileSnapshot,
)


class NetworkConnectionProfileSnapshotTests(unittest.TestCase):
    def test_required_profile_context_is_stored(self):
        profile = NetworkConnectionProfileSnapshot(
            interface_alias="Ethernet",
            interface_index=12,
            network_category="Private",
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
        self.assertIsNone(
            profile.network_name
        )

    def test_network_name_is_preserved(self):
        profile = NetworkConnectionProfileSnapshot(
            interface_alias="Wi-Fi",
            interface_index=7,
            network_category="Public",
            network_name="Coffee Shop WiFi",
        )

        self.assertEqual(
            profile.network_name,
            "Coffee Shop WiFi",
        )

    def test_domain_authenticated_category_is_preserved(self):
        profile = NetworkConnectionProfileSnapshot(
            interface_alias="Ethernet",
            interface_index=4,
            network_category="DomainAuthenticated",
            network_name="corp.example",
        )

        self.assertEqual(
            profile.network_category,
            "DomainAuthenticated",
        )


if __name__ == "__main__":
    unittest.main()
