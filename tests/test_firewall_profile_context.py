import unittest

from blacklight.core.firewall_profile_context import (
    derive_firewall_profile_usage,
    firewall_profile_name_for_network_category,
)
from blacklight.models.network import (
    NetworkConnectionProfileSnapshot,
)


def _network(
    alias,
    category,
):
    return NetworkConnectionProfileSnapshot(
        interface_alias=alias,
        interface_index=5,
        network_category=category,
        network_name="Test Network",
    )


class FirewallProfileContextTests(unittest.TestCase):
    def test_public_maps_to_public(self):
        self.assertEqual(
            firewall_profile_name_for_network_category(
                "Public"
            ),
            "Public",
        )

    def test_domain_authenticated_maps_to_domain(self):
        self.assertEqual(
            firewall_profile_name_for_network_category(
                "DomainAuthenticated"
            ),
            "Domain",
        )

    def test_unknown_category_returns_none(self):
        self.assertIsNone(
            firewall_profile_name_for_network_category(
                "FutureCategory"
            )
        )

    def test_active_profile_contains_interface(self):
        usage = derive_firewall_profile_usage(
            (
                "Domain",
                "Private",
                "Public",
            ),
            (
                _network(
                    "Wi-Fi",
                    "Public",
                ),
            ),
        )

        by_name = {
            item.profile_name: item
            for item in usage
        }

        self.assertTrue(
            by_name["Public"].active
        )
        self.assertEqual(
            by_name["Public"].interface_aliases,
            ("Wi-Fi",),
        )
        self.assertFalse(
            by_name["Private"].active
        )
        self.assertFalse(
            by_name["Domain"].active
        )

    def test_multiple_interfaces_can_use_same_profile(self):
        usage = derive_firewall_profile_usage(
            ("Private",),
            (
                _network(
                    "Wi-Fi",
                    "Private",
                ),
                _network(
                    "Ethernet",
                    "Private",
                ),
            ),
        )

        self.assertTrue(
            usage[0].active
        )
        self.assertEqual(
            usage[0].interface_aliases,
            (
                "Ethernet",
                "Wi-Fi",
            ),
        )

    def test_unknown_category_preserves_uncertainty(self):
        usage = derive_firewall_profile_usage(
            (
                "Domain",
                "Private",
                "Public",
            ),
            (
                _network(
                    "Adapter 1",
                    "FutureCategory",
                ),
            ),
        )

        self.assertTrue(
            all(
                item.active is None
                for item in usage
            )
        )


if __name__ == "__main__":
    unittest.main()
