import unittest

from blacklight.core.firewall_inbound_context import (
    derive_inbound_policy_context,
    get_active_inbound_policy_context,
)
from blacklight.models.firewall import FirewallProfileSnapshot
from blacklight.models.network import (
    NetworkConnectionProfileSnapshot,
)


def _firewall_profile(
    name,
    inbound,
    *,
    enabled=True,
):
    return FirewallProfileSnapshot(
        profile_name=name,
        enabled=enabled,
        default_inbound_action=inbound,
        default_outbound_action="Allow",
    )


def _network_profile(
    alias,
    category,
):
    return NetworkConnectionProfileSnapshot(
        interface_alias=alias,
        interface_index=5,
        network_category=category,
        network_name="Test Network",
    )


class FirewallInboundContextTests(unittest.TestCase):
    def test_active_public_policy_is_derived(self):
        contexts = derive_inbound_policy_context(
            (
                _firewall_profile(
                    "Domain",
                    "Block",
                ),
                _firewall_profile(
                    "Private",
                    "Block",
                ),
                _firewall_profile(
                    "Public",
                    "Block",
                ),
            ),
            (
                _network_profile(
                    "Wi-Fi",
                    "Public",
                ),
            ),
        )

        by_name = {
            context.profile_name: context
            for context in contexts
        }

        self.assertFalse(
            by_name["Domain"].active
        )
        self.assertFalse(
            by_name["Private"].active
        )
        self.assertTrue(
            by_name["Public"].active
        )
        self.assertTrue(
            by_name["Public"].enabled
        )
        self.assertEqual(
            by_name["Public"].default_inbound_action,
            "Block",
        )
        self.assertEqual(
            by_name["Public"].interface_aliases,
            ("Wi-Fi",),
        )

    def test_active_filter_returns_only_active_profiles(self):
        contexts = derive_inbound_policy_context(
            (
                _firewall_profile(
                    "Private",
                    "Block",
                ),
                _firewall_profile(
                    "Public",
                    "Block",
                ),
            ),
            (
                _network_profile(
                    "Wi-Fi",
                    "Public",
                ),
            ),
        )

        active = get_active_inbound_policy_context(
            contexts
        )

        self.assertEqual(len(active), 1)
        self.assertEqual(
            active[0].profile_name,
            "Public",
        )

    def test_multiple_active_profiles_are_preserved(self):
        contexts = derive_inbound_policy_context(
            (
                _firewall_profile(
                    "Private",
                    "Block",
                ),
                _firewall_profile(
                    "Public",
                    "Block",
                ),
            ),
            (
                _network_profile(
                    "Ethernet",
                    "Private",
                ),
                _network_profile(
                    "Wi-Fi",
                    "Public",
                ),
            ),
        )

        active = get_active_inbound_policy_context(
            contexts
        )

        self.assertEqual(
            tuple(
                context.profile_name
                for context in active
            ),
            (
                "Private",
                "Public",
            ),
        )

    def test_unknown_network_category_preserves_uncertainty(self):
        contexts = derive_inbound_policy_context(
            (
                _firewall_profile(
                    "Private",
                    "Block",
                ),
                _firewall_profile(
                    "Public",
                    "Block",
                ),
            ),
            (
                _network_profile(
                    "Adapter 1",
                    "FutureCategory",
                ),
            ),
        )

        self.assertTrue(
            all(
                context.active is None
                for context in contexts
            )
        )

        self.assertEqual(
            get_active_inbound_policy_context(
                contexts
            ),
            (),
        )

    def test_disabled_firewall_state_is_preserved(self):
        contexts = derive_inbound_policy_context(
            (
                _firewall_profile(
                    "Public",
                    "Block",
                    enabled=False,
                ),
            ),
            (
                _network_profile(
                    "Wi-Fi",
                    "Public",
                ),
            ),
        )

        self.assertTrue(
            contexts[0].active
        )
        self.assertFalse(
            contexts[0].enabled
        )


if __name__ == "__main__":
    unittest.main()
