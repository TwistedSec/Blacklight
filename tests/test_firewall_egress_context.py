import unittest

from blacklight.core.firewall_egress_context import (
    derive_outbound_policy_context,
    get_active_outbound_policy_context,
)
from blacklight.models.firewall import FirewallProfileSnapshot
from blacklight.models.network import (
    NetworkConnectionProfileSnapshot,
)


def _firewall_profile(
    name,
    outbound,
):
    return FirewallProfileSnapshot(
        profile_name=name,
        enabled=True,
        default_inbound_action="Block",
        default_outbound_action=outbound,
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


class FirewallEgressContextTests(unittest.TestCase):
    def test_active_public_policy_is_derived(self):
        contexts = derive_outbound_policy_context(
            (
                _firewall_profile(
                    "Domain",
                    "Allow",
                ),
                _firewall_profile(
                    "Private",
                    "Allow",
                ),
                _firewall_profile(
                    "Public",
                    "Allow",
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
        self.assertEqual(
            by_name["Public"].default_outbound_action,
            "Allow",
        )
        self.assertEqual(
            by_name["Public"].interface_aliases,
            ("Wi-Fi",),
        )

    def test_active_context_filter_returns_only_active_profiles(self):
        contexts = derive_outbound_policy_context(
            (
                _firewall_profile(
                    "Private",
                    "Block",
                ),
                _firewall_profile(
                    "Public",
                    "Allow",
                ),
            ),
            (
                _network_profile(
                    "Wi-Fi",
                    "Public",
                ),
            ),
        )

        active = get_active_outbound_policy_context(
            contexts
        )

        self.assertEqual(
            len(active),
            1,
        )
        self.assertEqual(
            active[0].profile_name,
            "Public",
        )

    def test_multiple_active_profiles_are_preserved(self):
        contexts = derive_outbound_policy_context(
            (
                _firewall_profile(
                    "Private",
                    "Block",
                ),
                _firewall_profile(
                    "Public",
                    "Allow",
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

        active = get_active_outbound_policy_context(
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
        contexts = derive_outbound_policy_context(
            (
                _firewall_profile(
                    "Private",
                    "Allow",
                ),
                _firewall_profile(
                    "Public",
                    "Allow",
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
            get_active_outbound_policy_context(
                contexts
            ),
            (),
        )

    def test_missing_default_outbound_action_is_preserved(self):
        profile = FirewallProfileSnapshot(
            profile_name="Public",
            enabled=True,
            default_outbound_action=None,
        )

        contexts = derive_outbound_policy_context(
            (profile,),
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
        self.assertIsNone(
            contexts[0].default_outbound_action
        )


if __name__ == "__main__":
    unittest.main()
