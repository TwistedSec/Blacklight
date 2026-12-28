import unittest

from blacklight.core.network_connection_profile_compare import (
    compare_network_connection_profile,
    compare_network_connection_profile_sets,
    get_network_connection_profile_changes,
)
from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.network import (
    NetworkConnectionProfileSnapshot,
)


class NetworkConnectionProfileCompareTests(
    unittest.TestCase
):
    def test_network_category_change_is_modified(
        self,
    ):
        baseline = NetworkConnectionProfileSnapshot(
            interface_alias="Wi-Fi",
            interface_index=5,
            network_category="Private",
            network_name="CXNK00C7EEF7 3",
        )

        current = NetworkConnectionProfileSnapshot(
            interface_alias="Wi-Fi",
            interface_index=5,
            network_category="Public",
            network_name="CXNK00C7EEF7 3",
        )

        comparison = (
            compare_network_connection_profile(
                baseline,
                current,
            )
        )

        self.assertEqual(
            comparison.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            comparison.interface_alias,
            "Wi-Fi",
        )
        self.assertEqual(
            comparison.interface_index,
            5,
        )
        self.assertEqual(
            comparison.changed_fields,
            ("network_category",),
        )
        self.assertIs(
            comparison.baseline,
            baseline,
        )
        self.assertIs(
            comparison.current,
            current,
        )


    def test_profile_sets_detect_modified_profile(
        self,
    ):
        baseline = NetworkConnectionProfileSnapshot(
            interface_alias="Wi-Fi",
            interface_index=5,
            network_category="Private",
            network_name="CXNK00C7EEF7 3",
        )

        current = NetworkConnectionProfileSnapshot(
            interface_alias="Wi-Fi",
            interface_index=5,
            network_category="Public",
            network_name="CXNK00C7EEF7 3",
        )

        comparisons = (
            compare_network_connection_profile_sets(
                (baseline,),
                (current,),
            )
        )

        self.assertEqual(
            len(comparisons),
            1,
        )
        self.assertEqual(
            comparisons[0].status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            comparisons[0].changed_fields,
            ("network_category",),
        )


    def test_profile_sets_detect_added_and_removed_profiles(
        self,
    ):
        removed = NetworkConnectionProfileSnapshot(
            interface_alias="Wi-Fi",
            interface_index=5,
            network_category="Private",
            network_name="Old Network",
        )

        added = NetworkConnectionProfileSnapshot(
            interface_alias="Ethernet",
            interface_index=7,
            network_category="Private",
            network_name="New Network",
        )

        comparisons = (
            compare_network_connection_profile_sets(
                (removed,),
                (added,),
            )
        )

        statuses = {
            (
                comparison.interface_index,
                comparison.interface_alias,
            ): comparison.status
            for comparison in comparisons
        }

        self.assertEqual(
            statuses[
                (5, "Wi-Fi")
            ],
            ComparisonStatus.REMOVED,
        )
        self.assertEqual(
            statuses[
                (7, "Ethernet")
            ],
            ComparisonStatus.ADDED,
        )


    def test_change_filter_excludes_unchanged_profiles(
        self,
    ):
        stable = NetworkConnectionProfileSnapshot(
            interface_alias="Ethernet",
            interface_index=7,
            network_category="Private",
            network_name="LAN",
        )

        before = NetworkConnectionProfileSnapshot(
            interface_alias="Wi-Fi",
            interface_index=5,
            network_category="Private",
            network_name="Wireless",
        )

        after = NetworkConnectionProfileSnapshot(
            interface_alias="Wi-Fi",
            interface_index=5,
            network_category="Public",
            network_name="Wireless",
        )

        comparisons = (
            compare_network_connection_profile_sets(
                (stable, before),
                (stable, after),
            )
        )

        changes = (
            get_network_connection_profile_changes(
                comparisons
            )
        )

        self.assertEqual(
            len(changes),
            1,
        )
        self.assertEqual(
            changes[0].interface_index,
            5,
        )
        self.assertEqual(
            changes[0].status,
            ComparisonStatus.MODIFIED,
        )


if __name__ == "__main__":
    unittest.main()
