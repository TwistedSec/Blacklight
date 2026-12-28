import unittest

from blacklight.core.wake_on_lan_compare import (
    compare_wake_on_lan_adapter_sets,
)
from blacklight.models.wake_on_lan import (
    WakeOnLanAdapterSnapshot,
)


class WakeOnLanCompareTests(unittest.TestCase):
    def test_failed_query_prevents_false_configuration_changes(self):
        from dataclasses import replace

        # Synthetic adapter with deliberately conflicting
        # observations. A failed query cannot prove a change.
        baseline = WakeOnLanAdapterSnapshot(
            interface_alias="TEST-ETHERNET",
            interface_guid="00000000-0000-4000-8000-000000000001",
            wake_on_magic_packet="Enabled",
            wake_on_pattern="Enabled",
            power_management_query_status="Succeeded",
        )

        current = replace(
            baseline,
            wake_on_magic_packet="Disabled",
            wake_on_pattern="Disabled",
        )

        for old_status, new_status in (
            ("Failed", "Succeeded"),
            ("Succeeded", "Failed"),
        ):
            with self.subTest(
                baseline_status=old_status,
                current_status=new_status,
            ):
                comparison = compare_wake_on_lan_adapter_sets(
                    (
                        replace(
                            baseline,
                            power_management_query_status=old_status,
                        ),
                    ),
                    (
                        replace(
                            current,
                            power_management_query_status=new_status,
                        ),
                    ),
                )

                self.assertEqual(
                    len(comparison.adapter_comparisons),
                    1,
                )

                adapter = comparison.adapter_comparisons[0]

                self.assertEqual(adapter.changed_fields, ())
                self.assertEqual(
                    adapter.unavailable_fields,
                    (
                        "wake_on_magic_packet",
                        "wake_on_pattern",
                    ),
                )


    def test_missing_guid_does_not_guess_adapter_identity(self):
        # Matching aliases do not establish adapter identity.
        for missing_guid in (None, "", "   "):
            with self.subTest(guid=missing_guid):
                baseline = WakeOnLanAdapterSnapshot(
                    interface_alias="Ethernet",
                    interface_guid=missing_guid,
                    wake_on_magic_packet="Enabled",
                    wake_on_pattern="Disabled",
                    power_management_query_status="Succeeded",
                )

                current = WakeOnLanAdapterSnapshot(
                    interface_alias="Ethernet",
                    interface_guid=missing_guid,
                    wake_on_magic_packet="Disabled",
                    wake_on_pattern="Disabled",
                    power_management_query_status="Succeeded",
                )

                comparison = compare_wake_on_lan_adapter_sets(
                    (baseline,),
                    (current,),
                )

                self.assertEqual(
                    comparison.adapter_comparisons,
                    (),
                )
                self.assertEqual(
                    comparison.unmatched_baseline,
                    (baseline,),
                )
                self.assertEqual(
                    comparison.unmatched_current,
                    (current,),
                )


    def test_duplicate_guid_rejects_ambiguous_identity(self):
        from dataclasses import replace

        guid = "AAAAAAAA-0000-4000-8000-000000000001"

        adapter = WakeOnLanAdapterSnapshot(
            interface_alias="Ethernet",
            interface_guid=guid,
            wake_on_magic_packet="Enabled",
            wake_on_pattern="Disabled",
            power_management_query_status="Succeeded",
        )

        duplicate = replace(
            adapter,
            interface_alias="Ethernet 2",
            interface_guid=guid.lower(),
        )

        for baseline, current in (
            ((adapter, duplicate), (adapter,)),
            ((adapter,), (adapter, duplicate)),
        ):
            with (
                self.subTest(
                    baseline_count=len(baseline),
                    current_count=len(current),
                ),
                self.assertRaisesRegex(
                    ValueError,
                    "Duplicate Wake-on-LAN adapter GUID",
                ),
            ):
                compare_wake_on_lan_adapter_sets(
                    baseline,
                    current,
                )


    def test_multiple_adapters_match_by_guid_not_order(self):
        from dataclasses import replace

        def adapter(alias, guid):
            return WakeOnLanAdapterSnapshot(
                interface_alias=alias,
                interface_guid=guid,
                wake_on_magic_packet="Enabled",
                wake_on_pattern="Disabled",
                power_management_query_status="Succeeded",
            )

        baseline_a = adapter(
            "Ethernet",
            "AAAAAAAA-0000-4000-8000-000000000001",
        )
        baseline_b = adapter(
            "Wi-Fi",
            "BBBBBBBB-0000-4000-8000-000000000002",
        )
        baseline_c = adapter(
            "Old Adapter",
            "CCCCCCCC-0000-4000-8000-000000000003",
        )

        current_a = replace(
            baseline_a,
            interface_alias="Ethernet 2",
            wake_on_magic_packet="Disabled",
        )
        current_b = replace(
            baseline_b,
            interface_guid=baseline_b.interface_guid.lower(),
            wake_on_pattern="Enabled",
        )
        current_d = adapter(
            "New Adapter",
            "DDDDDDDD-0000-4000-8000-000000000004",
        )

        comparison = compare_wake_on_lan_adapter_sets(
            (baseline_a, baseline_b, baseline_c),
            (current_d, current_b, current_a),
        )

        self.assertEqual(len(comparison.adapter_comparisons), 2)

        first, second = comparison.adapter_comparisons

        self.assertEqual(first.baseline, baseline_a)
        self.assertEqual(first.current, current_a)
        self.assertEqual(
            first.changed_fields,
            ("wake_on_magic_packet",),
        )

        self.assertEqual(second.baseline, baseline_b)
        self.assertEqual(second.current, current_b)
        self.assertEqual(
            second.changed_fields,
            ("wake_on_pattern",),
        )

        # Unmatched evidence is not proof of an adapter
        # being physically added or removed.
        self.assertEqual(
            comparison.unmatched_baseline,
            (baseline_c,),
        )
        self.assertEqual(
            comparison.unmatched_current,
            (current_d,),
        )


    def test_guid_matching_survives_adapter_rename(self):
        # Fictional adapters with the same stable GUID.
        baseline = (
            WakeOnLanAdapterSnapshot(
                interface_alias="Ethernet",
                interface_guid="00000000-0000-4000-8000-000000000001",
                wake_on_magic_packet="Enabled",
                wake_on_pattern="Disabled",
                power_management_query_status="Succeeded",
            ),
        )

        current = (
            WakeOnLanAdapterSnapshot(
                interface_alias="Ethernet 2",
                interface_guid="00000000-0000-4000-8000-000000000001",
                wake_on_magic_packet="Disabled",
                wake_on_pattern="Disabled",
                power_management_query_status="Succeeded",
            ),
        )

        comparison = compare_wake_on_lan_adapter_sets(
            baseline,
            current,
        )

        self.assertEqual(len(comparison.adapter_comparisons), 1)

        adapter = comparison.adapter_comparisons[0]

        self.assertEqual(
            adapter.changed_fields,
            ("wake_on_magic_packet",),
        )
        self.assertEqual(adapter.unavailable_fields, ())

        # Retain both observed names for technician review.
        self.assertEqual(
            adapter.baseline.interface_alias,
            "Ethernet",
        )
        self.assertEqual(
            adapter.current.interface_alias,
            "Ethernet 2",
        )


if __name__ == "__main__":
    unittest.main()
