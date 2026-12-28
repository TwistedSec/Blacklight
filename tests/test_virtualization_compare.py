import unittest

from blacklight.core.virtualization_compare import (
    compare_virtualization,
)
from blacklight.models.virtualization import (
    VirtualizationSnapshot,
)


class VirtualizationCompareTests(unittest.TestCase):
    def test_known_configuration_and_vbs_state_changes(self):
        # Entirely synthetic Windows virtualization evidence.
        baseline = VirtualizationSnapshot(
            hypervisor_present=False,
            virtualization_firmware_enabled=True,
            vm_monitor_mode_extensions=True,
            vbs_status=1,
            computer_system_query_status="Succeeded",
            processor_query_status="Succeeded",
            device_guard_query_status="Succeeded",
        )

        current = VirtualizationSnapshot(
            hypervisor_present=True,
            virtualization_firmware_enabled=False,
            vm_monitor_mode_extensions=True,
            vbs_status=2,
            computer_system_query_status="Succeeded",
            processor_query_status="Succeeded",
            device_guard_query_status="Succeeded",
        )

        comparison = compare_virtualization(baseline, current)

        self.assertEqual(
            comparison.changed_fields,
            (
                "hypervisor_present",
                "virtualization_firmware_enabled",
                "vbs_status",
            ),
        )
        self.assertEqual(comparison.unavailable_fields, ())

    def test_failed_source_overrides_conflicting_observations(self):
        from dataclasses import replace

        # Contradictory synthetic VBS values cannot establish
        # a change when either Device Guard query failed.
        baseline = VirtualizationSnapshot(
            hypervisor_present=False,
            virtualization_firmware_enabled=True,
            vm_monitor_mode_extensions=True,
            vbs_status=1,
            computer_system_query_status="Succeeded",
            processor_query_status="Succeeded",
            device_guard_query_status="Succeeded",
        )
        current = replace(baseline, vbs_status=2)

        for baseline_status, current_status in (
            ("Failed", "Succeeded"),
            ("Succeeded", "Failed"),
        ):
            with self.subTest(
                baseline_query=baseline_status,
                current_query=current_status,
            ):
                comparison = compare_virtualization(
                    replace(
                        baseline,
                        device_guard_query_status=baseline_status,
                    ),
                    replace(
                        current,
                        device_guard_query_status=current_status,
                    ),
                )

                self.assertEqual(comparison.changed_fields, ())
                self.assertEqual(
                    comparison.unavailable_fields,
                    ("vbs_status",),
                )


    def test_failed_queries_are_not_configuration_changes(self):
        baseline = VirtualizationSnapshot(
            hypervisor_present=False,
            virtualization_firmware_enabled=True,
            vm_monitor_mode_extensions=True,
            vbs_status=2,
            computer_system_query_status="Succeeded",
            processor_query_status="Succeeded",
            device_guard_query_status="Succeeded",
        )

        current = VirtualizationSnapshot(
            hypervisor_present=False,
            virtualization_firmware_enabled=None,
            vm_monitor_mode_extensions=None,
            vbs_status=None,
            computer_system_query_status="Succeeded",
            processor_query_status="Failed",
            device_guard_query_status="Failed",
        )

        comparison = compare_virtualization(baseline, current)

        self.assertEqual(comparison.changed_fields, ())
        self.assertEqual(
            comparison.unavailable_fields,
            (
                "virtualization_firmware_enabled",
                "vm_monitor_mode_extensions",
                "vbs_status",
            ),
        )

        # Query statuses are collection diagnostics, not
        # observed security configuration changes.
        self.assertNotIn(
            "device_guard_query_status",
            comparison.changed_fields,
        )


if __name__ == "__main__":
    unittest.main()
