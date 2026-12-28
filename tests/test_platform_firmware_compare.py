import unittest

from blacklight.core.platform_firmware_compare import (
    compare_platform_firmware,
)
from blacklight.models.platform_firmware import (
    PlatformFirmwareSnapshot,
)


class PlatformFirmwareCompareTests(unittest.TestCase):
    def test_secure_boot_known_and_unknown_transitions(self):
        from dataclasses import replace

        # All values belong to fictional firmware snapshots.
        baseline = PlatformFirmwareSnapshot(
            bios_manufacturer="Example Vendor",
            bios_version="TEST-A1",
            bios_release_date="2026-01-01",
            boot_mode="UEFI",
            secure_boot_enabled=False,
        )

        cases = (
            (False, True, ("secure_boot_enabled",), ()),
            (False, False, (), ()),
            (None, False, (), ("secure_boot_enabled",)),
            (True, None, (), ("secure_boot_enabled",)),
        )

        for old, new, expected_changes, expected_unknown in cases:
            with self.subTest(baseline=old, current=new):
                comparison = compare_platform_firmware(
                    replace(baseline, secure_boot_enabled=old),
                    replace(baseline, secure_boot_enabled=new),
                )

                self.assertEqual(
                    comparison.changed_fields,
                    expected_changes,
                )
                self.assertEqual(
                    comparison.unavailable_fields,
                    expected_unknown,
                )


    def test_known_changes_exclude_unknown_observations(self):
        # Synthetic firmware evidence only.
        baseline = PlatformFirmwareSnapshot(
            bios_manufacturer="Example Vendor",
            bios_version="TEST-A1",
            bios_release_date="2026-01-01",
            boot_mode=None,
            secure_boot_enabled=True,
        )

        current = PlatformFirmwareSnapshot(
            bios_manufacturer="Example Vendor",
            bios_version="TEST-A2",
            bios_release_date="2026-01-01",
            boot_mode="UEFI",
            secure_boot_enabled=False,
        )

        comparison = compare_platform_firmware(
            baseline,
            current,
        )

        self.assertEqual(
            comparison.changed_fields,
            (
                "bios_version",
                "secure_boot_enabled",
            ),
        )

        self.assertEqual(
            comparison.unavailable_fields,
            ("boot_mode",),
        )


if __name__ == "__main__":
    unittest.main()
