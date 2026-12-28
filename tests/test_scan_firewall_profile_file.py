import unittest

from blacklight.models.firewall import FirewallProfileSnapshot
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.storage.scan_file import (
    ScanFileError,
    scan_from_dict,
    scan_to_dict,
)


def _metadata() -> ScanMetadata:
    return ScanMetadata(
        scan_id="scan-profile-file-001",
        machine_id="machine-test-001",
        hostname="BLACKLIGHT-TEST",
        started_at="2026-09-26T21:00:00-04:00",
        completed_at="2026-09-26T21:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26200",
        windows_build="26200",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"BLACKLIGHT-TEST\Alex",
    )


class ScanFirewallProfileFileTests(unittest.TestCase):
    def test_firewall_profile_round_trip(self):
        profile = FirewallProfileSnapshot(
            profile_name="Private",
            enabled=True,
            default_inbound_action="Block",
            default_outbound_action="Allow",
            notify_on_listen=True,
            log_allowed=False,
            log_blocked=True,
            log_file_name=(
                r"%systemroot%\system32\LogFiles"
                r"\Firewall\pfirewall.log"
            ),
            log_max_size_kilobytes=4096,
            disabled_interface_aliases=(
                "Ethernet 2",
            ),
        )

        original = ScanSnapshot(
            metadata=_metadata(),
            firewall_profiles=(profile,),
        )

        restored = scan_from_dict(
            scan_to_dict(original)
        )

        self.assertEqual(restored, original)
        self.assertEqual(
            restored.firewall_profiles,
            (profile,),
        )
        self.assertIsInstance(
            restored.firewall_profiles[
                0
            ].disabled_interface_aliases,
            tuple,
        )

    def test_legacy_scan_defaults_profiles_to_empty(self):
        data = scan_to_dict(
            ScanSnapshot(metadata=_metadata())
        )

        del data["firewall_profiles"]

        restored = scan_from_dict(data)

        self.assertEqual(
            restored.firewall_profiles,
            (),
        )

    def test_firewall_profiles_must_be_collection(self):
        data = scan_to_dict(
            ScanSnapshot(metadata=_metadata())
        )

        data["firewall_profiles"] = "Private"

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_malformed_firewall_profile_is_rejected(self):
        data = scan_to_dict(
            ScanSnapshot(metadata=_metadata())
        )

        data["firewall_profiles"] = [
            {
                "profile_name": "Private",
                "enabled": "yes",
            }
        ]

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)


if __name__ == "__main__":
    unittest.main()
