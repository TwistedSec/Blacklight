import unittest

from blacklight.models.network import (
    NetworkConnectionProfileSnapshot,
)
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
        scan_id="scan-network-profile-file-001",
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


class ScanNetworkConnectionProfileFileTests(
    unittest.TestCase
):
    def test_network_profile_round_trip(self):
        profile = NetworkConnectionProfileSnapshot(
            interface_alias="Wi-Fi",
            interface_index=5,
            network_category="Public",
            network_name="Unidentified network",
        )

        original = ScanSnapshot(
            metadata=_metadata(),
            network_connection_profiles=(profile,),
        )

        restored = scan_from_dict(
            scan_to_dict(original)
        )

        self.assertEqual(restored, original)
        self.assertEqual(
            restored.network_connection_profiles,
            (profile,),
        )

    def test_legacy_scan_defaults_profiles_to_empty(self):
        data = scan_to_dict(
            ScanSnapshot(metadata=_metadata())
        )

        del data["network_connection_profiles"]

        restored = scan_from_dict(data)

        self.assertEqual(
            restored.network_connection_profiles,
            (),
        )

    def test_profiles_must_be_collection(self):
        data = scan_to_dict(
            ScanSnapshot(metadata=_metadata())
        )

        data["network_connection_profiles"] = "Wi-Fi"

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_boolean_interface_index_is_rejected(self):
        data = scan_to_dict(
            ScanSnapshot(metadata=_metadata())
        )

        data["network_connection_profiles"] = [
            {
                "interface_alias": "Wi-Fi",
                "interface_index": True,
                "network_category": "Public",
                "network_name": "Test",
            }
        ]

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)


if __name__ == "__main__":
    unittest.main()
