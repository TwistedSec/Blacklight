import unittest

from blacklight.models.network import (
    NetworkConnectionProfileSnapshot,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)


def _metadata() -> ScanMetadata:
    return ScanMetadata(
        scan_id="scan-network-profile-001",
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


class ScanNetworkConnectionProfileTests(unittest.TestCase):
    def test_network_connection_profiles_default_to_empty_tuple(self):
        scan = ScanSnapshot(
            metadata=_metadata()
        )

        self.assertEqual(
            scan.network_connection_profiles,
            (),
        )

    def test_network_connection_profiles_are_stored(self):
        profile = NetworkConnectionProfileSnapshot(
            interface_alias="Wi-Fi",
            interface_index=5,
            network_category="Public",
            network_name="Unidentified network",
        )

        scan = ScanSnapshot(
            metadata=_metadata(),
            network_connection_profiles=(profile,),
        )

        self.assertEqual(
            scan.network_connection_profiles,
            (profile,),
        )


if __name__ == "__main__":
    unittest.main()
