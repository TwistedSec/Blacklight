import unittest

from blacklight.models.rdp import (
    RdpConfigurationSnapshot,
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


def _metadata():
    return ScanMetadata(
        scan_id="rdp-file-test",
        machine_id="machine-test-001",
        hostname="BLACKLIGHT-TEST",
        started_at="2026-10-01T17:00:00-04:00",
        completed_at="2026-10-01T17:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"BLACKLIGHT-TEST\Alex",
    )


def _configuration():
    return RdpConfigurationSnapshot(
        terminal_server_key_present=True,
        rdp_tcp_key_present=True,
        f_deny_ts_connections=1,
        user_authentication=1,
        port_number=3389,
        termservice_present=True,
        termservice_state="Stopped",
        termservice_start_mode="Manual",
    )


class ScanRdpFileTests(unittest.TestCase):
    def test_rdp_configuration_round_trip(self):
        original = ScanSnapshot(
            metadata=_metadata(),
            rdp_configuration=_configuration(),
        )

        restored = scan_from_dict(
            scan_to_dict(original)
        )

        self.assertEqual(
            restored,
            original,
        )

    def test_legacy_scan_defaults_rdp_unknown(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata(),
                rdp_configuration=(
                    _configuration()
                ),
            )
        )

        del data["rdp_configuration"]

        restored = scan_from_dict(data)

        self.assertIsNone(
            restored.rdp_configuration
        )

    def test_absent_terminal_server_key_with_value_rejected(
        self,
    ):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata(),
                rdp_configuration=(
                    _configuration()
                ),
            )
        )

        data["rdp_configuration"][
            "terminal_server_key_present"
        ] = False

        with self.assertRaisesRegex(
            ScanFileError,
            "absent Terminal Server",
        ):
            scan_from_dict(data)

    def test_absent_rdp_tcp_key_with_values_rejected(
        self,
    ):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata(),
                rdp_configuration=(
                    _configuration()
                ),
            )
        )

        data["rdp_configuration"][
            "rdp_tcp_key_present"
        ] = False

        with self.assertRaisesRegex(
            ScanFileError,
            "absent RDP-Tcp",
        ):
            scan_from_dict(data)

    def test_absent_termservice_with_state_rejected(
        self,
    ):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata(),
                rdp_configuration=(
                    _configuration()
                ),
            )
        )

        data["rdp_configuration"][
            "termservice_present"
        ] = False

        with self.assertRaisesRegex(
            ScanFileError,
            "absent TermService",
        ):
            scan_from_dict(data)


if __name__ == "__main__":
    unittest.main()
