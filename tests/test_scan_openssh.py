import unittest

from blacklight.models.openssh import (
    OpenSshAuthorizedKeyLocationSnapshot,
    OpenSshCapabilitySnapshot,
    OpenSshServerConfigSnapshot,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)


def _metadata():
    return ScanMetadata(
        scan_id="openssh-scan-test",
        machine_id="machine-test-001",
        hostname="BLACKLIGHT-TEST",
        started_at="2026-09-29T22:00:00-04:00",
        completed_at="2026-09-29T22:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26200",
        windows_build="26200",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"BLACKLIGHT-TEST\Alex",
    )


class ScanOpenSshTests(unittest.TestCase):
    def test_openssh_evidence_defaults(self):
        scan = ScanSnapshot(
            metadata=_metadata()
        )

        self.assertEqual(
            scan.openssh_capabilities,
            (),
        )
        self.assertIsNone(
            scan.openssh_server_config
        )
        self.assertEqual(
            scan.openssh_authorized_key_locations,
            (),
        )

    def test_openssh_evidence_is_stored(self):
        capability = OpenSshCapabilitySnapshot(
            component="Server",
            capability_name=(
                "OpenSSH.Server~~~~0.0.1.0"
            ),
            state="NotPresent",
        )

        config = OpenSshServerConfigSnapshot(
            config_path=(
                r"C:\ProgramData\ssh\sshd_config"
            ),
            present=False,
        )

        location = (
            OpenSshAuthorizedKeyLocationSnapshot(
                scope="Administrators",
                path=(
                    r"C:\ProgramData\ssh"
                    r"\administrators_authorized_keys"
                ),
                present=False,
            )
        )

        scan = ScanSnapshot(
            metadata=_metadata(),
            openssh_capabilities=(capability,),
            openssh_server_config=config,
            openssh_authorized_key_locations=(
                location,
            ),
        )

        self.assertEqual(
            scan.openssh_capabilities,
            (capability,),
        )
        self.assertEqual(
            scan.openssh_server_config,
            config,
        )
        self.assertEqual(
            scan.openssh_authorized_key_locations,
            (location,),
        )


if __name__ == "__main__":
    unittest.main()
