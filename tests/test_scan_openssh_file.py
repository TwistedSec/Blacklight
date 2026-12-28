import unittest

from blacklight.models.openssh import (
    OpenSshAuthorizedKeyFingerprintSnapshot,
    OpenSshAuthorizedKeyLocationSnapshot,
    OpenSshCapabilitySnapshot,
    OpenSshConfigDirectiveSnapshot,
    OpenSshServerConfigSnapshot,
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
        scan_id="openssh-file-test",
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


class ScanOpenSshFileTests(unittest.TestCase):
    def test_full_openssh_round_trip(self):
        capability = OpenSshCapabilitySnapshot(
            component="Server",
            capability_name=(
                "OpenSSH.Server~~~~0.0.1.0"
            ),
            state="Installed",
        )

        config = OpenSshServerConfigSnapshot(
            config_path=(
                r"C:\ProgramData\ssh\sshd_config"
            ),
            present=True,
            directives=(
                OpenSshConfigDirectiveSnapshot(
                    keyword="Port",
                    arguments="22",
                ),
                OpenSshConfigDirectiveSnapshot(
                    keyword="AuthorizedKeysFile",
                    arguments="authorized_keys",
                    match_condition=(
                        "Group administrators"
                    ),
                ),
            ),
        )

        location = (
            OpenSshAuthorizedKeyLocationSnapshot(
                scope="User",
                path=(
                    r"C:\Users\Test\.ssh"
                    r"\authorized_keys"
                ),
                present=True,
                user_sid="S-1-5-21-TEST-1001",
                fingerprints=(
                    OpenSshAuthorizedKeyFingerprintSnapshot(
                        algorithm="ED25519",
                        bits=256,
                        fingerprint="SHA256:example",
                    ),
                ),
            )
        )

        original = ScanSnapshot(
            metadata=_metadata(),
            openssh_capabilities=(capability,),
            openssh_server_config=config,
            openssh_authorized_key_locations=(
                location,
            ),
        )

        restored = scan_from_dict(
            scan_to_dict(original)
        )

        self.assertEqual(
            restored,
            original,
        )

    def test_absent_config_round_trip(self):
        config = OpenSshServerConfigSnapshot(
            config_path=(
                r"C:\ProgramData\ssh\sshd_config"
            ),
            present=False,
        )

        original = ScanSnapshot(
            metadata=_metadata(),
            openssh_server_config=config,
        )

        restored = scan_from_dict(
            scan_to_dict(original)
        )

        self.assertEqual(
            restored.openssh_server_config,
            config,
        )

    def test_legacy_scan_defaults_openssh_empty(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        del data["openssh_capabilities"]
        del data["openssh_server_config"]
        del data[
            "openssh_authorized_key_locations"
        ]

        restored = scan_from_dict(data)

        self.assertEqual(
            restored.openssh_capabilities,
            (),
        )
        self.assertIsNone(
            restored.openssh_server_config
        )
        self.assertEqual(
            restored.openssh_authorized_key_locations,
            (),
        )

    def test_absent_config_with_directives_rejected(
        self,
    ):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata(),
                openssh_server_config=(
                    OpenSshServerConfigSnapshot(
                        config_path="C:\\sshd_config",
                        present=False,
                    )
                ),
            )
        )

        data["openssh_server_config"][
            "directives"
        ] = [
            {
                "keyword": "Port",
                "arguments": "22",
                "match_condition": None,
            }
        ]

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_user_key_location_requires_sid(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata(),
                openssh_authorized_key_locations=(
                    OpenSshAuthorizedKeyLocationSnapshot(
                        scope="User",
                        path="C:\\authorized_keys",
                        present=False,
                        user_sid="S-1-5-21-TEST",
                    ),
                ),
            )
        )

        data[
            "openssh_authorized_key_locations"
        ][0]["user_sid"] = None

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_absent_key_file_with_fingerprint_rejected(
        self,
    ):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata(),
                openssh_authorized_key_locations=(
                    OpenSshAuthorizedKeyLocationSnapshot(
                        scope="Administrators",
                        path="C:\\authorized_keys",
                        present=False,
                    ),
                ),
            )
        )

        data[
            "openssh_authorized_key_locations"
        ][0]["fingerprints"] = [
            {
                "algorithm": "ED25519",
                "bits": 256,
                "fingerprint": "SHA256:example",
            }
        ]

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)

    def test_invalid_capability_collection_rejected(
        self,
    ):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        data["openssh_capabilities"] = "bad"

        with self.assertRaises(ScanFileError):
            scan_from_dict(data)


if __name__ == "__main__":
    unittest.main()
