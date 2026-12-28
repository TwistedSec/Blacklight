import unittest

from blacklight.models.openssh import (
    OpenSshAuthorizedKeyFingerprintSnapshot,
    OpenSshAuthorizedKeyLocationSnapshot,
)


class OpenSshAuthorizedKeyModelTests(
    unittest.TestCase
):
    def test_absent_user_location_is_valid(self):
        item = OpenSshAuthorizedKeyLocationSnapshot(
            scope="User",
            path=r"C:\Users\Test\.ssh\authorized_keys",
            present=False,
            user_sid="S-1-5-21-TEST-1001",
        )

        self.assertFalse(item.present)
        self.assertEqual(item.fingerprints, ())

    def test_absent_administrator_location_is_valid(
        self,
    ):
        item = OpenSshAuthorizedKeyLocationSnapshot(
            scope="Administrators",
            path=(
                r"C:\ProgramData\ssh"
                r"\administrators_authorized_keys"
            ),
            present=False,
        )

        self.assertIsNone(item.user_sid)
        self.assertEqual(item.fingerprints, ())

    def test_key_fingerprint_is_preserved(self):
        fingerprint = (
            OpenSshAuthorizedKeyFingerprintSnapshot(
                algorithm="ED25519",
                bits=256,
                fingerprint=(
                    "SHA256:"
                    "exampleFingerprintValue"
                ),
            )
        )

        item = OpenSshAuthorizedKeyLocationSnapshot(
            scope="User",
            path=r"C:\Users\Test\.ssh\authorized_keys",
            present=True,
            user_sid="S-1-5-21-TEST-1001",
            fingerprints=(fingerprint,),
        )

        self.assertEqual(
            item.fingerprints[0].algorithm,
            "ED25519",
        )
        self.assertEqual(
            item.fingerprints[0].bits,
            256,
        )

    def test_model_contains_no_raw_key_field(self):
        fields = (
            OpenSshAuthorizedKeyFingerprintSnapshot
            .__dataclass_fields__
        )

        self.assertNotIn(
            "key",
            fields,
        )
        self.assertNotIn(
            "public_key",
            fields,
        )
        self.assertNotIn(
            "key_data",
            fields,
        )


if __name__ == "__main__":
    unittest.main()
