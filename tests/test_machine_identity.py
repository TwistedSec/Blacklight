import unittest
from unittest.mock import MagicMock, patch

from blacklight.core.machine_identity import (
    MachineIdentityError,
    get_machine_id,
    machine_id_from_guid,
)


class MachineIdentityTests(unittest.TestCase):
    def test_same_guid_produces_same_machine_id(self):
        first = machine_id_from_guid(
            "{ABCDEF00-1234-5678-90AB-CDEF12345678}"
        )

        second = machine_id_from_guid(
            "abcdef00-1234-5678-90ab-cdef12345678"
        )

        self.assertEqual(first, second)

    def test_different_guid_produces_different_machine_id(self):
        first = machine_id_from_guid(
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        )
        second = machine_id_from_guid(
            "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
        )

        self.assertNotEqual(first, second)

    def test_machine_id_is_opaque_hash(self):
        guid = "abcdef00-1234-5678-90ab-cdef12345678"

        machine_id = machine_id_from_guid(guid)

        self.assertTrue(machine_id.startswith("bl-"))
        self.assertEqual(len(machine_id), 67)
        self.assertNotIn(guid, machine_id)

    def test_blank_guid_is_rejected(self):
        with self.assertRaises(ValueError):
            machine_id_from_guid("   ")

    @patch(
        "blacklight.core.machine_identity.winreg.QueryValueEx"
    )
    @patch(
        "blacklight.core.machine_identity.winreg.OpenKey"
    )
    def test_registry_guid_becomes_machine_id(
        self,
        mock_open_key,
        mock_query_value,
    ):
        key = MagicMock()
        mock_open_key.return_value.__enter__.return_value = key

        mock_query_value.return_value = (
            "abcdef00-1234-5678-90ab-cdef12345678",
            1,
        )

        expected = machine_id_from_guid(
            "abcdef00-1234-5678-90ab-cdef12345678"
        )

        self.assertEqual(
            get_machine_id(),
            expected,
        )

    @patch(
        "blacklight.core.machine_identity.winreg.OpenKey"
    )
    def test_registry_failure_is_wrapped(
        self,
        mock_open_key,
    ):
        mock_open_key.side_effect = OSError(
            "Registry unavailable"
        )

        with self.assertRaisesRegex(
            MachineIdentityError,
            "Unable to read",
        ):
            get_machine_id()


if __name__ == "__main__":
    unittest.main()
