import unittest
from unittest.mock import patch

from blacklight.collectors.system_addresses import (
    SystemAddressCollectorError,
    collect_system_addresses,
)


class SystemAddressCollectorTests(unittest.TestCase):
    @patch("blacklight.collectors.system_addresses.subprocess.run")
    def test_address_list_is_returned(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = (
            '["127.0.0.1","192.0.2.37","::1"]'
        )

        addresses = collect_system_addresses()

        self.assertEqual(
            addresses,
            (
                "127.0.0.1",
                "192.0.2.37",
                "::1",
            ),
        )

    @patch("blacklight.collectors.system_addresses.subprocess.run")
    def test_single_address_is_accepted(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = '"192.0.2.37"'

        addresses = collect_system_addresses()

        self.assertEqual(
            addresses,
            ("192.0.2.37",),
        )

    @patch("blacklight.collectors.system_addresses.subprocess.run")
    def test_empty_output_returns_empty_tuple(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = ""

        self.assertEqual(
            collect_system_addresses(),
            (),
        )

    @patch("blacklight.collectors.system_addresses.subprocess.run")
    def test_invalid_json_is_rejected(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = "not-json"

        with self.assertRaisesRegex(
            SystemAddressCollectorError,
            "invalid JSON",
        ):
            collect_system_addresses()

    @patch("blacklight.collectors.system_addresses.subprocess.run")
    def test_nonzero_exit_is_rejected(self, mock_run):
        mock_run.return_value.returncode = 1
        mock_run.return_value.stderr = "Address collection failed"
        mock_run.return_value.stdout = ""

        with self.assertRaisesRegex(
            SystemAddressCollectorError,
            "Address collection failed",
        ):
            collect_system_addresses()

    @patch("blacklight.collectors.system_addresses.subprocess.run")
    def test_launch_failure_is_wrapped(self, mock_run):
        mock_run.side_effect = OSError("PowerShell unavailable")

        with self.assertRaisesRegex(
            SystemAddressCollectorError,
            "Unable to run",
        ):
            collect_system_addresses()


if __name__ == "__main__":
    unittest.main()
