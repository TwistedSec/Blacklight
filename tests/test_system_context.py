import unittest
from unittest.mock import patch

from blacklight.collectors.system_context import (
    SystemContextCollectorError,
    collect_system_context,
    system_context_from_record,
)


class SystemContextConversionTests(unittest.TestCase):
    def test_complete_record_becomes_system_context(self):
        context = system_context_from_record(
            {
                "Hostname": "TEST-PC",
                "UserAccount": r"TEST-PC\User",
                "WindowsName": "Windows 11",
                "WindowsProduct": "Windows 11 Pro",
                "WindowsEdition": "Professional",
                "WindowsVersion": "10.0.26200",
                "WindowsBuild": "26200",
                "Architecture": "AMD64",
                "IsElevated": True,
                "SupportedOS": True,
                "SupportStatus": "Supported - Windows 11",
            }
        )

        self.assertEqual(context.hostname, "TEST-PC")
        self.assertEqual(
            context.user_account,
            r"TEST-PC\User",
        )
        self.assertEqual(
            context.windows_name,
            "Windows 11",
        )
        self.assertEqual(
            context.windows_build,
            "26200",
        )
        self.assertEqual(
            context.architecture,
            "AMD64",
        )
        self.assertTrue(context.is_elevated)
        self.assertTrue(context.supported_os)

    def test_missing_required_field_is_rejected(self):
        record = {
            "Hostname": "TEST-PC",
        }

        with self.assertRaises(ValueError):
            system_context_from_record(record)


class SystemContextCollectorTests(unittest.TestCase):
    @patch(
        "blacklight.collectors.system_context.subprocess.run"
    )
    def test_valid_json_returns_context(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        {
            "Hostname": "TEST-PC",
            "UserAccount": "TEST-PC\\\\User",
            "WindowsName": "Windows 11",
            "WindowsProduct": "Windows 11 Pro",
            "WindowsEdition": "Professional",
            "WindowsVersion": "10.0.26200",
            "WindowsBuild": "26200",
            "Architecture": "AMD64",
            "IsElevated": false,
            "SupportedOS": true,
            "SupportStatus": "Supported - Windows 11"
        }
        """

        context = collect_system_context()

        self.assertEqual(
            context.windows_name,
            "Windows 11",
        )
        self.assertFalse(context.is_elevated)

    @patch(
        "blacklight.collectors.system_context.subprocess.run"
    )
    def test_nonzero_exit_is_rejected(self, mock_run):
        mock_run.return_value.returncode = 1
        mock_run.return_value.stderr = "System query failed"
        mock_run.return_value.stdout = ""

        with self.assertRaisesRegex(
            SystemContextCollectorError,
            "System query failed",
        ):
            collect_system_context()

    @patch(
        "blacklight.collectors.system_context.subprocess.run"
    )
    def test_invalid_json_is_rejected(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = "not-json"

        with self.assertRaisesRegex(
            SystemContextCollectorError,
            "invalid JSON",
        ):
            collect_system_context()

    @patch(
        "blacklight.collectors.system_context.subprocess.run"
    )
    def test_malformed_record_is_rejected(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        {
            "Hostname": "TEST-PC"
        }
        """

        with self.assertRaisesRegex(
            SystemContextCollectorError,
            "record is malformed",
        ):
            collect_system_context()

    @patch(
        "blacklight.collectors.system_context.subprocess.run"
    )
    def test_launch_failure_is_wrapped(self, mock_run):
        mock_run.side_effect = OSError(
            "PowerShell unavailable"
        )

        with self.assertRaisesRegex(
            SystemContextCollectorError,
            "Unable to run",
        ):
            collect_system_context()


if __name__ == "__main__":
    unittest.main()
