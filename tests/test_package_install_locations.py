import unittest
from unittest.mock import patch

from blacklight.collectors.package_install_locations import (
    PackageInstallLocationCollectorError,
    collect_package_install_locations,
)


class PackageInstallLocationCollectorTests(unittest.TestCase):
    @patch(
        "blacklight.collectors.package_install_locations.subprocess.run"
    )
    def test_package_records_become_location_map(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        [
            {
                "PackageFamilyName": "Example.One_abc",
                "InstallLocation": "C:\\\\Program Files\\\\WindowsApps\\\\One"
            },
            {
                "PackageFamilyName": "Example.Two_xyz",
                "InstallLocation": "C:\\\\Program Files\\\\WindowsApps\\\\Two"
            }
        ]
        """

        locations = collect_package_install_locations()

        self.assertEqual(
            locations["Example.One_abc"],
            [r"C:\Program Files\WindowsApps\One"],
        )
        self.assertEqual(
            locations["Example.Two_xyz"],
            [r"C:\Program Files\WindowsApps\Two"],
        )

    @patch(
        "blacklight.collectors.package_install_locations.subprocess.run"
    )
    def test_multiple_locations_for_family_are_preserved(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        [
            {
                "PackageFamilyName": "Example.App_abc",
                "InstallLocation": "C:\\\\WindowsApps\\\\Version1"
            },
            {
                "PackageFamilyName": "Example.App_abc",
                "InstallLocation": "C:\\\\WindowsApps\\\\Version2"
            }
        ]
        """

        locations = collect_package_install_locations()

        self.assertEqual(
            locations["Example.App_abc"],
            [
                r"C:\WindowsApps\Version1",
                r"C:\WindowsApps\Version2",
            ],
        )

    @patch(
        "blacklight.collectors.package_install_locations.subprocess.run"
    )
    def test_duplicate_location_is_not_repeated(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        [
            {
                "PackageFamilyName": "Example.App_abc",
                "InstallLocation": "C:\\\\WindowsApps\\\\Example"
            },
            {
                "PackageFamilyName": "Example.App_abc",
                "InstallLocation": "C:\\\\WindowsApps\\\\Example"
            }
        ]
        """

        locations = collect_package_install_locations()

        self.assertEqual(
            locations["Example.App_abc"],
            [r"C:\WindowsApps\Example"],
        )

    @patch(
        "blacklight.collectors.package_install_locations.subprocess.run"
    )
    def test_single_json_object_is_accepted(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        {
            "PackageFamilyName": "Example.App_abc",
            "InstallLocation": "C:\\\\WindowsApps\\\\Example"
        }
        """

        locations = collect_package_install_locations()

        self.assertEqual(
            locations["Example.App_abc"],
            [r"C:\WindowsApps\Example"],
        )

    @patch(
        "blacklight.collectors.package_install_locations.subprocess.run"
    )
    def test_empty_output_returns_empty_mapping(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = ""

        self.assertEqual(
            collect_package_install_locations(),
            {},
        )

    @patch(
        "blacklight.collectors.package_install_locations.subprocess.run"
    )
    def test_invalid_json_is_rejected(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = "not-json"

        with self.assertRaisesRegex(
            PackageInstallLocationCollectorError,
            "invalid JSON",
        ):
            collect_package_install_locations()

    @patch(
        "blacklight.collectors.package_install_locations.subprocess.run"
    )
    def test_malformed_record_is_rejected(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        {
            "PackageFamilyName": "Example.App_abc"
        }
        """

        with self.assertRaisesRegex(
            PackageInstallLocationCollectorError,
            "record is malformed",
        ):
            collect_package_install_locations()

    @patch(
        "blacklight.collectors.package_install_locations.subprocess.run"
    )
    def test_nonzero_exit_is_rejected(self, mock_run):
        mock_run.return_value.returncode = 1
        mock_run.return_value.stderr = "AppX enumeration failed"
        mock_run.return_value.stdout = ""

        with self.assertRaisesRegex(
            PackageInstallLocationCollectorError,
            "AppX enumeration failed",
        ):
            collect_package_install_locations()

    @patch(
        "blacklight.collectors.package_install_locations.subprocess.run"
    )
    def test_launch_failure_is_wrapped(self, mock_run):
        mock_run.side_effect = OSError("PowerShell unavailable")

        with self.assertRaisesRegex(
            PackageInstallLocationCollectorError,
            "Unable to run",
        ):
            collect_package_install_locations()


if __name__ == "__main__":
    unittest.main()
