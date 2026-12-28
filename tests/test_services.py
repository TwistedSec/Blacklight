import json
import subprocess
import unittest
from unittest.mock import patch

from blacklight.collectors.services import (
    ServiceCollectorError,
    collect_services,
    service_from_record,
)


class ServiceRecordTests(unittest.TestCase):
    def test_complete_record_is_converted(self):
        service = service_from_record(
            {
                "ServiceName": "ExampleService",
                "DisplayName": "Example Service",
                "State": "Running",
                "StartMode": "Auto",
                "PathName": (
                    r'"C:\Program Files\Example\service.exe" '
                    r'--service'
                ),
                "StartName": "LocalSystem",
                "ServiceType": "Own Process",
                "ProcessId": 4242,
            }
        )

        self.assertEqual(
            service.service_name,
            "ExampleService",
        )
        self.assertEqual(
            service.start_mode,
            "Auto",
        )
        self.assertEqual(
            service.process_id,
            4242,
        )

    def test_blank_optional_values_become_none(self):
        service = service_from_record(
            {
                "ServiceName": "StoppedService",
                "DisplayName": "",
                "State": "Stopped",
                "StartMode": "Disabled",
                "PathName": "",
                "StartName": "",
                "ServiceType": "",
                "ProcessId": None,
            }
        )

        self.assertIsNone(
            service.display_name
        )
        self.assertIsNone(
            service.path_name
        )
        self.assertIsNone(
            service.process_id
        )

    def test_missing_service_name_is_rejected(self):
        with self.assertRaises(
            ServiceCollectorError
        ):
            service_from_record(
                {
                    "ServiceName": "",
                }
            )

    def test_boolean_process_id_is_rejected(self):
        with self.assertRaises(
            ServiceCollectorError
        ):
            service_from_record(
                {
                    "ServiceName": "Example",
                    "ProcessId": True,
                }
            )


class ServiceCollectorTests(unittest.TestCase):
    @patch(
        "blacklight.collectors.services.subprocess.run"
    )
    def test_multiple_services_are_sorted(
        self,
        mock_run,
    ):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=json.dumps(
                [
                    {
                        "ServiceName": "ZService",
                        "DisplayName": "Z Service",
                        "State": "Stopped",
                        "StartMode": "Manual",
                        "PathName": r"C:\Z.exe",
                        "StartName": "LocalSystem",
                        "ServiceType": "Own Process",
                        "ProcessId": None,
                    },
                    {
                        "ServiceName": "AService",
                        "DisplayName": "A Service",
                        "State": "Running",
                        "StartMode": "Auto",
                        "PathName": r"C:\A.exe",
                        "StartName": "LocalSystem",
                        "ServiceType": "Own Process",
                        "ProcessId": 100,
                    },
                ]
            ),
            stderr="",
        )

        services = collect_services()

        self.assertEqual(
            tuple(
                service.service_name
                for service in services
            ),
            (
                "AService",
                "ZService",
            ),
        )

    @patch(
        "blacklight.collectors.services.subprocess.run"
    )
    def test_singleton_record_is_supported(
        self,
        mock_run,
    ):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=json.dumps(
                {
                    "ServiceName": "Example",
                    "DisplayName": "Example",
                    "State": "Running",
                    "StartMode": "Auto",
                    "PathName": r"C:\Example.exe",
                    "StartName": "LocalSystem",
                    "ServiceType": "Own Process",
                    "ProcessId": 55,
                }
            ),
            stderr="",
        )

        services = collect_services()

        self.assertEqual(len(services), 1)
        self.assertEqual(
            services[0].service_name,
            "Example",
        )

    @patch(
        "blacklight.collectors.services.subprocess.run"
    )
    def test_empty_output_returns_empty_tuple(
        self,
        mock_run,
    ):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="",
            stderr="",
        )

        self.assertEqual(
            collect_services(),
            (),
        )

    @patch(
        "blacklight.collectors.services.subprocess.run"
    )
    def test_invalid_json_raises_error(
        self,
        mock_run,
    ):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="{bad json",
            stderr="",
        )

        with self.assertRaises(
            ServiceCollectorError
        ):
            collect_services()

    @patch(
        "blacklight.collectors.services.subprocess.run"
    )
    def test_nonzero_exit_raises_error(
        self,
        mock_run,
    ):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=1,
            stdout="",
            stderr="Access denied",
        )

        with self.assertRaisesRegex(
            ServiceCollectorError,
            "Access denied",
        ):
            collect_services()

    @patch(
        "blacklight.collectors.services.subprocess.run",
        side_effect=OSError("PowerShell unavailable"),
    )
    def test_launch_failure_is_wrapped(
        self,
        mock_run,
    ):
        with self.assertRaises(
            ServiceCollectorError
        ):
            collect_services()


if __name__ == "__main__":
    unittest.main()
