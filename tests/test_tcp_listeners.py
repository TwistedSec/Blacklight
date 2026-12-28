import unittest
from unittest.mock import patch

from blacklight.collectors.tcp_listeners import (
    TcpListenerCollectorError,
    classify_listener_exposure,
    collect_tcp_listeners,
    listener_from_record,
)
from blacklight.models.network import ListenerExposure


class ListenerExposureClassificationTests(unittest.TestCase):
    def test_loopback_addresses_are_loopback_only(self):
        for address in ("127.0.0.1", "::1"):
            with self.subTest(address=address):
                self.assertEqual(
                    classify_listener_exposure(address),
                    ListenerExposure.LOOPBACK_ONLY,
                )

    def test_wildcard_addresses_are_all_interfaces(self):
        for address in ("0.0.0.0", "::"):
            with self.subTest(address=address):
                self.assertEqual(
                    classify_listener_exposure(address),
                    ListenerExposure.ALL_INTERFACES,
                )

    def test_specific_address_is_specific_interface(self):
        self.assertEqual(
            classify_listener_exposure("192.168.1.50"),
            ListenerExposure.SPECIFIC_INTERFACE,
        )


class ListenerRecordConversionTests(unittest.TestCase):
    def test_complete_record_becomes_listener_snapshot(self):
        record = {
            "LocalAddress": "192.168.1.50",
            "LocalPort": 8080,
            "ProcessId": 4242,
            "ProcessName": "example",
            "ProcessPath": r"C:\Program Files\Example\example.exe",
            "ProcessUserSid": "S-1-5-21-TEST",
            "Services": ["ExampleService"],
            "Profiles": ["Private"],
            "Interfaces": ["Ethernet"],
        }

        listener = listener_from_record(record)

        self.assertEqual(listener.local_address, "192.168.1.50")
        self.assertEqual(listener.local_port, 8080)
        self.assertEqual(
            listener.exposure,
            ListenerExposure.SPECIFIC_INTERFACE,
        )
        self.assertEqual(listener.process_id, 4242)
        self.assertEqual(listener.process_name, "example")
        self.assertEqual(
            listener.process_path,
            r"C:\Program Files\Example\example.exe",
        )
        self.assertEqual(
            listener.process_user_sid,
            "S-1-5-21-TEST",
        )
        self.assertEqual(
            listener.services,
            ("ExampleService",),
        )
        self.assertEqual(listener.profiles, ("Private",))
        self.assertEqual(listener.interfaces, ("Ethernet",))

    def test_missing_optional_values_use_safe_defaults(self):
        record = {
            "LocalAddress": "0.0.0.0",
            "LocalPort": "443",
        }

        listener = listener_from_record(record)

        self.assertEqual(listener.local_port, 443)
        self.assertEqual(
            listener.exposure,
            ListenerExposure.ALL_INTERFACES,
        )
        self.assertIsNone(listener.process_id)
        self.assertIsNone(listener.process_name)
        self.assertIsNone(listener.process_path)
        self.assertIsNone(listener.process_user_sid)
        self.assertEqual(listener.services, ())
        self.assertEqual(listener.profiles, ())
        self.assertEqual(listener.interfaces, ())


if __name__ == "__main__":
    unittest.main()



class TcpListenerCollectorTests(unittest.TestCase):
    @patch("blacklight.collectors.tcp_listeners.subprocess.run")
    def test_valid_json_records_become_listeners(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        [
            {
                "LocalAddress": "0.0.0.0",
                "LocalPort": 8080,
                "ProcessId": 4242,
                "ProcessName": "example",
                "Services": ["ExampleService"],
                "Profiles": ["Private"],
                "Interfaces": ["Ethernet"]
            },
            {
                "LocalAddress": "127.0.0.1",
                "LocalPort": 9000,
                "ProcessId": 5000,
                "ProcessName": "local"
            }
        ]
        """

        listeners = collect_tcp_listeners()

        self.assertEqual(len(listeners), 2)
        self.assertEqual(listeners[0].local_port, 8080)
        self.assertEqual(
            listeners[0].exposure,
            ListenerExposure.ALL_INTERFACES,
        )
        self.assertEqual(
            listeners[1].exposure,
            ListenerExposure.LOOPBACK_ONLY,
        )

    @patch("blacklight.collectors.tcp_listeners.subprocess.run")
    def test_identical_duplicate_endpoint_records_are_collapsed(
        self,
        mock_run,
    ):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        [
            {
                "LocalAddress": "127.0.0.1",
                "LocalPort": 1042,
                "ProcessId": 4242,
                "ProcessName": "example",
                "ProcessPath": "C:\\\\Example\\\\example.exe",
                "ProcessUserSid": "S-1-5-21-TEST",
                "Services": ["ExampleService"],
                "Profiles": ["Private"],
                "Interfaces": ["Ethernet"]
            },
            {
                "LocalAddress": "127.0.0.1",
                "LocalPort": 1042,
                "ProcessId": 4242,
                "ProcessName": "example",
                "ProcessPath": "C:\\\\Example\\\\example.exe",
                "ProcessUserSid": "S-1-5-21-TEST",
                "Services": ["ExampleService"],
                "Profiles": ["Private"],
                "Interfaces": ["Ethernet"]
            }
        ]
        """

        listeners = collect_tcp_listeners()

        self.assertEqual(len(listeners), 1)
        self.assertEqual(
            listeners[0].local_address,
            "127.0.0.1",
        )
        self.assertEqual(listeners[0].local_port, 1042)
        self.assertEqual(listeners[0].process_id, 4242)


    @patch("blacklight.collectors.tcp_listeners.subprocess.run")
    def test_conflicting_duplicate_endpoint_records_are_preserved(
        self,
        mock_run,
    ):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        [
            {
                "LocalAddress": "127.0.0.1",
                "LocalPort": 1042,
                "ProcessId": 4242,
                "ProcessName": "first"
            },
            {
                "LocalAddress": "127.0.0.1",
                "LocalPort": 1042,
                "ProcessId": 5000,
                "ProcessName": "second"
            }
        ]
        """

        listeners = collect_tcp_listeners()

        self.assertEqual(len(listeners), 2)
        self.assertEqual(
            {listener.process_id for listener in listeners},
            {4242, 5000},
        )


    @patch("blacklight.collectors.tcp_listeners.subprocess.run")
    def test_single_json_object_is_accepted(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        {
            "LocalAddress": "::",
            "LocalPort": 443,
            "ProcessId": 4,
            "ProcessName": "System"
        }
        """

        listeners = collect_tcp_listeners()

        self.assertEqual(len(listeners), 1)
        self.assertEqual(listeners[0].local_port, 443)

    @patch("blacklight.collectors.tcp_listeners.subprocess.run")
    def test_empty_output_returns_empty_tuple(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = ""

        listeners = collect_tcp_listeners()

        self.assertEqual(listeners, ())

    @patch("blacklight.collectors.tcp_listeners.subprocess.run")
    def test_nonzero_exit_raises_collector_error(self, mock_run):
        mock_run.return_value.returncode = 1
        mock_run.return_value.stderr = "Access denied"
        mock_run.return_value.stdout = ""

        with self.assertRaisesRegex(
            TcpListenerCollectorError,
            "Access denied",
        ):
            collect_tcp_listeners()

    @patch("blacklight.collectors.tcp_listeners.subprocess.run")
    def test_invalid_json_raises_collector_error(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = "not-json"

        with self.assertRaisesRegex(
            TcpListenerCollectorError,
            "invalid JSON",
        ):
            collect_tcp_listeners()

    @patch("blacklight.collectors.tcp_listeners.subprocess.run")
    def test_malformed_record_raises_collector_error(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = """
        [
            {
                "ProcessId": 4242
            }
        ]
        """

        with self.assertRaisesRegex(
            TcpListenerCollectorError,
            "record is malformed",
        ):
            collect_tcp_listeners()

    @patch("blacklight.collectors.tcp_listeners.subprocess.run")
    def test_powershell_launch_failure_is_wrapped(self, mock_run):
        mock_run.side_effect = OSError("PowerShell unavailable")

        with self.assertRaisesRegex(
            TcpListenerCollectorError,
            "Unable to run",
        ):
            collect_tcp_listeners()
