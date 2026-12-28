import json
import subprocess
import unittest
from unittest.mock import patch

from blacklight.collectors.rdp import (
    RdpCollectorError,
    collect_rdp_configuration,
)


def _completed(
    data,
    *,
    returncode=0,
    stderr="",
):
    return subprocess.CompletedProcess(
        args=[],
        returncode=returncode,
        stdout=(
            data
            if isinstance(data, str)
            else json.dumps(data)
        ),
        stderr=stderr,
    )


class RdpCollectorTests(unittest.TestCase):
    @patch(
        "blacklight.collectors.rdp.subprocess.run"
    )
    def test_configuration_is_collected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "TerminalServerKeyPresent": True,
                "RdpTcpKeyPresent": True,
                "FDenyTSConnections": 1,
                "UserAuthentication": 1,
                "PortNumber": 3389,
                "TermServicePresent": True,
                "TermServiceState": "Stopped",
                "TermServiceStartMode": "Manual",
            }
        )

        result = collect_rdp_configuration()

        self.assertTrue(
            result.terminal_server_key_present
        )
        self.assertTrue(
            result.rdp_tcp_key_present
        )
        self.assertEqual(
            result.f_deny_ts_connections,
            1,
        )
        self.assertEqual(
            result.user_authentication,
            1,
        )
        self.assertEqual(
            result.port_number,
            3389,
        )
        self.assertTrue(
            result.termservice_present
        )
        self.assertEqual(
            result.termservice_state,
            "Stopped",
        )
        self.assertEqual(
            result.termservice_start_mode,
            "Manual",
        )

    @patch(
        "blacklight.collectors.rdp.subprocess.run"
    )
    def test_absent_keys_and_service_are_valid(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "TerminalServerKeyPresent": False,
                "RdpTcpKeyPresent": False,
                "FDenyTSConnections": None,
                "UserAuthentication": None,
                "PortNumber": None,
                "TermServicePresent": False,
                "TermServiceState": None,
                "TermServiceStartMode": None,
            }
        )

        result = collect_rdp_configuration()

        self.assertFalse(
            result.terminal_server_key_present
        )
        self.assertFalse(
            result.rdp_tcp_key_present
        )
        self.assertIsNone(
            result.f_deny_ts_connections
        )
        self.assertFalse(
            result.termservice_present
        )

    @patch(
        "blacklight.collectors.rdp.subprocess.run"
    )
    def test_missing_registry_values_remain_unknown(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "TerminalServerKeyPresent": True,
                "RdpTcpKeyPresent": True,
                "FDenyTSConnections": None,
                "UserAuthentication": None,
                "PortNumber": None,
                "TermServicePresent": True,
                "TermServiceState": "Running",
                "TermServiceStartMode": "Manual",
            }
        )

        result = collect_rdp_configuration()

        self.assertIsNone(
            result.f_deny_ts_connections
        )
        self.assertIsNone(
            result.user_authentication
        )
        self.assertIsNone(
            result.port_number
        )

    @patch(
        "blacklight.collectors.rdp.subprocess.run"
    )
    def test_absent_key_with_value_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "TerminalServerKeyPresent": False,
                "RdpTcpKeyPresent": True,
                "FDenyTSConnections": 1,
                "UserAuthentication": 1,
                "PortNumber": 3389,
                "TermServicePresent": True,
                "TermServiceState": "Stopped",
                "TermServiceStartMode": "Manual",
            }
        )

        with self.assertRaisesRegex(
            RdpCollectorError,
            "Absent Terminal Server key",
        ):
            collect_rdp_configuration()

    @patch(
        "blacklight.collectors.rdp.subprocess.run"
    )
    def test_absent_service_with_state_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "TerminalServerKeyPresent": True,
                "RdpTcpKeyPresent": True,
                "FDenyTSConnections": 1,
                "UserAuthentication": 1,
                "PortNumber": 3389,
                "TermServicePresent": False,
                "TermServiceState": "Stopped",
                "TermServiceStartMode": None,
            }
        )

        with self.assertRaisesRegex(
            RdpCollectorError,
            "Absent TermService",
        ):
            collect_rdp_configuration()

    @patch(
        "blacklight.collectors.rdp.subprocess.run"
    )
    def test_boolean_not_accepted_as_integer(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "TerminalServerKeyPresent": True,
                "RdpTcpKeyPresent": True,
                "FDenyTSConnections": True,
                "UserAuthentication": 1,
                "PortNumber": 3389,
                "TermServicePresent": True,
                "TermServiceState": "Stopped",
                "TermServiceStartMode": "Manual",
            }
        )

        with self.assertRaisesRegex(
            RdpCollectorError,
            "FDenyTSConnections must be an integer",
        ):
            collect_rdp_configuration()

    @patch(
        "blacklight.collectors.rdp.subprocess.run"
    )
    def test_invalid_json_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            "not-json"
        )

        with self.assertRaisesRegex(
            RdpCollectorError,
            "invalid JSON",
        ):
            collect_rdp_configuration()

    @patch(
        "blacklight.collectors.rdp.subprocess.run"
    )
    def test_nonzero_exit_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            "",
            returncode=1,
            stderr="Access denied",
        )

        with self.assertRaisesRegex(
            RdpCollectorError,
            "Access denied",
        ):
            collect_rdp_configuration()

    @patch(
        "blacklight.collectors.rdp.subprocess.run",
        side_effect=OSError("launch failed"),
    )
    def test_launch_failure_wrapped(
        self,
        mock_run,
    ):
        with self.assertRaisesRegex(
            RdpCollectorError,
            "Unable to launch",
        ):
            collect_rdp_configuration()


if __name__ == "__main__":
    unittest.main()
