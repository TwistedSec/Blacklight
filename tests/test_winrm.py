import json
import subprocess
import unittest
from unittest.mock import patch

from blacklight.collectors.winrm import (
    WinRmCollectorError,
    collect_winrm_configuration,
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


def _valid_data():
    return {
        "ServicePresent": True,
        "ServiceState": "Stopped",
        "ServiceStartMode": "Manual",
        "WsmanRegistryPresent": True,
        "ServiceRegistryPresent": True,
        "ListenerRegistryPresent": True,
        "PolicyRegistryPresent": False,
        "AllowRemoteRequests": 1,
        "Listeners": [
            {
                "RegistryName": "*+HTTP",
                "Address": "*",
                "Transport": "HTTP",
                "Port": 5985,
                "UriPrefix": "wsman",
                "CertificateThumbprint": None,
            }
        ],
    }


class WinRmCollectorTests(unittest.TestCase):
    @patch(
        "blacklight.collectors.winrm.subprocess.run"
    )
    def test_configuration_is_collected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            _valid_data()
        )

        result = collect_winrm_configuration()

        self.assertTrue(
            result.service_present
        )
        self.assertEqual(
            result.service_state,
            "Stopped",
        )
        self.assertEqual(
            result.service_start_mode,
            "Manual",
        )
        self.assertEqual(
            result.allow_remote_requests,
            1,
        )
        self.assertFalse(
            result.policy_registry_present
        )

        self.assertEqual(
            len(result.listeners),
            1,
        )

        listener = result.listeners[0]

        self.assertEqual(
            listener.registry_name,
            "*+HTTP",
        )
        self.assertEqual(
            listener.address,
            "*",
        )
        self.assertEqual(
            listener.transport,
            "HTTP",
        )
        self.assertEqual(
            listener.port,
            5985,
        )
        self.assertEqual(
            listener.uri_prefix,
            "wsman",
        )

    @patch(
        "blacklight.collectors.winrm.subprocess.run"
    )
    def test_absent_registry_is_valid(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "ServicePresent": True,
                "ServiceState": "Stopped",
                "ServiceStartMode": "Manual",
                "WsmanRegistryPresent": False,
                "ServiceRegistryPresent": False,
                "ListenerRegistryPresent": False,
                "PolicyRegistryPresent": False,
                "AllowRemoteRequests": None,
                "Listeners": [],
            }
        )

        result = collect_winrm_configuration()

        self.assertFalse(
            result.wsman_registry_present
        )
        self.assertFalse(
            result.service_registry_present
        )
        self.assertFalse(
            result.listener_registry_present
        )
        self.assertEqual(
            result.listeners,
            (),
        )

    @patch(
        "blacklight.collectors.winrm.subprocess.run"
    )
    def test_absent_service_with_state_rejected(
        self,
        mock_run,
    ):
        data = _valid_data()
        data["ServicePresent"] = False

        mock_run.return_value = _completed(data)

        with self.assertRaisesRegex(
            WinRmCollectorError,
            "Absent WinRM service",
        ):
            collect_winrm_configuration()

    @patch(
        "blacklight.collectors.winrm.subprocess.run"
    )
    def test_absent_service_registry_with_value_rejected(
        self,
        mock_run,
    ):
        data = _valid_data()
        data["ServiceRegistryPresent"] = False

        mock_run.return_value = _completed(data)

        with self.assertRaisesRegex(
            WinRmCollectorError,
            "service registry key",
        ):
            collect_winrm_configuration()

    @patch(
        "blacklight.collectors.winrm.subprocess.run"
    )
    def test_absent_listener_registry_with_listener_rejected(
        self,
        mock_run,
    ):
        data = _valid_data()
        data["ListenerRegistryPresent"] = False

        mock_run.return_value = _completed(data)

        with self.assertRaisesRegex(
            WinRmCollectorError,
            "listener registry key",
        ):
            collect_winrm_configuration()

    @patch(
        "blacklight.collectors.winrm.subprocess.run"
    )
    def test_boolean_not_accepted_as_integer(
        self,
        mock_run,
    ):
        data = _valid_data()
        data["AllowRemoteRequests"] = True

        mock_run.return_value = _completed(data)

        with self.assertRaisesRegex(
            WinRmCollectorError,
            "AllowRemoteRequests must be an integer",
        ):
            collect_winrm_configuration()

    @patch(
        "blacklight.collectors.winrm.subprocess.run"
    )
    def test_invalid_json_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            "not-json"
        )

        with self.assertRaisesRegex(
            WinRmCollectorError,
            "invalid JSON",
        ):
            collect_winrm_configuration()

    @patch(
        "blacklight.collectors.winrm.subprocess.run"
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
            WinRmCollectorError,
            "Access denied",
        ):
            collect_winrm_configuration()

    @patch(
        "blacklight.collectors.winrm.subprocess.run",
        side_effect=OSError("launch failed"),
    )
    def test_launch_failure_wrapped(
        self,
        mock_run,
    ):
        with self.assertRaisesRegex(
            WinRmCollectorError,
            "Unable to launch",
        ):
            collect_winrm_configuration()


if __name__ == "__main__":
    unittest.main()
