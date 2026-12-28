import json
import subprocess
import unittest
from unittest.mock import patch

from blacklight.collectors.openssh_capabilities import (
    OpenSshCapabilityCollectorError,
    collect_openssh_capabilities,
)


def _payload():
    return {
        "Capabilities": [
            {
                "Component": "Server",
                "CapabilityName": (
                    "OpenSSH.Server~~~~0.0.1.0"
                ),
                "State": "NotPresent",
            },
            {
                "Component": "Client",
                "CapabilityName": (
                    "OpenSSH.Client~~~~0.0.1.0"
                ),
                "State": "Installed",
            },
        ]
    }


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


class OpenSshCapabilityCollectorTests(
    unittest.TestCase
):
    @patch(
        "blacklight.collectors."
        "openssh_capabilities.subprocess.run"
    )
    def test_client_and_server_are_parsed(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            _payload()
        )

        result = collect_openssh_capabilities()

        self.assertEqual(
            len(result),
            2,
        )

        self.assertEqual(
            result[0].component,
            "Client",
        )
        self.assertEqual(
            result[0].state,
            "Installed",
        )

        self.assertEqual(
            result[1].component,
            "Server",
        )
        self.assertEqual(
            result[1].state,
            "NotPresent",
        )

    @patch(
        "blacklight.collectors."
        "openssh_capabilities.subprocess.run"
    )
    def test_not_present_is_valid_evidence(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "Capabilities": [
                    {
                        "Component": "Server",
                        "CapabilityName": (
                            "OpenSSH.Server~~~~0.0.1.0"
                        ),
                        "State": "NotPresent",
                    }
                ]
            }
        )

        result = collect_openssh_capabilities()

        self.assertEqual(
            result[0].state,
            "NotPresent",
        )

    @patch(
        "blacklight.collectors."
        "openssh_capabilities.subprocess.run"
    )
    def test_empty_collection_is_supported(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "Capabilities": [],
            }
        )

        self.assertEqual(
            collect_openssh_capabilities(),
            (),
        )

    @patch(
        "blacklight.collectors."
        "openssh_capabilities.subprocess.run"
    )
    def test_results_are_sorted(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            _payload()
        )

        result = collect_openssh_capabilities()

        self.assertEqual(
            tuple(
                item.component
                for item in result
            ),
            (
                "Client",
                "Server",
            ),
        )

    @patch(
        "blacklight.collectors."
        "openssh_capabilities.subprocess.run"
    )
    def test_duplicate_capability_rejected(
        self,
        mock_run,
    ):
        data = _payload()
        data["Capabilities"].append(
            {
                "Component": "client",
                "CapabilityName": (
                    "OPENSSH.CLIENT~~~~0.0.1.0"
                ),
                "State": "Installed",
            }
        )

        mock_run.return_value = _completed(data)

        with self.assertRaisesRegex(
            OpenSshCapabilityCollectorError,
            "duplicate capability names",
        ):
            collect_openssh_capabilities()

    @patch(
        "blacklight.collectors."
        "openssh_capabilities.subprocess.run"
    )
    def test_top_level_must_be_object(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            []
        )

        with self.assertRaisesRegex(
            OpenSshCapabilityCollectorError,
            "must be an object",
        ):
            collect_openssh_capabilities()

    @patch(
        "blacklight.collectors."
        "openssh_capabilities.subprocess.run"
    )
    def test_capabilities_must_be_array(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "Capabilities": {},
            }
        )

        with self.assertRaisesRegex(
            OpenSshCapabilityCollectorError,
            "must be an array",
        ):
            collect_openssh_capabilities()

    @patch(
        "blacklight.collectors."
        "openssh_capabilities.subprocess.run"
    )
    def test_missing_required_field_rejected(
        self,
        mock_run,
    ):
        data = _payload()
        del data["Capabilities"][0]["State"]

        mock_run.return_value = _completed(data)

        with self.assertRaisesRegex(
            OpenSshCapabilityCollectorError,
            "State is required",
        ):
            collect_openssh_capabilities()

    @patch(
        "blacklight.collectors."
        "openssh_capabilities.subprocess.run"
    )
    def test_invalid_json_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            "not-json"
        )

        with self.assertRaisesRegex(
            OpenSshCapabilityCollectorError,
            "invalid JSON",
        ):
            collect_openssh_capabilities()

    @patch(
        "blacklight.collectors."
        "openssh_capabilities.subprocess.run"
    )
    def test_nonzero_exit_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            "",
            returncode=1,
            stderr=(
                "The requested operation "
                "requires elevation."
            ),
        )

        with self.assertRaisesRegex(
            OpenSshCapabilityCollectorError,
            "requires elevation",
        ):
            collect_openssh_capabilities()

    @patch(
        "blacklight.collectors."
        "openssh_capabilities.subprocess.run",
        side_effect=OSError("launch failed"),
    )
    def test_launch_failure_wrapped(
        self,
        mock_run,
    ):
        with self.assertRaisesRegex(
            OpenSshCapabilityCollectorError,
            "Unable to launch",
        ):
            collect_openssh_capabilities()


if __name__ == "__main__":
    unittest.main()
