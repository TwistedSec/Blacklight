import json
import subprocess
import unittest
from unittest.mock import patch

from blacklight.collectors.openssh_config import (
    OpenSshConfigCollectorError,
    collect_openssh_server_config,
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


class OpenSshConfigCollectorTests(
    unittest.TestCase
):
    @patch(
        "blacklight.collectors."
        "openssh_config.subprocess.run"
    )
    def test_absent_config_is_valid(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "ConfigPath": (
                    r"C:\ProgramData\ssh\sshd_config"
                ),
                "Present": False,
                "Lines": [],
            }
        )

        result = collect_openssh_server_config()

        self.assertFalse(result.present)
        self.assertEqual(result.directives, ())

    @patch(
        "blacklight.collectors."
        "openssh_config.subprocess.run"
    )
    def test_global_directives_are_parsed(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "ConfigPath": (
                    r"C:\ProgramData\ssh\sshd_config"
                ),
                "Present": True,
                "Lines": [
                    "Port 22",
                    "PasswordAuthentication no",
                ],
            }
        )

        result = collect_openssh_server_config()

        self.assertEqual(
            result.directives[0].keyword,
            "Port",
        )
        self.assertEqual(
            result.directives[0].arguments,
            "22",
        )
        self.assertIsNone(
            result.directives[0].match_condition
        )

    @patch(
        "blacklight.collectors."
        "openssh_config.subprocess.run"
    )
    def test_match_context_is_preserved(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "ConfigPath": (
                    r"C:\ProgramData\ssh\sshd_config"
                ),
                "Present": True,
                "Lines": [
                    "Match Group administrators",
                    (
                        "AuthorizedKeysFile "
                        "__PROGRAMDATA__/ssh/"
                        "administrators_authorized_keys"
                    ),
                ],
            }
        )

        result = collect_openssh_server_config()

        self.assertEqual(
            result.directives[0].match_condition,
            "Group administrators",
        )

    @patch(
        "blacklight.collectors."
        "openssh_config.subprocess.run"
    )
    def test_comments_and_blank_lines_skipped(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "ConfigPath": "C:\\sshd_config",
                "Present": True,
                "Lines": [
                    "",
                    "   ",
                    "# comment",
                    "Port 22",
                ],
            }
        )

        result = collect_openssh_server_config()

        self.assertEqual(
            len(result.directives),
            1,
        )

    @patch(
        "blacklight.collectors."
        "openssh_config.subprocess.run"
    )
    def test_directive_order_preserved(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "ConfigPath": "C:\\sshd_config",
                "Present": True,
                "Lines": [
                    "Port 22",
                    "PubkeyAuthentication yes",
                    "PasswordAuthentication no",
                ],
            }
        )

        result = collect_openssh_server_config()

        self.assertEqual(
            tuple(
                item.keyword
                for item in result.directives
            ),
            (
                "Port",
                "PubkeyAuthentication",
                "PasswordAuthentication",
            ),
        )

    @patch(
        "blacklight.collectors."
        "openssh_config.subprocess.run"
    )
    def test_repeated_directives_preserved(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "ConfigPath": "C:\\sshd_config",
                "Present": True,
                "Lines": [
                    "ListenAddress 127.0.0.1",
                    "ListenAddress ::1",
                ],
            }
        )

        result = collect_openssh_server_config()

        self.assertEqual(
            len(result.directives),
            2,
        )

    @patch(
        "blacklight.collectors."
        "openssh_config.subprocess.run"
    )
    def test_inline_hash_is_not_destroyed(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "ConfigPath": "C:\\sshd_config",
                "Present": True,
                "Lines": [
                    "Banner C:\\SSH\\banner#1.txt",
                ],
            }
        )

        result = collect_openssh_server_config()

        self.assertEqual(
            result.directives[0].arguments,
            r"C:\SSH\banner#1.txt",
        )

    @patch(
        "blacklight.collectors."
        "openssh_config.subprocess.run"
    )
    def test_absent_config_with_lines_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            {
                "ConfigPath": "C:\\sshd_config",
                "Present": False,
                "Lines": ["Port 22"],
            }
        )

        with self.assertRaisesRegex(
            OpenSshConfigCollectorError,
            "cannot contain file lines",
        ):
            collect_openssh_server_config()

    @patch(
        "blacklight.collectors."
        "openssh_config.subprocess.run"
    )
    def test_invalid_json_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            "not-json"
        )

        with self.assertRaisesRegex(
            OpenSshConfigCollectorError,
            "invalid JSON",
        ):
            collect_openssh_server_config()

    @patch(
        "blacklight.collectors."
        "openssh_config.subprocess.run"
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
            OpenSshConfigCollectorError,
            "Access denied",
        ):
            collect_openssh_server_config()

    @patch(
        "blacklight.collectors."
        "openssh_config.subprocess.run",
        side_effect=OSError("launch failed"),
    )
    def test_launch_failure_wrapped(
        self,
        mock_run,
    ):
        with self.assertRaisesRegex(
            OpenSshConfigCollectorError,
            "Unable to launch",
        ):
            collect_openssh_server_config()


if __name__ == "__main__":
    unittest.main()
