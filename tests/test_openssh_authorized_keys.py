import json
import subprocess
import unittest
from unittest.mock import patch

from blacklight.collectors.openssh_authorized_keys import (
    OpenSshAuthorizedKeyCollectorError,
    collect_openssh_authorized_keys,
)


def _payload():
    return {
        "Locations": [
            {
                "Scope": "Administrators",
                "Path": (
                    r"C:\ProgramData\ssh"
                    r"\administrators_authorized_keys"
                ),
                "Present": False,
                "UserSid": None,
                "Fingerprints": [],
            },
            {
                "Scope": "User",
                "Path": (
                    r"C:\Users\Test\.ssh"
                    r"\authorized_keys"
                ),
                "Present": True,
                "UserSid": "S-1-5-21-TEST-1001",
                "Fingerprints": [
                    {
                        "Algorithm": "ED25519",
                        "Bits": 256,
                        "Fingerprint": (
                            "SHA256:exampleFingerprint"
                        ),
                    }
                ],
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


class OpenSshAuthorizedKeyCollectorTests(
    unittest.TestCase
):
    @patch(
        "blacklight.collectors."
        "openssh_authorized_keys.subprocess.run"
    )
    def test_locations_are_parsed(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            _payload()
        )

        result = collect_openssh_authorized_keys()

        self.assertEqual(len(result), 2)
        self.assertEqual(
            result[0].scope,
            "Administrators",
        )
        self.assertEqual(
            result[1].scope,
            "User",
        )

    @patch(
        "blacklight.collectors."
        "openssh_authorized_keys.subprocess.run"
    )
    def test_fingerprint_is_preserved(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            _payload()
        )

        fingerprint = (
            collect_openssh_authorized_keys()[1]
            .fingerprints[0]
        )

        self.assertEqual(
            fingerprint.algorithm,
            "ED25519",
        )
        self.assertEqual(
            fingerprint.bits,
            256,
        )
        self.assertEqual(
            fingerprint.fingerprint,
            "SHA256:exampleFingerprint",
        )

    @patch(
        "blacklight.collectors."
        "openssh_authorized_keys.subprocess.run"
    )
    def test_absent_location_has_no_keys(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            _payload()
        )

        item = collect_openssh_authorized_keys()[0]

        self.assertFalse(item.present)
        self.assertEqual(item.fingerprints, ())

    @patch(
        "blacklight.collectors."
        "openssh_authorized_keys.subprocess.run"
    )
    def test_user_requires_sid(
        self,
        mock_run,
    ):
        data = _payload()
        data["Locations"][1]["UserSid"] = None

        mock_run.return_value = _completed(data)

        with self.assertRaisesRegex(
            OpenSshAuthorizedKeyCollectorError,
            "requires a SID",
        ):
            collect_openssh_authorized_keys()

    @patch(
        "blacklight.collectors."
        "openssh_authorized_keys.subprocess.run"
    )
    def test_administrators_cannot_have_sid(
        self,
        mock_run,
    ):
        data = _payload()
        data["Locations"][0]["UserSid"] = (
            "S-1-5-21-TEST"
        )

        mock_run.return_value = _completed(data)

        with self.assertRaisesRegex(
            OpenSshAuthorizedKeyCollectorError,
            "cannot have a SID",
        ):
            collect_openssh_authorized_keys()

    @patch(
        "blacklight.collectors."
        "openssh_authorized_keys.subprocess.run"
    )
    def test_absent_location_with_keys_rejected(
        self,
        mock_run,
    ):
        data = _payload()
        data["Locations"][1]["Present"] = False

        mock_run.return_value = _completed(data)

        with self.assertRaisesRegex(
            OpenSshAuthorizedKeyCollectorError,
            "cannot contain fingerprints",
        ):
            collect_openssh_authorized_keys()

    @patch(
        "blacklight.collectors."
        "openssh_authorized_keys.subprocess.run"
    )
    def test_invalid_bits_rejected(
        self,
        mock_run,
    ):
        data = _payload()
        data["Locations"][1][
            "Fingerprints"
        ][0]["Bits"] = 0

        mock_run.return_value = _completed(data)

        with self.assertRaisesRegex(
            OpenSshAuthorizedKeyCollectorError,
            "positive integer",
        ):
            collect_openssh_authorized_keys()

    @patch(
        "blacklight.collectors."
        "openssh_authorized_keys.subprocess.run"
    )
    def test_results_are_sorted(
        self,
        mock_run,
    ):
        data = _payload()
        data["Locations"] = list(
            reversed(data["Locations"])
        )

        mock_run.return_value = _completed(data)

        result = collect_openssh_authorized_keys()

        self.assertEqual(
            tuple(item.scope for item in result),
            ("Administrators", "User"),
        )

    @patch(
        "blacklight.collectors."
        "openssh_authorized_keys.subprocess.run"
    )
    def test_duplicate_location_rejected(
        self,
        mock_run,
    ):
        data = _payload()
        duplicate = dict(data["Locations"][0])
        duplicate["Path"] = (
            duplicate["Path"].upper()
        )
        data["Locations"].append(duplicate)

        mock_run.return_value = _completed(data)

        with self.assertRaisesRegex(
            OpenSshAuthorizedKeyCollectorError,
            "duplicate locations",
        ):
            collect_openssh_authorized_keys()

    @patch(
        "blacklight.collectors."
        "openssh_authorized_keys.subprocess.run"
    )
    def test_top_level_must_be_object(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed([])

        with self.assertRaisesRegex(
            OpenSshAuthorizedKeyCollectorError,
            "must be an object",
        ):
            collect_openssh_authorized_keys()

    @patch(
        "blacklight.collectors."
        "openssh_authorized_keys.subprocess.run"
    )
    def test_invalid_json_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            "not-json"
        )

        with self.assertRaisesRegex(
            OpenSshAuthorizedKeyCollectorError,
            "invalid JSON",
        ):
            collect_openssh_authorized_keys()

    @patch(
        "blacklight.collectors."
        "openssh_authorized_keys.subprocess.run"
    )
    def test_nonzero_exit_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            "",
            returncode=1,
            stderr="Fingerprint collection failed",
        )

        with self.assertRaisesRegex(
            OpenSshAuthorizedKeyCollectorError,
            "Fingerprint collection failed",
        ):
            collect_openssh_authorized_keys()

    @patch(
        "blacklight.collectors."
        "openssh_authorized_keys.subprocess.run",
        side_effect=OSError("launch failed"),
    )
    def test_launch_failure_wrapped(
        self,
        mock_run,
    ):
        with self.assertRaisesRegex(
            OpenSshAuthorizedKeyCollectorError,
            "Unable to launch",
        ):
            collect_openssh_authorized_keys()


if __name__ == "__main__":
    unittest.main()
