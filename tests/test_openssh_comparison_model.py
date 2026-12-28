import unittest

from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.openssh import (
    OpenSshAuthorizedKeyLocationComparison,
    OpenSshAuthorizedKeyLocationSnapshot,
    OpenSshCapabilityComparison,
    OpenSshCapabilitySnapshot,
    OpenSshServerConfigComparison,
    OpenSshServerConfigSnapshot,
)


class OpenSshComparisonModelTests(
    unittest.TestCase
):
    def test_capability_comparison_preserves_evidence(
        self,
    ):
        baseline = OpenSshCapabilitySnapshot(
            component="Server",
            capability_name=(
                "OpenSSH.Server~~~~0.0.1.0"
            ),
            state="NotPresent",
        )

        current = OpenSshCapabilitySnapshot(
            component="Server",
            capability_name=(
                "OpenSSH.Server~~~~0.0.1.0"
            ),
            state="Installed",
        )

        result = OpenSshCapabilityComparison(
            status=ComparisonStatus.MODIFIED,
            capability_name=(
                "OpenSSH.Server~~~~0.0.1.0"
            ),
            baseline=baseline,
            current=current,
            changed_fields=("state",),
        )

        self.assertEqual(
            result.changed_fields,
            ("state",),
        )
        self.assertEqual(
            result.baseline,
            baseline,
        )
        self.assertEqual(
            result.current,
            current,
        )

    def test_server_config_comparison_is_singleton(
        self,
    ):
        baseline = OpenSshServerConfigSnapshot(
            config_path=(
                r"C:\ProgramData\ssh\sshd_config"
            ),
            present=False,
        )

        current = OpenSshServerConfigSnapshot(
            config_path=(
                r"C:\ProgramData\ssh\sshd_config"
            ),
            present=True,
        )

        result = OpenSshServerConfigComparison(
            status=ComparisonStatus.MODIFIED,
            baseline=baseline,
            current=current,
            changed_fields=("present",),
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("present",),
        )

    def test_authorized_key_location_identity_preserved(
        self,
    ):
        location = (
            OpenSshAuthorizedKeyLocationSnapshot(
                scope="User",
                path=(
                    r"C:\Users\Test\.ssh"
                    r"\authorized_keys"
                ),
                present=False,
                user_sid="S-1-5-21-TEST-1001",
            )
        )

        result = (
            OpenSshAuthorizedKeyLocationComparison(
                status=ComparisonStatus.UNCHANGED,
                scope=location.scope,
                path=location.path,
                user_sid=location.user_sid,
                baseline=location,
                current=location,
            )
        )

        self.assertEqual(
            result.scope,
            "User",
        )
        self.assertEqual(
            result.user_sid,
            "S-1-5-21-TEST-1001",
        )
        self.assertEqual(
            result.path,
            location.path,
        )

    def test_comparison_changed_fields_default_empty(
        self,
    ):
        result = OpenSshCapabilityComparison(
            status=ComparisonStatus.ADDED,
            capability_name=(
                "OpenSSH.Server~~~~0.0.1.0"
            ),
        )

        self.assertEqual(
            result.changed_fields,
            (),
        )


if __name__ == "__main__":
    unittest.main()
