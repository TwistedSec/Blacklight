import unittest

from blacklight.models.openssh import (
    OpenSshCapabilitySnapshot,
)


class OpenSshCapabilityModelTests(
    unittest.TestCase
):
    def test_client_capability_is_preserved(self):
        item = OpenSshCapabilitySnapshot(
            component="Client",
            capability_name=(
                "OpenSSH.Client~~~~0.0.1.0"
            ),
            state="Installed",
        )

        self.assertEqual(
            item.component,
            "Client",
        )
        self.assertEqual(
            item.state,
            "Installed",
        )

    def test_server_not_present_is_preserved(self):
        item = OpenSshCapabilitySnapshot(
            component="Server",
            capability_name=(
                "OpenSSH.Server~~~~0.0.1.0"
            ),
            state="NotPresent",
        )

        self.assertEqual(
            item.component,
            "Server",
        )
        self.assertEqual(
            item.state,
            "NotPresent",
        )

    def test_capability_name_keeps_windows_value(self):
        name = "OpenSSH.Client~~~~0.0.1.0"

        item = OpenSshCapabilitySnapshot(
            component="Client",
            capability_name=name,
            state="Installed",
        )

        self.assertEqual(
            item.capability_name,
            name,
        )


if __name__ == "__main__":
    unittest.main()
