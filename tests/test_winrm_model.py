import unittest
from dataclasses import FrozenInstanceError

from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.winrm import (
    PowerShellRemotingPluginComparison,
    PowerShellRemotingPluginSnapshot,
    WinRmConfigurationComparison,
    WinRmConfigurationSnapshot,
    WinRmListenerSnapshot,
)


class WinRmModelTests(unittest.TestCase):
    def test_configuration_preserves_observed_evidence(
        self,
    ):
        listener = WinRmListenerSnapshot(
            registry_name="*+HTTP",
            address="*",
            transport="HTTP",
            port=5985,
            uri_prefix="wsman",
        )

        snapshot = WinRmConfigurationSnapshot(
            service_present=True,
            wsman_registry_present=True,
            service_registry_present=True,
            listener_registry_present=True,
            policy_registry_present=False,
            service_state="Stopped",
            service_start_mode="Manual",
            allow_remote_requests=1,
            listeners=(listener,),
        )

        self.assertEqual(
            snapshot.service_state,
            "Stopped",
        )
        self.assertEqual(
            snapshot.service_start_mode,
            "Manual",
        )
        self.assertEqual(
            snapshot.allow_remote_requests,
            1,
        )
        self.assertEqual(
            snapshot.listeners,
            (listener,),
        )
        self.assertFalse(
            snapshot.policy_registry_present
        )

    def test_listener_preserves_registry_identity(
        self,
    ):
        listener = WinRmListenerSnapshot(
            registry_name="*+HTTP",
            address="*",
            transport="HTTP",
            port=5985,
            uri_prefix="wsman",
        )

        self.assertEqual(
            listener.registry_name,
            "*+HTTP",
        )
        self.assertEqual(
            listener.transport,
            "HTTP",
        )
        self.assertEqual(
            listener.port,
            5985,
        )

    def test_plugin_preserves_structured_evidence(
        self,
    ):
        plugin = PowerShellRemotingPluginSnapshot(
            registry_name="Microsoft.PowerShell",
            config_xml_present=True,
            plugin_name="microsoft.powershell",
            enabled=True,
            filename=(
                r"%windir%\system32"
                r"\pwrshplugin.dll"
            ),
            ps_version="5.1",
            architecture=None,
            resource_uris=(
                "http://schemas.microsoft.com/"
                "powershell/microsoft.powershell",
            ),
            security_sddl=(
                "O:NSG:BAD:P(A;;GA;;;BA)",
            ),
        )

        self.assertTrue(
            plugin.config_xml_present
        )
        self.assertTrue(
            plugin.enabled
        )
        self.assertEqual(
            plugin.ps_version,
            "5.1",
        )
        self.assertEqual(
            len(plugin.resource_uris),
            1,
        )

    def test_unknown_values_remain_unknown(self):
        snapshot = WinRmConfigurationSnapshot(
            service_present=False,
            wsman_registry_present=False,
            service_registry_present=False,
            listener_registry_present=False,
            policy_registry_present=False,
        )

        self.assertIsNone(
            snapshot.service_state
        )
        self.assertIsNone(
            snapshot.service_start_mode
        )
        self.assertIsNone(
            snapshot.allow_remote_requests
        )
        self.assertEqual(
            snapshot.listeners,
            (),
        )

    def test_models_are_immutable(self):
        snapshot = WinRmConfigurationSnapshot(
            service_present=True,
            wsman_registry_present=True,
            service_registry_present=True,
            listener_registry_present=True,
            policy_registry_present=False,
        )

        with self.assertRaises(
            FrozenInstanceError
        ):
            snapshot.service_state = "Running"

    def test_comparison_models_preserve_changes(self):
        baseline = WinRmConfigurationSnapshot(
            service_present=True,
            wsman_registry_present=True,
            service_registry_present=True,
            listener_registry_present=True,
            policy_registry_present=False,
            service_state="Stopped",
        )

        current = WinRmConfigurationSnapshot(
            service_present=True,
            wsman_registry_present=True,
            service_registry_present=True,
            listener_registry_present=True,
            policy_registry_present=False,
            service_state="Running",
        )

        comparison = WinRmConfigurationComparison(
            status=ComparisonStatus.MODIFIED,
            baseline=baseline,
            current=current,
            changed_fields=(
                "service_state",
            ),
        )

        plugin_comparison = (
            PowerShellRemotingPluginComparison(
                status=ComparisonStatus.ADDED,
                registry_name="Microsoft.PowerShell",
            )
        )

        self.assertEqual(
            comparison.changed_fields,
            ("service_state",),
        )
        self.assertEqual(
            plugin_comparison.status,
            ComparisonStatus.ADDED,
        )


if __name__ == "__main__":
    unittest.main()
