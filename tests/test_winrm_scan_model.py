import unittest

from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.winrm import (
    PowerShellRemotingPluginSnapshot,
    WinRmConfigurationSnapshot,
    WinRmListenerSnapshot,
)


def _metadata():
    return ScanMetadata(
        scan_id="scan-winrm-test",
        machine_id="bl-machine-test",
        hostname="BLACKLIGHT-TEST",
        started_at="2026-10-01T21:00:00-04:00",
        completed_at="2026-10-01T21:01:00-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11 Pro",
        windows_version="10.0",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"BLACKLIGHT-TEST\Alex",
    )


class WinRmScanModelTests(unittest.TestCase):
    def test_winrm_evidence_is_preserved(self):
        configuration = WinRmConfigurationSnapshot(
            service_present=True,
            wsman_registry_present=True,
            service_registry_present=True,
            listener_registry_present=True,
            policy_registry_present=False,
            service_state="Stopped",
            service_start_mode="Manual",
            allow_remote_requests=1,
            listeners=(
                WinRmListenerSnapshot(
                    registry_name="*+HTTP",
                    address="*",
                    transport="HTTP",
                    port=5985,
                    uri_prefix="wsman",
                ),
            ),
        )

        plugin = PowerShellRemotingPluginSnapshot(
            registry_name="Microsoft.PowerShell",
            config_xml_present=True,
            plugin_name="microsoft.powershell",
            enabled=True,
            filename=(
                r"%windir%\system32\pwrshplugin.dll"
            ),
            ps_version="5.1",
            resource_uris=(
                "http://schemas.microsoft.com/"
                "powershell/microsoft.powershell",
            ),
        )

        snapshot = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=configuration,
            powershell_remoting_plugins=(plugin,),
        )

        self.assertEqual(
            snapshot.winrm_configuration,
            configuration,
        )
        self.assertEqual(
            snapshot.powershell_remoting_plugins,
            (plugin,),
        )

    def test_winrm_evidence_defaults_to_unknown(self):
        snapshot = ScanSnapshot(
            metadata=_metadata()
        )

        self.assertIsNone(
            snapshot.winrm_configuration
        )
        self.assertIsNone(
            snapshot.powershell_remoting_plugins
        )

    def test_successful_zero_plugin_result_is_distinct(self):
        snapshot = ScanSnapshot(
            metadata=_metadata(),
            powershell_remoting_plugins=(),
        )

        self.assertEqual(
            snapshot.powershell_remoting_plugins,
            (),
        )
        self.assertIsNotNone(
            snapshot.powershell_remoting_plugins
        )


if __name__ == "__main__":
    unittest.main()
