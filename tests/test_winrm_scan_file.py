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
from blacklight.storage.scan_file import (
    ScanFileError,
    scan_from_dict,
    scan_to_dict,
)


def _metadata():
    return ScanMetadata(
        scan_id="scan-winrm-storage",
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


def _configuration():
    return WinRmConfigurationSnapshot(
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


def _plugin():
    return PowerShellRemotingPluginSnapshot(
        registry_name="Microsoft.PowerShell",
        config_xml_present=True,
        plugin_name="microsoft.powershell",
        enabled=True,
        filename=(
            r"%windir%\system32\pwrshplugin.dll"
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


class WinRmScanFileTests(unittest.TestCase):
    def test_winrm_evidence_round_trips(self):
        original = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=(
                _configuration()
            ),
            powershell_remoting_plugins=(
                _plugin(),
            ),
        )

        data = scan_to_dict(original)
        restored = scan_from_dict(data)

        self.assertEqual(
            restored.winrm_configuration,
            original.winrm_configuration,
        )
        self.assertEqual(
            restored.powershell_remoting_plugins,
            original.powershell_remoting_plugins,
        )

        self.assertIsInstance(
            restored
            .winrm_configuration
            .listeners,
            tuple,
        )

        self.assertIsInstance(
            restored
            .powershell_remoting_plugins[0]
            .resource_uris,
            tuple,
        )

    def test_unknown_evidence_serializes_as_null(self):
        original = ScanSnapshot(
            metadata=_metadata()
        )

        data = scan_to_dict(original)

        self.assertIsNone(
            data["winrm_configuration"]
        )
        self.assertIsNone(
            data[
                "powershell_remoting_plugins"
            ]
        )

        restored = scan_from_dict(data)

        self.assertIsNone(
            restored.winrm_configuration
        )
        self.assertIsNone(
            restored
            .powershell_remoting_plugins
        )

    def test_successful_zero_plugins_round_trips(self):
        original = ScanSnapshot(
            metadata=_metadata(),
            powershell_remoting_plugins=(),
        )

        data = scan_to_dict(original)

        self.assertEqual(
            data[
                "powershell_remoting_plugins"
            ],
            [],
        )

        restored = scan_from_dict(data)

        self.assertEqual(
            restored
            .powershell_remoting_plugins,
            (),
        )

    def test_legacy_missing_fields_are_unknown(self):
        original = ScanSnapshot(
            metadata=_metadata()
        )

        data = scan_to_dict(original)

        del data["winrm_configuration"]
        del data[
            "powershell_remoting_plugins"
        ]

        restored = scan_from_dict(data)

        self.assertIsNone(
            restored.winrm_configuration
        )
        self.assertIsNone(
            restored
            .powershell_remoting_plugins
        )

    def test_boolean_allow_remote_requests_rejected(
        self,
    ):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata(),
                winrm_configuration=(
                    _configuration()
                ),
            )
        )

        data[
            "winrm_configuration"
        ][
            "allow_remote_requests"
        ] = True

        with self.assertRaisesRegex(
            ScanFileError,
            "allow_remote_requests",
        ):
            scan_from_dict(data)

    def test_listener_collection_must_be_array(
        self,
    ):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata(),
                winrm_configuration=(
                    _configuration()
                ),
            )
        )

        data[
            "winrm_configuration"
        ]["listeners"] = "not-an-array"

        with self.assertRaisesRegex(
            ScanFileError,
            "listeners must be an array",
        ):
            scan_from_dict(data)

    def test_plugins_must_be_array_or_null(self):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        data[
            "powershell_remoting_plugins"
        ] = "not-an-array"

        with self.assertRaisesRegex(
            ScanFileError,
            "plugins must be an array",
        ):
            scan_from_dict(data)

    def test_plugin_without_xml_cannot_hold_details(
        self,
    ):
        data = scan_to_dict(
            ScanSnapshot(
                metadata=_metadata(),
                powershell_remoting_plugins=(
                    _plugin(),
                ),
            )
        )

        plugin = data[
            "powershell_remoting_plugins"
        ][0]

        plugin["config_xml_present"] = False

        with self.assertRaisesRegex(
            ScanFileError,
            "without ConfigXML",
        ):
            scan_from_dict(data)


if __name__ == "__main__":
    unittest.main()
