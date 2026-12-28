import json
import subprocess
import unittest
from unittest.mock import patch

from blacklight.collectors.powershell_remoting import (
    PowerShellRemotingCollectorError,
    collect_powershell_remoting_plugins,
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


def _plugin_xml(
    *,
    name="microsoft.powershell",
    filename=(
        r"%windir%\system32\pwrshplugin.dll"
    ),
    enabled="true",
    architecture=None,
):
    architecture_text = (
        f' Architecture="{architecture}"'
        if architecture is not None
        else ""
    )

    return (
        '<PlugInConfiguration '
        'xmlns="http://schemas.microsoft.com/'
        'wbem/wsman/1/config/PluginConfiguration" '
        f'Name="{name}" '
        f'Filename="{filename}" '
        f'Enabled="{enabled}"'
        f'{architecture_text}>'
        '<InitializationParameters>'
        '<Param Name="PSVersion" Value="5.1"/>'
        '</InitializationParameters>'
        '<Resources>'
        '<Resource '
        'ResourceUri="http://schemas.microsoft.com/'
        'powershell/example">'
        '<Security Sddl="O:NSG:BAD:P(A;;GA;;;BA)"/>'
        '</Resource>'
        '</Resources>'
        '</PlugInConfiguration>'
    )


class PowerShellRemotingCollectorTests(
    unittest.TestCase
):
    @patch(
        "blacklight.collectors."
        "powershell_remoting.subprocess.run"
    )
    def test_standard_plugin_is_parsed(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            [
                {
                    "RegistryName": (
                        "Microsoft.PowerShell"
                    ),
                    "ConfigXmlPresent": True,
                    "ConfigXml": _plugin_xml(),
                }
            ]
        )

        result = (
            collect_powershell_remoting_plugins()
        )

        self.assertEqual(len(result), 1)

        plugin = result[0]

        self.assertEqual(
            plugin.registry_name,
            "Microsoft.PowerShell",
        )
        self.assertEqual(
            plugin.plugin_name,
            "microsoft.powershell",
        )
        self.assertTrue(plugin.enabled)
        self.assertEqual(
            plugin.ps_version,
            "5.1",
        )
        self.assertEqual(
            plugin.resource_uris,
            (
                "http://schemas.microsoft.com/"
                "powershell/example",
            ),
        )
        self.assertEqual(
            plugin.security_sddl,
            (
                "O:NSG:BAD:P(A;;GA;;;BA)",
            ),
        )

    @patch(
        "blacklight.collectors."
        "powershell_remoting.subprocess.run"
    )
    def test_custom_endpoint_detected_by_dll(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            [
                {
                    "RegistryName": "CustomEndpoint",
                    "ConfigXmlPresent": True,
                    "ConfigXml": _plugin_xml(
                        name="custom.endpoint",
                        architecture="32",
                    ),
                }
            ]
        )

        result = (
            collect_powershell_remoting_plugins()
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(
            result[0].registry_name,
            "CustomEndpoint",
        )
        self.assertEqual(
            result[0].architecture,
            "32",
        )

    @patch(
        "blacklight.collectors."
        "powershell_remoting.subprocess.run"
    )
    def test_non_powershell_plugin_is_ignored(
        self,
        mock_run,
    ):
        xml = (
            '<PlugInConfiguration '
            'Name="WMI Provider" '
            'Filename="C:\\Windows\\System32'
            '\\WsmWmiPl.dll" '
            'Enabled="true"/>'
        )

        mock_run.return_value = _completed(
            [
                {
                    "RegistryName": "WMI Provider",
                    "ConfigXmlPresent": True,
                    "ConfigXml": xml,
                }
            ]
        )

        self.assertEqual(
            collect_powershell_remoting_plugins(),
            (),
        )

    @patch(
        "blacklight.collectors."
        "powershell_remoting.subprocess.run"
    )
    def test_known_powershell_key_without_xml_preserved(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            [
                {
                    "RegistryName": (
                        "Microsoft.PowerShell"
                    ),
                    "ConfigXmlPresent": False,
                    "ConfigXml": None,
                }
            ]
        )

        result = (
            collect_powershell_remoting_plugins()
        )

        self.assertEqual(len(result), 1)
        self.assertFalse(
            result[0].config_xml_present
        )
        self.assertIsNone(
            result[0].plugin_name
        )

    @patch(
        "blacklight.collectors."
        "powershell_remoting.subprocess.run"
    )
    def test_empty_present_xml_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            [
                {
                    "RegistryName": (
                        "Microsoft.PowerShell"
                    ),
                    "ConfigXmlPresent": True,
                    "ConfigXml": "",
                }
            ]
        )

        with self.assertRaisesRegex(
            PowerShellRemotingCollectorError,
            "cannot be empty",
        ):
            collect_powershell_remoting_plugins()

    @patch(
        "blacklight.collectors."
        "powershell_remoting.subprocess.run"
    )
    def test_malformed_non_powershell_xml_is_ignored(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            [
                {
                    "RegistryName": "WMI Provider",
                    "ConfigXmlPresent": True,
                    "ConfigXml": (
                        '<PlugInConfiguration '
                        'Name="WMI Provider" '
                        'Filename="C:\\Windows\\System32'
                        '\\WsmWmiPl.dll">'
                        '<broken'
                    ),
                }
            ]
        )

        self.assertEqual(
            collect_powershell_remoting_plugins(),
            (),
        )

    @patch(
        "blacklight.collectors."
        "powershell_remoting.subprocess.run"
    )
    def test_malformed_xml_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            [
                {
                    "RegistryName": (
                        "Microsoft.PowerShell"
                    ),
                    "ConfigXmlPresent": True,
                    "ConfigXml": "<broken",
                }
            ]
        )

        with self.assertRaisesRegex(
            PowerShellRemotingCollectorError,
            "malformed",
        ):
            collect_powershell_remoting_plugins()

    @patch(
        "blacklight.collectors."
        "powershell_remoting.subprocess.run"
    )
    def test_invalid_json_rejected(
        self,
        mock_run,
    ):
        mock_run.return_value = _completed(
            "not-json"
        )

        with self.assertRaisesRegex(
            PowerShellRemotingCollectorError,
            "invalid JSON",
        ):
            collect_powershell_remoting_plugins()

    @patch(
        "blacklight.collectors."
        "powershell_remoting.subprocess.run"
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
            PowerShellRemotingCollectorError,
            "Access denied",
        ):
            collect_powershell_remoting_plugins()

    @patch(
        "blacklight.collectors."
        "powershell_remoting.subprocess.run",
        side_effect=OSError("launch failed"),
    )
    def test_launch_failure_wrapped(
        self,
        mock_run,
    ):
        with self.assertRaisesRegex(
            PowerShellRemotingCollectorError,
            "Unable to launch",
        ):
            collect_powershell_remoting_plugins()


if __name__ == "__main__":
    unittest.main()
