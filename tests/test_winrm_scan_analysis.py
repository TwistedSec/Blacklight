import unittest

from blacklight.core.winrm_scan_analysis import (
    analyze_winrm_scan_change,
    get_winrm_scan_changes,
)
from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.winrm import (
    PowerShellRemotingPluginSnapshot,
    WinRmConfigurationSnapshot,
    WinRmListenerSnapshot,
)


def _metadata(
    machine_id="bl-machine-test",
):
    return ScanMetadata(
        scan_id="scan-winrm-analysis",
        machine_id=machine_id,
        hostname="BLACKLIGHT-TEST",
        started_at=(
            "2026-10-01T21:00:00-04:00"
        ),
        completed_at=(
            "2026-10-01T21:01:00-04:00"
        ),
        blacklight_version="0.1.0",
        windows_name="Windows 11 Pro",
        windows_version="10.0",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=(
            r"BLACKLIGHT-TEST\Alex"
        ),
    )


def _listener(
    *,
    name="*+HTTP",
    port=5985,
):
    return WinRmListenerSnapshot(
        registry_name=name,
        address="*",
        transport="HTTP",
        port=port,
        uri_prefix="wsman",
    )


def _configuration(
    *,
    state="Stopped",
    listeners=None,
):
    if listeners is None:
        listeners = (_listener(),)

    return WinRmConfigurationSnapshot(
        service_present=True,
        wsman_registry_present=True,
        service_registry_present=True,
        listener_registry_present=True,
        policy_registry_present=False,
        service_state=state,
        service_start_mode="Manual",
        allow_remote_requests=1,
        listeners=listeners,
    )


def _plugin(
    *,
    name="Microsoft.PowerShell",
    enabled=True,
):
    return PowerShellRemotingPluginSnapshot(
        registry_name=name,
        config_xml_present=True,
        plugin_name=name.casefold(),
        enabled=enabled,
        filename=(
            r"%windir%\system32\pwrshplugin.dll"
        ),
        ps_version="5.1",
    )


class WinRmScanAnalysisTests(unittest.TestCase):
    def test_all_available_evidence_is_compared(
        self,
    ):
        baseline = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=(
                _configuration()
            ),
            powershell_remoting_plugins=(
                _plugin(),
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=(
                _configuration(
                    state="Running",
                    listeners=(
                        _listener(port=5986),
                    ),
                )
            ),
            powershell_remoting_plugins=(
                _plugin(enabled=False),
            ),
        )

        result = analyze_winrm_scan_change(
            baseline,
            current,
        )

        self.assertEqual(
            result.configuration.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.listeners[0].status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result
            .powershell_remoting_plugins[0]
            .status,
            ComparisonStatus.MODIFIED,
        )

    def test_machine_mismatch_rejected(self):
        baseline = ScanSnapshot(
            metadata=_metadata(
                "machine-a"
            ),
        )
        current = ScanSnapshot(
            metadata=_metadata(
                "machine-b"
            ),
        )

        with self.assertRaisesRegex(
            ValueError,
            "matching machine identities",
        ):
            analyze_winrm_scan_change(
                baseline,
                current,
            )

    def test_missing_winrm_evidence_is_unknown(
        self,
    ):
        baseline = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=None,
            powershell_remoting_plugins=(
                _plugin(),
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=(
                _configuration()
            ),
            powershell_remoting_plugins=(
                _plugin(),
            ),
        )

        result = analyze_winrm_scan_change(
            baseline,
            current,
        )

        self.assertIsNone(
            result.configuration
        )
        self.assertIsNone(
            result.listeners
        )
        self.assertIsNotNone(
            result.powershell_remoting_plugins
        )

    def test_missing_plugin_evidence_is_unknown(
        self,
    ):
        baseline = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=(
                _configuration()
            ),
            powershell_remoting_plugins=None,
        )

        current = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=(
                _configuration()
            ),
            powershell_remoting_plugins=(),
        )

        result = analyze_winrm_scan_change(
            baseline,
            current,
        )

        self.assertIsNotNone(
            result.configuration
        )
        self.assertIsNotNone(
            result.listeners
        )
        self.assertIsNone(
            result.powershell_remoting_plugins
        )

    def test_zero_to_plugin_is_added(
        self,
    ):
        baseline = ScanSnapshot(
            metadata=_metadata(),
            powershell_remoting_plugins=(),
        )

        current = ScanSnapshot(
            metadata=_metadata(),
            powershell_remoting_plugins=(
                _plugin(),
            ),
        )

        result = analyze_winrm_scan_change(
            baseline,
            current,
        )

        self.assertEqual(
            len(
                result
                .powershell_remoting_plugins
            ),
            1,
        )
        self.assertEqual(
            result
            .powershell_remoting_plugins[0]
            .status,
            ComparisonStatus.ADDED,
        )

    def test_zero_to_zero_is_available_empty(
        self,
    ):
        baseline = ScanSnapshot(
            metadata=_metadata(),
            powershell_remoting_plugins=(),
        )

        current = ScanSnapshot(
            metadata=_metadata(),
            powershell_remoting_plugins=(),
        )

        result = analyze_winrm_scan_change(
            baseline,
            current,
        )

        self.assertEqual(
            result.powershell_remoting_plugins,
            (),
        )
        self.assertIsNotNone(
            result.powershell_remoting_plugins
        )

    def test_change_filter_preserves_availability(
        self,
    ):
        baseline = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=(
                _configuration()
            ),
            powershell_remoting_plugins=(
                _plugin(),
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=(
                _configuration()
            ),
            powershell_remoting_plugins=(
                _plugin(enabled=False),
            ),
        )

        raw = analyze_winrm_scan_change(
            baseline,
            current,
        )
        changes = get_winrm_scan_changes(
            raw
        )

        self.assertIsNone(
            changes.configuration
        )
        self.assertEqual(
            changes.listeners,
            (),
        )
        self.assertEqual(
            len(
                changes
                .powershell_remoting_plugins
            ),
            1,
        )
        self.assertEqual(
            changes
            .powershell_remoting_plugins[0]
            .status,
            ComparisonStatus.MODIFIED,
        )


if __name__ == "__main__":
    unittest.main()

class WinRmScanClassificationIntegrationTests(
    unittest.TestCase
):
    def test_runtime_configuration_change_is_classified(
        self,
    ):
        from blacklight.core.winrm_change_analysis import (
            WinRmChangeCategory,
        )

        baseline = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=(
                _configuration(
                    state="Stopped"
                )
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=(
                _configuration(
                    state="Running"
                )
            ),
        )

        result = analyze_winrm_scan_change(
            baseline,
            current,
        )

        self.assertEqual(
            result
            .configuration_change_analysis
            .category,
            WinRmChangeCategory.RUNTIME_ONLY,
        )
        self.assertTrue(
            result
            .configuration_change_analysis
            .runtime_changed
        )
        self.assertFalse(
            result
            .configuration_change_analysis
            .configuration_changed
        )

    def test_listener_change_is_classified(
        self,
    ):
        from blacklight.core.winrm_change_analysis import (
            WinRmChangeCategory,
        )

        baseline = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=(
                _configuration(
                    listeners=(
                        _listener(port=5985),
                    )
                )
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=(
                _configuration(
                    listeners=(
                        _listener(port=5986),
                    )
                )
            ),
        )

        result = analyze_winrm_scan_change(
            baseline,
            current,
        )

        self.assertEqual(
            len(
                result
                .listener_change_analyses
            ),
            1,
        )
        self.assertEqual(
            result
            .listener_change_analyses[0]
            .category,
            WinRmChangeCategory.CONFIGURATION,
        )
        self.assertTrue(
            result
            .listener_change_analyses[0]
            .configuration_changed
        )

    def test_plugin_change_is_classified(
        self,
    ):
        from blacklight.core.winrm_change_analysis import (
            WinRmChangeCategory,
        )

        baseline = ScanSnapshot(
            metadata=_metadata(),
            powershell_remoting_plugins=(
                _plugin(enabled=True),
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata(),
            powershell_remoting_plugins=(
                _plugin(enabled=False),
            ),
        )

        result = analyze_winrm_scan_change(
            baseline,
            current,
        )

        self.assertEqual(
            len(
                result
                .powershell_remoting_plugin_change_analyses
            ),
            1,
        )
        self.assertEqual(
            result
            .powershell_remoting_plugin_change_analyses[0]
            .category,
            WinRmChangeCategory.CONFIGURATION,
        )

    def test_missing_evidence_keeps_analysis_unknown(
        self,
    ):
        baseline = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=None,
            powershell_remoting_plugins=None,
        )

        current = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=(
                _configuration()
            ),
            powershell_remoting_plugins=(),
        )

        result = analyze_winrm_scan_change(
            baseline,
            current,
        )

        self.assertIsNone(
            result.configuration_change_analysis
        )
        self.assertIsNone(
            result.listener_change_analyses
        )
        self.assertIsNone(
            result
            .powershell_remoting_plugin_change_analyses
        )

    def test_filtered_unchanged_collections_remain_empty(
        self,
    ):
        baseline = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=(
                _configuration()
            ),
            powershell_remoting_plugins=(
                _plugin(),
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata(),
            winrm_configuration=(
                _configuration()
            ),
            powershell_remoting_plugins=(
                _plugin(),
            ),
        )

        raw = analyze_winrm_scan_change(
            baseline,
            current,
        )

        changes = get_winrm_scan_changes(
            raw
        )

        self.assertIsNone(
            changes.configuration
        )
        self.assertIsNone(
            changes.configuration_change_analysis
        )

        self.assertEqual(
            changes.listeners,
            (),
        )
        self.assertEqual(
            changes.listener_change_analyses,
            (),
        )

        self.assertEqual(
            changes.powershell_remoting_plugins,
            (),
        )
        self.assertEqual(
            changes
            .powershell_remoting_plugin_change_analyses,
            (),
        )
