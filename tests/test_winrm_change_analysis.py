import unittest

from blacklight.core.winrm_change_analysis import (
    WinRmChangeCategory,
    analyze_powershell_remoting_plugin_change,
    analyze_winrm_configuration_change,
    analyze_winrm_listener_change,
)
from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.winrm import (
    PowerShellRemotingPluginComparison,
    PowerShellRemotingPluginSnapshot,
    WinRmConfigurationComparison,
    WinRmConfigurationSnapshot,
    WinRmListenerComparison,
    WinRmListenerSnapshot,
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
    )


def _configuration_comparison(
    status,
    *,
    changed_fields=(),
):
    configuration = _configuration()

    return WinRmConfigurationComparison(
        status=status,
        baseline=configuration,
        current=configuration,
        changed_fields=changed_fields,
    )


def _listener():
    return WinRmListenerSnapshot(
        registry_name="*+HTTP",
        address="*",
        transport="HTTP",
        port=5985,
        uri_prefix="wsman",
    )


def _listener_comparison(
    status,
    *,
    changed_fields=(),
):
    listener = _listener()

    return WinRmListenerComparison(
        status=status,
        registry_name=listener.registry_name,
        baseline=(
            None
            if status == ComparisonStatus.ADDED
            else listener
        ),
        current=(
            None
            if status == ComparisonStatus.REMOVED
            else listener
        ),
        changed_fields=changed_fields,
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
    )


def _plugin_comparison(
    status,
    *,
    changed_fields=(),
):
    plugin = _plugin()

    return PowerShellRemotingPluginComparison(
        status=status,
        registry_name=plugin.registry_name,
        baseline=(
            None
            if status == ComparisonStatus.ADDED
            else plugin
        ),
        current=(
            None
            if status == ComparisonStatus.REMOVED
            else plugin
        ),
        changed_fields=changed_fields,
    )


class WinRmConfigurationChangeAnalysisTests(
    unittest.TestCase
):
    def test_unchanged_configuration(self):
        result = (
            analyze_winrm_configuration_change(
                _configuration_comparison(
                    ComparisonStatus.UNCHANGED
                )
            )
        )

        self.assertEqual(
            result.category,
            WinRmChangeCategory.UNCHANGED,
        )
        self.assertFalse(
            result.runtime_changed
        )
        self.assertFalse(
            result.configuration_changed
        )

    def test_service_state_is_runtime_only(self):
        result = (
            analyze_winrm_configuration_change(
                _configuration_comparison(
                    ComparisonStatus.MODIFIED,
                    changed_fields=(
                        "service_state",
                    ),
                )
            )
        )

        self.assertEqual(
            result.category,
            WinRmChangeCategory.RUNTIME_ONLY,
        )
        self.assertTrue(
            result.runtime_changed
        )
        self.assertFalse(
            result.configuration_changed
        )

    def test_configuration_fields_are_classified(
        self,
    ):
        fields = (
            "service_present",
            "wsman_registry_present",
            "service_registry_present",
            "listener_registry_present",
            "policy_registry_present",
            "service_start_mode",
            "allow_remote_requests",
        )

        for field_name in fields:
            with self.subTest(
                field_name=field_name
            ):
                result = (
                    analyze_winrm_configuration_change(
                        _configuration_comparison(
                            ComparisonStatus.MODIFIED,
                            changed_fields=(
                                field_name,
                            ),
                        )
                    )
                )

                self.assertEqual(
                    result.category,
                    WinRmChangeCategory.CONFIGURATION,
                )
                self.assertFalse(
                    result.runtime_changed
                )
                self.assertTrue(
                    result.configuration_changed
                )

    def test_configuration_has_priority_over_runtime(
        self,
    ):
        result = (
            analyze_winrm_configuration_change(
                _configuration_comparison(
                    ComparisonStatus.MODIFIED,
                    changed_fields=(
                        "service_state",
                        "service_start_mode",
                    ),
                )
            )
        )

        self.assertEqual(
            result.category,
            WinRmChangeCategory.CONFIGURATION,
        )
        self.assertTrue(
            result.runtime_changed
        )
        self.assertTrue(
            result.configuration_changed
        )

    def test_unrecognized_configuration_field_rejected(
        self,
    ):
        with self.assertRaisesRegex(
            ValueError,
            "unrecognized changed fields",
        ):
            analyze_winrm_configuration_change(
                _configuration_comparison(
                    ComparisonStatus.MODIFIED,
                    changed_fields=(
                        "mystery_field",
                    ),
                )
            )

    def test_added_configuration_status_rejected(
        self,
    ):
        with self.assertRaisesRegex(
            ValueError,
            "Unsupported WinRM configuration",
        ):
            analyze_winrm_configuration_change(
                _configuration_comparison(
                    ComparisonStatus.ADDED
                )
            )


class WinRmListenerChangeAnalysisTests(
    unittest.TestCase
):
    def test_unchanged_listener(self):
        result = analyze_winrm_listener_change(
            _listener_comparison(
                ComparisonStatus.UNCHANGED
            )
        )

        self.assertEqual(
            result.category,
            WinRmChangeCategory.UNCHANGED,
        )
        self.assertFalse(
            result.configuration_changed
        )

    def test_listener_changes_are_configuration(
        self,
    ):
        cases = (
            (
                ComparisonStatus.ADDED,
                (),
            ),
            (
                ComparisonStatus.REMOVED,
                (),
            ),
            (
                ComparisonStatus.MODIFIED,
                ("port",),
            ),
        )

        for status, changed_fields in cases:
            with self.subTest(status=status):
                result = (
                    analyze_winrm_listener_change(
                        _listener_comparison(
                            status,
                            changed_fields=(
                                changed_fields
                            ),
                        )
                    )
                )

                self.assertEqual(
                    result.category,
                    WinRmChangeCategory.CONFIGURATION,
                )
                self.assertFalse(
                    result.runtime_changed
                )
                self.assertTrue(
                    result.configuration_changed
                )

    def test_unrecognized_listener_field_rejected(
        self,
    ):
        with self.assertRaisesRegex(
            ValueError,
            "unrecognized changed fields",
        ):
            analyze_winrm_listener_change(
                _listener_comparison(
                    ComparisonStatus.MODIFIED,
                    changed_fields=(
                        "mystery_field",
                    ),
                )
            )


class PowerShellRemotingChangeAnalysisTests(
    unittest.TestCase
):
    def test_unchanged_plugin(self):
        result = (
            analyze_powershell_remoting_plugin_change(
                _plugin_comparison(
                    ComparisonStatus.UNCHANGED
                )
            )
        )

        self.assertEqual(
            result.category,
            WinRmChangeCategory.UNCHANGED,
        )
        self.assertFalse(
            result.configuration_changed
        )

    def test_plugin_changes_are_configuration(
        self,
    ):
        cases = (
            (
                ComparisonStatus.ADDED,
                (),
            ),
            (
                ComparisonStatus.REMOVED,
                (),
            ),
            (
                ComparisonStatus.MODIFIED,
                ("enabled",),
            ),
        )

        for status, changed_fields in cases:
            with self.subTest(status=status):
                result = (
                    analyze_powershell_remoting_plugin_change(
                        _plugin_comparison(
                            status,
                            changed_fields=(
                                changed_fields
                            ),
                        )
                    )
                )

                self.assertEqual(
                    result.category,
                    WinRmChangeCategory.CONFIGURATION,
                )
                self.assertFalse(
                    result.runtime_changed
                )
                self.assertTrue(
                    result.configuration_changed
                )

    def test_unrecognized_plugin_field_rejected(
        self,
    ):
        with self.assertRaisesRegex(
            ValueError,
            "unrecognized changed fields",
        ):
            analyze_powershell_remoting_plugin_change(
                _plugin_comparison(
                    ComparisonStatus.MODIFIED,
                    changed_fields=(
                        "mystery_field",
                    ),
                )
            )


if __name__ == "__main__":
    unittest.main()
