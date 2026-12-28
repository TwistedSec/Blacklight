import unittest

from blacklight.core.winrm_compare import (
    compare_powershell_remoting_plugin,
    compare_powershell_remoting_plugin_sets,
    compare_winrm_configuration,
    compare_winrm_listener,
    compare_winrm_listener_sets,
    get_powershell_remoting_plugin_changes,
    get_winrm_configuration_change,
    get_winrm_listener_changes,
)
from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.winrm import (
    PowerShellRemotingPluginSnapshot,
    WinRmConfigurationSnapshot,
    WinRmListenerSnapshot,
)


def _listener(
    *,
    name="*+HTTP",
    port=5985,
    uri_prefix="wsman",
):
    return WinRmListenerSnapshot(
        registry_name=name,
        address="*",
        transport="HTTP",
        port=port,
        uri_prefix=uri_prefix,
    )


def _configuration(
    *,
    state="Stopped",
    start_mode="Manual",
    allow_remote_requests=1,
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
        service_start_mode=start_mode,
        allow_remote_requests=(
            allow_remote_requests
        ),
        listeners=listeners,
    )


def _plugin(
    *,
    name="Microsoft.PowerShell",
    enabled=True,
    ps_version="5.1",
):
    return PowerShellRemotingPluginSnapshot(
        registry_name=name,
        config_xml_present=True,
        plugin_name=name.casefold(),
        enabled=enabled,
        filename=(
            r"%windir%\system32\pwrshplugin.dll"
        ),
        ps_version=ps_version,
        resource_uris=(
            "http://schemas.microsoft.com/"
            f"powershell/{name.casefold()}",
        ),
        security_sddl=(
            "O:NSG:BAD:P(A;;GA;;;BA)",
        ),
    )


class WinRmComparisonTests(unittest.TestCase):
    def test_identical_configuration_is_unchanged(
        self,
    ):
        configuration = _configuration()

        result = compare_winrm_configuration(
            configuration,
            configuration,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            result.changed_fields,
            (),
        )

    def test_configuration_change_detected(self):
        result = compare_winrm_configuration(
            _configuration(
                allow_remote_requests=1
            ),
            _configuration(
                allow_remote_requests=0
            ),
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("allow_remote_requests",),
        )

    def test_listener_changes_are_not_parent_change(
        self,
    ):
        baseline = _configuration(
            listeners=(
                _listener(port=5985),
            )
        )
        current = _configuration(
            listeners=(
                _listener(port=5986),
            )
        )

        result = compare_winrm_configuration(
            baseline,
            current,
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.UNCHANGED,
        )

    def test_configuration_change_filter(self):
        unchanged = compare_winrm_configuration(
            _configuration(),
            _configuration(),
        )

        changed = compare_winrm_configuration(
            _configuration(state="Stopped"),
            _configuration(state="Running"),
        )

        self.assertIsNone(
            get_winrm_configuration_change(
                unchanged
            )
        )
        self.assertIs(
            get_winrm_configuration_change(
                changed
            ),
            changed,
        )

    def test_listener_modification_detected(self):
        result = compare_winrm_listener(
            _listener(port=5985),
            _listener(port=5986),
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("port",),
        )

    def test_listener_set_added_removed_and_unchanged(
        self,
    ):
        baseline = (
            _listener(name="A"),
            _listener(name="B"),
        )
        current = (
            _listener(name="B"),
            _listener(name="C"),
        )

        result = compare_winrm_listener_sets(
            baseline,
            current,
        )

        by_name = {
            item.registry_name: item
            for item in result
        }

        self.assertEqual(
            by_name["A"].status,
            ComparisonStatus.REMOVED,
        )
        self.assertEqual(
            by_name["B"].status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            by_name["C"].status,
            ComparisonStatus.ADDED,
        )

        changes = get_winrm_listener_changes(
            result
        )

        self.assertEqual(
            {
                item.status
                for item in changes
            },
            {
                ComparisonStatus.ADDED,
                ComparisonStatus.REMOVED,
            },
        )

    def test_duplicate_listener_identity_rejected(
        self,
    ):
        with self.assertRaisesRegex(
            ValueError,
            "Duplicate WinRM listener",
        ):
            compare_winrm_listener_sets(
                (
                    _listener(name="*+HTTP"),
                    _listener(name="*+http"),
                ),
                (),
            )

    def test_plugin_modification_detected(self):
        result = (
            compare_powershell_remoting_plugin(
                _plugin(enabled=True),
                _plugin(enabled=False),
            )
        )

        self.assertEqual(
            result.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            result.changed_fields,
            ("enabled",),
        )

    def test_plugin_set_added_removed_and_modified(
        self,
    ):
        baseline = (
            _plugin(
                name="Microsoft.PowerShell"
            ),
            _plugin(
                name="Microsoft.PowerShell32"
            ),
        )

        current = (
            _plugin(
                name="Microsoft.PowerShell",
                enabled=False,
            ),
            _plugin(
                name=(
                    "Microsoft.PowerShell.Workflow"
                )
            ),
        )

        result = (
            compare_powershell_remoting_plugin_sets(
                baseline,
                current,
            )
        )

        by_name = {
            item.registry_name: item
            for item in result
        }

        self.assertEqual(
            by_name[
                "Microsoft.PowerShell"
            ].status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            by_name[
                "Microsoft.PowerShell32"
            ].status,
            ComparisonStatus.REMOVED,
        )
        self.assertEqual(
            by_name[
                "Microsoft.PowerShell.Workflow"
            ].status,
            ComparisonStatus.ADDED,
        )

        changes = (
            get_powershell_remoting_plugin_changes(
                result
            )
        )

        self.assertEqual(
            len(changes),
            3,
        )

    def test_duplicate_plugin_identity_rejected(
        self,
    ):
        with self.assertRaisesRegex(
            ValueError,
            "Duplicate PowerShell remoting",
        ):
            compare_powershell_remoting_plugin_sets(
                (
                    _plugin(
                        name="Microsoft.PowerShell"
                    ),
                    _plugin(
                        name="microsoft.powershell"
                    ),
                ),
                (),
            )


if __name__ == "__main__":
    unittest.main()
