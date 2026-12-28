import unittest

from blacklight.core.change_reference import (
    WINRM_CONFIGURATION_CATEGORY,
    WINRM_LISTENER_CATEGORY,
    WINRM_PLUGIN_CATEGORY,
)
from blacklight.core.review_context import (
    comparison_change_references,
)
from blacklight.core.review_workflow import (
    create_comparison_review,
    set_comparison_investigation_flag,
)
from blacklight.models.review import (
    ChangeReference,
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


def _metadata(scan_id):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id="machine-winrm-review-001",
        hostname="WINRM-REVIEW-PC",
        started_at=(
            "2026-10-02T21:00:00-04:00"
        ),
        completed_at=(
            "2026-10-02T21:00:10-04:00"
        ),
        blacklight_version="0.1.0",
        windows_name="Windows 11 Pro",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=(
            r"WINRM-REVIEW-PC\Tech"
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
        certificate_thumbprint=None,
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
        listeners=tuple(listeners),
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
        architecture=None,
        resource_uris=(),
        security_sddl=(),
    )


def _scan(
    scan_id,
    *,
    configuration=None,
    plugins=None,
):
    return ScanSnapshot(
        metadata=_metadata(scan_id),
        local_groups=None,
        winrm_configuration=configuration,
        powershell_remoting_plugins=plugins,
    )


class WinRmChangeReferenceTests(
    unittest.TestCase
):
    def test_all_winrm_change_types_have_stable_references(
        self,
    ):
        baseline = _scan(
            "baseline",
            configuration=_configuration(
                state="Stopped",
                listeners=(
                    _listener(port=5985),
                ),
            ),
            plugins=(
                _plugin(enabled=True),
            ),
        )

        current = _scan(
            "current",
            configuration=_configuration(
                state="Running",
                listeners=(
                    _listener(port=5986),
                ),
            ),
            plugins=(
                _plugin(enabled=False),
            ),
        )

        references = (
            comparison_change_references(
                baseline,
                current,
            )
        )

        self.assertEqual(
            references.winrm_configuration,
            (
                ChangeReference(
                    category=(
                        WINRM_CONFIGURATION_CATEGORY
                    ),
                    identity=("configuration",),
                ),
            ),
        )

        self.assertEqual(
            references.winrm_listeners,
            (
                ChangeReference(
                    category=(
                        WINRM_LISTENER_CATEGORY
                    ),
                    identity=("*+http",),
                ),
            ),
        )

        self.assertEqual(
            references.winrm_plugins,
            (
                ChangeReference(
                    category=WINRM_PLUGIN_CATEGORY,
                    identity=(
                        "microsoft.powershell",
                    ),
                ),
            ),
        )

    def test_unchanged_winrm_channels_are_empty(
        self,
    ):
        configuration = _configuration()
        plugin = _plugin()

        references = (
            comparison_change_references(
                _scan(
                    "baseline",
                    configuration=configuration,
                    plugins=(plugin,),
                ),
                _scan(
                    "current",
                    configuration=configuration,
                    plugins=(plugin,),
                ),
            )
        )

        self.assertEqual(
            references.winrm_configuration,
            (),
        )
        self.assertEqual(
            references.winrm_listeners,
            (),
        )
        self.assertEqual(
            references.winrm_plugins,
            (),
        )

    def test_listener_change_does_not_create_configuration_reference(
        self,
    ):
        references = (
            comparison_change_references(
                _scan(
                    "baseline",
                    configuration=_configuration(
                        listeners=(
                            _listener(port=5985),
                        ),
                    ),
                    plugins=(),
                ),
                _scan(
                    "current",
                    configuration=_configuration(
                        listeners=(
                            _listener(port=5986),
                        ),
                    ),
                    plugins=(),
                ),
            )
        )

        self.assertEqual(
            references.winrm_configuration,
            (),
        )

        self.assertEqual(
            len(references.winrm_listeners),
            1,
        )

    def test_unavailable_configuration_does_not_block_plugin_review(
        self,
    ):
        baseline = _scan(
            "baseline",
            configuration=None,
            plugins=(
                _plugin(enabled=True),
            ),
        )

        current = _scan(
            "current",
            configuration=_configuration(),
            plugins=(
                _plugin(enabled=False),
            ),
        )

        references = (
            comparison_change_references(
                baseline,
                current,
            )
        )

        self.assertIsNone(
            references.winrm_configuration
        )
        self.assertIsNone(
            references.winrm_listeners
        )

        reference = references.winrm_plugins[0]

        review = create_comparison_review(
            baseline,
            current,
        )

        updated = (
            set_comparison_investigation_flag(
                review,
                baseline,
                current,
                reference,
                True,
            )
        )

        self.assertEqual(
            updated.investigation_count,
            1,
        )

    def test_unavailable_plugins_do_not_block_listener_review(
        self,
    ):
        baseline = _scan(
            "baseline",
            configuration=_configuration(
                listeners=(
                    _listener(port=5985),
                ),
            ),
            plugins=None,
        )

        current = _scan(
            "current",
            configuration=_configuration(
                listeners=(
                    _listener(port=5986),
                ),
            ),
            plugins=None,
        )

        references = (
            comparison_change_references(
                baseline,
                current,
            )
        )

        self.assertIsNone(
            references.winrm_plugins
        )

        reference = (
            references.winrm_listeners[0]
        )

        review = create_comparison_review(
            baseline,
            current,
        )

        updated = (
            set_comparison_investigation_flag(
                review,
                baseline,
                current,
                reference,
                True,
            )
        )

        self.assertEqual(
            updated.investigation_count,
            1,
        )

    def test_stale_listener_reference_is_rejected(
        self,
    ):
        baseline = _scan(
            "baseline",
            configuration=_configuration(
                listeners=(
                    _listener(port=5985),
                ),
            ),
            plugins=(),
        )

        current = _scan(
            "current",
            configuration=_configuration(
                listeners=(
                    _listener(port=5986),
                ),
            ),
            plugins=(),
        )

        review = create_comparison_review(
            baseline,
            current,
        )

        stale = ChangeReference(
            category=WINRM_LISTENER_CATEGORY,
            identity=("different-listener",),
        )

        with self.assertRaises(ValueError):
            set_comparison_investigation_flag(
                review,
                baseline,
                current,
                stale,
                True,
            )


if __name__ == "__main__":
    unittest.main()
