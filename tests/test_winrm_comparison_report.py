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
from blacklight.reporting.comparison_report import (
    build_comparison_report,
)


def _metadata(scan_id):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id=(
            "machine-winrm-report-001"
        ),
        hostname="WINRM-REPORT-PC",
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
            r"WINRM-REPORT-PC\Tech"
        ),
    )


def _listener(
    *,
    name="*+HTTP",
    address="*",
    transport="HTTP",
    port=5985,
):
    return WinRmListenerSnapshot(
        registry_name=name,
        address=address,
        transport=transport,
        port=port,
        uri_prefix="wsman",
        certificate_thumbprint=None,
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
        local_groups=(),
        winrm_configuration=configuration,
        powershell_remoting_plugins=plugins,
    )


def _document(
    *,
    baseline_configuration=None,
    current_configuration=None,
    baseline_plugins=None,
    current_plugins=None,
):
    return build_comparison_report(
        _scan(
            "baseline-001",
            configuration=(
                baseline_configuration
            ),
            plugins=baseline_plugins,
        ),
        _scan(
            "current-001",
            configuration=(
                current_configuration
            ),
            plugins=current_plugins,
        ),
    )


def _section(document):
    return next(
        section
        for section in document.sections
        if section.title
        == (
            "Remote Access - WinRM / "
            "PowerShell Remoting"
        )
    )


def _fields(section):
    return {
        field.label: field.value
        for field in section.fields
    }


class WinRmComparisonReportTests(
    unittest.TestCase
):
    def test_winrm_section_is_present(self):
        section = _section(
            _document()
        )

        self.assertEqual(
            section.title,
            (
                "Remote Access - WinRM / "
                "PowerShell Remoting"
            ),
        )

    def test_all_unavailable_is_explicit(
        self,
    ):
        section = _section(
            _document()
        )

        fields = _fields(section)

        self.assertEqual(
            fields[
                "WinRM configuration evidence"
            ],
            "No",
        )
        self.assertEqual(
            fields[
                "WinRM configuration change"
            ],
            "Unavailable",
        )
        self.assertEqual(
            fields[
                "WinRM listener changes"
            ],
            "Unavailable",
        )
        self.assertEqual(
            fields[
                "PowerShell remoting "
                "plugin changes"
            ],
            "Unavailable",
        )
        self.assertEqual(
            section.tables,
            (),
        )

    def test_unchanged_available_evidence_has_no_tables(
        self,
    ):
        configuration = _configuration()
        plugin = _plugin()

        section = _section(
            _document(
                baseline_configuration=(
                    configuration
                ),
                current_configuration=(
                    configuration
                ),
                baseline_plugins=(plugin,),
                current_plugins=(plugin,),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields[
                "WinRM configuration change"
            ],
            "Unchanged",
        )
        self.assertEqual(
            fields[
                "WinRM listener changes"
            ],
            "0",
        )
        self.assertEqual(
            fields[
                "PowerShell remoting "
                "plugin changes"
            ],
            "0",
        )
        self.assertEqual(
            section.tables,
            (),
        )

    def test_runtime_configuration_change_preserves_values(
        self,
    ):
        section = _section(
            _document(
                baseline_configuration=(
                    _configuration(
                        state="Stopped"
                    )
                ),
                current_configuration=(
                    _configuration(
                        state="Running"
                    )
                ),
                baseline_plugins=(),
                current_plugins=(),
            )
        )

        self.assertEqual(
            _fields(section)[
                "WinRM configuration change"
            ],
            "RuntimeOnly",
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "WinRM service state",
                    "Stopped",
                    "Running",
                ),
            ),
        )

    def test_configuration_change_is_distinct_from_runtime(
        self,
    ):
        section = _section(
            _document(
                baseline_configuration=(
                    _configuration(
                        start_mode="Manual"
                    )
                ),
                current_configuration=(
                    _configuration(
                        start_mode="Automatic"
                    )
                ),
                baseline_plugins=(),
                current_plugins=(),
            )
        )

        self.assertEqual(
            _fields(section)[
                "WinRM configuration change"
            ],
            "Configuration",
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "WinRM service start mode",
                    "Manual",
                    "Automatic",
                ),
            ),
        )

    def test_modified_listener_preserves_before_after(
        self,
    ):
        section = _section(
            _document(
                baseline_configuration=(
                    _configuration(
                        listeners=(
                            _listener(
                                port=5985
                            ),
                        )
                    )
                ),
                current_configuration=(
                    _configuration(
                        listeners=(
                            _listener(
                                port=5986
                            ),
                        )
                    )
                ),
                baseline_plugins=(),
                current_plugins=(),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields[
                "WinRM listener changes"
            ],
            "1",
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "Modified",
                    "*+HTTP",
                    "Port",
                    "5985",
                    "5986",
                ),
            ),
        )

    def test_added_listener_is_not_reported_as_modified(
        self,
    ):
        section = _section(
            _document(
                baseline_configuration=(
                    _configuration(
                        listeners=()
                    )
                ),
                current_configuration=(
                    _configuration(
                        listeners=(
                            _listener(),
                        )
                    )
                ),
                baseline_plugins=(),
                current_plugins=(),
            )
        )

        rows = section.tables[0].rows

        self.assertTrue(
            all(
                row[0] == "Added"
                for row in rows
            )
        )

        self.assertIn(
            (
                "Added",
                "*+HTTP",
                "Port",
                "Not present",
                "5985",
            ),
            rows,
        )

    def test_modified_plugin_preserves_before_after(
        self,
    ):
        section = _section(
            _document(
                baseline_configuration=(
                    _configuration()
                ),
                current_configuration=(
                    _configuration()
                ),
                baseline_plugins=(
                    _plugin(enabled=True),
                ),
                current_plugins=(
                    _plugin(enabled=False),
                ),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields[
                "PowerShell remoting "
                "plugin changes"
            ],
            "1",
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "Modified",
                    "Microsoft.PowerShell",
                    "Enabled",
                    "True",
                    "False",
                ),
            ),
        )

    def test_missing_winrm_does_not_hide_plugin_change(
        self,
    ):
        section = _section(
            _document(
                baseline_configuration=None,
                current_configuration=(
                    _configuration()
                ),
                baseline_plugins=(
                    _plugin(enabled=True),
                ),
                current_plugins=(
                    _plugin(enabled=False),
                ),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields[
                "WinRM configuration evidence"
            ],
            "No",
        )
        self.assertEqual(
            fields[
                "WinRM listener evidence"
            ],
            "No",
        )
        self.assertEqual(
            fields[
                "PowerShell remoting "
                "plugin evidence"
            ],
            "Yes",
        )
        self.assertEqual(
            fields[
                "PowerShell remoting "
                "plugin changes"
            ],
            "1",
        )

        self.assertEqual(
            section.tables[0].rows[0][0],
            "Modified",
        )

    def test_missing_plugin_evidence_does_not_hide_listener_change(
        self,
    ):
        section = _section(
            _document(
                baseline_configuration=(
                    _configuration(
                        listeners=(
                            _listener(
                                port=5985
                            ),
                        )
                    )
                ),
                current_configuration=(
                    _configuration(
                        listeners=(
                            _listener(
                                port=5986
                            ),
                        )
                    )
                ),
                baseline_plugins=None,
                current_plugins=(),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields[
                "WinRM listener changes"
            ],
            "1",
        )
        self.assertEqual(
            fields[
                "PowerShell remoting "
                "plugin evidence"
            ],
            "No",
        )
        self.assertEqual(
            fields[
                "PowerShell remoting "
                "plugin changes"
            ],
            "Unavailable",
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "Modified",
                    "*+HTTP",
                    "Port",
                    "5985",
                    "5986",
                ),
            ),
        )


if __name__ == "__main__":
    unittest.main()
