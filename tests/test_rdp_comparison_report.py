import unittest

from blacklight.models.rdp import (
    RdpConfigurationSnapshot,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.reporting.comparison_report import (
    build_comparison_report,
)


def _metadata(scan_id):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id="machine-rdp-report-001",
        hostname="RDP-REPORT-PC",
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
        user_account=r"RDP-REPORT-PC\Tech",
    )


def _configuration(
    *,
    terminal_server_key_present=True,
    rdp_tcp_key_present=True,
    f_deny=1,
    user_authentication=1,
    port_number=3389,
    termservice_present=True,
    service_state="Stopped",
    service_start_mode="Manual",
):
    return RdpConfigurationSnapshot(
        terminal_server_key_present=(
            terminal_server_key_present
        ),
        rdp_tcp_key_present=(
            rdp_tcp_key_present
        ),
        f_deny_ts_connections=f_deny,
        user_authentication=(
            user_authentication
        ),
        port_number=port_number,
        termservice_present=(
            termservice_present
        ),
        termservice_state=service_state,
        termservice_start_mode=(
            service_start_mode
        ),
    )


def _scan(
    scan_id,
    configuration,
):
    return ScanSnapshot(
        metadata=_metadata(scan_id),
        local_groups=(),
        rdp_configuration=configuration,
    )


def _document(
    baseline_configuration,
    current_configuration,
):
    return build_comparison_report(
        _scan(
            "baseline-001",
            baseline_configuration,
        ),
        _scan(
            "current-001",
            current_configuration,
        ),
    )


def _section(document):
    return next(
        section
        for section in document.sections
        if section.title
        == "Remote Access - RDP"
    )


def _fields(section):
    return {
        field.label: field.value
        for field in section.fields
    }


class RdpComparisonReportTests(
    unittest.TestCase
):
    def test_rdp_section_is_present(self):
        configuration = _configuration()

        section = _section(
            _document(
                configuration,
                configuration,
            )
        )

        self.assertEqual(
            section.title,
            "Remote Access - RDP",
        )

    def test_unavailable_baseline_is_explicit(
        self,
    ):
        section = _section(
            _document(
                None,
                _configuration(),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields["Evidence available"],
            "No",
        )
        self.assertEqual(
            fields["Changed"],
            "Unavailable",
        )
        self.assertEqual(
            section.tables,
            (),
        )

    def test_unavailable_current_is_explicit(
        self,
    ):
        section = _section(
            _document(
                _configuration(),
                None,
            )
        )

        self.assertEqual(
            _fields(section)[
                "Evidence available"
            ],
            "No",
        )

        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )

    def test_unchanged_configuration_has_no_table(
        self,
    ):
        configuration = _configuration()

        section = _section(
            _document(
                configuration,
                configuration,
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            fields["Changed"],
            "No",
        )
        self.assertEqual(
            fields["Change category"],
            "Unchanged",
        )
        self.assertEqual(
            section.tables,
            (),
        )

    def test_configuration_change_preserves_before_after(
        self,
    ):
        section = _section(
            _document(
                _configuration(
                    f_deny=1,
                ),
                _configuration(
                    f_deny=0,
                ),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields["Changed"],
            "Yes",
        )
        self.assertEqual(
            fields["Change category"],
            "Configuration",
        )
        self.assertEqual(
            fields["Configuration changed"],
            "Yes",
        )
        self.assertEqual(
            fields["Runtime state changed"],
            "No",
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "fDenyTSConnections",
                    "1",
                    "0",
                ),
            ),
        )

    def test_runtime_only_change_is_distinct(
        self,
    ):
        section = _section(
            _document(
                _configuration(
                    service_state="Stopped",
                ),
                _configuration(
                    service_state="Running",
                ),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields["Change category"],
            "RuntimeOnly",
        )
        self.assertEqual(
            fields["Configuration changed"],
            "No",
        )
        self.assertEqual(
            fields["Runtime state changed"],
            "Yes",
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "TermService state",
                    "Stopped",
                    "Running",
                ),
            ),
        )

    def test_mixed_change_reports_both_contexts(
        self,
    ):
        section = _section(
            _document(
                _configuration(
                    f_deny=1,
                    service_state="Stopped",
                ),
                _configuration(
                    f_deny=0,
                    service_state="Running",
                ),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields["Change category"],
            "Configuration",
        )
        self.assertEqual(
            fields["Configuration changed"],
            "Yes",
        )
        self.assertEqual(
            fields["Runtime state changed"],
            "Yes",
        )

    def test_multiple_fields_preserve_comparison_order(
        self,
    ):
        section = _section(
            _document(
                _configuration(
                    f_deny=1,
                    port_number=3389,
                    service_state="Stopped",
                ),
                _configuration(
                    f_deny=0,
                    port_number=3390,
                    service_state="Running",
                ),
            )
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "fDenyTSConnections",
                    "1",
                    "0",
                ),
                (
                    "RDP port",
                    "3389",
                    "3390",
                ),
                (
                    "TermService state",
                    "Stopped",
                    "Running",
                ),
            ),
        )

    def test_none_value_is_reported_as_unavailable(
        self,
    ):
        section = _section(
            _document(
                _configuration(
                    user_authentication=None,
                ),
                _configuration(
                    user_authentication=1,
                ),
            )
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "UserAuthentication",
                    "Unavailable",
                    "1",
                ),
            ),
        )


if __name__ == "__main__":
    unittest.main()
