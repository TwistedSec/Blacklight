import unittest

from blacklight.core.rdp_change_analysis import (
    RdpChangeCategory,
)
from blacklight.core.rdp_scan_analysis import (
    analyze_rdp_scan_change,
    get_rdp_scan_changes,
)
from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.rdp import (
    RdpConfigurationSnapshot,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)


def _metadata(
    *,
    machine_id="machine-test-001",
    scan_id="scan-test",
):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id=machine_id,
        hostname="BLACKLIGHT-TEST",
        started_at="2026-10-01T20:00:00-04:00",
        completed_at="2026-10-01T20:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"BLACKLIGHT-TEST\Alex",
    )


def _configuration(
    *,
    f_deny=1,
    service_state="Stopped",
):
    return RdpConfigurationSnapshot(
        terminal_server_key_present=True,
        rdp_tcp_key_present=True,
        f_deny_ts_connections=f_deny,
        user_authentication=1,
        port_number=3389,
        termservice_present=True,
        termservice_state=service_state,
        termservice_start_mode="Manual",
    )


class RdpScanAnalysisTests(unittest.TestCase):
    def test_same_machine_required(self):
        baseline = ScanSnapshot(
            metadata=_metadata(
                machine_id="machine-a",
                scan_id="baseline",
            ),
            rdp_configuration=_configuration(),
        )

        current = ScanSnapshot(
            metadata=_metadata(
                machine_id="machine-b",
                scan_id="current",
            ),
            rdp_configuration=_configuration(),
        )

        with self.assertRaisesRegex(
            ValueError,
            "same machine",
        ):
            analyze_rdp_scan_change(
                baseline,
                current,
            )

    def test_both_available_are_compared(self):
        baseline = ScanSnapshot(
            metadata=_metadata(
                scan_id="baseline"
            ),
            rdp_configuration=_configuration(
                f_deny=1
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata(
                scan_id="current"
            ),
            rdp_configuration=_configuration(
                f_deny=0
            ),
        )

        analysis = analyze_rdp_scan_change(
            baseline,
            current,
        )

        self.assertIsNotNone(
            analysis.configuration
        )
        self.assertEqual(
            analysis.configuration.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            analysis.configuration.changed_fields,
            ("f_deny_ts_connections",),
        )

    def test_missing_baseline_evidence_is_unknown(
        self,
    ):
        baseline = ScanSnapshot(
            metadata=_metadata(
                scan_id="baseline"
            ),
            rdp_configuration=None,
        )

        current = ScanSnapshot(
            metadata=_metadata(
                scan_id="current"
            ),
            rdp_configuration=_configuration(),
        )

        analysis = analyze_rdp_scan_change(
            baseline,
            current,
        )

        self.assertIsNone(
            analysis.configuration
        )

    def test_missing_current_evidence_is_unknown(
        self,
    ):
        baseline = ScanSnapshot(
            metadata=_metadata(
                scan_id="baseline"
            ),
            rdp_configuration=_configuration(),
        )

        current = ScanSnapshot(
            metadata=_metadata(
                scan_id="current"
            ),
            rdp_configuration=None,
        )

        analysis = analyze_rdp_scan_change(
            baseline,
            current,
        )

        self.assertIsNone(
            analysis.configuration
        )

    def test_unchanged_configuration_filtered_out(
        self,
    ):
        configuration = _configuration()

        analysis = analyze_rdp_scan_change(
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="baseline"
                ),
                rdp_configuration=configuration,
            ),
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="current"
                ),
                rdp_configuration=configuration,
            ),
        )

        changes = get_rdp_scan_changes(
            analysis
        )

        self.assertIsNone(
            changes.configuration
        )

    def test_modified_configuration_preserved(
        self,
    ):
        analysis = analyze_rdp_scan_change(
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="baseline"
                ),
                rdp_configuration=_configuration(
                    service_state="Stopped"
                ),
            ),
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="current"
                ),
                rdp_configuration=_configuration(
                    service_state="Running"
                ),
            ),
        )

        changes = get_rdp_scan_changes(
            analysis
        )

        self.assertIsNotNone(
            changes.configuration
        )
        self.assertEqual(
            changes.configuration.changed_fields,
            ("termservice_state",),
        )

    def test_runtime_change_is_classified(
        self,
    ):
        analysis = analyze_rdp_scan_change(
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="baseline"
                ),
                rdp_configuration=_configuration(
                    service_state="Stopped"
                ),
            ),
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="current"
                ),
                rdp_configuration=_configuration(
                    service_state="Running"
                ),
            ),
        )

        self.assertIsNotNone(
            analysis.change_analysis
        )
        self.assertEqual(
            analysis.change_analysis.category,
            RdpChangeCategory.RUNTIME_ONLY,
        )
        self.assertTrue(
            analysis.change_analysis.runtime_changed
        )
        self.assertFalse(
            analysis.change_analysis.configuration_changed
        )

    def test_configuration_change_is_classified(
        self,
    ):
        analysis = analyze_rdp_scan_change(
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="baseline"
                ),
                rdp_configuration=_configuration(
                    f_deny=1
                ),
            ),
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="current"
                ),
                rdp_configuration=_configuration(
                    f_deny=0
                ),
            ),
        )

        self.assertIsNotNone(
            analysis.change_analysis
        )
        self.assertEqual(
            analysis.change_analysis.category,
            RdpChangeCategory.CONFIGURATION,
        )
        self.assertFalse(
            analysis.change_analysis.runtime_changed
        )
        self.assertTrue(
            analysis.change_analysis.configuration_changed
        )

    def test_unavailable_evidence_has_no_classification(
        self,
    ):
        analysis = analyze_rdp_scan_change(
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="baseline"
                ),
                rdp_configuration=None,
            ),
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="current"
                ),
                rdp_configuration=_configuration(),
            ),
        )

        self.assertIsNone(
            analysis.configuration
        )
        self.assertIsNone(
            analysis.change_analysis
        )


if __name__ == "__main__":
    unittest.main()
