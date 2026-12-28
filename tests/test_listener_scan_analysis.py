import unittest

from blacklight.core.listener_scan_analysis import (
    analyze_listener_scan_change,
    get_listener_endpoint_churn_groups,
    get_listener_meaningful_changes,
)
from blacklight.models.network import (
    ListenerExposure,
    ListenerSnapshot,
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
        started_at="2026-10-01T16:00:00-04:00",
        completed_at="2026-10-01T16:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"BLACKLIGHT-TEST\Alex",
    )


def _listener(
    port,
    *,
    address="127.0.0.1",
    exposure=ListenerExposure.LOOPBACK_ONLY,
    process_name="steam",
    process_path=r"C:\Program Files (x86)\Steam\steam.exe",
    sid="S-1-5-21-TEST-1001",
    services=(),
):
    return ListenerSnapshot(
        local_address=address,
        local_port=port,
        exposure=exposure,
        process_name=process_name,
        process_path=process_path,
        process_user_sid=sid,
        services=services,
    )


class ListenerScanAnalysisTests(
    unittest.TestCase
):
    def test_same_machine_required(self):
        baseline = ScanSnapshot(
            metadata=_metadata(
                machine_id="machine-a",
                scan_id="baseline",
            )
        )

        current = ScanSnapshot(
            metadata=_metadata(
                machine_id="machine-b",
                scan_id="current",
            )
        )

        with self.assertRaisesRegex(
            ValueError,
            "same machine",
        ):
            analyze_listener_scan_change(
                baseline,
                current,
            )

    def test_unchanged_listener_preserved(self):
        listener = _listener(8080)

        analysis = analyze_listener_scan_change(
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="baseline"
                ),
                tcp_listeners=(listener,),
            ),
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="current"
                ),
                tcp_listeners=(listener,),
            ),
        )

        self.assertEqual(len(analysis), 1)
        self.assertEqual(
            get_listener_meaningful_changes(
                analysis
            ),
            (),
        )

    def test_added_and_removed_are_meaningful(self):
        baseline = _listener(1000)
        current = _listener(2000)

        analysis = analyze_listener_scan_change(
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="baseline"
                ),
                tcp_listeners=(baseline,),
            ),
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="current"
                ),
                tcp_listeners=(current,),
            ),
        )

        self.assertEqual(
            len(
                get_listener_meaningful_changes(
                    analysis
                )
            ),
            2,
        )

    def test_single_endpoint_move_forms_churn_group(
        self,
    ):
        baseline = _listener(
            49674,
            address="0.0.0.0",
            exposure=(
                ListenerExposure.ALL_INTERFACES
            ),
            process_name="services",
            process_path=None,
            sid="S-1-5-18",
        )

        current = _listener(
            49675,
            address="0.0.0.0",
            exposure=(
                ListenerExposure.ALL_INTERFACES
            ),
            process_name="services",
            process_path=None,
            sid="S-1-5-18",
        )

        analysis = analyze_listener_scan_change(
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="baseline"
                ),
                tcp_listeners=(baseline,),
            ),
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="current"
                ),
                tcp_listeners=(current,),
            ),
        )

        groups = (
            get_listener_endpoint_churn_groups(
                analysis
            )
        )

        self.assertEqual(len(groups), 1)
        self.assertEqual(
            groups[0].removed[0].local_port,
            49674,
        )
        self.assertEqual(
            groups[0].added[0].local_port,
            49675,
        )

    def test_multiple_ports_are_grouped_not_paired(
        self,
    ):
        baseline = (
            _listener(31727),
            _listener(31728),
        )

        current = (
            _listener(43946),
            _listener(43948),
        )

        analysis = analyze_listener_scan_change(
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="baseline"
                ),
                tcp_listeners=baseline,
            ),
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="current"
                ),
                tcp_listeners=current,
            ),
        )

        groups = (
            get_listener_endpoint_churn_groups(
                analysis
            )
        )

        self.assertEqual(len(groups), 1)

        self.assertEqual(
            tuple(
                item.local_port
                for item in groups[0].removed
            ),
            (31727, 31728),
        )

        self.assertEqual(
            tuple(
                item.local_port
                for item in groups[0].added
            ),
            (43946, 43948),
        )

    def test_different_owner_not_churn(self):
        baseline = _listener(
            1000,
            process_name="first.exe",
        )

        current = _listener(
            2000,
            process_name="second.exe",
        )

        analysis = analyze_listener_scan_change(
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="baseline"
                ),
                tcp_listeners=(baseline,),
            ),
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="current"
                ),
                tcp_listeners=(current,),
            ),
        )

        self.assertEqual(
            get_listener_endpoint_churn_groups(
                analysis
            ),
            (),
        )

    def test_different_exposure_not_churn(self):
        baseline = _listener(
            1000,
            exposure=(
                ListenerExposure.LOOPBACK_ONLY
            ),
        )

        current = _listener(
            2000,
            exposure=(
                ListenerExposure.ALL_INTERFACES
            ),
        )

        analysis = analyze_listener_scan_change(
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="baseline"
                ),
                tcp_listeners=(baseline,),
            ),
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="current"
                ),
                tcp_listeners=(current,),
            ),
        )

        self.assertEqual(
            get_listener_endpoint_churn_groups(
                analysis
            ),
            (),
        )

    def test_unknown_owner_not_churn(self):
        baseline = _listener(
            1000,
            process_name=None,
            process_path=None,
            sid=None,
        )

        current = _listener(
            2000,
            process_name=None,
            process_path=None,
            sid=None,
        )

        analysis = analyze_listener_scan_change(
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="baseline"
                ),
                tcp_listeners=(baseline,),
            ),
            ScanSnapshot(
                metadata=_metadata(
                    scan_id="current"
                ),
                tcp_listeners=(current,),
            ),
        )

        self.assertEqual(
            get_listener_endpoint_churn_groups(
                analysis
            ),
            (),
        )


if __name__ == "__main__":
    unittest.main()
