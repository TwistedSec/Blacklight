import unittest

from blacklight.core.service_change_analysis import (
    ServiceChangeCategory,
)
from blacklight.core.service_scan_analysis import (
    analyze_service_scan_change,
    get_service_configuration_changes,
    get_service_meaningful_changes,
    get_service_runtime_changes,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.service import ServiceSnapshot


def _metadata(
    scan_id,
    *,
    machine_id="bl-machine-test",
):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id=machine_id,
        hostname="TEST-PC",
        started_at="2026-09-27T20:00:00-04:00",
        completed_at="2026-09-27T20:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26200",
        windows_build="26200",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"TEST-PC\User",
    )


def _service(
    name="ExampleService",
    *,
    state="Running",
    start_mode="Auto",
    path_name=r"C:\Example\service.exe",
):
    return ServiceSnapshot(
        service_name=name,
        display_name=name,
        state=state,
        start_mode=start_mode,
        path_name=path_name,
        start_name="LocalSystem",
        service_type="Own Process",
        process_id=100,
    )


def _scan(
    scan_id,
    *,
    services=(),
    machine_id="bl-machine-test",
):
    return ScanSnapshot(
        metadata=_metadata(
            scan_id,
            machine_id=machine_id,
        ),
        services=services,
    )


class ServiceScanAnalysisTests(unittest.TestCase):
    def test_stable_service_is_unchanged(self):
        service = _service()

        changes = analyze_service_scan_change(
            _scan(
                "baseline",
                services=(service,),
            ),
            _scan(
                "current",
                services=(service,),
            ),
        )

        self.assertEqual(
            changes[0].analysis.category,
            ServiceChangeCategory.UNCHANGED,
        )

    def test_state_change_is_runtime_only(self):
        changes = analyze_service_scan_change(
            _scan(
                "baseline",
                services=(
                    _service(
                        state="Stopped"
                    ),
                ),
            ),
            _scan(
                "current",
                services=(
                    _service(
                        state="Running"
                    ),
                ),
            ),
        )

        runtime = get_service_runtime_changes(
            changes
        )

        self.assertEqual(len(runtime), 1)
        self.assertEqual(
            runtime[0].comparison.changed_fields,
            ("state",),
        )

    def test_start_mode_change_is_configuration(self):
        changes = analyze_service_scan_change(
            _scan(
                "baseline",
                services=(
                    _service(
                        start_mode="Manual"
                    ),
                ),
            ),
            _scan(
                "current",
                services=(
                    _service(
                        start_mode="Auto"
                    ),
                ),
            ),
        )

        configuration = (
            get_service_configuration_changes(
                changes
            )
        )

        self.assertEqual(
            len(configuration),
            1,
        )
        self.assertEqual(
            configuration[
                0
            ].analysis.category,
            ServiceChangeCategory.CONFIGURATION,
        )

    def test_added_service_is_configuration_change(self):
        service = _service()

        changes = analyze_service_scan_change(
            _scan("baseline"),
            _scan(
                "current",
                services=(service,),
            ),
        )

        configuration = (
            get_service_configuration_changes(
                changes
            )
        )

        self.assertEqual(
            configuration[
                0
            ].analysis.category,
            ServiceChangeCategory.ADDED,
        )

    def test_removed_service_is_configuration_change(self):
        service = _service()

        changes = analyze_service_scan_change(
            _scan(
                "baseline",
                services=(service,),
            ),
            _scan("current"),
        )

        configuration = (
            get_service_configuration_changes(
                changes
            )
        )

        self.assertEqual(
            configuration[
                0
            ].analysis.category,
            ServiceChangeCategory.REMOVED,
        )

    def test_meaningful_filter_hides_unchanged(self):
        stable = _service("Stable")
        added = _service("Added")

        changes = analyze_service_scan_change(
            _scan(
                "baseline",
                services=(stable,),
            ),
            _scan(
                "current",
                services=(
                    stable,
                    added,
                ),
            ),
        )

        meaningful = (
            get_service_meaningful_changes(
                changes
            )
        )

        self.assertEqual(len(meaningful), 1)
        self.assertEqual(
            meaningful[
                0
            ].comparison.service_name,
            "Added",
        )

    def test_different_machine_ids_are_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "same machine",
        ):
            analyze_service_scan_change(
                _scan(
                    "baseline",
                    machine_id="machine-one",
                ),
                _scan(
                    "current",
                    machine_id="machine-two",
                ),
            )


if __name__ == "__main__":
    unittest.main()
