import unittest

from blacklight.core.change_reference import (
    SERVICE_CATEGORY,
)
from blacklight.core.comparison_workflow import (
    build_comparison_workflow_state,
)
from blacklight.core.review_context import (
    comparison_change_references,
)
from blacklight.models.review import (
    ChangeReference,
)
from blacklight.models.scan import (
    CollectionErrorSnapshot,
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.service import (
    ServiceSnapshot,
)


def _metadata(scan_id):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id="bl-machine-test",
        hostname="TEST-PC",
        started_at="2026-10-05T20:00:00-04:00",
        completed_at="2026-10-05T20:01:00-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"TEST-PC\User",
    )


def _service(
    *,
    state="Running",
    start_mode="Auto",
):
    return ServiceSnapshot(
        service_name="ExampleService",
        display_name="Example Service",
        state=state,
        start_mode=start_mode,
        path_name=r"C:\Example\service.exe",
        start_name="LocalSystem",
        service_type="Own Process",
        process_id=100,
    )


def _scan(scan_id, service):
    return ScanSnapshot(
        metadata=_metadata(scan_id),
        services=(service,),
    )


class ServiceChangeReferenceTests(
    unittest.TestCase
):
    def test_configuration_change_creates_reference(
        self,
    ):
        baseline = _scan(
            "baseline",
            _service(start_mode="Manual"),
        )
        current = _scan(
            "current",
            _service(start_mode="Auto"),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertEqual(
            references.services,
            (
                ChangeReference(
                    category=SERVICE_CATEGORY,
                    identity=("exampleservice",),
                ),
            ),
        )

        state = build_comparison_workflow_state(
            baseline,
            current,
        )

        self.assertEqual(
            state.change_count,
            1,
        )


    def test_runtime_only_change_also_counts(
        self,
    ):
        baseline = _scan(
            "baseline",
            _service(state="Stopped"),
        )
        current = _scan(
            "current",
            _service(state="Running"),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertEqual(
            len(references.services),
            1,
        )

        state = build_comparison_workflow_state(
            baseline,
            current,
        )

        self.assertEqual(
            state.change_count,
            1,
        )


    def test_failed_service_collection_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="services",
            error_type="CollectorError",
            message="Collection failed.",
        )

        baseline = ScanSnapshot(
            metadata=_metadata("baseline"),
            services=(
                _service(),
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata("current"),
            services=(),
            collection_errors=(error,),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertIsNone(
            references.services
        )

        state = build_comparison_workflow_state(
            baseline,
            current,
        )

        channels = {
            channel.name: channel
            for channel in state.channels
        }

        self.assertFalse(
            channels["services"].available
        )


if __name__ == "__main__":
    unittest.main()
