import unittest

from blacklight.core.change_reference import (
    TCP_LISTENER_CATEGORY,
)
from blacklight.core.comparison_workflow import (
    build_comparison_workflow_state,
)
from blacklight.core.review_context import (
    comparison_change_references,
)
from blacklight.models.network import (
    ListenerExposure,
    ListenerSnapshot,
)
from blacklight.models.review import (
    ChangeReference,
)
from blacklight.models.scan import (
    CollectionErrorSnapshot,
    ScanMetadata,
    ScanSnapshot,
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


def _listener(port):
    return ListenerSnapshot(
        local_address="0.0.0.0",
        local_port=port,
        exposure=ListenerExposure.ALL_INTERFACES,
        process_name="services",
        process_path=None,
        process_user_sid="S-1-5-18",
    )


def _scan(scan_id, listeners):
    return ScanSnapshot(
        metadata=_metadata(scan_id),
        tcp_listeners=listeners,
    )


class TcpListenerChangeReferenceTests(
    unittest.TestCase
):
    def test_endpoint_move_counts_removed_and_added_listener(
        self,
    ):
        baseline = _scan(
            "baseline",
            (_listener(49674),),
        )

        current = _scan(
            "current",
            (_listener(49675),),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertEqual(
            references.tcp_listeners,
            (
                ChangeReference(
                    category=TCP_LISTENER_CATEGORY,
                    identity=(
                        "0.0.0.0",
                        "49674",
                    ),
                ),
                ChangeReference(
                    category=TCP_LISTENER_CATEGORY,
                    identity=(
                        "0.0.0.0",
                        "49675",
                    ),
                ),
            ),
        )

        state = build_comparison_workflow_state(
            baseline,
            current,
        )

        self.assertEqual(
            state.change_count,
            2,
        )


    def test_failed_listener_collection_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="tcp_listeners",
            error_type="CollectorError",
            message="Collection failed.",
        )

        baseline = _scan(
            "baseline",
            (_listener(8080),),
        )

        current = ScanSnapshot(
            metadata=_metadata("current"),
            tcp_listeners=(),
            collection_errors=(error,),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertIsNone(
            references.tcp_listeners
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
            channels["tcp_listeners"].available
        )


if __name__ == "__main__":
    unittest.main()
