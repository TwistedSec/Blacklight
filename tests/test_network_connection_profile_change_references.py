import unittest

from blacklight.core.change_reference import (
    NETWORK_CONNECTION_PROFILE_CATEGORY,
)
from blacklight.core.comparison_workflow import (
    build_comparison_workflow_state,
)
from blacklight.core.review_context import (
    comparison_change_references,
)
from blacklight.models.network import (
    NetworkConnectionProfileSnapshot,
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
        machine_id="machine-network-profile-001",
        hostname="PROFILE-PC",
        started_at="2026-10-05T20:00:00-04:00",
        completed_at="2026-10-05T20:01:00-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11 Pro",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"PROFILE-PC\Tech",
    )


def _profile(category):
    return NetworkConnectionProfileSnapshot(
        interface_alias="Wi-Fi",
        interface_index=5,
        network_category=category,
        network_name="CXNK00C7EEF7 3",
    )


class NetworkConnectionProfileChangeReferenceTests(
    unittest.TestCase
):
    def test_private_to_public_creates_change_reference(
        self,
    ):
        baseline = ScanSnapshot(
            metadata=_metadata("baseline-001"),
            network_connection_profiles=(
                _profile("Private"),
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata("current-001"),
            network_connection_profiles=(
                _profile("Public"),
            ),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertEqual(
            references.network_connection_profiles,
            (
                ChangeReference(
                    category=(
                        NETWORK_CONNECTION_PROFILE_CATEGORY
                    ),
                    identity=(
                        "5",
                        "wi-fi",
                    ),
                ),
            ),
        )

        self.assertEqual(
            references.for_category(
                NETWORK_CONNECTION_PROFILE_CATEGORY
            ),
            references.network_connection_profiles,
        )


    def test_failed_collection_marks_channel_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="network_connection_profiles",
            error_type="CollectorError",
            message="Collection failed.",
        )

        baseline = ScanSnapshot(
            metadata=_metadata("baseline-001"),
            network_connection_profiles=(),
            collection_errors=(error,),
        )

        current = ScanSnapshot(
            metadata=_metadata("current-001"),
            network_connection_profiles=(
                _profile("Public"),
            ),
        )

        references = comparison_change_references(
            baseline,
            current,
        )

        self.assertIsNone(
            references.network_connection_profiles
        )


    def test_private_to_public_counts_as_workflow_change(
        self,
    ):
        baseline = ScanSnapshot(
            metadata=_metadata("baseline-001"),
            network_connection_profiles=(
                _profile("Private"),
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata("current-001"),
            network_connection_profiles=(
                _profile("Public"),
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

        channels = {
            channel.name: channel
            for channel in state.channels
        }

        channel = channels[
            "network_connection_profiles"
        ]

        self.assertTrue(
            channel.available
        )
        self.assertEqual(
            len(channel.changes),
            1,
        )


if __name__ == "__main__":
    unittest.main()
