import unittest

from blacklight.core.openssh_scan_analysis import (
    analyze_openssh_scan_change,
    get_openssh_scan_changes,
)
from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.openssh import (
    OpenSshAuthorizedKeyLocationSnapshot,
    OpenSshCapabilitySnapshot,
    OpenSshServerConfigSnapshot,
)
from blacklight.models.scan import (
    CollectionErrorSnapshot,
    ScanMetadata,
    ScanSnapshot,
)


def _metadata(
    scan_id,
    *,
    complete=True,
):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id="machine-openssh-001",
        hostname="OPENSSH-PC",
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
        scan_complete=complete,
        user_account=r"OPENSSH-PC\Tech",
    )


def _error(collector):
    return CollectionErrorSnapshot(
        collector=collector,
        error_type="CollectorError",
        message="Collection failed.",
        affects_completeness=True,
    )


def _capability(
    state="Installed",
):
    return OpenSshCapabilitySnapshot(
        component="Server",
        capability_name=(
            "OpenSSH.Server~~~~0.0.1.0"
        ),
        state=state,
    )


def _config(
    present=False,
):
    return OpenSshServerConfigSnapshot(
        config_path=(
            r"C:\ProgramData\ssh\sshd_config"
        ),
        present=present,
    )


def _location(
    present=False,
):
    return OpenSshAuthorizedKeyLocationSnapshot(
        scope="Administrators",
        path=(
            r"C:\ProgramData\ssh"
            r"\administrators_authorized_keys"
        ),
        present=present,
    )


def _scan(
    scan_id,
    *,
    capabilities=(),
    config=None,
    locations=(),
    errors=(),
):
    return ScanSnapshot(
        metadata=_metadata(
            scan_id,
            complete=not bool(errors),
        ),
        openssh_capabilities=capabilities,
        openssh_server_config=config,
        openssh_authorized_key_locations=(
            locations
        ),
        collection_errors=errors,
    )


class OpenSshAvailabilityTests(
    unittest.TestCase
):
    def test_capability_failure_is_unknown_not_added(
        self,
    ):
        baseline = _scan(
            "baseline",
            errors=(
                _error(
                    "openssh_capabilities"
                ),
            ),
        )

        current = _scan(
            "current",
            capabilities=(_capability(),),
        )

        analysis = (
            analyze_openssh_scan_change(
                baseline,
                current,
            )
        )

        self.assertIsNone(
            analysis.capabilities
        )

    def test_authorized_key_failure_is_unknown_not_removed(
        self,
    ):
        baseline = _scan(
            "baseline",
            locations=(_location(True),),
        )

        current = _scan(
            "current",
            errors=(
                _error(
                    "openssh_authorized_keys"
                ),
            ),
        )

        analysis = (
            analyze_openssh_scan_change(
                baseline,
                current,
            )
        )

        self.assertIsNone(
            analysis.authorized_key_locations
        )

    def test_successful_empty_capability_is_available(
        self,
    ):
        baseline = _scan(
            "baseline",
            capabilities=(),
        )

        current = _scan(
            "current",
            capabilities=(_capability(),),
        )

        analysis = (
            analyze_openssh_scan_change(
                baseline,
                current,
            )
        )

        self.assertEqual(
            len(analysis.capabilities),
            1,
        )
        self.assertEqual(
            analysis.capabilities[0].status,
            ComparisonStatus.ADDED,
        )

    def test_successful_empty_authorized_keys_are_available(
        self,
    ):
        baseline = _scan(
            "baseline",
            locations=(),
        )

        current = _scan(
            "current",
            locations=(_location(True),),
        )

        analysis = (
            analyze_openssh_scan_change(
                baseline,
                current,
            )
        )

        self.assertEqual(
            len(
                analysis
                .authorized_key_locations
            ),
            1,
        )
        self.assertEqual(
            analysis
            .authorized_key_locations[0]
            .status,
            ComparisonStatus.ADDED,
        )

    def test_failed_capability_channel_does_not_hide_config(
        self,
    ):
        baseline = _scan(
            "baseline",
            config=_config(False),
            errors=(
                _error(
                    "openssh_capabilities"
                ),
            ),
        )

        current = _scan(
            "current",
            config=_config(True),
        )

        analysis = (
            analyze_openssh_scan_change(
                baseline,
                current,
            )
        )

        self.assertIsNone(
            analysis.capabilities
        )

        self.assertIsNotNone(
            analysis.server_config
        )

        self.assertEqual(
            analysis.server_config.status,
            ComparisonStatus.MODIFIED,
        )

    def test_change_view_preserves_unavailable_channels(
        self,
    ):
        baseline = _scan(
            "baseline",
            errors=(
                _error(
                    "openssh_capabilities"
                ),
                _error(
                    "openssh_authorized_keys"
                ),
            ),
        )

        current = _scan(
            "current",
            capabilities=(_capability(),),
            locations=(_location(True),),
        )

        analysis = (
            analyze_openssh_scan_change(
                baseline,
                current,
            )
        )

        changes = get_openssh_scan_changes(
            analysis
        )

        self.assertIsNone(
            changes.capabilities
        )
        self.assertIsNone(
            changes.authorized_key_locations
        )


if __name__ == "__main__":
    unittest.main()
