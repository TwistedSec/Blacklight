import unittest

from blacklight.core.openssh_scan_analysis import (
    analyze_openssh_scan_change,
    get_openssh_scan_changes,
)
from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.openssh import (
    OpenSshAuthorizedKeyFingerprintSnapshot,
    OpenSshAuthorizedKeyLocationSnapshot,
    OpenSshCapabilitySnapshot,
    OpenSshServerConfigSnapshot,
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
        started_at="2026-09-30T22:00:00-04:00",
        completed_at="2026-09-30T22:00:10-04:00",
        blacklight_version="0.1.0",
        windows_name="Windows 11",
        windows_version="10.0.26200",
        windows_build="26200",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=r"BLACKLIGHT-TEST\Alex",
    )


def _capability(
    state="NotPresent",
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
    *,
    present=False,
    fingerprints=(),
):
    return OpenSshAuthorizedKeyLocationSnapshot(
        scope="Administrators",
        path=(
            r"C:\ProgramData\ssh"
            r"\administrators_authorized_keys"
        ),
        present=present,
        fingerprints=fingerprints,
    )


class OpenSshScanAnalysisTests(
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
            analyze_openssh_scan_change(
                baseline,
                current,
            )

    def test_unchanged_openssh_evidence(self):
        capability = _capability()
        config = _config()
        location = _location()

        baseline = ScanSnapshot(
            metadata=_metadata(
                scan_id="baseline"
            ),
            openssh_capabilities=(capability,),
            openssh_server_config=config,
            openssh_authorized_key_locations=(
                location,
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata(
                scan_id="current"
            ),
            openssh_capabilities=(capability,),
            openssh_server_config=config,
            openssh_authorized_key_locations=(
                location,
            ),
        )

        analysis = analyze_openssh_scan_change(
            baseline,
            current,
        )

        self.assertEqual(
            analysis.capabilities[0].status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            analysis.server_config.status,
            ComparisonStatus.UNCHANGED,
        )
        self.assertEqual(
            analysis
            .authorized_key_locations[0]
            .status,
            ComparisonStatus.UNCHANGED,
        )

    def test_openssh_changes_are_detected(self):
        baseline = ScanSnapshot(
            metadata=_metadata(
                scan_id="baseline"
            ),
            openssh_capabilities=(
                _capability("NotPresent"),
            ),
            openssh_server_config=_config(
                present=False
            ),
            openssh_authorized_key_locations=(
                _location(present=False),
            ),
        )

        fingerprint = (
            OpenSshAuthorizedKeyFingerprintSnapshot(
                algorithm="ED25519",
                bits=256,
                fingerprint="SHA256:example",
            )
        )

        current = ScanSnapshot(
            metadata=_metadata(
                scan_id="current"
            ),
            openssh_capabilities=(
                _capability("Installed"),
            ),
            openssh_server_config=_config(
                present=True
            ),
            openssh_authorized_key_locations=(
                _location(
                    present=True,
                    fingerprints=(fingerprint,),
                ),
            ),
        )

        analysis = analyze_openssh_scan_change(
            baseline,
            current,
        )

        self.assertEqual(
            analysis.capabilities[0].status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            analysis.server_config.status,
            ComparisonStatus.MODIFIED,
        )
        self.assertEqual(
            analysis
            .authorized_key_locations[0]
            .status,
            ComparisonStatus.MODIFIED,
        )

    def test_absent_config_is_real_evidence(self):
        baseline = ScanSnapshot(
            metadata=_metadata(
                scan_id="baseline"
            ),
            openssh_server_config=_config(
                present=False
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata(
                scan_id="current"
            ),
            openssh_server_config=_config(
                present=False
            ),
        )

        analysis = analyze_openssh_scan_change(
            baseline,
            current,
        )

        self.assertIsNotNone(
            analysis.server_config
        )
        self.assertEqual(
            analysis.server_config.status,
            ComparisonStatus.UNCHANGED,
        )

    def test_unavailable_config_not_treated_as_change(
        self,
    ):
        cases = (
            (
                None,
                _config(present=False),
            ),
            (
                _config(present=False),
                None,
            ),
            (
                None,
                None,
            ),
        )

        for baseline_config, current_config in cases:
            with self.subTest(
                baseline=baseline_config,
                current=current_config,
            ):
                baseline = ScanSnapshot(
                    metadata=_metadata(
                        scan_id="baseline"
                    ),
                    openssh_server_config=(
                        baseline_config
                    ),
                )

                current = ScanSnapshot(
                    metadata=_metadata(
                        scan_id="current"
                    ),
                    openssh_server_config=(
                        current_config
                    ),
                )

                analysis = (
                    analyze_openssh_scan_change(
                        baseline,
                        current,
                    )
                )

                self.assertIsNone(
                    analysis.server_config
                )

    def test_change_view_hides_unchanged(self):
        capability = _capability()
        config = _config()
        location = _location()

        baseline = ScanSnapshot(
            metadata=_metadata(
                scan_id="baseline"
            ),
            openssh_capabilities=(capability,),
            openssh_server_config=config,
            openssh_authorized_key_locations=(
                location,
            ),
        )

        current = ScanSnapshot(
            metadata=_metadata(
                scan_id="current"
            ),
            openssh_capabilities=(capability,),
            openssh_server_config=config,
            openssh_authorized_key_locations=(
                location,
            ),
        )

        analysis = analyze_openssh_scan_change(
            baseline,
            current,
        )

        changes = get_openssh_scan_changes(
            analysis
        )

        self.assertEqual(
            changes.capabilities,
            (),
        )
        self.assertIsNone(
            changes.server_config
        )
        self.assertEqual(
            changes.authorized_key_locations,
            (),
        )


if __name__ == "__main__":
    unittest.main()
