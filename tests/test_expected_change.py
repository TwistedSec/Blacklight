import unittest

from blacklight.core.change_reference import (
    RDP_CONFIGURATION_CATEGORY,
)
from blacklight.core.expected_change import (
    create_expected_change_set,
    evaluate_expected_changes,
    remove_expected_change,
    set_expected_change,
)
from blacklight.models.expected_change import (
    ExpectedChange,
    ExpectedChangeSet,
)
from blacklight.models.rdp import (
    RdpConfigurationSnapshot,
)
from blacklight.models.review import (
    ChangeReference,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)


def _metadata(
    scan_id,
    *,
    machine_id="machine-expected-001",
):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id=machine_id,
        hostname="EXPECTED-PC",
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
            r"EXPECTED-PC\Tech"
        ),
    )


def _rdp(
    *,
    deny=1,
):
    return RdpConfigurationSnapshot(
        terminal_server_key_present=True,
        rdp_tcp_key_present=True,
        f_deny_ts_connections=deny,
        user_authentication=1,
        port_number=3389,
        termservice_present=True,
        termservice_state="Stopped",
        termservice_start_mode="Manual",
    )


def _scan(
    scan_id,
    *,
    machine_id="machine-expected-001",
    rdp=None,
):
    return ScanSnapshot(
        metadata=_metadata(
            scan_id,
            machine_id=machine_id,
        ),
        local_groups=None,
        rdp_configuration=rdp,
    )


def _rdp_reference():
    return ChangeReference(
        category=RDP_CONFIGURATION_CATEGORY,
        identity=("configuration",),
    )


class ExpectedChangeModelTests(
    unittest.TestCase
):
    def test_expected_change_requires_reason(
        self,
    ):
        with self.assertRaises(
            ValueError
        ):
            ExpectedChange(
                change_reference=(
                    _rdp_reference()
                ),
                reason="",
                recorded_by="Tech",
                recorded_at="time-1",
            )

    def test_duplicate_reference_is_rejected(
        self,
    ):
        change = ExpectedChange(
            change_reference=_rdp_reference(),
            reason="Approved RDP change",
            recorded_by="Tech",
            recorded_at="time-1",
        )

        with self.assertRaises(
            ValueError
        ):
            ExpectedChangeSet(
                machine_id="machine-001",
                baseline_scan_id="scan-001",
                changes=(
                    change,
                    change,
                ),
            )


class ExpectedChangeWorkflowTests(
    unittest.TestCase
):
    def test_create_is_bound_to_baseline(
        self,
    ):
        baseline = _scan(
            "baseline-001"
        )

        expected = (
            create_expected_change_set(
                baseline
            )
        )

        self.assertEqual(
            expected.machine_id,
            baseline.metadata.machine_id,
        )
        self.assertEqual(
            expected.baseline_scan_id,
            baseline.metadata.scan_id,
        )
        self.assertEqual(
            expected.count,
            0,
        )

    def test_set_and_remove_expected_change(
        self,
    ):
        expected = (
            create_expected_change_set(
                _scan("baseline-001")
            )
        )

        reference = _rdp_reference()

        expected = set_expected_change(
            expected,
            reference,
            reason="Approved RDP enablement",
            recorded_by="Tech",
            recorded_at="time-1",
        )

        self.assertEqual(
            expected.count,
            1,
        )
        self.assertEqual(
            expected.change_for(
                reference
            ).reason,
            "Approved RDP enablement",
        )

        expected = remove_expected_change(
            expected,
            reference,
        )

        self.assertEqual(
            expected.count,
            0,
        )

    def test_identical_set_is_no_op(
        self,
    ):
        baseline = _scan(
            "baseline-001"
        )

        reference = _rdp_reference()

        expected = set_expected_change(
            create_expected_change_set(
                baseline
            ),
            reference,
            reason="Approved change",
            recorded_by="Tech",
            recorded_at="time-1",
        )

        same = set_expected_change(
            expected,
            reference,
            reason="Approved change",
            recorded_by="Tech",
            recorded_at="time-1",
        )

        self.assertIs(
            same,
            expected,
        )

    def test_observed_expected_change_matches(
        self,
    ):
        baseline = _scan(
            "baseline-001",
            rdp=_rdp(deny=1),
        )

        current = _scan(
            "current-001",
            rdp=_rdp(deny=0),
        )

        expected = set_expected_change(
            create_expected_change_set(
                baseline
            ),
            _rdp_reference(),
            reason="Approved RDP enablement",
            recorded_by="Tech",
            recorded_at="time-1",
        )

        evaluation = (
            evaluate_expected_changes(
                expected,
                baseline,
                current,
            )
        )

        self.assertEqual(
            len(evaluation.matched),
            1,
        )
        self.assertEqual(
            evaluation.not_observed,
            (),
        )
        self.assertEqual(
            evaluation.evidence_unavailable,
            (),
        )

    def test_expected_but_unobserved_is_not_matched(
        self,
    ):
        baseline = _scan(
            "baseline-001",
            rdp=_rdp(deny=1),
        )

        current = _scan(
            "current-001",
            rdp=_rdp(deny=1),
        )

        expected = set_expected_change(
            create_expected_change_set(
                baseline
            ),
            _rdp_reference(),
            reason="Approved RDP enablement",
            recorded_by="Tech",
            recorded_at="time-1",
        )

        evaluation = (
            evaluate_expected_changes(
                expected,
                baseline,
                current,
            )
        )

        self.assertEqual(
            evaluation.matched,
            (),
        )
        self.assertEqual(
            len(
                evaluation.not_observed
            ),
            1,
        )

    def test_unavailable_evidence_is_not_unobserved(
        self,
    ):
        baseline = _scan(
            "baseline-001",
            rdp=None,
        )

        current = _scan(
            "current-001",
            rdp=None,
        )

        expected = set_expected_change(
            create_expected_change_set(
                baseline
            ),
            _rdp_reference(),
            reason="Approved RDP change",
            recorded_by="Tech",
            recorded_at="time-1",
        )

        evaluation = (
            evaluate_expected_changes(
                expected,
                baseline,
                current,
            )
        )

        self.assertEqual(
            evaluation.matched,
            (),
        )
        self.assertEqual(
            evaluation.not_observed,
            (),
        )
        self.assertEqual(
            len(
                evaluation
                .evidence_unavailable
            ),
            1,
        )

    def test_wrong_baseline_is_rejected(
        self,
    ):
        baseline = _scan(
            "baseline-001"
        )

        expected = (
            create_expected_change_set(
                baseline
            )
        )

        with self.assertRaisesRegex(
            ValueError,
            "baseline scan ID",
        ):
            evaluate_expected_changes(
                expected,
                _scan("baseline-002"),
                _scan("current-001"),
            )

    def test_other_machine_is_rejected(
        self,
    ):
        baseline = _scan(
            "baseline-001"
        )

        expected = (
            create_expected_change_set(
                baseline
            )
        )

        with self.assertRaisesRegex(
            ValueError,
            "same machine",
        ):
            evaluate_expected_changes(
                expected,
                baseline,
                _scan(
                    "current-001",
                    machine_id="machine-other",
                ),
            )


if __name__ == "__main__":
    unittest.main()
