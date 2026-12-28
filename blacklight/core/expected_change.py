from dataclasses import dataclass

from blacklight.core.review_context import (
    comparison_change_references,
)
from blacklight.models.expected_change import (
    ExpectedChange,
    ExpectedChangeSet,
)
from blacklight.models.review import (
    ChangeReference,
)
from blacklight.models.scan import (
    ScanSnapshot,
)


@dataclass(frozen=True)
class ExpectedChangeEvaluation:
    matched: tuple[
        ExpectedChange,
        ...,
    ]
    not_observed: tuple[
        ExpectedChange,
        ...,
    ]
    evidence_unavailable: tuple[
        ExpectedChange,
        ...,
    ]


def create_expected_change_set(
    baseline: ScanSnapshot,
) -> ExpectedChangeSet:
    return ExpectedChangeSet(
        machine_id=(
            baseline.metadata.machine_id
        ),
        baseline_scan_id=(
            baseline.metadata.scan_id
        ),
    )


def _validate_expected_change_set(
    expected: ExpectedChangeSet,
    baseline: ScanSnapshot,
) -> None:
    if (
        expected.machine_id
        != baseline.metadata.machine_id
    ):
        raise ValueError(
            "Expected-change machine ID does "
            "not match the baseline."
        )

    if (
        expected.baseline_scan_id
        != baseline.metadata.scan_id
    ):
        raise ValueError(
            "Expected-change baseline scan ID "
            "does not match the baseline."
        )


def set_expected_change(
    expected: ExpectedChangeSet,
    reference: ChangeReference,
    *,
    reason: str,
    recorded_by: str,
    recorded_at: str,
) -> ExpectedChangeSet:
    new_change = ExpectedChange(
        change_reference=reference,
        reason=reason,
        recorded_by=recorded_by,
        recorded_at=recorded_at,
    )

    existing = expected.change_for(
        reference
    )

    if existing == new_change:
        return expected

    changes = []
    replaced = False

    for change in expected.changes:
        if (
            change.change_reference
            == reference
        ):
            changes.append(
                new_change
            )
            replaced = True
        else:
            changes.append(change)

    if not replaced:
        changes.append(new_change)

    return ExpectedChangeSet(
        machine_id=expected.machine_id,
        baseline_scan_id=(
            expected.baseline_scan_id
        ),
        changes=tuple(changes),
    )


def remove_expected_change(
    expected: ExpectedChangeSet,
    reference: ChangeReference,
) -> ExpectedChangeSet:
    changes = tuple(
        change
        for change in expected.changes
        if (
            change.change_reference
            != reference
        )
    )

    if changes == expected.changes:
        return expected

    return ExpectedChangeSet(
        machine_id=expected.machine_id,
        baseline_scan_id=(
            expected.baseline_scan_id
        ),
        changes=changes,
    )


def evaluate_expected_changes(
    expected: ExpectedChangeSet,
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ExpectedChangeEvaluation:
    _validate_expected_change_set(
        expected,
        baseline,
    )

    if (
        baseline.metadata.machine_id
        != current.metadata.machine_id
    ):
        raise ValueError(
            "Expected-change evaluation "
            "requires scans from the same "
            "machine."
        )

    references = (
        comparison_change_references(
            baseline,
            current,
        )
    )

    matched = []
    not_observed = []
    evidence_unavailable = []

    for change in expected.changes:
        reference = (
            change.change_reference
        )

        channel = references.for_category(
            reference.category
        )

        if channel is None:
            evidence_unavailable.append(
                change
            )
            continue

        if reference in channel:
            matched.append(change)
        else:
            not_observed.append(change)

    return ExpectedChangeEvaluation(
        matched=tuple(matched),
        not_observed=tuple(
            not_observed
        ),
        evidence_unavailable=tuple(
            evidence_unavailable
        ),
    )
