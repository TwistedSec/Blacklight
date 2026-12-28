from dataclasses import dataclass, fields

from blacklight.core.change_reference import (
    ComparisonChangeReferences,
)
from blacklight.core.expected_change import (
    evaluate_expected_changes,
)
from blacklight.core.review_context import (
    comparison_change_references,
    validate_comparison_review,
)
from blacklight.models.expected_change import (
    ExpectedChange,
    ExpectedChangeSet,
)
from blacklight.models.review import (
    ChangeReference,
    ComparisonReview,
)
from blacklight.models.scan import ScanSnapshot


@dataclass(frozen=True)
class ComparisonWorkflowChange:
    reference: ChangeReference
    expected_change: ExpectedChange | None = None
    needs_investigation: bool = False
    note: str | None = None

    @property
    def expectation_recorded(self) -> bool:
        return self.expected_change is not None


@dataclass(frozen=True)
class ComparisonWorkflowChannel:
    name: str
    available: bool
    changes: tuple[
        ComparisonWorkflowChange,
        ...,
    ] = ()


@dataclass(frozen=True)
class ComparisonWorkflowState:
    channels: tuple[
        ComparisonWorkflowChannel,
        ...,
    ]
    expected_not_observed: tuple[
        ExpectedChange,
        ...,
    ] = ()
    expected_evidence_unavailable: tuple[
        ExpectedChange,
        ...,
    ] = ()
    review_completed: bool = False
    reviewed_by: str | None = None
    reviewed_at: str | None = None

    @property
    def changes(self) -> tuple[
        ComparisonWorkflowChange,
        ...,
    ]:
        return tuple(
            change
            for channel in self.channels
            for change in channel.changes
        )

    @property
    def change_count(self) -> int:
        return len(self.changes)

    @property
    def investigation_count(self) -> int:
        return sum(
            1
            for change in self.changes
            if change.needs_investigation
        )


def _build_channel(
    name: str,
    references: (
        tuple[ChangeReference, ...]
        | None
    ),
    *,
    expected: ExpectedChangeSet | None,
    review: ComparisonReview | None,
) -> ComparisonWorkflowChannel:
    if references is None:
        return ComparisonWorkflowChannel(
            name=name,
            available=False,
        )

    changes = []

    for reference in references:
        expected_change = (
            expected.change_for(reference)
            if expected is not None
            else None
        )

        annotation = (
            review.annotation_for(reference)
            if review is not None
            else None
        )

        changes.append(
            ComparisonWorkflowChange(
                reference=reference,
                expected_change=expected_change,
                needs_investigation=(
                    annotation.needs_investigation
                    if annotation is not None
                    else False
                ),
                note=(
                    annotation.note
                    if annotation is not None
                    else None
                ),
            )
        )

    return ComparisonWorkflowChannel(
        name=name,
        available=True,
        changes=tuple(changes),
    )


def build_comparison_workflow_state(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
    *,
    expected: ExpectedChangeSet | None = None,
    review: ComparisonReview | None = None,
) -> ComparisonWorkflowState:
    # A comparison requires two distinct observations.
    # Matching scan identities represent the same evidence artifact
    # and can only produce a meaningless self-comparison.
    if (
        baseline.metadata.scan_id
        == current.metadata.scan_id
    ):
        raise ValueError(
            "A comparison requires two distinct scan observations."
        )

    references = comparison_change_references(
        baseline,
        current,
    )

    expected_not_observed = ()
    expected_evidence_unavailable = ()

    if expected is not None:
        evaluation = evaluate_expected_changes(
            expected,
            baseline,
            current,
        )

        expected_not_observed = (
            evaluation.not_observed
        )
        expected_evidence_unavailable = (
            evaluation.evidence_unavailable
        )

    if review is not None:
        validate_comparison_review(
            review,
            baseline,
            current,
        )

    channels = tuple(
        _build_channel(
            field_info.name,
            getattr(
                references,
                field_info.name,
            ),
            expected=expected,
            review=review,
        )
        for field_info in fields(
            ComparisonChangeReferences
        )
    )

    return ComparisonWorkflowState(
        channels=channels,
        expected_not_observed=(
            expected_not_observed
        ),
        expected_evidence_unavailable=(
            expected_evidence_unavailable
        ),
        review_completed=(
            review.review_completed
            if review is not None
            else False
        ),
        reviewed_by=(
            review.reviewed_by
            if review is not None
            else None
        ),
        reviewed_at=(
            review.reviewed_at
            if review is not None
            else None
        ),
    )
