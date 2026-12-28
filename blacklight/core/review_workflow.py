from blacklight.core.review_context import (
    comparison_change_references,
    validate_comparison_review,
)
from blacklight.models.review import (
    ChangeReference,
    ComparisonReview,
    ReviewAnnotation,
)
from blacklight.models.scan import ScanSnapshot


def create_comparison_review(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> ComparisonReview:
    if (
        baseline.metadata.machine_id
        != current.metadata.machine_id
    ):
        raise ValueError(
            "Comparison review requires scans "
            "from the same machine."
        )

    return ComparisonReview(
        machine_id=baseline.metadata.machine_id,
        baseline_scan_id=baseline.metadata.scan_id,
        current_scan_id=current.metadata.scan_id,
    )


def _rebuild_review(
    review: ComparisonReview,
    *,
    annotations: tuple[
        ReviewAnnotation,
        ...,
    ],
) -> ComparisonReview:
    return ComparisonReview(
        machine_id=review.machine_id,
        baseline_scan_id=review.baseline_scan_id,
        current_scan_id=review.current_scan_id,
        review_completed=False,
        reviewed_by=None,
        reviewed_at=None,
        annotations=annotations,
    )


def set_review_annotation(
    review: ComparisonReview,
    reference: ChangeReference,
    *,
    needs_investigation: bool,
    note: str | None = None,
) -> ComparisonReview:
    # An empty annotation carries no review state.
    if (
        not needs_investigation
        and note is None
    ):
        return remove_review_annotation(
            review,
            reference,
        )

    new_annotation = ReviewAnnotation(
        change_reference=reference,
        needs_investigation=(
            needs_investigation
        ),
        note=note,
    )

    existing = review.annotation_for(
        reference
    )

    if existing == new_annotation:
        return review

    annotations = []
    replaced = False

    for annotation in review.annotations:
        if (
            annotation.change_reference
            == reference
        ):
            annotations.append(
                new_annotation
            )
            replaced = True
        else:
            annotations.append(
                annotation
            )

    if not replaced:
        annotations.append(
            new_annotation
        )

    return _rebuild_review(
        review,
        annotations=tuple(annotations),
    )


def remove_review_annotation(
    review: ComparisonReview,
    reference: ChangeReference,
) -> ComparisonReview:
    annotations = tuple(
        annotation
        for annotation in review.annotations
        if (
            annotation.change_reference
            != reference
        )
    )

    if annotations == review.annotations:
        return review

    return _rebuild_review(
        review,
        annotations=annotations,
    )


def set_investigation_flag(
    review: ComparisonReview,
    reference: ChangeReference,
    needs_investigation: bool,
) -> ComparisonReview:
    existing = review.annotation_for(
        reference
    )

    note = (
        existing.note
        if existing is not None
        else None
    )

    return set_review_annotation(
        review,
        reference,
        needs_investigation=(
            needs_investigation
        ),
        note=note,
    )


def set_review_note(
    review: ComparisonReview,
    reference: ChangeReference,
    note: str | None,
) -> ComparisonReview:
    existing = review.annotation_for(
        reference
    )

    needs_investigation = (
        existing.needs_investigation
        if existing is not None
        else False
    )

    return set_review_annotation(
        review,
        reference,
        needs_investigation=(
            needs_investigation
        ),
        note=note,
    )


def complete_comparison_review(
    review: ComparisonReview,
    *,
    reviewed_by: str,
    reviewed_at: str,
) -> ComparisonReview:
    return ComparisonReview(
        machine_id=review.machine_id,
        baseline_scan_id=review.baseline_scan_id,
        current_scan_id=review.current_scan_id,
        review_completed=True,
        reviewed_by=reviewed_by,
        reviewed_at=reviewed_at,
        annotations=review.annotations,
    )


def reopen_comparison_review(
    review: ComparisonReview,
) -> ComparisonReview:
    if not review.review_completed:
        return review

    return ComparisonReview(
        machine_id=review.machine_id,
        baseline_scan_id=review.baseline_scan_id,
        current_scan_id=review.current_scan_id,
        review_completed=False,
        reviewed_by=None,
        reviewed_at=None,
        annotations=review.annotations,
    )



def _require_current_change_reference(
    reference: ChangeReference,
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> None:
    references = comparison_change_references(
        baseline,
        current,
    )

    channel_references = (
        references.for_category(
            reference.category
        )
    )

    if channel_references is None:
        raise ValueError(
            "Comparison change references are "
            "unavailable for this evidence "
            "category."
        )

    if reference not in channel_references:
        raise ValueError(
            "Change reference does not identify "
            "a current comparison change."
        )


def set_comparison_investigation_flag(
    review: ComparisonReview,
    baseline: ScanSnapshot,
    current: ScanSnapshot,
    reference: ChangeReference,
    needs_investigation: bool,
) -> ComparisonReview:
    validate_comparison_review(
        review,
        baseline,
        current,
    )

    _require_current_change_reference(
        reference,
        baseline,
        current,
    )

    return set_investigation_flag(
        review,
        reference,
        needs_investigation,
    )


def set_comparison_review_note(
    review: ComparisonReview,
    baseline: ScanSnapshot,
    current: ScanSnapshot,
    reference: ChangeReference,
    note: str | None,
) -> ComparisonReview:
    validate_comparison_review(
        review,
        baseline,
        current,
    )

    _require_current_change_reference(
        reference,
        baseline,
        current,
    )

    return set_review_note(
        review,
        reference,
        note,
    )


def complete_validated_comparison_review(
    review: ComparisonReview,
    baseline: ScanSnapshot,
    current: ScanSnapshot,
    *,
    reviewed_by: str,
    reviewed_at: str,
) -> ComparisonReview:
    validate_comparison_review(
        review,
        baseline,
        current,
    )

    return complete_comparison_review(
        review,
        reviewed_by=reviewed_by,
        reviewed_at=reviewed_at,
    )
