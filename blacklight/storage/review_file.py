import json
from pathlib import Path

from blacklight.models.review import (
    REVIEW_FORMAT_VERSION,
    ChangeReference,
    ComparisonReview,
    ReviewAnnotation,
)


class ReviewFileError(Exception):
    """Raised when a saved Blacklight review file is invalid."""


def _required_string(
    value,
    field_name: str,
) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise ReviewFileError(
            f"Review {field_name} must be "
            "a non-empty string."
        )

    return value


def _optional_string(
    value,
    field_name: str,
) -> str | None:
    if value is None:
        return None

    return _required_string(
        value,
        field_name,
    )


def _required_bool(
    value,
    field_name: str,
) -> bool:
    if type(value) is not bool:
        raise ReviewFileError(
            f"Review {field_name} must be boolean."
        )

    return value


def review_to_dict(
    review: ComparisonReview,
) -> dict:
    return {
        "review_format_version": (
            REVIEW_FORMAT_VERSION
        ),
        "machine_id": review.machine_id,
        "baseline_scan_id": (
            review.baseline_scan_id
        ),
        "current_scan_id": (
            review.current_scan_id
        ),
        "review_completed": (
            review.review_completed
        ),
        "reviewed_by": review.reviewed_by,
        "reviewed_at": review.reviewed_at,
        "annotations": [
            {
                "change_reference": {
                    "category": (
                        annotation
                        .change_reference
                        .category
                    ),
                    "identity": list(
                        annotation
                        .change_reference
                        .identity
                    ),
                },
                "needs_investigation": (
                    annotation
                    .needs_investigation
                ),
                "note": annotation.note,
            }
            for annotation
            in review.annotations
        ],
    }


def _parse_change_reference(
    value,
) -> ChangeReference:
    if not isinstance(value, dict):
        raise ReviewFileError(
            "Review change reference is malformed."
        )

    category = _required_string(
        value.get("category"),
        "change category",
    )

    raw_identity = value.get("identity")

    if not isinstance(raw_identity, list):
        raise ReviewFileError(
            "Review change identity must be "
            "a JSON array."
        )

    if not raw_identity:
        raise ReviewFileError(
            "Review change identity cannot be empty."
        )

    identity = tuple(
        _required_string(
            item,
            "change identity value",
        )
        for item in raw_identity
    )

    try:
        return ChangeReference(
            category=category,
            identity=identity,
        )
    except ValueError as exc:
        raise ReviewFileError(
            str(exc)
        ) from exc


def _parse_annotations(
    value,
) -> tuple[
    ReviewAnnotation,
    ...,
]:
    if not isinstance(value, list):
        raise ReviewFileError(
            "Review annotations must be "
            "a JSON array."
        )

    annotations = []

    for record in value:
        if not isinstance(record, dict):
            raise ReviewFileError(
                "Review annotation is malformed."
            )

        reference = _parse_change_reference(
            record.get(
                "change_reference"
            )
        )

        needs_investigation = (
            _required_bool(
                record.get(
                    "needs_investigation"
                ),
                "needs_investigation",
            )
        )

        note = _optional_string(
            record.get("note"),
            "note",
        )

        try:
            annotation = ReviewAnnotation(
                change_reference=reference,
                needs_investigation=(
                    needs_investigation
                ),
                note=note,
            )
        except ValueError as exc:
            raise ReviewFileError(
                str(exc)
            ) from exc

        annotations.append(annotation)

    return tuple(annotations)


def review_from_dict(
    data,
) -> ComparisonReview:
    if not isinstance(data, dict):
        raise ReviewFileError(
            "Review file root must be "
            "a JSON object."
        )

    version = data.get(
        "review_format_version"
    )

    if type(version) is not int:
        raise ReviewFileError(
            "Review file is missing a valid "
            "format version."
        )

    if version != REVIEW_FORMAT_VERSION:
        raise ReviewFileError(
            "Unsupported review format version: "
            f"{version}"
        )

    machine_id = _required_string(
        data.get("machine_id"),
        "machine_id",
    )

    baseline_scan_id = _required_string(
        data.get("baseline_scan_id"),
        "baseline_scan_id",
    )

    current_scan_id = _required_string(
        data.get("current_scan_id"),
        "current_scan_id",
    )

    review_completed = _required_bool(
        data.get("review_completed"),
        "review_completed",
    )

    reviewed_by = _optional_string(
        data.get("reviewed_by"),
        "reviewed_by",
    )

    reviewed_at = _optional_string(
        data.get("reviewed_at"),
        "reviewed_at",
    )

    annotations = _parse_annotations(
        data.get(
            "annotations",
            [],
        )
    )

    try:
        return ComparisonReview(
            machine_id=machine_id,
            baseline_scan_id=(
                baseline_scan_id
            ),
            current_scan_id=(
                current_scan_id
            ),
            review_completed=(
                review_completed
            ),
            reviewed_by=reviewed_by,
            reviewed_at=reviewed_at,
            annotations=annotations,
        )
    except ValueError as exc:
        raise ReviewFileError(
            str(exc)
        ) from exc


def save_review(
    review: ComparisonReview,
    path: str | Path,
) -> None:
    file_path = Path(path)

    with file_path.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            review_to_dict(review),
            file,
            indent=2,
        )


def load_review(
    path: str | Path,
) -> ComparisonReview:
    file_path = Path(path)

    try:
        with file_path.open(
            "r",
            encoding="utf-8",
        ) as file:
            data = json.load(file)
    except json.JSONDecodeError as exc:
        raise ReviewFileError(
            "Review file contains invalid JSON."
        ) from exc

    return review_from_dict(data)
