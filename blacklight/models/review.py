from dataclasses import dataclass, field


REVIEW_FORMAT_VERSION = 1


def _require_text(
    value,
    field_name: str,
) -> None:
    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise ValueError(
            f"{field_name} must be a non-empty string."
        )


def _validate_optional_text(
    value,
    field_name: str,
) -> None:
    if value is None:
        return

    _require_text(
        value,
        field_name,
    )


@dataclass(frozen=True)
class ChangeReference:
    category: str
    identity: tuple[str, ...]

    def __post_init__(self):
        _require_text(
            self.category,
            "Change category",
        )

        if (
            not isinstance(self.identity, tuple)
            or not self.identity
        ):
            raise ValueError(
                "Change identity must contain "
                "at least one value."
            )

        for value in self.identity:
            _require_text(
                value,
                "Change identity value",
            )


@dataclass(frozen=True)
class ReviewAnnotation:
    change_reference: ChangeReference
    needs_investigation: bool = False
    note: str | None = None

    def __post_init__(self):
        if not isinstance(
            self.change_reference,
            ChangeReference,
        ):
            raise ValueError(
                "Review annotation requires a "
                "ChangeReference."
            )

        if type(self.needs_investigation) is not bool:
            raise ValueError(
                "needs_investigation must be boolean."
            )

        _validate_optional_text(
            self.note,
            "Review note",
        )


@dataclass(frozen=True)
class ComparisonReview:
    machine_id: str
    baseline_scan_id: str
    current_scan_id: str

    review_completed: bool = False
    reviewed_by: str | None = None
    reviewed_at: str | None = None

    annotations: tuple[
        ReviewAnnotation,
        ...,
    ] = field(default_factory=tuple)

    def __post_init__(self):
        _require_text(
            self.machine_id,
            "Machine ID",
        )
        _require_text(
            self.baseline_scan_id,
            "Baseline scan ID",
        )
        _require_text(
            self.current_scan_id,
            "Current scan ID",
        )

        if type(self.review_completed) is not bool:
            raise ValueError(
                "review_completed must be boolean."
            )

        _validate_optional_text(
            self.reviewed_by,
            "Reviewed by",
        )
        _validate_optional_text(
            self.reviewed_at,
            "Reviewed at",
        )

        if self.review_completed:
            if self.reviewed_by is None:
                raise ValueError(
                    "Completed review requires "
                    "reviewed_by."
                )

            if self.reviewed_at is None:
                raise ValueError(
                    "Completed review requires "
                    "reviewed_at."
                )
        else:
            if (
                self.reviewed_by is not None
                or self.reviewed_at is not None
            ):
                raise ValueError(
                    "Incomplete review cannot have "
                    "completion attribution."
                )

        if not isinstance(
            self.annotations,
            tuple,
        ):
            raise ValueError(
                "Review annotations must be a tuple."
            )

        references = set()

        for annotation in self.annotations:
            if not isinstance(
                annotation,
                ReviewAnnotation,
            ):
                raise ValueError(
                    "Review annotations contain "
                    "an invalid value."
                )

            reference = (
                annotation.change_reference
            )

            if reference in references:
                raise ValueError(
                    "Review contains duplicate "
                    "change references."
                )

            references.add(reference)

    @property
    def investigation_annotations(
        self,
    ) -> tuple[
        ReviewAnnotation,
        ...,
    ]:
        return tuple(
            annotation
            for annotation in self.annotations
            if annotation.needs_investigation
        )

    @property
    def investigation_count(self) -> int:
        return len(
            self.investigation_annotations
        )

    def annotation_for(
        self,
        reference: ChangeReference,
    ) -> ReviewAnnotation | None:
        for annotation in self.annotations:
            if (
                annotation.change_reference
                == reference
            ):
                return annotation

        return None
