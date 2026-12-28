from dataclasses import dataclass, field

from blacklight.models.review import (
    ChangeReference,
)


EXPECTED_CHANGE_FORMAT_VERSION = 1


def _require_text(
    value,
    field_name,
):
    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise ValueError(
            f"{field_name} must be "
            "a non-empty string."
        )


@dataclass(frozen=True)
class ExpectedChange:
    change_reference: ChangeReference
    reason: str
    recorded_by: str
    recorded_at: str

    def __post_init__(self):
        if not isinstance(
            self.change_reference,
            ChangeReference,
        ):
            raise ValueError(
                "change_reference must be "
                "a ChangeReference."
            )

        _require_text(
            self.reason,
            "reason",
        )
        _require_text(
            self.recorded_by,
            "recorded_by",
        )
        _require_text(
            self.recorded_at,
            "recorded_at",
        )


@dataclass(frozen=True)
class ExpectedChangeSet:
    machine_id: str
    baseline_scan_id: str

    changes: tuple[
        ExpectedChange,
        ...,
    ] = field(default_factory=tuple)

    def __post_init__(self):
        _require_text(
            self.machine_id,
            "machine_id",
        )
        _require_text(
            self.baseline_scan_id,
            "baseline_scan_id",
        )

        if not isinstance(
            self.changes,
            tuple,
        ):
            raise ValueError(
                "changes must be a tuple."
            )

        references = []

        for change in self.changes:
            if not isinstance(
                change,
                ExpectedChange,
            ):
                raise ValueError(
                    "changes must contain "
                    "ExpectedChange values."
                )

            reference = (
                change.change_reference
            )

            if reference in references:
                raise ValueError(
                    "Expected changes contain "
                    "a duplicate change reference."
                )

            references.append(reference)

    @property
    def count(self) -> int:
        return len(self.changes)

    def change_for(
        self,
        reference: ChangeReference,
    ) -> ExpectedChange | None:
        for change in self.changes:
            if (
                change.change_reference
                == reference
            ):
                return change

        return None
