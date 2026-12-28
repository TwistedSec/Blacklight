from dataclasses import dataclass
from typing import Optional


@dataclass
class ReportContext:
    """Human-supplied context used for review and reporting.

    ReportContext is descriptive metadata supplied by the operator.
    It is not evidence collected from the scanned Windows system.
    """

    organization: str
    device_label: str
    technician_name: str
    technician_badge: Optional[str]
    technician_badge_not_applicable: bool

    def __post_init__(self) -> None:
        self.organization = self._require_text(
            self.organization,
            "Company / Organization / User",
        )
        self.device_label = self._require_text(
            self.device_label,
            "Device Label / Location",
        )
        self.technician_name = self._require_text(
            self.technician_name,
            "Technician Name",
        )

        if self.technician_badge_not_applicable:
            self.technician_badge = None
        else:
            self.technician_badge = self._require_text(
                self.technician_badge,
                "Badge / Employee Number",
            )

    @staticmethod
    def _require_text(
        value: Optional[str],
        field_name: str,
    ) -> str:
        if value is None:
            raise ValueError(
                f"{field_name} is required."
            )

        normalized = value.strip()

        if not normalized:
            raise ValueError(
                f"{field_name} is required."
            )

        return normalized
