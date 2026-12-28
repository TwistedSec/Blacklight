from dataclasses import dataclass, field

from blacklight.models.comparison import ComparisonStatus


@dataclass(frozen=True)
class ServiceSnapshot:
    service_name: str
    display_name: str | None = None

    state: str | None = None
    start_mode: str | None = None

    path_name: str | None = None
    start_name: str | None = None
    service_type: str | None = None
    service_type_value: int | None = None

    process_id: int | None = None



@dataclass(frozen=True)
class ServiceComparison:
    status: ComparisonStatus
    service_name: str

    baseline: ServiceSnapshot | None = None
    current: ServiceSnapshot | None = None

    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )
