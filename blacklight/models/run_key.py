from dataclasses import dataclass, field

from blacklight.models.comparison import ComparisonStatus


@dataclass(frozen=True)
class RunKeySnapshot:
    scope: str
    key_name: str
    value_name: str
    value_data: str
    value_type: str

    registry_view: str

    user_sid: str | None = None



@dataclass(frozen=True)
class RunKeyComparison:
    status: ComparisonStatus

    scope: str
    key_name: str
    value_name: str
    registry_view: str
    user_sid: str | None = None

    baseline: RunKeySnapshot | None = None
    current: RunKeySnapshot | None = None

    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )
