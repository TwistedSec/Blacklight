from dataclasses import dataclass, field

from blacklight.models.comparison import ComparisonStatus


@dataclass(frozen=True)
class LocalGroupMemberSnapshot:
    member_name: str
    member_sid: str
    object_class: str

    principal_source: str | None = None


@dataclass(frozen=True)
class LocalGroupSnapshot:
    group_name: str
    group_sid: str

    description: str | None = None

    members_available: bool = True

    members: tuple[
        LocalGroupMemberSnapshot,
        ...,
    ] = field(default_factory=tuple)

    member_error: str | None = None


@dataclass(frozen=True)
class LocalGroupMemberComparison:
    status: ComparisonStatus

    group_sid: str
    group_name: str
    member_sid: str

    baseline: LocalGroupMemberSnapshot | None = None
    current: LocalGroupMemberSnapshot | None = None

    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )


@dataclass(frozen=True)
class LocalGroupComparison:
    status: ComparisonStatus

    group_sid: str
    group_name: str

    baseline: LocalGroupSnapshot | None = None
    current: LocalGroupSnapshot | None = None

    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )

    member_comparisons: (
        tuple[
            LocalGroupMemberComparison,
            ...,
        ]
        | None
    ) = None
