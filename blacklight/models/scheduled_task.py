from dataclasses import dataclass, field

from blacklight.models.comparison import ComparisonStatus


@dataclass(frozen=True)
class ScheduledTaskActionSnapshot:
    action_type: str

    action_id: str | None = None

    execute: str | None = None
    arguments: str | None = None
    working_directory: str | None = None

    class_id: str | None = None
    data: str | None = None


@dataclass(frozen=True)
class ScheduledTaskRepetitionSnapshot:
    interval: str | None = None
    duration: str | None = None
    stop_at_duration_end: bool | None = None


@dataclass(frozen=True)
class ScheduledTaskValueQuerySnapshot:
    name: str
    value: str


@dataclass(frozen=True)
class ScheduledTaskTriggerSnapshot:
    trigger_type: str

    enabled: bool | None = None
    start_boundary: str | None = None
    end_boundary: str | None = None
    execution_time_limit: str | None = None
    trigger_id: str | None = None

    repetition: (
        ScheduledTaskRepetitionSnapshot | None
    ) = None

    delay: str | None = None
    random_delay: str | None = None
    user_id: str | None = None

    subscription: str | None = None
    value_queries: tuple[
        ScheduledTaskValueQuerySnapshot,
        ...
    ] = field(
        default_factory=tuple
    )

    state_change: str | None = None

    days_interval: int | None = None
    days_of_week: int | None = None
    weeks_interval: int | None = None


@dataclass(frozen=True)
class ScheduledTaskSnapshot:
    task_path: str
    task_name: str

    state: str | None = None
    author: str | None = None

    principal_user: str | None = None
    logon_type: str | None = None
    run_level: str | None = None

    enabled: bool | None = None
    hidden: bool | None = None

    actions: tuple[
        ScheduledTaskActionSnapshot,
        ...
    ] = field(
        default_factory=tuple
    )

    triggers: tuple[
        ScheduledTaskTriggerSnapshot,
        ...
    ] = field(
        default_factory=tuple
    )



@dataclass(frozen=True)
class ScheduledTaskComparison:
    status: ComparisonStatus
    task_path: str
    task_name: str

    baseline: ScheduledTaskSnapshot | None = None
    current: ScheduledTaskSnapshot | None = None

    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )
