from dataclasses import dataclass, field

from blacklight.models.comparison import ComparisonStatus


@dataclass(frozen=True)
class StartupEntrySnapshot:
    scope: str

    folder_path: str
    entry_name: str
    entry_path: str
    extension: str

    user_sid: str | None = None

    shortcut_target: str | None = None
    shortcut_arguments: str | None = None
    shortcut_working_directory: str | None = None



@dataclass(frozen=True)
class StartupEntryComparison:
    status: ComparisonStatus

    scope: str
    entry_path: str
    user_sid: str | None = None

    baseline: StartupEntrySnapshot | None = None
    current: StartupEntrySnapshot | None = None

    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )
