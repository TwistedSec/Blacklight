from dataclasses import dataclass
from enum import Enum


class ComparisonStatus(str, Enum):
    UNCHANGED = "Unchanged"
    ADDED = "Added"
    REMOVED = "Removed"
    MODIFIED = "Modified"
    NOT_BASELINED = "NotBaselined"
    UNKNOWN = "Unknown"


@dataclass(frozen=True)
class ComparisonSummary:
    added: int = 0
    removed: int = 0
    modified: int = 0
    unchanged: int = 0

    @property
    def total_changes(self) -> int:
        return self.added + self.removed + self.modified

    @property
    def has_changes(self) -> bool:
        return self.total_changes > 0
