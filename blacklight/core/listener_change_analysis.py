from dataclasses import dataclass
from enum import Enum

from blacklight.models.comparison import ComparisonStatus
from blacklight.models.network import ListenerComparison


class ListenerChangeCategory(str, Enum):
    UNCHANGED = "Unchanged"
    ADDED = "Added"
    REMOVED = "Removed"
    EXPOSURE = "Exposure"
    OWNERSHIP = "Ownership"
    CONTEXT = "Context"


_OWNERSHIP_FIELDS = {
    "process_name",
    "process_path",
    "process_user_sid",
    "services",
}

_CONTEXT_FIELDS = {
    "profiles",
    "interfaces",
}


@dataclass(frozen=True)
class ListenerChangeAnalysis:
    local_address: str
    local_port: int
    status: ComparisonStatus
    category: ListenerChangeCategory

    exposure_changed: bool
    ownership_changed: bool
    context_changed: bool


def analyze_listener_change(
    comparison: ListenerComparison,
) -> ListenerChangeAnalysis:
    if comparison.status == ComparisonStatus.ADDED:
        return ListenerChangeAnalysis(
            local_address=comparison.local_address,
            local_port=comparison.local_port,
            status=comparison.status,
            category=ListenerChangeCategory.ADDED,
            exposure_changed=False,
            ownership_changed=False,
            context_changed=False,
        )

    if comparison.status == ComparisonStatus.REMOVED:
        return ListenerChangeAnalysis(
            local_address=comparison.local_address,
            local_port=comparison.local_port,
            status=comparison.status,
            category=ListenerChangeCategory.REMOVED,
            exposure_changed=False,
            ownership_changed=False,
            context_changed=False,
        )

    if comparison.status == ComparisonStatus.UNCHANGED:
        return ListenerChangeAnalysis(
            local_address=comparison.local_address,
            local_port=comparison.local_port,
            status=comparison.status,
            category=ListenerChangeCategory.UNCHANGED,
            exposure_changed=False,
            ownership_changed=False,
            context_changed=False,
        )

    if comparison.status != ComparisonStatus.MODIFIED:
        raise ValueError(
            "Unsupported listener comparison status: "
            f"{comparison.status.value}"
        )

    changed_fields = set(
        comparison.changed_fields
    )

    exposure_changed = (
        "exposure" in changed_fields
    )

    ownership_changed = bool(
        changed_fields
        & _OWNERSHIP_FIELDS
    )

    context_changed = bool(
        changed_fields
        & _CONTEXT_FIELDS
    )

    if exposure_changed:
        category = ListenerChangeCategory.EXPOSURE
    elif ownership_changed:
        category = ListenerChangeCategory.OWNERSHIP
    elif context_changed:
        category = ListenerChangeCategory.CONTEXT
    else:
        raise ValueError(
            "Modified listener has no recognized "
            "changed fields."
        )

    return ListenerChangeAnalysis(
        local_address=comparison.local_address,
        local_port=comparison.local_port,
        status=comparison.status,
        category=category,
        exposure_changed=exposure_changed,
        ownership_changed=ownership_changed,
        context_changed=context_changed,
    )
