from dataclasses import dataclass
from enum import Enum

from blacklight.models.comparison import ComparisonStatus
from blacklight.models.service import ServiceComparison


class ServiceChangeCategory(str, Enum):
    UNCHANGED = "Unchanged"
    ADDED = "Added"
    REMOVED = "Removed"
    RUNTIME_ONLY = "RuntimeOnly"
    CONFIGURATION = "Configuration"


_CONFIGURATION_FIELDS = {
    "display_name",
    "start_mode",
    "path_name",
    "start_name",
    "service_type",
    "service_type_value",
}


@dataclass(frozen=True)
class ServiceChangeAnalysis:
    service_name: str
    status: ComparisonStatus
    category: ServiceChangeCategory

    runtime_changed: bool
    configuration_changed: bool


def analyze_service_change(
    comparison: ServiceComparison,
) -> ServiceChangeAnalysis:
    if comparison.status == ComparisonStatus.ADDED:
        return ServiceChangeAnalysis(
            service_name=comparison.service_name,
            status=comparison.status,
            category=ServiceChangeCategory.ADDED,
            runtime_changed=False,
            configuration_changed=True,
        )

    if comparison.status == ComparisonStatus.REMOVED:
        return ServiceChangeAnalysis(
            service_name=comparison.service_name,
            status=comparison.status,
            category=ServiceChangeCategory.REMOVED,
            runtime_changed=False,
            configuration_changed=True,
        )

    if comparison.status == ComparisonStatus.UNCHANGED:
        return ServiceChangeAnalysis(
            service_name=comparison.service_name,
            status=comparison.status,
            category=ServiceChangeCategory.UNCHANGED,
            runtime_changed=False,
            configuration_changed=False,
        )

    if comparison.status != ComparisonStatus.MODIFIED:
        raise ValueError(
            "Unsupported service comparison status: "
            f"{comparison.status.value}"
        )

    changed_fields = set(
        comparison.changed_fields
    )

    runtime_changed = (
        "state" in changed_fields
    )

    configuration_changed = bool(
        changed_fields
        & _CONFIGURATION_FIELDS
    )

    if configuration_changed:
        category = (
            ServiceChangeCategory.CONFIGURATION
        )
    elif runtime_changed:
        category = (
            ServiceChangeCategory.RUNTIME_ONLY
        )
    else:
        raise ValueError(
            "Modified service has no recognized "
            "changed fields."
        )

    return ServiceChangeAnalysis(
        service_name=comparison.service_name,
        status=comparison.status,
        category=category,
        runtime_changed=runtime_changed,
        configuration_changed=configuration_changed,
    )
