from dataclasses import dataclass

from blacklight.core.service_change_analysis import (
    ServiceChangeAnalysis,
    ServiceChangeCategory,
    analyze_service_change,
)
from blacklight.core.service_compare import (
    compare_service_sets,
)
from blacklight.models.service import ServiceComparison
from blacklight.models.scan import ScanSnapshot


@dataclass(frozen=True)
class ServiceScanChange:
    comparison: ServiceComparison
    analysis: ServiceChangeAnalysis


def analyze_service_scan_change(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> tuple[ServiceScanChange, ...]:
    if (
        baseline.metadata.machine_id
        != current.metadata.machine_id
    ):
        raise ValueError(
            "Service scan comparison requires "
            "scans from the same machine."
        )

    comparisons = compare_service_sets(
        baseline.services,
        current.services,
    )

    return tuple(
        ServiceScanChange(
            comparison=comparison,
            analysis=analyze_service_change(
                comparison
            ),
        )
        for comparison in comparisons
    )


def get_service_runtime_changes(
    changes: tuple[
        ServiceScanChange,
        ...
    ],
) -> tuple[ServiceScanChange, ...]:
    return tuple(
        change
        for change in changes
        if (
            change.analysis.category
            == ServiceChangeCategory.RUNTIME_ONLY
        )
    )


def get_service_configuration_changes(
    changes: tuple[
        ServiceScanChange,
        ...
    ],
) -> tuple[ServiceScanChange, ...]:
    return tuple(
        change
        for change in changes
        if change.analysis.category in {
            ServiceChangeCategory.ADDED,
            ServiceChangeCategory.REMOVED,
            ServiceChangeCategory.CONFIGURATION,
        }
    )


def get_service_meaningful_changes(
    changes: tuple[
        ServiceScanChange,
        ...
    ],
) -> tuple[ServiceScanChange, ...]:
    return tuple(
        change
        for change in changes
        if (
            change.analysis.category
            != ServiceChangeCategory.UNCHANGED
        )
    )
