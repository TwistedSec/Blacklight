from dataclasses import dataclass

from blacklight.core.wmi_subscription_compare import (
    compare_wmi_event_binding_sets,
    compare_wmi_event_consumer_sets,
    compare_wmi_event_filter_sets,
    get_wmi_event_binding_changes,
    get_wmi_event_consumer_changes,
    get_wmi_event_filter_changes,
)
from blacklight.models.scan import ScanSnapshot
from blacklight.models.wmi_subscription import (
    WmiEventBindingComparison,
    WmiEventConsumerComparison,
    WmiEventFilterComparison,
)


@dataclass(frozen=True)
class WmiSubscriptionScanAnalysis:
    filters: tuple[
        WmiEventFilterComparison,
        ...
    ]
    consumers: tuple[
        WmiEventConsumerComparison,
        ...
    ]
    bindings: tuple[
        WmiEventBindingComparison,
        ...
    ]


def analyze_wmi_subscription_scan_change(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> WmiSubscriptionScanAnalysis:
    if (
        baseline.metadata.machine_id
        != current.metadata.machine_id
    ):
        raise ValueError(
            "WMI subscription scan comparison requires "
            "scans from the same machine."
        )

    return WmiSubscriptionScanAnalysis(
        filters=compare_wmi_event_filter_sets(
            baseline.wmi_event_filters,
            current.wmi_event_filters,
        ),
        consumers=compare_wmi_event_consumer_sets(
            baseline.wmi_event_consumers,
            current.wmi_event_consumers,
        ),
        bindings=compare_wmi_event_binding_sets(
            baseline.wmi_event_bindings,
            current.wmi_event_bindings,
        ),
    )


def get_wmi_subscription_scan_changes(
    analysis: WmiSubscriptionScanAnalysis,
) -> WmiSubscriptionScanAnalysis:
    return WmiSubscriptionScanAnalysis(
        filters=get_wmi_event_filter_changes(
            analysis.filters
        ),
        consumers=get_wmi_event_consumer_changes(
            analysis.consumers
        ),
        bindings=get_wmi_event_binding_changes(
            analysis.bindings
        ),
    )
