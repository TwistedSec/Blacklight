from dataclasses import dataclass

from blacklight.core.correlation import (
    correlate_listener_firewall_rules,
)
from blacklight.core.firewall_inbound_context import (
    InboundPolicyContext,
    derive_inbound_policy_context,
)
from blacklight.core.firewall_inbound_listener_analysis import (
    ListenerInboundPolicyAnalysis,
    analyze_listener_inbound_policy,
)
from blacklight.core.listener_compare import (
    compare_listener_sets,
)
from blacklight.models.comparison import ComparisonStatus
from blacklight.models.network import (
    ListenerComparison,
    ListenerExposure,
    ListenerSnapshot,
)
from blacklight.models.scan import ScanSnapshot


@dataclass(frozen=True)
class ListenerInboundScanChange:
    status: ComparisonStatus
    local_address: str
    local_port: int

    baseline_analysis: (
        ListenerInboundPolicyAnalysis | None
    )
    current_analysis: (
        ListenerInboundPolicyAnalysis | None
    )

    policy_context_changed: bool


def _package_locations(
    scan: ScanSnapshot,
) -> dict[str, list[str]]:
    return {
        package.package_family_name: list(
            package.install_locations
        )
        for package
        in scan.package_install_locations
    }


def _analyze_listener(
    scan: ScanSnapshot,
    listener: ListenerSnapshot,
    contexts: tuple[
        InboundPolicyContext,
        ...
    ],
) -> ListenerInboundPolicyAnalysis:
    correlation = correlate_listener_firewall_rules(
        listener,
        scan.firewall_rules,
        system_addresses=list(
            scan.system_addresses
        ),
        package_install_locations=(
            _package_locations(scan)
        ),
    )

    return analyze_listener_inbound_policy(
        correlation,
        contexts,
    )


def _effective_context_signature(
    listener: ListenerSnapshot,
    contexts: tuple[
        InboundPolicyContext,
        ...
    ],
):
    if (
        listener.exposure
        == ListenerExposure.LOOPBACK_ONLY
    ):
        return ()

    return tuple(
        sorted(
            (
                context
                for context in contexts
                if context.active is not False
            ),
            key=lambda item: (
                item.profile_name.casefold()
            ),
        )
    )


def _analysis_signature(
    analysis: ListenerInboundPolicyAnalysis,
):
    matched = tuple(
        sorted(
            (
                (
                    item.rule.rule_name.casefold(),
                    item.rule,
                    item.profile_applicability,
                    item.relationships,
                )
                for item
                in analysis.matched_rule_analyses
            ),
            key=lambda item: item[0],
        )
    )

    unresolved = tuple(
        sorted(
            analysis.unresolved_rules,
            key=lambda rule: (
                rule.rule_name.casefold()
            ),
        )
    )

    return (
        matched,
        unresolved,
    )


def _side_signature(
    listener: ListenerSnapshot | None,
    analysis: ListenerInboundPolicyAnalysis | None,
    contexts: tuple[
        InboundPolicyContext,
        ...
    ],
):
    if listener is None or analysis is None:
        return None

    return (
        _effective_context_signature(
            listener,
            contexts,
        ),
        _analysis_signature(
            analysis
        ),
    )


def _analyze_listener_comparison(
    comparison: ListenerComparison,
    baseline: ScanSnapshot,
    current: ScanSnapshot,
    baseline_contexts: tuple[
        InboundPolicyContext,
        ...
    ],
    current_contexts: tuple[
        InboundPolicyContext,
        ...
    ],
) -> ListenerInboundScanChange:
    baseline_analysis = None

    if comparison.baseline is not None:
        baseline_analysis = _analyze_listener(
            baseline,
            comparison.baseline,
            baseline_contexts,
        )

    current_analysis = None

    if comparison.current is not None:
        current_analysis = _analyze_listener(
            current,
            comparison.current,
            current_contexts,
        )

    baseline_signature = _side_signature(
        comparison.baseline,
        baseline_analysis,
        baseline_contexts,
    )

    current_signature = _side_signature(
        comparison.current,
        current_analysis,
        current_contexts,
    )

    return ListenerInboundScanChange(
        status=comparison.status,
        local_address=comparison.local_address,
        local_port=comparison.local_port,
        baseline_analysis=baseline_analysis,
        current_analysis=current_analysis,
        policy_context_changed=(
            baseline_signature
            != current_signature
        ),
    )


def analyze_inbound_scan_change(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> tuple[ListenerInboundScanChange, ...]:
    if (
        baseline.metadata.machine_id
        != current.metadata.machine_id
    ):
        raise ValueError(
            "Inbound scan comparison requires "
            "scans from the same machine."
        )

    baseline_contexts = derive_inbound_policy_context(
        baseline.firewall_profiles,
        baseline.network_connection_profiles,
    )

    current_contexts = derive_inbound_policy_context(
        current.firewall_profiles,
        current.network_connection_profiles,
    )

    comparisons = compare_listener_sets(
        baseline.tcp_listeners,
        current.tcp_listeners,
    )

    return tuple(
        _analyze_listener_comparison(
            comparison,
            baseline,
            current,
            baseline_contexts,
            current_contexts,
        )
        for comparison in comparisons
    )


def get_inbound_scan_changes(
    analyses: tuple[
        ListenerInboundScanChange,
        ...
    ],
) -> tuple[ListenerInboundScanChange, ...]:
    return tuple(
        analysis
        for analysis in analyses
        if (
            analysis.status
            != ComparisonStatus.UNCHANGED
            or analysis.policy_context_changed
        )
    )
