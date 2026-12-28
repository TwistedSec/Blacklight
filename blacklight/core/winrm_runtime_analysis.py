from dataclasses import dataclass
from ipaddress import ip_address

from blacklight.core.correlation import (
    correlate_listener_firewall_rules,
)
from blacklight.core.matching import MatchResult
from blacklight.models.correlation import (
    ListenerFirewallCorrelation,
)
from blacklight.models.network import (
    ListenerSnapshot,
)
from blacklight.models.scan import ScanSnapshot
from blacklight.models.winrm import (
    WinRmListenerSnapshot,
)


@dataclass(frozen=True)
class WinRmObservedListenerAnalysis:
    listener: ListenerSnapshot

    address_match: MatchResult
    service_attribution: MatchResult

    firewall_correlation: (
        ListenerFirewallCorrelation | None
    )


@dataclass(frozen=True)
class WinRmConfiguredListenerRuntimeAnalysis:
    configured_listener: WinRmListenerSnapshot

    endpoint_match_available: bool

    observed_candidates: (
        tuple[
            WinRmObservedListenerAnalysis,
            ...,
        ]
        | None
    )


@dataclass(frozen=True)
class WinRmRuntimeAnalysis:
    service_running: bool | None

    tcp_listener_evidence_available: bool
    firewall_correlation_available: bool

    configured_listeners: tuple[
        WinRmConfiguredListenerRuntimeAnalysis,
        ...,
    ]


def _collector_available(
    scan: ScanSnapshot,
    collector_name: str,
) -> bool:
    return not any(
        error.collector == collector_name
        for error in scan.collection_errors
    )


def _service_running(
    scan: ScanSnapshot,
) -> bool | None:
    configuration = scan.winrm_configuration

    if configuration is None:
        return None

    if not configuration.service_present:
        return False

    if configuration.service_state is None:
        return None

    state = (
        configuration
        .service_state
        .strip()
        .casefold()
    )

    if state == "running":
        return True

    if state == "stopped":
        return False

    return None


def _configured_address_match(
    configured_address: str | None,
    observed_address: str,
) -> MatchResult:
    if (
        configured_address is None
        or not configured_address.strip()
    ):
        return MatchResult.UNKNOWN

    configured = configured_address.strip()

    if configured.casefold() in {
        "*",
        "any",
    }:
        return MatchResult.MATCH

    if configured.casefold().startswith(
        "ip:"
    ):
        configured = configured[3:].strip()

    if (
        configured.casefold()
        == observed_address.casefold()
    ):
        return MatchResult.MATCH

    try:
        configured_ip = ip_address(
            configured
        )
    except ValueError:
        return MatchResult.UNKNOWN

    if (
        observed_address == "0.0.0.0"
        and configured_ip.version == 4
    ):
        return MatchResult.MATCH

    if (
        observed_address == "::"
        and configured_ip.version == 6
    ):
        return MatchResult.MATCH

    return MatchResult.NO_MATCH


def _service_attribution(
    listener: ListenerSnapshot,
) -> MatchResult:
    if not listener.services:
        return MatchResult.UNKNOWN

    if any(
        service.casefold() == "winrm"
        for service in listener.services
    ):
        return MatchResult.MATCH

    return MatchResult.NO_MATCH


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


def _firewall_correlation_available(
    scan: ScanSnapshot,
) -> bool:
    required_collectors = {
        "firewall_rules",
        "system_addresses",
        "package_install_locations",
    }

    failed_collectors = {
        error.collector
        for error in scan.collection_errors
    }

    return not bool(
        required_collectors
        & failed_collectors
    )


def analyze_winrm_runtime(
    scan: ScanSnapshot,
) -> WinRmRuntimeAnalysis | None:
    configuration = scan.winrm_configuration

    if configuration is None:
        return None

    tcp_available = _collector_available(
        scan,
        "tcp_listeners",
    )

    firewall_available = (
        _firewall_correlation_available(
            scan
        )
    )

    configured_analyses = []

    for configured_listener in (
        configuration.listeners
    ):
        if (
            not tcp_available
            or configured_listener.port
            is None
        ):
            configured_analyses.append(
                WinRmConfiguredListenerRuntimeAnalysis(
                    configured_listener=(
                        configured_listener
                    ),
                    endpoint_match_available=False,
                    observed_candidates=None,
                )
            )
            continue

        candidates = []

        for listener in scan.tcp_listeners:
            if (
                listener.local_port
                != configured_listener.port
            ):
                continue

            address_match = (
                _configured_address_match(
                    configured_listener.address,
                    listener.local_address,
                )
            )

            if (
                address_match
                == MatchResult.NO_MATCH
            ):
                continue

            firewall_correlation = None

            if firewall_available:
                firewall_correlation = (
                    correlate_listener_firewall_rules(
                        listener,
                        scan.firewall_rules,
                        system_addresses=list(
                            scan.system_addresses
                        ),
                        package_install_locations=(
                            _package_locations(scan)
                        ),
                    )
                )

            candidates.append(
                WinRmObservedListenerAnalysis(
                    listener=listener,
                    address_match=address_match,
                    service_attribution=(
                        _service_attribution(
                            listener
                        )
                    ),
                    firewall_correlation=(
                        firewall_correlation
                    ),
                )
            )

        configured_analyses.append(
            WinRmConfiguredListenerRuntimeAnalysis(
                configured_listener=(
                    configured_listener
                ),
                endpoint_match_available=True,
                observed_candidates=tuple(
                    candidates
                ),
            )
        )

    return WinRmRuntimeAnalysis(
        service_running=_service_running(
            scan
        ),
        tcp_listener_evidence_available=(
            tcp_available
        ),
        firewall_correlation_available=(
            firewall_available
        ),
        configured_listeners=tuple(
            configured_analyses
        ),
    )
