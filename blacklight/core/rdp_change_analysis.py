from dataclasses import dataclass
from enum import Enum

from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.rdp import (
    RdpConfigurationComparison,
)


class RdpChangeCategory(str, Enum):
    UNCHANGED = "Unchanged"
    RUNTIME_ONLY = "RuntimeOnly"
    CONFIGURATION = "Configuration"


_CONFIGURATION_FIELDS = {
    "terminal_server_key_present",
    "rdp_tcp_key_present",
    "f_deny_ts_connections",
    "user_authentication",
    "port_number",
    "termservice_present",
    "termservice_start_mode",
}

_RUNTIME_FIELDS = {
    "termservice_state",
}


@dataclass(frozen=True)
class RdpChangeAnalysis:
    status: ComparisonStatus
    category: RdpChangeCategory

    runtime_changed: bool
    configuration_changed: bool


def analyze_rdp_change(
    comparison: RdpConfigurationComparison,
) -> RdpChangeAnalysis:
    if (
        comparison.status
        == ComparisonStatus.UNCHANGED
    ):
        return RdpChangeAnalysis(
            status=comparison.status,
            category=RdpChangeCategory.UNCHANGED,
            runtime_changed=False,
            configuration_changed=False,
        )

    if (
        comparison.status
        != ComparisonStatus.MODIFIED
    ):
        raise ValueError(
            "Unsupported RDP comparison status: "
            f"{comparison.status.value}"
        )

    changed_fields = set(
        comparison.changed_fields
    )

    runtime_changed = bool(
        changed_fields
        & _RUNTIME_FIELDS
    )

    configuration_changed = bool(
        changed_fields
        & _CONFIGURATION_FIELDS
    )

    recognized_fields = (
        _RUNTIME_FIELDS
        | _CONFIGURATION_FIELDS
    )

    unknown_fields = (
        changed_fields
        - recognized_fields
    )

    if unknown_fields:
        raise ValueError(
            "Modified RDP configuration has "
            "unrecognized changed fields."
        )

    if configuration_changed:
        category = (
            RdpChangeCategory.CONFIGURATION
        )
    elif runtime_changed:
        category = (
            RdpChangeCategory.RUNTIME_ONLY
        )
    else:
        raise ValueError(
            "Modified RDP configuration has no "
            "recognized changed fields."
        )

    return RdpChangeAnalysis(
        status=comparison.status,
        category=category,
        runtime_changed=runtime_changed,
        configuration_changed=configuration_changed,
    )
