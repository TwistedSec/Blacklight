from dataclasses import dataclass

from blacklight.core.rdp_change_analysis import (
    RdpChangeAnalysis,
    analyze_rdp_change,
)
from blacklight.core.rdp_compare import (
    compare_rdp_configuration,
    get_rdp_configuration_change,
)
from blacklight.models.rdp import (
    RdpConfigurationComparison,
)
from blacklight.models.scan import ScanSnapshot


@dataclass(frozen=True)
class RdpScanAnalysis:
    configuration: (
        RdpConfigurationComparison | None
    )
    change_analysis: (
        RdpChangeAnalysis | None
    ) = None


def analyze_rdp_scan_change(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> RdpScanAnalysis:
    if (
        baseline.metadata.machine_id
        != current.metadata.machine_id
    ):
        raise ValueError(
            "RDP scan comparison requires "
            "scans from the same machine."
        )

    configuration = None
    change_analysis = None

    if (
        baseline.rdp_configuration is not None
        and current.rdp_configuration is not None
    ):
        configuration = (
            compare_rdp_configuration(
                baseline.rdp_configuration,
                current.rdp_configuration,
            )
        )

        change_analysis = analyze_rdp_change(
            configuration
        )

    return RdpScanAnalysis(
        configuration=configuration,
        change_analysis=change_analysis,
    )


def get_rdp_scan_changes(
    analysis: RdpScanAnalysis,
) -> RdpScanAnalysis:
    configuration = None

    if analysis.configuration is not None:
        configuration = (
            get_rdp_configuration_change(
                analysis.configuration
            )
        )

    return RdpScanAnalysis(
        configuration=configuration,
        change_analysis=(
            analyze_rdp_change(
                configuration
            )
            if configuration is not None
            else None
        ),
    )
