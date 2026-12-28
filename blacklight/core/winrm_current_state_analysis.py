from dataclasses import dataclass

from blacklight.core.winrm_firewall_posture import (
    WinRmFirewallPosture,
    analyze_winrm_firewall_posture,
)
from blacklight.core.winrm_runtime_analysis import (
    WinRmRuntimeAnalysis,
    analyze_winrm_runtime,
)
from blacklight.models.scan import ScanSnapshot


@dataclass(frozen=True)
class WinRmCurrentStateAnalysis:
    runtime: WinRmRuntimeAnalysis | None
    firewall: WinRmFirewallPosture


def analyze_winrm_current_state(
    scan: ScanSnapshot,
) -> WinRmCurrentStateAnalysis:
    return WinRmCurrentStateAnalysis(
        runtime=analyze_winrm_runtime(scan),
        firewall=analyze_winrm_firewall_posture(
            scan
        ),
    )
