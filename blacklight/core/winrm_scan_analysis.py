from dataclasses import dataclass

from blacklight.core.winrm_change_analysis import (
    WinRmChangeAnalysis,
    analyze_powershell_remoting_plugin_change,
    analyze_winrm_configuration_change,
    analyze_winrm_listener_change,
)
from blacklight.core.winrm_compare import (
    compare_powershell_remoting_plugin_sets,
    compare_winrm_configuration,
    compare_winrm_listener_sets,
    get_powershell_remoting_plugin_changes,
    get_winrm_configuration_change,
    get_winrm_listener_changes,
)
from blacklight.models.scan import ScanSnapshot
from blacklight.models.winrm import (
    PowerShellRemotingPluginComparison,
    WinRmConfigurationComparison,
    WinRmListenerComparison,
)


@dataclass(frozen=True)
class WinRmScanAnalysis:
    configuration: (
        WinRmConfigurationComparison | None
    )
    listeners: (
        tuple[
            WinRmListenerComparison,
            ...,
        ]
        | None
    )
    powershell_remoting_plugins: (
        tuple[
            PowerShellRemotingPluginComparison,
            ...,
        ]
        | None
    )

    configuration_change_analysis: (
        WinRmChangeAnalysis | None
    ) = None
    listener_change_analyses: (
        tuple[
            WinRmChangeAnalysis,
            ...,
        ]
        | None
    ) = None
    powershell_remoting_plugin_change_analyses: (
        tuple[
            WinRmChangeAnalysis,
            ...,
        ]
        | None
    ) = None


def analyze_winrm_scan_change(
    baseline: ScanSnapshot,
    current: ScanSnapshot,
) -> WinRmScanAnalysis:
    if (
        baseline.metadata.machine_id
        != current.metadata.machine_id
    ):
        raise ValueError(
            "WinRM scan comparison requires "
            "matching machine identities."
        )

    configuration = None
    listeners = None
    powershell_remoting_plugins = None

    configuration_change_analysis = None
    listener_change_analyses = None
    powershell_remoting_plugin_change_analyses = None

    if (
        baseline.winrm_configuration
        is not None
        and current.winrm_configuration
        is not None
    ):
        configuration = (
            compare_winrm_configuration(
                baseline.winrm_configuration,
                current.winrm_configuration,
            )
        )

        configuration_change_analysis = (
            analyze_winrm_configuration_change(
                configuration
            )
        )

        listeners = compare_winrm_listener_sets(
            baseline
            .winrm_configuration
            .listeners,
            current
            .winrm_configuration
            .listeners,
        )

        listener_change_analyses = tuple(
            analyze_winrm_listener_change(
                comparison
            )
            for comparison in listeners
        )

    if (
        baseline.powershell_remoting_plugins
        is not None
        and current.powershell_remoting_plugins
        is not None
    ):
        powershell_remoting_plugins = (
            compare_powershell_remoting_plugin_sets(
                baseline
                .powershell_remoting_plugins,
                current
                .powershell_remoting_plugins,
            )
        )

        powershell_remoting_plugin_change_analyses = (
            tuple(
                analyze_powershell_remoting_plugin_change(
                    comparison
                )
                for comparison
                in powershell_remoting_plugins
            )
        )

    return WinRmScanAnalysis(
        configuration=configuration,
        listeners=listeners,
        powershell_remoting_plugins=(
            powershell_remoting_plugins
        ),
        configuration_change_analysis=(
            configuration_change_analysis
        ),
        listener_change_analyses=(
            listener_change_analyses
        ),
        powershell_remoting_plugin_change_analyses=(
            powershell_remoting_plugin_change_analyses
        ),
    )


def get_winrm_scan_changes(
    analysis: WinRmScanAnalysis,
) -> WinRmScanAnalysis:
    configuration = None
    configuration_change_analysis = None

    if analysis.configuration is not None:
        configuration = (
            get_winrm_configuration_change(
                analysis.configuration
            )
        )

        if configuration is not None:
            configuration_change_analysis = (
                analyze_winrm_configuration_change(
                    configuration
                )
            )

    listeners = None
    listener_change_analyses = None

    if analysis.listeners is not None:
        listeners = get_winrm_listener_changes(
            analysis.listeners
        )

        listener_change_analyses = tuple(
            analyze_winrm_listener_change(
                comparison
            )
            for comparison in listeners
        )

    powershell_remoting_plugins = None
    powershell_remoting_plugin_change_analyses = None

    if (
        analysis.powershell_remoting_plugins
        is not None
    ):
        powershell_remoting_plugins = (
            get_powershell_remoting_plugin_changes(
                analysis
                .powershell_remoting_plugins
            )
        )

        powershell_remoting_plugin_change_analyses = (
            tuple(
                analyze_powershell_remoting_plugin_change(
                    comparison
                )
                for comparison
                in powershell_remoting_plugins
            )
        )

    return WinRmScanAnalysis(
        configuration=configuration,
        listeners=listeners,
        powershell_remoting_plugins=(
            powershell_remoting_plugins
        ),
        configuration_change_analysis=(
            configuration_change_analysis
        ),
        listener_change_analyses=(
            listener_change_analyses
        ),
        powershell_remoting_plugin_change_analyses=(
            powershell_remoting_plugin_change_analyses
        ),
    )
