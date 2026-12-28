from dataclasses import fields

from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.winrm import (
    PowerShellRemotingPluginComparison,
    PowerShellRemotingPluginSnapshot,
    WinRmConfigurationComparison,
    WinRmConfigurationSnapshot,
    WinRmListenerComparison,
    WinRmListenerSnapshot,
)


_IGNORED_CONFIGURATION_FIELDS = {
    "listeners",
}

_IGNORED_LISTENER_FIELDS = {
    "registry_name",
}

_IGNORED_PLUGIN_FIELDS = {
    "registry_name",
}


def compare_winrm_configuration(
    baseline: WinRmConfigurationSnapshot,
    current: WinRmConfigurationSnapshot,
) -> WinRmConfigurationComparison:
    changed_fields = []

    for field_info in fields(
        WinRmConfigurationSnapshot
    ):
        field_name = field_info.name

        if field_name in (
            _IGNORED_CONFIGURATION_FIELDS
        ):
            continue

        if (
            getattr(baseline, field_name)
            != getattr(current, field_name)
        ):
            changed_fields.append(field_name)

    status = (
        ComparisonStatus.MODIFIED
        if changed_fields
        else ComparisonStatus.UNCHANGED
    )

    return WinRmConfigurationComparison(
        status=status,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def get_winrm_configuration_change(
    comparison: WinRmConfigurationComparison,
) -> WinRmConfigurationComparison | None:
    if (
        comparison.status
        == ComparisonStatus.UNCHANGED
    ):
        return None

    return comparison


def _listener_identity(
    listener: WinRmListenerSnapshot,
) -> str:
    return listener.registry_name.casefold()


def _index_listeners(
    listeners: tuple[
        WinRmListenerSnapshot,
        ...,
    ],
) -> dict[str, WinRmListenerSnapshot]:
    indexed = {}

    for listener in listeners:
        key = _listener_identity(listener)

        if key in indexed:
            raise ValueError(
                "Duplicate WinRM listener identity: "
                f"{listener.registry_name}."
            )

        indexed[key] = listener

    return indexed


def compare_winrm_listener(
    baseline: WinRmListenerSnapshot,
    current: WinRmListenerSnapshot,
) -> WinRmListenerComparison:
    if (
        _listener_identity(baseline)
        != _listener_identity(current)
    ):
        raise ValueError(
            "WinRM listener identities must "
            "match for direct comparison."
        )

    changed_fields = []

    for field_info in fields(
        WinRmListenerSnapshot
    ):
        field_name = field_info.name

        if field_name in _IGNORED_LISTENER_FIELDS:
            continue

        if (
            getattr(baseline, field_name)
            != getattr(current, field_name)
        ):
            changed_fields.append(field_name)

    status = (
        ComparisonStatus.MODIFIED
        if changed_fields
        else ComparisonStatus.UNCHANGED
    )

    return WinRmListenerComparison(
        status=status,
        registry_name=current.registry_name,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def compare_winrm_listener_sets(
    baseline: tuple[
        WinRmListenerSnapshot,
        ...,
    ],
    current: tuple[
        WinRmListenerSnapshot,
        ...,
    ],
) -> tuple[
    WinRmListenerComparison,
    ...,
]:
    baseline_by_name = _index_listeners(
        baseline
    )
    current_by_name = _index_listeners(
        current
    )

    results = []

    all_names = sorted(
        set(baseline_by_name)
        | set(current_by_name)
    )

    for name_key in all_names:
        baseline_item = baseline_by_name.get(
            name_key
        )
        current_item = current_by_name.get(
            name_key
        )

        if (
            baseline_item is None
            and current_item is not None
        ):
            results.append(
                WinRmListenerComparison(
                    status=ComparisonStatus.ADDED,
                    registry_name=(
                        current_item.registry_name
                    ),
                    baseline=None,
                    current=current_item,
                )
            )
            continue

        if (
            baseline_item is not None
            and current_item is None
        ):
            results.append(
                WinRmListenerComparison(
                    status=ComparisonStatus.REMOVED,
                    registry_name=(
                        baseline_item.registry_name
                    ),
                    baseline=baseline_item,
                    current=None,
                )
            )
            continue

        if (
            baseline_item is not None
            and current_item is not None
        ):
            results.append(
                compare_winrm_listener(
                    baseline_item,
                    current_item,
                )
            )

    return tuple(results)


def get_winrm_listener_changes(
    comparisons: tuple[
        WinRmListenerComparison,
        ...,
    ],
) -> tuple[
    WinRmListenerComparison,
    ...,
]:
    return tuple(
        comparison
        for comparison in comparisons
        if comparison.status
        != ComparisonStatus.UNCHANGED
    )


def _plugin_identity(
    plugin: PowerShellRemotingPluginSnapshot,
) -> str:
    return plugin.registry_name.casefold()


def _index_plugins(
    plugins: tuple[
        PowerShellRemotingPluginSnapshot,
        ...,
    ],
) -> dict[
    str,
    PowerShellRemotingPluginSnapshot,
]:
    indexed = {}

    for plugin in plugins:
        key = _plugin_identity(plugin)

        if key in indexed:
            raise ValueError(
                "Duplicate PowerShell remoting "
                "plugin identity: "
                f"{plugin.registry_name}."
            )

        indexed[key] = plugin

    return indexed


def compare_powershell_remoting_plugin(
    baseline: PowerShellRemotingPluginSnapshot,
    current: PowerShellRemotingPluginSnapshot,
) -> PowerShellRemotingPluginComparison:
    if (
        _plugin_identity(baseline)
        != _plugin_identity(current)
    ):
        raise ValueError(
            "PowerShell remoting plugin "
            "identities must match for direct "
            "comparison."
        )

    changed_fields = []

    for field_info in fields(
        PowerShellRemotingPluginSnapshot
    ):
        field_name = field_info.name

        if field_name in _IGNORED_PLUGIN_FIELDS:
            continue

        if (
            getattr(baseline, field_name)
            != getattr(current, field_name)
        ):
            changed_fields.append(field_name)

    status = (
        ComparisonStatus.MODIFIED
        if changed_fields
        else ComparisonStatus.UNCHANGED
    )

    return PowerShellRemotingPluginComparison(
        status=status,
        registry_name=current.registry_name,
        baseline=baseline,
        current=current,
        changed_fields=tuple(changed_fields),
    )


def compare_powershell_remoting_plugin_sets(
    baseline: tuple[
        PowerShellRemotingPluginSnapshot,
        ...,
    ],
    current: tuple[
        PowerShellRemotingPluginSnapshot,
        ...,
    ],
) -> tuple[
    PowerShellRemotingPluginComparison,
    ...,
]:
    baseline_by_name = _index_plugins(
        baseline
    )
    current_by_name = _index_plugins(
        current
    )

    results = []

    all_names = sorted(
        set(baseline_by_name)
        | set(current_by_name)
    )

    for name_key in all_names:
        baseline_item = baseline_by_name.get(
            name_key
        )
        current_item = current_by_name.get(
            name_key
        )

        if (
            baseline_item is None
            and current_item is not None
        ):
            results.append(
                PowerShellRemotingPluginComparison(
                    status=ComparisonStatus.ADDED,
                    registry_name=(
                        current_item.registry_name
                    ),
                    baseline=None,
                    current=current_item,
                )
            )
            continue

        if (
            baseline_item is not None
            and current_item is None
        ):
            results.append(
                PowerShellRemotingPluginComparison(
                    status=ComparisonStatus.REMOVED,
                    registry_name=(
                        baseline_item.registry_name
                    ),
                    baseline=baseline_item,
                    current=None,
                )
            )
            continue

        if (
            baseline_item is not None
            and current_item is not None
        ):
            results.append(
                compare_powershell_remoting_plugin(
                    baseline_item,
                    current_item,
                )
            )

    return tuple(results)


def get_powershell_remoting_plugin_changes(
    comparisons: tuple[
        PowerShellRemotingPluginComparison,
        ...,
    ],
) -> tuple[
    PowerShellRemotingPluginComparison,
    ...,
]:
    return tuple(
        comparison
        for comparison in comparisons
        if comparison.status
        != ComparisonStatus.UNCHANGED
    )
