from dataclasses import dataclass


@dataclass(frozen=True)
class WakeOnLanAdapterSnapshot:
    """Read-only wake configuration observations for one adapter."""

    # The alias makes the evidence understandable to technicians.
    # The GUID helps identify the same adapter across scans,
    # even when its human-readable name changes.
    interface_alias: str
    interface_guid: str | None

    # Windows reports Enabled, Disabled, or Unsupported.
    # None means a setting is unknown; query status separately
    # identifies a failed Windows power-management query.
    #
    # These are independent adapter settings. Neither one
    # proves that firmware or the system's power state
    # permits successful remote wake-up.
    wake_on_magic_packet: str | None
    wake_on_pattern: str | None

    # Succeeded: Windows returned a query result.
    # Failed: Windows could not retrieve this adapter's settings.
    # None: status was not recorded, including legacy evidence.
    # This does not establish whether remote wake-up will work.
    power_management_query_status: str | None = None

@dataclass(frozen=True)
class WakeOnLanAdapterComparison:
    """Confirmed and unavailable changes for a matched adapter."""

    baseline: WakeOnLanAdapterSnapshot
    current: WakeOnLanAdapterSnapshot
    changed_fields: tuple[str, ...]
    unavailable_fields: tuple[str, ...]


@dataclass(frozen=True)
class WakeOnLanSetComparison:
    """Matched adapters and evidence that cannot be matched."""

    adapter_comparisons: tuple[WakeOnLanAdapterComparison, ...]
    unmatched_baseline: tuple[WakeOnLanAdapterSnapshot, ...]
    unmatched_current: tuple[WakeOnLanAdapterSnapshot, ...]
