from dataclasses import dataclass


@dataclass(frozen=True)
class VirtualizationSnapshot:
    """Read-only Windows virtualization and VBS observations."""

    # A detected hypervisor does not establish that Windows
    # is running inside a virtual machine. Hyper-V can also
    # operate on the host system.
    hypervisor_present: bool | None = None

    # Firmware configuration and CPU capabilities are
    # independent observations. None means Unknown,
    # not Disabled or Unsupported.
    virtualization_firmware_enabled: bool | None = None
    vm_monitor_mode_extensions: bool | None = None

    # Windows Device Guard VBS status:
    # 0 = not enabled, 1 = enabled but not running,
    # 2 = enabled and running.
    # None means the observation was unavailable.
    vbs_status: int | None = None

    # Track each Windows CIM query independently.
    # Succeeded: Windows returned a query result.
    # Failed: Windows could not retrieve that source.
    # None: query status was not recorded, including
    # evidence from older scans.
    #
    # Query status is separate from the observed values.
    # A successful query may still leave a value Unknown.
    computer_system_query_status: str | None = None
    processor_query_status: str | None = None
    device_guard_query_status: str | None = None

@dataclass(frozen=True)
class VirtualizationComparison:
    """Confirmed changes and unavailable virtualization evidence."""

    baseline: VirtualizationSnapshot
    current: VirtualizationSnapshot
    changed_fields: tuple[str, ...]
    unavailable_fields: tuple[str, ...]
