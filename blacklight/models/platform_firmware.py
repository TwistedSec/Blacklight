from dataclasses import dataclass


@dataclass(frozen=True)
class PlatformFirmwareSnapshot:
    """Read-only observations of system platform firmware."""

    bios_manufacturer: str | None
    bios_version: str | None
    bios_release_date: str | None

    # Boot mode and Secure Boot are separate observations.
    # A failed or unsupported query must not be interpreted
    # as evidence that Secure Boot is disabled.
    #
    # Defaults preserve compatibility with existing BIOS
    # collectors and scans that lack these observations.
    boot_mode: str | None = None
    secure_boot_enabled: bool | None = None

@dataclass(frozen=True)
class PlatformFirmwareComparison:
    """Confirmed changes and unavailable firmware comparisons."""

    baseline: PlatformFirmwareSnapshot
    current: PlatformFirmwareSnapshot
    changed_fields: tuple[str, ...]
    unavailable_fields: tuple[str, ...]
