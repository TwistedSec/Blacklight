from dataclasses import dataclass


@dataclass(frozen=True)
class TpmSnapshot:
    """Read-only observations of the system's TPM state."""

    # A failed TPM query does not prove that a TPM is absent.
    # Keep Unknown separate from confirmed presence or absence.
    present: bool | None

    # Report the specification version observed by Windows.
    # Do not infer a version from the operating system or CPU.
    spec_version: str | None

    # Readiness and restart requirements are independent states.
    # False is an observed value, not a substitute for Unknown.
    ready: bool | None
    restart_pending: bool | None

    # Preserve the Windows physical-presence request code.
    # Zero is a meaningful observation and must not be
    # confused with a query that returned no result.
    # This field is evidence only: Blacklight never executes
    # or approves a TPM physical-presence operation.
    physical_presence_request: int | None

@dataclass(frozen=True)
class TpmComparison:
    """Confirmed changes and unavailable TPM observations."""

    baseline: TpmSnapshot
    current: TpmSnapshot
    changed_fields: tuple[str, ...]
    unavailable_fields: tuple[str, ...]
