from dataclasses import dataclass, field

from blacklight.models.comparison import ComparisonStatus


@dataclass(frozen=True)
class RdpConfigurationSnapshot:
    terminal_server_key_present: bool
    rdp_tcp_key_present: bool

    f_deny_ts_connections: int | None = None
    user_authentication: int | None = None
    port_number: int | None = None

    termservice_present: bool = False
    termservice_state: str | None = None
    termservice_start_mode: str | None = None


@dataclass(frozen=True)
class RdpConfigurationComparison:
    status: ComparisonStatus
    baseline: RdpConfigurationSnapshot | None = None
    current: RdpConfigurationSnapshot | None = None
    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )
