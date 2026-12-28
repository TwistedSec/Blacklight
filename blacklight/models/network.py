from dataclasses import dataclass, field
from enum import Enum

from blacklight.models.comparison import ComparisonStatus


class ListenerExposure(str, Enum):
    LOOPBACK_ONLY = "Loopback Only"
    ALL_INTERFACES = "All Interfaces"
    SPECIFIC_INTERFACE = "Specific Interface"


@dataclass(frozen=True)
class ListenerSnapshot:
    local_address: str
    local_port: int
    exposure: ListenerExposure

    process_id: int | None = None
    process_name: str | None = None
    process_path: str | None = None
    process_user_sid: str | None = None

    services: tuple[str, ...] = field(default_factory=tuple)
    profiles: tuple[str, ...] = field(default_factory=tuple)
    interfaces: tuple[str, ...] = field(default_factory=tuple)



@dataclass(frozen=True)
class NetworkConnectionProfileSnapshot:
    interface_alias: str
    interface_index: int
    network_category: str

    network_name: str | None = None



@dataclass(frozen=True)
class NetworkConnectionProfileComparison:
    status: ComparisonStatus
    interface_alias: str
    interface_index: int

    baseline: NetworkConnectionProfileSnapshot | None = None
    current: NetworkConnectionProfileSnapshot | None = None

    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )


@dataclass(frozen=True)
class ListenerComparison:
    status: ComparisonStatus
    local_address: str
    local_port: int

    baseline: ListenerSnapshot | None = None
    current: ListenerSnapshot | None = None

    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )
