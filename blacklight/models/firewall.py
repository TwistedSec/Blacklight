from dataclasses import dataclass, field

from blacklight.models.comparison import ComparisonStatus


@dataclass(frozen=True)
class FirewallRuleSnapshot:
    rule_name: str
    display_name: str
    direction: str
    action: str
    enabled: bool

    profiles: tuple[str, ...] = field(default_factory=tuple)

    protocol: str | None = None
    local_ports: tuple[str, ...] = field(default_factory=tuple)
    remote_ports: tuple[str, ...] = field(default_factory=tuple)

    local_addresses: tuple[str, ...] = field(default_factory=tuple)
    remote_addresses: tuple[str, ...] = field(default_factory=tuple)

    program: str | None = None
    service: str | None = None

    package: str | None = None
    package_family_name: str | None = None

    interfaces: tuple[str, ...] = field(default_factory=tuple)
    interface_types: tuple[str, ...] = field(default_factory=tuple)

    owner: str | None = None

    authentication: str | None = None
    encryption: str | None = None
    override_block_rules: bool | None = None
    local_user: str | None = None
    remote_user: str | None = None
    remote_machine: str | None = None




@dataclass(frozen=True)
class FirewallProfileSnapshot:
    profile_name: str
    enabled: bool

    default_inbound_action: str | None = None
    default_outbound_action: str | None = None

    notify_on_listen: bool | None = None

    log_allowed: bool | None = None
    log_blocked: bool | None = None
    log_file_name: str | None = None
    log_max_size_kilobytes: int | None = None

    disabled_interface_aliases: tuple[str, ...] = field(
        default_factory=tuple
    )


@dataclass(frozen=True)
class FirewallProfileComparison:
    status: ComparisonStatus
    profile_name: str

    baseline: FirewallProfileSnapshot | None = None
    current: FirewallProfileSnapshot | None = None

    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )


@dataclass(frozen=True)
class FirewallRuleComparison:
    status: ComparisonStatus
    rule_name: str

    baseline: FirewallRuleSnapshot | None = None
    current: FirewallRuleSnapshot | None = None

    changed_fields: tuple[str, ...] = field(default_factory=tuple)
