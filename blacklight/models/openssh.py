from dataclasses import dataclass, field


from blacklight.models.comparison import ComparisonStatus

@dataclass(frozen=True)
class OpenSshCapabilitySnapshot:
    component: str
    capability_name: str
    state: str



@dataclass(frozen=True)
class OpenSshConfigDirectiveSnapshot:
    keyword: str
    arguments: str
    match_condition: str | None = None


@dataclass(frozen=True)
class OpenSshServerConfigSnapshot:
    config_path: str
    present: bool
    directives: tuple[
        OpenSshConfigDirectiveSnapshot,
        ...
    ] = ()



@dataclass(frozen=True)
class OpenSshAuthorizedKeyFingerprintSnapshot:
    algorithm: str
    bits: int
    fingerprint: str


@dataclass(frozen=True)
class OpenSshAuthorizedKeyLocationSnapshot:
    scope: str
    path: str
    present: bool
    user_sid: str | None = None
    fingerprints: tuple[
        OpenSshAuthorizedKeyFingerprintSnapshot,
        ...
    ] = ()



@dataclass(frozen=True)
class OpenSshCapabilityComparison:
    status: ComparisonStatus
    capability_name: str
    baseline: OpenSshCapabilitySnapshot | None = None
    current: OpenSshCapabilitySnapshot | None = None
    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )


@dataclass(frozen=True)
class OpenSshServerConfigComparison:
    status: ComparisonStatus
    baseline: OpenSshServerConfigSnapshot | None = None
    current: OpenSshServerConfigSnapshot | None = None
    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )


@dataclass(frozen=True)
class OpenSshAuthorizedKeyLocationComparison:
    status: ComparisonStatus
    scope: str
    path: str
    user_sid: str | None = None
    baseline: (
        OpenSshAuthorizedKeyLocationSnapshot | None
    ) = None
    current: (
        OpenSshAuthorizedKeyLocationSnapshot | None
    ) = None
    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )
