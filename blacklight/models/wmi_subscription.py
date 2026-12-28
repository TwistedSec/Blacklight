from dataclasses import dataclass, field

from blacklight.models.comparison import ComparisonStatus


@dataclass(frozen=True)
class WmiConsumerPropertySnapshot:
    name: str
    value: str
    value_type: str


@dataclass(frozen=True)
class WmiEventFilterSnapshot:
    subscription_namespace: str
    name: str
    event_namespace: str
    query_language: str
    query: str
    event_access: str | None = None
    creator_sid: str | None = None


@dataclass(frozen=True)
class WmiEventConsumerSnapshot:
    subscription_namespace: str
    consumer_class: str
    name: str
    creator_sid: str | None = None
    properties: tuple[
        WmiConsumerPropertySnapshot,
        ...
    ] = field(
        default_factory=tuple
    )


@dataclass(frozen=True)
class WmiEventBindingSnapshot:
    subscription_namespace: str
    filter_reference: str
    consumer_reference: str
    creator_sid: str | None = None
    deliver_synchronously: bool = False
    delivery_qos: int | None = None
    maintain_security_context: bool = False
    slow_down_providers: bool = False



@dataclass(frozen=True)
class WmiEventFilterComparison:
    status: ComparisonStatus
    subscription_namespace: str
    name: str
    baseline: WmiEventFilterSnapshot | None = None
    current: WmiEventFilterSnapshot | None = None
    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )


@dataclass(frozen=True)
class WmiEventConsumerComparison:
    status: ComparisonStatus
    subscription_namespace: str
    consumer_class: str
    name: str
    baseline: WmiEventConsumerSnapshot | None = None
    current: WmiEventConsumerSnapshot | None = None
    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )


@dataclass(frozen=True)
class WmiEventBindingComparison:
    status: ComparisonStatus
    subscription_namespace: str
    filter_reference: str
    consumer_reference: str
    baseline: WmiEventBindingSnapshot | None = None
    current: WmiEventBindingSnapshot | None = None
    changed_fields: tuple[str, ...] = field(
        default_factory=tuple
    )
