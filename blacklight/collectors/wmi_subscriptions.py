from dataclasses import dataclass
import json
import subprocess

from blacklight.models.wmi_subscription import (
    WmiConsumerPropertySnapshot,
    WmiEventBindingSnapshot,
    WmiEventConsumerSnapshot,
    WmiEventFilterSnapshot,
)


class WmiSubscriptionCollectorError(Exception):
    """Raised when WMI subscription collection fails."""


@dataclass(frozen=True)
class WmiSubscriptionCollection:
    filters: tuple[
        WmiEventFilterSnapshot,
        ...
    ]
    consumers: tuple[
        WmiEventConsumerSnapshot,
        ...
    ]
    bindings: tuple[
        WmiEventBindingSnapshot,
        ...
    ]


_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$subscriptionNamespace = 'root\subscription'

function Convert-CreatorSid {
    param(
        [byte[]]$Bytes
    )

    if (
        $null -eq $Bytes -or
        $Bytes.Count -eq 0
    ) {
        return $null
    }

    try {
        return (
            New-Object `
                System.Security.Principal.SecurityIdentifier(
                    $Bytes,
                    0
                )
        ).Value
    }
    catch {
        throw (
            "Unable to convert WMI CreatorSID: " +
            $_.Exception.Message
        )
    }
}

function Convert-ConsumerValue {
    param(
        $Value
    )

    if ($null -eq $Value) {
        return $null
    }

    if ($Value -is [System.Array]) {
        return (
            ConvertTo-Json `
                -InputObject @($Value) `
                -Depth 5 `
                -Compress
        )
    }

    return [string]$Value
}

$filters = @(
    Get-CimInstance `
        -Namespace $subscriptionNamespace `
        -ClassName __EventFilter
)

$consumers = @(
    Get-CimInstance `
        -Namespace $subscriptionNamespace `
        -Query "SELECT * FROM __EventConsumer"
)

$bindings = @(
    Get-CimInstance `
        -Namespace $subscriptionNamespace `
        -ClassName __FilterToConsumerBinding
)

$filterResults = @(
    foreach ($filter in $filters) {
        [PSCustomObject]@{
            SubscriptionNamespace = $subscriptionNamespace
            Name = [string]$filter.Name
            EventNamespace = [string]$filter.EventNamespace
            QueryLanguage = [string]$filter.QueryLanguage
            Query = [string]$filter.Query
            EventAccess = $(
                if ($null -eq $filter.EventAccess) {
                    $null
                }
                else {
                    [string]$filter.EventAccess
                }
            )
            CreatorSid = $(
                Convert-CreatorSid $filter.CreatorSID
            )
        }
    }
)

$consumerResults = @(
    foreach ($consumer in $consumers) {
        $properties = @(
            foreach (
                $property in (
                    $consumer.CimInstanceProperties |
                    Sort-Object Name
                )
            ) {
                if (
                    $property.Name -in @(
                        'Name',
                        'CreatorSID'
                    )
                ) {
                    continue
                }

                if ($null -eq $property.Value) {
                    continue
                }

                [PSCustomObject]@{
                    Name = [string]$property.Name
                    Value = $(
                        Convert-ConsumerValue $property.Value
                    )
                    ValueType = [string]$property.CimType
                }
            }
        )

        [PSCustomObject]@{
            SubscriptionNamespace = $subscriptionNamespace
            ConsumerClass = (
                [string]$consumer.CimClass.CimClassName
            )
            Name = [string]$consumer.Name
            CreatorSid = (
                Convert-CreatorSid $consumer.CreatorSID
            )
            Properties = @($properties)
        }
    }
)

$bindingResults = @(
    foreach ($binding in $bindings) {
        $deliveryQos = $null

        if ($null -ne $binding.DeliveryQoS) {
            $deliveryQos = [int]$binding.DeliveryQoS
        }

        [PSCustomObject]@{
            SubscriptionNamespace = $subscriptionNamespace
            FilterReference = [string]$binding.Filter
            ConsumerReference = [string]$binding.Consumer
            CreatorSid = (
                Convert-CreatorSid $binding.CreatorSID
            )
            DeliverSynchronously = (
                [bool]$binding.DeliverSynchronously
            )
            DeliveryQos = $deliveryQos
            MaintainSecurityContext = (
                [bool]$binding.MaintainSecurityContext
            )
            SlowDownProviders = (
                [bool]$binding.SlowDownProviders
            )
        }
    }
)

$payload = [PSCustomObject]@{
    Filters = @(
        $filterResults |
        Sort-Object Name
    )
    Consumers = @(
        $consumerResults |
        Sort-Object ConsumerClass, Name
    )
    Bindings = @(
        $bindingResults |
        Sort-Object FilterReference, ConsumerReference
    )
}

$payload |
    ConvertTo-Json -Depth 8 -Compress
"""


def _required_string(
    value,
    field_name: str,
) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
    ):
        raise WmiSubscriptionCollectorError(
            f"{field_name} is required."
        )

    return value


def _string(
    value,
    field_name: str,
) -> str:
    if not isinstance(value, str):
        raise WmiSubscriptionCollectorError(
            f"{field_name} must be a string."
        )

    return value


def _optional_string(
    value,
    field_name: str,
) -> str | None:
    if value is None:
        return None

    if not isinstance(value, str):
        raise WmiSubscriptionCollectorError(
            f"{field_name} must be a string or null."
        )

    if not value.strip():
        return None

    return value


def _required_bool(
    value,
    field_name: str,
) -> bool:
    if not isinstance(value, bool):
        raise WmiSubscriptionCollectorError(
            f"{field_name} must be a boolean."
        )

    return value


def _optional_int(
    value,
    field_name: str,
) -> int | None:
    if value is None:
        return None

    if (
        not isinstance(value, int)
        or isinstance(value, bool)
    ):
        raise WmiSubscriptionCollectorError(
            f"{field_name} must be an integer or null."
        )

    return value


def _record_list(
    value,
    field_name: str,
) -> list[dict]:
    if not isinstance(value, list):
        raise WmiSubscriptionCollectorError(
            f"{field_name} must be an array."
        )

    if not all(
        isinstance(item, dict)
        for item in value
    ):
        raise WmiSubscriptionCollectorError(
            f"{field_name} must contain objects."
        )

    return value


def _parse_filter(
    record: dict,
) -> WmiEventFilterSnapshot:
    return WmiEventFilterSnapshot(
        subscription_namespace=_required_string(
            record.get("SubscriptionNamespace"),
            "SubscriptionNamespace",
        ),
        name=_required_string(
            record.get("Name"),
            "Name",
        ),
        event_namespace=_required_string(
            record.get("EventNamespace"),
            "EventNamespace",
        ),
        query_language=_required_string(
            record.get("QueryLanguage"),
            "QueryLanguage",
        ),
        query=_required_string(
            record.get("Query"),
            "Query",
        ),
        event_access=_optional_string(
            record.get("EventAccess"),
            "EventAccess",
        ),
        creator_sid=_optional_string(
            record.get("CreatorSid"),
            "CreatorSid",
        ),
    )


def _parse_consumer_property(
    record: dict,
) -> WmiConsumerPropertySnapshot:
    return WmiConsumerPropertySnapshot(
        name=_required_string(
            record.get("Name"),
            "Property Name",
        ),
        value=_string(
            record.get("Value"),
            "Property Value",
        ),
        value_type=_required_string(
            record.get("ValueType"),
            "Property ValueType",
        ),
    )


def _parse_consumer(
    record: dict,
) -> WmiEventConsumerSnapshot:
    raw_properties = _record_list(
        record.get("Properties"),
        "Properties",
    )

    properties = tuple(
        sorted(
            (
                _parse_consumer_property(item)
                for item in raw_properties
            ),
            key=lambda item: item.name.casefold(),
        )
    )

    names = [
        item.name.casefold()
        for item in properties
    ]

    if len(names) != len(set(names)):
        raise WmiSubscriptionCollectorError(
            "Consumer properties contain "
            "duplicate names."
        )

    return WmiEventConsumerSnapshot(
        subscription_namespace=_required_string(
            record.get("SubscriptionNamespace"),
            "SubscriptionNamespace",
        ),
        consumer_class=_required_string(
            record.get("ConsumerClass"),
            "ConsumerClass",
        ),
        name=_required_string(
            record.get("Name"),
            "Name",
        ),
        creator_sid=_optional_string(
            record.get("CreatorSid"),
            "CreatorSid",
        ),
        properties=properties,
    )


def _parse_binding(
    record: dict,
) -> WmiEventBindingSnapshot:
    return WmiEventBindingSnapshot(
        subscription_namespace=_required_string(
            record.get("SubscriptionNamespace"),
            "SubscriptionNamespace",
        ),
        filter_reference=_required_string(
            record.get("FilterReference"),
            "FilterReference",
        ),
        consumer_reference=_required_string(
            record.get("ConsumerReference"),
            "ConsumerReference",
        ),
        creator_sid=_optional_string(
            record.get("CreatorSid"),
            "CreatorSid",
        ),
        deliver_synchronously=_required_bool(
            record.get("DeliverSynchronously"),
            "DeliverSynchronously",
        ),
        delivery_qos=_optional_int(
            record.get("DeliveryQos"),
            "DeliveryQos",
        ),
        maintain_security_context=_required_bool(
            record.get("MaintainSecurityContext"),
            "MaintainSecurityContext",
        ),
        slow_down_providers=_required_bool(
            record.get("SlowDownProviders"),
            "SlowDownProviders",
        ),
    )


def _parse_collection(
    data,
) -> WmiSubscriptionCollection:
    if not isinstance(data, dict):
        raise WmiSubscriptionCollectorError(
            "WMI subscription collection must "
            "be an object."
        )

    filters = tuple(
        sorted(
            (
                _parse_filter(record)
                for record in _record_list(
                    data.get("Filters"),
                    "Filters",
                )
            ),
            key=lambda item: (
                item.subscription_namespace.casefold(),
                item.name.casefold(),
            ),
        )
    )

    consumers = tuple(
        sorted(
            (
                _parse_consumer(record)
                for record in _record_list(
                    data.get("Consumers"),
                    "Consumers",
                )
            ),
            key=lambda item: (
                item.subscription_namespace.casefold(),
                item.consumer_class.casefold(),
                item.name.casefold(),
            ),
        )
    )

    bindings = tuple(
        sorted(
            (
                _parse_binding(record)
                for record in _record_list(
                    data.get("Bindings"),
                    "Bindings",
                )
            ),
            key=lambda item: (
                item.subscription_namespace.casefold(),
                item.filter_reference.casefold(),
                item.consumer_reference.casefold(),
            ),
        )
    )

    return WmiSubscriptionCollection(
        filters=filters,
        consumers=consumers,
        bindings=bindings,
    )


def collect_wmi_subscriptions(
) -> WmiSubscriptionCollection:
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _POWERSHELL_SCRIPT,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="strict",
            check=False,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except (OSError, UnicodeError) as exc:
        raise WmiSubscriptionCollectorError(
            "Unable to launch WMI subscription "
            "collection."
        ) from exc

    if result.returncode != 0:
        message = result.stderr.strip()

        raise WmiSubscriptionCollectorError(
            message
            or "WMI subscription collection failed."
        )

    raw = result.stdout.strip()

    if not raw:
        raise WmiSubscriptionCollectorError(
            "WMI subscription collection "
            "returned no data."
        )

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise WmiSubscriptionCollectorError(
            "WMI subscription collection "
            "returned invalid JSON."
        ) from exc

    return _parse_collection(data)
