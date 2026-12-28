import json
import subprocess

from blacklight.models.firewall import FirewallRuleSnapshot


def _string_tuple(value: object) -> tuple[str, ...]:
    if value is None:
        return ()

    if isinstance(value, str):
        return (value,) if value else ()

    if isinstance(value, (list, tuple)):
        return tuple(
            str(item)
            for item in value
            if item is not None and str(item)
        )

    return (str(value),)


def _optional_string(value: object) -> str | None:
    if value is None:
        return None

    result = str(value)

    if not result:
        return None

    return result


def _required_string(
    record: dict[str, object],
    field_name: str,
) -> str:
    value = record[field_name]

    if value is None:
        raise ValueError(
            f"Firewall field '{field_name}' is required."
        )

    result = str(value)

    if not result:
        raise ValueError(
            f"Firewall field '{field_name}' is required."
        )

    return result


def _bool_value(value: object) -> bool:
    if isinstance(value, bool):
        return value

    if isinstance(value, int):
        if value == 1:
            return True

        if value == 0:
            return False

    if isinstance(value, str):
        normalized = value.strip().lower()

        if normalized == "true":
            return True

        if normalized == "false":
            return False

    raise ValueError(
        "Firewall boolean value is malformed."
    )


def _optional_bool(value: object) -> bool | None:
    if value is None or value == "":
        return None

    return _bool_value(value)


def firewall_rule_from_record(
    record: dict[str, object],
) -> FirewallRuleSnapshot:
    return FirewallRuleSnapshot(
        rule_name=_required_string(
            record,
            "Name",
        ),
        display_name=_required_string(
            record,
            "DisplayName",
        ),
        direction=_required_string(
            record,
            "Direction",
        ),
        action=_required_string(
            record,
            "Action",
        ),
        enabled=_bool_value(
            record["Enabled"]
        ),
        profiles=_string_tuple(
            record.get("Profiles")
        ),
        protocol=_optional_string(
            record.get("Protocol")
        ),
        local_ports=_string_tuple(
            record.get("LocalPorts")
        ),
        remote_ports=_string_tuple(
            record.get("RemotePorts")
        ),
        local_addresses=_string_tuple(
            record.get("LocalAddresses")
        ),
        remote_addresses=_string_tuple(
            record.get("RemoteAddresses")
        ),
        program=_optional_string(
            record.get("Program")
        ),
        service=_optional_string(
            record.get("Service")
        ),
        package=_optional_string(
            record.get("Package")
        ),
        package_family_name=_optional_string(
            record.get("PackageFamilyName")
        ),
        interfaces=_string_tuple(
            record.get("Interfaces")
        ),
        interface_types=_string_tuple(
            record.get("InterfaceTypes")
        ),
        owner=_optional_string(
            record.get("Owner")
        ),
        authentication=_optional_string(
            record.get("Authentication")
        ),
        encryption=_optional_string(
            record.get("Encryption")
        ),
        override_block_rules=_optional_bool(
            record.get("OverrideBlockRules")
        ),
        local_user=_optional_string(
            record.get("LocalUser")
        ),
        remote_user=_optional_string(
            record.get("RemoteUser")
        ),
        remote_machine=_optional_string(
            record.get("RemoteMachine")
        ),
    )



class FirewallRuleCollectorError(RuntimeError):
    """Raised when Windows firewall rule collection cannot be completed."""


_POWERSHELL_SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$ErrorActionPreference = "Stop"

function Convert-ToStringArray {
    param (
        [object]$Value
    )

    $items = @()

    foreach ($item in @($Value)) {
        if ($null -eq $item) {
            continue
        }

        $text = [string]$item

        if (-not [string]::IsNullOrWhiteSpace($text)) {
            $items += $text
        }
    }

    return @(
        $items |
        Select-Object -Unique
    )
}

try {
    $rules = @(
        Get-NetFirewallRule `
            -PolicyStore ActiveStore `
            -ErrorAction Stop
    )

    $records = @()

    foreach ($rule in $rules) {
        $portFilter = $null
        $addressFilter = $null
        $applicationFilter = $null
        $serviceFilter = $null
        $interfaceFilter = $null
        $interfaceTypeFilter = $null
        $securityFilter = $null

        try {
            $portFilter = $rule |
                Get-NetFirewallPortFilter `
                    -ErrorAction Stop
        }
        catch {}

        try {
            $addressFilter = $rule |
                Get-NetFirewallAddressFilter `
                    -ErrorAction Stop
        }
        catch {}

        try {
            $applicationFilter = $rule |
                Get-NetFirewallApplicationFilter `
                    -ErrorAction Stop
        }
        catch {}

        try {
            $serviceFilter = $rule |
                Get-NetFirewallServiceFilter `
                    -ErrorAction Stop
        }
        catch {}

        try {
            $interfaceFilter = $rule |
                Get-NetFirewallInterfaceFilter `
                    -ErrorAction Stop
        }
        catch {}

        try {
            $interfaceTypeFilter = $rule |
                Get-NetFirewallInterfaceTypeFilter `
                    -ErrorAction Stop
        }
        catch {}

        try {
            $securityFilter = $rule |
                Get-NetFirewallSecurityFilter `
                    -ErrorAction Stop
        }
        catch {}

        $protocol = "Unknown"
        $localPorts = @("Unknown")
        $remotePorts = @("Unknown")

        $localAddresses = @("Unknown")
        $remoteAddresses = @("Unknown")

        $program = "Any"
        $package = "Any"
        $service = "Any"

        $interfaces = @("Any")
        $interfaceTypes = @("Any")

        $authentication = $null
        $encryption = $null
        $overrideBlockRules = $null
        $localUser = $null
        $remoteUser = $null
        $remoteMachine = $null

        if ($portFilter) {
            $protocolValues = Convert-ToStringArray `
                $portFilter.Protocol

            if ($protocolValues.Count -gt 0) {
                $protocol = $protocolValues -join ","
            }

            $values = Convert-ToStringArray `
                $portFilter.LocalPort

            if ($values.Count -gt 0) {
                $localPorts = $values
            }

            $values = Convert-ToStringArray `
                $portFilter.RemotePort

            if ($values.Count -gt 0) {
                $remotePorts = $values
            }
        }

        if ($addressFilter) {
            $values = Convert-ToStringArray `
                $addressFilter.LocalAddress

            if ($values.Count -gt 0) {
                $localAddresses = $values
            }

            $values = Convert-ToStringArray `
                $addressFilter.RemoteAddress

            if ($values.Count -gt 0) {
                $remoteAddresses = $values
            }
        }

        if ($applicationFilter) {
            $values = Convert-ToStringArray `
                $applicationFilter.Program

            if ($values.Count -gt 0) {
                $program = $values -join ","
            }

            $values = Convert-ToStringArray `
                $applicationFilter.Package

            if ($values.Count -gt 0) {
                $package = $values -join ","
            }
        }

        if ($serviceFilter) {
            $values = Convert-ToStringArray `
                $serviceFilter.Service

            if ($values.Count -gt 0) {
                $service = $values -join ","
            }
        }

        if ($interfaceFilter) {
            $values = Convert-ToStringArray `
                $interfaceFilter.InterfaceAlias

            if ($values.Count -gt 0) {
                $interfaces = $values
            }
        }

        if ($interfaceTypeFilter) {
            $values = Convert-ToStringArray `
                $interfaceTypeFilter.InterfaceType

            if ($values.Count -gt 0) {
                $interfaceTypes = $values
            }
        }

        if ($securityFilter) {
            $values = Convert-ToStringArray `
                $securityFilter.Authentication

            if ($values.Count -gt 0) {
                $authentication = $values -join ","
            }

            $values = Convert-ToStringArray `
                $securityFilter.Encryption

            if ($values.Count -gt 0) {
                $encryption = $values -join ","
            }

            $values = Convert-ToStringArray `
                $securityFilter.LocalUser

            if ($values.Count -gt 0) {
                $localUser = $values -join ","
            }

            $values = Convert-ToStringArray `
                $securityFilter.RemoteUser

            if ($values.Count -gt 0) {
                $remoteUser = $values -join ","
            }

            $values = Convert-ToStringArray `
                $securityFilter.RemoteMachine

            if ($values.Count -gt 0) {
                $remoteMachine = $values -join ","
            }

            $securityFilters = @($securityFilter)

            if ($securityFilters.Count -gt 0) {
                $value =
                    $securityFilters[0].OverrideBlockRules

                if ($null -ne $value) {
                    $overrideBlockRules = [string]$value
                }
            }
        }

        $profiles = @(
            ([string]$rule.Profile -split "\s*,\s*") |
            Where-Object {
                -not [string]::IsNullOrWhiteSpace($_)
            }
        )

        $records += [PSCustomObject]@{
            Name               = [string]$rule.Name
            DisplayName        = [string]$rule.DisplayName
            Direction          = [string]$rule.Direction
            Action             = [string]$rule.Action
            Enabled            = [string]$rule.Enabled

            Profiles           = $profiles
            Protocol           = $protocol
            LocalPorts         = $localPorts
            RemotePorts        = $remotePorts
            LocalAddresses     = $localAddresses
            RemoteAddresses    = $remoteAddresses

            Program            = $program
            Service            = $service
            Package            = $package
            PackageFamilyName  = [string]$rule.PackageFamilyName

            Interfaces         = $interfaces
            InterfaceTypes     = $interfaceTypes

            Owner              = [string]$rule.Owner
            Authentication     = $authentication
            Encryption         = $encryption
            OverrideBlockRules = $overrideBlockRules
            LocalUser          = $localUser
            RemoteUser         = $remoteUser
            RemoteMachine      = $remoteMachine
        }
    }

    $output = @(
        $records |
        Sort-Object Name
    )

    ConvertTo-Json `
        -InputObject $output `
        -Depth 6 `
        -Compress
}
catch {
    [Console]::Error.WriteLine(
        $_.Exception.Message
    )

    exit 1
}
"""


def collect_firewall_rules(
    timeout_seconds: int = 180,
) -> tuple[FirewallRuleSnapshot, ...]:
    try:
        completed = subprocess.run(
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
            timeout=timeout_seconds,
            check=False,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise FirewallRuleCollectorError(
            "Unable to run the Windows firewall collector."
        ) from exc

    if completed.returncode != 0:
        message = completed.stderr.strip()

        if not message:
            message = "Windows firewall collection failed."

        raise FirewallRuleCollectorError(message)

    output = completed.stdout.strip()

    if not output:
        return ()

    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        raise FirewallRuleCollectorError(
            "Firewall collector returned invalid JSON."
        ) from exc

    if isinstance(data, dict):
        records = [data]
    elif isinstance(data, list):
        records = data
    else:
        raise FirewallRuleCollectorError(
            "Firewall collector returned malformed data."
        )

    rules = []

    for record in records:
        if not isinstance(record, dict):
            raise FirewallRuleCollectorError(
                "Firewall rule record is malformed."
            )

        try:
            rules.append(
                firewall_rule_from_record(record)
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise FirewallRuleCollectorError(
                "Firewall rule record is malformed."
            ) from exc

    return tuple(rules)
