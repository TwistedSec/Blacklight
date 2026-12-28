from enum import Enum


class MatchResult(str, Enum):
    MATCH = "Match"
    NO_MATCH = "NoMatch"
    UNKNOWN = "Unknown"


def protocol_match(rule_protocol: str | None) -> MatchResult:
    if rule_protocol is None or not rule_protocol.strip():
        return MatchResult.UNKNOWN

    protocol = rule_protocol.strip().lower()

    if protocol in {"tcp", "6"}:
        return MatchResult.MATCH

    if protocol in {"any", "256"}:
        return MatchResult.MATCH

    if protocol == "unknown":
        return MatchResult.UNKNOWN

    return MatchResult.NO_MATCH


def port_match(rule_port: str | None, listener_port: int) -> MatchResult:
    if rule_port is None or not rule_port.strip():
        return MatchResult.MATCH

    if rule_port.strip().lower() in {"any", "*"}:
        return MatchResult.MATCH

    port_items = rule_port.split(",")

    for port_item in port_items:
        item = port_item.strip()

        if item.isdigit():
            if int(item) == listener_port:
                return MatchResult.MATCH

            continue

        if "-" in item:
            parts = item.split("-", 1)

            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                start_port = int(parts[0])
                end_port = int(parts[1])

                if start_port <= listener_port <= end_port:
                    return MatchResult.MATCH

                continue

        # Firewall keywords such as RPC, RPC-EPMap, IPHTTPS,
        # etc. are not yet interpreted.
        return MatchResult.UNKNOWN

    return MatchResult.NO_MATCH


def normalize_path(path: str | None) -> str | None:
    if path is None or not path.strip():
        return None

    normalized = path.strip('"')

    import os

    try:
        normalized = os.path.expandvars(normalized)
    except Exception:
        pass

    return normalized


def normalize_profile_name(profile: str) -> str:
    if profile.lower() == "domainauthenticated":
        return "Domain"

    return profile


def program_match(
    rule_program: str | None,
    process_path: str | None,
    process_name: str | None,
) -> MatchResult:
    import fnmatch
    import ntpath

    if (
        rule_program is None
        or not rule_program.strip()
        or rule_program.lower() == "any"
        or rule_program == "*"
    ):
        return MatchResult.MATCH

    if (
        rule_program.lower() == "system"
        and process_name is not None
        and process_name.lower() == "system"
    ):
        return MatchResult.MATCH

    if (
        process_path is None
        or not process_path.strip()
        or process_path.lower() == "unavailable"
        or process_path.lower() == "access denied or unavailable"
    ):
        if process_name is None or not process_name.strip():
            return MatchResult.UNKNOWN

        normalized_process_name = process_name.strip().lower()

        if normalized_process_name.endswith(".exe"):
            normalized_process_name = normalized_process_name[:-4]

        for program in rule_program.split(","):
            candidate = program.strip()

            if not candidate:
                continue

            if "*" in candidate or "?" in candidate:
                return MatchResult.UNKNOWN

            candidate_name = ntpath.basename(candidate).lower()

            if candidate_name.endswith(".exe"):
                candidate_name = candidate_name[:-4]

            if candidate_name == normalized_process_name:
                return MatchResult.UNKNOWN

        return MatchResult.NO_MATCH

    normalized_process_path = normalize_path(process_path)

    programs = rule_program.split(",")

    for program in programs:
        normalized_rule_path = normalize_path(program.strip())

        if normalized_rule_path is None or not normalized_rule_path.strip():
            continue

        if "*" in normalized_rule_path:
            if fnmatch.fnmatch(
                normalized_process_path.lower(),
                normalized_rule_path.lower(),
            ):
                return MatchResult.MATCH

        elif normalized_process_path.lower() == normalized_rule_path.lower():
            return MatchResult.MATCH

    return MatchResult.NO_MATCH


def service_match(
    rule_service: str | None,
    listener_services: list[str] | None,
) -> MatchResult:
    if (
        rule_service is None
        or not rule_service.strip()
        or rule_service.lower() == "any"
        or rule_service == "*"
    ):
        return MatchResult.MATCH

    if listener_services is None or len(listener_services) == 0:
        return MatchResult.UNKNOWN

    rule_services = rule_service.split(",")

    for rule_service_item in rule_services:
        service_name = rule_service_item.strip()

        for listener_service in listener_services:
            if service_name.lower() == listener_service.lower():
                return MatchResult.MATCH

    return MatchResult.NO_MATCH


def profile_match(
    rule_profile: str | None,
    listener_profiles: list[str] | None,
) -> MatchResult:
    if (
        rule_profile is None
        or not rule_profile.strip()
        or rule_profile.lower() == "any"
    ):
        return MatchResult.MATCH

    if listener_profiles is None or len(listener_profiles) == 0:
        return MatchResult.UNKNOWN

    rule_profiles = rule_profile.split(",")

    for rule_profile_item in rule_profiles:
        clean_rule_profile = rule_profile_item.strip()

        for listener_profile in listener_profiles:
            clean_listener_profile = normalize_profile_name(listener_profile)

            if clean_rule_profile.lower() == clean_listener_profile.lower():
                return MatchResult.MATCH

    return MatchResult.NO_MATCH


def local_address_match(
    rule_addresses: str | None,
    listener_address: str | None,
    system_addresses: list[str] | None,
) -> MatchResult:
    import re

    if (
        rule_addresses is None
        or not rule_addresses.strip()
        or rule_addresses.lower() == "any"
        or rule_addresses == "*"
    ):
        return MatchResult.MATCH

    addresses = rule_addresses.split(",")

    for rule_address in addresses:
        address = rule_address.strip()

        # Exact IPv4 or IPv6 address only.
        if re.fullmatch(r"[0-9a-fA-F:.]+", address):
            if listener_address in {"0.0.0.0", "::"}:
                for system_address in system_addresses or []:
                    if address.lower() == system_address.lower():
                        return MatchResult.MATCH

            elif (
                listener_address is not None
                and address.lower() == listener_address.lower()
            ):
                return MatchResult.MATCH

            continue

        # Subnets, ranges, LocalSubnet, DNS, DHCP, etc.
        # are not fully interpreted yet.
        return MatchResult.UNKNOWN

    return MatchResult.NO_MATCH


def interface_match(
    rule_interface: str | None,
    listener_interfaces: list[str] | None,
) -> MatchResult:
    if (
        rule_interface is None
        or not rule_interface.strip()
        or rule_interface.lower() == "any"
        or rule_interface == "*"
    ):
        return MatchResult.MATCH

    if listener_interfaces is None or len(listener_interfaces) == 0:
        return MatchResult.UNKNOWN

    rule_interfaces = rule_interface.split(",")

    for rule_interface_item in rule_interfaces:
        clean_rule_interface = rule_interface_item.strip()

        for listener_interface in listener_interfaces:
            if clean_rule_interface.lower() == listener_interface.lower():
                return MatchResult.MATCH

    return MatchResult.NO_MATCH



def security_constraint_match(
    authentication: str | None,
    encryption: str | None,
    local_user: str | None,
    remote_user: str | None,
    remote_machine: str | None,
    override_block_rules: bool | str | None,
) -> MatchResult:
    if (
        authentication is not None
        and authentication.strip()
        and authentication.lower() not in {"notrequired", "none"}
    ):
        return MatchResult.UNKNOWN

    if (
        encryption is not None
        and encryption.strip()
        and encryption.lower() not in {"notrequired", "none"}
    ):
        return MatchResult.UNKNOWN

    for identity_constraint in (
        local_user,
        remote_user,
        remote_machine,
    ):
        if (
            identity_constraint is not None
            and identity_constraint.strip()
            and identity_constraint.lower() not in {"any", "*"}
        ):
            return MatchResult.UNKNOWN

    if isinstance(override_block_rules, bool):
        if override_block_rules:
            return MatchResult.UNKNOWN
    elif (
        override_block_rules is not None
        and override_block_rules.strip()
        and override_block_rules.lower() == "true"
    ):
        return MatchResult.UNKNOWN

    return MatchResult.MATCH


def package_constraint_match(
    package: str | None,
    package_family_name: str | None,
    process_path: str | None,
    package_install_locations: dict[str, list[str]] | None,
) -> MatchResult:
    has_package_filter = (
        package is not None
        and bool(package.strip())
        and package.lower() != "any"
        and package != "*"
    )

    has_package_family = (
        package_family_name is not None
        and bool(package_family_name.strip())
    )

    if not has_package_filter and not has_package_family:
        return MatchResult.MATCH

    if (
        process_path is None
        or not process_path.strip()
        or process_path.lower() == "unavailable"
        or process_path.lower() == "access denied or unavailable"
    ):
        return MatchResult.UNKNOWN

    if has_package_family:
        if package_install_locations is None:
            return MatchResult.UNKNOWN

        install_locations = None

        for family_name, locations in package_install_locations.items():
            if family_name.lower() == package_family_name.lower():
                install_locations = locations
                break

        if install_locations is None:
            return MatchResult.UNKNOWN

        normalized_process_path = normalize_path(process_path)

        for install_location in install_locations:
            normalized_install_location = normalize_path(install_location)

            if (
                normalized_install_location is None
                or not normalized_install_location.strip()
            ):
                continue

            prefix = normalized_install_location.rstrip("\\") + "\\"

            if normalized_process_path.lower().startswith(prefix.lower()):
                return MatchResult.MATCH

        return MatchResult.NO_MATCH

    # A raw package SID without a resolvable PackageFamilyName
    # remains unresolved rather than guessed.
    return MatchResult.UNKNOWN


def rule_identity_constraint_match(
    owner: str | None,
    process_user_sid: str | None,
) -> MatchResult:
    if owner is None or not owner.strip():
        return MatchResult.MATCH

    if (
        process_user_sid is None
        or not process_user_sid.strip()
        or process_user_sid.lower() == "unavailable"
    ):
        return MatchResult.UNKNOWN

    if owner.lower() == process_user_sid.lower():
        return MatchResult.MATCH

    return MatchResult.NO_MATCH


def interface_type_constraint_match(
    interface_type: str | None,
) -> MatchResult:
    if (
        interface_type is None
        or not interface_type.strip()
        or interface_type.lower() == "any"
        or interface_type == "*"
    ):
        return MatchResult.MATCH

    # Wired / Wireless / RemoteAccess can be correlated later.
    return MatchResult.UNKNOWN


def remote_scope_is_broad(
    remote_address: str | None,
) -> bool:
    if (
        remote_address is None
        or not remote_address.strip()
        or remote_address.lower() == "any"
        or remote_address == "*"
    ):
        return True

    return False
