import re
from pathlib import PureWindowsPath

from blacklight.models.firewall import (
    FirewallRuleSnapshot,
)
from blacklight.models.review import ChangeReference


_CATEGORY_LABELS = {
    "privileged_access.group": (
        "Privileged Access Group"
    ),
    "privileged_access.membership": (
        "Privileged Access Membership"
    ),
    "remote_access.rdp.configuration": (
        "RDP Configuration"
    ),
    "remote_access.openssh.capability": (
        "OpenSSH Capability"
    ),
    "remote_access.openssh.config": (
        "OpenSSH Configuration"
    ),
    "remote_access.openssh.authorized_key_location": (
        "OpenSSH Authorized Key Location"
    ),
    "remote_access.winrm.configuration": (
        "WinRM Configuration"
    ),
    "remote_access.winrm.listener": (
        "WinRM Listener"
    ),
    "remote_access.winrm.plugin": (
        "WinRM Plugin"
    ),
    "firewall.profile": (
        "Firewall Profile"
    ),
    "firewall.rule": (
        "Firewall Rule"
    ),
    "network.connection_profile": (
        "Network Profile"
    ),
    "persistence.run_key": (
        "Startup Run Key"
    ),
    "persistence.startup_entry": (
        "Startup Entry"
    ),
    "system.service": (
        "Windows Service"
    ),
    "persistence.scheduled_task": (
        "Scheduled Task"
    ),
    "network.tcp_listener": (
        "TCP Listener"
    ),
    "persistence.wmi_event_filter": (
        "WMI Event Filter"
    ),
    "persistence.wmi_event_consumer": (
        "WMI Event Consumer"
    ),
    "persistence.wmi_event_binding": (
        "WMI Event Binding"
    ),
}


def _format_executable_name(path: str) -> str:
    executable = PureWindowsPath(path)
    stem = executable.stem

    # Product folders often preserve word boundaries that executable
    # filenames do not. Walk upward because the immediate parent may
    # only be a generic folder such as "bin".
    for parent in executable.parents:
        parent_without_version = re.sub(
            r"\b\d+(?:\.\d+)*\b",
            "",
            parent.name,
        )
        parent_words = re.findall(
            r"[A-Za-z]+",
            parent_without_version,
        )

        for start in range(len(parent_words)):
            candidate_words = parent_words[start:]

            if (
                "".join(candidate_words).casefold()
                == stem.casefold()
            ):
                display_stem = "".join(
                    word.capitalize()
                    for word in candidate_words
                )
                return (
                    f"{display_stem}"
                    f"{executable.suffix}"
                )

    return executable.name


def _format_firewall_rule_identity(
    identity: tuple[str, ...],
) -> str:
    raw_identity = " | ".join(identity)

    executable_match = re.search(
        r"([A-Za-z]:\\.*?\.exe)\b",
        raw_identity,
        flags=re.IGNORECASE,
    )

    if executable_match is not None:
        return _format_executable_name(
            executable_match.group(1)
        )

    return raw_identity


def _find_firewall_rule(
    reference: ChangeReference,
    firewall_rules: tuple[FirewallRuleSnapshot, ...],
) -> FirewallRuleSnapshot | None:
    if not reference.identity:
        return None

    rule_name = reference.identity[0].casefold()

    for rule in firewall_rules:
        if rule.rule_name.casefold() == rule_name:
            return rule

    return None


def _is_indirect_resource_string(
    value: str,
) -> bool:
    normalized = value.strip().casefold()

    # Windows may expose a resource reference instead of resolved
    # display text. Preserve that evidence elsewhere, but do not
    # present the reference itself as a technician-friendly name.
    return (
        normalized.startswith("@{")
        or "ms-resource://" in normalized
    )


def _format_firewall_rule_evidence(
    reference: ChangeReference,
    firewall_rules: tuple[FirewallRuleSnapshot, ...],
) -> str | None:
    rule = _find_firewall_rule(
        reference,
        firewall_rules,
    )

    if rule is None:
        return None

    # Prefer evidence intended for human display. Fall back through
    # other observed rule associations rather than decoding rule_name.
    display_name = rule.display_name.strip()

    subject = (
        display_name
        if (
            display_name
            and not _is_indirect_resource_string(
                display_name
            )
        )
        else None
    )

    if subject is None and rule.program:
        subject = _format_executable_name(
            rule.program
        )

    if subject is None and rule.package_family_name:
        subject = rule.package_family_name

    if subject is None and rule.package:
        subject = rule.package

    if subject is None and rule.service:
        subject = rule.service

    if subject is None:
        return None

    behavior = " / ".join(
        value
        for value in (
            rule.direction,
            rule.action,
        )
        if value
    )

    if behavior:
        return (
            f"{subject} "
            f"\N{EM DASH} "
            f"{behavior}"
        )

    return subject


def _format_known_identity(
    reference: ChangeReference,
    firewall_rules: tuple[FirewallRuleSnapshot, ...],
) -> str:
    category = reference.category
    identity = reference.identity

    # Configuration references use a synthetic stable identity.
    # Repeating "configuration" adds no useful technician context.
    if (
        category in {
            "remote_access.rdp.configuration",
            "remote_access.winrm.configuration",
        }
        and identity == ("configuration",)
    ):
        return ""

    if (
        category == "network.connection_profile"
        and len(identity) >= 2
    ):
        interface_index, interface_alias = identity[:2]

        return (
            f"{interface_alias} "
            f"(Interface {interface_index})"
        )

    if (
        category == "persistence.scheduled_task"
        and len(identity) >= 2
    ):
        task_path, task_name = identity[:2]

        return (
            task_path.rstrip("\\")
            + "\\"
            + task_name.lstrip("\\")
        )

    if (
        category == "network.tcp_listener"
        and len(identity) >= 2
    ):
        address, port = identity[:2]

        if address in {
            "0.0.0.0",
            "::",
            "[::]",
        }:
            return (
                f"Port {port} on all interfaces"
            )

        return f"Port {port} on {address}"

    if (
        category == "privileged_access.membership"
        and len(identity) >= 2
    ):
        group_sid, member_sid = identity[:2]

        return (
            f"Group SID {group_sid} \N{RIGHTWARDS ARROW} "
            f"Member SID {member_sid}"
        )

    if category == "firewall.rule":
        evidence_label = _format_firewall_rule_evidence(
            reference,
            firewall_rules,
        )

        if evidence_label is not None:
            return evidence_label

        return _format_firewall_rule_identity(
            identity
        )

    return " | ".join(identity)


def format_change_reference(
    reference: ChangeReference,
    *,
    firewall_rules: tuple[FirewallRuleSnapshot, ...] = (),
) -> str:
    category_label = _CATEGORY_LABELS.get(
        reference.category,
        reference.category,
    )

    identity_label = _format_known_identity(
        reference,
        firewall_rules,
    )

    if not identity_label:
        return category_label

    return f"{category_label} \N{EM DASH} {identity_label}"
