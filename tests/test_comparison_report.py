import unittest

from blacklight.models.comparison import (
    ComparisonStatus,
)
from blacklight.models.local_group import (
    LocalGroupMemberSnapshot,
    LocalGroupSnapshot,
)
from blacklight.models.firewall import (
    FirewallProfileSnapshot,
    FirewallRuleSnapshot,
)
from blacklight.models.run_key import (
    RunKeySnapshot,
)
from blacklight.models.startup_entry import (
    StartupEntrySnapshot,
)
from blacklight.models.service import (
    ServiceSnapshot,
)
from blacklight.models.scheduled_task import (
    ScheduledTaskActionSnapshot,
    ScheduledTaskRepetitionSnapshot,
    ScheduledTaskSnapshot,
    ScheduledTaskTriggerSnapshot,
    ScheduledTaskValueQuerySnapshot,
)
from blacklight.models.wmi_subscription import (
    WmiConsumerPropertySnapshot,
    WmiEventBindingSnapshot,
    WmiEventConsumerSnapshot,
    WmiEventFilterSnapshot,
)
from blacklight.models.network import (
    ListenerExposure,
    ListenerSnapshot,
    NetworkConnectionProfileSnapshot,
)
from blacklight.models.scan import (
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.review import (
    ChangeReference,
    ComparisonReview,
    ReviewAnnotation,
)
from blacklight.reporting.comparison_report import (
    build_comparison_report,
)


def _metadata(
    *,
    scan_id,
    machine_id="machine-compare-001",
    account=r"COMPARE-PC\Tech",
    started="2026-10-02T20:00:00-04:00",
    completed="2026-10-02T20:00:10-04:00",
):
    return ScanMetadata(
        scan_id=scan_id,
        machine_id=machine_id,
        hostname="COMPARE-PC",
        started_at=started,
        completed_at=completed,
        blacklight_version="0.1.0",
        windows_name="Windows 11 Pro",
        windows_version="10.0.26300",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=True,
        user_account=account,
    )


def _member(
    *,
    sid="S-1-5-21-1-2-3-1001",
    name=r"COMPARE-PC\Alex",
    object_class="User",
    source="Local",
):
    return LocalGroupMemberSnapshot(
        member_name=name,
        member_sid=sid,
        object_class=object_class,
        principal_source=source,
    )


def _group(
    *,
    sid="S-1-5-32-544",
    name="Administrators",
    members=(),
    available=True,
    error=None,
):
    return LocalGroupSnapshot(
        group_name=name,
        group_sid=sid,
        description=None,
        members_available=available,
        members=tuple(members),
        member_error=error,
    )


def _scan(
    *,
    scan_id,
    groups,
    tcp_listeners=(),
    network_connection_profiles=(),
    firewall_profiles=(),
    firewall_rules=(),
    run_keys=(),
    startup_entries=(),
    services=(),
    scheduled_tasks=(),
    wmi_event_filters=(),
    wmi_event_consumers=(),
    wmi_event_bindings=(),
    machine_id="machine-compare-001",
    account=r"COMPARE-PC\Tech",
    started="2026-10-02T20:00:00-04:00",
    completed="2026-10-02T20:00:10-04:00",
):
    return ScanSnapshot(
        metadata=_metadata(
            scan_id=scan_id,
            machine_id=machine_id,
            account=account,
            started=started,
            completed=completed,
        ),
        local_groups=groups,
        tcp_listeners=tcp_listeners,
        network_connection_profiles=(
            network_connection_profiles
        ),
        firewall_profiles=firewall_profiles,
        firewall_rules=firewall_rules,
        run_keys=run_keys,
        startup_entries=startup_entries,
        services=services,
        scheduled_tasks=scheduled_tasks,
        wmi_event_filters=wmi_event_filters,
        wmi_event_consumers=wmi_event_consumers,
        wmi_event_bindings=wmi_event_bindings,
    )


def _reports(
    baseline_groups,
    current_groups,
):
    baseline = _scan(
        scan_id="baseline-001",
        groups=baseline_groups,
        account=r"COMPARE-PC\BaselineTech",
        started="2026-10-01T10:00:00-04:00",
        completed="2026-10-01T10:00:10-04:00",
    )

    current = _scan(
        scan_id="current-001",
        groups=current_groups,
        account=r"COMPARE-PC\CurrentTech",
        started="2026-10-02T20:00:00-04:00",
        completed="2026-10-02T20:00:10-04:00",
    )

    return build_comparison_report(
        baseline,
        current,
    )


def _section(document):
    return next(
        section
        for section in document.sections
        if section.title
        == "Privileged Access Changes"
    )


def _section_named(
    document,
    title,
):
    return next(
        section
        for section in document.sections
        if section.title == title
    )


def _fields(section):
    return {
        field.label: field.value
        for field in section.fields
    }


def _table(section, columns):
    return next(
        table
        for table in section.tables
        if table.columns == columns
    )


WMI_FILTER_COLUMNS = (
    "Status",
    "Namespace",
    "Filter",
    "Field",
    "Before",
    "After",
)

WMI_CONSUMER_COLUMNS = (
    "Status",
    "Namespace",
    "Class",
    "Consumer",
    "Field",
    "Before",
    "After",
)

WMI_BINDING_COLUMNS = (
    "Status",
    "Namespace",
    "Filter reference",
    "Consumer reference",
    "Field",
    "Before",
    "After",
)


SCHEDULED_TASK_COLUMNS = (
    "Status",
    "Category",
    "Path",
    "Task",
    "Field",
    "Before",
    "After",
)


SERVICE_COLUMNS = (
    "Status",
    "Category",
    "Service",
    "Field",
    "Before",
    "After",
)


STARTUP_ENTRY_COLUMNS = (
    "Status",
    "Scope",
    "Entry",
    "User SID",
    "Field",
    "Before",
    "After",
)


RUN_KEY_COLUMNS = (
    "Status",
    "Scope",
    "Key",
    "Value",
    "Before data",
    "After data",
    "Changed fields",
)


FIREWALL_RULE_COLUMNS = (
    "Status",
    "Rule",
    "Field",
    "Before",
    "After",
)


FIREWALL_PROFILE_COLUMNS = (
    "Status",
    "Profile",
    "Before enabled",
    "After enabled",
    "Before inbound action",
    "After inbound action",
    "Before outbound action",
    "After outbound action",
    "Before notify on listen",
    "After notify on listen",
    "Before log allowed",
    "After log allowed",
    "Before log blocked",
    "After log blocked",
    "Before log file",
    "After log file",
    "Before log max KB",
    "After log max KB",
    "Before disabled interfaces",
    "After disabled interfaces",
    "Changed fields",
)


NETWORK_PROFILE_COLUMNS = (
    "Status",
    "Interface",
    "Interface index",
    "Before category",
    "After category",
    "Before network",
    "After network",
    "Changed fields",
)


TCP_LISTENER_COLUMNS = (
    "Status",
    "Endpoint",
    "Field",
    "Before",
    "After",
)


MEMBERSHIP_COLUMNS = (
    "Status",
    "Group",
    "Group SID",
    "Principal SID",
    "Before principal",
    "After principal",
    "Before class",
    "After class",
    "Before source",
    "After source",
    "Changed fields",
)

GROUP_COLUMNS = (
    "Status",
    "Group SID",
    "Before group",
    "After group",
    "Changed fields",
)

UNAVAILABLE_COLUMNS = (
    "Group",
    "Group SID",
    "Baseline membership",
    "Current membership",
    "Baseline error",
    "Current error",
)


class ComparisonReportTests(
    unittest.TestCase
):
    def test_duplicate_wake_on_lan_guids_do_not_abort_report(self):
        from dataclasses import replace

        from blacklight.models.wake_on_lan import (
            WakeOnLanAdapterSnapshot,
        )

        adapter = WakeOnLanAdapterSnapshot(
            interface_alias="Ethernet",
            interface_guid="AAAAAAAA-0000-4000-8000-000000000001",
            wake_on_magic_packet="Enabled",
            wake_on_pattern="Disabled",
            power_management_query_status="Succeeded",
        )

        duplicate = replace(
            adapter,
            interface_alias="Ethernet 2",
            interface_guid=adapter.interface_guid.lower(),
        )

        baseline = replace(
            _scan(scan_id="baseline-duplicate-wol", groups=()),
            wake_on_lan_adapters=(adapter,),
        )

        current = replace(
            _scan(scan_id="current-duplicate-wol", groups=()),
            wake_on_lan_adapters=(adapter, duplicate),
        )

        # Ambiguous adapter identity must not abort otherwise
        # valid comparison reporting or invent changes.
        document = build_comparison_report(baseline, current)

        section = _section_named(
            document,
            "Wake-on-LAN Changes",
        )

        fields = _fields(section)

        self.assertEqual(fields["Evidence available"], "No")
        self.assertEqual(
            fields["Changes observed"],
            "Unavailable",
        )
        self.assertEqual(section.tables, ())
        self.assertIn(
            "duplicate",
            " ".join(section.notes).lower(),
        )

        # Other evidence categories must still be reportable.
        self.assertIsNotNone(
            _section_named(document, "TPM Changes"),
        )


    def test_wake_on_lan_report_preserves_partial_evidence(self):
        from dataclasses import replace

        from blacklight.models.scan import CollectionErrorSnapshot
        from blacklight.models.wake_on_lan import (
            WakeOnLanAdapterSnapshot,
        )

        def adapter(alias, guid):
            return WakeOnLanAdapterSnapshot(
                interface_alias=alias,
                interface_guid=guid,
                wake_on_magic_packet="Enabled",
                wake_on_pattern="Disabled",
                power_management_query_status="Succeeded",
            )

        good = adapter(
            "Ethernet",
            "AAAAAAAA-0000-4000-8000-000000000001",
        )
        failed = adapter(
            "USB Ethernet",
            "BBBBBBBB-0000-4000-8000-000000000002",
        )
        old = adapter(
            "Old Adapter",
            "CCCCCCCC-0000-4000-8000-000000000003",
        )

        current_good = replace(
            good,
            interface_alias="Ethernet 2",
            wake_on_magic_packet="Disabled",
        )
        current_failed = replace(
            failed,
            wake_on_magic_packet="Disabled",
            wake_on_pattern="Enabled",
            power_management_query_status="Failed",
        )
        new = adapter(
            "New Adapter",
            "DDDDDDDD-0000-4000-8000-000000000004",
        )

        baseline = replace(
            _scan(scan_id="baseline-wol", groups=()),
            wake_on_lan_adapters=(good, failed, old),
        )

        current = replace(
            _scan(scan_id="current-wol", groups=()),
            wake_on_lan_adapters=(
                new,
                current_failed,
                current_good,
            ),
            collection_errors=(
                CollectionErrorSnapshot(
                    collector="wake_on_lan",
                    error_type="WakeOnLanCollectorError",
                    message="One adapter query failed.",
                ),
            ),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "Wake-on-LAN Changes",
        )
        fields = _fields(section)

        # Partial failure must not erase valid comparisons.
        self.assertEqual(fields["Evidence available"], "Yes")
        self.assertEqual(fields["Collection coverage"], "Partial")
        self.assertEqual(fields["Changes observed"], "1")
        self.assertEqual(fields["Comparisons unavailable"], "2")
        self.assertEqual(fields["Unmatched baseline adapters"], "1")
        self.assertEqual(fields["Unmatched current adapters"], "1")

        table = _table(
            section,
            ("Adapter", "Field", "Before", "After"),
        )
        self.assertEqual(
            table.rows,
            (
                (
                    "Ethernet \u2192 Ethernet 2",
                    "Wake on Magic Packet",
                    "Enabled",
                    "Disabled",
                ),
            ),
        )

        notes = " ".join(section.notes)
        for expected in (
            "USB Ethernet",
            "Old Adapter",
            "New Adapter",
        ):
            with self.subTest(evidence=expected):
                self.assertIn(expected, notes)

        # Conflicting values from the failed adapter must
        # never appear as confirmed configuration changes.
        self.assertNotIn("USB Ethernet", str(table.rows))


    def test_virtualization_partial_collection_preserves_valid_changes(self):
        from dataclasses import replace

        from blacklight.models.scan import CollectionErrorSnapshot
        from blacklight.models.virtualization import (
            VirtualizationSnapshot,
        )

        baseline_evidence = VirtualizationSnapshot(
            hypervisor_present=False,
            virtualization_firmware_enabled=True,
            vm_monitor_mode_extensions=True,
            vbs_status=1,
            computer_system_query_status="Succeeded",
            processor_query_status="Succeeded",
            device_guard_query_status="Succeeded",
        )

        current_evidence = replace(
            baseline_evidence,
            hypervisor_present=True,
            virtualization_firmware_enabled=False,
            vm_monitor_mode_extensions=False,
            vbs_status=2,
            processor_query_status="Failed",
        )

        baseline = replace(
            _scan(scan_id="baseline-partial-vbs", groups=()),
            virtualization=baseline_evidence,
        )

        current = replace(
            _scan(scan_id="current-partial-vbs", groups=()),
            virtualization=current_evidence,
            collection_errors=(
                CollectionErrorSnapshot(
                    collector="virtualization",
                    error_type="VirtualizationCollectorError",
                    message="One or more CIM queries failed.",
                ),
            ),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "Virtualization & VBS Changes",
        )

        fields = _fields(section)

        # A failed processor query must not erase valid
        # observations from independent CIM sources.
        self.assertEqual(fields["Evidence available"], "Yes")
        self.assertEqual(fields["Collection coverage"], "Partial")
        self.assertEqual(fields["Changes observed"], "2")
        self.assertEqual(fields["Comparisons unavailable"], "2")

        table = _table(
            section,
            ("Field", "Before", "After"),
        )

        self.assertEqual(
            table.rows,
            (
                ("Hypervisor present", "No", "Yes"),
                ("VBS status", "1", "2"),
            ),
        )

        # Processor observations are unavailable, not changes.
        notes = " ".join(section.notes)
        self.assertIn("Processor query status", notes)
        self.assertIn("Failed", notes)


    def test_virtualization_comparison_reports_changes_and_failed_queries(self):
        from dataclasses import replace

        from blacklight.models.virtualization import (
            VirtualizationSnapshot,
        )

        # Synthetic evidence; no Windows queries are executed.
        baseline = replace(
            _scan(scan_id="baseline-virtualization", groups=()),
            virtualization=VirtualizationSnapshot(
                hypervisor_present=False,
                virtualization_firmware_enabled=True,
                vm_monitor_mode_extensions=True,
                vbs_status=1,
                computer_system_query_status="Succeeded",
                processor_query_status="Succeeded",
                device_guard_query_status="Succeeded",
            ),
        )

        current = replace(
            _scan(scan_id="current-virtualization", groups=()),
            virtualization=VirtualizationSnapshot(
                hypervisor_present=True,
                virtualization_firmware_enabled=False,
                vm_monitor_mode_extensions=False,
                vbs_status=2,
                computer_system_query_status="Succeeded",
                processor_query_status="Failed",
                device_guard_query_status="Succeeded",
            ),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "Virtualization & VBS Changes",
        )
        fields = _fields(section)

        self.assertEqual(fields["Evidence available"], "Yes")
        self.assertEqual(fields["Changes observed"], "2")
        self.assertEqual(fields["Comparisons unavailable"], "2")

        table = _table(
            section,
            ("Field", "Before", "After"),
        )

        self.assertEqual(
            table.rows,
            (
                ("Hypervisor present", "No", "Yes"),
                ("VBS status", "1", "2"),
            ),
        )

        notes = " ".join(section.notes)
        self.assertIn(
            "Virtualization enabled in firmware",
            notes,
        )
        self.assertIn(
            "VM monitor mode extensions",
            notes,
        )

        # A failed processor query cannot establish either
        # processor-related change, even with stored values.
        self.assertNotIn(
            "Processor query status",
            str(table.rows),
        )


    def test_tpm_comparison_reports_confirmed_and_unknown_values(self):
        from dataclasses import replace

        from blacklight.models.tpm import TpmSnapshot

        # Fictional TPM evidence; no hardware interactions.
        baseline = replace(
            _scan(scan_id="baseline-tpm", groups=()),
            tpm=TpmSnapshot(
                present=True,
                spec_version="2.0",
                ready=True,
                restart_pending=False,
                physical_presence_request=0,
            ),
        )

        current = replace(
            _scan(scan_id="current-tpm", groups=()),
            tpm=TpmSnapshot(
                present=None,
                spec_version="2.0",
                ready=False,
                restart_pending=False,
                physical_presence_request=5,
            ),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(document, "TPM Changes")
        fields = _fields(section)

        self.assertEqual(fields["Evidence available"], "Yes")
        self.assertEqual(fields["Changes observed"], "2")
        self.assertEqual(fields["Comparisons unavailable"], "1")

        table = _table(
            section,
            ("Field", "Before", "After"),
        )

        self.assertEqual(
            table.rows,
            (
                ("TPM ready", "Yes", "No"),
                ("Physical presence request", "0", "5"),
            ),
        )

        # Unknown TPM presence cannot establish a change.
        self.assertIn(
            "TPM present",
            " ".join(section.notes),
        )


    def test_firmware_comparison_reports_confirmed_and_unknown_values(self):
        from dataclasses import replace

        from blacklight.models.platform_firmware import (
            PlatformFirmwareSnapshot,
        )

        baseline = replace(
            _scan(scan_id="baseline-firmware", groups=()),
            platform_firmware=PlatformFirmwareSnapshot(
                bios_manufacturer="Example Vendor",
                bios_version="TEST-A1",
                bios_release_date="2026-01-01",
                boot_mode=None,
                secure_boot_enabled=True,
            ),
        )

        current = replace(
            _scan(scan_id="current-firmware", groups=()),
            platform_firmware=PlatformFirmwareSnapshot(
                bios_manufacturer="Example Vendor",
                bios_version="TEST-A2",
                bios_release_date="2026-01-01",
                boot_mode="UEFI",
                secure_boot_enabled=False,
            ),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "BIOS / UEFI & Secure Boot Changes",
        )

        fields = _fields(section)

        self.assertEqual(fields["Evidence available"], "Yes")
        self.assertEqual(fields["Changes observed"], "2")
        self.assertEqual(fields["Comparisons unavailable"], "1")

        table = _table(
            section,
            ("Field", "Before", "After"),
        )

        self.assertEqual(
            table.rows,
            (
                ("BIOS version", "TEST-A1", "TEST-A2"),
                ("Secure Boot enabled", "Yes", "No"),
            ),
        )

        # Missing baseline evidence cannot establish a
        # boot-mode change and must be disclosed.
        self.assertIn(
            "boot mode",
            " ".join(section.notes).lower(),
        )


    def test_missing_platform_security_snapshots_are_unavailable(self):
        from dataclasses import replace

        from blacklight.models.platform_firmware import (
            PlatformFirmwareSnapshot,
        )
        from blacklight.models.tpm import TpmSnapshot
        from blacklight.models.virtualization import (
            VirtualizationSnapshot,
        )

        baseline = _scan(scan_id="legacy-baseline", groups=())
        current = _scan(scan_id="legacy-current", groups=())

        cases = (
            (
                "BIOS / UEFI & Secure Boot Changes",
                "platform_firmware",
                PlatformFirmwareSnapshot(
                    bios_manufacturer="Example Vendor",
                    bios_version="TEST-A1",
                    bios_release_date=None,
                ),
            ),
            (
                "TPM Changes",
                "tpm",
                TpmSnapshot(
                    present=True,
                    spec_version="2.0",
                    ready=True,
                    restart_pending=False,
                    physical_presence_request=0,
                ),
            ),
            (
                "Virtualization & VBS Changes",
                "virtualization",
                VirtualizationSnapshot(
                    hypervisor_present=False,
                ),
            ),
            (
                "Wake-on-LAN Changes",
                "wake_on_lan_adapters",
                (),
            ),
        )

        for title, attribute, evidence in cases:
            # Neither scan contains the new evidence, or
            # only one side contains it.
            scenarios = (
                ("both missing", baseline, current),
                (
                    "baseline only",
                    replace(baseline, **{attribute: evidence}),
                    current,
                ),
                (
                    "current only",
                    baseline,
                    replace(current, **{attribute: evidence}),
                ),
            )

            for scenario, before, after in scenarios:
                with self.subTest(section=title, scenario=scenario):
                    document = build_comparison_report(before, after)
                    section = _section_named(document, title)
                    fields = _fields(section)

                    self.assertEqual(
                        fields["Evidence available"],
                        "No",
                    )
                    self.assertEqual(
                        fields["Changes observed"],
                        "Unavailable",
                    )
                    self.assertEqual(section.tables, ())


    def test_platform_security_comparison_sections_and_group(self):
        # Both scans are synthetic and predate platform evidence.
        # The comparison structure must remain available.
        document = _reports((), ())

        expected_sections = (
            "BIOS / UEFI & Secure Boot Changes",
            "TPM Changes",
            "Virtualization & VBS Changes",
            "Wake-on-LAN Changes",
        )

        groups = {
            group.title: group.section_titles
            for group in document.groups
        }

        self.assertIn(
            "Platform Security & Firmware",
            groups,
        )
        self.assertEqual(
            groups["Platform Security & Firmware"],
            expected_sections,
        )

        actual_sections = {
            section.title
            for section in document.sections
        }

        for title in expected_sections:
            with self.subTest(section=title):
                self.assertIn(title, actual_sections)


    def test_builds_comparison_document(self):
        document = _reports(
            (),
            (),
        )

        self.assertEqual(
            document.title,
            (
                "Blacklight Windows "
                "Post-Compromise Configuration Comparison"
            ),
        )

        self.assertEqual(
            tuple(
                section.title
                for section in document.sections
            ),
            (
                "Comparison Identity",
                "BIOS / UEFI & Secure Boot Changes",
                "TPM Changes",
                "Virtualization & VBS Changes",
                "Wake-on-LAN Changes",
                "TCP Listener Changes",
                "Network Connection Profile Changes",
                "Firewall Profile Changes",
                "Firewall Rule Changes",
                "Service Changes",
                "Scheduled Task Changes",
                "WMI Subscription Changes",
                "Run Key Changes",
                "Startup Entry Changes",
                "Privileged Access Changes",
                "Remote Access - OpenSSH",
                "Remote Access - RDP",
                (
                    "Remote Access - WinRM / "
                    "PowerShell Remoting"
                ),
                "Technician Review",
            ),
        )

    def test_groups_sections_for_navigation(self):
        document = _reports(
            (),
            (),
        )

        self.assertEqual(
            tuple(
                (
                    group.title,
                    group.section_titles,
                )
                for group in document.groups
            ),
            (
                (
                    "Overview",
                    (
                        "Comparison Identity",
                    ),
                ),
                (
                    "Platform Security & Firmware",
                    (
                        "BIOS / UEFI & Secure Boot Changes",
                        "TPM Changes",
                        "Virtualization & VBS Changes",
                        "Wake-on-LAN Changes",
                    ),
                ),
                (
                    "Network & Firewall",
                    (
                        "TCP Listener Changes",
                        "Network Connection Profile Changes",
                        "Firewall Profile Changes",
                        "Firewall Rule Changes",
                    ),
                ),
                (
                "Services & Persistence",
                (
                    "Service Changes",
                    "Scheduled Task Changes",
                    "WMI Subscription Changes",
                    "Run Key Changes",
                    "Startup Entry Changes",
                ),
            ),
            (
                    "Remote Access",
                    (
                        "Remote Access - OpenSSH",
                        "Remote Access - RDP",
                        (
                            "Remote Access - WinRM / "
                            "PowerShell Remoting"
                        ),
                    ),
                ),
                (
                    "Access & Security",
                    (
                        "Privileged Access Changes",
                    ),
                ),
                (
                    "Technician Review",
                    (
                        "Technician Review",
                    ),
                ),
            ),
        )

        grouped_section_titles = tuple(
            section_title
            for group in document.groups
            for section_title in group.section_titles
        )

        report_section_titles = tuple(
            section.title
            for section in document.sections
        )

        self.assertEqual(
            len(grouped_section_titles),
            len(report_section_titles),
        )

        self.assertCountEqual(
            grouped_section_titles,
            report_section_titles,
        )

    def test_different_machine_is_rejected(self):
        baseline = _scan(
            scan_id="baseline",
            groups=(),
            machine_id="machine-one",
        )

        current = _scan(
            scan_id="current",
            groups=(),
            machine_id="machine-two",
        )

        with self.assertRaises(ValueError):
            build_comparison_report(
                baseline,
                current,
            )

    def test_identity_preserves_scan_context(self):
        document = _reports(
            (),
            (),
        )

        section = document.sections[0]

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values[
                "Baseline observed under account"
            ],
            r"COMPARE-PC\BaselineTech",
        )
        self.assertEqual(
            values[
                "Current observed under account"
            ],
            r"COMPARE-PC\CurrentTech",
        )
        self.assertEqual(
            values["Baseline completed"],
            "2026-10-01T10:00:10-04:00",
        )
        self.assertEqual(
            values["Current completed"],
            "2026-10-02T20:00:10-04:00",
        )

    def test_unavailable_baseline_evidence_is_explicit(
        self,
    ):
        section = _section(
            _reports(
                None,
                (),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields["Evidence available"],
            "No",
        )
        self.assertEqual(
            fields["Direct membership changes"],
            "Unavailable",
        )
        self.assertEqual(
            section.tables,
            (),
        )

    def test_unavailable_current_evidence_is_explicit(
        self,
    ):
        section = _section(
            _reports(
                (),
                None,
            )
        )

        self.assertEqual(
            _fields(section)[
                "Evidence available"
            ],
            "No",
        )

        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )

    def test_unchanged_membership_produces_zero_changes(
        self,
    ):
        group = _group(
            members=(_member(),)
        )

        section = _section(
            _reports(
                (group,),
                (group,),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields["Group changes"],
            "0",
        )
        self.assertEqual(
            fields["Direct membership changes"],
            "0",
        )
        self.assertEqual(
            section.tables,
            (),
        )

    def test_added_member_uses_not_present_before(
        self,
    ):
        baseline_group = _group()

        member = _member()

        current_group = _group(
            members=(member,)
        )

        section = _section(
            _reports(
                (baseline_group,),
                (current_group,),
            )
        )

        table = _table(
            section,
            MEMBERSHIP_COLUMNS,
        )

        row = table.rows[0]

        self.assertEqual(
            row[0],
            ComparisonStatus.ADDED.value,
        )
        self.assertEqual(
            row[3],
            member.member_sid,
        )
        self.assertEqual(
            row[4],
            "Not present",
        )
        self.assertEqual(
            row[5],
            member.member_name,
        )

    def test_removed_member_uses_not_present_after(
        self,
    ):
        member = _member()

        baseline_group = _group(
            members=(member,)
        )

        current_group = _group()

        section = _section(
            _reports(
                (baseline_group,),
                (current_group,),
            )
        )

        row = _table(
            section,
            MEMBERSHIP_COLUMNS,
        ).rows[0]

        self.assertEqual(
            row[0],
            ComparisonStatus.REMOVED.value,
        )
        self.assertEqual(
            row[4],
            member.member_name,
        )
        self.assertEqual(
            row[5],
            "Not present",
        )

    def test_modified_member_preserves_before_and_after(
        self,
    ):
        baseline_member = _member(
            name=r"DOMAIN\OldName",
            source="ActiveDirectory",
        )

        current_member = _member(
            name=r"DOMAIN\NewName",
            source="Local",
        )

        section = _section(
            _reports(
                (
                    _group(
                        members=(
                            baseline_member,
                        )
                    ),
                ),
                (
                    _group(
                        members=(
                            current_member,
                        )
                    ),
                ),
            )
        )

        row = _table(
            section,
            MEMBERSHIP_COLUMNS,
        ).rows[0]

        self.assertEqual(
            row[0],
            ComparisonStatus.MODIFIED.value,
        )
        self.assertEqual(
            row[4],
            r"DOMAIN\OldName",
        )
        self.assertEqual(
            row[5],
            r"DOMAIN\NewName",
        )
        self.assertEqual(
            row[8],
            "ActiveDirectory",
        )
        self.assertEqual(
            row[9],
            "Local",
        )
        self.assertIn(
            "member_name",
            row[10],
        )
        self.assertIn(
            "principal_source",
            row[10],
        )

    def test_group_rename_is_modified_group_change(
        self,
    ):
        baseline_group = _group(
            name="Administrators",
        )

        current_group = _group(
            name="Administrateurs",
        )

        section = _section(
            _reports(
                (baseline_group,),
                (current_group,),
            )
        )

        row = _table(
            section,
            GROUP_COLUMNS,
        ).rows[0]

        self.assertEqual(
            row[0],
            ComparisonStatus.MODIFIED.value,
        )
        self.assertEqual(
            row[1],
            "S-1-5-32-544",
        )
        self.assertEqual(
            row[2],
            "Administrators",
        )
        self.assertEqual(
            row[3],
            "Administrateurs",
        )

    def test_unavailable_membership_is_not_reported_as_removal(
        self,
    ):
        member = _member()

        baseline_group = _group(
            members=(member,)
        )

        current_group = _group(
            available=False,
            error="Access denied.",
        )

        section = _section(
            _reports(
                (baseline_group,),
                (current_group,),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields["Direct membership changes"],
            "0",
        )
        self.assertEqual(
            fields[
                "Membership queries unavailable"
            ],
            "1",
        )

        table = _table(
            section,
            UNAVAILABLE_COLUMNS,
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Administrators",
                    "S-1-5-32-544",
                    "Available",
                    "Unavailable",
                    "?",
                    "Access denied.",
                ),
            ),
        )

        self.assertIn(
            (
                "Unavailable membership evidence "
                "was not interpreted as a removal."
            ),
            section.notes,
        )

    def test_domain_group_remains_direct_principal(
        self,
    ):
        domain_group = _member(
            sid="S-1-5-21-9-8-7-2001",
            name=r"DOMAIN\IT-Admins",
            object_class="Group",
            source="ActiveDirectory",
        )

        section = _section(
            _reports(
                (_group(),),
                (
                    _group(
                        members=(
                            domain_group,
                        )
                    ),
                ),
            )
        )

        row = _table(
            section,
            MEMBERSHIP_COLUMNS,
        ).rows[0]

        self.assertEqual(
            row[5],
            r"DOMAIN\IT-Admins",
        )
        self.assertEqual(
            row[7],
            "Group",
        )
        self.assertEqual(
            row[9],
            "ActiveDirectory",
        )

        self.assertIn(
            (
                "Only direct local group membership "
                "is compared. Nested domain "
                "membership is not expanded."
            ),
            section.notes,
        )

    def test_non_privileged_group_is_ignored(
        self,
    ):
        users_before = _group(
            sid="S-1-5-32-545",
            name="Users",
        )

        users_after = _group(
            sid="S-1-5-32-545",
            name="Users",
            members=(_member(),),
        )

        section = _section(
            _reports(
                (users_before,),
                (users_after,),
            )
        )

        fields = _fields(section)

        self.assertEqual(
            fields["Group changes"],
            "0",
        )
        self.assertEqual(
            fields["Direct membership changes"],
            "0",
        )
        self.assertEqual(
            section.tables,
            (),
        )


    def test_tcp_listener_changes_include_before_after_evidence(
        self,
    ):
        baseline_listener = ListenerSnapshot(
            local_address="0.0.0.0",
            local_port=8443,
            exposure=(
                ListenerExposure.ALL_INTERFACES
            ),
            process_name="oldsvc",
            process_path=r"C:\Old\svc.exe",
            process_user_sid="S-1-5-18",
            services=("OldSvc",),
        )

        current_listener = ListenerSnapshot(
            local_address="0.0.0.0",
            local_port=8443,
            exposure=(
                ListenerExposure.SPECIFIC_INTERFACE
            ),
            process_name="newsvc",
            process_path=r"C:\New\svc.exe",
            process_user_sid="S-1-5-18",
            services=("NewSvc",),
        )

        baseline = _scan(
            scan_id="baseline-listener",
            groups=(),
            tcp_listeners=(
                baseline_listener,
            ),
        )

        current = _scan(
            scan_id="current-listener",
            groups=(),
            tcp_listeners=(
                current_listener,
            ),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "TCP Listener Changes",
        )

        self.assertEqual(
            _fields(section),
            {
                "Evidence available": "Yes",
                "Changes observed": "1",
            },
        )

        table = _table(
            section,
            TCP_LISTENER_COLUMNS,
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Modified",
                    "0.0.0.0:8443",
                    "Exposure",
                    "All Interfaces",
                    "Specific Interface",
                ),
                (
                    "Modified",
                    "0.0.0.0:8443",
                    "Process",
                    "oldsvc",
                    "newsvc",
                ),
                (
                    "Modified",
                    "0.0.0.0:8443",
                    "Process path",
                    r"C:\Old\svc.exe",
                    r"C:\New\svc.exe",
                ),
                (
                    "Modified",
                    "0.0.0.0:8443",
                    "Services",
                    "OldSvc",
                    "NewSvc",
                ),
            ),
        )


    def test_tcp_listener_added_and_removed_report_presence_only(
        self,
    ):
        removed_listener = ListenerSnapshot(
            local_address="0.0.0.0",
            local_port=135,
            exposure=ListenerExposure.ALL_INTERFACES,
            process_name="svchost",
        )

        added_listener = ListenerSnapshot(
            local_address="127.0.0.1",
            local_port=37211,
            exposure=ListenerExposure.LOOPBACK_ONLY,
            process_name="example",
        )

        baseline = _scan(
            scan_id="baseline-listener-presence",
            groups=(),
            tcp_listeners=(
                removed_listener,
            ),
        )

        current = _scan(
            scan_id="current-listener-presence",
            groups=(),
            tcp_listeners=(
                added_listener,
            ),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "TCP Listener Changes",
        )

        table = _table(
            section,
            TCP_LISTENER_COLUMNS,
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Removed",
                    "0.0.0.0:135",
                    "Listener presence",
                    "Observed",
                    "Not observed",
                ),
                (
                    "Added",
                    "127.0.0.1:37211",
                    "Listener presence",
                    "Not observed",
                    "Observed",
                ),
            ),
        )


    def test_network_profile_changes_include_before_after_evidence(
        self,
    ):
        baseline_profile = (
            NetworkConnectionProfileSnapshot(
                interface_alias="Ethernet",
                interface_index=7,
                network_category="Public",
                network_name="Shop Network",
            )
        )

        current_profile = (
            NetworkConnectionProfileSnapshot(
                interface_alias="Ethernet",
                interface_index=7,
                network_category="Private",
                network_name="Shop LAN",
            )
        )

        baseline = _scan(
            scan_id="baseline-network-profile",
            groups=(),
            network_connection_profiles=(
                baseline_profile,
            ),
        )

        current = _scan(
            scan_id="current-network-profile",
            groups=(),
            network_connection_profiles=(
                current_profile,
            ),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "Network Connection Profile Changes",
        )

        self.assertEqual(
            _fields(section),
            {
                "Evidence available": "Yes",
                "Changes observed": "1",
            },
        )

        table = _table(
            section,
            NETWORK_PROFILE_COLUMNS,
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Modified",
                    "Ethernet",
                    "7",
                    "Public",
                    "Private",
                    "Shop Network",
                    "Shop LAN",
                    "network_category, network_name",
                ),
            ),
        )


    def test_firewall_profile_changes_include_before_after_evidence(
        self,
    ):
        baseline_profile = FirewallProfileSnapshot(
            profile_name="Public",
            enabled=True,
            default_inbound_action="Block",
            default_outbound_action="Allow",
            notify_on_listen=True,
            log_allowed=False,
            log_blocked=False,
            log_file_name=r"C:\Windows\pfirewall.log",
            log_max_size_kilobytes=4096,
            disabled_interface_aliases=("Wi-Fi",),
        )

        current_profile = FirewallProfileSnapshot(
            profile_name="Public",
            enabled=False,
            default_inbound_action="Block",
            default_outbound_action="Block",
            notify_on_listen=True,
            log_allowed=False,
            log_blocked=True,
            log_file_name=r"C:\Windows\pfirewall.log",
            log_max_size_kilobytes=4096,
            disabled_interface_aliases=("Ethernet",),
        )

        baseline = _scan(
            scan_id="baseline-firewall-profile",
            groups=(),
            firewall_profiles=(baseline_profile,),
        )

        current = _scan(
            scan_id="current-firewall-profile",
            groups=(),
            firewall_profiles=(current_profile,),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "Firewall Profile Changes",
        )

        self.assertEqual(
            _fields(section),
            {
                "Evidence available": "Yes",
                "Changes observed": "1",
            },
        )

        table = _table(
            section,
            FIREWALL_PROFILE_COLUMNS,
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Modified",
                    "Public",
                    "Yes",
                    "No",
                    "Block",
                    "Block",
                    "Allow",
                    "Block",
                    "Yes",
                    "Yes",
                    "No",
                    "No",
                    "No",
                    "Yes",
                    r"C:\Windows\pfirewall.log",
                    r"C:\Windows\pfirewall.log",
                    "4096",
                    "4096",
                    "Wi-Fi",
                    "Ethernet",
                    (
                        "enabled, default_outbound_action, "
                        "log_blocked, "
                        "disabled_interface_aliases"
                    ),
                ),
            ),
        )


    def test_firewall_rule_changes_include_field_level_evidence(
        self,
    ):
        baseline_rule = FirewallRuleSnapshot(
            rule_name="AllowWeb",
            display_name="Allow Web",
            direction="Inbound",
            action="Allow",
            enabled=True,
            profiles=("Public",),
            protocol="TCP",
            local_ports=("443",),
            remote_addresses=("LocalSubnet",),
        )

        current_rule = FirewallRuleSnapshot(
            rule_name="AllowWeb",
            display_name="Allow Web",
            direction="Inbound",
            action="Allow",
            enabled=False,
            profiles=("Public",),
            protocol="TCP",
            local_ports=("443",),
            remote_addresses=("Any",),
        )

        baseline = _scan(
            scan_id="baseline-firewall-rule",
            groups=(),
            firewall_rules=(baseline_rule,),
        )

        current = _scan(
            scan_id="current-firewall-rule",
            groups=(),
            firewall_rules=(current_rule,),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "Firewall Rule Changes",
        )

        self.assertEqual(
            _fields(section),
            {
                "Evidence available": "Yes",
                "Changes observed": "1",
            },
        )

        table = _table(
            section,
            FIREWALL_RULE_COLUMNS,
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Modified",
                    "AllowWeb",
                    "Enabled",
                    "Yes",
                    "No",
                ),
                (
                    "Modified",
                    "AllowWeb",
                    "Remote addresses",
                    "LocalSubnet",
                    "Any",
                ),
            ),
        )


    def test_firewall_rule_added_removed_use_presence_evidence(
        self,
    ):
        removed_rule = FirewallRuleSnapshot(
            rule_name="OldRule",
            display_name="Old Rule",
            direction="Inbound",
            action="Allow",
            enabled=True,
        )

        added_rule = FirewallRuleSnapshot(
            rule_name="NewRule",
            display_name="New Rule",
            direction="Outbound",
            action="Block",
            enabled=True,
        )

        baseline = _scan(
            scan_id="baseline-firewall-presence",
            groups=(),
            firewall_rules=(removed_rule,),
        )

        current = _scan(
            scan_id="current-firewall-presence",
            groups=(),
            firewall_rules=(added_rule,),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "Firewall Rule Changes",
        )

        self.assertEqual(
            _fields(section),
            {
                "Evidence available": "Yes",
                "Changes observed": "2",
            },
        )

        table = _table(
            section,
            FIREWALL_RULE_COLUMNS,
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Added",
                    "NewRule",
                    "Rule presence",
                    "Not observed",
                    "Observed",
                ),
                (
                    "Removed",
                    "OldRule",
                    "Rule presence",
                    "Observed",
                    "Not observed",
                ),
            ),
        )


    def test_run_key_changes_include_before_after_evidence(
        self,
    ):
        baseline_entry = RunKeySnapshot(
            scope="Machine",
            key_name="Run",
            value_name="ExamplePersistence",
            value_data=r"C:\Old\example.exe",
            value_type="REG_SZ",
            registry_view="64-bit",
        )

        current_entry = RunKeySnapshot(
            scope="Machine",
            key_name="Run",
            value_name="ExamplePersistence",
            value_data=r"C:\New\example.exe",
            value_type="REG_SZ",
            registry_view="64-bit",
        )

        baseline = _scan(
            scan_id="baseline-run-key",
            groups=(),
            run_keys=(baseline_entry,),
        )

        current = _scan(
            scan_id="current-run-key",
            groups=(),
            run_keys=(current_entry,),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "Run Key Changes",
        )

        self.assertEqual(
            _fields(section),
            {
                "Evidence available": "Yes",
                "Changes observed": "1",
            },
        )

        table = _table(
            section,
            RUN_KEY_COLUMNS,
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Modified",
                    "Machine",
                    "Run",
                    "ExamplePersistence",
                    r"C:\Old\example.exe",
                    r"C:\New\example.exe",
                    "value_data",
                ),
            ),
        )


    def test_startup_entry_changes_include_field_level_evidence(
        self,
    ):
        baseline_entry = StartupEntrySnapshot(
            scope="User",
            folder_path=r"C:\Users\Example\AppData\Roaming"
                        r"\Microsoft\Windows\Start Menu"
                        r"\Programs\Startup",
            entry_name="Example.lnk",
            entry_path=r"C:\Users\Example\AppData\Roaming"
                       r"\Microsoft\Windows\Start Menu"
                       r"\Programs\Startup\Example.lnk",
            extension=".lnk",
            user_sid="S-1-5-21-1000",
            shortcut_target=r"C:\Old\example.exe",
            shortcut_arguments="--old",
            shortcut_working_directory=r"C:\Old",
        )

        current_entry = StartupEntrySnapshot(
            scope="User",
            folder_path=r"C:\Users\Example\AppData\Roaming"
                        r"\Microsoft\Windows\Start Menu"
                        r"\Programs\Startup",
            entry_name="Example.lnk",
            entry_path=r"C:\Users\Example\AppData\Roaming"
                       r"\Microsoft\Windows\Start Menu"
                       r"\Programs\Startup\Example.lnk",
            extension=".lnk",
            user_sid="S-1-5-21-1000",
            shortcut_target=r"C:\New\example.exe",
            shortcut_arguments="--new",
            shortcut_working_directory=r"C:\Old",
        )

        baseline = _scan(
            scan_id="baseline-startup-entry",
            groups=(),
            startup_entries=(baseline_entry,),
        )

        current = _scan(
            scan_id="current-startup-entry",
            groups=(),
            startup_entries=(current_entry,),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "Startup Entry Changes",
        )

        self.assertEqual(
            _fields(section),
            {
                "Evidence available": "Yes",
                "Changes observed": "1",
            },
        )

        table = _table(
            section,
            STARTUP_ENTRY_COLUMNS,
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Modified",
                    "User",
                    baseline_entry.entry_path,
                    "S-1-5-21-1000",
                    "Shortcut target",
                    r"C:\Old\example.exe",
                    r"C:\New\example.exe",
                ),
                (
                    "Modified",
                    "User",
                    baseline_entry.entry_path,
                    "S-1-5-21-1000",
                    "Shortcut arguments",
                    "--old",
                    "--new",
                ),
            ),
        )


    def test_service_changes_distinguish_configuration_and_runtime(
        self,
    ):
        baseline_configuration = ServiceSnapshot(
            service_name="ExampleConfigService",
            display_name="Example Config Service",
            state="Running",
            start_mode="Manual",
            path_name=r"C:\Example\config.exe",
            start_name="LocalSystem",
            service_type="Own Process",
            process_id=100,
        )

        current_configuration = ServiceSnapshot(
            service_name="ExampleConfigService",
            display_name="Example Config Service",
            state="Running",
            start_mode="Auto",
            path_name=r"C:\Example\config.exe",
            start_name="LocalSystem",
            service_type="Own Process",
            process_id=200,
        )

        baseline_runtime = ServiceSnapshot(
            service_name="ExampleRuntimeService",
            display_name="Example Runtime Service",
            state="Stopped",
            start_mode="Manual",
            path_name=r"C:\Example\runtime.exe",
            start_name="LocalSystem",
            service_type="Own Process",
            process_id=0,
        )

        current_runtime = ServiceSnapshot(
            service_name="ExampleRuntimeService",
            display_name="Example Runtime Service",
            state="Running",
            start_mode="Manual",
            path_name=r"C:\Example\runtime.exe",
            start_name="LocalSystem",
            service_type="Own Process",
            process_id=300,
        )

        baseline = _scan(
            scan_id="baseline-services",
            groups=(),
            services=(
                baseline_configuration,
                baseline_runtime,
            ),
        )

        current = _scan(
            scan_id="current-services",
            groups=(),
            services=(
                current_configuration,
                current_runtime,
            ),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "Service Changes",
        )

        self.assertEqual(
            _fields(section),
            {
                "Evidence available": "Yes",
                "Services changed": "2",
                "Configuration changes": "1",
                "Runtime-only changes": "1",
            },
        )

        table = _table(
            section,
            SERVICE_COLUMNS,
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Modified",
                    "Configuration",
                    "ExampleConfigService",
                    "Start mode",
                    "Manual",
                    "Auto",
                ),
                (
                    "Modified",
                    "Runtime only",
                    "ExampleRuntimeService",
                    "State",
                    "Stopped",
                    "Running",
                ),
            ),
        )


    def test_scheduled_task_trigger_change_reports_only_changed_property(
        self,
    ):
        baseline_task = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="TriggerTask",
            triggers=(
                ScheduledTaskTriggerSnapshot(
                    trigger_type=(
                        "MSFT_TaskLogonTrigger"
                    ),
                    enabled=True,
                    user_id="UserA",
                ),
            ),
        )

        current_task = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="TriggerTask",
            triggers=(
                ScheduledTaskTriggerSnapshot(
                    trigger_type=(
                        "MSFT_TaskLogonTrigger"
                    ),
                    enabled=True,
                    user_id="UserB",
                ),
            ),
        )

        baseline = _scan(
            scan_id="baseline-scheduled-trigger",
            groups=(),
            scheduled_tasks=(
                baseline_task,
            ),
        )

        current = _scan(
            scan_id="current-scheduled-trigger",
            groups=(),
            scheduled_tasks=(
                current_task,
            ),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "Scheduled Task Changes",
        )

        table = _table(
            section,
            SCHEDULED_TASK_COLUMNS,
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Modified",
                    "Configuration",
                    "\\Example\\",
                    "TriggerTask",
                    "Trigger 1 - User ID",
                    "UserA",
                    "UserB",
                ),
            ),
        )

        self.assertNotIn(
            "ScheduledTaskTriggerSnapshot",
            str(table.rows),
        )


    def test_scheduled_task_trigger_change_reports_multiple_changed_properties(
        self,
    ):
        baseline_task = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="TriggerTask",
            triggers=(
                ScheduledTaskTriggerSnapshot(
                    trigger_type="MSFT_TaskTimeTrigger",
                    enabled=True,
                    start_boundary="2026-11-01T08:00:00",
                    random_delay="PT1H",
                ),
            ),
        )

        current_task = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="TriggerTask",
            triggers=(
                ScheduledTaskTriggerSnapshot(
                    trigger_type="MSFT_TaskTimeTrigger",
                    enabled=True,
                    start_boundary="2026-11-01T09:00:00",
                    random_delay="PT2H",
                ),
            ),
        )

        baseline = _scan(
            scan_id="baseline-scheduled-trigger-multiple",
            groups=(),
            scheduled_tasks=(baseline_task,),
        )

        current = _scan(
            scan_id="current-scheduled-trigger-multiple",
            groups=(),
            scheduled_tasks=(current_task,),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "Scheduled Task Changes",
        )

        table = _table(
            section,
            SCHEDULED_TASK_COLUMNS,
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Modified",
                    "Configuration",
                    "\\Example\\",
                    "TriggerTask",
                    "Trigger 1 - Start boundary",
                    "2026-11-01T08:00:00",
                    "2026-11-01T09:00:00",
                ),
                (
                    "Modified",
                    "Configuration",
                    "\\Example\\",
                    "TriggerTask",
                    "Trigger 1 - Random delay",
                    "PT1H",
                    "PT2H",
                ),
            ),
        )


    def test_scheduled_task_trigger_change_reports_repetition_property(
        self,
    ):
        baseline_task = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="RepeatTask",
            triggers=(
                ScheduledTaskTriggerSnapshot(
                    trigger_type="MSFT_TaskTimeTrigger",
                    repetition=ScheduledTaskRepetitionSnapshot(
                        interval="PT15M",
                        duration="PT4H",
                        stop_at_duration_end=False,
                    ),
                ),
            ),
        )

        current_task = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="RepeatTask",
            triggers=(
                ScheduledTaskTriggerSnapshot(
                    trigger_type="MSFT_TaskTimeTrigger",
                    repetition=ScheduledTaskRepetitionSnapshot(
                        interval="PT30M",
                        duration="PT4H",
                        stop_at_duration_end=False,
                    ),
                ),
            ),
        )

        baseline = _scan(
            scan_id="baseline-scheduled-repetition",
            groups=(),
            scheduled_tasks=(baseline_task,),
        )

        current = _scan(
            scan_id="current-scheduled-repetition",
            groups=(),
            scheduled_tasks=(current_task,),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "Scheduled Task Changes",
        )

        table = _table(
            section,
            SCHEDULED_TASK_COLUMNS,
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Modified",
                    "Configuration",
                    "\\Example\\",
                    "RepeatTask",
                    "Trigger 1 - Repetition interval",
                    "PT15M",
                    "PT30M",
                ),
            ),
        )

        self.assertNotIn(
            "ScheduledTaskTriggerSnapshot",
            str(table.rows),
        )


    def test_scheduled_task_trigger_change_reports_value_query_value(
        self,
    ):
        baseline_task = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="EventTask",
            triggers=(
                ScheduledTaskTriggerSnapshot(
                    trigger_type="MSFT_TaskEventTrigger",
                    value_queries=(
                        ScheduledTaskValueQuerySnapshot(
                            name="EventUser",
                            value="UserA",
                        ),
                    ),
                ),
            ),
        )

        current_task = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="EventTask",
            triggers=(
                ScheduledTaskTriggerSnapshot(
                    trigger_type="MSFT_TaskEventTrigger",
                    value_queries=(
                        ScheduledTaskValueQuerySnapshot(
                            name="EventUser",
                            value="UserB",
                        ),
                    ),
                ),
            ),
        )

        baseline = _scan(
            scan_id="baseline-scheduled-value-query",
            groups=(),
            scheduled_tasks=(baseline_task,),
        )

        current = _scan(
            scan_id="current-scheduled-value-query",
            groups=(),
            scheduled_tasks=(current_task,),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "Scheduled Task Changes",
        )

        table = _table(
            section,
            SCHEDULED_TASK_COLUMNS,
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Modified",
                    "Configuration",
                    "\\Example\\",
                    "EventTask",
                    (
                        "Trigger 1 - Value query "
                        "EventUser"
                    ),
                    "UserA",
                    "UserB",
                ),
            ),
        )

        self.assertNotIn(
            "ScheduledTaskTriggerSnapshot",
            str(table.rows),
        )


    def test_scheduled_task_structural_trigger_changes_preserve_separate_observations(
        self,
    ):
        baseline_trigger = ScheduledTaskTriggerSnapshot(
            trigger_type="MSFT_TaskEventTrigger",
            enabled=True,
            value_queries=(
                ScheduledTaskValueQuerySnapshot(
                    name="EventUser",
                    value="UserA",
                ),
            ),
        )

        cases = (
            (
                "additional trigger",
                (
                    baseline_trigger,
                    ScheduledTaskTriggerSnapshot(
                        trigger_type="MSFT_TaskLogonTrigger",
                        enabled=False,
                    ),
                ),
                "2",
                (
                    "Current trigger 2 - Enabled",
                    "Not compared",
                    "No",
                ),
            ),
            (
                "changed query name",
                (
                    ScheduledTaskTriggerSnapshot(
                        trigger_type="MSFT_TaskEventTrigger",
                        enabled=True,
                        value_queries=(
                            ScheduledTaskValueQuerySnapshot(
                                name="OtherUser",
                                value="UserB",
                            ),
                        ),
                    ),
                ),
                "1",
                (
                    "Current trigger 1 - Value query 1 - OtherUser",
                    "Not compared",
                    "UserB",
                ),
            ),
            (
                "removed query",
                (
                    ScheduledTaskTriggerSnapshot(
                        trigger_type="MSFT_TaskEventTrigger",
                        enabled=True,
                    ),
                ),
                "1",
                (
                    "Current trigger 1 - Value queries",
                    "Not compared",
                    "None observed",
                ),
            ),
            (
                "new repetition structure",
                (
                    ScheduledTaskTriggerSnapshot(
                        trigger_type="MSFT_TaskEventTrigger",
                        enabled=True,
                        value_queries=baseline_trigger.value_queries,
                        repetition=ScheduledTaskRepetitionSnapshot(
                            interval="PT15M",
                        ),
                    ),
                ),
                "1",
                (
                    "Current trigger 1 - Repetition interval",
                    "Not compared",
                    "PT15M",
                ),
            ),
        )

        for label, triggers, count, expected_detail in cases:
            with self.subTest(label=label):
                baseline = _scan(
                    scan_id="baseline-structural-triggers",
                    groups=(),
                    scheduled_tasks=(
                        ScheduledTaskSnapshot(
                            task_path="\\Example\\",
                            task_name="StructuralTriggerTask",
                            triggers=(baseline_trigger,),
                        ),
                    ),
                )
                current = _scan(
                    scan_id="current-structural-triggers",
                    groups=(),
                    scheduled_tasks=(
                        ScheduledTaskSnapshot(
                            task_path="\\Example\\",
                            task_name="StructuralTriggerTask",
                            triggers=triggers,
                        ),
                    ),
                )

                section = _section_named(
                    build_comparison_report(baseline, current),
                    "Scheduled Task Changes",
                )
                table = _table(section, SCHEDULED_TASK_COLUMNS)

                identity = (
                    "Modified",
                    "Configuration",
                    "\\Example\\",
                    "StructuralTriggerTask",
                )

                self.assertEqual(
                    table.rows[0],
                    identity + ("Trigger set - Count", "1", count),
                )
                self.assertIn(
                    identity + (
                        "Baseline trigger 1 - Value query 1 - EventUser",
                        "UserA",
                        "Not compared",
                    ),
                    table.rows,
                )
                self.assertIn(
                    identity + expected_detail,
                    table.rows,
                )
                self.assertNotIn(
                    "ScheduledTaskTriggerSnapshot",
                    str(table.rows),
                )

                for row in table.rows[1:]:
                    self.assertEqual(row[:4], identity)
                    if row[4].startswith("Baseline trigger "):
                        self.assertEqual(row[6], "Not compared")
                    elif row[4].startswith("Current trigger "):
                        self.assertEqual(row[5], "Not compared")
                    else:
                        self.fail("Unexpected paired trigger detail.")


    def test_scheduled_task_action_change_reports_only_changed_property(
        self,
    ):
        baseline_task = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="ActionTask",
            actions=(
                ScheduledTaskActionSnapshot(
                    action_type="MSFT_TaskExecAction",
                    execute=r"C:\Old\App.exe",
                    arguments="/start",
                ),
            ),
        )

        current_task = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="ActionTask",
            actions=(
                ScheduledTaskActionSnapshot(
                    action_type="MSFT_TaskExecAction",
                    execute=r"C:\New\App.exe",
                    arguments="/start",
                ),
            ),
        )

        baseline = _scan(
            scan_id="baseline-scheduled-action",
            groups=(),
            scheduled_tasks=(baseline_task,),
        )

        current = _scan(
            scan_id="current-scheduled-action",
            groups=(),
            scheduled_tasks=(current_task,),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "Scheduled Task Changes",
        )

        table = _table(
            section,
            SCHEDULED_TASK_COLUMNS,
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Modified",
                    "Configuration",
                    "\\Example\\",
                    "ActionTask",
                    "Action 1 - Execute",
                    r"C:\Old\App.exe",
                    r"C:\New\App.exe",
                ),
            ),
        )

        self.assertNotIn(
            "ScheduledTaskActionSnapshot",
            str(table.rows),
        )


    def test_scheduled_task_changes_distinguish_configuration_and_runtime(
        self,
    ):
        baseline_configuration = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="ConfigTask",
            state="Ready",
            author="Example",
            principal_user="SYSTEM",
            logon_type="ServiceAccount",
            run_level="Highest",
            enabled=False,
            hidden=False,
        )

        current_configuration = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="ConfigTask",
            state="Ready",
            author="Example",
            principal_user="SYSTEM",
            logon_type="ServiceAccount",
            run_level="Highest",
            enabled=True,
            hidden=False,
        )

        baseline_runtime = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="RuntimeTask",
            state="Ready",
            author="Example",
            principal_user="SYSTEM",
            logon_type="ServiceAccount",
            run_level="Highest",
            enabled=True,
            hidden=False,
        )

        current_runtime = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="RuntimeTask",
            state="Running",
            author="Example",
            principal_user="SYSTEM",
            logon_type="ServiceAccount",
            run_level="Highest",
            enabled=True,
            hidden=False,
        )

        baseline = _scan(
            scan_id="baseline-scheduled-tasks",
            groups=(),
            scheduled_tasks=(
                baseline_configuration,
                baseline_runtime,
            ),
        )

        current = _scan(
            scan_id="current-scheduled-tasks",
            groups=(),
            scheduled_tasks=(
                current_configuration,
                current_runtime,
            ),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "Scheduled Task Changes",
        )

        self.assertEqual(
            _fields(section),
            {
                "Evidence available": "Yes",
                "Tasks changed": "2",
                "Configuration changes": "1",
                "Runtime-only changes": "1",
            },
        )

        table = _table(
            section,
            SCHEDULED_TASK_COLUMNS,
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Modified",
                    "Configuration",
                    "\\Example\\",
                    "ConfigTask",
                    "Enabled",
                    "No",
                    "Yes",
                ),
                (
                    "Modified",
                    "Runtime only",
                    "\\Example\\",
                    "RuntimeTask",
                    "State",
                    "Ready",
                    "Running",
                ),
            ),
        )


    def test_wmi_subscription_changes_preserve_filter_consumer_and_binding_evidence(
        self,
    ):
        baseline_filter = WmiEventFilterSnapshot(
            subscription_namespace=r"root\subscription",
            name="Example Filter",
            event_namespace=r"root\cimv2",
            query_language="WQL",
            query="SELECT * FROM OldEvent",
        )

        current_filter = WmiEventFilterSnapshot(
            subscription_namespace=r"root\subscription",
            name="Example Filter",
            event_namespace=r"root\cimv2",
            query_language="WQL",
            query="SELECT * FROM NewEvent",
        )

        baseline_consumer = WmiEventConsumerSnapshot(
            subscription_namespace=r"root\subscription",
            consumer_class="CommandLineEventConsumer",
            name="Example Consumer",
            properties=(
                WmiConsumerPropertySnapshot(
                    name="CommandLineTemplate",
                    value=r"C:\Old\example.exe",
                    value_type="String",
                ),
            ),
        )

        current_consumer = WmiEventConsumerSnapshot(
            subscription_namespace=r"root\subscription",
            consumer_class="CommandLineEventConsumer",
            name="Example Consumer",
            properties=(
                WmiConsumerPropertySnapshot(
                    name="CommandLineTemplate",
                    value=r"C:\New\example.exe",
                    value_type="String",
                ),
            ),
        )

        baseline_binding = WmiEventBindingSnapshot(
            subscription_namespace=r"root\subscription",
            filter_reference="Example Filter",
            consumer_reference="Example Consumer",
            deliver_synchronously=False,
        )

        current_binding = WmiEventBindingSnapshot(
            subscription_namespace=r"root\subscription",
            filter_reference="Example Filter",
            consumer_reference="Example Consumer",
            deliver_synchronously=True,
        )

        baseline = _scan(
            scan_id="baseline-wmi",
            groups=(),
            wmi_event_filters=(baseline_filter,),
            wmi_event_consumers=(baseline_consumer,),
            wmi_event_bindings=(baseline_binding,),
        )

        current = _scan(
            scan_id="current-wmi",
            groups=(),
            wmi_event_filters=(current_filter,),
            wmi_event_consumers=(current_consumer,),
            wmi_event_bindings=(current_binding,),
        )

        document = build_comparison_report(
            baseline,
            current,
        )

        section = _section_named(
            document,
            "WMI Subscription Changes",
        )

        self.assertEqual(
            _fields(section),
            {
                "Evidence available": "Yes",
                "Filters changed": "1",
                "Consumers changed": "1",
                "Bindings changed": "1",
            },
        )

        filter_table = _table(
            section,
            WMI_FILTER_COLUMNS,
        )

        self.assertEqual(
            filter_table.rows,
            (
                (
                    "Modified",
                    r"root\subscription",
                    "Example Filter",
                    "Query",
                    "SELECT * FROM OldEvent",
                    "SELECT * FROM NewEvent",
                ),
            ),
        )

        consumer_table = _table(
            section,
            WMI_CONSUMER_COLUMNS,
        )

        self.assertEqual(
            consumer_table.rows,
            (
                (
                    "Modified",
                    r"root\subscription",
                    "CommandLineEventConsumer",
                    "Example Consumer",
                    "Properties",
                    (
                        "CommandLineTemplate="
                        r"C:\Old\example.exe"
                        " (String)"
                    ),
                    (
                        "CommandLineTemplate="
                        r"C:\New\example.exe"
                        " (String)"
                    ),
                ),
            ),
        )

        binding_table = _table(
            section,
            WMI_BINDING_COLUMNS,
        )

        self.assertEqual(
            binding_table.rows,
            (
                (
                    "Modified",
                    r"root\subscription",
                    "Example Filter",
                    "Example Consumer",
                    "Deliver synchronously",
                    "No",
                    "Yes",
                ),
            ),
        )


    def test_technician_review_uses_friendly_change_label(
        self,
    ):
        baseline = _scan(
            scan_id="baseline-review-label",
            groups=(),
            services=(
                ServiceSnapshot(
                    service_name="wuauserv",
                    state="Running",
                ),
            ),
        )

        current = _scan(
            scan_id="current-review-label",
            groups=(),
            services=(
                ServiceSnapshot(
                    service_name="wuauserv",
                    state="Stopped",
                ),
            ),
        )

        reference = ChangeReference(
            category="system.service",
            identity=("wuauserv",),
        )

        review = ComparisonReview(
            machine_id="machine-compare-001",
            baseline_scan_id="baseline-review-label",
            current_scan_id="current-review-label",
            annotations=(
                ReviewAnnotation(
                    change_reference=reference,
                    needs_investigation=True,
                    note="Confirm whether this stop was expected.",
                ),
            ),
        )

        document = build_comparison_report(
            baseline,
            current,
            review=review,
        )

        section = next(
            section
            for section in document.sections
            if section.title == "Technician Review"
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        table = section.tables[0]

        self.assertEqual(
            table.columns,
            (
                "Change",
                "Technician note",
            ),
        )

        self.assertEqual(
            table.rows,
            (
                (
                    "Windows Service \N{EM DASH} wuauserv",
                    "Confirm whether this stop was expected.",
                ),
            ),
        )


    def test_technician_review_uses_firewall_rule_evidence(
        self,
    ):
        rule = FirewallRuleSnapshot(
            rule_name="generated-firewall-rule-id",
            display_name="Cisco Packet Tracer",
            direction="Outbound",
            action="Allow",
            enabled=True,
            program=(
                r"C:\Program Files\Cisco Packet Tracer 9.0.0"
                r"\bin\PacketTracer.exe"
            ),
        )

        baseline = _scan(
            scan_id="baseline-firewall-review-label",
            groups=(),
            firewall_rules=(),
        )

        current = _scan(
            scan_id="current-firewall-review-label",
            groups=(),
            firewall_rules=(rule,),
        )

        reference = ChangeReference(
            category="firewall.rule",
            identity=("generated-firewall-rule-id",),
        )

        review = ComparisonReview(
            machine_id="machine-compare-001",
            baseline_scan_id="baseline-firewall-review-label",
            current_scan_id="current-firewall-review-label",
            annotations=(
                ReviewAnnotation(
                    change_reference=reference,
                    needs_investigation=True,
                    note="Test firewall rule.",
                ),
            ),
        )

        document = build_comparison_report(
            baseline,
            current,
            review=review,
        )

        section = next(
            section
            for section in document.sections
            if section.title == "Technician Review"
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    (
                        "Firewall Rule \N{EM DASH} "
                        "Cisco Packet Tracer "
                        "\N{EM DASH} Outbound / Allow"
                    ),
                    "Test firewall rule.",
                ),
            ),
        )


if __name__ == "__main__":
    unittest.main()
