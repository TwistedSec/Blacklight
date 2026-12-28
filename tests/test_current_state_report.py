import unittest

from blacklight.models.scan import (
    CollectionErrorSnapshot,
    PackageInstallLocationSnapshot,
    ScanMetadata,
    ScanSnapshot,
)
from blacklight.models.firewall import (
    FirewallProfileSnapshot,
    FirewallRuleSnapshot,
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
from blacklight.models.run_key import (
    RunKeySnapshot,
)
from blacklight.models.startup_entry import (
    StartupEntrySnapshot,
)
from blacklight.models.rdp import (
    RdpConfigurationSnapshot,
)
from blacklight.models.wmi_subscription import (
    WmiConsumerPropertySnapshot,
    WmiEventBindingSnapshot,
    WmiEventConsumerSnapshot,
    WmiEventFilterSnapshot,
)

from blacklight.models.winrm import (
    PowerShellRemotingPluginSnapshot,
    WinRmConfigurationSnapshot,
    WinRmListenerSnapshot,
)

from blacklight.models.openssh import (
    OpenSshAuthorizedKeyFingerprintSnapshot,
    OpenSshAuthorizedKeyLocationSnapshot,
    OpenSshCapabilitySnapshot,
    OpenSshConfigDirectiveSnapshot,
    OpenSshServerConfigSnapshot,
)
from blacklight.models.network import (
    ListenerExposure,
    ListenerSnapshot,
    NetworkConnectionProfileSnapshot,
)
from blacklight.reporting.current_state_report import (
    build_current_state_report,
)


def _metadata(
    *,
    complete=True,
):
    return ScanMetadata(
        scan_id="scan-report-test",
        machine_id="bl-machine-test",
        hostname="BLACKLIGHT-TEST",
        started_at=(
            "2026-10-02T19:00:00-04:00"
        ),
        completed_at=(
            "2026-10-02T19:01:00-04:00"
        ),
        blacklight_version="0.1.0",
        windows_name="Windows 11 Pro",
        windows_version="10.0",
        windows_build="26300",
        architecture="AMD64",
        is_elevated=True,
        scan_complete=complete,
        user_account=(
            r"BLACKLIGHT-TEST\Alex"
        ),
    )


class CurrentStateReportTests(
    unittest.TestCase
):
    def test_platform_sections_distinguish_failed_collection(self):
        # Simulate failed collectors using fictional errors.
        # Missing evidence with a recorded failure must not
        # look like an older scan that never collected it.
        collector_sections = (
            ("platform_firmware", "BIOS / UEFI & Secure Boot"),
            ("tpm", "Trusted Platform Module (TPM)"),
            ("virtualization", "Virtualization & VBS"),
            ("wake_on_lan", "Wake-on-LAN"),
        )

        errors = tuple(
            CollectionErrorSnapshot(
                collector=collector,
                error_type="SyntheticCollectorError",
                message="Simulated access denied.",
            )
            for collector, _ in collector_sections
        )

        scan = ScanSnapshot(
            metadata=_metadata(complete=False),
            collection_errors=errors,
        )

        document = build_current_state_report(scan)
        sections = {
            section.title: section
            for section in document.sections
        }

        for collector, title in collector_sections:
            with self.subTest(collector=collector):
                fields = {
                    field.label: field.value
                    for field in sections[title].fields
                }

                self.assertEqual(
                    fields["Collection"],
                    "Collection Failed",
                )

                # A failed query must not fabricate settings.
                self.assertEqual(sections[title].tables, ())


    def test_legacy_scan_displays_platform_evidence_as_not_collected(self):
        # A historical scan has no platform-security snapshots.
        # Missing evidence must never be displayed as Disabled.
        scan = ScanSnapshot(metadata=_metadata())

        document = build_current_state_report(scan)

        sections = {
            section.title: section
            for section in document.sections
        }

        titles = (
            "BIOS / UEFI & Secure Boot",
            "Trusted Platform Module (TPM)",
            "Virtualization & VBS",
            "Wake-on-LAN",
        )

        for title in titles:
            with self.subTest(section=title):
                section = sections[title]

                self.assertEqual(
                    tuple(
                        (field.label, field.value)
                        for field in section.fields
                    ),
                    (("Collection", "Not Collected"),),
                )

                # No missing evidence should be fabricated
                # into a populated observation table.
                self.assertEqual(section.tables, ())


    def test_platform_security_displays_distinct_evidence_states(self):
        from blacklight.models.platform_firmware import (
            PlatformFirmwareSnapshot,
        )
        from blacklight.models.tpm import TpmSnapshot
        from blacklight.models.virtualization import (
            VirtualizationSnapshot,
        )
        from blacklight.models.wake_on_lan import (
            WakeOnLanAdapterSnapshot,
        )

        # Fictional machine and observations only.
        scan = ScanSnapshot(
            metadata=_metadata(),
            platform_firmware=PlatformFirmwareSnapshot(
                bios_manufacturer="Example Firmware Vendor",
                bios_version="TEST-001",
                bios_release_date=None,
                boot_mode="UEFI",
                secure_boot_enabled=False,
            ),
            tpm=TpmSnapshot(
                present=None,
                spec_version=None,
                ready=False,
                restart_pending=None,
                physical_presence_request=None,
            ),
            virtualization=VirtualizationSnapshot(
                hypervisor_present=False,
                device_guard_query_status="Failed",
                computer_system_query_status="Succeeded",
                processor_query_status="Succeeded",
            ),
            wake_on_lan_adapters=(
                WakeOnLanAdapterSnapshot(
                    interface_alias="TEST-ETHERNET",
                    interface_guid=None,
                    wake_on_magic_packet="Unsupported",
                    wake_on_pattern="Disabled",
                    power_management_query_status="Succeeded",
                ),
                WakeOnLanAdapterSnapshot(
                    interface_alias="TEST-WIFI",
                    interface_guid=None,
                    wake_on_magic_packet=None,
                    wake_on_pattern=None,
                    power_management_query_status="Failed",
                ),
            ),
        )

        document = build_current_state_report(scan)
        sections = {
            section.title: section
            for section in document.sections
        }

        def fields(title):
            return {
                field.label: field.value
                for field in sections[title].fields
            }

        self.assertEqual(
            fields("BIOS / UEFI & Secure Boot")["Secure Boot"],
            "Disabled",
        )
        self.assertEqual(
            fields("Trusted Platform Module (TPM)")["Present"],
            "Unknown",
        )
        self.assertEqual(
            fields("Trusted Platform Module (TPM)")["Ready"],
            "No",
        )
        self.assertEqual(
            fields("Virtualization & VBS")["Device Guard query"],
            "Query Failed",
        )
        self.assertEqual(
            fields("Virtualization & VBS")["VBS status"],
            "Unknown",
        )

        wake_table = sections["Wake-on-LAN"].tables[0]
        self.assertEqual(
            wake_table.rows,
            (
                (
                    "TEST-ETHERNET",
                    "Unknown",
                    "Unsupported",
                    "Disabled",
                    "Succeeded",
                ),
                (
                    "TEST-WIFI",
                    "Unknown",
                    "Unknown",
                    "Unknown",
                    "Query Failed",
                ),
            ),
        )


    def test_platform_security_group_contains_expected_sections(self):
        # Legacy-style synthetic scan without platform evidence.
        # The report should still provide the navigation
        # sections rather than silently omit them.
        document = build_current_state_report(
            ScanSnapshot(metadata=_metadata())
        )

        expected_sections = (
            "BIOS / UEFI & Secure Boot",
            "Trusted Platform Module (TPM)",
            "Virtualization & VBS",
            "Wake-on-LAN",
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


    def test_builds_expected_sections(
        self,
    ):
        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        self.assertEqual(
            document.title,
            (
                "Blacklight Windows "
                "Post-Compromise Configuration Audit"
            ),
        )

        self.assertEqual(
            tuple(
                section.title
                for section
                in document.sections
            ),
            (
                "Scan Identity",
                "System",
                "Collection Status",
                "BIOS / UEFI & Secure Boot",
                "Trusted Platform Module (TPM)",
                "Virtualization & VBS",
                "Wake-on-LAN",
                "TCP Listeners",
                "Network Connection Profiles",
                "Firewall Profiles",
                "Firewall Rules",
                "Services",
                "Scheduled Tasks",
                "Run Keys",
                "Startup Entries",
                "OpenSSH Capabilities",
                "OpenSSH Server Configuration",
                "OpenSSH Authorized Keys",
                "RDP Configuration",
                "WinRM Configuration",
                "PowerShell Remoting Plugins",
                "WMI Event Filters",
                "WMI Event Consumers",
                "WMI Event Bindings",
                "System Addresses",
                "Package Install Locations",
                "Privileged Access",
            ),
        )

    def test_groups_organize_sections_for_navigation(
        self,
    ):
        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        expected_groups = (
            (
                "Overview",
                (
                    "Scan Identity",
                    "System",
                    "Collection Status",
                ),
            ),
            (
                "Platform Security & Firmware",
                (
                    "BIOS / UEFI & Secure Boot",
                    "Trusted Platform Module (TPM)",
                    "Virtualization & VBS",
                    "Wake-on-LAN",
                ),
            ),
            (
                "Network & Firewall",
                (
                    "TCP Listeners",
                    "Network Connection Profiles",
                    "Firewall Profiles",
                    "Firewall Rules",
                    "System Addresses",
                ),
            ),
            (
                "Services & Persistence",
                (
                    "Services",
                    "Scheduled Tasks",
                    "Run Keys",
                    "Startup Entries",
                    "WMI Event Filters",
                    "WMI Event Consumers",
                    "WMI Event Bindings",
                ),
            ),
            (
                "Remote Access",
                (
                    "OpenSSH Capabilities",
                    "OpenSSH Server Configuration",
                    "OpenSSH Authorized Keys",
                    "RDP Configuration",
                    "WinRM Configuration",
                    "PowerShell Remoting Plugins",
                ),
            ),
            (
                "Access & Security",
                (
                    "Privileged Access",
                ),
            ),
            (
                "Applications",
                (
                    "Package Install Locations",
                ),
            ),
        )

        self.assertEqual(
            tuple(
                (
                    group.title,
                    group.section_titles,
                )
                for group in document.groups
            ),
            expected_groups,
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

    def test_identity_preserves_account_and_timestamps(
        self,
    ):
        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        section = document.sections[0]

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Observed under account"],
            r"BLACKLIGHT-TEST\Alex",
        )
        self.assertEqual(
            values["Started"],
            "2026-10-02T19:00:00-04:00",
        )
        self.assertEqual(
            values["Completed"],
            "2026-10-02T19:01:00-04:00",
        )

    def test_complete_scan_has_no_error_table(
        self,
    ):
        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata()
            )
        )

        section = document.sections[2]

        self.assertEqual(
            section.tables,
            (),
        )
        self.assertEqual(
            section.notes,
            (),
        )

    def test_collection_errors_are_preserved(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="tcp_listeners",
            error_type="AccessDenied",
            message="Access denied.",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        section = document.sections[2]

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "tcp_listeners",
                    "AccessDenied",
                    "Access denied.",
                    "Yes",
                ),
            ),
        )

        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )

    def test_tcp_listener_evidence_is_preserved(
        self,
    ):
        listener = ListenerSnapshot(
            local_address="0.0.0.0",
            local_port=22,
            exposure=(
                ListenerExposure.ALL_INTERFACES
            ),
            process_id=4321,
            process_name="sshd.exe",
            process_path=(
                r"C:\Windows\System32\OpenSSH\sshd.exe"
            ),
            process_user_sid="S-1-5-18",
            services=("sshd",),
            profiles=("Private",),
            interfaces=("Ethernet",),
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                tcp_listeners=(listener,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "TCP Listeners"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Listeners observed"],
            "1",
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Local address",
                "Port",
                "Exposure",
                "Process ID",
                "Process",
                "Process path",
                "Process user SID",
                "Services",
                "Profiles",
                "Interfaces",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "0.0.0.0",
                    "22",
                    "All Interfaces",
                    "4321",
                    "sshd.exe",
                    r"C:\Windows\System32\OpenSSH\sshd.exe",
                    "S-1-5-18",
                    "sshd",
                    "Private",
                    "Ethernet",
                ),
            ),
        )


    def test_network_connection_profiles_are_preserved(
        self,
    ):
        profile = NetworkConnectionProfileSnapshot(
            interface_alias="Ethernet",
            interface_index=7,
            network_category="Private",
            network_name="Shop LAN",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                network_connection_profiles=(
                    profile,
                ),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "Network Connection Profiles"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Profiles observed"],
            "1",
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Interface",
                "Interface index",
                "Network category",
                "Network name",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "Ethernet",
                    "7",
                    "Private",
                    "Shop LAN",
                ),
            ),
        )


    def test_network_connection_profile_failure_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="network_connection_profiles",
            error_type="AccessDenied",
            message="Profile collection failed.",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "Network Connection Profiles"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "No",
        )

        self.assertEqual(
            values["Profiles observed"],
            "Unavailable",
        )

        self.assertEqual(
            section.tables,
            (),
        )

        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )


    def test_firewall_profiles_are_preserved(
        self,
    ):
        profile = FirewallProfileSnapshot(
            profile_name="Private",
            enabled=True,
            default_inbound_action="Block",
            default_outbound_action="Allow",
            notify_on_listen=True,
            log_allowed=False,
            log_blocked=True,
            log_file_name=(
                r"%systemroot%\system32\LogFiles"
                r"\Firewall\pfirewall.log"
            ),
            log_max_size_kilobytes=4096,
            disabled_interface_aliases=(
                "vEthernet (Test)",
            ),
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                firewall_profiles=(profile,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "Firewall Profiles"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Profiles observed"],
            "1",
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Profile",
                "Enabled",
                "Default inbound",
                "Default outbound",
                "Notify on listen",
                "Log allowed",
                "Log blocked",
                "Log file",
                "Log max size (KB)",
                "Disabled interfaces",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "Private",
                    "Yes",
                    "Block",
                    "Allow",
                    "Yes",
                    "No",
                    "Yes",
                    (
                        r"%systemroot%\system32\LogFiles"
                        r"\Firewall\pfirewall.log"
                    ),
                    "4096",
                    "vEthernet (Test)",
                ),
            ),
        )


    def test_firewall_profile_failure_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="firewall_profiles",
            error_type="AccessDenied",
            message="Firewall profile collection failed.",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "Firewall Profiles"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "No",
        )

        self.assertEqual(
            values["Profiles observed"],
            "Unavailable",
        )

        self.assertEqual(
            section.tables,
            (),
        )

        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )


    def test_firewall_rules_are_preserved(
        self,
    ):
        rule = FirewallRuleSnapshot(
            rule_name="AllowSSH",
            display_name="Allow OpenSSH Server",
            direction="Inbound",
            action="Allow",
            enabled=True,
            profiles=("Private", "Domain"),
            protocol="TCP",
            local_ports=("22",),
            remote_ports=("Any",),
            program=(
                r"C:\Windows\System32\OpenSSH\sshd.exe"
            ),
            service="sshd",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                firewall_rules=(rule,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "Firewall Rules"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Rules observed"],
            "1",
        )

        self.assertEqual(
            len(section.tables),
            2,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Rule",
                "Display name",
                "Direction",
                "Action",
                "Enabled",
                "Profiles",
                "Protocol",
                "Local ports",
                "Remote ports",
                "Program",
                "Service",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "AllowSSH",
                    "Allow OpenSSH Server",
                    "Inbound",
                    "Allow",
                    "Yes",
                    "Private, Domain",
                    "TCP",
                    "22",
                    "Any",
                    (
                        r"C:\Windows\System32"
                        r"\OpenSSH\sshd.exe"
                    ),
                    "sshd",
                ),
            ),
        )


    def test_firewall_rule_scope_details_are_preserved(
        self,
    ):
        rule = FirewallRuleSnapshot(
            rule_name="AllowScopedApp",
            display_name="Allow Scoped Application",
            direction="Inbound",
            action="Allow",
            enabled=True,
            local_addresses=(
                "192.168.10.20",
            ),
            remote_addresses=(
                "192.168.10.0/24",
            ),
            package="Contoso.App",
            package_family_name=(
                "Contoso.App_123abc"
            ),
            interfaces=(
                "Ethernet",
            ),
            interface_types=(
                "Lan",
            ),
            owner="S-1-5-18",
            authentication="Required",
            encryption="Required",
            override_block_rules=False,
            local_user="S-1-5-21-local",
            remote_user="S-1-5-21-remote",
            remote_machine="S-1-5-21-machine",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                firewall_rules=(rule,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "Firewall Rules"
        )

        self.assertEqual(
            len(section.tables),
            2,
        )

        details = section.tables[1]

        self.assertEqual(
            details.columns,
            (
                "Rule",
                "Local addresses",
                "Remote addresses",
                "Package",
                "Package family",
                "Interfaces",
                "Interface types",
                "Owner",
                "Authentication",
                "Encryption",
                "Override block rules",
                "Local user",
                "Remote user",
                "Remote machine",
            ),
        )

        self.assertEqual(
            details.rows,
            (
                (
                    "AllowScopedApp",
                    "192.168.10.20",
                    "192.168.10.0/24",
                    "Contoso.App",
                    "Contoso.App_123abc",
                    "Ethernet",
                    "Lan",
                    "S-1-5-18",
                    "Required",
                    "Required",
                    "No",
                    "S-1-5-21-local",
                    "S-1-5-21-remote",
                    "S-1-5-21-machine",
                ),
            ),
        )


    def test_firewall_rule_failure_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="firewall_rules",
            error_type="AccessDenied",
            message="Firewall rule collection failed.",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "Firewall Rules"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "No",
        )

        self.assertEqual(
            values["Rules observed"],
            "Unavailable",
        )

        self.assertEqual(
            section.tables,
            (),
        )

        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )


    def test_services_are_preserved(
        self,
    ):
        service = ServiceSnapshot(
            service_name="sshd",
            display_name="OpenSSH SSH Server",
            state="Running",
            start_mode="Auto",
            path_name=(
                r"C:\Windows\System32"
                r"\OpenSSH\sshd.exe"
            ),
            start_name="LocalSystem",
            service_type="Own Process",
            service_type_value=16,
            process_id=4321,
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                services=(service,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "Services"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Services observed"],
            "1",
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Service",
                "Display name",
                "State",
                "Start mode",
                "Account",
                "Type",
                "Type value",
                "Process ID",
                "Executable path",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "sshd",
                    "OpenSSH SSH Server",
                    "Running",
                    "Auto",
                    "LocalSystem",
                    "Own Process",
                    "16",
                    "4321",
                    (
                        r"C:\Windows\System32"
                        r"\OpenSSH\sshd.exe"
                    ),
                ),
            ),
        )


    def test_service_failure_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="services",
            error_type="AccessDenied",
            message="Service collection failed.",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "Services"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "No",
        )

        self.assertEqual(
            values["Services observed"],
            "Unavailable",
        )

        self.assertEqual(
            section.tables,
            (),
        )

        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )


    def test_scheduled_tasks_and_actions_are_preserved(
        self,
    ):
        action = ScheduledTaskActionSnapshot(
            action_type="Execute",
            action_id="Action1",
            execute=r"C:\Windows\System32\cmd.exe",
            arguments="/c whoami",
            working_directory=r"C:\Windows\Temp",
        )

        task = ScheduledTaskSnapshot(
            task_path="\\Blacklight\\",
            task_name="TestTask",
            state="Ready",
            author="Blacklight Test",
            principal_user=r"BLACKLIGHT-TEST\Alex",
            logon_type="InteractiveToken",
            run_level="Highest",
            enabled=True,
            hidden=False,
            actions=(action,),
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                scheduled_tasks=(task,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "Scheduled Tasks"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Tasks observed"],
            "1",
        )

        self.assertEqual(
            len(section.tables),
            2,
        )

        self.assertEqual(
            tuple(table.title for table in section.tables),
            ('Task Inventory', 'Task Actions'),
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Task path",
                "Task name",
                "State",
                "Author",
                "Principal",
                "Logon type",
                "Run level",
                "Enabled",
                "Hidden",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "\\Blacklight\\",
                    "TestTask",
                    "Ready",
                    "Blacklight Test",
                    r"BLACKLIGHT-TEST\Alex",
                    "InteractiveToken",
                    "Highest",
                    "Yes",
                    "No",
                ),
            ),
        )

        self.assertEqual(
            section.tables[1].columns,
            (
                "Task",
                "Action type",
                "Action ID",
                "Execute",
                "Arguments",
                "Working directory",
                "Class ID",
                "Data",
            ),
        )

        self.assertEqual(
            section.tables[1].rows,
            (
                (
                    r"\Blacklight\TestTask",
                    "Execute",
                    "Action1",
                    r"C:\Windows\System32\cmd.exe",
                    "/c whoami",
                    r"C:\Windows\Temp",
                    "Unavailable",
                    "Unavailable",
                ),
            ),
        )


    def test_scheduled_task_triggers_are_preserved(
        self,
    ):
        trigger = ScheduledTaskTriggerSnapshot(
            trigger_type="Event",
            enabled=True,
            start_boundary="2026-10-07T18:00:00",
            end_boundary="2026-10-08T18:00:00",
            execution_time_limit="PT1H",
            trigger_id="Trigger1",
            repetition=ScheduledTaskRepetitionSnapshot(
                interval="PT15M",
                duration="PT1H",
                stop_at_duration_end=True,
            ),
            delay="PT30S",
            random_delay="PT1M",
            user_id="S-1-5-18",
            subscription="<QueryList />",
            value_queries=(
                ScheduledTaskValueQuerySnapshot(
                    name="EventData",
                    value="Event/System/EventID",
                ),
            ),
            state_change="ConsoleConnect",
            days_interval=2,
            days_of_week=62,
            weeks_interval=1,
        )

        task = ScheduledTaskSnapshot(
            task_path="\\Blacklight\\",
            task_name="TriggerTask",
            triggers=(trigger,),
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                scheduled_tasks=(task,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "Scheduled Tasks"
        )

        self.assertEqual(
            len(section.tables),
            2,
        )

        self.assertEqual(
            tuple(table.title for table in section.tables),
            ('Task Inventory', 'Task Triggers'),
        )

        trigger_table = section.tables[1]

        self.assertEqual(
            trigger_table.columns,
            (
                "Task",
                "Trigger type",
                "Enabled",
                "Start",
                "End",
                "Execution limit",
                "Trigger ID",
                "Delay",
                "Random delay",
                "User",
                "State change",
                "Days interval",
                "Days of week",
                "Weeks interval",
                "Repetition interval",
                "Repetition duration",
                "Stop at duration end",
                "Subscription",
                "Value queries",
            ),
        )

        self.assertEqual(
            trigger_table.rows,
            (
                (
                    "\\Blacklight\\TriggerTask",
                    "Event",
                    "Yes",
                    "2026-10-07T18:00:00",
                    "2026-10-08T18:00:00",
                    "PT1H",
                    "Trigger1",
                    "PT30S",
                    "PT1M",
                    "S-1-5-18",
                    "ConsoleConnect",
                    "2",
                    "62",
                    "1",
                    "PT15M",
                    "PT1H",
                    "Yes",
                    "<QueryList />",
                    "EventData=Event/System/EventID",
                ),
            ),
        )


    def test_scheduled_task_failure_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="scheduled_tasks",
            error_type="AccessDenied",
            message="Scheduled-task collection failed.",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "Scheduled Tasks"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "No",
        )
        self.assertEqual(
            values["Tasks observed"],
            "Unavailable",
        )
        self.assertEqual(
            section.tables,
            (),
        )
        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )


    def test_run_keys_are_preserved(
        self,
    ):
        run_key = RunKeySnapshot(
            scope="Machine",
            key_name=(
                r"HKLM\Software\Microsoft\Windows"
                r"\CurrentVersion\Run"
            ),
            value_name="BlacklightTest",
            value_data=(
                r"C:\Program Files\Blacklight"
                r"\blacklight-test.exe"
            ),
            value_type="REG_SZ",
            registry_view="64-bit",
            user_sid=None,
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                run_keys=(run_key,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "Run Keys"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Run-key values observed"],
            "1",
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Scope",
                "Registry key",
                "Value name",
                "Value data",
                "Value type",
                "Registry view",
                "User SID",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "Machine",
                    (
                        r"HKLM\Software\Microsoft\Windows"
                        r"\CurrentVersion\Run"
                    ),
                    "BlacklightTest",
                    (
                        r"C:\Program Files\Blacklight"
                        r"\blacklight-test.exe"
                    ),
                    "REG_SZ",
                    "64-bit",
                    "Unavailable",
                ),
            ),
        )


    def test_run_key_failure_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="run_keys",
            error_type="AccessDenied",
            message="Run-key collection failed.",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "Run Keys"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "No",
        )
        self.assertEqual(
            values["Run-key values observed"],
            "Unavailable",
        )
        self.assertEqual(
            section.tables,
            (),
        )
        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )


    def test_startup_entries_are_preserved(
        self,
    ):
        entry = StartupEntrySnapshot(
            scope="User",
            folder_path=(
                r"C:\Users\Alex\AppData\Roaming"
                r"\Microsoft\Windows\Start Menu"
                r"\Programs\Startup"
            ),
            entry_name="Blacklight Test.lnk",
            entry_path=(
                r"C:\Users\Alex\AppData\Roaming"
                r"\Microsoft\Windows\Start Menu"
                r"\Programs\Startup"
                r"\Blacklight Test.lnk"
            ),
            extension=".lnk",
            user_sid="S-1-5-21-1234",
            shortcut_target=(
                r"C:\Program Files\Blacklight"
                r"\blacklight-test.exe"
            ),
            shortcut_arguments="--startup",
            shortcut_working_directory=(
                r"C:\Program Files\Blacklight"
            ),
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                startup_entries=(entry,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "Startup Entries"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Startup entries observed"],
            "1",
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Scope",
                "Folder",
                "Entry name",
                "Entry path",
                "Extension",
                "User SID",
                "Shortcut target",
                "Shortcut arguments",
                "Shortcut working directory",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "User",
                    (
                        r"C:\Users\Alex\AppData\Roaming"
                        r"\Microsoft\Windows\Start Menu"
                        r"\Programs\Startup"
                    ),
                    "Blacklight Test.lnk",
                    (
                        r"C:\Users\Alex\AppData\Roaming"
                        r"\Microsoft\Windows\Start Menu"
                        r"\Programs\Startup"
                        r"\Blacklight Test.lnk"
                    ),
                    ".lnk",
                    "S-1-5-21-1234",
                    (
                        r"C:\Program Files\Blacklight"
                        r"\blacklight-test.exe"
                    ),
                    "--startup",
                    r"C:\Program Files\Blacklight",
                ),
            ),
        )


    def test_startup_entry_failure_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="startup_entries",
            error_type="AccessDenied",
            message="Startup-entry collection failed.",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "Startup Entries"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "No",
        )
        self.assertEqual(
            values["Startup entries observed"],
            "Unavailable",
        )
        self.assertEqual(
            section.tables,
            (),
        )
        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )


    def test_openssh_capabilities_are_preserved(
        self,
    ):
        capability = OpenSshCapabilitySnapshot(
            component="Server",
            capability_name=(
                "OpenSSH.Server~~~~0.0.1.0"
            ),
            state="Installed",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                openssh_capabilities=(
                    capability,
                ),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "OpenSSH Capabilities"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Capabilities observed"],
            "1",
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Component",
                "Capability",
                "State",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "Server",
                    (
                        "OpenSSH.Server"
                        "~~~~0.0.1.0"
                    ),
                    "Installed",
                ),
            ),
        )


    def test_openssh_capability_failure_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="openssh_capabilities",
            error_type="CollectorError",
            message="OpenSSH capability collection failed.",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "OpenSSH Capabilities"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "No",
        )
        self.assertEqual(
            values["Capabilities observed"],
            "Unavailable",
        )
        self.assertEqual(
            section.tables,
            (),
        )
        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )


    def test_openssh_server_config_is_preserved(
        self,
    ):
        config = OpenSshServerConfigSnapshot(
            config_path=(
                r"C:\ProgramData\ssh\sshd_config"
            ),
            present=True,
            directives=(
                OpenSshConfigDirectiveSnapshot(
                    keyword="Port",
                    arguments="2222",
                ),
                OpenSshConfigDirectiveSnapshot(
                    keyword="PasswordAuthentication",
                    arguments="no",
                    match_condition=(
                        "User blacklight"
                    ),
                ),
            ),
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                openssh_server_config=config,
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "OpenSSH Server Configuration"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Configuration path"],
            r"C:\ProgramData\ssh\sshd_config",
        )
        self.assertEqual(
            values["Configuration file present"],
            "Yes",
        )
        self.assertEqual(
            values["Directives observed"],
            "2",
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Keyword",
                "Arguments",
                "Match condition",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "Port",
                    "2222",
                    "Unavailable",
                ),
                (
                    "PasswordAuthentication",
                    "no",
                    "User blacklight",
                ),
            ),
        )


    def test_openssh_server_config_absence_is_observed(
        self,
    ):
        config = OpenSshServerConfigSnapshot(
            config_path=(
                r"C:\ProgramData\ssh\sshd_config"
            ),
            present=False,
            directives=(),
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                openssh_server_config=config,
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "OpenSSH Server Configuration"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Configuration path"],
            r"C:\ProgramData\ssh\sshd_config",
        )
        self.assertEqual(
            values["Configuration file present"],
            "No",
        )
        self.assertEqual(
            values["Directives observed"],
            "0",
        )
        self.assertEqual(
            section.tables,
            (),
        )


    def test_openssh_server_config_failure_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="openssh_server_config",
            error_type="CollectorError",
            message=(
                "OpenSSH server configuration "
                "collection failed."
            ),
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "OpenSSH Server Configuration"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "No",
        )
        self.assertEqual(
            values["Configuration path"],
            "Unavailable",
        )
        self.assertEqual(
            values["Configuration file present"],
            "Unavailable",
        )
        self.assertEqual(
            values["Directives observed"],
            "Unavailable",
        )
        self.assertEqual(
            section.tables,
            (),
        )
        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )


    def test_openssh_authorized_keys_are_preserved(
        self,
    ):
        user_location = (
            OpenSshAuthorizedKeyLocationSnapshot(
                scope="User",
                path=(
                    r"C:\Users\Alex"
                    r"\.ssh\authorized_keys"
                ),
                present=True,
                user_sid="S-1-5-21-1234",
                fingerprints=(
                    OpenSshAuthorizedKeyFingerprintSnapshot(
                        algorithm="ED25519",
                        bits=256,
                        fingerprint=(
                            "SHA256:"
                            "BlacklightTestFingerprint"
                        ),
                    ),
                ),
            )
        )

        administrators_location = (
            OpenSshAuthorizedKeyLocationSnapshot(
                scope="Administrators",
                path=(
                    r"C:\ProgramData\ssh"
                    r"\administrators_authorized_keys"
                ),
                present=False,
            )
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                openssh_authorized_key_locations=(
                    user_location,
                    administrators_location,
                ),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "OpenSSH Authorized Keys"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Locations observed"],
            "2",
        )
        self.assertEqual(
            values["Locations present"],
            "1",
        )
        self.assertEqual(
            values["Fingerprints observed"],
            "1",
        )

        self.assertEqual(
            len(section.tables),
            2,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Scope",
                "Path",
                "Present",
                "User SID",
                "Fingerprints",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "User",
                    (
                        r"C:\Users\Alex"
                        r"\.ssh\authorized_keys"
                    ),
                    "Yes",
                    "S-1-5-21-1234",
                    "1",
                ),
                (
                    "Administrators",
                    (
                        r"C:\ProgramData\ssh"
                        r"\administrators_authorized_keys"
                    ),
                    "No",
                    "Unavailable",
                    "0",
                ),
            ),
        )

        self.assertEqual(
            section.tables[1].columns,
            (
                "Scope",
                "Path",
                "User SID",
                "Algorithm",
                "Bits",
                "Fingerprint",
            ),
        )

        self.assertEqual(
            section.tables[1].rows,
            (
                (
                    "User",
                    (
                        r"C:\Users\Alex"
                        r"\.ssh\authorized_keys"
                    ),
                    "S-1-5-21-1234",
                    "ED25519",
                    "256",
                    (
                        "SHA256:"
                        "BlacklightTestFingerprint"
                    ),
                ),
            ),
        )


    def test_openssh_authorized_key_failure_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="openssh_authorized_keys",
            error_type="CollectorError",
            message=(
                "OpenSSH authorized-key "
                "collection failed."
            ),
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "OpenSSH Authorized Keys"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "No",
        )
        self.assertEqual(
            values["Locations observed"],
            "Unavailable",
        )
        self.assertEqual(
            values["Locations present"],
            "Unavailable",
        )
        self.assertEqual(
            values["Fingerprints observed"],
            "Unavailable",
        )
        self.assertEqual(
            section.tables,
            (),
        )
        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )


    def test_rdp_configuration_is_preserved(
        self,
    ):
        configuration = RdpConfigurationSnapshot(
            terminal_server_key_present=True,
            rdp_tcp_key_present=True,
            f_deny_ts_connections=0,
            user_authentication=1,
            port_number=3389,
            termservice_present=True,
            termservice_state="Running",
            termservice_start_mode="Manual",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                rdp_configuration=configuration,
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "RDP Configuration"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Terminal Server key present"],
            "Yes",
        )
        self.assertEqual(
            values["RDP-Tcp key present"],
            "Yes",
        )
        self.assertEqual(
            values["fDenyTSConnections"],
            "0",
        )
        self.assertEqual(
            values["UserAuthentication"],
            "1",
        )
        self.assertEqual(
            values["Port number"],
            "3389",
        )
        self.assertEqual(
            values["TermService present"],
            "Yes",
        )
        self.assertEqual(
            values["TermService state"],
            "Running",
        )
        self.assertEqual(
            values["TermService start mode"],
            "Manual",
        )

        self.assertEqual(
            section.tables,
            (),
        )


    def test_rdp_absence_is_observed(
        self,
    ):
        configuration = RdpConfigurationSnapshot(
            terminal_server_key_present=False,
            rdp_tcp_key_present=False,
            termservice_present=False,
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                rdp_configuration=configuration,
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "RDP Configuration"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Terminal Server key present"],
            "No",
        )
        self.assertEqual(
            values["RDP-Tcp key present"],
            "No",
        )
        self.assertEqual(
            values["fDenyTSConnections"],
            "Unavailable",
        )
        self.assertEqual(
            values["UserAuthentication"],
            "Unavailable",
        )
        self.assertEqual(
            values["Port number"],
            "Unavailable",
        )
        self.assertEqual(
            values["TermService present"],
            "No",
        )
        self.assertEqual(
            values["TermService state"],
            "Unavailable",
        )
        self.assertEqual(
            values["TermService start mode"],
            "Unavailable",
        )


    def test_rdp_failure_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="rdp_configuration",
            error_type="CollectorError",
            message="RDP configuration collection failed.",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "RDP Configuration"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "No",
        )
        self.assertEqual(
            values["Terminal Server key present"],
            "Unavailable",
        )
        self.assertEqual(
            values["RDP-Tcp key present"],
            "Unavailable",
        )
        self.assertEqual(
            values["TermService present"],
            "Unavailable",
        )

        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )


    def test_winrm_configuration_is_preserved(
        self,
    ):
        listener = WinRmListenerSnapshot(
            registry_name="*+HTTP",
            address="*",
            transport="HTTP",
            port=5985,
            uri_prefix="wsman",
            certificate_thumbprint=None,
        )

        configuration = WinRmConfigurationSnapshot(
            service_present=True,
            wsman_registry_present=True,
            service_registry_present=True,
            listener_registry_present=True,
            policy_registry_present=False,
            service_state="Running",
            service_start_mode="Auto",
            allow_remote_requests=1,
            listeners=(listener,),
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                winrm_configuration=configuration,
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "WinRM Configuration"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["WinRM service present"],
            "Yes",
        )
        self.assertEqual(
            values["Service state"],
            "Running",
        )
        self.assertEqual(
            values["Service start mode"],
            "Auto",
        )
        self.assertEqual(
            values["WSMan registry present"],
            "Yes",
        )
        self.assertEqual(
            values["Service registry present"],
            "Yes",
        )
        self.assertEqual(
            values["Listener registry present"],
            "Yes",
        )
        self.assertEqual(
            values["Policy registry present"],
            "No",
        )
        self.assertEqual(
            values["Allow remote requests"],
            "1",
        )
        self.assertEqual(
            values["Listeners observed"],
            "1",
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Registry name",
                "Address",
                "Transport",
                "Port",
                "URI prefix",
                "Certificate thumbprint",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "*+HTTP",
                    "*",
                    "HTTP",
                    "5985",
                    "wsman",
                    "Unavailable",
                ),
            ),
        )


    def test_winrm_absence_is_observed(
        self,
    ):
        configuration = WinRmConfigurationSnapshot(
            service_present=False,
            wsman_registry_present=False,
            service_registry_present=False,
            listener_registry_present=False,
            policy_registry_present=False,
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                winrm_configuration=configuration,
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "WinRM Configuration"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["WinRM service present"],
            "No",
        )
        self.assertEqual(
            values["Service state"],
            "Unavailable",
        )
        self.assertEqual(
            values["Service start mode"],
            "Unavailable",
        )
        self.assertEqual(
            values["WSMan registry present"],
            "No",
        )
        self.assertEqual(
            values["Service registry present"],
            "No",
        )
        self.assertEqual(
            values["Listener registry present"],
            "No",
        )
        self.assertEqual(
            values["Policy registry present"],
            "No",
        )
        self.assertEqual(
            values["Allow remote requests"],
            "Unavailable",
        )
        self.assertEqual(
            values["Listeners observed"],
            "0",
        )
        self.assertEqual(
            section.tables,
            (),
        )


    def test_winrm_failure_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="winrm_configuration",
            error_type="CollectorError",
            message=(
                "WinRM configuration "
                "collection failed."
            ),
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "WinRM Configuration"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "No",
        )
        self.assertEqual(
            values["WinRM service present"],
            "Unavailable",
        )
        self.assertEqual(
            values["Listeners observed"],
            "Unavailable",
        )
        self.assertEqual(
            section.tables,
            (),
        )
        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )


    def test_powershell_remoting_plugins_are_preserved(
        self,
    ):
        configured = PowerShellRemotingPluginSnapshot(
            registry_name="Microsoft.PowerShell",
            config_xml_present=True,
            plugin_name="Microsoft.PowerShell",
            enabled=True,
            filename=(
                r"C:\Windows\System32"
                r"\pwrshplugin.dll"
            ),
            ps_version="5.1",
            architecture="64",
            resource_uris=(
                (
                    "http://schemas.microsoft.com/"
                    "powershell/Microsoft.PowerShell"
                ),
            ),
            security_sddl=(
                "O:NSG:BAD:P(A;;GA;;;BA)",
            ),
        )

        missing_xml = PowerShellRemotingPluginSnapshot(
            registry_name="PowerShell.Test",
            config_xml_present=False,
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                powershell_remoting_plugins=(
                    configured,
                    missing_xml,
                ),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "PowerShell Remoting Plugins"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Plugins observed"],
            "2",
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Registry name",
                "Config XML present",
                "Plugin name",
                "Enabled",
                "Filename",
                "PowerShell version",
                "Architecture",
                "Resource URIs",
                "Security SDDL",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "Microsoft.PowerShell",
                    "Yes",
                    "Microsoft.PowerShell",
                    "Yes",
                    (
                        r"C:\Windows\System32"
                        r"\pwrshplugin.dll"
                    ),
                    "5.1",
                    "64",
                    (
                        "http://schemas.microsoft.com/"
                        "powershell/Microsoft.PowerShell"
                    ),
                    "O:NSG:BAD:P(A;;GA;;;BA)",
                ),
                (
                    "PowerShell.Test",
                    "No",
                    "Unavailable",
                    "Unavailable",
                    "Unavailable",
                    "Unavailable",
                    "Unavailable",
                    "None observed",
                    "None observed",
                ),
            ),
        )


    def test_powershell_remoting_empty_collection_is_observed(
        self,
    ):
        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                powershell_remoting_plugins=(),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "PowerShell Remoting Plugins"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Plugins observed"],
            "0",
        )
        self.assertEqual(
            section.tables,
            (),
        )


    def test_powershell_remoting_failure_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="powershell_remoting_plugins",
            error_type="CollectorError",
            message=(
                "PowerShell remoting plug-in "
                "collection failed."
            ),
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "PowerShell Remoting Plugins"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "No",
        )
        self.assertEqual(
            values["Plugins observed"],
            "Unavailable",
        )
        self.assertEqual(
            section.tables,
            (),
        )
        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )


    def test_wmi_event_filters_are_preserved(
        self,
    ):
        event_filter = WmiEventFilterSnapshot(
            subscription_namespace=(
                r"root\subscription"
            ),
            name="BlacklightFilter",
            event_namespace=r"root\cimv2",
            query_language="WQL",
            query=(
                "SELECT * FROM "
                "__InstanceCreationEvent"
            ),
            event_access="AccessDescriptor",
            creator_sid="S-1-5-18",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                wmi_event_filters=(
                    event_filter,
                ),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "WMI Event Filters"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Filters observed"],
            "1",
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Subscription namespace",
                "Name",
                "Event namespace",
                "Query language",
                "Query",
                "Event access",
                "Creator SID",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    r"root\subscription",
                    "BlacklightFilter",
                    r"root\cimv2",
                    "WQL",
                    (
                        "SELECT * FROM "
                        "__InstanceCreationEvent"
                    ),
                    "AccessDescriptor",
                    "S-1-5-18",
                ),
            ),
        )


    def test_wmi_event_consumers_are_preserved(
        self,
    ):
        consumer = WmiEventConsumerSnapshot(
            subscription_namespace=(
                r"root\subscription"
            ),
            consumer_class=(
                "CommandLineEventConsumer"
            ),
            name="BlacklightConsumer",
            creator_sid="S-1-5-18",
            properties=(
                WmiConsumerPropertySnapshot(
                    name="CommandLineTemplate",
                    value=(
                        r"C:\Windows\System32"
                        r"\cmd.exe /c whoami"
                    ),
                    value_type="String",
                ),
                WmiConsumerPropertySnapshot(
                    name="RunInteractively",
                    value="False",
                    value_type="Boolean",
                ),
            ),
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                wmi_event_consumers=(
                    consumer,
                ),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "WMI Event Consumers"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Consumers observed"],
            "1",
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Subscription namespace",
                "Consumer class",
                "Name",
                "Creator SID",
                "Properties",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    r"root\subscription",
                    "CommandLineEventConsumer",
                    "BlacklightConsumer",
                    "S-1-5-18",
                    (
                        "CommandLineTemplate="
                        r"C:\Windows\System32"
                        r"\cmd.exe /c whoami"
                        " (String), "
                        "RunInteractively=False "
                        "(Boolean)"
                    ),
                ),
            ),
        )


    def test_wmi_event_bindings_are_preserved(
        self,
    ):
        binding = WmiEventBindingSnapshot(
            subscription_namespace=(
                r"root\subscription"
            ),
            filter_reference=(
                r'__EventFilter.Name="BlacklightFilter"'
            ),
            consumer_reference=(
                r'CommandLineEventConsumer.'
                r'Name="BlacklightConsumer"'
            ),
            creator_sid="S-1-5-18",
            deliver_synchronously=True,
            delivery_qos=1,
            maintain_security_context=True,
            slow_down_providers=False,
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                wmi_event_bindings=(
                    binding,
                ),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "WMI Event Bindings"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Bindings observed"],
            "1",
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Subscription namespace",
                "Filter reference",
                "Consumer reference",
                "Creator SID",
                "Deliver synchronously",
                "Delivery QoS",
                "Maintain security context",
                "Slow down providers",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    r"root\subscription",
                    (
                        r'__EventFilter.Name='
                        r'"BlacklightFilter"'
                    ),
                    (
                        r'CommandLineEventConsumer.'
                        r'Name="BlacklightConsumer"'
                    ),
                    "S-1-5-18",
                    "Yes",
                    "1",
                    "Yes",
                    "No",
                ),
            ),
        )


    def test_wmi_subscription_failure_marks_all_sections_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="wmi_subscriptions",
            error_type="CollectorError",
            message="WMI subscription collection failed.",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        expected_counts = {
            "WMI Event Filters": "Filters observed",
            "WMI Event Consumers": "Consumers observed",
            "WMI Event Bindings": "Bindings observed",
        }

        for title, count_label in expected_counts.items():
            section = next(
                section
                for section in document.sections
                if section.title == title
            )

            values = {
                field.label: field.value
                for field in section.fields
            }

            self.assertEqual(
                values["Evidence available"],
                "No",
            )
            self.assertEqual(
                values[count_label],
                "Unavailable",
            )
            self.assertEqual(
                section.tables,
                (),
            )
            self.assertIn(
                (
                    "Unavailable evidence must not "
                    "be interpreted as absence."
                ),
                section.notes,
            )


    def test_system_addresses_are_preserved(
        self,
    ):
        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                system_addresses=(
                    "192.168.1.25",
                    "fe80::1234",
                ),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "System Addresses"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Addresses observed"],
            "2",
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Address",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    "192.168.1.25",
                ),
                (
                    "fe80::1234",
                ),
            ),
        )


    def test_system_addresses_empty_collection_is_observed(
        self,
    ):
        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                system_addresses=(),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "System Addresses"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Addresses observed"],
            "0",
        )
        self.assertEqual(
            section.tables,
            (),
        )


    def test_system_address_failure_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="system_addresses",
            error_type="CollectorError",
            message="System address collection failed.",
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title == "System Addresses"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "No",
        )
        self.assertEqual(
            values["Addresses observed"],
            "Unavailable",
        )
        self.assertEqual(
            section.tables,
            (),
        )
        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )


    def test_package_install_locations_are_preserved(
        self,
    ):
        package = PackageInstallLocationSnapshot(
            package_family_name=(
                "Microsoft.BlacklightTest_"
                "8wekyb3d8bbwe"
            ),
            install_locations=(
                (
                    r"C:\Program Files\WindowsApps"
                    r"\Microsoft.BlacklightTest_1.0"
                ),
                (
                    r"D:\WindowsApps"
                    r"\Microsoft.BlacklightTest_1.0"
                ),
            ),
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                package_install_locations=(
                    package,
                ),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "Package Install Locations"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Package families observed"],
            "1",
        )
        self.assertEqual(
            values["Install locations observed"],
            "2",
        )

        self.assertEqual(
            len(section.tables),
            1,
        )

        self.assertEqual(
            section.tables[0].columns,
            (
                "Package family",
                "Install locations",
            ),
        )

        self.assertEqual(
            section.tables[0].rows,
            (
                (
                    (
                        "Microsoft.BlacklightTest_"
                        "8wekyb3d8bbwe"
                    ),
                    (
                        r"C:\Program Files\WindowsApps"
                        r"\Microsoft.BlacklightTest_1.0"
                        ", "
                        r"D:\WindowsApps"
                        r"\Microsoft.BlacklightTest_1.0"
                    ),
                ),
            ),
        )


    def test_package_install_locations_empty_collection_is_observed(
        self,
    ):
        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(),
                package_install_locations=(),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "Package Install Locations"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "Yes",
        )
        self.assertEqual(
            values["Package families observed"],
            "0",
        )
        self.assertEqual(
            values["Install locations observed"],
            "0",
        )
        self.assertEqual(
            section.tables,
            (),
        )


    def test_package_install_location_failure_is_unavailable(
        self,
    ):
        error = CollectionErrorSnapshot(
            collector="package_install_locations",
            error_type="CollectorError",
            message=(
                "Package install location "
                "collection failed."
            ),
        )

        document = build_current_state_report(
            ScanSnapshot(
                metadata=_metadata(
                    complete=False
                ),
                collection_errors=(error,),
            )
        )

        section = next(
            section
            for section in document.sections
            if section.title
            == "Package Install Locations"
        )

        values = {
            field.label: field.value
            for field in section.fields
        }

        self.assertEqual(
            values["Evidence available"],
            "No",
        )
        self.assertEqual(
            values["Package families observed"],
            "Unavailable",
        )
        self.assertEqual(
            values["Install locations observed"],
            "Unavailable",
        )
        self.assertEqual(
            section.tables,
            (),
        )
        self.assertIn(
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
            section.notes,
        )


    def test_report_model_contains_no_scan_object(
        self,
    ):
        scan = ScanSnapshot(
            metadata=_metadata()
        )

        document = build_current_state_report(
            scan
        )

        self.assertNotIn(
            scan,
            document.sections,
        )


if __name__ == "__main__":
    unittest.main()
