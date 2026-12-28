import unittest
from unittest.mock import patch

from blacklight.collectors.firewall_profiles import (
    FirewallProfileCollectorError,
)
from blacklight.collectors.firewall_rules import (
    FirewallRuleCollectorError,
)
from blacklight.collectors.network_connection_profiles import (
    NetworkConnectionProfileCollectorError,
)
from blacklight.collectors.services import (
    ServiceCollectorError,
)
from blacklight.collectors.run_keys import (
    RunKeyCollectorError,
)
from blacklight.collectors.openssh_authorized_keys import (
    OpenSshAuthorizedKeyCollectorError,
)
from blacklight.collectors.openssh_capabilities import (
    OpenSshCapabilityCollectorError,
)
from blacklight.collectors.openssh_config import (
    OpenSshConfigCollectorError,
)
from blacklight.collectors.rdp import (
    RdpCollectorError,
)
from blacklight.collectors.winrm import (
    WinRmCollectorError,
)
from blacklight.collectors.powershell_remoting import (
    PowerShellRemotingCollectorError,
)
from blacklight.collectors.startup_entries import (
    StartupEntryCollectorError,
)
from blacklight.collectors.wmi_subscriptions import (
    WmiSubscriptionCollection,
    WmiSubscriptionCollectorError,
)
from blacklight.collectors.scheduled_tasks import (
    ScheduledTaskCollectorError,
)
from blacklight.collectors.system_context import (
    SystemContextCollectorError,
)
from blacklight.core.machine_identity import (
    MachineIdentityError,
)
from blacklight.core.scan_runner import (
    ScanProgress,
    ScanRunnerError,
    run_scan,
)
from blacklight.models.firewall import FirewallProfileSnapshot
from blacklight.models.network import (
    ListenerExposure,
    ListenerSnapshot,
    NetworkConnectionProfileSnapshot,
)
from blacklight.models.system import SystemContextSnapshot


def _context(
    *,
    elevated=True,
) -> SystemContextSnapshot:
    return SystemContextSnapshot(
        hostname="TEST-PC",
        user_account=r"TEST-PC\User",
        windows_name="Windows 11",
        windows_product="Windows 10 Pro",
        windows_edition="Professional",
        windows_version="10.0.26200",
        windows_build="26200",
        architecture="AMD64",
        is_elevated=elevated,
        supported_os=True,
        support_status="Supported - Windows 11",
    )


class ScanProgressTests(unittest.TestCase):
    def test_percentage_is_derived_from_completed_work(
        self,
    ):
        progress = ScanProgress(
            completed=7,
            total=21,
            stage="Collecting firewall rules",
        )

        self.assertEqual(
            progress.percentage,
            33,
        )



    def test_run_scan_reports_initial_progress(
        self,
    ):
        progress_updates = []

        with patch(
            "blacklight.core.scan_runner."
            "collect_system_context",
            side_effect=SystemContextCollectorError(
                "stop after initial progress"
            ),
        ):
            with self.assertRaises(
                ScanRunnerError
            ):
                run_scan(
                    progress_callback=(
                        progress_updates.append
                    )
                )

        self.assertEqual(
            progress_updates,
            [
                ScanProgress(
                    completed=0,
                    total=25,
                    stage=(
                        "Establishing system context"
                    ),
                ),
            ],
        )



    def test_run_scan_reports_machine_identity_progress(
        self,
    ):
        progress_updates = []

        with (
            patch(
                "blacklight.core.scan_runner."
                "collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "get_machine_id",
                side_effect=MachineIdentityError(
                    "stop after machine identity"
                ),
            ),
        ):
            with self.assertRaises(
                ScanRunnerError
            ):
                run_scan(
                    progress_callback=(
                        progress_updates.append
                    )
                )

        self.assertEqual(
            progress_updates,
            [
                ScanProgress(
                    completed=0,
                    total=25,
                    stage=(
                        "Establishing system context"
                    ),
                ),
                ScanProgress(
                    completed=1,
                    total=25,
                    stage=(
                        "Establishing machine identity"
                    ),
                ),
            ],
        )



class ScanRunnerTests(unittest.TestCase):
    def test_firmware_collection_failure_preserves_other_evidence(self):
        from blacklight.collectors.platform_firmware import (
            PlatformFirmwareCollectorError,
        )

        # Simulate a failed firmware query while allowing
        # Blacklight's other collectors to complete normally.
        with (
            patch(
                "blacklight.core.scan_runner.collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner.get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner.collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_system_addresses",
                return_value=("192.0.2.10",),
            ) as address_collector,
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
            patch(
                "blacklight.core.scan_runner.collect_platform_firmware",
                side_effect=PlatformFirmwareCollectorError(
                    "Simulated CIM access failure"
                ),
            ) as firmware_collector,
        ):
            scan = run_scan()

        firmware_collector.assert_called_once_with()
        address_collector.assert_called_once_with()

        # Missing firmware evidence must never be represented
        # by fabricated manufacturer or BIOS version values.
        self.assertIsNone(scan.platform_firmware)

        # An optional collector failure must not discard
        # evidence gathered from other system components.
        self.assertEqual(
            scan.system_addresses,
            ("192.0.2.10",),
        )
        self.assertEqual(
            scan.metadata.machine_id,
            "bl-machine-test",
        )

        errors = [
            error
            for error in scan.collection_errors
            if error.collector == "platform_firmware"
        ]

        self.assertEqual(len(errors), 1)
        self.assertEqual(
            errors[0].error_type,
            "PlatformFirmwareCollectorError",
        )
        self.assertIn(
            "Simulated CIM access failure",
            errors[0].message,
        )
        self.assertTrue(errors[0].affects_completeness)
        self.assertFalse(scan.metadata.scan_complete)


    def test_tpm_collection_failure_preserves_other_evidence(self):
        from blacklight.collectors.tpm import TpmCollectorError

        # Simulate a completely blocked TPM collection.
        # The existing setUp mock prevents access to real
        # TPM hardware throughout the scan-runner tests.
        self.mock_tpm.side_effect = TpmCollectorError(
            "Simulated TPM access denied"
        )

        with (
            patch(
                "blacklight.core.scan_runner.collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner.get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner.collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_system_addresses",
                return_value=("192.0.2.10",),
            ) as address_collector,
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
        ):
            scan = run_scan()

        self.mock_tpm.assert_called_once_with()
        address_collector.assert_called_once_with()

        # An access-denied result is not evidence that
        # the machine lacks a TPM.
        self.assertIsNone(scan.tpm)

        # A failed optional collector must not discard
        # evidence from successful independent collectors.
        self.assertEqual(
            scan.system_addresses,
            ("192.0.2.10",),
        )
        self.assertEqual(
            scan.metadata.machine_id,
            "bl-machine-test",
        )

        errors = [
            error
            for error in scan.collection_errors
            if error.collector == "tpm"
        ]

        self.assertEqual(len(errors), 1)
        self.assertEqual(
            errors[0].error_type,
            "TpmCollectorError",
        )
        self.assertIn(
            "Simulated TPM access denied",
            errors[0].message,
        )
        self.assertTrue(errors[0].affects_completeness)
        self.assertFalse(scan.metadata.scan_complete)


    def test_partial_wake_on_lan_failure_marks_scan_incomplete(self):
        from blacklight.models.wake_on_lan import (
            WakeOnLanAdapterSnapshot,
        )

        # Both adapters are synthetic. Preserve valid evidence
        # while recording that coverage is incomplete.
        adapters = (
            WakeOnLanAdapterSnapshot(
                interface_alias="TEST-ETHERNET",
                interface_guid=None,
                wake_on_magic_packet="Enabled",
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
        )

        self.mock_wake_on_lan.return_value = adapters

        with (
            patch(
                "blacklight.core.scan_runner.collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner.get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner.collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_system_addresses",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
        ):
            scan = run_scan()

        self.mock_wake_on_lan.assert_called_once_with()

        # Never discard the successfully collected adapter.
        self.assertEqual(scan.wake_on_lan_adapters, adapters)

        errors = [
            error
            for error in scan.collection_errors
            if error.collector == "wake_on_lan"
        ]

        # One failed adapter must affect completeness,
        # even though other adapter evidence was collected.
        self.assertEqual(len(errors), 1)
        self.assertTrue(errors[0].affects_completeness)
        self.assertFalse(scan.metadata.scan_complete)


    def test_wake_on_lan_collection_failure_preserves_evidence(self):
        from unittest.mock import patch

        from blacklight.collectors.wake_on_lan import (
            WakeOnLanCollectorError,
        )
        from blacklight.models.tpm import TpmSnapshot

        # All evidence is synthetic. A Wake-on-LAN failure
        # must not discard a successful TPM observation.
        tpm = TpmSnapshot(
            present=True,
            spec_version="2.0",
            ready=False,
            restart_pending=None,
            physical_presence_request=0,
        )
        self.mock_tpm.return_value = tpm

        self.mock_wake_on_lan.side_effect = (
            WakeOnLanCollectorError(
                "Simulated Wake-on-LAN access denied"
            )
        )

        with (
            patch(
                "blacklight.core.scan_runner.collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner.get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner.collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_system_addresses",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
        ):
            scan = run_scan()

        self.mock_wake_on_lan.assert_called_once_with()

        # An unavailable observation is not Disabled.
        self.assertIsNone(scan.wake_on_lan_adapters)

        errors = [
            error
            for error in scan.collection_errors
            if error.collector == "wake_on_lan"
        ]

        self.assertEqual(len(errors), 1)
        self.assertEqual(
            errors[0].error_type,
            "WakeOnLanCollectorError",
        )
        self.assertIn(
            "Simulated Wake-on-LAN access denied",
            errors[0].message,
        )
        self.assertTrue(errors[0].affects_completeness)
        self.assertFalse(scan.metadata.scan_complete)

        # Previously collected evidence must survive.
        self.assertEqual(scan.tpm, tpm)


    def test_virtualization_collection_failure_preserves_other_evidence(self):
        from blacklight.collectors.virtualization import (
            VirtualizationCollectorError,
        )
        from blacklight.models.tpm import TpmSnapshot

        # All evidence is synthetic. A failed virtualization
        # collector must not discard successful TPM evidence.
        tpm = TpmSnapshot(
            present=True,
            spec_version="2.0",
            ready=False,
            restart_pending=None,
            physical_presence_request=0,
        )

        self.mock_tpm.return_value = tpm
        self.mock_virtualization.side_effect = (
            VirtualizationCollectorError(
                "Simulated virtualization CIM access denied"
            )
        )

        with (
            patch(
                "blacklight.core.scan_runner.collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner.get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner.collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_system_addresses",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
        ):
            scan = run_scan()

        self.mock_virtualization.assert_called_once_with()

        # Collection failure is not evidence that
        # virtualization or VBS is disabled.
        self.assertIsNone(scan.virtualization)

        errors = [
            error
            for error in scan.collection_errors
            if error.collector == "virtualization"
        ]

        self.assertEqual(len(errors), 1)
        self.assertEqual(
            errors[0].error_type,
            "VirtualizationCollectorError",
        )
        self.assertIn(
            "Simulated virtualization CIM access denied",
            errors[0].message,
        )
        self.assertTrue(errors[0].affects_completeness)
        self.assertFalse(scan.metadata.scan_complete)

        # Successful evidence from another collector survives.
        self.assertEqual(scan.tpm, tpm)


    def test_partial_virtualization_failure_preserves_evidence(self):
        from blacklight.models.virtualization import (
            VirtualizationSnapshot,
        )

        # Synthetic evidence: Device Guard fails while
        # other Windows CIM queries succeed.
        evidence = VirtualizationSnapshot(
            hypervisor_present=True,
            virtualization_firmware_enabled=True,
            vm_monitor_mode_extensions=False,
            vbs_status=None,
            computer_system_query_status="Succeeded",
            processor_query_status="Succeeded",
            device_guard_query_status="Failed",
        )

        self.mock_virtualization.return_value = evidence

        with (
            patch(
                "blacklight.core.scan_runner.collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner.get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner.collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_system_addresses",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
        ):
            scan = run_scan()

        self.mock_virtualization.assert_called_once_with()

        # Preserve valid observations despite partial failure.
        self.assertEqual(scan.virtualization, evidence)

        errors = [
            error
            for error in scan.collection_errors
            if error.collector == "virtualization"
        ]

        # A failed CIM query must affect scan completeness.
        self.assertEqual(len(errors), 1)
        self.assertEqual(
            errors[0].error_type,
            "VirtualizationCollectorError",
        )
        self.assertTrue(errors[0].affects_completeness)
        self.assertFalse(scan.metadata.scan_complete)


    def test_successful_scan_includes_virtualization(self):
        from blacklight.models.virtualization import (
            VirtualizationSnapshot,
        )

        # Synthetic Windows virtualization observations.
        # No real hardware or security values enter tests.
        evidence = VirtualizationSnapshot(
            hypervisor_present=True,
            virtualization_firmware_enabled=True,
            vm_monitor_mode_extensions=True,
            vbs_status=2,
            computer_system_query_status="Succeeded",
            processor_query_status="Succeeded",
            device_guard_query_status="Succeeded",
        )

        self.mock_virtualization.return_value = evidence

        with (
            patch(
                "blacklight.core.scan_runner.collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner.get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner.collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_system_addresses",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
        ):
            scan = run_scan()

        # Runner integration must actually invoke the
        # collector and preserve its evidence.
        self.mock_virtualization.assert_called_once_with()
        self.assertEqual(scan.virtualization, evidence)


    def test_successful_scan_includes_wake_on_lan(self):
        from blacklight.models.wake_on_lan import (
            WakeOnLanAdapterSnapshot,
        )

        # Synthetic adapter evidence only. No real device
        # identifiers or hardware settings enter the tests.
        adapters = (
            WakeOnLanAdapterSnapshot(
                interface_alias="TEST-ETHERNET",
                interface_guid=(
                    "00000000-0000-4000-8000-000000000001"
                ),
                wake_on_magic_packet="Enabled",
                wake_on_pattern="Disabled",
            ),
        )

        self.mock_wake_on_lan.return_value = adapters

        # Reuse the established scan-runner mock pattern.
        # The Wake-on-LAN collector must remain mocked even
        # when the production scan runner begins calling it.
        with (
            patch(
                "blacklight.core.scan_runner.collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner.get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner.collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_system_addresses",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
        ):
            scan = run_scan()

        # Collection must occur once, and its adapter-specific
        # evidence must survive in the completed snapshot.
        self.mock_wake_on_lan.assert_called_once_with()
        self.assertEqual(
            scan.wake_on_lan_adapters,
            adapters,
        )


    def test_successful_scan_includes_firmware_and_tpm(self):
        from blacklight.models.platform_firmware import (
            PlatformFirmwareSnapshot,
        )
        from blacklight.models.tpm import TpmSnapshot

        firmware = PlatformFirmwareSnapshot(
            bios_manufacturer="Example Firmware Vendor",
            bios_version="TEST-BIOS-001",
            bios_release_date="2024-01-15",
        )

        # Synthetic TPM evidence. These values must never
        # come from the machine running the test suite.
        tpm = TpmSnapshot(
            present=True,
            spec_version="2.0",
            ready=False,
            restart_pending=None,
            physical_presence_request=0,
        )
        self.mock_tpm.return_value = tpm

        # Reuse the class's existing collector mocks.
        # Mock the remaining dependencies so this test never
        # queries the actual development machine.
        with (
            patch(
                "blacklight.core.scan_runner.collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner.get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner.collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner.collect_system_addresses",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
            patch(
                "blacklight.core.scan_runner.collect_platform_firmware",
                create=True,
                return_value=firmware,
            ) as firmware_collector,
        ):
            scan = run_scan()

        # BIOS evidence belongs in the completed scan, not
        # just in a standalone collector result.
        firmware_collector.assert_called_once_with()
        self.assertEqual(
            scan.platform_firmware,
            firmware,
        )
        # TPM must be collected and retained in the scan.
        # Preserve False, zero, and Unknown independently.
        self.mock_tpm.assert_called_once_with()
        self.assertEqual(scan.tpm, tpm)

        self.assertTrue(scan.metadata.scan_complete)


    def setUp(self):
        # Keep unit tests independent of the actual motherboard
        # and Windows CIM environment.

        # Never query actual Windows virtualization or VBS
        # settings during scan-runner unit tests.
        # create=True supports RED before runner integration.
        patcher = patch(
            "blacklight.core.scan_runner.collect_virtualization",
            return_value=None,
            create=True,
        )
        self.addCleanup(patcher.stop)
        self.mock_virtualization = patcher.start()


        # Never query actual adapter power-management settings
        # during scan-runner unit tests. create=True supports
        # the RED stage before the collector is integrated.
        patcher = patch(
            "blacklight.core.scan_runner.collect_wake_on_lan",
            return_value=(),
            create=True,
        )
        self.addCleanup(patcher.stop)
        self.mock_wake_on_lan = patcher.start()


        # Never query the real TPM from scan-runner unit tests.
        # create=True allows this mock before the runner imports
        # the new collector, supporting the RED stage.
        patcher = patch(
            "blacklight.core.scan_runner.collect_tpm",
            return_value=None,
            create=True,
        )
        self.addCleanup(patcher.stop)
        self.mock_tpm = patcher.start()

        patcher = patch(
            "blacklight.core.scan_runner.collect_platform_firmware",
            return_value=None,
        )
        self.addCleanup(patcher.stop)
        self.mock_platform_firmware = patcher.start()

        patcher = patch(
            "blacklight.core.scan_runner.collect_firewall_profiles",
            return_value=(),
        )
        self.addCleanup(patcher.stop)
        self.mock_firewall_profiles = patcher.start()

        patcher = patch(
            "blacklight.core.scan_runner."
            "collect_network_connection_profiles",
            return_value=(),
        )
        self.addCleanup(patcher.stop)
        self.mock_network_connection_profiles = (
            patcher.start()
        )

        patcher = patch(
            "blacklight.core.scan_runner.collect_services",
            return_value=(),
        )
        self.addCleanup(patcher.stop)
        self.mock_services = patcher.start()

        patcher = patch(
            "blacklight.core.scan_runner."
            "collect_scheduled_tasks",
            return_value=(),
        )
        self.addCleanup(patcher.stop)
        self.mock_scheduled_tasks = patcher.start()

        patcher = patch(
            "blacklight.core.scan_runner.collect_run_keys",
            return_value=(),
        )
        self.addCleanup(patcher.stop)
        self.mock_run_keys = patcher.start()

        patcher = patch(
            "blacklight.core.scan_runner."
            "collect_startup_entries",
            return_value=(),
        )
        self.addCleanup(patcher.stop)
        self.mock_startup_entries = patcher.start()

        patcher = patch(
            "blacklight.core.scan_runner."
            "collect_openssh_capabilities",
            return_value=(),
        )
        self.addCleanup(patcher.stop)
        self.mock_openssh_capabilities = (
            patcher.start()
        )

        patcher = patch(
            "blacklight.core.scan_runner."
            "collect_openssh_server_config",
            return_value=None,
        )
        self.addCleanup(patcher.stop)
        self.mock_openssh_config = (
            patcher.start()
        )

        patcher = patch(
            "blacklight.core.scan_runner."
            "collect_openssh_authorized_keys",
            return_value=(),
        )
        self.addCleanup(patcher.stop)
        self.mock_openssh_authorized_keys = (
            patcher.start()
        )

        patcher = patch(
            "blacklight.core.scan_runner."
            "collect_rdp_configuration",
            return_value=None,
        )
        self.addCleanup(patcher.stop)
        self.mock_rdp_configuration = (
            patcher.start()
        )

        patcher = patch(
            "blacklight.core.scan_runner."
            "collect_winrm_configuration",
            return_value=None,
        )
        self.addCleanup(patcher.stop)
        self.mock_winrm_configuration = (
            patcher.start()
        )

        patcher = patch(
            "blacklight.core.scan_runner."
            "collect_powershell_remoting_plugins",
            return_value=(),
        )
        self.addCleanup(patcher.stop)
        self.mock_powershell_remoting_plugins = (
            patcher.start()
        )

        patcher = patch(
            "blacklight.core.scan_runner."
            "collect_local_groups",
            return_value=(),
        )
        self.addCleanup(patcher.stop)
        self.mock_local_groups = patcher.start()

        patcher = patch(
            "blacklight.core.scan_runner."
            "collect_wmi_subscriptions",
            return_value=WmiSubscriptionCollection(
                filters=(),
                consumers=(),
                bindings=(),
            ),
        )
        self.addCleanup(patcher.stop)
        self.mock_wmi_subscriptions = patcher.start()

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_successful_scan_reports_full_progress_sequence(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        progress_updates = []

        run_scan(
            progress_callback=(
                progress_updates.append
            )
        )

        expected_stages = [
            "Establishing system context",
            "Establishing machine identity",
            "Collecting TCP listeners",
            "Collecting firewall rules",
            "Collecting firewall profiles",
            "Collecting network connection profiles",
            "Collecting services",
            "Collecting scheduled tasks",
            "Collecting Run keys",
            "Collecting startup entries",
            "Collecting OpenSSH capabilities",
            "Collecting OpenSSH server configuration",
            "Collecting OpenSSH authorized keys",
            "Collecting RDP configuration",
            "Collecting WinRM configuration",
            "Collecting PowerShell remoting plugins",
            "Collecting local groups",
            "Collecting WMI subscriptions",
            "Collecting system addresses",
            "Collecting package install locations",
            "Collecting platform firmware",
            "Collecting TPM",
            "Collecting Wake-on-LAN",
            "Collecting virtualization",
            "Finalizing scan",
            "Scan complete",
        ]

        self.assertEqual(
            [
                update.completed
                for update in progress_updates
            ],
            list(range(26)),
        )

        self.assertTrue(
            all(
                update.total == 25
                for update in progress_updates
            )
        )

        self.assertEqual(
            [
                update.stage
                for update in progress_updates
            ],
            expected_stages,
        )


    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        side_effect=FirewallRuleCollectorError(
            "stop after TCP progress"
        ),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_progress_advances_between_collectors(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        progress_updates = []

        run_scan(
            progress_callback=(
                progress_updates.append
            )
        )

        self.assertEqual(
            progress_updates[:4],
            [
                ScanProgress(
                    completed=0,
                    total=25,
                    stage=(
                        "Establishing system context"
                    ),
                ),
                ScanProgress(
                    completed=1,
                    total=25,
                    stage=(
                        "Establishing machine identity"
                    ),
                ),
                ScanProgress(
                    completed=2,
                    total=25,
                    stage=(
                        "Collecting TCP listeners"
                    ),
                ),
                ScanProgress(
                    completed=3,
                    total=25,
                    stage=(
                        "Collecting firewall rules"
                    ),
                ),
            ],
        )


    @patch(
        "blacklight.core.scan_runner._now_iso",
        side_effect=(
            "2026-09-25T23:00:00-04:00",
            "2026-09-25T23:00:10-04:00",
        ),
    )
    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=("192.168.1.50",),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={
            "Example.App_abc": [
                r"C:\Program Files\WindowsApps\Example",
            ]
        },
    )
    def test_successful_elevated_scan_is_complete(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
        mock_now,
    ):
        listener = ListenerSnapshot(
            local_address="0.0.0.0",
            local_port=8080,
            exposure=(
                ListenerExposure.ALL_INTERFACES
            ),
        )

        mock_tcp.return_value = (listener,)

        scan = run_scan()

        self.assertTrue(
            scan.metadata.scan_complete
        )
        self.assertTrue(
            scan.metadata.is_elevated
        )
        self.assertEqual(
            scan.metadata.machine_id,
            "bl-machine-test",
        )
        self.assertEqual(
            scan.metadata.started_at,
            "2026-09-25T23:00:00-04:00",
        )
        self.assertEqual(
            scan.metadata.completed_at,
            "2026-09-25T23:00:10-04:00",
        )
        self.assertEqual(
            scan.tcp_listeners,
            (listener,),
        )
        self.assertEqual(
            scan.system_addresses,
            ("192.168.1.50",),
        )
        self.assertEqual(
            scan.package_install_locations[
                0
            ].package_family_name,
            "Example.App_abc",
        )
        self.assertEqual(
            scan.collection_errors,
            (),
        )

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(elevated=False),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_non_elevated_scan_is_partial_without_error(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        scan = run_scan()

        self.assertFalse(
            scan.metadata.scan_complete
        )
        self.assertFalse(
            scan.metadata.is_elevated
        )
        self.assertEqual(
            scan.collection_errors,
            (),
        )

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        side_effect=FirewallRuleCollectorError(
            "Firewall failed"
        ),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=("192.168.1.50",),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_collector_failure_preserves_other_evidence(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        scan = run_scan()

        self.assertFalse(
            scan.metadata.scan_complete
        )
        self.assertEqual(
            scan.firewall_rules,
            (),
        )
        self.assertEqual(
            scan.system_addresses,
            ("192.168.1.50",),
        )
        self.assertEqual(
            len(scan.collection_errors),
            1,
        )

        error = scan.collection_errors[0]

        self.assertEqual(
            error.collector,
            "firewall_rules",
        )
        self.assertEqual(
            error.error_type,
            "FirewallRuleCollectorError",
        )
        self.assertEqual(
            error.message,
            "Firewall failed",
        )
        self.assertTrue(
            error.affects_completeness
        )

    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        side_effect=SystemContextCollectorError(
            "Context failed"
        ),
    )
    def test_system_context_failure_aborts_scan(
        self,
        mock_context,
    ):
        with self.assertRaisesRegex(
            ScanRunnerError,
            "system context",
        ):
            run_scan()

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    def test_machine_identity_failure_aborts_scan(
        self,
        mock_context,
        mock_machine_id,
    ):
        from blacklight.core.machine_identity import (
            MachineIdentityError,
        )

        mock_machine_id.side_effect = (
            MachineIdentityError(
                "Identity failed"
            )
        )

        with self.assertRaisesRegex(
            ScanRunnerError,
            "machine identity",
        ):
            run_scan()

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={
            "Z.Package": [
                r"C:\Z",
                r"C:\A",
                r"C:\A",
            ],
            "A.Package": [
                r"C:\B",
            ],
        },
    )
    def test_package_snapshot_is_deterministic(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        scan = run_scan()

        self.assertEqual(
            tuple(
                package.package_family_name
                for package
                in scan.package_install_locations
            ),
            (
                "A.Package",
                "Z.Package",
            ),
        )

        self.assertEqual(
            scan.package_install_locations[
                1
            ].install_locations,
            (
                r"C:\A",
                r"C:\Z",
            ),
        )

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_firewall_profiles_are_preserved(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        profile = FirewallProfileSnapshot(
            profile_name="Private",
            enabled=True,
            default_inbound_action="Block",
            default_outbound_action="Allow",
        )

        self.mock_firewall_profiles.return_value = (
            profile,
        )

        scan = run_scan()

        self.assertEqual(
            scan.firewall_profiles,
            (profile,),
        )
        self.assertTrue(
            scan.metadata.scan_complete
        )

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_firewall_profile_failure_marks_scan_partial(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        self.mock_firewall_profiles.side_effect = (
            FirewallProfileCollectorError(
                "Profile query failed"
            )
        )

        scan = run_scan()

        self.assertFalse(
            scan.metadata.scan_complete
        )
        self.assertEqual(
            scan.firewall_profiles,
            (),
        )
        self.assertEqual(
            len(scan.collection_errors),
            1,
        )
        self.assertEqual(
            scan.collection_errors[0].collector,
            "firewall_profiles",
        )

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_network_connection_profiles_are_preserved(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        profile = NetworkConnectionProfileSnapshot(
            interface_alias="Wi-Fi",
            interface_index=5,
            network_category="Public",
            network_name="Unidentified network",
        )

        self.mock_network_connection_profiles.return_value = (
            profile,
        )

        scan = run_scan()

        self.assertEqual(
            scan.network_connection_profiles,
            (profile,),
        )
        self.assertTrue(
            scan.metadata.scan_complete
        )

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_network_profile_failure_marks_scan_partial(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        self.mock_network_connection_profiles.side_effect = (
            NetworkConnectionProfileCollectorError(
                "Network profile query failed"
            )
        )

        scan = run_scan()

        self.assertFalse(
            scan.metadata.scan_complete
        )
        self.assertEqual(
            scan.network_connection_profiles,
            (),
        )
        self.assertEqual(
            len(scan.collection_errors),
            1,
        )
        self.assertEqual(
            scan.collection_errors[0].collector,
            "network_connection_profiles",
        )
        self.assertEqual(
            scan.collection_errors[0].error_type,
            "NetworkConnectionProfileCollectorError",
        )

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_services_are_preserved(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        from blacklight.models.service import (
            ServiceSnapshot,
        )

        service = ServiceSnapshot(
            service_name="ExampleService",
            display_name="Example Service",
            state="Running",
            start_mode="Auto",
            path_name=r"C:\Example\service.exe",
            start_name="LocalSystem",
            service_type="Own Process",
            process_id=4242,
        )

        self.mock_services.return_value = (
            service,
        )

        scan = run_scan()

        self.assertEqual(
            scan.services,
            (service,),
        )
        self.assertTrue(
            scan.metadata.scan_complete
        )

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_service_failure_marks_scan_partial(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        self.mock_services.side_effect = (
            ServiceCollectorError(
                "Service query failed"
            )
        )

        scan = run_scan()

        self.assertFalse(
            scan.metadata.scan_complete
        )
        self.assertEqual(
            scan.services,
            (),
        )
        self.assertEqual(
            len(scan.collection_errors),
            1,
        )
        self.assertEqual(
            scan.collection_errors[0].collector,
            "services",
        )
        self.assertEqual(
            scan.collection_errors[0].error_type,
            "ServiceCollectorError",
        )

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_scheduled_tasks_are_preserved(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        from blacklight.models.scheduled_task import (
            ScheduledTaskActionSnapshot,
            ScheduledTaskSnapshot,
        )

        action = ScheduledTaskActionSnapshot(
            action_type="MSFT_TaskExecAction",
            execute=r"C:\Tools\example.exe",
            arguments="/silent",
        )

        task = ScheduledTaskSnapshot(
            task_path="\\Example\\",
            task_name="ExampleTask",
            state="Ready",
            principal_user="SYSTEM",
            logon_type="ServiceAccount",
            run_level="Highest",
            enabled=True,
            hidden=False,
            actions=(action,),
        )

        self.mock_scheduled_tasks.return_value = (
            task,
        )

        scan = run_scan()

        self.assertEqual(
            scan.scheduled_tasks,
            (task,),
        )
        self.assertTrue(
            scan.metadata.scan_complete
        )

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_scheduled_task_failure_marks_scan_partial(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        self.mock_scheduled_tasks.side_effect = (
            ScheduledTaskCollectorError(
                "Scheduled task query failed"
            )
        )

        scan = run_scan()

        self.assertFalse(
            scan.metadata.scan_complete
        )
        self.assertEqual(
            scan.scheduled_tasks,
            (),
        )
        self.assertEqual(
            len(scan.collection_errors),
            1,
        )
        self.assertEqual(
            scan.collection_errors[0].collector,
            "scheduled_tasks",
        )
        self.assertEqual(
            scan.collection_errors[0].error_type,
            "ScheduledTaskCollectorError",
        )

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_run_keys_are_preserved(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        from blacklight.models.run_key import (
            RunKeySnapshot,
        )

        entry = RunKeySnapshot(
            scope="Machine",
            key_name="Run",
            value_name="SecurityHealth",
            value_data=(
                r"%windir%\system32"
                r"\SecurityHealthSystray.exe"
            ),
            value_type="ExpandString",
            registry_view="Registry64",
        )

        self.mock_run_keys.return_value = (
            entry,
        )

        scan = run_scan()

        self.assertEqual(
            scan.run_keys,
            (entry,),
        )
        self.assertTrue(
            scan.metadata.scan_complete
        )

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_run_key_failure_marks_scan_partial(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        self.mock_run_keys.side_effect = (
            RunKeyCollectorError(
                "Run key query failed"
            )
        )

        scan = run_scan()

        self.assertFalse(
            scan.metadata.scan_complete
        )
        self.assertEqual(
            scan.run_keys,
            (),
        )
        self.assertEqual(
            len(scan.collection_errors),
            1,
        )
        self.assertEqual(
            scan.collection_errors[0].collector,
            "run_keys",
        )
        self.assertEqual(
            scan.collection_errors[0].error_type,
            "RunKeyCollectorError",
        )

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_startup_entries_are_preserved(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        from blacklight.models.startup_entry import (
            StartupEntrySnapshot,
        )

        entry = StartupEntrySnapshot(
            scope="Common",
            folder_path=r"C:\ProgramData\Startup",
            entry_name="Example.lnk",
            entry_path=(
                r"C:\ProgramData\Startup"
                r"\Example.lnk"
            ),
            extension=".lnk",
            shortcut_target=r"C:\Example.exe",
        )

        self.mock_startup_entries.return_value = (
            entry,
        )

        scan = run_scan()

        self.assertEqual(
            scan.startup_entries,
            (entry,),
        )
        self.assertTrue(
            scan.metadata.scan_complete
        )

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_startup_failure_marks_scan_partial(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        self.mock_startup_entries.side_effect = (
            StartupEntryCollectorError(
                "Startup folder query failed"
            )
        )

        scan = run_scan()

        self.assertFalse(
            scan.metadata.scan_complete
        )
        self.assertEqual(
            scan.startup_entries,
            (),
        )
        self.assertEqual(
            len(scan.collection_errors),
            1,
        )
        self.assertEqual(
            scan.collection_errors[0].collector,
            "startup_entries",
        )
        self.assertEqual(
            scan.collection_errors[0].error_type,
            "StartupEntryCollectorError",
        )

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_wmi_subscriptions_are_preserved(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        from blacklight.models.wmi_subscription import (
            WmiEventBindingSnapshot,
            WmiEventConsumerSnapshot,
            WmiEventFilterSnapshot,
        )

        event_filter = WmiEventFilterSnapshot(
            subscription_namespace=(
                r"root\subscription"
            ),
            name="Example Filter",
            event_namespace=r"root\cimv2",
            query_language="WQL",
            query="SELECT * FROM Example",
        )

        consumer = WmiEventConsumerSnapshot(
            subscription_namespace=(
                r"root\subscription"
            ),
            consumer_class=(
                "CommandLineEventConsumer"
            ),
            name="Example Consumer",
        )

        binding = WmiEventBindingSnapshot(
            subscription_namespace=(
                r"root\subscription"
            ),
            filter_reference="Example Filter",
            consumer_reference="Example Consumer",
        )

        self.mock_wmi_subscriptions.return_value = (
            WmiSubscriptionCollection(
                filters=(event_filter,),
                consumers=(consumer,),
                bindings=(binding,),
            )
        )

        scan = run_scan()

        self.assertEqual(
            scan.wmi_event_filters,
            (event_filter,),
        )
        self.assertEqual(
            scan.wmi_event_consumers,
            (consumer,),
        )
        self.assertEqual(
            scan.wmi_event_bindings,
            (binding,),
        )
        self.assertTrue(
            scan.metadata.scan_complete
        )

    @patch(
        "blacklight.core.scan_runner.get_machine_id",
        return_value="bl-machine-test",
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_context",
        return_value=_context(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_tcp_listeners",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_firewall_rules",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner.collect_system_addresses",
        return_value=(),
    )
    @patch(
        "blacklight.core.scan_runner."
        "collect_package_install_locations",
        return_value={},
    )
    def test_wmi_failure_marks_scan_partial(
        self,
        mock_packages,
        mock_addresses,
        mock_firewall,
        mock_tcp,
        mock_context,
        mock_machine_id,
    ):
        self.mock_wmi_subscriptions.side_effect = (
            WmiSubscriptionCollectorError(
                "WMI subscription query failed"
            )
        )

        scan = run_scan()

        self.assertFalse(
            scan.metadata.scan_complete
        )
        self.assertEqual(
            scan.wmi_event_filters,
            (),
        )
        self.assertEqual(
            scan.wmi_event_consumers,
            (),
        )
        self.assertEqual(
            scan.wmi_event_bindings,
            (),
        )
        self.assertEqual(
            len(scan.collection_errors),
            1,
        )
        self.assertEqual(
            scan.collection_errors[0].collector,
            "wmi_subscriptions",
        )
        self.assertEqual(
            scan.collection_errors[0].error_type,
            "WmiSubscriptionCollectorError",
        )

    def _run_openssh_test_scan(self):
        with (
            patch(
                "blacklight.core.scan_runner."
                "get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_system_addresses",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
        ):
            return run_scan()

    def test_openssh_evidence_is_preserved(self):
        from blacklight.models.openssh import (
            OpenSshAuthorizedKeyLocationSnapshot,
            OpenSshCapabilitySnapshot,
            OpenSshServerConfigSnapshot,
        )

        capability = OpenSshCapabilitySnapshot(
            component="Server",
            capability_name=(
                "OpenSSH.Server~~~~0.0.1.0"
            ),
            state="NotPresent",
        )

        config = OpenSshServerConfigSnapshot(
            config_path=(
                r"C:\ProgramData\ssh\sshd_config"
            ),
            present=False,
        )

        location = (
            OpenSshAuthorizedKeyLocationSnapshot(
                scope="Administrators",
                path=(
                    r"C:\ProgramData\ssh"
                    r"\administrators_authorized_keys"
                ),
                present=False,
            )
        )

        self.mock_openssh_capabilities.return_value = (
            capability,
        )
        self.mock_openssh_config.return_value = config
        self.mock_openssh_authorized_keys.return_value = (
            location,
        )

        scan = self._run_openssh_test_scan()

        self.assertEqual(
            scan.openssh_capabilities,
            (capability,),
        )
        self.assertEqual(
            scan.openssh_server_config,
            config,
        )
        self.assertEqual(
            scan.openssh_authorized_key_locations,
            (location,),
        )

    def test_openssh_capability_failure_marks_partial(
        self,
    ):
        self.mock_openssh_capabilities.side_effect = (
            OpenSshCapabilityCollectorError(
                "Capability query failed"
            )
        )

        scan = self._run_openssh_test_scan()

        self.assertFalse(
            scan.metadata.scan_complete
        )
        self.assertEqual(
            scan.openssh_capabilities,
            (),
        )
        self.assertTrue(
            any(
                error.collector
                == "openssh_capabilities"
                for error in scan.collection_errors
            )
        )

    def test_openssh_config_failure_marks_partial(
        self,
    ):
        self.mock_openssh_config.side_effect = (
            OpenSshConfigCollectorError(
                "Config query failed"
            )
        )

        scan = self._run_openssh_test_scan()

        self.assertFalse(
            scan.metadata.scan_complete
        )
        self.assertIsNone(
            scan.openssh_server_config
        )
        self.assertTrue(
            any(
                error.collector
                == "openssh_server_config"
                for error in scan.collection_errors
            )
        )

    def test_openssh_key_failure_marks_partial(
        self,
    ):
        self.mock_openssh_authorized_keys.side_effect = (
            OpenSshAuthorizedKeyCollectorError(
                "Authorized-key query failed"
            )
        )

        scan = self._run_openssh_test_scan()

        self.assertFalse(
            scan.metadata.scan_complete
        )
        self.assertEqual(
            scan.openssh_authorized_key_locations,
            (),
        )
        self.assertTrue(
            any(
                error.collector
                == "openssh_authorized_keys"
                for error in scan.collection_errors
            )
        )


    def test_rdp_configuration_is_preserved(
        self,
    ):
        from blacklight.models.rdp import (
            RdpConfigurationSnapshot,
        )

        configuration = RdpConfigurationSnapshot(
            terminal_server_key_present=True,
            rdp_tcp_key_present=True,
            f_deny_ts_connections=1,
            user_authentication=1,
            port_number=3389,
            termservice_present=True,
            termservice_state="Stopped",
            termservice_start_mode="Manual",
        )

        self.mock_rdp_configuration.return_value = (
            configuration
        )

        with (
            patch(
                "blacklight.core.scan_runner."
                "get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_system_addresses",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
        ):
            scan = run_scan()

        self.assertEqual(
            scan.rdp_configuration,
            configuration,
        )
        self.assertTrue(
            scan.metadata.scan_complete
        )

    def test_rdp_failure_marks_scan_partial(
        self,
    ):
        self.mock_rdp_configuration.side_effect = (
            RdpCollectorError(
                "RDP configuration query failed"
            )
        )

        with (
            patch(
                "blacklight.core.scan_runner."
                "get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_system_addresses",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
        ):
            scan = run_scan()

        self.assertFalse(
            scan.metadata.scan_complete
        )
        self.assertIsNone(
            scan.rdp_configuration
        )

        self.assertTrue(
            any(
                error.collector
                == "rdp_configuration"
                and error.error_type
                == "RdpCollectorError"
                and error.message
                == "RDP configuration query failed"
                for error in scan.collection_errors
            )
        )


    def test_winrm_and_remoting_evidence_are_preserved(
        self,
    ):
        from blacklight.models.winrm import (
            PowerShellRemotingPluginSnapshot,
            WinRmConfigurationSnapshot,
            WinRmListenerSnapshot,
        )

        configuration = WinRmConfigurationSnapshot(
            service_present=True,
            wsman_registry_present=True,
            service_registry_present=True,
            listener_registry_present=True,
            policy_registry_present=False,
            service_state="Stopped",
            service_start_mode="Manual",
            allow_remote_requests=1,
            listeners=(
                WinRmListenerSnapshot(
                    registry_name="*+HTTP",
                    address="*",
                    transport="HTTP",
                    port=5985,
                    uri_prefix="wsman",
                ),
            ),
        )

        plugin = PowerShellRemotingPluginSnapshot(
            registry_name="Microsoft.PowerShell",
            config_xml_present=True,
            plugin_name="microsoft.powershell",
            enabled=True,
            filename=(
                r"%windir%\system32\pwrshplugin.dll"
            ),
            ps_version="5.1",
            resource_uris=(
                "http://schemas.microsoft.com/"
                "powershell/microsoft.powershell",
            ),
        )

        self.mock_winrm_configuration.return_value = (
            configuration
        )
        self.mock_powershell_remoting_plugins.return_value = (
            plugin,
        )

        with (
            patch(
                "blacklight.core.scan_runner."
                "get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_system_addresses",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
        ):
            scan = run_scan()

        self.assertEqual(
            scan.winrm_configuration,
            configuration,
        )
        self.assertEqual(
            scan.powershell_remoting_plugins,
            (plugin,),
        )
        self.assertTrue(
            scan.metadata.scan_complete
        )

    def test_winrm_failure_preserves_remoting_plugins(
        self,
    ):
        from blacklight.models.winrm import (
            PowerShellRemotingPluginSnapshot,
        )

        plugin = PowerShellRemotingPluginSnapshot(
            registry_name="Microsoft.PowerShell",
            config_xml_present=True,
            plugin_name="microsoft.powershell",
            enabled=True,
            filename=(
                r"%windir%\system32\pwrshplugin.dll"
            ),
            ps_version="5.1",
        )

        self.mock_winrm_configuration.side_effect = (
            WinRmCollectorError(
                "WinRM configuration query failed"
            )
        )
        self.mock_powershell_remoting_plugins.return_value = (
            plugin,
        )

        with (
            patch(
                "blacklight.core.scan_runner."
                "get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_system_addresses",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
        ):
            scan = run_scan()

        self.assertFalse(
            scan.metadata.scan_complete
        )
        self.assertIsNone(
            scan.winrm_configuration
        )
        self.assertEqual(
            scan.powershell_remoting_plugins,
            (plugin,),
        )

        self.assertTrue(
            any(
                error.collector
                == "winrm_configuration"
                and error.error_type
                == "WinRmCollectorError"
                and error.message
                == "WinRM configuration query failed"
                for error in scan.collection_errors
            )
        )

    def test_remoting_failure_preserves_winrm_configuration(
        self,
    ):
        from blacklight.models.winrm import (
            WinRmConfigurationSnapshot,
        )

        configuration = WinRmConfigurationSnapshot(
            service_present=True,
            wsman_registry_present=True,
            service_registry_present=True,
            listener_registry_present=True,
            policy_registry_present=False,
            service_state="Stopped",
            service_start_mode="Manual",
            allow_remote_requests=1,
        )

        self.mock_winrm_configuration.return_value = (
            configuration
        )

        self.mock_powershell_remoting_plugins.side_effect = (
            PowerShellRemotingCollectorError(
                "PowerShell remoting query failed"
            )
        )

        with (
            patch(
                "blacklight.core.scan_runner."
                "get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_system_addresses",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
        ):
            scan = run_scan()

        self.assertFalse(
            scan.metadata.scan_complete
        )
        self.assertEqual(
            scan.winrm_configuration,
            configuration,
        )
        self.assertIsNone(
            scan.powershell_remoting_plugins
        )

        self.assertTrue(
            any(
                error.collector
                == "powershell_remoting_plugins"
                and error.error_type
                == (
                    "PowerShellRemotingCollectorError"
                )
                and error.message
                == "PowerShell remoting query failed"
                for error in scan.collection_errors
            )
        )

    def test_zero_remoting_plugins_is_successful_evidence(
        self,
    ):
        from blacklight.models.winrm import (
            WinRmConfigurationSnapshot,
        )

        configuration = WinRmConfigurationSnapshot(
            service_present=True,
            wsman_registry_present=True,
            service_registry_present=True,
            listener_registry_present=True,
            policy_registry_present=False,
            service_state="Stopped",
            service_start_mode="Manual",
            allow_remote_requests=1,
        )

        self.mock_winrm_configuration.return_value = (
            configuration
        )
        self.mock_powershell_remoting_plugins.return_value = ()

        with (
            patch(
                "blacklight.core.scan_runner."
                "get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_system_addresses",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
        ):
            scan = run_scan()

        self.assertEqual(
            scan.winrm_configuration,
            configuration,
        )
        self.assertEqual(
            scan.powershell_remoting_plugins,
            (),
        )
        self.assertIsNotNone(
            scan.powershell_remoting_plugins
        )
        self.assertTrue(
            scan.metadata.scan_complete
        )


    def _run_local_group_test_scan(self):
        with (
            patch(
                "blacklight.core.scan_runner."
                "get_machine_id",
                return_value="bl-machine-test",
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_system_context",
                return_value=_context(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_tcp_listeners",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_firewall_rules",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_system_addresses",
                return_value=(),
            ),
            patch(
                "blacklight.core.scan_runner."
                "collect_package_install_locations",
                return_value={},
            ),
        ):
            return run_scan()

    def test_local_group_evidence_is_preserved(
        self,
    ):
        from blacklight.models.local_group import (
            LocalGroupMemberSnapshot,
            LocalGroupSnapshot,
        )

        member = LocalGroupMemberSnapshot(
            member_name=r"TEST-PC\Alex",
            member_sid=(
                "S-1-5-21-1-2-3-1001"
            ),
            object_class="User",
            principal_source="MicrosoftAccount",
        )

        group = LocalGroupSnapshot(
            group_name="Administrators",
            group_sid="S-1-5-32-544",
            description="Administrators",
            members_available=True,
            members=(member,),
        )

        self.mock_local_groups.return_value = (
            group,
        )

        scan = self._run_local_group_test_scan()

        self.assertEqual(
            scan.local_groups,
            (group,),
        )
        self.assertTrue(
            scan.metadata.scan_complete
        )
        self.assertEqual(
            scan.collection_errors,
            (),
        )

    def test_local_group_collector_failure_marks_partial(
        self,
    ):
        from blacklight.collectors.local_groups import (
            LocalGroupCollectorError,
        )

        self.mock_local_groups.side_effect = (
            LocalGroupCollectorError(
                "Local group query failed"
            )
        )

        scan = self._run_local_group_test_scan()

        self.assertFalse(
            scan.metadata.scan_complete
        )
        self.assertIsNone(
            scan.local_groups
        )

        self.assertTrue(
            any(
                error.collector == "local_groups"
                and error.error_type
                == "LocalGroupCollectorError"
                and error.message
                == "Local group query failed"
                for error in scan.collection_errors
            )
        )

    def test_unavailable_group_membership_marks_partial(
        self,
    ):
        from blacklight.models.local_group import (
            LocalGroupSnapshot,
        )

        group = LocalGroupSnapshot(
            group_name="Administrators",
            group_sid="S-1-5-32-544",
            description="Administrators",
            members_available=False,
            members=(),
            member_error="Access denied.",
        )

        self.mock_local_groups.return_value = (
            group,
        )

        scan = self._run_local_group_test_scan()

        self.assertEqual(
            scan.local_groups,
            (group,),
        )
        self.assertFalse(
            scan.metadata.scan_complete
        )

        self.assertTrue(
            any(
                error.collector == "local_groups"
                and error.error_type
                == "LocalGroupMembershipUnavailable"
                and "Administrators"
                in error.message
                for error in scan.collection_errors
            )
        )


if __name__ == "__main__":
    unittest.main()
