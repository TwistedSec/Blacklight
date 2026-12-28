import unittest

from PySide6.QtWidgets import QApplication

from blacklight.reporting.models import (
    ReportDocument,
    ReportField,
    ReportGroup,
    ReportSection,
    ReportTable,
)
from blacklight.ui.report_document_widget import (
    ReportDocumentWidget,
)


class ReportDocumentWidgetTests(
    unittest.TestCase
):
    def test_renders_platform_security_report_from_scan(self):
        from blacklight.models.platform_firmware import (
            PlatformFirmwareSnapshot,
        )
        from blacklight.models.scan import ScanMetadata, ScanSnapshot
        from blacklight.models.wake_on_lan import (
            WakeOnLanAdapterSnapshot,
        )
        from blacklight.reporting.current_state_report import (
            build_current_state_report,
        )

        metadata = ScanMetadata(
            scan_id="gui-platform-test",
            machine_id="bl-gui-test",
            hostname="BLACKLIGHT-TEST",
            started_at="2026-10-02T19:00:00-04:00",
            completed_at="2026-10-02T19:01:00-04:00",
            blacklight_version="0.1.0",
            windows_name="Windows 11 Pro",
            windows_version="10.0",
            windows_build="26300",
            architecture="AMD64",
            is_elevated=True,
            scan_complete=True,
            user_account=r"BLACKLIGHT-TEST\\Alex",
        )

        scan = ScanSnapshot(
            metadata=metadata,
            platform_firmware=PlatformFirmwareSnapshot(
                bios_manufacturer="Example Firmware Vendor",
                bios_version="TEST-001",
                bios_release_date=None,
                boot_mode="UEFI",
                secure_boot_enabled=False,
            ),
            wake_on_lan_adapters=(
                WakeOnLanAdapterSnapshot(
                    interface_alias="TEST-ETHERNET",
                    interface_guid=None,
                    wake_on_magic_packet="Unsupported",
                    wake_on_pattern="Disabled",
                    power_management_query_status="Succeeded",
                ),
            ),
        )

        document = build_current_state_report(scan)
        self.widget.set_document(document)

        titles = (
            "BIOS / UEFI & Secure Boot",
            "Trusted Platform Module (TPM)",
            "Virtualization & VBS",
            "Wake-on-LAN",
        )

        for title in titles:
            with self.subTest(section=title):
                self.assertIn(
                    title,
                    self.widget.section_groups,
                )

        firmware_fields = self.widget.section_field_values[
            "BIOS / UEFI & Secure Boot"
        ]
        self.assertEqual(
            firmware_fields["Secure Boot"].text(),
            "Disabled",
        )

        tpm_fields = self.widget.section_field_values[
            "Trusted Platform Module (TPM)"
        ]
        self.assertEqual(
            tpm_fields["Collection"].text(),
            "Not Collected",
        )

        wake_table = self.widget.section_tables["Wake-on-LAN"][0]
        self.assertEqual(wake_table.rowCount(), 1)
        self.assertEqual(wake_table.columnCount(), 5)
        self.assertEqual(
            wake_table.item(0, 0).text(),
            "TEST-ETHERNET",
        )
        self.assertEqual(
            wake_table.item(0, 2).text(),
            "Unsupported",
        )


    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance()

        if cls.app is None:
            cls.app = QApplication([])

    def setUp(self):
        self.widget = ReportDocumentWidget()

    def tearDown(self):
        self.widget.close()

    def test_retains_current_report_document(
        self,
    ):
        document = ReportDocument(
            title="Blacklight Test Report",
        )

        self.widget.set_document(
            document
        )

        self.assertIs(
            self.widget.current_document,
            document,
        )



    def test_renders_fields_tables_and_notes(
        self,
    ):
        document = ReportDocument(
            title="Blacklight Test Report",
            sections=(
                ReportSection(
                    title="Network",
                    fields=(
                        ReportField(
                            "TCP listeners",
                            "2",
                        ),
                    ),
                    tables=(
                        ReportTable(
                            columns=(
                                "Address",
                                "Process",
                            ),
                            rows=(
                                (
                                    "0.0.0.0:22",
                                    "sshd.exe",
                                ),
                                (
                                    "127.0.0.1:8080",
                                    "test.exe",
                                ),
                            ),
                        ),
                    ),
                    notes=(
                        (
                            "Unavailable evidence must not "
                            "be interpreted as absence."
                        ),
                    ),
                ),
            ),
        )

        self.widget.set_document(
            document
        )

        self.assertEqual(
            self.widget.title_value.text(),
            "Blacklight Test Report",
        )

        self.assertIn(
            "Network",
            self.widget.section_groups,
        )

        self.assertEqual(
            self.widget.section_groups[
                "Network"
            ].title(),
            "Network",
        )

        self.assertEqual(
            self.widget.section_field_values[
                "Network"
            ][
                "TCP listeners"
            ].text(),
            "2",
        )

        table = self.widget.section_tables[
            "Network"
        ][0]

        self.assertEqual(
            table.columnCount(),
            2,
        )
        self.assertEqual(
            table.rowCount(),
            2,
        )

        self.assertEqual(
            table.horizontalHeaderItem(
                0
            ).text(),
            "Address",
        )

        self.assertEqual(
            table.item(
                0,
                0,
            ).text(),
            "0.0.0.0:22",
        )

        self.assertEqual(
            table.item(
                0,
                1,
            ).text(),
            "sshd.exe",
        )

        self.assertEqual(
            self.widget.section_notes[
                "Network"
            ][0].text(),
            (
                "Unavailable evidence must not "
                "be interpreted as absence."
            ),
        )

    def test_group_navigation_switches_report_content(
        self,
    ):
        document = ReportDocument(
            title="Blacklight Test Report",
            sections=(
                ReportSection(
                    title="Scan Identity",
                ),
                ReportSection(
                    title="RDP Configuration",
                ),
            ),
            groups=(
                ReportGroup(
                    title="Overview",
                    section_titles=(
                        "Scan Identity",
                    ),
                ),
                ReportGroup(
                    title="Remote Access",
                    section_titles=(
                        "RDP Configuration",
                    ),
                ),
            ),
        )

        self.widget.set_document(
            document
        )

        self.assertEqual(
            self.widget.navigation_list.count(),
            2,
        )

        self.assertEqual(
            self.widget.navigation_list.item(
                0
            ).text(),
            "Overview",
        )

        self.assertEqual(
            self.widget.navigation_list.item(
                1
            ).text(),
            "Remote Access",
        )

        self.assertEqual(
            self.widget.navigation_list.currentRow(),
            0,
        )

        self.assertEqual(
            self.widget.group_stack.currentIndex(),
            0,
        )

        self.widget.navigation_list.setCurrentRow(
            1
        )

        self.assertEqual(
            self.widget.group_stack.currentIndex(),
            1,
        )

        self.assertEqual(
            tuple(
                self.widget.group_section_titles[
                    "Overview"
                ]
            ),
            (
                "Scan Identity",
            ),
        )

        self.assertEqual(
            tuple(
                self.widget.group_section_titles[
                    "Remote Access"
                ]
            ),
            (
                "RDP Configuration",
            ),
        )

    def test_group_navigation_uses_compact_layout(
        self,
    ):
        document = ReportDocument(
            title="Blacklight Test Report",
            sections=(
                ReportSection(
                    title="Scan Identity",
                ),
                ReportSection(
                    title="Services",
                ),
            ),
            groups=(
                ReportGroup(
                    title="Overview",
                    section_titles=(
                        "Scan Identity",
                    ),
                ),
                ReportGroup(
                    title="Services & Persistence",
                    section_titles=(
                        "Services",
                    ),
                ),
            ),
        )

        self.widget.set_document(
            document
        )

        text_width = (
            self.widget.navigation_list
            .fontMetrics()
            .horizontalAdvance(
                "Services & Persistence"
            )
        )

        self.assertGreater(
            self.widget.navigation_list.minimumWidth(),
            text_width,
        )

        self.assertLessEqual(
            self.widget.navigation_list.maximumWidth(),
            text_width + 40,
        )

        self.assertLessEqual(
            self.widget.body_layout.spacing(),
            6,
        )

        margins = (
            self.widget.layout()
            .contentsMargins()
        )

        self.assertEqual(
            margins.right(),
            0,
        )


if __name__ == "__main__":
    unittest.main()
