import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from PySide6.QtWidgets import QApplication

from blacklight.reporting.models import (
    ReportDocument,
    ReportField,
    ReportGroup,
    ReportSection,
    ReportTable,
)
from blacklight.reporting.pdf_export import (
    _build_footer_text,
    _report_document_to_html,
    export_report_pdf,
)


class PdfExportTests(unittest.TestCase):
    def test_exports_platform_security_report_to_pdf(self):
        from blacklight.models.platform_firmware import (
            PlatformFirmwareSnapshot,
        )
        from blacklight.models.scan import (
            ScanMetadata,
            ScanSnapshot,
        )
        from blacklight.models.tpm import TpmSnapshot
        from blacklight.models.virtualization import (
            VirtualizationSnapshot,
        )
        from blacklight.models.wake_on_lan import (
            WakeOnLanAdapterSnapshot,
        )
        from blacklight.reporting.current_state_report import (
            build_current_state_report,
        )

        # Entirely synthetic evidence; no actual PC data.
        scan = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="scan-platform-pdf-test",
                machine_id="bl-platform-pdf-test",
                hostname="PDF-TEST-PC",
                started_at="2026-11-07T20:00:00-05:00",
                completed_at="2026-11-07T20:01:00-05:00",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0",
                windows_build="26300",
                architecture="AMD64",
                is_elevated=True,
                scan_complete=True,
                user_account="PDF-TEST-PC\\Technician",
            ),
            platform_firmware=PlatformFirmwareSnapshot(
                bios_manufacturer="Example Firmware Vendor",
                bios_version="TEST-001",
                bios_release_date=None,
                boot_mode="UEFI",
                secure_boot_enabled=False,
            ),
            tpm=TpmSnapshot(
                present=True,
                spec_version="2.0",
                ready=False,
                restart_pending=None,
                physical_presence_request=None,
            ),
            virtualization=VirtualizationSnapshot(
                hypervisor_present=False,
                vbs_status=2,
                computer_system_query_status="Succeeded",
                processor_query_status="Succeeded",
                device_guard_query_status="Succeeded",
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
        html = _report_document_to_html(document)

        # Confirm all platform evidence survives HTML rendering.
        for expected in (
            "BIOS / UEFI &amp; Secure Boot",
            "Trusted Platform Module (TPM)",
            "Virtualization &amp; VBS",
            "Wake-on-LAN",
            "Example Firmware Vendor",
            "Secure Boot",
            "Disabled",
            "VBS status",
            "Enabled and running",
            "TEST-ETHERNET",
            "Unsupported",
            "Magic Packet",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, html)

        # Exercise the actual PDF export path.
        with tempfile.TemporaryDirectory() as temp_dir:
            destination = (
                Path(temp_dir) / "platform-security.pdf"
            )

            export_report_pdf(document, destination)

            self.assertTrue(destination.is_file())

            pdf_bytes = destination.read_bytes()
            self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
            self.assertGreater(len(pdf_bytes), 100)


    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance()

        if cls.app is None:
            cls.app = QApplication([])

    def test_exports_report_document_to_pdf(
        self,
    ):
        document = ReportDocument(
            title="Blacklight Test Report",
            sections=(
                ReportSection(
                    title="Overview",
                    fields=(
                        ReportField(
                            label="Hostname",
                            value="TEST-PC",
                        ),
                    ),
                ),
            ),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            destination = (
                Path(temp_dir)
                / "blacklight-report.pdf"
            )

            export_report_pdf(
                document,
                destination,
            )

            self.assertTrue(
                destination.exists()
            )

            pdf_bytes = destination.read_bytes()

            self.assertTrue(
                pdf_bytes.startswith(
                    b"%PDF-"
                )
            )
            self.assertGreater(
                len(pdf_bytes),
                100,
            )


    def test_exports_full_baseline_report_to_pdf(
        self,
    ):
        from blacklight.core.baseline_scan_workflow import (
            BaselineScanResult,
        )
        from blacklight.models.baseline import BaselineRecord
        from blacklight.models.report_context import ReportContext
        from blacklight.models.scan import (
            ScanMetadata,
            ScanSnapshot,
        )
        from blacklight.reporting.baseline_report import (
            build_baseline_report,
        )

        scan = ScanSnapshot(
            metadata=ScanMetadata(
                scan_id="scan-pdf-test",
                machine_id="bl-machine-pdf-test",
                hostname="PDF-TEST-PC",
                started_at="2026-11-07T20:00:00-05:00",
                completed_at="2026-11-07T20:01:00-05:00",
                blacklight_version="0.1.0",
                windows_name="Windows 11 Pro",
                windows_version="10.0",
                windows_build="26300",
                architecture="AMD64",
                is_elevated=True,
                scan_complete=True,
                user_account=r"PDF-TEST-PC\Technician",
            )
        )

        result = BaselineScanResult(
            scan=scan,
            baseline=BaselineRecord(
                baseline_id="baseline-pdf-test",
                machine_id="bl-machine-pdf-test",
                baseline_scan_id="scan-pdf-test",
                created_at="2026-11-07T20:01:00-05:00",
                created_by="Technician",
                updated_at="2026-11-07T20:01:00-05:00",
                updated_by="Technician",
                revision=1,
            ),
            report_context=ReportContext(
                organization="Test & Sons",
                device_label="Office PC",
                technician_name="Test Technician",
                technician_badge=None,
                technician_badge_not_applicable=True,
            ),
        )

        document = build_baseline_report(result)
        html = _report_document_to_html(document)

        self.assertIn(
            "Blacklight Full Baseline Report",
            html,
        )
        self.assertIn("Baseline Identification", html)
        self.assertIn("baseline-pdf-test", html)
        self.assertIn("Test &amp; Sons", html)
        self.assertIn("Office PC", html)
        self.assertIn("Scan Identity", html)
        self.assertIn("PDF-TEST-PC", html)
        self.assertIn("Collection Status", html)

        with tempfile.TemporaryDirectory() as temp_dir:
            destination = (
                Path(temp_dir) / "full-baseline.pdf"
            )

            export_report_pdf(document, destination)

            self.assertTrue(destination.is_file())
            pdf_bytes = destination.read_bytes()
            self.assertTrue(
                pdf_bytes.startswith(b"%PDF-")
            )
            self.assertGreater(len(pdf_bytes), 100)


    def test_continuation_footer_identifies_table_context(self):
        from PySide6.QtCore import QBuffer, QByteArray, QIODevice
        from PySide6.QtPdf import QPdfDocument

        # Synthetic firewall rules with wrapped program paths.
        rows = tuple(
            (
                f"RULE-{index:03d}",
                f"Synthetic firewall rule {index}",
                "Inbound",
                "Allow",
                "Yes",
                "Any",
                "TCP",
                "Any",
                "Any",
                "C:\\Synthetic\\" + "x" * 110,
            )
            for index in range(40)
        )

        self.assertTrue(
            all(len(value) < 160 for row in rows for value in row)
        )

        document = ReportDocument(
            title="Blacklight Full Evidence Report",
            sections=(
                ReportSection(
                    title="Firewall Rules",
                    tables=(
                        ReportTable(
                            columns=(
                                "Rule", "Display name", "Direction",
                                "Action", "Enabled", "Profiles",
                                "Protocol", "Local ports",
                                "Remote ports", "Program",
                            ),
                            rows=rows,
                        ),
                    ),
                ),
            ),
        )

        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "context-test.pdf"
            export_report_pdf(document, destination)

            buffer = QBuffer()
            buffer.setData(QByteArray(destination.read_bytes()))

            if not buffer.open(QIODevice.OpenModeFlag.ReadOnly):
                raise RuntimeError("Cannot open PDF memory buffer.")

            pdf = QPdfDocument()
            try:
                pdf.load(buffer)
                self.assertEqual(
                    pdf.error(),
                    QPdfDocument.Error.None_,
                )

                labels = []

                for index in range(pdf.pageCount()):
                    page_text = pdf.getAllText(index).text()

                    for line in page_text.splitlines():
                        if line.startswith("Continued -"):
                            labels.append((index + 1, line))

                self.assertTrue(
                    labels,
                    msg="Synthetic data produced no continuation pages.",
                )

                for page_number, label in labels:
                    self.assertIn(
                        "Firewall Rules",
                        label,
                        msg=f"Missing section context on page {page_number}",
                    )
                    self.assertIn(
                        "Table 1",
                        label,
                        msg=f"Missing table context on page {page_number}",
                    )
            finally:
                pdf.close()
                buffer.close()


    def test_wrapped_record_continuation_preserves_identity(self):
        from PySide6.QtCore import QBuffer, QByteArray, QIODevice
        from PySide6.QtPdf import QPdfDocument

        # Multiple synthetic records with individually short values.
        rows = tuple(
            (
                f"TASK{index:02d} " + (f"TRACE{index:02d} " * 17),
                "Execute",
                f"A{index:02d}",
                "tool.exe",
                f"DATA{index:02d} " * 22,
                "Un",
            )
            for index in range(40)
        )

        self.assertTrue(
            all(len(value) < 160 for row in rows for value in row)
        )

        document = ReportDocument(
            title="Blacklight Full Evidence Report",
            sections=(
                ReportSection(
                    title="Scheduled Tasks",
                    tables=(
                        ReportTable(
                            title="Task Actions",
                            columns=(
                                "Task", "Action type", "Action ID",
                                "Execute", "Arguments", "Data",
                            ),
                            rows=rows,
                        ),
                    ),
                ),
            ),
        )

        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "wrapped-rows.pdf"
            export_report_pdf(document, destination)

            buffer = QBuffer()
            buffer.setData(QByteArray(destination.read_bytes()))

            if not buffer.open(QIODevice.OpenModeFlag.ReadOnly):
                raise RuntimeError("Cannot open PDF memory buffer.")

            pdf = QPdfDocument()
            try:
                pdf.load(buffer)
                self.assertEqual(
                    pdf.error(),
                    QPdfDocument.Error.None_,
                )

                self.assertGreater(pdf.pageCount(), 1)
                orphaned = []

                for page_index in range(pdf.pageCount()):
                    text = pdf.getAllText(page_index).text()

                    for index in range(40):
                        task_id = f"TASK{index:02d}"
                        markers = (
                            f"TRACE{index:02d}",
                            f"DATA{index:02d}",
                        )

                        if (
                            any(marker in text for marker in markers)
                            and task_id not in text
                        ):
                            orphaned.append(
                                (page_index + 1, task_id)
                            )

                self.assertFalse(
                    orphaned,
                    msg=f"Unidentified continuations: {orphaned[:8]}",
                )
            finally:
                pdf.close()
                buffer.close()


    def test_long_record_continuation_preserves_task_identity(self):
        from PySide6.QtCore import QBuffer, QByteArray, QIODevice
        from PySide6.QtPdf import QPdfDocument

        # Synthetic oversized action: no live machine evidence.
        task_id = "TASK-A47"
        payload = " ".join(["PAYLOAD"] * 1600)

        document = ReportDocument(
            title="Blacklight Full Evidence Report",
            sections=(
                ReportSection(
                    title="Scheduled Tasks",
                    tables=(
                        ReportTable(
                            title="Task Actions",
                            columns=(
                                "Task",
                                "Action type",
                                "Action ID",
                                "Execute",
                                "Arguments",
                                "Data",
                            ),
                            rows=(
                                (
                                    task_id,
                                    "Execute",
                                    "Action1",
                                    "test.exe",
                                    "--test",
                                    payload,
                                ),
                            ),
                        ),
                    ),
                ),
            ),
        )

        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "pagination-test.pdf"
            export_report_pdf(document, destination)

            # Read PDF bytes into memory to avoid Windows file locks.
            buffer = QBuffer()
            buffer.setData(QByteArray(destination.read_bytes()))

            if not buffer.open(QIODevice.OpenModeFlag.ReadOnly):
                raise RuntimeError("Cannot open synthetic PDF buffer.")

            pdf = QPdfDocument()
            try:
                pdf.load(buffer)
                self.assertEqual(
                    pdf.error(),
                    QPdfDocument.Error.None_,
                )
                self.assertGreater(pdf.pageCount(), 0)

                pages_with_data = []

                for index in range(pdf.pageCount()):
                    page_text = pdf.getAllText(index).text()

                    if "PAYLOAD" in page_text:
                        pages_with_data.append(
                            (index + 1, page_text)
                        )

                # Ensure the test genuinely exercises multiple pages.
                self.assertGreater(
                    len(pages_with_data),
                    1,
                )

                # Every page containing this record's data must
                # identify the associated scheduled task.
                for page_number, page_text in pages_with_data:
                    if task_id not in page_text:
                        self.fail(
                            "Task identity missing from continuation "
                            f"page {page_number}."
                        )
            finally:
                pdf.close()
                buffer.close()


    def test_split_trigger_parts_repeat_task_identity(self):
        import re

        table = ReportTable(
            title="Task Triggers",
            columns=(
                "Task",
                "Trigger type",
                "Enabled",
                "Start",
                "End",
                "Trigger ID",
                "Delay",
                "User",
                "Subscription",
            ),
            rows=(
                (
                    "TestTask",
                    "Time",
                    "Yes",
                    "Start1",
                    "End1",
                    "Trigger1",
                    "PT30S",
                    "SYSTEM",
                    "Query1",
                ),
                (
                    "TestTask",
                    "Event",
                    "Yes",
                    "Start2",
                    "End2",
                    "Trigger2",
                    "PT1M",
                    "SYSTEM",
                    "Query2",
                ),
            ),
        )

        document = ReportDocument(
            title="Blacklight Full Evidence Report",
            sections=(
                ReportSection(
                    title="Scheduled Tasks",
                    tables=(table,),
                ),
            ),
        )

        html = _report_document_to_html(document)

        rendered_tables = re.findall(
            r"<table>.*?</table>",
            html,
            flags=re.DOTALL,
        )

        self.assertEqual(len(rendered_tables), 2)

        for rendered_table in rendered_tables:
            # Both parts must identify their associated task.
            self.assertIn("<th>Task</th>", rendered_table)
            self.assertEqual(
                rendered_table.count("<td>TestTask</td>"),
                2,
            )

            # Record numbers distinguish multiple triggers.
            self.assertIn("<th>Record #</th>", rendered_table)
            self.assertIn("<td>1</td>", rendered_table)
            self.assertIn("<td>2</td>", rendered_table)


    def test_full_evidence_pdf_abbreviations_preserve_meaning(self):
        table = ReportTable(
            columns=(
                "Missing",
                "Absent",
                "Negative",
                "Not applicable",
                "Qualified information",
            ),
            rows=(
                (
                    "Unavailable",
                    "None observed",
                    "No",
                    "N/A",
                    "Unavailable until connected",
                ),
            ),
        )

        document = ReportDocument(
            title="Blacklight Full Evidence Report",
            sections=(
                ReportSection(
                    title="Abbreviation Test",
                    tables=(table,),
                    notes=(
                        (
                            "Unavailable evidence must not be "
                            "interpreted as absence."
                        ),
                    ),
                ),
            ),
        )

        html = _report_document_to_html(document)

        # Shorten exact table values only.
        self.assertIn("<td>Un</td>", html)
        self.assertIn("<td>N</td>", html)

        # Negative, N/A, and qualified values remain distinct.
        self.assertIn("<td>No</td>", html)
        self.assertIn("<td>N/A</td>", html)
        self.assertIn(
            "<td>Unavailable until connected</td>",
            html,
        )

        # Column labels and explanatory notes remain unchanged.
        self.assertIn("<th>Missing</th>", html)
        self.assertIn(
            "Unavailable evidence must not be "
            "interpreted as absence.",
            html,
        )

        # Readers must have an explicit legend.
        self.assertIn("Un = Unavailable", html)
        self.assertIn("N = None observed", html)

        # The original report data cannot be modified.
        self.assertEqual(
            table.rows[0][:2],
            ("Unavailable", "None observed"),
        )


    def test_split_tables_include_descriptive_titles(self):
        tables = (
            ReportTable(
                title="Task Actions",
                columns=(
                    "Task",
                    "Action type",
                    "Action ID",
                    "Execute",
                    "Arguments",
                    "Working directory",
                ),
                rows=(
                    (
                        "Test Task",
                        "Execute",
                        "Action1",
                        "cmd.exe",
                        "/c echo",
                        "C:/Temp",
                    ),
                ),
            ),
            ReportTable(
                title="Task Triggers",
                columns=(
                    "Task",
                    "Trigger type",
                    "Enabled",
                    "Start",
                    "End",
                    "Trigger ID",
                ),
                rows=(
                    (
                        "Test Task",
                        "Time",
                        "Yes",
                        "Unavailable",
                        "Unavailable",
                        "Trigger1",
                    ),
                ),
            ),
        )

        document = ReportDocument(
            title="Blacklight Full Evidence Report",
            sections=(
                ReportSection(
                    title="Scheduled Tasks",
                    tables=tables,
                ),
            ),
        )

        html = _report_document_to_html(document)

        for number, name in enumerate(
            ("Task Actions", "Task Triggers"),
            start=1,
        ):
            for part in (1, 2):
                self.assertIn(
                    (
                        f"Scheduled Tasks - {name} - "
                        f"Table {number} of 2 - "
                        f"Records 1-1 | Part {part} of 2"
                    ),
                    html,
                )

        self.assertEqual(html.count("<table>"), 4)


    def test_split_evidence_tables_have_distinct_identifiers(self):
        action_table = ReportTable(
            columns=(
                "Task",
                "Action type",
                "Action ID",
                "Execute",
                "Arguments",
                "Working directory",
            ),
            rows=(
                (
                    "Test Task",
                    "Execute",
                    "Action1",
                    "cmd.exe",
                    "/c echo",
                    "C:/Temp",
                ),
            ),
        )

        trigger_table = ReportTable(
            columns=(
                "Task",
                "Trigger type",
                "Enabled",
                "Start",
                "End",
                "Trigger ID",
            ),
            rows=(
                (
                    "Test Task",
                    "Time",
                    "Yes",
                    "Unavailable",
                    "Unavailable",
                    "Trigger1",
                ),
            ),
        )

        document = ReportDocument(
            title="Blacklight Full Evidence Report",
            sections=(
                ReportSection(
                    title="Scheduled Tasks",
                    tables=(action_table, trigger_table),
                ),
            ),
        )

        html = _report_document_to_html(document)

        # Record numbers restart within each source table.
        # Therefore each table also needs a unique identifier.
        for table_number in (1, 2):
            for part_number in (1, 2):
                self.assertIn(
                    (
                        "Scheduled Tasks - "
                        f"Table {table_number} of 2 - "
                        "Records 1-1 | "
                        f"Part {part_number} of 2"
                    ),
                    html,
                )

        self.assertEqual(html.count("<table>"), 4)


    def test_wide_tables_split_only_in_full_reports(
        self,
    ):
        import re

        table = ReportTable(
            columns=tuple(
                f"Field {index}"
                for index in range(10)
            ),
            rows=(
                tuple(
                    f"value-{index:02d}"
                    for index in range(10)
                ),
            ),
        )

        section = ReportSection(
            title="Wide Evidence",
            tables=(table,),
        )

        for title in (
            "Blacklight Full Baseline Report",
            "Blacklight Full Saved Scan Report",
            "Blacklight Full Evidence Report",
        ):
            with self.subTest(title=title):
                document = ReportDocument(
                    title=title,
                    sections=(section,),
                )
                html = _report_document_to_html(document)
                tables = re.findall(
                    r"<table>.*?</table>",
                    html,
                    flags=re.DOTALL,
                )

                self.assertEqual(len(tables), 2)

                for rendered_table in tables:
                    self.assertLessEqual(
                        rendered_table.count("<th>"),
                        6,
                    )
                    self.assertIn(
                        "<th>Record #</th>",
                        rendered_table,
                    )

                for index in range(10):
                    self.assertIn(
                        f"Field {index}",
                        html,
                    )
                    self.assertEqual(
                        html.count(f">value-{index:02d}<"),
                        1,
                    )

        comparison = ReportDocument(
            title="Blacklight Comparison Report",
            sections=(section,),
        )
        comparison_html = _report_document_to_html(
            comparison
        )

        self.assertEqual(
            comparison_html.count("<table>"),
            1,
        )
        self.assertEqual(
            comparison_html.count("<th>"),
            10,
        )


    def test_table_part_label_is_not_repeated_on_continued_pages(self):
        import tempfile
        from pathlib import Path

        from PySide6.QtCore import QBuffer, QByteArray, QIODevice
        from PySide6.QtPdf import QPdfDocument
        from PySide6.QtWidgets import QApplication

        from blacklight.reporting.pdf_export import export_report_pdf

        _app = QApplication.instance() or QApplication([])
        report = ReportDocument(
            title="Blacklight Full Evidence Report",
            sections=(
                ReportSection(
                    title="Firewall Rules",
                    tables=(
                        ReportTable(
                            columns=(
                                "Rule", "Display name", "Direction",
                                "Action", "Enabled", "Service",
                            ),
                            rows=tuple(
                                (
                                    f"RULE-{index:03d}",
                                    "Synthetic " + "descriptor " * 12,
                                    "Inbound", "Allow", "Yes", "Any",
                                )
                                for index in range(1, 21)
                            ),
                        ),
                    ),
                ),
            ),
        )

        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "repeated_header_test.pdf"
            export_report_pdf(report, destination)

            # Read through memory to avoid Windows PDF file locks.
            data = QByteArray(destination.read_bytes())
            buffer = QBuffer(data)
            self.assertTrue(
                buffer.open(QIODevice.OpenModeFlag.ReadOnly)
            )

            pdf = QPdfDocument()
            try:
                pdf.load(buffer)
                self.assertGreater(pdf.pageCount(), 1)

                pages = [
                    pdf.getAllText(index).text()
                    for index in range(pdf.pageCount())
                ]
                all_text = "\n".join(pages)

                self.assertIn("RULE-001", all_text)
                self.assertIn("RULE-020", all_text)

                # A continued table may repeat column headings,
                # but not the full table-part heading.
                label_count = sum(
                    page.count("Part 1 of 2")
                    for page in pages
                )

                self.assertEqual(
                    label_count,
                    1,
                    msg=(
                        "Table-part heading should occur only once, "
                        "not repeat as a table-header row."
                    ),
                )
            finally:
                pdf.close()
                buffer.close()


    def test_table_part_label_stays_with_first_record(self):
        from PySide6.QtCore import QMarginsF, QSizeF
        from PySide6.QtGui import (
            QPageLayout,
            QPageSize,
            QTextDocument,
        )

        _app = QApplication.instance() or QApplication([])

        page_size = QPageSize(QPageSize.PageSizeId.Letter)
        page_layout = QPageLayout(
            page_size,
            QPageLayout.Orientation.Portrait,
            QMarginsF(12.7, 12.7, 12.7, 12.7),
            QPageLayout.Unit.Millimeter,
        )
        printable = page_layout.paintRectPixels(96)
        body_height = float(printable.height()) - 24.0

        # Vary synthetic content to exercise actual Qt page breaks.
        for count in range(1, 151):
            report = ReportDocument(
                title="Blacklight Full Evidence Report",
                sections=(
                    ReportSection(
                        title="Synthetic Filler",
                        fields=tuple(
                            ReportField(
                                label=f"Filler {index}",
                                value="Test value",
                            )
                            for index in range(count)
                        ),
                    ),
                    ReportSection(
                        title="Firewall Rules",
                        tables=(
                            ReportTable(
                                columns=(
                                    "Rule", "Display name",
                                    "Direction", "Action",
                                    "Enabled", "Service",
                                ),
                                rows=(
                                    (
                                        "RULE-ANCHOR",
                                        "Synthetic rule",
                                        "Inbound",
                                        "Allow",
                                        "Yes",
                                        "SERVICE-ANCHOR",
                                    ),
                                ),
                            ),
                        ),
                    ),
                ),
            )

            document = QTextDocument()
            document.setHtml(_report_document_to_html(report))
            document.setPageSize(
                QSizeF(
                    float(printable.width()),
                    body_height,
                )
            )

            from blacklight.reporting.pdf_export import (
                _keep_table_part_labels_with_first_record,
            )

            _keep_table_part_labels_with_first_record(
                document, body_height,
            )
            layout = document.documentLayout()
            labels = {}
            records = {}

            block = document.begin()
            while block.isValid():
                value = block.text().strip()
                top = layout.blockBoundingRect(block).top()
                page = int(top // body_height)

                if (
                    "Firewall Rules - Table 1 of 1" in value
                    and "Part 1 of 2" in value
                ):
                    labels[1] = page
                elif (
                    "Firewall Rules - Table 1 of 1" in value
                    and "Part 2 of 2" in value
                ):
                    labels[2] = page

                if "RULE-ANCHOR" in value:
                    records[1] = page
                if "SERVICE-ANCHOR" in value:
                    records[2] = page

                block = block.next()

            self.assertEqual(set(labels), {1, 2})
            self.assertEqual(set(records), {1, 2})

            for part in (1, 2):
                self.assertEqual(
                    labels[part],
                    records[part],
                    msg=(
                        f"Table-part {part} heading orphaned "
                        f"with {count} synthetic filler fields."
                    ),
                )


    def test_parallel_continuation_identities_appear_in_pdf_footer(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        from PySide6.QtCore import (
            QBuffer,
            QByteArray,
            QIODevice,
            QMarginsF,
            QSizeF,
        )
        from PySide6.QtGui import (
            QPageLayout,
            QPageSize,
            QTextDocument,
        )
        from PySide6.QtPdf import QPdfDocument
        from PySide6.QtWidgets import QApplication

        from blacklight.reporting.pdf_export import export_report_pdf

        _app = QApplication.instance() or QApplication([])

        # Two independent records must remain identifiable when
        # their text crosses the same physical PDF page boundary.
        html = (
            "<html><body>"
            "<p>Firewall Rules - Table 1 of 1 - "
            "Records 1-2 | Part 2 of 2</p>"
            "<table><thead><tr>"
            "<th>Record #</th><th>Service</th>"
            "<th>Record #</th><th>Service</th>"
            "</tr></thead><tbody><tr>"
            "<td>1</td><td>LEFT-ID "
            + "left-data " * 320
            + "</td><td>2</td><td>RIGHT-ID "
            + "right-data " * 480
            + "</td></tr></tbody></table></body></html>"
        )

        page_layout = QPageLayout(
            QPageSize(QPageSize.PageSizeId.Letter),
            QPageLayout.Orientation.Portrait,
            QMarginsF(12.7, 12.7, 12.7, 12.7),
            QPageLayout.Unit.Millimeter,
        )

        printable = page_layout.paintRectPixels(96)
        body_height = float(printable.height()) - 24.0

        preflight = QTextDocument()
        preflight.setHtml(html)
        preflight.setPageSize(
            QSizeF(float(printable.width()), body_height)
        )

        layout = preflight.documentLayout()
        page_count = preflight.pageCount()

        crossing_pages = {
            "LEFT": set(),
            "RIGHT": set(),
        }

        block = preflight.begin()
        while block.isValid():
            value = block.text().strip()
            rect = layout.blockBoundingRect(block)

            if value.startswith("LEFT-ID"):
                target = "LEFT"
            elif value.startswith("RIGHT-ID"):
                target = "RIGHT"
            else:
                target = None

            if target is not None:
                for page_index in range(1, page_count):
                    boundary = page_index * body_height
                    if rect.top() < boundary < rect.bottom():
                        crossing_pages[target].add(page_index)

            block = block.next()

        common_pages = (
            crossing_pages["LEFT"] & crossing_pages["RIGHT"]
        )

        self.assertTrue(
            common_pages,
            msg="Synthetic records did not cross a common page.",
        )

        target_page = min(common_pages)

        with TemporaryDirectory() as directory:
            destination = Path(directory) / "parallel_footer.pdf"

            # Exercise the real export and footer drawing path
            # using synthetic HTML instead of a live scan.
            with patch(
                "blacklight.reporting.pdf_export._report_document_to_html",
                return_value=html,
            ):
                export_report_pdf(
                    ReportDocument(
                        title="Blacklight Full Evidence Report",
                        sections=(),
                    ),
                    destination,
                )

            data = QByteArray(destination.read_bytes())
            buffer = QBuffer(data)

            self.assertTrue(
                buffer.open(QIODevice.OpenModeFlag.ReadOnly)
            )

            pdf = QPdfDocument()
            try:
                pdf.load(buffer)
                self.assertGreater(
                    pdf.pageCount(),
                    target_page,
                )

                page_text = " ".join(
                    pdf.getAllText(target_page).text().split()
                )

                self.assertIn(
                    "Continued - Record 1 & Record 2",
                    page_text,
                    msg=(
                        "Both record identities must be visible "
                        "in the actual PDF continuation footer."
                    ),
                )

                self.assertIn(
                    "Blacklight v1.0 | Page",
                    page_text,
                    msg="Version/page footer must remain visible.",
                )
            finally:
                pdf.close()
                buffer.close()


    def test_parallel_record_continuations_keep_both_identities(self):
        from PySide6.QtCore import QSizeF
        from PySide6.QtGui import QTextDocument
        from PySide6.QtWidgets import QApplication

        from blacklight.reporting.pdf_export import (
            _page_continuation_labels,
        )

        _app = QApplication.instance() or QApplication([])

        # Two different records occupy the same physical table row.
        # Both values deliberately span the first page boundary.
        left_value = "LEFT-ID " + "left-data " * 240
        right_value = "RIGHT-ID " + "right-data " * 240

        html = (
            "<p>Firewall Rules - Table 1 of 1 - "
            "Records 1-2 | Part 2 of 2</p>"
            "<table>"
            "<thead><tr>"
            "<th>Record #</th><th>Service</th>"
            "<th>Record #</th><th>Service</th>"
            "</tr></thead>"
            "<tbody><tr>"
            f"<td>1</td><td>{left_value}</td>"
            f"<td>2</td><td>{right_value}</td>"
            "</tr></tbody></table>"
        )

        body_height = 250.0

        document = QTextDocument()
        document.setHtml(html)
        document.setPageSize(QSizeF(700.0, body_height))

        layout = document.documentLayout()
        document.pageCount()

        crossing = set()

        block = document.begin()
        while block.isValid():
            value = block.text()
            rect = layout.blockBoundingRect(block)

            if rect.top() < body_height < rect.bottom():
                if value.startswith("LEFT-ID"):
                    crossing.add("LEFT")
                elif value.startswith("RIGHT-ID"):
                    crossing.add("RIGHT")

            block = block.next()

        self.assertEqual(
            crossing,
            {"LEFT", "RIGHT"},
            msg="Synthetic records must cross the same page boundary.",
        )

        labels = _page_continuation_labels(
            document,
            body_height,
        )

        self.assertIn(1, labels)

        self.assertIn(
            "Record 1",
            labels[1],
            msg="Left record continuation identity was lost.",
        )

        self.assertIn(
            "Record 2",
            labels[1],
            msg="Right record continuation identity was lost.",
        )


    def test_firmware_bios_and_tpm_render_side_by_side(self):
        from PySide6.QtCore import QSizeF
        from PySide6.QtGui import QTextDocument
        from PySide6.QtWidgets import QApplication

        from blacklight.reporting.models import ReportGroup

        _app = QApplication.instance() or QApplication([])

        report = ReportDocument(
            title="Blacklight Full Evidence Report",
            sections=(
                ReportSection(
                    title="BIOS / UEFI & Secure Boot",
                    fields=(
                        ReportField(
                            label="BIOS manufacturer",
                            value="Synthetic Manufacturer",
                        ),
                        ReportField(
                            label="Boot mode",
                            value="UEFI",
                        ),
                        ReportField(
                            label="Secure Boot",
                            value="Enabled",
                        ),
                    ),
                ),
                ReportSection(
                    title="Trusted Platform Module (TPM)",
                    fields=(
                        ReportField(label="Present", value="Yes"),
                        ReportField(
                            label="Specification",
                            value="2.0",
                        ),
                        ReportField(label="Ready", value="Yes"),
                    ),
                ),
                ReportSection(
                    title="Virtualization & VBS",
                    fields=(
                        ReportField(
                            label="Hypervisor detected",
                            value="Yes",
                        ),
                    ),
                ),
                ReportSection(
                    title="Firewall Profiles",
                    fields=(
                        ReportField(
                            label="Profiles observed",
                            value="3",
                        ),
                    ),
                ),
            ),
            groups=(
                ReportGroup(
                    title="Platform Security & Firmware",
                    section_titles=(
                        "BIOS / UEFI & Secure Boot",
                        "Trusted Platform Module (TPM)",
                        "Virtualization & VBS",
                    ),
                ),
                ReportGroup(
                    title="Network & Firewall",
                    section_titles=("Firewall Profiles",),
                ),
            ),
        )

        html = _report_document_to_html(report)

        expected_fields = (
            ("BIOS manufacturer", "Synthetic Manufacturer"),
            ("Boot mode", "UEFI"),
            ("Secure Boot", "Enabled"),
            ("Present", "Yes"),
            ("Specification", "2.0"),
            ("Ready", "Yes"),
            ("Hypervisor detected", "Yes"),
            ("Profiles observed", "3"),
        )

        # Presentation must not discard or rewrite evidence values.
        for label, value in expected_fields:
            self.assertEqual(
                html.count(f"<b>{label}:</b> {value}"),
                1,
                msg=f"Missing or duplicated field: {label}",
            )

        document = QTextDocument()
        document.setHtml(html)
        document.setPageSize(QSizeF(700.0, 900.0))

        layout = document.documentLayout()
        positions = {}

        targets = {
            "BIOS / UEFI & Secure Boot",
            "Trusted Platform Module (TPM)",
            "Virtualization & VBS",
            "Firewall Profiles",
        }

        block = document.begin()
        while block.isValid():
            value = block.text().strip()

            if value in targets:
                self.assertNotIn(
                    value,
                    positions,
                    msg=f"Duplicate heading: {value}",
                )
                positions[value] = layout.blockBoundingRect(block)

            block = block.next()

        self.assertEqual(set(positions), targets)

        bios = positions["BIOS / UEFI & Secure Boot"]
        tpm = positions["Trusted Platform Module (TPM)"]
        virtualization = positions["Virtualization & VBS"]
        firewall = positions["Firewall Profiles"]

        # Check physical Qt coordinates, not just HTML order.
        self.assertGreater(
            tpm.left(),
            bios.left() + 100,
            msg="TPM must appear to the right of BIOS.",
        )

        self.assertLess(
            abs(tpm.top() - bios.top()),
            40,
            msg="BIOS and TPM must start on the same row.",
        )

        self.assertGreater(
            virtualization.top(),
            max(bios.top(), tpm.top()) + 30,
            msg="Virtualization must follow the paired sections.",
        )

        self.assertGreater(
            firewall.top(),
            virtualization.top(),
            msg="Unrelated groups must follow normally.",
        )


    def test_section_heading_stays_with_first_field(self):
        from PySide6.QtCore import QMarginsF, QSizeF
        from PySide6.QtGui import (
            QPageLayout,
            QPageSize,
            QTextDocument,
        )

        _app = QApplication.instance() or QApplication([])

        page_size = QPageSize(QPageSize.PageSizeId.Letter)
        page_layout = QPageLayout(
            page_size,
            QPageLayout.Orientation.Portrait,
            QMarginsF(12.7, 12.7, 12.7, 12.7),
            QPageLayout.Unit.Millimeter,
        )
        printable = page_layout.paintRectPixels(96)
        body_height = float(printable.height()) - 24.0

        # Vary synthetic content to test headings near page ends.
        for count in range(1, 151):
            document = ReportDocument(
                title="Blacklight Synthetic Pagination Test",
                sections=(
                    ReportSection(
                        title="Synthetic Filler",
                        fields=tuple(
                            ReportField(
                                label=f"Filler {i}",
                                value="Test value",
                            )
                            for i in range(count)
                        ),
                    ),
                    ReportSection(
                        title="Virtualization & VBS",
                        fields=(
                            ReportField(
                                label="Hypervisor detected",
                                value="Yes",
                            ),
                            ReportField(
                                label="VBS status",
                                value="Running",
                            ),
                        ),
                    ),
                ),
            )

            text_document = QTextDocument()
            text_document.setHtml(
                _report_document_to_html(document)
            )
            text_document.setPageSize(
                QSizeF(
                    float(printable.width()),
                    body_height,
                )
            )

            layout = text_document.documentLayout()
            heading_page = None
            field_page = None

            block = text_document.begin()
            while block.isValid():
                content = block.text().strip()
                position = layout.blockBoundingRect(block).top()
                page = int(position // body_height)

                if content == "Virtualization & VBS":
                    heading_page = page
                elif content.startswith("Hypervisor detected:"):
                    field_page = page

                block = block.next()

            self.assertIsNotNone(heading_page)
            self.assertIsNotNone(field_page)

            self.assertEqual(
                heading_page,
                field_page,
                msg=(
                    "Section heading separated from first field "
                    f"with {count} synthetic filler fields."
                ),
            )


    def test_narrow_split_part_uses_side_by_side_records(self):
        # Synthetic firewall rules; the source record associations
        # must survive presentation-only column rearrangement.
        rows = tuple(
            (
                f"RULE-{index:02d}",
                f"Synthetic rule {index}",
                "Inbound",
                "Allow",
                "Yes",
                "Any",
                "TCP",
                "Any",
                "Any",
                "synthetic.exe",
                f"svc-{index:02d}",
            )
            for index in range(1, 21)
        )

        document = ReportDocument(
            title="Blacklight Full Evidence Report",
            sections=(
                ReportSection(
                    title="Firewall Rules",
                    tables=(
                        ReportTable(
                            columns=(
                                "Rule", "Display name", "Direction",
                                "Action", "Enabled", "Profiles",
                                "Protocol", "Local ports",
                                "Remote ports", "Program", "Service",
                            ),
                            rows=rows,
                        ),
                    ),
                ),
            ),
        )

        html = _report_document_to_html(document)

        # Preserve the existing three table parts.
        self.assertEqual(html.count("<table>"), 3)

        last_part = html.split("Part 3 of 3", 1)[1]
        last_part = last_part.split("</table>", 1)[0]

        self.assertIn(
            "<th>Record #</th><th>Service</th>"
            "<th>Record #</th><th>Service</th>",
            last_part,
        )

        # Every service stays attached to its original record.
        for index in range(1, 11):
            expected = (
                f"<tr><td>{index}</td>"
                f"<td>svc-{index:02d}</td>"
                f"<td>{index + 10}</td>"
                f"<td>svc-{index + 10:02d}</td></tr>"
            )
            self.assertIn(expected, last_part)

        self.assertEqual(last_part.count("<tr><td>"), 10)


    def test_full_report_keeps_record_batches_together(
        self,
    ):
        import re

        table = ReportTable(
            columns=tuple(
                f"Field {column}"
                for column in range(10)
            ),
            rows=tuple(
                tuple(
                    f"row-{row:02d}-col-{column:02d}"
                    for column in range(10)
                )
                for row in range(1, 27)
            ),
        )

        document = ReportDocument(
            title="Blacklight Full Saved Scan Report",
            sections=(
                ReportSection(
                    title="Wide Evidence",
                    tables=(table,),
                ),
            ),
        )

        html = _report_document_to_html(document)
        tables = re.findall(
            r"<table>.*?</table>",
            html,
            flags=re.DOTALL,
        )

        # First 20 records: both field groups.
        # Remaining 6 records: both field groups.
        self.assertEqual(len(tables), 4)

        expected = (
            (1, 20, 0, 4),
            (1, 20, 5, 9),
            (21, 26, 0, 4),
            (21, 26, 5, 9),
        )

        for rendered, (first, last, low, high) in zip(
            tables,
            expected,
        ):
            self.assertIn(
                f">row-{first:02d}-col-{low:02d}<",
                rendered,
            )
            self.assertIn(
                f">row-{last:02d}-col-{high:02d}<",
                rendered,
            )

        for row in range(1, 27):
            for column in range(10):
                self.assertEqual(
                    html.count(
                        f">row-{row:02d}-col-{column:02d}<"
                    ),
                    1,
                )


    def test_full_report_labels_split_table_parts(
        self,
    ):
        table = ReportTable(
            columns=tuple(
                f"Field {column}"
                for column in range(11)
            ),
            rows=tuple(
                tuple(
                    f"value-{row}-{column}"
                    for column in range(11)
                )
                for row in range(1, 22)
            ),
        )

        section = ReportSection(
            title="Firewall Rules",
            tables=(table,),
        )

        for title in (
            "Blacklight Full Baseline Report",
            "Blacklight Full Saved Scan Report",
        ):
            with self.subTest(title=title):
                html = _report_document_to_html(
                    ReportDocument(
                        title=title,
                        sections=(section,),
                    )
                )

                for first, last in (
                    (1, 20),
                    (21, 21),
                ):
                    for part in range(1, 4):
                        self.assertIn(
                            (
                                f" - Records {first}-{last} "
                                f"| Part {part} of 3"
                            ),
                            html,
                        )

                self.assertEqual(
                    html.count(
                        "Use Record # to match related "
                        "information across parts."
                    ),
                    1,
                )

                self.assertEqual(
                    html.count("<table>"),
                    6,
                )

        comparison_html = _report_document_to_html(
            ReportDocument(
                title="Blacklight Comparison Report",
                sections=(section,),
            )
        )

        self.assertNotIn(
            "Part 1 of 3",
            comparison_html,
        )
        self.assertEqual(
            comparison_html.count("<table>"),
            1,
        )


    def test_html_preserves_grouped_report_content(
        self,
    ):
        document = ReportDocument(
            title="Blacklight Comparison Report",
            sections=(
                ReportSection(
                    title="Comparison Identity",
                    fields=(
                        ReportField(
                            label="Machine ID",
                            value="machine-001",
                        ),
                    ),
                    notes=(
                        "Evidence unavailable for one collector.",
                    ),
                ),
                ReportSection(
                    title="Service Changes",
                    tables=(
                        ReportTable(
                            columns=(
                                "Change",
                                "Before",
                                "After",
                            ),
                            rows=(
                                (
                                    "Windows Service - TestService",
                                    "Running",
                                    "Stopped",
                                ),
                            ),
                        ),
                    ),
                ),
            ),
            groups=(
                ReportGroup(
                    title="Overview",
                    section_titles=(
                        "Comparison Identity",
                    ),
                ),
                ReportGroup(
                    title="Services & Persistence",
                    section_titles=(
                        "Service Changes",
                    ),
                ),
            ),
        )

        html = _report_document_to_html(
            document
        )

        self.assertIn(
            "Overview",
            html,
        )
        self.assertIn(
            "Comparison Identity",
            html,
        )
        self.assertIn(
            "Machine ID",
            html,
        )
        self.assertIn(
            "machine-001",
            html,
        )
        self.assertIn(
            "Services &amp; Persistence",
            html,
        )
        self.assertIn(
            "Service Changes",
            html,
        )
        self.assertIn(
            "Before",
            html,
        )
        self.assertIn(
            "Stopped",
            html,
        )
        self.assertIn(
            "Evidence unavailable for one collector.",
            html,
        )

        self.assertLess(
            html.index("Overview"),
            html.index("Services &amp; Persistence"),
        )



    def test_html_uses_print_safe_report_styling(
        self,
    ):
        document = ReportDocument(
            title="Blacklight Test Report",
            sections=(
                ReportSection(
                    title="Overview",
                ),
            ),
        )

        html = _report_document_to_html(
            document
        )

        self.assertIn(
            "background: #ffffff",
            html,
        )
        self.assertIn(
            "color: #222222",
            html,
        )
        self.assertIn(
            "border-collapse: collapse",
            html,
        )
        self.assertIn(
            "background: #f2f2f2",
            html,
        )
        self.assertIn(
            "border: 1px solid #d6d6d6",
            html,
        )



    def test_html_uses_restrained_group_accent_borders(
        self,
    ):
        document = ReportDocument(
            title="Blacklight Comparison Report",
            sections=(
                ReportSection(
                    title="Comparison Identity",
                ),
                ReportSection(
                    title="Firewall Rule Changes",
                ),
                ReportSection(
                    title="Technician Review",
                ),
            ),
            groups=(
                ReportGroup(
                    title="Overview",
                    section_titles=(
                        "Comparison Identity",
                    ),
                ),
                ReportGroup(
                    title="Network & Firewall",
                    section_titles=(
                        "Firewall Rule Changes",
                    ),
                ),
                ReportGroup(
                    title="Technician Review",
                    section_titles=(
                        "Technician Review",
                    ),
                ),
            ),
        )

        html = _report_document_to_html(
            document
        )

        self.assertIn(
            'class="report-group group-overview"',
            html,
        )
        self.assertIn(
            'class="report-group group-network-firewall"',
            html,
        )
        self.assertIn(
            'class="report-group group-technician-review"',
            html,
        )

        self.assertIn(
            "border: 1px solid #d6d6d6",
            html,
        )
        self.assertIn(
            "border-left: 4px solid",
            html,
        )
        self.assertNotIn(
            ".report-group {\n"
            "            background:",
            html,
        )



    def test_footer_identifies_v1_and_page(
        self,
    ):
        footer = _build_footer_text(
            3
        )

        self.assertIn(
            "Blacklight v1.0",
            footer,
        )
        self.assertIn(
            "Page 3",
            footer,
        )



    @patch(
        "blacklight.reporting.pdf_export."
        "_draw_footer"
    )
    def test_export_draws_footer_on_pdf_page(
        self,
        draw_footer_mock,
    ):
        document = ReportDocument(
            title="Blacklight Test Report",
            sections=(
                ReportSection(
                    title="Overview",
                    fields=(
                        ReportField(
                            label="Hostname",
                            value="TEST-PC",
                        ),
                    ),
                ),
            ),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            destination = (
                Path(temp_dir)
                / "blacklight-report.pdf"
            )

            export_report_pdf(
                document,
                destination,
            )

        self.assertTrue(
            draw_footer_mock.called
        )

        page_numbers = [
            call.args[-1]
            for call in draw_footer_mock.call_args_list
        ]

        self.assertEqual(
            page_numbers,
            [1],
        )



    @patch(
        "blacklight.reporting.pdf_export."
        "_draw_footer"
    )
    def test_export_draws_footer_on_each_pdf_page(
        self,
        draw_footer_mock,
    ):
        rows = tuple(
            (
                f"Change {index}",
                "Before value",
                "After value",
            )
            for index in range(200)
        )

        document = ReportDocument(
            title="Blacklight Long Report",
            sections=(
                ReportSection(
                    title="Service Changes",
                    tables=(
                        ReportTable(
                            columns=(
                                "Change",
                                "Before",
                                "After",
                            ),
                            rows=rows,
                        ),
                    ),
                ),
            ),
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            destination = (
                Path(temp_dir)
                / "blacklight-long-report.pdf"
            )

            export_report_pdf(
                document,
                destination,
            )

        page_numbers = [
            call.args[-1]
            for call in draw_footer_mock.call_args_list
        ]

        self.assertGreater(
            len(page_numbers),
            1,
        )

        self.assertEqual(
            page_numbers,
            list(
                range(
                    1,
                    len(page_numbers) + 1,
                )
            ),
        )



if __name__ == "__main__":
    unittest.main()
