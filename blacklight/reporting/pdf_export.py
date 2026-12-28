from pathlib import Path

from PySide6.QtCore import (
    QMarginsF,
    QRectF,
    QSizeF,
    Qt,
)
from PySide6.QtGui import (
    QFont,
    QPageLayout,
    QPageSize,
    QPainter,
    QPdfWriter,
    QTextCursor,
    QTextDocument,
)

from blacklight.reporting.models import (
    ReportDocument,
)


def _build_footer_text(
    page_number: int,
) -> str:
    # Keep the human-facing beta label separate from the internal
    # development version carried in scan metadata.
    return (
        "Blacklight v1.0"
        f" | Page {page_number}"
    )



def _report_document_to_html(
    document: ReportDocument,
) -> str:
    from html import escape

    sections_by_title = {
        section.title: section
        for section in document.sections
    }

    split_full_report_tables = document.title in (
        "Blacklight Full Baseline Report",
        "Blacklight Full Saved Scan Report",
        "Blacklight Full Evidence Report",
    )

    # Abbreviate only complete table-cell values in Evidence PDFs.
    # Never modify the underlying report or scan evidence.
    abbreviate_evidence_values = (
        document.title == "Blacklight Full Evidence Report"
    )

    def display_table_value(value: str) -> str:
        if abbreviate_evidence_values:
            if value == "Unavailable":
                return "Un"
            if value == "None observed":
                return "N"
        return value

    def render_section(section) -> str:
        field_markup = tuple(
            (
                "<p>"
                f"<b>{escape(field.label)}:</b> "
                f"{escape(field.value)}"
                "</p>"
            )
            for field in section.fields
        )

        if field_markup:
            # Qt keeps a table header with its first data row.
            # Prevent section headings from becoming orphaned while
            # preserving all original report field values.
            heading_html = (
                '<table class="section-heading-keep" '
                'style="border:0; margin:0;">'
                '<thead><tr><th style="border:0; background:white; '
                'padding:0; text-align:left;">'
                f'<h3>{escape(section.title)}</h3>'
                '</th></tr></thead>'
                '<tbody><tr><td style="border:0; padding:0;">'
                f'{field_markup[0]}'
                '</td></tr></tbody></table>'
            )
            fields_html = "".join(field_markup[1:])
        else:
            heading_html = f"<h3>{escape(section.title)}</h3>"
            fields_html = ""

        tables = []
        split_note_added = False

        for table_number, table in enumerate(
            section.tables,
            start=1,
        ):
            # Explain abbreviated values wherever they occur.
            if abbreviate_evidence_values and any(
                value in ("Unavailable", "None observed")
                for row in table.rows
                for value in row
            ):
                tables.append(
                    '<p class="report-note">'
                    'Table legend: Un = Unavailable; '
                    'N = None observed; No = negative; '
                    'N/A = not applicable.'
                    '</p>'
                )

            split_table = (
                split_full_report_tables
                and len(table.columns) > 5
            )

            # Keep task identity visible across continuation parts.
            # This duplicates presentation cells, not stored evidence.
            repeat_task = (
                split_table
                and table.columns[0] == "Task"
            )

            if repeat_task:
                spans = ((0, 5),) + tuple(
                    (
                        start,
                        min(start + 4, len(table.columns)),
                    )
                    for start in range(
                        5,
                        len(table.columns),
                        4,
                    )
                )
            elif split_table:
                spans = tuple(
                    (
                        start,
                        min(start + 5, len(table.columns)),
                    )
                    for start in range(
                        0,
                        len(table.columns),
                        5,
                    )
                )
            else:
                spans = ((0, len(table.columns)),)

            if split_table and not split_note_added:
                tables.append(
                    '<p class="report-note">'
                    'Use Record # to match related '
                    'information across parts.'
                    '</p>'
                )
                split_note_added = True

            if split_table:
                batches = tuple(
                    (
                        batch_start,
                        min(
                            batch_start + 20,
                            len(table.rows),
                        ),
                    )
                    for batch_start in range(
                        0,
                        max(1, len(table.rows)),
                        20,
                    )
                )
            else:
                batches = ((0, len(table.rows)),)

            for batch_start, batch_end in batches:
                for part_number, (start, end) in enumerate(
                    spans,
                    start=1,
                ):
                    part_label_text = ''
                    if split_table:
                        record_range = (
                            f"Records {batch_start + 1}-{batch_end}"
                            if table.rows
                            else "No records"
                        )
                        table_title = (
                            f'{escape(table.title)} - '
                            if table.title
                            else ''
                        )
                        part_label_text = (
                            f'{escape(section.title)} - '
                            f'{table_title}'
                            f'Table {table_number} of {len(section.tables)} - '
                            f'{record_range} | '
                            f'Part {part_number} of {len(spans)}'
                        )

                    if part_label_text:
                        # Labels appear once, outside repeating headers.
                        tables.append(
                            '<p class="table-part-label"><b>'
                            f'{part_label_text}'
                            '</b></p>'
                        )

                    # Use both halves of the page for compact
                    # firewall service records. Record numbers retain
                    # their original association across table parts.
                    batch_rows = table.rows[batch_start:batch_end]
                    compact_services = (
                        split_table
                        and section.title == "Firewall Rules"
                        and table.columns[start:end] == ("Service",)
                        and len(batch_rows) >= 8
                        and all(
                            len(display_table_value(row[start])) <= 40
                            for row in batch_rows
                        )
                    )

                    if compact_services:
                        left_count = (len(batch_rows) + 1) // 2
                        paired_rows = []

                        for left_index in range(left_count):
                            cells = []

                            for relative_index in (
                                left_index,
                                left_index + left_count,
                            ):
                                if relative_index < len(batch_rows):
                                    record_number = (
                                        batch_start + relative_index + 1
                                    )
                                    value = display_table_value(
                                        batch_rows[relative_index][start]
                                    )

                                    cells.append(
                                        f"<td>{record_number}</td>"
                                        f"<td>{escape(value)}</td>"
                                    )
                                else:
                                    cells.append("<td></td><td></td>")

                            paired_rows.append(
                                "<tr>" + "".join(cells) + "</tr>"
                            )

                        compact_header = (
                            "<th>Record #</th><th>Service</th>"
                            "<th>Record #</th><th>Service</th>"
                        )

                        tables.append(
                            "<table>"
                            f"<thead><tr>{compact_header}</tr></thead>"
                            f"<tbody>{''.join(paired_rows)}</tbody>"
                            "</table>"
                        )
                        continue

                    header = (
                        (
                            "<th>Record #</th>"
                            if split_table
                            else ""
                        )
                        + (
                            "<th>Task</th>"
                            if repeat_task and start > 0
                            else ""
                        )
                        + "".join(
                            f"<th>{escape(column)}</th>"
                            for column in table.columns[start:end]
                        )
                    )

                    visible_columns = (
                        end - start
                        + (1 if split_table else 0)
                        + (1 if repeat_task and start > 0 else 0)
                    )

                    def append_rendered_table(
                        body: str,
                        identity: str | None = None,
                        *,
                        preserve_empty: bool = False,
                        _header: str = header,
                        _visible_columns: int = visible_columns,
                    ) -> None:
                        if not body and not preserve_empty:
                            return

                        identity_header = (
                            '<tr>'
                            f'<th colspan="{_visible_columns}">'
                            f'{identity}'
                            '</th>'
                            '</tr>'
                            if identity is not None
                            else ''
                        )

                        tables.append(
                            '<table>'
                            f'<thead>{identity_header}'
                            f'<tr>{_header}</tr></thead>'
                            f'<tbody>{body}</tbody>'
                            '</table>'
                        )

                    ordinary_rows = []

                    for row_number, row in enumerate(
                        table.rows[batch_start:batch_end],
                        start=batch_start + 1,
                    ):
                        rendered_row = (
                            '<tr>'
                            + (
                                f'<td>{row_number}</td>'
                                if split_table
                                else ''
                            )
                            + (
                                f'<td>{escape(display_table_value(row[0]))}</td>'
                                if repeat_task and start > 0
                                else ''
                            )
                            + ''.join(
                                f'<td>{escape(display_table_value(value))}</td>'
                                for value in row[start:end]
                            )
                            + '</tr>'
                        )

                        # Qt can divide a long table cell across pages.
                        # Give unusually long records a repeating identity
                        # header without changing the stored evidence.
                        long_record = (
                            split_table
                            and any(
                                len(str(value)) >= 160
                                for value in row[start:end]
                            )
                        )

                        if long_record:
                            append_rendered_table(''.join(ordinary_rows))
                            ordinary_rows.clear()

                            identity = (
                                f'Record {row_number} | '
                                f'{escape(table.columns[0])}: '
                                f'{escape(display_table_value(row[0]))}'
                            )
                            append_rendered_table(
                                rendered_row,
                                identity,
                            )
                        else:
                            ordinary_rows.append(rendered_row)

                    append_rendered_table(
                        ''.join(ordinary_rows),
                        preserve_empty=not table.rows,
                    )


        notes = "".join(
            (
                "<p class=\"report-note\">"
                f"{escape(note)}"
                "</p>"
            )
            for note in section.notes
        )

        return (
            "<section>"
            f"{heading_html}"
            f"{fields_html}"
            f"{''.join(tables)}"
            f"{notes}"
            "</section>"
        )

    body = []

    if document.groups:
        rendered_sections = set()

        group_classes = {
            "Overview": "group-overview",
            "Network & Firewall": (
                "group-network-firewall"
            ),
            "Services & Persistence": (
                "group-services-persistence"
            ),
            "Remote Access": (
                "group-remote-access"
            ),
            "Access & Security": (
                "group-access-security"
            ),
            "Technician Review": (
                "group-technician-review"
            ),
        }

        for group in document.groups:
            group_class = group_classes.get(
                group.title,
                "group-default",
            )

            body.append(
                (
                    "<div class=\"report-group "
                    f"{group_class}\">"
                    f"<h2>{escape(group.title)}</h2>"
                )
            )

            firmware_pair = (
                "BIOS / UEFI & Secure Boot",
                "Trusted Platform Module (TPM)",
            )

            # Only combine the two adjacent, field-only firmware
            # sections. Other groups retain their original layout.
            pair_ready = (
                group.title == "Platform Security & Firmware"
                and any(
                    group.section_titles[index:index + 2]
                    == firmware_pair
                    for index in range(
                        len(group.section_titles) - 1
                    )
                )
                and all(
                    title in sections_by_title
                    and not sections_by_title[title].tables
                    for title in firmware_pair
                )
            )

            for section_title in group.section_titles:
                if pair_ready and section_title == firmware_pair[0]:
                    bios = sections_by_title[firmware_pair[0]]
                    tpm = sections_by_title[firmware_pair[1]]

                    # The nested sections use their existing field
                    # renderer and heading-with-first-field safeguard.
                    # This changes presentation only, not evidence.
                    body.append(
                        '<table class="firmware-compact-pair" '
                        'width="100%" cellspacing="0" cellpadding="0" '
                        'style="border:0; margin:0;">'
                        '<tbody><tr>'
                        '<td width="50%" valign="top" '
                        'style="border:0; padding:0 8px 0 0;">'
                        f'{render_section(bios)}'
                        '</td>'
                        '<td width="50%" valign="top" '
                        'style="border:0; padding:0 0 0 8px;">'
                        f'{render_section(tpm)}'
                        '</td>'
                        '</tr></tbody></table>'
                    )

                    rendered_sections.update(firmware_pair)
                    continue

                if pair_ready and section_title == firmware_pair[1]:
                    continue

                section = sections_by_title.get(
                    section_title
                )

                if section is None:
                    continue

                body.append(
                    render_section(
                        section
                    )
                )
                rendered_sections.add(
                    section_title
                )

            body.append("</div>")

        # Preserve any valid report section that is not assigned to a
        # group instead of silently dropping evidence from the PDF.
        for section in document.sections:
            if section.title in rendered_sections:
                continue

            body.append(
                render_section(
                    section
                )
            )
    else:
        body.extend(
            render_section(section)
            for section in document.sections
        )

    stylesheet = """
    <style>
        body {
            background: #ffffff;
            color: #222222;
            font-family: sans-serif;
            font-size: 10pt;
        }

        h1 {
            font-size: 18pt;
            margin-bottom: 14px;
        }

        h2 {
            font-size: 13pt;
            margin-top: 14px;
            margin-bottom: 8px;
        }

        h3 {
            font-size: 11pt;
            margin-top: 10px;
            margin-bottom: 6px;
        }

        p {
            margin-top: 3px;
            margin-bottom: 3px;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 6px;
            margin-bottom: 8px;
        }

        th {
            background: #f2f2f2;
            border: 1px solid #d6d6d6;
            padding: 4px;
            text-align: left;
        }

        td {
            border: 1px solid #d6d6d6;
            padding: 4px;
            vertical-align: top;
        }

        .report-note {
            margin-top: 5px;
            margin-bottom: 5px;
        }

        .table-part-label {
            margin-top: 9px;
            margin-bottom: 3px;
            font-size: 9pt;
        }

        /*
         * Group accents provide quick visual separation while keeping
         * the report white, grayscale-safe, and inexpensive to print.
         * Meaning remains in the section labels rather than color alone.
         */
        .report-group {
            border: 1px solid #d6d6d6;
            border-left: 4px solid #666666;
            margin-top: 10px;
            margin-bottom: 12px;
            padding: 8px;
        }

        .report-group h2 {
            margin-top: 0;
        }

        .group-overview {
            border-left: 4px solid #6f42c1;
        }

        .group-overview h2 {
            color: #5b359e;
        }

        .group-network-firewall {
            border-left: 4px solid #2f6da3;
        }

        .group-network-firewall h2 {
            color: #285d8a;
        }

        .group-services-persistence {
            border-left: 4px solid #4e5a9e;
        }

        .group-services-persistence h2 {
            color: #424d87;
        }

        .group-remote-access {
            border-left: 4px solid #397a78;
        }

        .group-remote-access h2 {
            color: #316967;
        }

        .group-access-security {
            border-left: 4px solid #76507d;
        }

        .group-access-security h2 {
            color: #65446b;
        }

        .group-technician-review {
            border-left: 4px solid #b07a22;
        }

        .group-technician-review h2 {
            color: #94671d;
        }

        .group-default {
            border-left: 4px solid #666666;
        }
    </style>
    """

    return (
        "<html><head>"
        f"{stylesheet}"
        "</head><body>"
        f"<h1>{escape(document.title)}</h1>"
        f"{''.join(body)}"
        "</body></html>"
    )



def _keep_table_part_labels_with_first_record(
    document: QTextDocument,
    body_height: float,
) -> None:
    """Move orphaned table-part labels before final PDF pagination.

    Keep part labels outside repeating table headers. This changes only
    document layout, never the report model or collected evidence.
    """
    from PySide6.QtGui import QTextFormat

    if body_height <= 0:
        return

    pairs = []
    pending_label = None
    block = document.begin()

    while block.isValid():
        value = block.text().strip()

        if (
            " - Table " in value
            and " - Records " in value
            and " | Part " in value
        ):
            pending_label = block

        elif pending_label is not None:
            cursor = QTextCursor(document)
            cursor.setPosition(block.position())
            table = cursor.currentTable()

            if table is not None:
                header_row = None

                for row_index in range(min(table.rows(), 4)):
                    header_value = (
                        table.cellAt(row_index, 0)
                        .firstCursorPosition()
                        .block()
                        .text()
                        .strip()
                    )

                    if header_value == "Record #":
                        header_row = row_index
                        break

                if (
                    header_row is not None
                    and header_row + 1 < table.rows()
                ):
                    first_record = table.cellAt(
                        header_row + 1, 0
                    )

                    if first_record.isValid():
                        pairs.append(
                            (
                                pending_label,
                                first_record.firstCursorPosition().block(),
                            )
                        )

                pending_label = None

        block = block.next()

    if not pairs:
        return

    layout = document.documentLayout()
    document.pageCount()
    force_break = QTextFormat.PageBreakFlag.PageBreak_AlwaysBefore

    # Each label can receive at most one forced page break.
    # Recheck geometry after changes because later sections move.
    for _ in range(len(pairs) + 1):
        changed = False

        for label_block, record_block in pairs:
            label_page = int(
                layout.blockBoundingRect(label_block).top()
                // body_height
            )
            record_page = int(
                layout.blockBoundingRect(record_block).top()
                // body_height
            )

            if label_page >= record_page:
                continue

            block_format = label_block.blockFormat()

            if block_format.pageBreakPolicy() & force_break:
                # A second forced break cannot help an oversized
                # record. Do not prevent exporting its evidence.
                continue

            block_format.setPageBreakPolicy(
                block_format.pageBreakPolicy() | force_break
            )

            QTextCursor(label_block).setBlockFormat(block_format)
            changed = True

        if not changed:
            return

        document.pageCount()

def _page_continuation_labels(
    document: QTextDocument,
    body_height: float,
) -> dict[int, str]:
    """Identify every record crossing a physical PDF page boundary.

    Side-by-side tables can contain two independent record identities
    in one row. Keep their identities together in the reserved footer.
    """
    labels: dict[int, str] = {}

    if body_height <= 0:
        return labels

    layout = document.documentLayout()
    page_count = document.pageCount()

    # Page -> distinct (context, record, field) -> identity data.
    crossings: dict[
        int,
        dict[tuple[str, str, str], tuple[str, str, str, str]],
    ] = {}

    current_table_context = None
    block = document.begin()

    while block.isValid():
        block_text = block.text().strip()

        if (
            " - Table " in block_text
            and " - Records " in block_text
            and " | Part " in block_text
        ):
            current_table_context = block_text.split(
                " - Records ", 1
            )[0]

        rect = layout.blockBoundingRect(block)
        first_boundary = max(
            1, int(rect.top() // body_height) + 1
        )
        last_boundary = min(
            page_count - 1,
            int(rect.bottom() // body_height),
        )

        if first_boundary <= last_boundary:
            cursor = QTextCursor(document)
            cursor.setPosition(block.position())
            table = cursor.currentTable()

            if table is not None:
                cell = table.cellAt(cursor)

                if cell.isValid() and cell.row() > 0:
                    header_row = None
                    record_columns = []

                    # A label or isolated-record identity may precede
                    # the actual column header row.
                    for row_index in range(min(table.rows(), 4)):
                        candidates = []

                        for column_index in range(table.columns()):
                            header_cell = table.cellAt(
                                row_index, column_index
                            )

                            # Ignore repeat visits to a spanning cell.
                            if (
                                not header_cell.isValid()
                                or header_cell.column() != column_index
                            ):
                                continue

                            header_text = (
                                header_cell.firstCursorPosition()
                                .block()
                                .text()
                                .strip()
                            )

                            if header_text == "Record #":
                                candidates.append(column_index)

                        if candidates:
                            header_row = row_index
                            record_columns = candidates
                            break

                    if (
                        header_row is not None
                        and cell.row() > header_row
                    ):
                        # Associate the crossing block with the
                        # closest Record # column to its left.
                        record_column = max(
                            (
                                column
                                for column in record_columns
                                if column <= cell.column()
                            ),
                            default=None,
                        )

                        if record_column is not None:
                            record_cell = table.cellAt(
                                cell.row(), record_column
                            )
                            record_number = (
                                record_cell.firstCursorPosition()
                                .block()
                                .text()
                                .strip()
                            )

                            name_column = record_column + 1

                            if (
                                record_number.isdecimal()
                                and name_column < table.columns()
                            ):
                                name = (
                                    table.cellAt(header_row, name_column)
                                    .firstCursorPosition()
                                    .block()
                                    .text()
                                    .strip()
                                )
                                identity = (
                                    table.cellAt(cell.row(), name_column)
                                    .firstCursorPosition()
                                    .block()
                                    .text()
                                    .strip()
                                )

                                context = current_table_context or ""
                                key = (
                                    context,
                                    record_number,
                                    name,
                                )

                                for page_index in range(
                                    first_boundary,
                                    last_boundary + 1,
                                ):
                                    boundary = page_index * body_height

                                    if not (
                                        rect.top()
                                        < boundary
                                        < rect.bottom()
                                    ):
                                        continue

                                    crossings.setdefault(
                                        page_index, {}
                                    ).setdefault(
                                        key,
                                        (
                                            record_number,
                                            context,
                                            name,
                                            identity,
                                        ),
                                    )

        block = block.next()

    for page_index, records in crossings.items():
        entries = list(records.values())

        if len(entries) == 1:
            number, context, name, identity = entries[0]

            # Preserve the existing detailed single-record format.
            labels[page_index] = (
                f"Continued - Record {number}"
                + (f" - {context}" if context else "")
                + f" - {name}: {identity}"
            )
            continue

        # Put every record number FIRST so PDF text elision cannot
        # hide a second record behind a long evidence value.
        label = (
            "Continued - "
            + " & ".join(
                f"Record {number}"
                for number, _, _, _ in entries
            )
        )

        contexts = {context for _, context, _, _ in entries}
        if len(contexts) == 1:
            context = entries[0][1]
            if context:
                label += f" - {context}"

        # These are identification hints, not replacements for the
        # complete values retained in the report's evidence tables.
        names = {name for _, _, name, _ in entries}
        if len(names) == 1:
            name = entries[0][2]
            snippets = []

            for _, _, _, identity in entries:
                short = identity[:16].strip()
                if len(identity) > 16:
                    short += "..."
                snippets.append(short)

            label += f" - {name}: " + " / ".join(snippets)

        labels[page_index] = label

    return labels


def _draw_footer(
    painter: QPainter,
    footer_rect: QRectF,
    page_number: int,
    *,
    continuation: str | None = None,
) -> None:
    painter.save()

    font = QFont(
        painter.font()
    )
    font.setPointSizeF(
        8.0
    )
    painter.setFont(
        font
    )

    version_rect = footer_rect

    if continuation:
        # Continuation labels occupy reserved footer space.
        # Never paint over the report body or truncate evidence.
        half_height = footer_rect.height() / 2.0

        continuation_rect = QRectF(
            footer_rect.x(),
            footer_rect.y(),
            footer_rect.width(),
            half_height,
        )

        version_rect = QRectF(
            footer_rect.x(),
            footer_rect.y() + half_height,
            footer_rect.width(),
            half_height,
        )

        fitted_label = painter.fontMetrics().elidedText(
            continuation,
            Qt.TextElideMode.ElideRight,
            max(1, int(continuation_rect.width())),
        )

        painter.drawText(
            continuation_rect,
            int(
                Qt.AlignmentFlag.AlignLeft
                | Qt.AlignmentFlag.AlignVCenter
            ),
            fitted_label,
        )

    painter.drawText(
        version_rect,
        int(
            Qt.AlignmentFlag.AlignLeft
            | Qt.AlignmentFlag.AlignVCenter
        ),
        _build_footer_text(
            page_number
        ),
    )

    painter.restore()



def export_report_pdf(
    document: ReportDocument,
    destination: str | Path,
) -> None:
    destination_path = Path(
        destination
    )

    writer = QPdfWriter(
        str(destination_path)
    )

    # A modest resolution keeps QTextDocument pagination predictable
    # while remaining more than sufficient for text-first reports.
    writer.setResolution(
        96
    )

    page_size = QPageSize(
        QPageSize.PageSizeId.Letter
    )

    writer.setPageSize(
        page_size
    )

    writer.setPageLayout(
        QPageLayout(
            page_size,
            QPageLayout.Orientation.Portrait,
            QMarginsF(
                12.7,
                12.7,
                12.7,
                12.7,
            ),
            QPageLayout.Unit.Millimeter,
        )
    )

    painter = QPainter(
        writer
    )

    try:
        page_rect = writer.pageLayout().paintRectPixels(
            writer.resolution()
        )

        footer_height = 24.0

        body_rect = QRectF(
            0.0,
            0.0,
            float(page_rect.width()),
            float(page_rect.height()) - footer_height,
        )

        footer_rect = QRectF(
            0.0,
            float(page_rect.height()) - footer_height,
            float(page_rect.width()),
            footer_height,
        )

        text_document = QTextDocument()
        text_document.setHtml(
            _report_document_to_html(
                document
            )
        )

        # Setting the document page size lets Qt calculate page breaks
        # using the exact printable body area reserved above the footer.
        text_document.setPageSize(
            QSizeF(
                body_rect.width(),
                body_rect.height(),
            )
        )

        _keep_table_part_labels_with_first_record(
            text_document,
            body_rect.height(),
        )

        page_count = max(
            1,
            text_document.pageCount(),
        )

        continuations = _page_continuation_labels(
            text_document,
            body_rect.height(),
        )

        for page_index in range(
            page_count
        ):
            if page_index:
                writer.newPage()

            painter.save()

            painter.setClipRect(
                body_rect
            )

            painter.translate(
                0.0,
                -(
                    page_index
                    * body_rect.height()
                ),
            )

            text_document.drawContents(
                painter,
                QRectF(
                    0.0,
                    (
                        page_index
                        * body_rect.height()
                    ),
                    body_rect.width(),
                    body_rect.height(),
                ),
            )

            painter.restore()

            _draw_footer(
                painter,
                footer_rect,
                page_index + 1,
                continuation=continuations.get(page_index),
            )
    finally:
        painter.end()
