from PySide6.QtWidgets import (
    QAbstractItemView,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QScrollArea,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from blacklight.reporting.models import (
    ReportDocument,
    ReportSection,
)


class ReportDocumentWidget(QWidget):
    """Renders a ReportDocument without interpreting its contents."""

    def __init__(
        self,
        parent=None,
    ):
        super().__init__(parent)

        layout = QVBoxLayout(self)

        # Let the evidence pane use the full right side of the workspace.
        margins = layout.contentsMargins()
        layout.setContentsMargins(
            margins.left(),
            margins.top(),
            0,
            margins.bottom(),
        )

        self.current_document = None

        self.title_value = QLabel()
        self.title_value.setWordWrap(True)

        layout.addWidget(
            self.title_value
        )

        self.body_layout = QHBoxLayout()
        self.body_layout.setSpacing(4)

        self.navigation_list = QListWidget()
        self.group_stack = QStackedWidget()

        self.body_layout.addWidget(
            self.navigation_list
        )
        self.body_layout.addWidget(
            self.group_stack,
            1,
        )

        layout.addLayout(
            self.body_layout,
            1,
        )

        self.section_groups = {}
        self.section_field_values = {}
        self.section_tables = {}
        self.section_notes = {}
        self.group_section_titles = {}

        # Retained for compatibility with callers that may inspect the
        # currently rendered report scroll area.
        self.scroll_area = None

        self._group_scroll_areas = []

        self.navigation_list.currentRowChanged.connect(
            self._set_current_group
        )

    def set_document(
        self,
        document: ReportDocument,
    ) -> None:
        # Retain the exact report model being rendered so other
        # presentation paths, including PDF export, can reuse the same
        # source of truth instead of rebuilding report content.
        self.current_document = document

        self.title_value.setText(
            document.title
        )

        self.section_groups = {}
        self.section_field_values = {}
        self.section_tables = {}
        self.section_notes = {}
        self.group_section_titles = {}
        self.scroll_area = None
        self._group_scroll_areas = []

        self.navigation_list.clear()

        while self.group_stack.count():
            old_widget = self.group_stack.widget(
                0
            )
            self.group_stack.removeWidget(
                old_widget
            )
            old_widget.deleteLater()

        if document.groups:
            self.navigation_list.show()

            sections_by_title = {
                section.title: section
                for section in document.sections
            }

            for group in document.groups:
                group_sections = tuple(
                    sections_by_title[
                        section_title
                    ]
                    for section_title
                    in group.section_titles
                    if section_title
                    in sections_by_title
                )

                self.group_section_titles[
                    group.title
                ] = tuple(
                    section.title
                    for section in group_sections
                )

                self.navigation_list.addItem(
                    group.title
                )

                scroll_area = (
                    self._build_scroll_area(
                        group_sections
                    )
                )

                self._group_scroll_areas.append(
                    scroll_area
                )

                self.group_stack.addWidget(
                    scroll_area
                )

            if self.navigation_list.count():
                self._size_navigation_to_contents()
                self.navigation_list.setCurrentRow(
                    0
                )

        else:
            self.navigation_list.hide()

            scroll_area = self._build_scroll_area(
                document.sections
            )

            self._group_scroll_areas.append(
                scroll_area
            )

            self.group_stack.addWidget(
                scroll_area
            )
            self.group_stack.setCurrentIndex(
                0
            )
            self.scroll_area = scroll_area

    def _size_navigation_to_contents(
        self,
    ) -> None:
        if not self.navigation_list.count():
            return

        widest_label = max(
            self.navigation_list.item(index).text()
            for index in range(
                self.navigation_list.count()
            )
        )

        text_width = (
            self.navigation_list
            .fontMetrics()
            .horizontalAdvance(
                widest_label
            )
        )

        # Leave enough room for the item padding and list frame without
        # surrendering unnecessary width from the evidence pane.
        navigation_width = text_width + 28

        self.navigation_list.setFixedWidth(
            navigation_width
        )

    def _set_current_group(
        self,
        index: int,
    ) -> None:
        if (
            index < 0
            or index >= self.group_stack.count()
        ):
            return

        self.group_stack.setCurrentIndex(
            index
        )

        self.scroll_area = (
            self._group_scroll_areas[
                index
            ]
        )

    def _build_scroll_area(
        self,
        sections: tuple[
            ReportSection,
            ...,
        ],
    ) -> QScrollArea:
        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(
            True
        )

        content_widget = QWidget()
        content_layout = QVBoxLayout(
            content_widget
        )

        for section in sections:
            content_layout.addWidget(
                self._build_section_widget(
                    section
                )
            )

        content_layout.addStretch()

        scroll_area.setWidget(
            content_widget
        )

        return scroll_area

    def _build_section_widget(
        self,
        section: ReportSection,
    ) -> QGroupBox:
        group = QGroupBox(
            section.title
        )
        group_layout = QVBoxLayout(
            group
        )

        self.section_groups[
            section.title
        ] = group

        field_values = {}

        if section.fields:
            field_layout = QFormLayout()

            for field in section.fields:
                value_label = QLabel(
                    field.value
                )
                value_label.setWordWrap(
                    True
                )

                field_layout.addRow(
                    f"{field.label}:",
                    value_label,
                )

                field_values[
                    field.label
                ] = value_label

            group_layout.addLayout(
                field_layout
            )

        self.section_field_values[
            section.title
        ] = field_values

        tables = []

        for report_table in section.tables:
            table = QTableWidget(
                len(report_table.rows),
                len(report_table.columns),
            )

            table.setHorizontalHeaderLabels(
                report_table.columns
            )

            table.setEditTriggers(
                QAbstractItemView.NoEditTriggers
            )

            for row_index, row in enumerate(
                report_table.rows
            ):
                for column_index, value in enumerate(
                    row
                ):
                    table.setItem(
                        row_index,
                        column_index,
                        QTableWidgetItem(
                            value
                        ),
                    )

            table.resizeColumnsToContents()
            table.resizeRowsToContents()

            group_layout.addWidget(
                table
            )
            tables.append(
                table
            )

        self.section_tables[
            section.title
        ] = tables

        notes = []

        for note in section.notes:
            note_label = QLabel(
                note
            )
            note_label.setWordWrap(
                True
            )

            group_layout.addWidget(
                note_label
            )
            notes.append(
                note_label
            )

        self.section_notes[
            section.title
        ] = notes

        return group
