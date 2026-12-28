from dataclasses import dataclass, field


@dataclass(frozen=True)
class ReportField:
    label: str
    value: str


@dataclass(frozen=True)
class ReportTable:
    columns: tuple[str, ...]
    rows: tuple[
        tuple[str, ...],
        ...,
    ] = field(default_factory=tuple)
    title: str | None = None


@dataclass(frozen=True)
class ReportSection:
    title: str

    fields: tuple[
        ReportField,
        ...,
    ] = field(default_factory=tuple)

    tables: tuple[
        ReportTable,
        ...,
    ] = field(default_factory=tuple)

    notes: tuple[
        str,
        ...,
    ] = field(default_factory=tuple)


@dataclass(frozen=True)
class ReportGroup:
    title: str

    section_titles: tuple[
        str,
        ...,
    ] = field(default_factory=tuple)


@dataclass(frozen=True)
class ReportDocument:
    title: str

    sections: tuple[
        ReportSection,
        ...,
    ] = field(default_factory=tuple)

    groups: tuple[
        ReportGroup,
        ...,
    ] = field(default_factory=tuple)
