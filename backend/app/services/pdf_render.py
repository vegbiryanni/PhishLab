"""Small dependency-free PDF writer used for investigation reports.

PhishLab only needs a narrow slice of PDF: a single column of text using the
standard Helvetica fonts, simple tables with repeating header rows, explicit
page breaks and a footer with page numbers. Rendering that in-tree keeps the
container image lean and avoids pulling imaging libraries into the API
process just to emit text reports.

Text passed to :class:`PdfLayout` must already be sanitised to printable ASCII
(see ``_pdf_safe`` in ``app.services.reporting``). All coordinates are PDF
points measured from the bottom-left corner of an A4 page.
"""

from __future__ import annotations

import zlib
from dataclasses import dataclass
from datetime import UTC, datetime

MM = 72.0 / 25.4
PAGE_WIDTH = 210.0 * MM
PAGE_HEIGHT = 297.0 * MM
MARGIN_LEFT = 16.0 * MM
MARGIN_RIGHT = 16.0 * MM
MARGIN_TOP = 18.0 * MM
MARGIN_BOTTOM = 16.0 * MM
CONTENT_WIDTH = PAGE_WIDTH - MARGIN_LEFT - MARGIN_RIGHT
CONTENT_TOP = PAGE_HEIGHT - MARGIN_TOP
CONTENT_BOTTOM = MARGIN_BOTTOM
FOOTER_BASELINE = 10.0 * MM

# Glyph widths (1/1000 em) for printable ASCII 32..126 taken from the
# standard Adobe AFM metrics for the built-in Type 1 fonts.
_FONT_WIDTHS: dict[str, tuple[int, ...]] = {
    "regular": (
        278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
        556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
        1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
        667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
        333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
        556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
    ),
    "bold": (
        278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
        556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
        975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
        667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
        333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611,
        611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
    ),
}
_FONT_RESOURCE = {"regular": "F1", "bold": "F2"}
_FALLBACK_WIDTH = 556
_ASCENT = 0.718

_TABLE_PAD_X = 4.0
_TABLE_PAD_Y = 3.0
_GRID_COLOR = "#cbd5e1"
_GRID_WIDTH = 0.35
_BODY_SHADE = "#f1f5f9"


def _rgb(value: str) -> tuple[float, float, float]:
    raw = value.lstrip("#")
    return tuple(int(raw[index : index + 2], 16) / 255.0 for index in (0, 2, 4))  # type: ignore[return-value]


@dataclass(frozen=True)
class TextStyle:
    font: str
    size: float
    leading: float
    color: tuple[float, float, float]
    space_before: float = 0.0
    space_after: float = 0.0
    keep_with_next: bool = False


TITLE = TextStyle("bold", 20, 24, _rgb("#0f172a"), space_after=4)
SUBTITLE = TextStyle("regular", 10, 13, _rgb("#475569"), space_after=10)
HEADING = TextStyle("bold", 13, 17, _rgb("#0f172a"), space_before=10, space_after=5, keep_with_next=True)
SUBHEADING = TextStyle("bold", 10.5, 14, _rgb("#1e293b"), space_before=6, space_after=3, keep_with_next=True)
BODY = TextStyle("regular", 8.8, 12, _rgb("#1f2937"), space_after=4)
SMALL = TextStyle("regular", 7.4, 9.6, _rgb("#334155"))
TABLE_CELL = TextStyle("regular", 7.4, 9.4, _rgb("#1f2937"))
TABLE_HEAD = TextStyle("bold", 7.6, 9.6, (1.0, 1.0, 1.0))
TABLE_HEADER_FILL = _rgb("#0f172a")
FOOTER_COLOR = _rgb("#64748b")


def text_width(text: str, font: str, size: float) -> float:
    widths = _FONT_WIDTHS[font]
    total = 0
    for char in text:
        code = ord(char)
        total += widths[code - 32] if 32 <= code <= 126 else _FALLBACK_WIDTH
    return total * size / 1000.0


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _color(rgb: tuple[float, float, float], *, stroke: bool = False) -> str:
    operator = "RG" if stroke else "rg"
    return f"{rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} {operator}"


def _wrap(text: str, font: str, size: float, max_width: float) -> list[str]:
    lines: list[str] = []
    for raw_segment in text.replace("\t", "    ").split("\n"):
        words = raw_segment.split(" ")
        pending: list[str] = [word for word in words if word]
        if not pending:
            lines.append("")
            continue
        current = ""
        for word in pending:
            while text_width(word, font, size) > max_width and len(word) > 1:
                # Hard-break a token (for example a long URL or hash) that can
                # never fit on one line on its own.
                cut = len(word) - 1
                while cut > 1 and text_width(word[:cut], font, size) > max_width:
                    cut -= 1
                if current:
                    lines.append(current)
                    current = ""
                lines.append(word[:cut])
                word = word[cut:]
            candidate = f"{current} {word}".strip()
            if current and text_width(candidate, font, size) > max_width:
                lines.append(current)
                current = word
            else:
                current = candidate
        if current:
            lines.append(current)
    return lines or [""]


def _baseline(top: float, style: TextStyle) -> float:
    return top - (style.leading - style.size) / 2.0 - _ASCENT * style.size


def _pdf_date(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).strftime("D:%Y%m%d%H%M%SZ")


class PdfLayout:
    """Accumulates a flowing report and serialises it as a PDF 1.4 file."""

    def __init__(self, *, title: str, author: str, subject: str, footer_left: str, created_at: datetime) -> None:
        self.title = title
        self.author = author
        self.subject = subject
        self.footer_left = footer_left
        self.created_at = created_at
        self._pages: list[list[str]] = []
        self._ops: list[str] = []
        self._y = CONTENT_TOP
        self._new_page()

    # -- page management -------------------------------------------------
    def _draw_text(
        self, ops: list[str], x: float, baseline: float, text: str, font: str, size: float, color: tuple[float, float, float]
    ) -> None:
        if not text:
            return
        ops.append(
            f"BT /{_FONT_RESOURCE[font]} {size:.2f} Tf {_color(color)} "
            f"1 0 0 1 {x:.2f} {baseline:.2f} Tm ({_escape(text)}) Tj ET"
        )

    def _finish_page(self) -> None:
        page_number = len(self._pages) + 1
        right_text = f"Page {page_number}"
        right_x = PAGE_WIDTH - MARGIN_RIGHT - text_width(right_text, "regular", 7)
        self._ops.append("q")
        self._draw_text(self._ops, MARGIN_LEFT, FOOTER_BASELINE, self.footer_left, "regular", 7, FOOTER_COLOR)
        self._draw_text(self._ops, right_x, FOOTER_BASELINE, right_text, "regular", 7, FOOTER_COLOR)
        self._ops.append("Q")
        self._pages.append(self._ops)

    def _new_page(self) -> None:
        if self._pages or self._ops:
            self._finish_page()
        self._ops = []
        self._y = CONTENT_TOP

    def page_break(self) -> None:
        self._new_page()

    def spacer(self, height: float) -> None:
        self._y -= height

    # -- flowables -------------------------------------------------------
    def paragraph(self, text: str, style: TextStyle) -> None:
        lines = _wrap(text, style.font, style.size, CONTENT_WIDTH)
        at_top = self._y >= CONTENT_TOP - 0.01
        before = 0.0 if at_top else style.space_before
        needed = before + len(lines) * style.leading
        if style.keep_with_next:
            needed += 14.0
        if not at_top and self._y - needed < CONTENT_BOTTOM:
            self._new_page()
            before = 0.0
        self._y -= before
        for line in lines:
            if self._y - style.leading < CONTENT_BOTTOM:
                self._new_page()
            baseline = _baseline(self._y, style)
            self._draw_text(self._ops, MARGIN_LEFT, baseline, line, style.font, style.size, style.color)
            self._y -= style.leading
        self._y -= style.space_after

    def _table_row(
        self,
        cells: list[list[str]],
        widths: list[float],
        style: TextStyle,
        height: float,
        fill: tuple[float, float, float] | None,
    ) -> None:
        x = MARGIN_LEFT
        bottom = self._y - height
        row_ops: list[str] = ["q"]
        if fill is not None:
            row_ops.append(f"{_color(fill)} {MARGIN_LEFT:.2f} {bottom:.2f} {sum(widths):.2f} {height:.2f} re f")
        for cell_lines, width in zip(cells, widths, strict=True):
            row_ops.append(f"{_color(_rgb(_GRID_COLOR), stroke=True)} {_GRID_WIDTH} w {x:.2f} {bottom:.2f} {width:.2f} {height:.2f} re S")
            line_top = self._y - _TABLE_PAD_Y
            for line in cell_lines:
                baseline = _baseline(line_top, style)
                self._draw_text(row_ops, x + _TABLE_PAD_X, baseline, line, style.font, style.size, style.color)
                line_top -= style.leading
            x += width
        row_ops.append("Q")
        self._ops.extend(row_ops)
        self._y -= height

    def table(self, rows: list[list[str]], column_widths_mm: list[float], *, header: bool = True) -> None:
        if not rows:
            return
        columns = max(len(row) for row in rows)
        if columns == 0:
            return
        raw_widths = [width * MM for width in column_widths_mm]
        if len(raw_widths) < columns:
            raw_widths.extend([CONTENT_WIDTH / columns] * (columns - len(raw_widths)))
        total = sum(raw_widths[:columns])
        scale = min(1.0, CONTENT_WIDTH / total)
        widths = [width * scale for width in raw_widths[:columns]]
        available = [width - 2 * _TABLE_PAD_X - 0.5 for width in widths]

        head_style = TABLE_HEAD
        cell_style = TABLE_CELL
        wrapped: list[list[list[str]]] = []
        heights: list[float] = []
        for row_index, row in enumerate(rows):
            style = head_style if header and row_index == 0 else cell_style
            cells = [
                _wrap(str(row[col]) if col < len(row) else "", style.font, style.size, available[col])
                for col in range(columns)
            ]
            wrapped.append(cells)
            line_count = max(len(cell) for cell in cells)
            heights.append(line_count * style.leading + 2 * _TABLE_PAD_Y)

        max_row_height = CONTENT_TOP - CONTENT_BOTTOM
        start = 0
        if header:
            # Keep the header together with the first data row (if any).
            first_block = heights[0] + (heights[1] if len(heights) > 1 else 0.0)
            if self._y - first_block < CONTENT_BOTTOM:
                self._new_page()
            self._table_row(wrapped[0], widths, head_style, heights[0], TABLE_HEADER_FILL)
            start = 1

        def draw_header() -> None:
            self._table_row(wrapped[0], widths, head_style, heights[0], TABLE_HEADER_FILL)

        for row_index in range(start, len(wrapped)):
            height = heights[row_index]
            if self._y - height < CONTENT_BOTTOM:
                self._new_page()
                if header:
                    draw_header()
            if height > max_row_height:
                # A single oversized row is clipped to the page instead of
                # producing an invalid layout; callers truncate long fields.
                limit = int((max_row_height - 2 * _TABLE_PAD_Y) // cell_style.leading)
                wrapped[row_index] = [cell[: max(1, limit)] for cell in wrapped[row_index]]
                height = max_row_height
            fill = _rgb(_BODY_SHADE) if row_index % 2 == 0 else None
            self._table_row(wrapped[row_index], widths, cell_style, height, fill)

    # -- serialisation ---------------------------------------------------
    def build(self) -> bytes:
        self._finish_page()
        pages = self._pages
        page_count = len(pages)
        highest_id = 5 + 2 * page_count
        objects: list[bytes] = [b""] * (highest_id + 1)

        objects[1] = b"<< /Type /Catalog /Pages 2 0 R >>"
        kids = " ".join(f"{6 + 2 * index} 0 R" for index in range(page_count))
        objects[2] = f"<< /Type /Pages /Kids [{kids}] /Count {page_count} >>".encode("ascii")
        objects[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
        objects[4] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
        info = (
            f"<< /Title ({_escape(self.title)}) /Author ({_escape(self.author)}) "
            f"/Subject ({_escape(self.subject)}) /Creator (PhishLab) "
            f"/Producer (PhishLab PDF renderer) /CreationDate ({_pdf_date(self.created_at)}) >>"
        )
        objects[5] = info.encode("ascii")

        for index, ops in enumerate(pages):
            page_id = 6 + 2 * index
            content_id = page_id + 1
            objects[page_id] = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH:.2f} {PAGE_HEIGHT:.2f}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_id} 0 R >>"
            ).encode("ascii")
            stream = zlib.compress("\n".join(ops).encode("ascii"))
            objects[content_id] = (
                f"<< /Length {len(stream)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                + stream
                + b"\nendstream"
            )

        output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0] * (highest_id + 1)
        for object_id in range(1, highest_id + 1):
            offsets[object_id] = len(output)
            output += f"{object_id} 0 obj\n".encode("ascii")
            output += objects[object_id]
            output += b"\nendobj\n"

        xref_offset = len(output)
        output += f"xref\n0 {highest_id + 1}\n".encode("ascii")
        output += b"0000000000 65535 f \n"
        for object_id in range(1, highest_id + 1):
            output += f"{offsets[object_id]:010d} 00000 n \n".encode("ascii")
        output += f"trailer\n<< /Size {highest_id + 1} /Root 1 0 R /Info 5 0 R >>\n".encode("ascii")
        output += f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii")
        return bytes(output)
