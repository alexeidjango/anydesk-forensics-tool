"""A minimal .xlsx writer. An .xlsx file is a zip archive with a few XML files inside."""
import zipfile
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
RELS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PACKAGE_RELS = "http://schemas.openxmlformats.org/package/2006/relationships"
TYPES = "application/vnd.openxmlformats-officedocument.spreadsheetml."
HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'

# two cell styles: 0 = normal, 1 = bold
STYLES = (f'{HEAD}<styleSheet xmlns="{MAIN}">'
          '<fonts count="2"><font><sz val="10"/><name val="Arial"/></font>'
          '<font><b/><sz val="10"/><name val="Arial"/></font></fonts>'
          '<fills count="2"><fill><patternFill patternType="none"/></fill>'
          '<fill><patternFill patternType="gray125"/></fill></fills>'
          '<borders count="1"><border/></borders>'
          '<cellStyleXfs count="1"><xf fontId="0"/></cellStyleXfs>'
          '<cellXfs count="2"><xf fontId="0" xfId="0"/><xf fontId="1" xfId="0" applyFont="1"/></cellXfs>'
          '</styleSheet>')


@dataclass
class Sheet:
    name: str
    rows: list[list]
    widths: list[int]
    bold_rows: tuple[int, ...] = ()  # row numbers, counted from 1


def _cell(value, bold: bool) -> str:
    style = ' s="1"' if bold else ""
    if value is None or value == "":
        return f"<c{style}/>"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return f"<c{style}><v>{value}</v></c>"
    text = "".join(c for c in str(value) if c >= " " or c in "\t\n")  # XML forbids control characters
    return f'<c{style} t="inlineStr"><is><t xml:space="preserve">{escape(text)}</t></is></c>'


def _sheet_xml(sheet: Sheet) -> str:
    columns = "".join(f'<col min="{n}" max="{n}" width="{w}" customWidth="1"/>' for n, w in enumerate(sheet.widths, 1))
    rows = "".join(f'<row r="{n}">{"".join(_cell(v, n in sheet.bold_rows) for v in row)}</row>'
                   for n, row in enumerate(sheet.rows, 1))
    return f'{HEAD}<worksheet xmlns="{MAIN}"><cols>{columns}</cols><sheetData>{rows}</sheetData></worksheet>'


def write_xlsx(path: Path, sheets: list[Sheet]) -> None:
    numbers = range(1, len(sheets) + 1)
    overrides = "".join(f'<Override PartName="/xl/worksheets/sheet{n}.xml" ContentType="{TYPES}worksheet+xml"/>'
                        for n in numbers)
    names = "".join(f'<sheet name={quoteattr(s.name)} sheetId="{n}" r:id="rId{n}"/>' for n, s in enumerate(sheets, 1))
    links = "".join(f'<Relationship Id="rId{n}" Type="{RELS}/worksheet" Target="worksheets/sheet{n}.xml"/>'
                    for n in numbers)
    styles_id = len(sheets) + 1
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   f'{HEAD}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/>'
                   f'<Override PartName="/xl/workbook.xml" ContentType="{TYPES}sheet.main+xml"/>'
                   f'<Override PartName="/xl/styles.xml" ContentType="{TYPES}styles+xml"/>{overrides}</Types>')
        z.writestr("_rels/.rels",
                   f'{HEAD}<Relationships xmlns="{PACKAGE_RELS}"><Relationship Id="rId1" '
                   f'Type="{RELS}/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr("xl/workbook.xml",
                   f'{HEAD}<workbook xmlns="{MAIN}" xmlns:r="{RELS}"><sheets>{names}</sheets></workbook>')
        z.writestr("xl/_rels/workbook.xml.rels",
                   f'{HEAD}<Relationships xmlns="{PACKAGE_RELS}">{links}<Relationship Id="rId{styles_id}" '
                   f'Type="{RELS}/styles" Target="styles.xml"/></Relationships>')
        z.writestr("xl/styles.xml", STYLES)
        for n, sheet in enumerate(sheets, 1):
            z.writestr(f"xl/worksheets/sheet{n}.xml", _sheet_xml(sheet))
