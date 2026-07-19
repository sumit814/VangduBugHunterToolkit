"""
Excel exporter.

Produces one workbook with separate sheets for SOC and VAPT, sorted by
score (best first), color-coded so the strongest leads jump out. Clickable
URLs and emails so you can apply straight from the sheet.
"""

from __future__ import annotations

from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter

import config
from core.models import JobPosting, SOC, VAPT, OTHER

HEADERS = ["Score", "Title", "Company", "Type", "Location", "Category",
           "Emails", "Posted", "Source", "URL"]

_HEADER_FILL = PatternFill("solid", fgColor="1F2A44")
_HEADER_FONT = Font(bold=True, color="FFFFFF")


def _fill_for(score: int) -> PatternFill:
    if score >= 75:
        return PatternFill("solid", fgColor="C6EFCE")   # green
    if score >= 55:
        return PatternFill("solid", fgColor="FFEB9C")   # yellow
    if score >= 35:
        return PatternFill("solid", fgColor="FCE4D6")   # orange
    return PatternFill("solid", fgColor="F2F2F2")       # grey


def _write_sheet(ws, jobs: list[JobPosting]) -> None:
    ws.append(HEADERS)
    for col in range(1, len(HEADERS) + 1):
        c = ws.cell(row=1, column=col)
        c.fill = _HEADER_FILL
        c.font = _HEADER_FONT
        c.alignment = Alignment(vertical="center")
    ws.freeze_panes = "A2"

    for j in sorted(jobs, key=lambda x: x.score, reverse=True):
        row = [
            j.score, j.title, j.company, j.company_type or "", j.location,
            j.category, ", ".join(j.emails), j.posted_at, j.source, j.url,
        ]
        ws.append(row)
        r = ws.max_row
        fill = _fill_for(j.score)
        ws.cell(row=r, column=1).fill = fill
        ws.cell(row=r, column=1).font = Font(bold=True)
        # Hyperlink the URL cell
        url_cell = ws.cell(row=r, column=len(HEADERS))
        if j.url:
            url_cell.hyperlink = j.url
            url_cell.font = Font(color="0563C1", underline="single")

    widths = [7, 42, 24, 9, 20, 9, 30, 20, 11, 50]
    for i, wdt in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(i)].width = wdt


def export(jobs: list[JobPosting], path: str) -> str:
    Path(config.OUTPUT_DIR).mkdir(parents=True, exist_ok=True)
    wb = Workbook()
    wb.remove(wb.active)

    buckets = {
        SOC: [j for j in jobs if j.category == SOC],
        VAPT: [j for j in jobs if j.category == VAPT],
        OTHER: [j for j in jobs if j.category == OTHER],
    }
    sheet_names = {SOC: "SOC (Blue Team)", VAPT: "VAPT (Red Team)",
                   OTHER: "Other"}
    for cat in (SOC, VAPT, OTHER):
        if not buckets[cat] and cat == OTHER:
            continue
        ws = wb.create_sheet(sheet_names[cat])
        _write_sheet(ws, buckets[cat])

    if not wb.sheetnames:                       # nothing at all
        wb.create_sheet("SOC (Blue Team)").append(HEADERS)

    wb.save(path)
    return path
