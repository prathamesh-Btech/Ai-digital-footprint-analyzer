"""Branded Multi-Section SOC Executive Security Audit PDF Generator."""

from datetime import datetime
from pathlib import Path
from textwrap import wrap

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas


REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports"

# Slate & Cyan SOC Palette
DARK_BG = colors.HexColor("#0B1120")
SLATE_CARD = colors.HexColor("#F1F5F9")
SLATE_BORDER = colors.HexColor("#CBD5E1")
CYAN_ACCENT = colors.HexColor("#06B6D4")
TEXT_DARK = colors.HexColor("#0F172A")
TEXT_MUTED = colors.HexColor("#475569")
GREEN = colors.HexColor("#10B981")
AMBER = colors.HexColor("#F59E0B")
RED = colors.HexColor("#EF4444")


def _score_color(score: int):
    if score >= 75:
        return GREEN
    if score >= 50:
        return AMBER
    return RED


def _draw_footer(pdf, width, page_num):
    pdf.setStrokeColor(SLATE_BORDER)
    pdf.setLineWidth(0.5)
    pdf.line(40, 42, width - 40, 42)
    pdf.setFont("Helvetica", 8)
    pdf.setFillColor(TEXT_MUTED)
    pdf.drawString(40, 28, "AI Digital Footprint Analyzer v2  •  Confidential Security Audit")
    pdf.drawRightString(width - 40, 28, f"Page {page_num}")


def generate_executive_pdf(user_name: str, posture: dict) -> str:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = REPORTS_DIR / "security_report.pdf"

    pdf = canvas.Canvas(str(out_path), pagesize=A4)
    width, height = A4
    page_num = 1

    # Top Cover Header Banner
    banner_h = 104
    pdf.setFillColor(DARK_BG)
    pdf.rect(0, height - banner_h, width, banner_h, fill=1, stroke=0)
    pdf.setFillColor(CYAN_ACCENT)
    pdf.rect(0, height - banner_h, width, 4, fill=1, stroke=0)

    pdf.setFillColor(CYAN_ACCENT)
    pdf.setFont("Helvetica-Bold", 9)
    pdf.drawString(40, height - 30, "EXECUTIVE CYBERSECURITY AUDIT REPORT")
    pdf.setFillColor(colors.white)
    pdf.setFont("Helvetica-Bold", 20)
    pdf.drawString(40, height - 56, "AI Digital Footprint Analyzer")
    pdf.setFillColor(colors.HexColor("#CBD5E1"))
    pdf.setFont("Helvetica", 10)
    pdf.drawString(
        40,
        height - 78,
        f"Prepared for: {user_name}   |   Generated: {datetime.now().strftime('%B %d, %Y at %H:%M')}",
    )

    y = height - banner_h - 32

    # Score Summary Card
    score = int(posture.get("posture_score", 0))
    grade = posture.get("grade", "N/A")
    status_label = posture.get("status_label", "Unknown")
    stats = posture.get("stats", {})

    pdf.setFillColor(SLATE_CARD)
    pdf.setStrokeColor(SLATE_BORDER)
    pdf.roundRect(40, y - 66, width - 80, 74, 8, fill=1, stroke=1)

    pdf.setFillColor(TEXT_MUTED)
    pdf.setFont("Helvetica-Bold", 9)
    pdf.drawString(58, y - 14, "UNIFIED SECURITY POSTURE SCORE")
    pdf.setFillColor(_score_color(score))
    pdf.setFont("Helvetica-Bold", 28)
    pdf.drawString(58, y - 46, f"{score}/100")
    pdf.setFillColor(TEXT_DARK)
    pdf.setFont("Helvetica-Bold", 13)
    pdf.drawString(168, y - 42, f"Grade {grade}  •  {status_label}")

    # Progress bar inside summary card
    bar_x, bar_y, bar_w, bar_h = 58, y - 58, width - 116, 7
    pdf.setFillColor(colors.HexColor("#CBD5E1"))
    pdf.roundRect(bar_x, bar_y, bar_w, bar_h, 3, fill=1, stroke=0)
    pdf.setFillColor(_score_color(score))
    pdf.roundRect(bar_x, bar_y, max(4, bar_w * (score / 100.0)), bar_h, 3, fill=1, stroke=0)

    # KPI Row
    y -= 92
    kpis = [
        ("Assessments", str(stats.get("total_assessments", 0))),
        ("Total Scans", str(stats.get("total_scans", 0))),
        ("Flagged URLs", str(stats.get("flagged_urls", 0))),
        ("Avg Risk Score", f"{stats.get('average_risk', 0)}/100"),
    ]
    kpi_w = (width - 80 - 30) / 4.0
    for i, (label, val) in enumerate(kpis):
        x = 40 + i * (kpi_w + 10)
        pdf.setFillColor(colors.white)
        pdf.setStrokeColor(SLATE_BORDER)
        pdf.roundRect(x, y - 46, kpi_w, 46, 6, fill=1, stroke=1)
        pdf.setFillColor(TEXT_MUTED)
        pdf.setFont("Helvetica", 8)
        pdf.drawString(x + 10, y - 16, label.upper())
        pdf.setFillColor(TEXT_DARK)
        pdf.setFont("Helvetica-Bold", 14)
        pdf.drawString(x + 10, y - 36, val)

    # Category Breakdown Bar Chart
    y -= 72
    pdf.setFillColor(TEXT_DARK)
    pdf.setFont("Helvetica-Bold", 12)
    pdf.drawString(40, y, "Category Security Breakdown")
    pdf.setStrokeColor(CYAN_ACCENT)
    pdf.setLineWidth(1.5)
    pdf.line(40, y - 5, 200, y - 5)
    pdf.setLineWidth(0.5)
    y -= 24

    labels = posture.get("categories", {}).get("labels", [])
    scores = posture.get("categories", {}).get("scores", [])
    for label, cat_score in zip(labels, scores):
        pdf.setFillColor(TEXT_DARK)
        pdf.setFont("Helvetica", 10)
        pdf.drawString(40, y, label)
        bx, bw = 180, width - 270
        pdf.setFillColor(colors.HexColor("#E2E8F0"))
        pdf.roundRect(bx, y + 1, bw, 10, 4, fill=1, stroke=0)
        pdf.setFillColor(_score_color(int(cat_score)))
        pdf.roundRect(bx, y + 1, max(4, bw * (int(cat_score) / 100.0)), 10, 4, fill=1, stroke=0)
        pdf.setFillColor(TEXT_DARK)
        pdf.setFont("Helvetica-Bold", 9)
        pdf.drawRightString(width - 40, y + 2, f"{int(cat_score)}/100")
        y -= 20

    # Prioritized Action Plan
    y -= 14
    pdf.setFillColor(TEXT_DARK)
    pdf.setFont("Helvetica-Bold", 12)
    pdf.drawString(40, y, "Prioritized Remediation Plan")
    pdf.setStrokeColor(CYAN_ACCENT)
    pdf.setLineWidth(1.5)
    pdf.line(40, y - 5, 200, y - 5)
    pdf.setLineWidth(0.5)
    y -= 22

    actions = posture.get("actions", [])
    if not actions:
        pdf.setFont("Helvetica", 10)
        pdf.setFillColor(TEXT_MUTED)
        pdf.drawString(40, y, "No urgent remediation items detected. Maintain regular security audits.")
        y -= 18
    else:
        for action in actions:
            if y < 90:
                _draw_footer(pdf, width, page_num)
                pdf.showPage()
                page_num += 1
                y = height - 60
            prio = action.get("priority", "Medium")
            p_color = RED if prio == "High" else (AMBER if prio == "Medium" else CYAN_ACCENT)
            pdf.setFillColor(p_color)
            pdf.roundRect(40, y - 2, 46, 13, 3, fill=1, stroke=0)
            pdf.setFillColor(colors.white)
            pdf.setFont("Helvetica-Bold", 7.5)
            pdf.drawCentredString(63, y + 1.5, prio.upper())

            pdf.setFillColor(TEXT_DARK)
            pdf.setFont("Helvetica-Bold", 10)
            pdf.drawString(94, y + 1, f"{action['title']}  (+{action['points']} pts)")
            y -= 14
            pdf.setFillColor(TEXT_MUTED)
            pdf.setFont("Helvetica", 9)
            for line in wrap(action["detail"], width=86):
                pdf.drawString(94, y, line)
                y -= 12
            y -= 6

    # Recent URL Checks Table
    recent_urls = posture.get("recent_url_checks", [])
    if recent_urls:
        y -= 10
        if y < 130:
            _draw_footer(pdf, width, page_num)
            pdf.showPage()
            page_num += 1
            y = height - 60

        pdf.setFillColor(TEXT_DARK)
        pdf.setFont("Helvetica-Bold", 12)
        pdf.drawString(40, y, "Recent URL Security Scans")
        pdf.setStrokeColor(CYAN_ACCENT)
        pdf.setLineWidth(1.5)
        pdf.line(40, y - 5, 200, y - 5)
        pdf.setLineWidth(0.5)
        y -= 24

        # Table header
        pdf.setFillColor(DARK_BG)
        pdf.rect(40, y - 4, width - 80, 18, fill=1, stroke=0)
        pdf.setFillColor(colors.white)
        pdf.setFont("Helvetica-Bold", 8.5)
        pdf.drawString(48, y + 1, "URL")
        pdf.drawString(355, y + 1, "STATUS")
        pdf.drawString(430, y + 1, "DATE")
        y -= 18

        for idx, chk in enumerate(recent_urls[:8]):
            if y < 65:
                _draw_footer(pdf, width, page_num)
                pdf.showPage()
                page_num += 1
                y = height - 60
            if idx % 2 == 0:
                pdf.setFillColor(SLATE_CARD)
                pdf.rect(40, y - 4, width - 80, 16, fill=1, stroke=0)
            url_str = str(chk.get("normalized_url", ""))[:54]
            if chk.get("error_message"):
                st, st_col = "ERROR", AMBER
            elif chk.get("is_threat"):
                st, st_col = "FLAGGED", RED
            else:
                st, st_col = "SAFE", GREEN
            dt_str = str(chk.get("checked_at", ""))[:16]

            pdf.setFillColor(TEXT_DARK)
            pdf.setFont("Helvetica", 8.5)
            pdf.drawString(48, y + 1, url_str)
            pdf.setFillColor(st_col)
            pdf.setFont("Helvetica-Bold", 8)
            pdf.drawString(355, y + 1, st)
            pdf.setFillColor(TEXT_MUTED)
            pdf.setFont("Helvetica", 8)
            pdf.drawString(430, y + 1, dt_str)
            y -= 16

    _draw_footer(pdf, width, page_num)
    pdf.save()
    return str(out_path)
