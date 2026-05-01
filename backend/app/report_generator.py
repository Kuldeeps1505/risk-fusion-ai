"""
Incident PDF Report Generator
==============================
Generates professional PDF incident reports combining:
  - Incident summary (severity, fidelity, timeline)
  - Fidelity breakdown table
  - Attack chain / kill-chain path
  - IOCs (IPs, accounts, files)
  - MITRE ATT&CK techniques
  - Playbook phases (if available)
  - Analyst notes
  - Regulatory requirements (if applicable)

Uses ReportLab (pure Python, no system dependencies).
"""

from __future__ import annotations

import io
import logging
from datetime import datetime, timezone
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm, mm
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        HRFlowable, KeepTogether,
    )
    from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False
    logger.warning("reportlab not installed — PDF generation disabled. pip install reportlab")

# ── Color palette ─────────────────────────────────────────────────────────────

if REPORTLAB_AVAILABLE:
    C_BG        = colors.HexColor("#0d1117")
    C_CARD      = colors.HexColor("#161b22")
    C_PRIMARY   = colors.HexColor("#00bcd4")
    C_TEXT      = colors.HexColor("#c8d0d8")
    C_MUTED     = colors.HexColor("#6b7280")
    C_CRITICAL  = colors.HexColor("#ef4444")
    C_HIGH      = colors.HexColor("#f97316")
    C_MEDIUM    = colors.HexColor("#eab308")
    C_LOW       = colors.HexColor("#22c55e")
    C_WHITE     = colors.white
    C_BORDER    = colors.HexColor("#21262d")

    SEVERITY_COLORS = {
        "CRITICAL": C_CRITICAL, "HIGH": C_HIGH,
        "MEDIUM": C_MEDIUM, "LOW": C_LOW,
    }


def _sev_color(sev: str):
    if not REPORTLAB_AVAILABLE:
        return None
    return SEVERITY_COLORS.get(str(sev).upper(), C_MUTED)


class IncidentReportGenerator:
    """Generates PDF incident reports using ReportLab."""

    def generate(
        self,
        event: Dict,
        correlation: Optional[Dict] = None,
        playbook: Optional[Dict] = None,
        notes: Optional[List[Dict]] = None,
        jurisdiction: Optional[Dict] = None,
        explanation: Optional[Dict] = None,
    ) -> bytes:
        """
        Generate a PDF report and return as bytes.

        Args:
            event:       The primary ES event document
            correlation: Correlated incident data (optional)
            playbook:    Generated playbook (optional)
            notes:       Analyst notes list (optional)
            jurisdiction:Regulatory framework data (optional)
            explanation: SHAP explanation data (optional)
        """
        if not REPORTLAB_AVAILABLE:
            raise RuntimeError("reportlab not installed. Run: pip install reportlab")

        buf = io.BytesIO()
        doc = SimpleDocTemplate(
            buf,
            pagesize=A4,
            leftMargin=2*cm, rightMargin=2*cm,
            topMargin=2*cm, bottomMargin=2*cm,
            title=f"Incident Report — {event.get('event_id', '')[:16]}",
        )

        styles = getSampleStyleSheet()
        story  = []

        # ── Styles ────────────────────────────────────────────────────────────
        h1 = ParagraphStyle("H1", parent=styles["Heading1"],
                            fontSize=18, textColor=C_PRIMARY, spaceAfter=6)
        h2 = ParagraphStyle("H2", parent=styles["Heading2"],
                            fontSize=12, textColor=C_TEXT, spaceAfter=4, spaceBefore=12)
        body = ParagraphStyle("Body", parent=styles["Normal"],
                              fontSize=9, textColor=C_TEXT, leading=14)
        mono = ParagraphStyle("Mono", parent=styles["Normal"],
                              fontSize=8, textColor=C_TEXT, fontName="Courier", leading=12)
        muted = ParagraphStyle("Muted", parent=styles["Normal"],
                               fontSize=8, textColor=C_MUTED, leading=12)
        label = ParagraphStyle("Label", parent=styles["Normal"],
                               fontSize=7, textColor=C_MUTED, leading=10,
                               fontName="Helvetica-Bold")

        def hr():
            return HRFlowable(width="100%", thickness=0.5, color=C_BORDER, spaceAfter=8, spaceBefore=4)

        def section(title: str):
            story.append(Spacer(1, 8))
            story.append(Paragraph(title, h2))
            story.append(hr())

        def kv_table(rows: List[tuple], col_widths=None):
            """Render key-value pairs as a compact table."""
            data = [[Paragraph(str(k), label), Paragraph(str(v), mono)] for k, v in rows]
            t = Table(data, colWidths=col_widths or [4*cm, 12*cm])
            t.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), C_CARD),
                ("TEXTCOLOR",  (0, 0), (-1, -1), C_TEXT),
                ("FONTSIZE",   (0, 0), (-1, -1), 8),
                ("ROWBACKGROUNDS", (0, 0), (-1, -1), [C_BG, C_CARD]),
                ("GRID",       (0, 0), (-1, -1), 0.3, C_BORDER),
                ("LEFTPADDING",(0, 0), (-1, -1), 6),
                ("RIGHTPADDING",(0,0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING",(0,0),(-1,-1), 3),
            ]))
            return t

        # ── Cover ─────────────────────────────────────────────────────────────
        sev     = str(event.get("verdict") or event.get("severity") or "UNKNOWN")
        sev_col = _sev_color(sev)
        event_id= str(event.get("event_id", ""))

        story.append(Paragraph("INCIDENT RESPONSE REPORT", h1))
        story.append(Paragraph(
            f'<font color="#{sev_col.hexval()[1:] if sev_col else "888888"}">'
            f'■ {sev}</font>  ·  {event_id[:32]}',
            ParagraphStyle("Cover", parent=styles["Normal"], fontSize=11, textColor=C_TEXT)
        ))
        story.append(Spacer(1, 4))
        story.append(Paragraph(
            f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}  ·  "
            f"RiskFusion AI v2.4",
            muted
        ))
        story.append(hr())

        # ── Incident Summary ──────────────────────────────────────────────────
        section("1. Incident Summary")
        action   = str(event.get("action", "—")).replace("_", " ").upper()
        user     = str(event.get("user", "—"))
        src_ip   = str(event.get("source_ip", "—"))
        hostname = str(event.get("hostname", "—"))
        ts       = event.get("timestamp", "")
        fidelity = event.get("fidelity_score", 0)
        mitre    = str(event.get("mitre_technique", "—"))
        tactic   = str(event.get("mitre_tactic", "—"))

        story.append(kv_table([
            ("Event ID",        event_id),
            ("Action",          action),
            ("Severity",        sev),
            ("Fidelity Score",  f"{fidelity}/100"),
            ("User",            user),
            ("Source IP",       src_ip),
            ("Hostname",        hostname),
            ("Timestamp",       str(ts)),
            ("MITRE Technique", f"{mitre} — {tactic}"),
            ("Source Type",     str(event.get("source_type", "—"))),
            ("Outcome",         str(event.get("outcome", "—"))),
        ]))

        # ── Fidelity Breakdown ────────────────────────────────────────────────
        if explanation:
            section("2. Fidelity Score Breakdown")
            story.append(Paragraph(
                str(explanation.get("explanation", "")), body
            ))
            story.append(Spacer(1, 6))

            reasons = explanation.get("top_reasons", [])
            if reasons:
                data = [["Factor", "Contribution", "Direction"]]
                for r in reasons:
                    data.append([
                        str(r.get("label", "")),
                        f"{r.get('contribution', 0):+.1f} pts",
                        str(r.get("direction", "")).replace("_", " "),
                    ])
                t = Table(data, colWidths=[9*cm, 4*cm, 4*cm])
                t.setStyle(TableStyle([
                    ("BACKGROUND",  (0, 0), (-1, 0), C_PRIMARY),
                    ("TEXTCOLOR",   (0, 0), (-1, 0), C_BG),
                    ("FONTNAME",    (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE",    (0, 0), (-1, -1), 8),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_BG, C_CARD]),
                    ("GRID",        (0, 0), (-1, -1), 0.3, C_BORDER),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING",  (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING",(0,0),(-1,-1), 3),
                ]))
                story.append(t)

            cf = explanation.get("counterfactual", {})
            if cf.get("description"):
                story.append(Spacer(1, 6))
                story.append(Paragraph(
                    f"<b>Counterfactual:</b> {cf['description']}", body
                ))

        # ── IOCs ──────────────────────────────────────────────────────────────
        section("3. Indicators of Compromise (IOCs)")
        ioc_rows = [["Type", "Value", "Description"]]
        if event.get("source_ip"):
            ioc_rows.append(["IP", str(event["source_ip"]),
                              f"Threat score: {event.get('threat_score', 0)}, "
                              f"Country: {event.get('threat_country', '—')}, "
                              f"ISP: {event.get('threat_isp', '—')}"])
        if event.get("user") and event.get("user") != "unknown":
            ioc_rows.append(["Account", str(event["user"]), "Affected user account"])
        if event.get("hostname"):
            ioc_rows.append(["Host", str(event["hostname"]), "Affected hostname"])
        if event.get("mitre_technique") and event.get("mitre_technique") != "T0000":
            ioc_rows.append(["MITRE", f"{mitre} — {tactic}", "Attack technique"])
        if event.get("resource_accessed"):
            ioc_rows.append(["Resource", str(event["resource_accessed"]), "Accessed resource"])

        if len(ioc_rows) > 1:
            t = Table(ioc_rows, colWidths=[3*cm, 7*cm, 7*cm])
            t.setStyle(TableStyle([
                ("BACKGROUND",  (0, 0), (-1, 0), C_CRITICAL),
                ("TEXTCOLOR",   (0, 0), (-1, 0), C_WHITE),
                ("FONTNAME",    (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE",    (0, 0), (-1, -1), 8),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_BG, C_CARD]),
                ("GRID",        (0, 0), (-1, -1), 0.3, C_BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING",  (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING",(0,0),(-1,-1), 3),
            ]))
            story.append(t)

        # ── Correlation / Attack Chain ────────────────────────────────────────
        if correlation:
            section("4. Correlated Incident")
            story.append(kv_table([
                ("Incident ID",    str(correlation.get("incident_id", "—"))[:32]),
                ("Kill-chain",     " → ".join(correlation.get("kill_chain_path", []))),
                ("Affected users", ", ".join(correlation.get("affected_users", []))),
                ("Source IPs",     ", ".join(correlation.get("source_ips", []))),
                ("Event count",    str(correlation.get("event_count", 0))),
                ("Duration",       f"{correlation.get('duration_minutes', 0):.0f} minutes"),
                ("Avg fidelity",   f"{correlation.get('fidelity_score', 0):.1f}/100"),
            ]))

        # ── Playbook ──────────────────────────────────────────────────────────
        if playbook and playbook.get("phases"):
            section("5. Incident Response Playbook (NIST SP 800-61r2)")
            if playbook.get("summary"):
                story.append(Paragraph(str(playbook["summary"]), body))
                story.append(Spacer(1, 6))

            for phase in playbook["phases"]:
                phase_title = str(phase.get("phase", f"Phase {phase.get('phaseNumber', '')}"))
                story.append(Paragraph(f"<b>{phase_title}</b>", body))
                for i, action_text in enumerate(phase.get("actions", []), 1):
                    story.append(Paragraph(f"  {i}. {action_text}", mono))
                story.append(Spacer(1, 4))

        # ── Regulatory Requirements ───────────────────────────────────────────
        if jurisdiction:
            regs = jurisdiction.get("regulations", {})
            non_nist = {k: v for k, v in regs.items() if k != "NIST_800_61"}
            if non_nist:
                section("6. Regulatory Compliance Requirements")
                for reg_id, reg in non_nist.items():
                    story.append(Paragraph(f"<b>{reg['name']}</b> — {reg['scope']}", body))
                    for req in reg.get("requirements", []):
                        story.append(Paragraph(f"  • {req}", mono))
                    story.append(Spacer(1, 4))

        # ── Analyst Notes ─────────────────────────────────────────────────────
        if notes:
            section("7. Analyst Notes")
            for note in notes:
                author = str(note.get("author", "Unknown"))
                ts_note = str(note.get("timestamp", ""))
                content = str(note.get("content", ""))
                story.append(Paragraph(f"<b>{author}</b> · {ts_note}", muted))
                story.append(Paragraph(content, body))
                story.append(Spacer(1, 4))

        # ── Raw Log ───────────────────────────────────────────────────────────
        if event.get("raw_log"):
            section("8. Raw Log")
            raw = str(event["raw_log"])[:500]
            story.append(Paragraph(raw, mono))

        # ── Footer ────────────────────────────────────────────────────────────
        story.append(Spacer(1, 16))
        story.append(hr())
        story.append(Paragraph(
            f"Generated by RiskFusion AI · {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} · CONFIDENTIAL",
            ParagraphStyle("Footer", parent=styles["Normal"], fontSize=7,
                           textColor=C_MUTED, alignment=TA_CENTER)
        ))

        doc.build(story)
        return buf.getvalue()
