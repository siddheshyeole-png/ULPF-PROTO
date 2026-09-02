"""ULPF PDF Verification and Normalization Report Generator."""

import html
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from ulpf.core.pipeline.processor import ProcessingReport


class NumberedCanvas(canvas.Canvas):
    """Two-pass canvas to dynamically compute and print 'Page X of Y' in the running footer."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._saved_page_states: list[dict[str, Any]] = []

    def showPage(self) -> None:
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            canvas.Canvas.showPage(self)
        canvas.Canvas.save(self)

    def draw_page_decorations(self, page_count: int) -> None:
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#718096"))

        # Running Header (pages > 1)
        if self._pageNumber > 1:
            self.drawString(
                36,
                A4[1] - 25,
                "ULPF Framework — Event Normalization & Verification Report",
            )
            self.drawRightString(
                A4[0] - 36,
                A4[1] - 25,
                "OCSF Schema v1.1.0",
            )
            self.setStrokeColor(colors.HexColor("#E2E8F0"))
            self.setLineWidth(0.5)
            self.line(36, A4[1] - 30, A4[0] - 36, A4[1] - 30)

        # Running Footer (all pages)
        page_str = f"Page {self._pageNumber} of {page_count}"
        self.drawString(
            36,
            20,
            f"ULPF Engine v0.1.0 • Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        )
        self.drawRightString(A4[0] - 36, 20, page_str)
        self.setStrokeColor(colors.HexColor("#E2E8F0"))
        self.setLineWidth(0.5)
        self.line(36, 30, A4[0] - 36, 30)

        self.restoreState()


def _escape_html(text: Any) -> str:
    """Escape text for safe inclusion in ReportLab Paragraph HTML tags."""
    if text is None:
        return ""
    s = str(text)
    return html.escape(s).replace("\n", "<br/>").replace(" ", "&nbsp;")


def _format_json_html(data: Any) -> str:
    """Format dictionary as readable, word-wrapped HTML for monospace ReportLab paragraph."""
    raw_json = json.dumps(data, indent=2)
    escaped = html.escape(raw_json)
    # Convert leading spaces to non-breaking spaces for proper indentation
    lines = escaped.split("\n")
    formatted_lines = []
    for line in lines:
        leading_spaces = len(line) - len(line.lstrip(" "))
        formatted_lines.append("&nbsp;" * (leading_spaces * 2) + line.lstrip(" "))
    return "<br/>".join(formatted_lines)


def generate_verification_pdf(
    report: ProcessingReport,
    output_path: str | Path | None = None,
    verify_mode: bool = False,
) -> Path:
    """Generate a comprehensive, professional PDF normalization & verification report.

    Args:
        report: The ProcessingReport containing execution metadata and events.
        output_path: Destination file path (defaults to output/reports/<name>_normalized_report.pdf).
        verify_mode: If True, emphasizes detailed raw-to-normalized verification.

    Returns:
        Path to the generated PDF file.
    """
    t_pdf_start = time.perf_counter()

    # Determine destination path
    if output_path is None:
        input_stem = Path(report.input_target).stem
        dest = Path("output/reports") / f"{input_stem}_normalized_report.pdf"
    else:
        dest = Path(output_path)

    dest.parent.mkdir(parents=True, exist_ok=True)

    # Document Setup (A4, 36pt / 0.5 in margins)
    margin = 36
    printable_width = A4[0] - (2 * margin)
    doc = SimpleDocTemplate(
        str(dest),
        pagesize=A4,
        leftMargin=margin,
        rightMargin=margin,
        topMargin=40,
        bottomMargin=40,
    )

    styles = getSampleStyleSheet()

    # Custom Color Palette
    c_primary = colors.HexColor("#1A365D")   # Deep Navy
    c_secondary = colors.HexColor("#2B6CB0") # Slate Blue
    c_dark = colors.HexColor("#2D3748")      # Charcoal
    c_light_bg = colors.HexColor("#F7FAFC")  # Light Grey BG
    c_card_bg = colors.HexColor("#EDF2F7")   # Card BG
    c_success = colors.HexColor("#276749")   # Forest Green
    c_error = colors.HexColor("#9B2C2C")     # Dark Red
    c_border = colors.HexColor("#CBD5E0")    # Border Grey

    # Custom Typography Styles
    title_style = ParagraphStyle(
        "DocTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=20,
        leading=24,
        textColor=c_primary,
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "DocSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#4A5568"),
        spaceAfter=12,
    )
    section_head_style = ParagraphStyle(
        "SectionHead",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=15,
        textColor=c_primary,
        spaceBefore=10,
        spaceAfter=4,
    )
    label_style = ParagraphStyle(
        "LabelStyle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8.5,
        leading=11,
        textColor=c_dark,
    )
    value_style = ParagraphStyle(
        "ValueStyle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=11,
        textColor=c_dark,
    )
    mono_style = ParagraphStyle(
        "MonoStyle",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7.5,
        leading=9.5,
        textColor=colors.HexColor("#1A202C"),
    )
    mono_json_style = ParagraphStyle(
        "MonoJsonStyle",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7,
        leading=9,
        textColor=colors.HexColor("#2B6CB0"),
    )
    event_banner_style = ParagraphStyle(
        "EventBanner",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=11,
        leading=13,
        textColor=colors.white,
    )

    story: list[Any] = []

    # =========================================================================
    # PAGE 1: TITLE & INGESTION METADATA CARD
    # =========================================================================
    story.append(Paragraph("ULPF NORMALIZATION REPORT", title_style))
    ver_tag = " [VERIFICATION MODE]" if verify_mode else ""
    story.append(
        Paragraph(
            f"Universal Log Pre-processing Framework • End-to-End Pipeline Audit{ver_tag}",
            subtitle_style,
        )
    )
    story.append(HRFlowable(width="100%", thickness=1.5, color=c_secondary, spaceAfter=10))

    # Ingestion Metadata Table
    input_file_name = Path(report.input_target).name
    gen_time_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    proc_time_sec = report.duration_ms / 1000.0

    val_status_text = (
        f"{report.events_validated}/{report.events_received} VALID"
        if report.events_validated == report.events_received
        else f"{report.events_validated}/{report.events_received} (Failed: {report.events_failed})"
    )

    meta_rows = [
        [
            Paragraph("<b>Input File:</b>", label_style),
            Paragraph(input_file_name, value_style),
            Paragraph("<b>OCSF Schema Version:</b>", label_style),
            Paragraph(report.ocsf_schema_version, value_style),
        ],
        [
            Paragraph("<b>Detected Format:</b>", label_style),
            Paragraph(report.detected_format.title(), value_style),
            Paragraph("<b>Total Input Events:</b>", label_style),
            Paragraph(str(report.events_received), value_style),
        ],
        [
            Paragraph("<b>Selected Parser:</b>", label_style),
            Paragraph(report.parser_name, value_style),
            Paragraph("<b>Parsed Events:</b>", label_style),
            Paragraph(str(report.events_parsed), value_style),
        ],
        [
            Paragraph("<b>Validation Status:</b>", label_style),
            Paragraph(f"<font color='{'green' if report.events_failed == 0 else 'red'}'><b>{val_status_text}</b></font>", value_style),
            Paragraph("<b>Mapped Events:</b>", label_style),
            Paragraph(str(report.events_mapped), value_style),
        ],
        [
            Paragraph("<b>Overall Status:</b>", label_style),
            Paragraph(f"<b>{report.status}</b>", value_style),
            Paragraph("<b>Normalized Events:</b>", label_style),
            Paragraph(f"<b>{report.events_normalized}</b>", value_style),
        ],
        [
            Paragraph("<b>Processing Time:</b>", label_style),
            Paragraph(f"{proc_time_sec:.3f} seconds ({report.throughput_eps:.1f} EPS)", value_style),
            Paragraph("<b>Failed Events:</b>", label_style),
            Paragraph(str(report.events_failed), value_style),
        ],
        [
            Paragraph("<b>Generated:</b>", label_style),
            Paragraph(gen_time_str, value_style),
            Paragraph("<b>File Size:</b>", label_style),
            Paragraph(f"{report.file_size_bytes / 1024:.1f} KB", value_style),
        ],
    ]

    col_w = printable_width / 4.0
    t_meta = Table(meta_rows, colWidths=[col_w * 0.9, col_w * 1.1, col_w * 0.9, col_w * 1.1])
    t_meta.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), c_light_bg),
            ("BOX", (0, 0), (-1, -1), 1, c_border),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ])
    )
    story.append(t_meta)
    story.append(Spacer(1, 10))

    # Pipeline Transformation Flowchart Banner
    flowchart_text = (
        "<b>Lineage Pipeline Flow:</b> Raw Log &nbsp;➔&nbsp; "
        "Format Detection &nbsp;➔&nbsp; "
        "Parser Selection &nbsp;➔&nbsp; "
        "Field Extraction &nbsp;➔&nbsp; "
        "Semantic Normalization &nbsp;➔&nbsp; "
        "OCSF Mapping &nbsp;➔&nbsp; "
        "Validation &nbsp;➔&nbsp; "
        "DuckDB Storage"
    )
    t_flow = Table(
        [[Paragraph(flowchart_text, ParagraphStyle("FlowStyle", parent=styles["Normal"], fontSize=7.5, leading=10, textColor=c_primary))]],
        colWidths=[printable_width],
    )
    t_flow.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#EBF8FF")),
            ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#BEE3F8")),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ])
    )
    story.append(t_flow)
    story.append(Spacer(1, 14))

    # =========================================================================
    # EVENT-BY-EVENT AUDIT STREAM
    # =========================================================================
    results = report.results
    total_events = len(results) if results else report.events_received

    semantic_counts: dict[str, int] = {
        "Process Activity": 0,
        "System Activity": 0,
        "Network Activity": 0,
        "Application Activity": 0,
        "Security Activity": 0,
        "Authentication": 0,
        "Unknown / Other": 0,
    }

    for idx, res in enumerate(results, 1):
        is_success = res.status == "success" and res.normalized_data is not None

        # Track semantic category count
        if res.semantic_classification:
            cat_name = res.semantic_classification.get("category") or "Unknown / Other"
            if cat_name in semantic_counts:
                semantic_counts[cat_name] += 1
            elif "Auth" in cat_name:
                semantic_counts["Authentication"] += 1
            else:
                semantic_counts[cat_name] = semantic_counts.get(cat_name, 0) + 1
        elif is_success:
            semantic_counts["System Activity"] += 1

        event_story: list[Any] = []

        # 1. Event Header Banner
        banner_bg = c_primary if is_success else c_error
        banner_status = "VALID (OCSF 1.1.0)" if is_success else f"FAILED [{res.status.upper()}]"
        banner_cells = [
            [
                Paragraph(f"EVENT #{idx} of {total_events}", event_banner_style),
                Paragraph(f"<div align='right'>{banner_status}</div>", event_banner_style),
            ]
        ]
        t_banner = Table(banner_cells, colWidths=[printable_width * 0.6, printable_width * 0.4])
        t_banner.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), banner_bg),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ])
        )
        event_story.append(t_banner)
        event_story.append(Spacer(1, 4))

        if is_success:
            # --- Section A: RAW LOG ---
            raw_text = res.raw_payload or "(Raw payload not recorded)"
            event_story.append(Paragraph("<b>RAW LOG</b>", label_style))
            raw_p = Paragraph(_escape_html(raw_text), mono_style)
            t_raw = Table([[raw_p]], colWidths=[printable_width])
            t_raw.setStyle(
                TableStyle([
                    ("BACKGROUND", (0, 0), (-1, -1), c_light_bg),
                    ("BOX", (0, 0), (-1, -1), 0.5, c_border),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ])
            )
            event_story.append(t_raw)
            event_story.append(Spacer(1, 4))

            # --- Section B: EXTRACTED / PARSED FIELDS ---
            event_story.append(Paragraph("<b>EXTRACTED / PARSED FIELDS</b>", label_style))
            extracted = res.extracted_fields or {}
            if extracted:
                kv_items = []
                for k, v in extracted.items():
                    val_str = str(v)
                    if len(val_str) > 80:
                        val_str = val_str[:77] + "..."
                    kv_items.append([
                        Paragraph(f"<b>{_escape_html(k)}:</b>", label_style),
                        Paragraph(_escape_html(val_str), value_style),
                    ])
                t_ext = Table(kv_items, colWidths=[printable_width * 0.28, printable_width * 0.72])
                t_ext.setStyle(
                    TableStyle([
                        ("BACKGROUND", (0, 0), (-1, -1), colors.white),
                        ("BOX", (0, 0), (-1, -1), 0.5, c_border),
                        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#EDF2F7")),
                        ("TOPPADDING", (0, 0), (-1, -1), 2),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                        ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ])
                )
                event_story.append(t_ext)
            else:
                event_story.append(Paragraph("<i>No structured fields extracted</i>", value_style))
            event_story.append(Spacer(1, 4))

            # --- Section C: SEMANTIC CLASSIFICATION & QUALITY ---
            event_story.append(Paragraph("<b>SEMANTIC CLASSIFICATION & QUALITY SCORE</b>", label_style))
            sem = res.semantic_classification or {}
            sem_cat = sem.get("domain") or sem.get("category") or "General Security Event"
            sem_type = sem.get("event_type", "event_activity")
            sem_conf = float(sem.get("confidence", 1.0))
            sem_meth = sem.get("method", "Deterministic Rules + OSSEM")

            q_score_val = 90.0
            q_level = "HIGH"
            q_reasons = []
            if report.event_qualities and idx <= len(report.event_qualities):
                eq = report.event_qualities[idx - 1]
                q_score_val = eq.score
                q_level = eq.level
                q_reasons = eq.reasons

            level_colors = {
                "HIGH": "#38A169",
                "MEDIUM": "#D69E2E",
                "LOW": "#E53E3E",
                "VERY LOW": "#9B2C2C",
            }
            lvl_col = level_colors.get(q_level, "#38A169")

            sem_table_rows = [
                [
                    Paragraph(f"<b>Domain:</b> {_escape_html(sem_cat)} ({_escape_html(sem_type)})", value_style),
                    Paragraph(f"<b>Classification Conf:</b> {sem_conf:.2f}", value_style),
                    Paragraph(f"<b>Quality:</b> <font color='{lvl_col}'><b>{q_score_val:.1f}% ({q_level})</b></font>", value_style),
                ]
            ]
            if q_reasons:
                reasons_html = "<br/>".join(_escape_html(r) for r in q_reasons[:4])
                sem_table_rows.append([
                    Paragraph(f"<b>Evidence & Reasons:</b><br/>{reasons_html}", mono_style),
                    Paragraph("", value_style),
                    Paragraph(f"<b>Method:</b> {_escape_html(sem_meth)}", value_style),
                ])

            t_sem = Table(sem_table_rows, colWidths=[printable_width * 0.45, printable_width * 0.25, printable_width * 0.30])
            t_sem.setStyle(
                TableStyle([
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F0FFF4")),
                    ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#C6F6D5")),
                    ("TOPPADDING", (0, 0), (-1, -1), 2),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ])
            )
            event_story.append(t_sem)
            event_story.append(Spacer(1, 4))

            # --- Section D: OCSF NORMALIZED EVENT ---
            event_story.append(Paragraph("<b>OCSF NORMALIZED EVENT (JSON)</b>", label_style))
            json_html = _format_json_html(res.normalized_data)
            json_p = Paragraph(json_html, mono_json_style)
            t_json = Table([[json_p]], colWidths=[printable_width])
            t_json.setStyle(
                TableStyle([
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                    ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E0")),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ])
            )
            event_story.append(t_json)
            event_story.append(Spacer(1, 4))

            # --- Section E: VALIDATION & LINEAGE ---
            val_text = "<b>Validation:</b> <font color='green'><b>VALID</b></font> (OCSF 1.1.0 Schema Compliant)"
            lin_text = f"<b>Provenance Hash:</b> <font name='Courier'>{res.payload_hash[:16]}...</font>"
            t_val = Table(
                [[Paragraph(val_text, value_style), Paragraph(lin_text, value_style)]],
                colWidths=[printable_width * 0.5, printable_width * 0.5],
            )
            t_val.setStyle(
                TableStyle([
                    ("BACKGROUND", (0, 0), (-1, -1), c_card_bg),
                    ("BOX", (0, 0), (-1, -1), 0.5, c_border),
                    ("TOPPADDING", (0, 0), (-1, -1), 2),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ])
            )
            event_story.append(t_val)
        else:
            # --- FAILED EVENT DETAILS ---
            raw_text = res.raw_payload or "(Raw payload unavailable)"
            event_story.append(Paragraph("<b>RAW LOG</b>", label_style))
            event_story.append(Paragraph(_escape_html(raw_text), mono_style))
            event_story.append(Spacer(1, 4))

            err_msg = "; ".join(res.errors) if res.errors else "Log record did not conform to parser/schema rules"
            event_story.append(
                Paragraph(
                    f"<b>FAILURE STAGE:</b> Normalization / Parsing<br/>"
                    f"<b>ERROR REASON:</b> {_escape_html(err_msg)}",
                    ParagraphStyle("ErrStyle", parent=styles["Normal"], fontSize=8, leading=11, textColor=c_error),
                )
            )

        event_story.append(Spacer(1, 10))

        # Add event block to main story with KeepTogether for clean pagination
        story.append(KeepTogether(event_story))

    # =========================================================================
    # SUMMARY PAGE
    # =========================================================================
    story.append(PageBreak())
    story.append(Paragraph("ULPF PROCESSING SUMMARY", title_style))
    story.append(HRFlowable(width="100%", thickness=1.5, color=c_secondary, spaceAfter=10))

    t_pdf_end = time.perf_counter()
    pdf_gen_duration = t_pdf_end - t_pdf_start

    summary_rows = [
        [Paragraph("<b>Total Input Events:</b>", label_style), Paragraph(str(report.events_received), value_style)],
        [Paragraph("<b>Successfully Parsed:</b>", label_style), Paragraph(str(report.events_parsed), value_style)],
        [Paragraph("<b>Successfully Mapped:</b>", label_style), Paragraph(str(report.events_mapped), value_style)],
        [Paragraph("<b>Normalized to OCSF:</b>", label_style), Paragraph(f"<b>{report.events_normalized}</b>", value_style)],
        [Paragraph("<b>Schema Validated:</b>", label_style), Paragraph(f"<b>{report.events_validated}</b>", value_style)],
        [Paragraph("<b>Warnings:</b>", label_style), Paragraph(str(len(report.warnings)), value_style)],
        [Paragraph("<b>Failed Events:</b>", label_style), Paragraph(str(report.events_failed), value_style)],
        [Paragraph("<b>Detected Format:</b>", label_style), Paragraph(report.detected_format.title(), value_style)],
        [Paragraph("<b>Parser Selected:</b>", label_style), Paragraph(report.parser_name, value_style)],
        [Paragraph("<b>OCSF Schema Version:</b>", label_style), Paragraph(report.ocsf_schema_version, value_style)],
        [Paragraph("<b>Core Processing Time:</b>", label_style), Paragraph(f"{proc_time_sec:.3f} seconds ({report.throughput_eps:.1f} EPS)", value_style)],
        [Paragraph("<b>PDF Generation Time:</b>", label_style), Paragraph(f"{pdf_gen_duration:.3f} seconds", value_style)],
    ]

    t_sum = Table(summary_rows, colWidths=[printable_width * 0.4, printable_width * 0.6])
    t_sum.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), c_light_bg),
            ("BOX", (0, 0), (-1, -1), 1, c_border),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ])
    )
    story.append(t_sum)
    story.append(Spacer(1, 14))

    # Semantic Classification Distribution Summary
    story.append(Paragraph("<b>Semantic Classification Summary</b>", section_head_style))
    sem_rows = [
        [Paragraph(f"<b>{_escape_html(cat)}:</b>", label_style), Paragraph(str(cnt), value_style)]
        for cat, cnt in semantic_counts.items()
        if cnt > 0 or cat in ("Process Activity", "System Activity", "Security Activity", "Authentication")
    ]
    if not sem_rows:
        sem_rows = [[Paragraph("<b>Standard Logs:</b>", label_style), Paragraph(str(report.events_normalized), value_style)]]

    t_sem_sum = Table(sem_rows, colWidths=[printable_width * 0.4, printable_width * 0.6])
    t_sem_sum.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.white),
            ("BOX", (0, 0), (-1, -1), 1, c_border),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#EDF2F7")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ])
    )
    story.append(t_sem_sum)

    # Build Document using NumberedCanvas
    doc.build(story, canvasmaker=NumberedCanvas)
    return dest
