"""HTML (Jinja2, auto-escaped) and PDF (ReportLab) renderers for the report model."""
from __future__ import annotations

import io
from pathlib import Path
from xml.sax.saxutils import escape

from jinja2 import Environment, FileSystemLoader, select_autoescape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle, XPreformatted

_env = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"),
                   autoescape=select_autoescape(["html"]), trim_blocks=True, lstrip_blocks=True)
_env.filters["label"] = lambda v: str(v).replace("_", " ").capitalize()

SEV = {"critical": "#b3261e", "major": "#a84b00", "minor": "#7a5b00", "info": "#4a5568"}
NAVY, LINE = colors.HexColor("#1f3864"), colors.HexColor("#c9d1dc")


ORDER = ("critical", "major", "minor", "info", "vulnerability", "bug", "error", "code_smell")


def in_order(d: dict) -> dict:
    """The A2A transport does not keep key order, so put severities and categories back in reading order."""
    return {k: in_order(d[k]) if isinstance(d[k], dict) else d[k] for k in sorted(d, key=ORDER.index)}


def put_in_order(rep: dict) -> dict:
    for part, key in (("summary", "by_severity"), ("summary", "by_category"), ("overview", "matrix")):
        rep[part][key] = in_order(rep[part][key])
    return rep


def lines_of(f: dict) -> str:
    a, b = f["start_line"], f["end_line"]
    return f"line {a}" if a == b else f"lines {a} to {b}"


_env.filters["lines"] = lines_of


def to_html(rep: dict) -> str:
    return _env.get_template("report.html").render(r=rep, sev=SEV, by_id={f["id"]: f for f in rep["findings"]})


def to_pdf(rep: dict) -> bytes:
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12.5)
    small = ParagraphStyle("s", parent=body, fontSize=8, leading=10.5, textColor=colors.HexColor("#4a5568"))
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], textColor=NAVY, fontSize=18)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=NAVY, fontSize=13, spaceBefore=12)
    h3 = ParagraphStyle("h3", parent=ss["Heading3"], fontSize=10.5, spaceBefore=9, spaceAfter=2)
    code = ParagraphStyle("c", parent=ss["Code"], fontSize=7.3, leading=9.2, backColor=colors.HexColor("#f3f5f8"),
                          borderPadding=4, leftIndent=4, spaceBefore=4, spaceAfter=6)
    head = ParagraphStyle("th", parent=body, textColor=colors.white, fontName="Helvetica-Bold")

    def P(t, s=body):
        return Paragraph(escape(str(t)), s)

    def label(v):
        return str(v).replace("_", " ").capitalize()

    def table(rows, widths):
        t = Table([[P(c, head) for c in rows[0]]] + [[P(c) for c in r] for r in rows[1:]],
                  colWidths=[w * mm for w in widths], repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("GRID", (0, 0), (-1, -1), .4, LINE),
                               ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 3),
                               ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
        return t

    def wrap(text, width=98):
        out = []
        for ln in text.splitlines():
            out += [ln[i:i + width] for i in range(0, max(1, len(ln)), width)]
        return "\n".join(out)

    m, s = rep["meta"], rep["summary"]
    by_id = {f["id"]: f for f in rep["findings"]}
    el = [P("CodeGuardian AI report", h1), P(f"{m['repository']} at {m['ref']} ({m['commit'][:12]})"), Spacer(1, 6)]
    el += [P("1. Executive summary", h2), table([
        ["Item", "Value"], ["Scan", m["scan_id"]], ["Date", m["date"]], ["Mode", label(m["mode"])],
        ["Overall risk", s["risk"]], ["Findings", s["total"]],
        ["By severity", ", ".join(f"{label(k)} {v}" for k, v in s["by_severity"].items())],
        ["By category", ", ".join(f"{label(k)} {v}" for k, v in s["by_category"].items())],
        ["Gate result", label(m.get("gate") or "Not applicable (full scan)")],
        ["Model", m["model"]], ["Tools", ", ".join(f"{k} {v}" for k, v in m["tools"].items())]], [38, 136])]
    sc = rep["scope"]
    el += [P("2. Scope and method", h2),
           P(f"{len(sc['files_scanned'])} files scanned, {len(sc['files_skipped'])} skipped, "
             f"{len(sc['llm_reviewed'])} also reviewed by the language model."),
           P("Knowledge sources: " + (", ".join(sc["knowledge"]) or "none"))]
    el += [P("Limit applied: " + x, small) for x in sc["limits"]]
    ov = rep["overview"]
    el += [P("3. Findings overview", h2),
           table([["Category", "Critical", "Major", "Minor", "Info"]] +
                 [[label(c), *(r[k] for k in ("critical", "major", "minor", "info"))] for c, r in ov["matrix"].items()],
                 [54, 30, 30, 30, 30]), Spacer(1, 5),
           P(f"New {ov['new']}, existing {ov['existing']}, fixed since last scan {ov['fixed']}.")]
    if ov["top_files"]:
        el.append(table([["Riskiest files", "Findings"]] + [[t["path"], t["findings"]] for t in ov["top_files"]], [140, 34]))
    el.append(P("4. Detailed findings", h2))
    if not rep["findings"]:
        el.append(P("No findings."))
    for f in rep["findings"]:
        el += [P(f"{f['id']}: {f['title']}", h3),
               Paragraph(f'<font color="{SEV[f["severity"]]}"><b>{f["severity"].capitalize()}</b></font> '
                         f'{escape(label(f["category"]))}, confidence {f["confidence"]:.2f}, {f["status"]}. '
                         f'{escape(f["file_path"])}, {lines_of(f)}', body),
               XPreformatted(escape(wrap(f["evidence"])), code), P(f["explanation"]),
               P("Fix: " + f["suggested_fix"]),
               P("Reference: " + ("; ".join(x for x in (f["cwe"], f["owasp"], f["rule_id"]) if x)) +
                 (". Source: " + "; ".join(f"{c['source']}, {c['title']}" for c in f["citations"])
                  if f["citations"] else ""), small)]
    el.append(P("5. Suppressed findings", h2))
    el += [P(f"{f['title']} in {f['file_path']}:{f['start_line']}. {f['justification']}") for f in rep["suppressed"]] \
        or [P("None.")]
    el.append(P("6. Dependency and secret scan", h2))
    el += [P(f"{by_id[i]['title']} ({by_id[i]['file_path']}:{by_id[i]['start_line']}). {by_id[i]['suggested_fix']}")
           for i in rep["dependencies"] + rep["secrets"]] or [P("None.")]
    q = rep["quality"]
    el.append(P("7. Code quality", h2))
    if q["metrics"]:
        el.append(P(f"{q['metrics']['lines']} lines, {q['metrics']['functions']} functions, longest function "
                    f"{q['metrics']['longest_function']} lines."))
    el += [P(f"{k}: {v}") for k, v in q["smells"].items()]
    el.append(P("8. Recommendations", h2))
    for key, name in (("fix_first", "Fix first"), ("fix_next", "Fix next"), ("backlog", "Backlog")):
        el.append(P(f"{name}: " + (", ".join(rep["recommendations"][key]) or "nothing")))
    v = rep["validation"]
    el += [P("9. Validation record", h2), P(f"Result: {v['status']} after {v['attempts']} attempt(s)."),
           table([["Check", "Result"]] + [[label(c["name"]), c["result"]] for c in v["checks"]], [110, 64])]
    el += [P(f"Withheld {w['id']} {w['title']}: {w['reason']}", small) for w in rep["withheld"]]
    el.append(P("Appendix: limitations", h2))
    el += [P(x) for x in rep["appendix"]["limitations"]]

    def footer(canvas, doc):
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#4a5568"))
        canvas.drawString(18 * mm, 10 * mm, f"CodeGuardian AI, scan {m['scan_id']}")
        canvas.drawRightString(192 * mm, 10 * mm, f"Page {doc.page}")

    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                      bottomMargin=18 * mm, title=f"CodeGuardian report {m['scan_id']}",
                      author="CodeGuardian AI").build(el, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
