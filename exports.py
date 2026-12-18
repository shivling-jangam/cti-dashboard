import io
from xml.sax.saxutils import escape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
from ioc import defang

def blocklist(rows):
    return "\n".join(defang(r["value"]) for r in rows if r["score"]["verdict"] in ("Malicious", "Suspicious"))

def pdf_report(rows, title="IOC enrichment report", demo=True):
    s, buf = getSampleStyleSheet(), io.BytesIO()
    story = [Paragraph(escape(title), s["Title"])]
    if demo:
        story.append(Paragraph("DEMO MODE: sample data, not live intelligence", s["Heading3"]))
    for r in rows:
        sc = r["score"]
        story += [Paragraph(escape(f'{defang(r["value"])} ({r["type"]}): {sc["verdict"]}'), s["Heading3"]),
                  Paragraph(escape(sc["why"] + ". ATT&CK: " + (", ".join(r["attack"]) or "none")), s["BodyText"]), Spacer(1, 6)]
    SimpleDocTemplate(buf).build(story)
    return buf.getvalue()
