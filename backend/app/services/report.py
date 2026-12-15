from io import BytesIO
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether


def create_pdf_report(scan) -> bytes:
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=0.65*inch, leftMargin=0.65*inch,
                            topMargin=0.6*inch, bottomMargin=0.6*inch)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="SmallText", parent=styles["BodyText"], fontSize=8, leading=11))
    story = [Paragraph("Secure URL Scanner", styles["Title"]),
             Paragraph("Phishing risk and website security assessment", styles["Heading2"]),
             Spacer(1, 10), Paragraph(f"<b>URL:</b> {scan.submitted_url_masked}", styles["BodyText"]),
             Paragraph(f"<b>Hostname:</b> {scan.normalized_host}", styles["BodyText"]),
             Paragraph(f"<b>Scan ID:</b> {scan.id}", styles["SmallText"]),
             Paragraph(f"<b>Created:</b> {scan.created_at}", styles["SmallText"]), Spacer(1, 12)]
    if scan.score:
        data = [["Assessment", "Score", "Result"],
                ["Phishing risk", f"{scan.score.phishing_score}/100", scan.score.phishing_label],
                ["Website security", f"{scan.score.security_score}/100" if scan.score.security_score is not None else "N/A", scan.score.security_label],
                ["Confidence", "-", scan.score.confidence_level.title()]]
        table = Table(data, colWidths=[1.7*inch, 1.1*inch, 4.0*inch])
        table.setStyle(TableStyle([("BACKGROUND", (0,0), (-1,0), colors.HexColor("#172554")),
                                   ("TEXTCOLOR", (0,0), (-1,0), colors.white),
                                   ("GRID", (0,0), (-1,-1), 0.4, colors.HexColor("#CBD5E1")),
                                   ("PADDING", (0,0), (-1,-1), 7), ("VALIGN", (0,0), (-1,-1), "TOP")]))
        story += [table, Spacer(1, 12), Paragraph("Summary", styles["Heading2"]), Paragraph(scan.score.summary, styles["BodyText"]), Spacer(1, 12)]
    details = scan.technical_details or {}
    story.append(Paragraph("Technical check summary", styles["Heading2"]))
    dns = details.get("dns", {})
    tls = details.get("tls", {})
    http = details.get("http", {})
    technical_rows = [
        ["Public IPs", ", ".join(details.get("ip_addresses", [])) or "Unavailable"],
        ["DNS MX records", ", ".join(dns.get("mx_records", [])) or "Not observed"],
        ["DNS NS records", ", ".join(dns.get("ns_records", [])) or "Not observed"],
        ["TLS", "Valid" if tls.get("valid") else ("Invalid / unavailable" if tls.get("hostname") else "Not applicable")],
        ["Certificate issuer", tls.get("issuer") or "Unavailable"],
        ["HTTP status", str(http.get("http_status") or "Unavailable")],
        ["Redirects", str(len(http.get("redirect_chain", [])))],
    ]
    tech_table = Table(technical_rows, colWidths=[1.7*inch, 5.1*inch])
    tech_table.setStyle(TableStyle([("GRID", (0,0), (-1,-1), 0.35, colors.HexColor("#CBD5E1")),
                                   ("BACKGROUND", (0,0), (0,-1), colors.HexColor("#F1F5F9")),
                                   ("PADDING", (0,0), (-1,-1), 6), ("VALIGN", (0,0), (-1,-1), "TOP")]))
    story += [tech_table, Spacer(1, 12), Paragraph("Findings and recommendations", styles["Heading2"])]
    if not scan.findings:
        story.append(Paragraph("No findings were stored for this scan.", styles["BodyText"]))
    for finding in scan.findings:
        item = [Paragraph(f"<b>{finding.severity.upper()} · {finding.code}</b>", styles["BodyText"]),
                Paragraph(finding.description, styles["BodyText"]),
                Paragraph(f"<b>Recommendation:</b> {finding.recommendation}", styles["SmallText"]),
                Paragraph(f"<b>Evidence:</b> {str(finding.evidence)[:500]}", styles["SmallText"]), Spacer(1, 8)]
        story.append(KeepTogether(item))
    story += [Spacer(1, 8), Paragraph("Important limitation", styles["Heading3"]),
              Paragraph("This automated scan is a preliminary assessment based on a limited set of public indicators. A low phishing score does not guarantee that a website is safe. HTTPS does not prove legitimacy. Do not use this report as a replacement for professional security testing.", styles["SmallText"])]
    doc.build(story)
    return buffer.getvalue()
