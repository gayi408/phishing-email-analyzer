from reportlab.pdfgen import canvas
import os

def generate_report(lines):

    os.makedirs(
        "reports",
        exist_ok=True
    )

    pdf = canvas.Canvas(
        "reports/phishing_report.pdf"
    )

    y = 800

    pdf.drawString(
        100,
        y,
        "Phishing Email Analysis Report"
    )

    y -= 40

    for line in lines:

        pdf.drawString(
            50,
            y,
            str(line)
        )

        y -= 20

    pdf.save()