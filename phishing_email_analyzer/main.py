from email_parser import parse_email
from url_analyzer import analyze_url
from risk_engine import calculate_risk
from report_generator import generate_report
from email_risk import analyze_email

print("\n=== PHISHING EMAIL ANALYZER ===")

print("1. Analyze .eml File")
print("2. Analyze Pasted Email")

choice = input(
    "Choose Option (1/2): "
)

report = []

if choice == "1":

    file_path = input(
        "\nEnter .eml file path: "
    )

    sender, subject, body, urls = parse_email(
        file_path
    )

else:

    sender = input(
        "Sender Email: "
    )

    subject = input(
        "Subject: "
    )

    print(
        "\nPaste Email Body"
    )

    print(
        "Type END when finished\n"
    )

    lines = []

    while True:

        line = input()

        if line == "END":
            break

        lines.append(line)

    body = "\n".join(lines)

    import re

    urls = re.findall(
        r'https?://[^\s]+',
        body
    )

print("\nSender:", sender)

print("Subject:", subject)

print("\n==========================")

email_findings = analyze_email(
    sender,
    subject,
    body
)

score = 0

print("\nEMAIL ANALYSIS")

if len(email_findings) == 0:

    print("No suspicious email indicators")

else:

    for item in email_findings:

        print("•", item)

        report.append(item)

        if "Unknown Sender Domain" in item:
            score += 5

        if "Suspicious Subject Keyword" in item:
            score += 2

print("\n==========================")

print("\nURL ANALYSIS")

for url in urls:

    findings = analyze_url(
        url
    )

    risk = calculate_risk(
        findings
    )

    print("\nURL:", url)

    for item in findings:

        print("•", item)

        report.append(
            f"{url} : {item}"
        )

        if item == "IP Address URL":
            score += 5

        elif item == "URL Shortener":
            score += 3

        elif item == "Suspicious TLD":
            score += 4

        elif item == "Not Using HTTPS":
            score += 3

        elif "Suspicious Keyword" in item:
            score += 2

print("\n==========================")

if score >= 15:

    verdict = "HIGH RISK PHISHING EMAIL"

elif score >= 7:

    verdict = "MEDIUM RISK EMAIL"

else:

    verdict = "LIKELY LEGITIMATE"

print("\nFINAL VERDICT")

print(verdict)

report.append(
    f"Final Verdict: {verdict}"
)

generate_report(
    report
)

print(
    "\nPDF Report Generated"
)