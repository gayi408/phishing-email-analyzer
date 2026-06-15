import re
from urllib.parse import urlparse

SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co"
]

SUSPICIOUS_TLDS = [
    ".xyz",
    ".top",
    ".click",
    ".zip",
    ".tk"
]

SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "secure",
    "password",
    "account",
    "bank",
    "payment",
    "urgent"
]

TRUSTED_DOMAINS = [
    "google.com",
    "microsoft.com",
    "amazon.com",
    "apple.com",
    "github.com",
    "linkedin.com"
]


def analyze_url(url):

    findings = []

    domain = urlparse(url).netloc.lower()

    if not url.startswith("https://"):

        findings.append(
            "Not Using HTTPS"
        )

    for shortener in SHORTENERS:

        if shortener in domain:

            findings.append(
                "URL Shortener"
            )

    if re.search(
        r"\d+\.\d+\.\d+\.\d+",
        domain
    ):

        findings.append(
            "IP Address URL"
        )

    for tld in SUSPICIOUS_TLDS:

        if tld in domain:

            findings.append(
                "Suspicious TLD"
            )

    for word in SUSPICIOUS_WORDS:

        if word in url.lower():

            findings.append(
                f"Suspicious Keyword: {word}"
            )

    if len(domain) > 30:

        findings.append(
            "Long Domain"
        )

    if domain.count("-") >= 2:

        findings.append(
            "Multiple Hyphens"
        )

    if len(domain.split(".")) > 4:

        findings.append(
            "Excessive Subdomains"
        )

    if domain not in TRUSTED_DOMAINS:

        findings.append(
            "Unknown Domain"
        )

    if not findings:

        findings.append(
            "No Major Risk"
        )

    return findings