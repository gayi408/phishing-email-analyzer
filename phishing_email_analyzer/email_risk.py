def analyze_email(sender, subject, body):

    findings = []

    trusted_domains = [
        "axis.bank.in",
        "google.com",
        "microsoft.com",
        "amazon.com",
        "github.com",
        "linkedin.com"
    ]

    if "@" in sender:

        domain = sender.split("@")[1].lower()

        if domain not in trusted_domains:

            findings.append(
                "Unknown Sender Domain"
            )

    suspicious_words = [

        "verify",
        "urgent",
        "password",
        "account",
        "payment",
        "login",
        "secure",
        "bank"

    ]

    for word in suspicious_words:

        if word.lower() in subject.lower():

            findings.append(
                f"Suspicious Subject Keyword: {word}"
            )

    return findings