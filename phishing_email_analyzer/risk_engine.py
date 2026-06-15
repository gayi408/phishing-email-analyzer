def calculate_risk(findings):

    score = 0

    for finding in findings:

        if "IP Address URL" in finding:
            score += 5

        elif "Suspicious TLD" in finding:
            score += 4

        elif "URL Shortener" in finding:
            score += 3

        elif "Unknown Domain" in finding:
            score += 3

        elif "Not Using HTTPS" in finding:
            score += 3

        elif "Suspicious Keyword" in finding:
            score += 2

    if score >= 10:

        return "HIGH"

    elif score >= 5:

        return "MEDIUM"

    return "LOW"