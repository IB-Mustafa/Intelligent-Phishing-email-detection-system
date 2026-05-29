# layer3_spoofing.py — PhishScan
# Layer 3: Sender spoofing and brand impersonation detection

import re
from constants import FREE_PROVIDERS

_BRAND_DOMAINS = {
    "paypal":    "paypal.com",    "apple":    "apple.com",
    "microsoft": "microsoft.com", "amazon":   "amazon.com",
    "netflix":   "netflix.com",   "google":   "google.com",
    "facebook":  "facebook.com",
}

_FINANCIAL_TRIGGERS = [
    "bank account", "wire transfer", "bitcoin", "credit card number",
    "social security", "date of birth", "send your details",
    "provide your", "kindly send", "inheritance", "fund transfer",
    "next of kin", "beneficiary",
]


def score_spoofing(sender: str, text: str, is_trusted: bool) -> tuple[int, list[str]]:
    if is_trusted:
        return 0, []

    score    = 0
    reasons  = []
    combined = (sender + " " + text[:400]).lower()
    emails   = re.findall(r'[\w.\-+]+@[\w.\-]+\.[a-z]{2,}', combined)

    for brand, expected in _BRAND_DOMAINS.items():
        if brand in combined:
            for email in emails:
                domain = email.split("@")[-1].lower()
                if domain in FREE_PROVIDERS:
                    score += 3
                    reasons.append(f"Impersonating '{brand}' from free email: {email}")
                    break
                if expected not in domain:
                    score += 2
                    reasons.append(f"Claims to be '{brand}' but sent from '{domain}'")
                    break

    # Free provider + financial data request in body
    if emails:
        s_domain = emails[0].split("@")[-1].lower()
        if s_domain in FREE_PROVIDERS:
            if any(f in text.lower() for f in _FINANCIAL_TRIGGERS):
                score += 3
                reasons.append(
                    f"Free email provider ({s_domain}) requesting sensitive financial info"
                )

    return score, reasons