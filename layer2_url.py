# layer2_urls.py — PhishScan
# Layer 2: URL and link analysis

import re
from constants import URL_SHORTENERS, SUSPICIOUS_TLDS


def score_urls(text: str) -> tuple[int, list[str]]:
    score   = 0
    reasons = []

    urls  = re.findall(r'https?://[^\s<>"\']+', text, re.IGNORECASE)
    urls += re.findall(r'(?<!\w)www\.[^\s<>"\']+', text, re.IGNORECASE)

    if not urls:
        if re.search(r'click\s+here|click\s+below|click\s+link', text, re.IGNORECASE):
            score += 1
            reasons.append("Hidden link ('click here') with no visible URL")
        return score, reasons

    ip_pat    = re.compile(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}')
    found_ip  = []
    found_short = []
    found_susp  = []

    for url in urls:
        if ip_pat.match(url):
            score += 3
            found_ip.append(url[:50])
        domain = re.sub(r'https?://', '', url).split('/')[0].lower()
        if domain in URL_SHORTENERS:
            score += 2
            found_short.append(domain)
        for tld in SUSPICIOUS_TLDS:
            if domain.endswith(tld):
                score += 2
                found_susp.append(domain)
                break

    if found_ip:
        reasons.append(f"IP-address URL detected: {found_ip[0]}")
    if found_short:
        reasons.append(f"URL shortener used: {', '.join(set(found_short))}")
    if found_susp:
        reasons.append(f"Suspicious domain TLD: {', '.join(set(found_susp))[:60]}")
    if len(urls) > 5:
        score += 1
        reasons.append(f"Unusually high number of links: {len(urls)}")

    return score, reasons