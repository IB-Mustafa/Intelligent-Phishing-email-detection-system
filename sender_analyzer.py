# sender_analyzer.py — PhishScan
# Parses email headers and performs deep sender risk analysis.

import re
from constants import (
    BRAND_DOMAINS, FREE_PROVIDERS, TRUSTED_SUFFIXES,
    TRUSTED_DOMAINS, PHISHING_TOOLS, TYPO_SUBS
)


def edit_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for ca in a:
        curr = [prev[0] + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j] + (ca != cb), curr[-1] + 1, prev[j + 1] + 1))
        prev = curr
    return prev[-1]


def check_typosquatting(domain: str) -> str | None:
    normalised = domain.translate(TYPO_SUBS).lower()
    base = re.sub(r'(\.[a-z]{2,}){1,2}$', '', normalised)
    base = re.sub(r'[-_. ]', '', base)

    for brand, real_domain in BRAND_DOMAINS.items():
        if real_domain and domain.lower() == real_domain:
            continue
        brand_clean = re.sub(r'[-_]', '', brand)
        if brand_clean in base:
            return brand
        if abs(len(base) - len(brand_clean)) <= 2 and edit_distance(base, brand_clean) <= 1:
            return brand
        full_base = re.sub(r'[-_.]', '', normalised.split('.')[0])
        if brand_clean in full_base and len(full_base) > len(brand_clean):
            return brand
    return None


def parse_address(raw_addr: str) -> tuple[str, str]:
    raw_addr = raw_addr.strip()
    m = re.match(r'^"?([^"<>]*)"?\s*<([^>]+)>', raw_addr)
    if m:
        return m.group(1).strip(), m.group(2).strip().lower()
    m = re.match(r'^<([^>]+)>', raw_addr)
    if m:
        return "", m.group(1).strip().lower()
    m = re.match(r'^[\w.\-+]+@[\w.\-]+\.[a-z]{2,}$', raw_addr, re.IGNORECASE)
    if m:
        return "", raw_addr.lower()
    emails = re.findall(r'[\w.\-+]+@[\w.\-]+\.[a-z]{2,}', raw_addr, re.IGNORECASE)
    if emails:
        return raw_addr.replace(emails[0], "").strip(' "<>'), emails[0].lower()
    return "", ""


def is_trusted_domain(domain: str) -> bool:
    if domain in TRUSTED_DOMAINS:
        return True
    for suffix in TRUSTED_SUFFIXES:
        if domain.endswith("." + suffix) or domain == suffix:
            return True
    return False


def analyse_sender(display_name: str, email: str,
                   reply_to: str = "", return_path: str = "") -> dict:
    result = {
        "display_name":   display_name,
        "email":          email,
        "domain":         "",
        "is_free":        False,
        "is_trusted":     False,
        "spoofed_brand":  None,
        "typosquatted":   None,
        "reply_mismatch": False,
        "risk_score":     0,
        "risk_reasons":   [],
    }

    if not email or "@" not in email:
        return result

    domain = email.split("@")[-1].lower()
    result["domain"]     = domain
    result["is_free"]    = domain in FREE_PROVIDERS
    result["is_trusted"] = is_trusted_domain(domain)

    score   = 0
    reasons = []

    # Typosquatting
    typo = check_typosquatting(domain)
    if typo:
        result["typosquatted"] = typo
        score += 4
        reasons.append(
            f"Domain '{domain}' appears to impersonate '{typo}' "
            f"(character substitution / typosquatting)"
        )

    # Display name brand spoofing
    dn_lower = display_name.lower()
    for brand, real_domain in BRAND_DOMAINS.items():
        if brand in dn_lower:
            result["spoofed_brand"] = brand
            if result["is_free"]:
                score += 4
                reasons.append(
                    f"Display name claims to be '{brand.title()}' "
                    f"but email is from free provider ({domain})"
                )
            elif real_domain and domain != real_domain and not result["is_trusted"]:
                score += 3
                reasons.append(
                    f"Display name claims '{brand.title()}' "
                    f"but actual domain is '{domain}'"
                )
            break

    # Suspicious TLD
    susp_tlds = {".xyz", ".top", ".club", ".online", ".site",
                 ".tk", ".ml", ".ga", ".cf", ".gq", ".pw", ".info"}
    for tld in susp_tlds:
        if domain.endswith(tld):
            score += 2
            reasons.append(f"Sender domain uses suspicious TLD: '{domain}'")
            break

    # Reply-To mismatch
    if reply_to:
        _, rt_email = parse_address(reply_to)
        if rt_email and "@" in rt_email:
            rt_domain = rt_email.split("@")[-1].lower()
            if rt_domain != domain and rt_domain not in FREE_PROVIDERS:
                result["reply_mismatch"] = True
                score += 2
                reasons.append(
                    f"Reply-To domain ({rt_domain}) differs from "
                    f"sender domain ({domain})"
                )

    # Subdomain abuse  e.g. paypal.com.evil.xyz
    parts = domain.split(".")
    if len(parts) > 2:
        subdomain = ".".join(parts[:-2])
        for brand, real_domain in BRAND_DOMAINS.items():
            if real_domain and real_domain.replace(".com", "") in subdomain:
                score += 3
                reasons.append(
                    f"Real brand '{brand}' used as subdomain to disguise '{domain}'"
                )
                break

    # Numeric domain
    base_domain = parts[0] if parts else domain
    if sum(c.isdigit() for c in base_domain) / max(len(base_domain), 1) > 0.4:
        score += 1
        reasons.append(f"Sender domain has unusually high digit count: '{domain}'")

    result["risk_score"]   = min(score, 10)
    result["risk_reasons"] = reasons
    return result


def check_headers(headers: dict) -> tuple[int, list[str]]:
    score   = 0
    reasons = []

    xmailer = headers.get("x-mailer", "").lower()
    for tool_key, tool_name in PHISHING_TOOLS.items():
        if tool_name is None:
            continue
        if tool_key in xmailer:
            score += 10
            reasons.append(f"Email sent using known phishing tool: {tool_name}")
            break

    if headers.get("x-php-originating-script"):
        score += 2
        reasons.append("Email originated from a PHP script (automated sender)")

    if headers.get("x-campaign-id") or headers.get("x-mailer-id"):
        score += 1
        reasons.append("Mass-mailing campaign headers detected")

    return score, reasons