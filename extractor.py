# extractor.py — PhishScan
# Reads .eml and .txt files, parses headers, extracts clean body text.

import os
import re
from sender_analyzer import parse_address, analyse_sender, check_headers


def _parse_headers(raw: str) -> dict[str, str]:
    headers       = {}
    current_key   = None
    current_value = ""

    for line in raw.splitlines():
        if not line.strip():
            if current_key:
                headers[current_key] = current_value.strip()
            break
        if line[0] in (" ", "\t") and current_key:
            current_value += " " + line.strip()
            continue
        if ":" in line:
            if current_key:
                headers[current_key] = current_value.strip()
            parts         = line.split(":", 1)
            current_key   = parts[0].strip().lower()
            current_value = parts[1].strip() if len(parts) > 1 else ""
        else:
            if current_key:
                headers[current_key] = current_value.strip()
            break

    return headers


def _read_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except Exception:
        pass
    for enc in ["utf-8-sig", "latin-1", "cp1252"]:
        try:
            with open(path, "r", encoding=enc, errors="replace") as f:
                return f.read()
        except Exception:
            continue
    return ""


def _extract_body(raw: str) -> str:
    lines      = raw.splitlines()
    in_body    = False
    body_lines = []
    is_qp      = False

    for line in lines:
        if in_body:
            body_lines.append(line)
        elif line.strip() == "":
            in_body = True
        elif "quoted-printable" in line.lower():
            is_qp = True

    body = "\n".join(body_lines).strip()

    if is_qp and body:
        import quopri
        try:
            body = quopri.decodestring(
                body.encode("utf-8", errors="replace")
            ).decode("utf-8", errors="replace")
        except Exception:
            body = re.sub(r'=\r?\n', '', body)
            body = re.sub(r'=([0-9A-Fa-f]{2})',
                          lambda m: chr(int(m.group(1), 16)), body)

    body = re.sub(r'<[^>]+>', ' ', body)
    body = re.sub(r'\s+', ' ', body).strip()
    return body if body else raw


def extract_text(path: str) -> tuple[str, dict]:
    """
    Returns (body_text, sender_info).
    sender_info keys: display_name, email, domain, is_free, is_trusted,
                      spoofed_brand, typosquatted, reply_mismatch,
                      risk_score, risk_reasons
    """
    empty = {
        "display_name": "", "email": "", "domain": "",
        "is_free": False, "is_trusted": False,
        "spoofed_brand": None, "typosquatted": None,
        "reply_mismatch": False, "risk_score": 0, "risk_reasons": [],
    }

    if not os.path.isfile(path):
        return "", empty

    raw = _read_file(path)
    if not raw:
        return "", empty

    headers      = _parse_headers(raw)
    from_raw     = headers.get("from", "")
    reply_raw    = headers.get("reply-to", "")
    return_raw   = headers.get("return-path", "")
    subject      = headers.get("subject", "").lower()

    display_name, email = parse_address(from_raw)
    sender_info         = analyse_sender(display_name, email, reply_raw, return_raw)

    # Header-based phishing tool check
    h_score, h_reasons = check_headers(headers)
    if h_score > 0:
        sender_info["risk_score"]   = min(sender_info["risk_score"] + h_score, 10)
        sender_info["risk_reasons"] = h_reasons + sender_info["risk_reasons"]

    # Free provider + brand name in subject
    from constants import BRAND_DOMAINS
    if sender_info["is_free"] and any(b in subject for b in BRAND_DOMAINS):
        sender_info["risk_score"] = min(sender_info["risk_score"] + 2, 10)
        sender_info["risk_reasons"].append(
            f"Free email provider impersonating a brand in subject: "
            f"'{headers.get('subject', '')}'"
        )

    body = _extract_body(raw)
    return body, sender_info