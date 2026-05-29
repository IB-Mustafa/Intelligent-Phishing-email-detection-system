# layer4_urgency.py — PhishScan
# Layer 4: Urgency tactics and threat language detection (regex)

import re

_PATTERNS = [
    (r'\b(within|in)\s+(24|48|72)\s+hours?\b',                    2, "Artificial deadline (24/48/72 hours)"),
    (r'\baccount\s+(will\s+be\s+)?(suspend|delet|terminat|clos)',  2, "Account deletion/suspension threat"),
    (r'\b(legal\s+action|law\s+enforcement|police|authorities)\b', 2, "Legal threat language"),
    (r'\b(last\s+chance|final\s+notice|final\s+warning)\b',        2, "Final warning language"),
    (r'\b(act|respond|reply)\s+(now|immediately|urgently|asap)\b', 2, "Urgent call to action"),
    (r'\bcongratulations\b.{0,100}\b(won|winner|prize|reward)\b',  2, "Prize / lottery language"),
    (r'\b(send|provide|give).{0,30}(bank|card|password|ssn)\b',    3, "Directly requesting sensitive info"),
    (r'\bwire\s+transfer\b|\bbitcoin\b|\bcrypto\b',                3, "Financial transfer request"),
    (r'\bdo\s+not\s+(ignore|delete|discard)\b',                    1, "Do-not-ignore pressure"),
]

_SAFE_CONTEXT = ["successfully", "no action required", "for your records"]


def score_urgency(text: str, is_trusted: bool) -> tuple[int, list[str]]:
    score   = 0
    reasons = []
    t       = text.lower()

    for pattern, weight, label in _PATTERNS:
        match = re.search(pattern, t)
        if not match:
            continue
        window = t[max(0, match.start() - 60): min(len(t), match.end() + 60)]
        if any(w in window for w in _SAFE_CONTEXT):
            continue
        score   += weight
        reasons.append(label)

    if is_trusted:
        score //= 2

    return score, reasons