# layer1_keywords.py — PhishScan
# Layer 1: Context-aware keyword scoring from keywords.txt

import re
import os
from constants import NEGATION_WORDS

_KW_FILE = os.path.join(os.path.dirname(__file__), "keywords.txt")
_WEIGHTS = {"TIER1": 3, "TIER2": 2, "TIER3": 1}


def _load_keywords() -> dict:
    tiers = {"TIER1": [], "TIER2": [], "TIER3": []}
    try:
        with open(_KW_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split("|", 1)
                if len(parts) == 2:
                    tier = parts[0].strip().upper()
                    kw   = parts[1].strip().lower()
                    if tier in tiers:
                        tiers[tier].append(kw)
    except FileNotFoundError:
        pass
    return tiers


_KEYWORDS = _load_keywords()


def _clean(text: str) -> str:
    text = text.lower()
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"[^\w\s@.\-:/]", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _is_negated(keyword: str, sentence: str) -> bool:
    words    = sentence.split()
    kw_first = keyword.split()[0]
    for i, w in enumerate(words):
        if w == kw_first:
            window = set(words[max(0, i - 8): min(len(words), i + 8)])
            if window & NEGATION_WORDS:
                return True
    return False


def score_keywords(text: str, is_trusted: bool) -> tuple[int, list[str]]:
    clean     = _clean(text)
    sentences = re.split(r'[.!?\n]+', text.lower())
    t1 = t2 = t3 = 0
    matched = []

    for tier in ["TIER1", "TIER2"]:
        w = _WEIGHTS[tier]
        for kw in _KEYWORDS.get(tier, []):
            if kw not in clean:
                continue
            if any(_is_negated(kw, s) for s in sentences if kw in s):
                continue
            if tier == "TIER1":
                t1 += w
            else:
                t2 += w
            matched.append(f'"{kw}"')

    if t1 > 0 or t2 > 0:
        for kw in _KEYWORDS.get("TIER3", []):
            if kw not in clean:
                continue
            if not any(_is_negated(kw, s) for s in sentences if kw in s):
                t3 += _WEIGHTS["TIER3"]

    raw = t1 + t2 + t3
    if t1 == 0 and t2 == 0:
        raw = min(raw, 4)
    if is_trusted:
        raw //= 2

    score  = min(raw, 15)
    reason = f'Suspicious phrases found: {", ".join(matched[:4])}' if matched else ""
    return score, ([reason] if reason else [])