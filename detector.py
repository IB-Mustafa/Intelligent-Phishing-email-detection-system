import math
from layer1_keywords import score_keywords
from layer2_url     import score_urls
from layer3_spoofing import score_spoofing
from layer4_urgency  import score_urgency
from layer5_tfidf    import score_tfidf


def _confidence(raw_score: int) -> float:
    capped = min(raw_score, 30)
    conf   = 1.0 / (1.0 + math.exp(-0.32 * (capped - 12.5)))
    return round(max(conf, 0.001) * 100, 1)


def analyze_email(text: str, sender: str | dict = "") -> dict:
    """
    Runs all 5 layers and returns verdict dict.
    sender can be a raw string or sender_info dict from extractor.
    Returns: verdict, confidence, risk_level, score, reasons, breakdown
    """
    if not text or not text.strip():
        return {
            "verdict": "Unknown", "confidence": 0.0, "risk_level": "Low",
            "score": 0, "reasons": ["No email content could be extracted."],
            "breakdown": {"keywords":0,"urls":0,"spoofing":0,"urgency":0,"tfidf":0},
        }

    if isinstance(sender, dict):
        sender_str     = sender.get("email", "")
        is_trusted     = sender.get("is_trusted", False)
        sender_score   = sender.get("risk_score", 0)
        sender_reasons = sender.get("risk_reasons", [])
    else:
        sender_str     = sender
        is_trusted     = False
        sender_score   = 0
        sender_reasons = []

    # Hard override — known phishing tool detected in headers
    if any("phishing tool" in r.lower() for r in sender_reasons):
        tool = next((r for r in sender_reasons if "phishing tool" in r.lower()), "")
        kw_s, url_s, sp_s, urg_s, tf_s = 0, 0, sender_score, 0, 0
        return {
            "verdict": "Phishing", "confidence": 99.0,
            "risk_level": "High",  "score": 30,
            "reasons": [tool],
            "breakdown": {"keywords":kw_s,"urls":url_s,"spoofing":sp_s,
                          "urgency":urg_s,"tfidf":tf_s},
        }

    kw_s,  kw_r  = score_keywords(text, is_trusted)
    url_s, url_r = score_urls(text)
    sp_s,  sp_r  = score_spoofing(sender_str, text, is_trusted)
    urg_s, urg_r = score_urgency(text, is_trusted)
    tf_s,  tf_r  = score_tfidf(text)

    # Use sender_score if spoofing layer found nothing
    if sp_s == 0:
        sp_s = sender_score
        sp_r = sender_reasons

    total = kw_s + url_s + sp_s + urg_s + tf_s

    if is_trusted and url_s == 0 and sp_s == 0:
        total = min(total, 8)

    confidence = _confidence(total)

    if   total >= 12: verdict, risk = "Phishing",   "High"
    elif total >= 6:  verdict, risk = "Suspicious", "Medium"
    else:             verdict, risk = "Safe",        "Low"

    all_reasons = kw_r + url_r + sp_r + urg_r + tf_r

    return {
        "verdict":    verdict,
        "confidence": confidence,
        "risk_level": risk,
        "score":      total,
        "reasons":    all_reasons or ["No suspicious patterns found."],
        "breakdown":  {"keywords":kw_s,"urls":url_s,"spoofing":sp_s,
                       "urgency":urg_s,"tfidf":tf_s},
    }