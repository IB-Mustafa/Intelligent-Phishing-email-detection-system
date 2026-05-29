# 🛡️ PhishScan — Phishing Email Detection System

A hybrid rule-based + statistical desktop application that analyzes email files (.eml / .txt) and detects phishing threats. Built with Python and CustomTkinter. No internet connection or API key required.

---

## 🎯 What It Does

Upload any `.eml` or `.txt` email file and PhishScan will return:

- **Verdict** — Phishing / Suspicious / Safe
- **Confidence Score** — 0 to 100%
- **Sender Analysis** — typosquatting, brand spoofing, phishing tool detection
- **Score Breakdown** — per-layer points
- **Reasons** — plain-language explanation of every flag

---

## ⚙️ How It Works

PhishScan uses a **hybrid detection engine** — rule-based heuristics combined with statistical text similarity (TF-IDF). It does **not** use a trained ML model. Every decision is fully explainable.

### Detection Layers

| Layer | File | What It Checks |
|-------|------|----------------|
| Hard Override | `sender_analyzer.py` | Known phishing tools in X-Mailer header (GoPhish, ZPhisher, SET, Evilginx etc.) → instant 99% |
| Layer 1 | `layer1_keywords.py` | Weighted keyword scoring from `keywords.txt` with negation handling |
| Layer 2 | `layer2_urls.py` | IP-based URLs, URL shorteners, suspicious TLDs |
| Layer 3 | `layer3_spoofing.py` | Brand impersonation, free provider abuse, financial data requests |
| Layer 4 | `layer4_urgency.py` | Urgency tactics, threat language, deadline pressure (regex) |
| Layer 5 | `layer5_tfidf.py` | TF-IDF cosine similarity vs phishing and safe email corpus |

### Verdict Thresholds

| Score | Verdict |
|-------|---------|
| 12 or above | 🚨 Phishing |
| 6 – 11 | ⚠️ Suspicious |
| Below 6 | ✅ Safe |

---

## 📁 Project Structure

```
PhishScan/
├── main.py                 # Desktop GUI
├── detector.py             # Orchestrator — runs all layers
├── layer1_keywords.py      # Keyword scoring
├── layer2_urls.py          # URL analysis
├── layer3_spoofing.py      # Sender spoofing detection
├── layer4_urgency.py       # Urgency pattern detection
├── layer5_tfidf.py         # TF-IDF similarity scoring
├── extractor.py            # File reading and body extraction
├── sender_analyzer.py      # Header parsing and sender risk analysis
├── constants.py            # Shared data (brands, corpora, lists)
├── keywords.txt            # Editable keyword config
└── sample_emails/          # Sample emails for testing
```

---

## 🚀 Installation

```bash
# Clone the repo
git clone https://github.com/IB-Mustafa/Intelligent-Phishing-email-detection-system.git
cd Intelligent-Phishing-email-detection-system

# Install dependencies
pip install customtkinter numpy scipy
```

### Requirements

| Library | Version | Purpose |
|---------|---------|---------|
| Python | 3.10+ | Main language |
| CustomTkinter | 5.2.2 | Desktop GUI |
| NumPy | 1.26.4 | TF-IDF vector operations |
| SciPy | 1.13.0 | Cosine similarity |

All other modules (`re`, `json`, `quopri`, `os`, `math`) are Python built-ins — no extra install needed.

---

## ▶️ Run

```bash
python main.py
```

---

## 📧 Sample Emails

The `sample_emails/` folder contains test files:

| File | Expected Result |
|------|----------------|
| `phishing_1_account_suspension.eml` | 🚨 Phishing |
| `phishing_2_prize_scam.eml` | 🚨 Phishing |
| `phishing_3_fake_invoice.eml` | 🚨 Phishing |
| `phishing_4_microsoft_alert.eml` | 🚨 Phishing |
| `phishing_5_inheritance_scam.eml` | 🚨 Phishing |
| `safe_1_university_assignment.eml` | ✅ Safe |
| `safe_2_exam_schedule.eml` | ✅ Safe |
| `safe_3_password_changed.eml` | ✅ Safe |
| `safe_4_meeting_invitation.eml` | ✅ Safe |
| `safe_5_order_confirmation.eml` | ✅ Safe |
| `suspicious_1_it_password_expiry.eml` | ⚠️ Suspicious |

---

## 🔑 Adding Keywords

Open `keywords.txt` and add lines in this format:

```
TIER1|your critical phrase     ← weight 3 (strongest)
TIER2|your high phrase         ← weight 2
TIER3|your medium word         ← weight 1 (weakest)
```

Changes take effect on next launch. No code changes needed.

---

## 🔒 Trusted Domains

Emails from these domains automatically get reduced scores:

- `.edu` `.ac.pk` `.edu.pk` `.ac.uk` `.ac.in`
- `.gov` `.gov.pk` `.gov.uk` `.gov.in`
- `google.com` `microsoft.com` `github.com` `linkedin.com`

---

## 👥 Team

| Name | Student ID | Role |
|------|-----------|------|
| Irha Batool | F2024408125 | Detection Engine & Sender Analysis |
| Shahzeen Shahbaz | F2024408178 | Keyword Scoring, TF-IDF & GUI |

**Supervisor:** Hassaan Ahmad  
**Department:** SST (CySec) — UMT  

---

## 📄 License

MIT License — free to use, study, and modify.
