# constants.py — PhishScan
# Shared data used across multiple modules.

BRAND_DOMAINS = {
    "paypal":    "paypal.com",    "apple":     "apple.com",
    "microsoft": "microsoft.com", "amazon":    "amazon.com",
    "netflix":   "netflix.com",   "google":    "google.com",
    "facebook":  "facebook.com",  "instagram": "instagram.com",
    "twitter":   "twitter.com",   "linkedin":  "linkedin.com",
    "ebay":      "ebay.com",      "dropbox":   "dropbox.com",
    "github":    "github.com",    "zoom":      "zoom.us",
    "whatsapp":  "whatsapp.com",  "bank":      None,
    "dhl":       "dhl.com",       "fedex":     "fedex.com",
    "ups":       "ups.com",
}

FREE_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
    "aol.com", "mail.com", "protonmail.com", "yandex.com",
    "icloud.com", "live.com", "msn.com", "rediffmail.com",
}

TRUSTED_SUFFIXES = {
    "edu", "ac.uk", "ac.in", "edu.pk", "ac.pk",
    "gov", "gov.pk", "gov.uk", "gov.in", "gov.us",
}

TRUSTED_DOMAINS = {
    "google.com", "microsoft.com", "apple.com", "amazon.com",
    "linkedin.com", "github.com", "youtube.com",
}

# Known phishing tools detected via X-Mailer header.
# None = whitelisted (legitimate tool, do not flag).
PHISHING_TOOLS = {
    "gophish":            "GoPhish phishing framework",
    "king phisher":       "King Phisher phishing toolkit",
    "phishing-frenzy":    "Phishing Frenzy framework",
    "lucy":               "LUCY phishing platform",
    "simphisher":         "SimPhisher toolkit",
    "zphisher":           "ZPhisher toolkit",
    "blackeye":           "BlackEye phishing tool",
    "evilginx":           "Evilginx phishing proxy",
    "modlishka":          "Modlishka reverse proxy phishing",
    "socialphish":        "SocialPhish toolkit",
    "hiddeneye":          "HiddenEye phishing tool",
    "shellphish":         "ShellPhish toolkit",
    "setoolkit":          "Social Engineering Toolkit (SET)",
    "social engineer":    "Social Engineering Toolkit (SET)",
    "sendblaster":        "SendBlaster bulk email tool",
    "interspire":         "Interspire bulk mailer",
    "gammadyne":          "Gammadyne bulk mailer",
    "atomic mail sender": "Atomic Mail Sender spam tool",
    "turbo mailer":       "Turbo Mailer bulk tool",
    "mailchimp":          None,
    "sendgrid":           None,
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "buff.ly", "short.link", "rebrand.ly", "cutt.ly",
    "is.gd", "v.gd", "tiny.cc",
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".club", ".online", ".site",
    ".tk", ".ml", ".ga", ".cf", ".gq", ".pw",
}

# Digit → look-alike letter mapping for typosquatting normalization
TYPO_SUBS = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a",
    "5": "s", "6": "g", "7": "t", "8": "b",
    "@": "a", "$": "s", "!": "i",
})

# Words that indicate a keyword is in a safe/negated context
NEGATION_WORDS = {
    "not", "no", "never", "without", "safe", "secure", "secured",
    "successfully", "confirmed", "approved", "completed", "received",
    "thank", "thanks", "welcome", "normal", "resolved", "fixed",
    "closed", "done", "okay", "fine", "no action", "no further action",
    "safely ignore", "disregard", "if you did", "if this was you",
    "if you made", "if you believe", "if you have already",
    "if you recognize", "you may ignore",
}

PHISHING_CORPUS = [
    "verify your account immediately or it will be suspended click here",
    "unusual sign in activity detected please confirm your identity now",
    "your payment failed update your billing information to continue",
    "congratulations you have won a prize claim your reward today",
    "dear customer your account has been compromised action required",
    "enter your username and password to unlock your account",
    "we detected unauthorized access please reset your password",
    "your apple id has been locked verify to restore access",
    "invoice attached please open the document and make payment",
    "you have been selected for an exclusive offer limited time",
    "kindly send your bank details to receive your inheritance",
    "security alert login attempt from unknown device confirm now",
    "your account will be deactivated failure to verify within 24 hours",
    "click the link below to restore your account access immediately",
    "dear friend i am contacting you regarding a confidential business proposal inheritance fund",
    "kindly provide your bank account number date of birth to claim your share of funds",
    "this transaction is risk free send your details wire transfer immediately strictly confidential",
    "my late client died without beneficiary you will receive percentage respond urgently",
    "invoice payment failed your account restricted update billing credit card number",
    "unpaid invoice attached open document make payment account deactivated final notice",
    "your order payment declined update your information to avoid account suspension",
]

SAFE_CORPUS = [
    "dear student please find attached your assignment submission confirmation",
    "your registration for the course has been confirmed successfully",
    "this is a reminder for your upcoming exam schedule next week",
    "thank you for contacting us your request has been received",
    "your password was changed successfully if you did not do this contact support",
    "meeting scheduled for tomorrow please confirm your attendance",
    "your account has been updated as per your request",
    "newsletter unsubscribe you have been removed from our mailing list",
    "your order has been shipped tracking number enclosed",
    "welcome to the university portal your account is ready",
]