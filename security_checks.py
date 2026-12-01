"""
security_checks.py  (Member 5)

Extra security layer for the phishing detector.
Looks for suspicious words and dangerous-looking links in a message,
and builds warnings + a short explanation for the website.

Usage from app.py:
    from security_checks import analyze_security
    result = analyze_security(message_text, model_prediction="Phishing")
"""

import re
from urllib.parse import urlparse

# ---------- Suspicious keywords ----------
SUSPICIOUS_KEYWORDS = [
    "urgent", "immediately", "verify", "password", "otp", "pin",
    "claim", "winner", "won", "prize", "free", "congratulations",
    "suspended", "locked", "blocked", "expire", "expires",
    "confirm your account", "update your account", "login", "log in",
    "click here", "act now", "limited time", "bank", "credit card",
    "cvv", "ssn", "refund", "gift card", "lottery",
]

# ---------- URL checks ----------
URL_REGEX = re.compile(r"(https?://[^\s]+|www\.[^\s]+)", re.IGNORECASE)

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "cutt.ly", "rb.gy", "shorturl.at",
}
SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".tk", ".ml", ".ga", ".cf", ".gq", ".work", ".zip")
IP_REGEX = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def find_keywords(text):
    """Return the list of suspicious keywords found in the text."""
    lowered = text.lower()
    found = []
    for kw in SUSPICIOUS_KEYWORDS:
        # whole-word / phrase match so "pin" doesn't match "spinning"
        if re.search(r"\b" + re.escape(kw) + r"\b", lowered):
            found.append(kw)
    return found


def check_url(url):
    """Return a list of reasons why this URL looks dangerous (empty = looks OK)."""
    reasons = []
    clean = url.rstrip(".,;:!?)\"'")
    parsed = urlparse(clean if clean.lower().startswith("http") else "http://" + clean)
    host = (parsed.hostname or "").lower()

    if not host:
        return ["Invalid link"]
    if IP_REGEX.match(host):
        reasons.append("Uses an IP address instead of a domain name")
    if host in SHORTENERS:
        reasons.append("Shortened link hides the real destination")
    if host.endswith(SUSPICIOUS_TLDS):
        reasons.append("Uses a domain ending commonly seen in scams")
    if clean.lower().startswith("http://"):
        reasons.append("Not secure (HTTP, not HTTPS)")
    if "@" in parsed.netloc:
        reasons.append("Contains '@' to disguise the real address")
    if host.count("-") >= 3:
        reasons.append("Domain has many hyphens")
    if host.count(".") >= 4:
        reasons.append("Too many subdomains")
    if len(clean) > 100:
        reasons.append("Unusually long link")
    return reasons


def find_urls(text):
    """Return a list of dicts: {url, reasons, dangerous}."""
    results = []
    for match in URL_REGEX.findall(text):
        url = match.rstrip(".,;:!?)\"'")
        reasons = check_url(url)
        results.append({"url": url, "reasons": reasons, "dangerous": bool(reasons)})
    return results


def analyze_security(text, model_prediction=None):
    """
    Main function. Returns a dictionary ready to send as JSON to the website.

    model_prediction: "Phishing" or "Legitimate" from Member 2's model (optional).
    """
    text = (text or "").strip()
    if not text:
        return {"error": "Please enter a message to analyze."}

    keywords = find_keywords(text)
    urls = find_urls(text)
    bad_urls = [u for u in urls if u["dangerous"]]

    # Simple risk score (0-100)
    score = min(len(keywords) * 10, 40)
    score += min(len(bad_urls) * 25, 50)
    if urls and not bad_urls:
        score += 5
    if model_prediction and model_prediction.lower() == "phishing":
        score += 30
    score = min(score, 100)

    if score >= 60:
        level = "High"
    elif score >= 30:
        level = "Medium"
    else:
        level = "Low"

    # Indicators list (what the website shows)
    indicators = [kw.capitalize() for kw in keywords]
    for u in bad_urls:
        indicators.append("Suspicious URL: " + u["url"])

    # Warnings
    warnings = []
    if bad_urls:
        warnings.append("Do not click links in this message.")
    if any(k in keywords for k in ("password", "otp", "pin", "cvv", "ssn", "credit card")):
        warnings.append("Never share your password, OTP or card details through a message.")
    if any(k in keywords for k in ("urgent", "immediately", "act now", "expire", "expires", "suspended", "locked", "blocked")):
        warnings.append("Scammers create fake urgency. Pause and verify with the official source.")
    if not warnings and level != "Low":
        warnings.append("Be careful. Verify the sender before replying.")

    # Short explanation
    parts = []
    if model_prediction:
        parts.append("The AI model classified this message as " + model_prediction + ".")
    if keywords:
        parts.append("It contains suspicious words: " + ", ".join(keywords[:5]) + ".")
    if bad_urls:
        parts.append("It contains " + str(len(bad_urls)) + " suspicious link(s).")
    if not keywords and not bad_urls:
        parts.append("No suspicious words or links were found.")
    explanation = " ".join(parts)

    return {
        "risk_level": level,
        "risk_score": score,
        "suspicious_keywords": keywords,
        "urls": urls,
        "indicators": indicators,
        "warnings": warnings,
        "explanation": explanation,
    }


if __name__ == "__main__":
    demo = "URGENT! Verify your bank password now: http://secure-login.bank-update.xyz/verify"
    import json
    print(json.dumps(analyze_security(demo, "Phishing"), indent=2))
