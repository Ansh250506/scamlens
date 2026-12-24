"""Deterministic scam-signal engine for ScamLens.

Pure Python, no AWS dependencies, so it can be unit-tested offline and used as
a safety net when the model is unavailable. Each signal has a weight; the sum
becomes a 0-100 rule score.
"""
import re
from urllib.parse import urlparse

URL_RE = re.compile(r"(?i)(?<![@\w.-])((?:https?://|www\.)[^\s<>\"']+|(?:bit\.ly|t\.co|goo\.gl|is\.gd|cutt\.ly|rb\.gy|shorturl\.at|tiny\.cc|ow\.ly|rebrand\.ly|wa\.me|t\.me)/[^\s<>\"']+|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|in|co|net|org|xyz|top|info|live|online|site|click|link|cc|vip|shop|icu|club)\b(?:/[^\s<>\"']*)?)")

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy",
    "shorturl.at", "tiny.cc", "ow.ly", "rebrand.ly", "wa.me",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "link", "icu", "vip", "live", "online", "site",
    "shop", "club", "cc", "info", "buzz", "work", "support",
}

# Brands scammers impersonate, with the legitimate registrable domains.
BRANDS = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "axis": {"axisbank.com"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "google": {"google.com", "google.co.in"},
    "amazon": {"amazon.in", "amazon.com"},
    "flipkart": {"flipkart.com"},
    "irctc": {"irctc.co.in"},
    "aadhaar": {"uidai.gov.in"},
    "uidai": {"uidai.gov.in"},
    "incometax": {"incometax.gov.in"},
    "epfo": {"epfindia.gov.in"},
    "jio": {"jio.com"},
    "airtel": {"airtel.in"},
    "netflix": {"netflix.com"},
    "whatsapp": {"whatsapp.com"},
}

# (name, weight, compiled regex, explanation). Weights are additive.
PATTERNS = [
    ("urgency", 12, re.compile(r"(?i)\b(urgent(ly)?|immediately|within\s+\d+\s*(hours?|hrs?|minutes?|mins?)|last\s+chance|expires?\s+(today|soon|in)|act\s+now|hurry|today\s+only|final\s+(notice|warning|reminder))\b"),
     "Creates artificial urgency to stop you thinking"),
    ("account_threat", 18, re.compile(r"(?i)\b(account|a/c|card|sim|number|wallet|upi|pan|aadhaar|aadhar)\b.{0,40}\b(blocked|suspended|deactivated|frozen|closed|disconnected|will\s+be\s+(blocked|suspended|closed))\b|\b(blocked|suspended|deactivated)\b.{0,30}\b(account|a/c|card|sim)\b|\b(account|khata|card|sim)\b.{0,30}\b(band|block|suspend)\s+ho\s+(jayega|jaayega|jayegi|jaegi|jaega)\b"),
     "Threatens to block or suspend your account or service"),
    ("kyc_update", 20, re.compile(r"(?i)\b(kyc|re-?kyc|update\s+(your\s+)?(pan|aadhaar|aadhar|kyc|details)|verify\s+(your\s+)?(account|identity|details|kyc)|link\s+(your\s+)?(pan|aadhaar|aadhar)|kyc\s+(update\s+)?kar(ein|o|e)\b)"),
     "KYC/PAN/Aadhaar update request, a very common phishing hook"),
    ("credential_request", 24, re.compile(r"(?i)\b(share|send|enter|provide|tell|confirm|give)\b.{0,30}\b(otp|pin|cvv|password|passcode|card\s+number|upi\s*pin|mpin|atm\s+pin)\b|\bonly\s+otp\b|\b(otp|cvv|upi\s*pin|mpin)\b.{0,25}\b(share|send|enter|provide)\b"),
     "Asks for an OTP, PIN, CVV or password. Legitimate organisations never do this"),
    ("prize_lottery", 22, re.compile(r"(?i)\b(you\s+(have\s+)?(won|win|been\s+selected|are\s+selected)|lottery|lucky\s+(draw|winner)|prize|jackpot|reward\s+points?\s+(expire|worth)|cashback\s+of|claim\s+your\s+(prize|reward|gift))\b"),
     "Prize, lottery or reward claim you never entered"),
    ("advance_fee", 22, re.compile(r"(?i)\b(registration\s+fee|processing\s+fee|security\s+deposit|refundable\s+(deposit|fee)|pay\s+(a\s+)?(small\s+)?(fee|amount|charges?)|customs\s+(duty|charges?)|release\s+fee|insurance\s+fee|training\s+(kit|fee))\b"),
     "Asks for an upfront fee before delivering money, a job or a parcel"),
    ("easy_money_job", 32, re.compile(r"(?i)(work\s+from\s+home|part[\s-]?time\s+job|earn\s+(rs\.?|inr|₹)?\s*[\d,]+\s*(/|per|a)\s*(day|daily|hour|week)|daily\s+(income|payout|payment)|like\s+(and\s+)?(subscribe|youtube\s+videos?)|rate\s+(hotels?|products?|movies?)|no\s+(experience|interview|investment)\s+(needed|required)|\bgraphic\s+designing\s+job\b|task[\s-]?based\s+(job|work|income))"),
     "Unrealistic easy-money job offer (a classic task-scam setup)"),
    ("investment_scam", 30, re.compile(r"(?i)(guaranteed\s+(returns?|profit)|double\s+your\s+money|\d{2,3}\s*%\s*(returns?|profit)\s*(daily|weekly|monthly|per\s+(day|week|month))|insider\s+(tip|trading)|vip\s+(group|signals?)|crypto\s+(giveaway|trading\s+group)|sure[\s-]?shot|stock\s+tips?\s+(group|channel))"),
     "Guaranteed or unrealistic investment returns"),
    ("upi_refund", 20, re.compile(r"(?i)(refund|cashback|money\s+back).{0,60}(scan|qr|collect\s+request|approve|accept\s+the\s+request|enter\s+(your\s+)?(upi\s*)?pin)|(scan|qr).{0,40}(receive|get)\s+(money|payment)|collect\s+request"),
     "Tricks you into approving a UPI collect request or scanning a QR to 'receive' money"),
    ("authority_threat", 35, re.compile(r"(?i)(digital\s+arrest|cbi|ed\s+officer|narcotics|customs\s+department|cyber\s+(crime|cell)\s+(police|branch)|trai\s+(will|has)|arrest\s+warrant|court\s+(notice|summons)|your\s+(sim|number)\s+(is|has\s+been)\s+(used|involved)|parcel\s+(contains|seized|held)|fedex.{0,40}(illegal|seiz|drugs|passport))"),
     "Impersonates police, customs or a regulator to frighten you"),
    ("electricity_utility", 30, re.compile(r"(?i)(electricity|power|bijli|gas\s+connection|water)\s+(bill|connection|supply).{0,60}(disconnect|cut|tonight|today|unpaid)|(disconnect|cut).{0,40}(electricity|power|bijli)"),
     "Fake utility-disconnection threat"),
    ("delivery_fee", 22, re.compile(r"(?i)(package|parcel|courier|shipment|delivery).{0,60}(address\s+(incomplete|invalid)|could\s+not\s+be\s+delivered|failed|on\s+hold|re-?schedul|pay\s+(rs|inr|₹)?\s*\d+)"),
     "Fake courier 'delivery failed / address issue' hook"),
    ("remote_access", 35, re.compile(r"(?i)\b(anydesk|teamviewer|quicksupport|ammyy|rustdesk)\b|install\s+(this\s+)?(app|apk)|download\s+(the\s+)?(apk|app)\s+(from|using|via)"),
     "Pushes remote-access tools or sideloaded APK files"),
    ("secrecy", 12, re.compile(r"(?i)\b(do\s+not|don'?t|never)\s+(tell|share|inform|disclose|discuss)\b.{0,40}\b(anyone|family|bank|police|friends)\b|keep\s+this\s+(secret|confidential)|confidential\s+matter"),
     "Tells you to keep it secret, which is how scammers isolate victims"),
    ("generic_greeting", 5, re.compile(r"(?i)^\s*(dear\s+(customer|user|sir|madam|valued\s+(customer|user)|account\s+holder)|hello\s+(customer|user|sir/madam))\b"),
     "Generic greeting instead of your name"),
    ("whatsapp_move", 10, re.compile(r"(?i)(contact|message|chat|text)\s+(us\s+|me\s+|hr\s+|him\s+|her\s+)?(on|via|at)\s+(whatsapp|telegram)|join\s+(our\s+)?(telegram|whatsapp)\s+(group|channel)|t\.me/|wa\.me/"),
     "Moves the conversation to WhatsApp/Telegram, away from official channels"),
]

# Signals that slightly lower suspicion. They never clear a message on their own.
LEGIT_HINTS = [
    ("transaction_alert_no_link", re.compile(r"(?i)\b(debited|credited)\b.{0,50}\b(a/c|account|acct)\b.{0,60}\b(avl|avail|bal|balance|ref)\b")),
    ("otp_do_not_share", re.compile(r"(?i)(do\s+not|don'?t|never)\s+share\s+(this\s+)?(otp|code|pin)|is\s+your\s+(otp|one[\s-]?time|verification\s+code)")),
]


# Phrases that *warn against* sharing secrets look like credential requests to a
# naive regex. Strip them before matching credential/secrecy patterns.
NEGATED_RES = [
    re.compile(r"(?i)\b(do\s+not|don'?t|never|not)\s+(to\s+)?(share|disclose|give|reveal|send|tell)\b[^.\n]{0,40}\b(otp|pin|cvv|password|passcode|code)\b[^.\n]{0,40}"),
    re.compile(r"(?i)\b(never|does\s+not|doesn'?t|will\s+not|won'?t)\s+ask(s)?\b[^.\n]{0,60}"),
]
NEGATION_SENSITIVE = {"credential_request", "secrecy"}


def strip_negated(text):
    for rx in NEGATED_RES:
        text = rx.sub(" ", text)
    return text


def registrable_domain(host):
    """Cheap eTLD+1 extraction good enough for the Indian TLDs we care about."""
    host = host.lower().strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    two_level = {"co.in", "gov.in", "nic.in", "org.in", "net.in", "ac.in", "bank.in", "co.uk"}
    if ".".join(parts[-2:]) in two_level:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def extract_urls(text):
    urls = []
    for m in URL_RE.finditer(text):
        u = m.group(1).rstrip(".,;:)!?]")
        if "@" in u and "/" not in u:
            continue  # looks like an email address
        urls.append(u)
    # de-dup preserving order
    seen, out = set(), []
    for u in urls:
        if u.lower() not in seen:
            seen.add(u.lower())
            out.append(u)
    return out


def analyse_url(url):
    """Return (list of findings, weight) for one URL."""
    findings = []
    weight = 0
    raw = url if re.match(r"(?i)^https?://", url) else "http://" + url
    try:
        p = urlparse(raw)
    except ValueError:
        return [{"type": "malformed_url", "detail": f"Malformed URL: {url}"}], 10
    host = (p.hostname or "").lower()
    if not host:
        return findings, 0
    reg = registrable_domain(host)
    tld = host.rsplit(".", 1)[-1]

    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        findings.append({"type": "ip_url", "detail": f"Link uses a raw IP address ({host}) instead of a domain"})
        weight += 22
    if reg in SHORTENERS or host in SHORTENERS:
        findings.append({"type": "shortener", "detail": f"Shortened link ({host}) hides the real destination"})
        weight += 12
    if tld in SUSPICIOUS_TLDS:
        findings.append({"type": "suspicious_tld", "detail": f"Unusual domain ending .{tld}, heavily used in scams"})
        weight += 10
    if raw.lower().startswith("http://") and reg not in SHORTENERS:
        findings.append({"type": "no_https", "detail": "Link does not use HTTPS"})
        weight += 4
    if host.count("-") >= 2 or len(host) > 38:
        findings.append({"type": "long_hyphenated", "detail": f"Long or hyphen-heavy domain ({host}) is typical of throwaway phishing domains"})
        weight += 8
    if "xn--" in host:
        findings.append({"type": "punycode", "detail": "Domain uses punycode, a lookalike-character trick"})
        weight += 18
    if "@" in (p.netloc or ""):
        findings.append({"type": "userinfo_trick", "detail": "URL contains '@', which can disguise the real host"})
        weight += 18

    # Brand impersonation: brand name appears in host but registrable domain isn't official.
    brand_hit = False
    for brand, legit in BRANDS.items():
        if re.search(rf"(?<![a-z]){re.escape(brand)}(?![a-z])|{re.escape(brand)}", host) and reg not in legit:
            findings.append({"type": "brand_impersonation",
                             "detail": f"'{brand}' appears in {host} but the real site is {sorted(legit)[0]}"})
            weight += 28
            brand_hit = True
            break
    # Brand mentioned only in the *path* of an unrelated domain.
    if not brand_hit:
        path = (p.path or "").lower()
        for brand, legit in BRANDS.items():
            if brand in path and reg not in legit and reg not in SHORTENERS:
                findings.append({"type": "brand_in_path", "detail": f"Link to {reg} mentions '{brand}' in its path, which is not the official domain"})
                weight += 14
                break
    return findings, weight


def analyse(text):
    """Run all rule checks. Returns dict with rule_score (0-100) and signals."""
    text = text or ""
    signals = []
    score = 0

    stripped = strip_negated(text)
    for name, weight, rx, why in PATTERNS:
        m = rx.search(stripped if name in NEGATION_SENSITIVE else text)
        if m:
            signals.append({"type": name, "detail": why, "evidence": m.group(0)[:80]})
            score += weight

    urls = extract_urls(text)
    for u in urls:
        f, w = analyse_url(u)
        for item in f:
            item["evidence"] = u[:80]
        signals.extend(f)
        score += w

    # Cap the per-category stacking so a long message of one kind doesn't dominate.
    score = min(score, 100)

    # Near-conclusive combinations set a floor, applied identically in rules-only
    # mode and in the hybrid blend.
    types = {s["type"] for s in signals}
    floor = 0
    if "credential_request" in types:
        floor = max(floor, 70)
    if "brand_impersonation" in types and types & {"account_threat", "kyc_update", "urgency"}:
        floor = max(floor, 70)
    if "ip_url" in types and score >= 30:
        floor = max(floor, 65)

    legit = [name for name, rx in LEGIT_HINTS if rx.search(text)]
    if legit and not urls and score < 30:
        score = max(0, score - 8)

    effective = max(score, floor)
    return {
        "rule_score": effective,
        "raw_score": score,
        "floor": floor,
        "signals": signals,
        "urls": urls,
        "legit_hints": legit,
    }
