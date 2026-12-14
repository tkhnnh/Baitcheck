from app.schemas import (EmailIn, Signal)
import tldextract
import difflib
import re
import math
from collections import Counter

URGENCY_PHRASES = [
    "verify your account",
    "account suspended",
    "within 24 hours",
    "act now",
    "confirm your password",
    "will be disabled",
    "will be suspended",
    "will be closed",
    "has been suspended",
    "by end of day",
    "final notice",
]

PROTECTED_BRANDS = [
    "paypal.com", "microsoft.com", "google.com", "apple.com",
    "amazon.com", "netflix.com", "facebook.com", "instagram.com",
    "chase.com", "wellsfargo.com", "bankofamerica.com",
]

IP_URL_PATTERN = re.compile(r"https?://\d{1,3}(\.\d{1,3}){3}")

# Email service providers / click-tracking platforms: links legitimately point
# here even when the sender is a different domain, so don't flag as mismatches.
KNOWN_ESP_DOMAINS = {
    "beehiiv.com",
    "beehiivstatus.com",
    "list-manage.com",     # Mailchimp
    "mcusercontent.com",   # Mailchimp
    "sendgrid.net",
    "mailgun.org",
    "rs6.net",             # Constant Contact
    "substack.com",
    "cmail19.com",         # Campaign Monitor (varies: cmailNN.com)
    "hubspotlinks.com",
    "klaviyomail.com",
    "sparkpostmail.com",
    "awstrack.me",         # Amazon SES click/open tracking
    "amazonses.com",
    "sendgrid.com",
    "mailchimp.com",
    "mailchimpapp.net",
    "sfmc-content.com",    # Salesforce Marketing Cloud
    "exct.net",            # Salesforce Marketing Cloud (ExactTarget)
    "sparkpost.com",
    "mandrillapp.com",
    "customeriomail.com",
    "brevo.com",           # (Sendinblue)
    "sendinblue.com",
    "hubspotemail.net",
    "shopifyemail.com",
    "mktomail.com",        # Marketo
    "intercom-mail.com",
    "postmarkapp.com",
}

# Domains one organization legitimately uses interchangeably.
BRAND_FAMILIES = [
    {"microsoft.com", "live.com", "microsoftonline.com", "office.com", "outlook.com", "azure.com"},
    {"google.com", "googleusercontent.com", "gmail.com", "youtube.com"},
    {"amazon.com", "amazonaws.com", "aws.amazon.com", "a2z.com"},
    {"apple.com", "icloud.com"},
    {"meta.com", "facebook.com", "facebookmail.com", "instagram.com"},
]


def same_organization(a: str, b: str) -> bool:
    return a == b or any(a in fam and b in fam for fam in BRAND_FAMILIES)

# Major legitimate destinations newsletters routinely link to. A mismatch
# against these is not evidence of phishing on its own.
TRUSTED_LINK_DOMAINS = {
    "google.com",
    "apple.com",
    "microsoft.com",
    "youtube.com",
    "facebook.com",
    "instagram.com",
    "twitter.com",
    "x.com",
    "linkedin.com",
    "apps.apple.com",
    "play.google.com",
    # Meeting / scheduling links that ordinary invites point to.
    "zoom.us",
    "calendly.com",
    "webex.com",
}

# Brand names attackers embed in look-official domains
# ("chase-secure-alerts.net", "zoom-us-invite.com"). Distinct from typosquats.
BRAND_TOKENS = {
    "paypal", "microsoft", "office365", "outlook", "google", "apple", "icloud",
    "amazon", "netflix", "facebook", "instagram", "chase", "wellsfargo",
    "bankofamerica", "zoom", "docusign", "dropbox", "linkedin", "fedex", "dhl",
    "usps", "coinbase", "binance",
}

# Domains check_domain_mismatch should never flag as a mismatch.
MISMATCH_ALLOWLIST = KNOWN_ESP_DOMAINS | TRUSTED_LINK_DOMAINS

def check_urgency(email: EmailIn) -> list[Signal]:
    signals = []
    text = (email.subject + " " + email.body_text).lower()
    for phrase in URGENCY_PHRASES:
        if phrase in text:
            signals.append(Signal(code="urgency",message=f"Urgent-action language: '{phrase}'",weight=20, severity="medium",))
    
    return signals   

def registered_domain(value: str) -> str:
    ext = tldextract.extract(value)
    return f"{ext.domain}.{ext.suffix}".lower()

def sender_domain_of(header: str) -> str | None:
    if not header or "@" not in header:
        return None
    address = header.split('@')[1].strip('>')
    dom = registered_domain(address)
    return dom if "." in dom else None

def check_domain_mismatch(email: EmailIn) -> list[Signal]:
    signals = []
    
    if not email.urls:
        return []
    
    if '@' not in email.sender:
        return []
    
    sender_domain = sender_domain_of(email.sender)
    
    if not sender_domain or "." not in sender_domain:
        return []
    # Sent through an email platform on a merchant's behalf (e.g. Shopify,
    # HubSpot): links to the merchant's own site are expected.
    if sender_domain in KNOWN_ESP_DOMAINS:
        return []

    flagged = set() 
    for url in email.urls:
        link_domain = registered_domain(url)
        if link_domain in MISMATCH_ALLOWLIST:
            continue
        if not same_organization(link_domain, sender_domain) and link_domain not in flagged:
            flagged.add(link_domain)
            signals.append(Signal(
                    code="domain_mismatch",
                    message=f"Link domain '{link_domain}' differs from sender '{sender_domain}'",
                    weight=35,
                    severity="high",))
    
    return signals

def _brand_in_domain(domain: str) -> str | None:
    """Brand token embedded in a hyphenated label that isn't the brand's own,
    e.g. 'chase-secure-alerts.net' -> 'chase'. Returns the brand or None."""
    label = domain.split(".")[0]
    tokens = label.split("-")
    if len(tokens) < 2:
        return None
    return next((t for t in tokens if t in BRAND_TOKENS), None)


def check_brand_impersonation(email: EmailIn) -> list[Signal]:
    signals = []
    candidates = []
    sender_domain = sender_domain_of(email.sender) if "@" in email.sender else None
    if sender_domain:
        candidates.append(("Sender", sender_domain))
    candidates += [("Link", registered_domain(u)) for u in email.urls]
    seen = set()
    for where, domain in candidates:
        brand = _brand_in_domain(domain)
        if brand and domain not in seen:
            seen.add(domain)
            signals.append(Signal(
                code="brand_in_domain",
                message=f"{where} domain '{domain}' uses the name '{brand}' but isn't {brand}'s own domain",
                weight=35,
                severity="high",
            ))
    return signals


def check_lookalike(email: EmailIn) -> list[Signal]:
    signals = []
    flagged = set()
    for url in email.urls:
        domain = registered_domain(url)
        match = difflib.get_close_matches(domain, PROTECTED_BRANDS, n=1, cutoff=0.8)
        if match and match[0] != domain and match[0] not in flagged:
            flagged.add(match[0])
            signals.append(Signal(
                code="lookalike",
                message=f"Domain '{domain}' looks like '{match[0]}'",
                weight=40,
                severity="high",
            ))
        
        
        if "xn--" in domain and domain not in flagged:
            flagged.add(domain)
            signals.append(Signal(
            code="homograph",
            message=f"Domain '{domain}' uses punycode (possible homograph attack)",
            weight=35,
            severity="high",
        ))
            
    return signals

def check_ip_url(email: EmailIn)-> list[Signal]:
    signals = []
    flagged = set()
    for url in email.urls:
        match = IP_URL_PATTERN.search(url)
        if match:
            ip = match.group()
            if ip not in flagged:
                flagged.add(ip)
                signals.append(Signal(code="ip_url", message=f"Link uses a raw IP address instead of a domain: {url}", weight=30, severity="high",))
    
    return signals


def check_reply_to(email:EmailIn) -> list[Signal]:
    signals = []
    from_domain = sender_domain_of(email.sender)
    reply_domain = sender_domain_of(email.reply_to)
    if from_domain and reply_domain and from_domain != reply_domain:
        signals.append(Signal(
            code="reply_to_mismatch",
            message=f"Reply-To domain '{reply_domain}' differs from sender '{from_domain}'",
            weight=25,
            severity="medium",
        ))
        
    return signals


# Entropy = the average number of bits needed to describe the next character of the string
def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum(
        (c/length) * math.log2(c/ length)
        for c in counts.values()
    )
    
def check_url_entropy(email: EmailIn) -> list[Signal]:
    signals = []
    flagged = set()
    for url in email.urls:
        domain = registered_domain(url)
        entropy = shannon_entropy(domain)
        if entropy > 3.5 and domain not in flagged:
            flagged.add(entropy)
            signals.append(Signal(code="high_entropy", message=f"Link domain '{domain}' looks random (entropy {entropy:.2f})", weight=15,severity="low",))    
    return signals