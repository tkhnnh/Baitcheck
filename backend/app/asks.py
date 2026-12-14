"""What is this email asking you to DO?

Business-email-compromise and invoice/gift-card scams often contain no
malicious link or attachment, so link-based tools see nothing. What they always
contain is a *request*: pay this, change those bank details, buy gift cards,
sign in, scan this QR code. Naming the request plainly, together with the safe
way to check it, helps the user even when no other signal fires.

Each detected ask becomes a signal whose code starts with "ask_", so the
extension can show it in its own "What this email asks" section.
"""
import re

from app.schemas import EmailIn, Signal

# (code, patterns, weight, severity, plain-language message incl. safe next step)
_ASKS = [
    (
        "ask_bank_change",
        [r"\b(new|updated?|changed?)\s+(bank|banking|account|payment|wire|remittance)\s+(details|information|info|instructions)",
         r"\bchange (of|in) (bank|banking|account) details",
         r"\b(update|change)\s+(our|my|the)\s+(bank|banking)\b"],
        35, "high",
        "Asks you to use new or changed bank/payment details. Confirm by phone, "
        "using a number you already have, before paying.",
    ),
    (
        "ask_gift_cards",
        [r"\b(buy|purchase|get|pick up|send)\b.{0,40}\bgift\s?cards?\b",
         r"\b(itunes|apple|google play|steam|amazon)\s+(gift\s?)?cards?\b.{0,60}\b(codes?|pictures?|photos?)\b",
         r"\bscratch (off )?the (back|code)"],
        35, "high",
        "Asks for gift cards. Real employers, banks and agencies never ask to be paid in gift cards.",
    ),
    (
        "ask_payment",
        [r"\b(wire|bank)\s+transfer\b", r"\bmake (a |the )?payment\b", r"\b(pay|settle) (the |this |your )?(invoice|balance|outstanding)",
         r"\bpayment (is )?(overdue|due today|required)\b",
         r"\b(send|pay|transfer|deposit)\b.{0,40}\b(bitcoin|btc|crypto(currency)?|usdt)\b",
         r"\b(bitcoin|btc|crypto) (wallet )?address\b"],
        15, "medium",
        "Asks you to send money. Check the request through a channel you already trust, not this email.",
    ),
    (
        "ask_credentials",
        [r"\b(verify|verifying|confirm|confirming|validate|update)\s+(your\s+)?(account|password|login|credentials|identity)\b",
         r"\b(card number|cvv|pin)\b.{0,40}\b(verify|confirm|enter|provide)|\b(verify|verifying|confirm|enter|provide)\b.{0,60}\b(card number|cvv|pin)\b",
         r"\bsign[- ]?in required\b",
         r"\b(sign|log)\s?in to (avoid|prevent|keep|restore)", r"\breset your password\b",
         r"\b(enter|provide|send)\s+(your\s+)?(password|pin|one[- ]time code|otp|verification code)\b"],
        15, "medium",
        "Asks you to sign in or confirm account details. Open the site yourself instead of using the email's link.",
    ),
    (
        "ask_qr_code",
        [r"\bscan (the|this|below|attached)?\s*qr\b", r"\bqr[- ]?code\b.{0,60}\b(verify|authenticat|mfa|2fa|re-?enable|sign in|log ?in|account|password)",
         r"\b(verify|authenticat|mfa|2fa|re-?enable|account|password)\b.{0,60}\bqr[- ]?code\b"],
        25, "medium",
        "Asks you to scan a QR code. QR codes hide where they lead; open the site yourself instead.",
    ),
    (
        "ask_secrecy",
        [r"\b(keep (this|it) (confidential|between us|private)|don'?t (tell|mention|share) (this|it|anyone))\b",
         r"\b(can'?t|cannot|unable to) (talk|call|take (phone )?calls)\b",
         r"\b(handle|do) (this|it|a task)? ?(quickly and )?discreetly\b",
         r"\b(reply|text|send) (me )?(with )?your (cell|mobile|phone|personal) (phone )?number\b"],
        25, "medium",
        "Asks you to keep this secret or avoid calling. Scammers do this to stop you checking with anyone.",
    ),
]

_COMPILED = [
    (code, [re.compile(p, re.IGNORECASE) for p in patterns], weight, severity, message)
    for code, patterns, weight, severity, message in _ASKS
]


# Requested sign-in mail ("you asked to reset your password; if you didn't,
# ignore this") is the legitimate twin of a credential lure.
_SELF_REQUESTED = re.compile(
    r"\b(if you did(n'?t| not) (request|make|ask)|you (recently )?requested|you asked (us )?to|ignore this (e-?mail|message))\b",
    re.IGNORECASE)


def check_requested_action(email: EmailIn) -> list[Signal]:
    text = f"{email.subject}\n{email.body_text}"
    self_requested = bool(_SELF_REQUESTED.search(text))
    signals = []
    for code, patterns, weight, severity, message in _COMPILED:
        if code == "ask_credentials" and self_requested:
            continue
        hits = sum(1 for p in patterns if p.search(text))
        if not hits:
            continue
        # Several secrecy cues together ("handle this discreetly", "can't take
        # calls", "text me your cell") are the classic CEO-fraud opener, which
        # often has no link or attachment at all.
        if code == "ask_secrecy" and hits >= 2:
            signals.append(Signal(code=code, message=message, weight=40, severity="high"))
        else:
            signals.append(Signal(code=code, message=message, weight=weight, severity=severity))
    return signals
