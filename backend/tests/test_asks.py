from app.asks import check_requested_action
from tests.test_heuristics import make_email


def codes(body, subject="Hello"):
    return {s.code for s in check_requested_action(make_email(subject=subject, body_text=body))}


def test_bank_change_without_any_link():
    # Classic BEC: no URL at all, so link-based checks see nothing.
    assert "ask_bank_change" in codes("Please note our new bank details for all future invoices.")


def test_gift_cards_and_secrecy():
    c = codes("I need you to buy 5 Apple gift cards today. Keep this confidential, I'm in a meeting and can't talk.")
    assert {"ask_gift_cards", "ask_secrecy"} <= c


def test_credentials_and_qr():
    assert "ask_credentials" in codes("Verify your account to avoid suspension.")
    assert "ask_qr_code" in codes("Scan the QR code below to re-enable MFA.")


def test_ordinary_email_asks_nothing():
    assert codes("Hi! Lunch on Friday? I found a new place near the office.") == set()


def test_newsletter_mentioning_payment_page_is_not_bank_change():
    assert "ask_bank_change" not in codes("Our pricing page has been updated with new plans.")


def test_stacked_secrecy_cues_are_high():
    from app.asks import check_requested_action
    from app.schemas import EmailIn
    email = EmailIn(sender="ceo@x.net", subject="Are you available?", body_text=(
        "Handle a task for me discreetly. Reply with your cell number. "
        "I cannot take calls."))
    sig = next(s for s in check_requested_action(email) if s.code == "ask_secrecy")
    assert sig.weight == 40 and sig.severity == "high"


def test_single_secrecy_cue_stays_medium():
    from app.asks import check_requested_action
    from app.schemas import EmailIn
    email = EmailIn(sender="a@x.com", subject="Today", body_text="I can't take calls today, email me instead.")
    sig = next(s for s in check_requested_action(email) if s.code == "ask_secrecy")
    assert sig.weight == 25
