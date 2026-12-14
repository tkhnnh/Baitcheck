"""Serve the trained phishing-URL model as a detection signal.

Loads the LightGBM booster once at import. If the model file is missing or
fails to load, the model is disabled and check_ml_url returns [] — the app
still runs on the other signals.
"""
from pathlib import Path

import lightgbm as lgb

from app.schemas import EmailIn, Signal
from app.heuristics import registered_domain, sender_domain_of, same_organization, MISMATCH_ALLOWLIST
from app.ml_features import extract_features

MODEL_PATH = Path(__file__).parent / "ml_model.txt"

# Probability thresholds for turning a model score into a signal. Kept high
# because the model is still imperfect on real-world URLs; only fire when
# confident, so it corroborates rather than dominates.
_HIGH = 0.90
_MEDIUM = 0.70
_MAX_URLS = 15

try:
    # Load via text: read_text() normalizes CRLF line endings (git autocrlf on
    # Windows), which LightGBM's file parser rejects as a corrupt model.
    _model = lgb.Booster(model_str=MODEL_PATH.read_text(encoding="utf-8"))
except Exception:  # noqa: BLE001 - any load failure disables ML gracefully
    _model = None


def _predict(url: str) -> float:
    """Phishing probability for one URL (0..1)."""
    features = [extract_features(url)]
    return float(_model.predict(features)[0])


def check_ml_url(email: EmailIn) -> list[Signal]:
    if _model is None or not email.urls:
        return []

    signals = []
    flagged = set()
    sender_domain = sender_domain_of(email.sender) if "@" in email.sender else None
    for url in email.urls[:_MAX_URLS]:
        domain = registered_domain(url)
        if domain in flagged:
            continue
        # Don't ML-score known email-platform / big-brand domains: their
        # tracking wrappers look random and the model over-scores them.
        if domain in MISMATCH_ALLOWLIST:
            continue
        # The sender's own site: a phisher who controls the sending domain is
        # caught by reputation/age checks, not by how its URLs look.
        if sender_domain and same_organization(domain, sender_domain):
            continue
        prob = _predict(url)
        if prob < _MEDIUM:
            continue
        flagged.add(domain)
        severity = "high" if prob >= _HIGH else "medium"
        weight = 45 if prob >= _HIGH else 25
        signals.append(Signal(
            code="ml_url",
            message=f"Machine-learning model rates '{domain}' {int(prob * 100)}% likely phishing",
            weight=weight,
            severity=severity,
        ))
    return signals
