"""Combine signals into a single risk score + verdict.

A naive sum double-counts *correlated* evidence: three reputation sources
(Safe Browsing + blocklist + ML) firing on the same bad link are really one
piece of evidence, not three, yet a sum stacks them and inflates the score —
the main driver of false positives.

Fix: group signals by the KIND of evidence they represent and combine each
group with diminishing returns (the strongest signal counts fully; additional
signals in the same group add only half their weight). Independent groups then
sum, because different kinds of evidence genuinely reinforce each other.

Signals whose code isn't in any group are summed normally (backward compatible).
"""
from app.schemas import Signal, AnalyzeResponse

# Signal codes grouped by the kind of evidence they represent.
SIGNAL_GROUPS = {
    "reputation": {"safe_browsing", "blocklist", "ml_url"},
    "impersonation": {"domain_mismatch", "lookalike", "homograph", "reply_to_mismatch", "brand_in_domain",
                      "sender_name_impersonation", "sender_first_contact"},
    "content": {"urgency", "ml_email"},
    # What the email asks you to do. Several asks in one email (pay + keep it
    # secret) are one scam pattern, so they diminish like any other group.
    "request": {"ask_bank_change", "ask_gift_cards", "ask_payment",
                "ask_credentials", "ask_qr_code", "ask_secrecy"},
    "technical": {"ip_url", "high_entropy", "redirect", "new_domain"},
}
_CODE_TO_GROUP = {code: g for g, codes in SIGNAL_GROUPS.items() for code in codes}

# Extra signals in the same group beyond the strongest count at this fraction.
_DIMINISH = 0.5

# ML models over-score ordinary transactional mail and first-party links (see
# backend/ml/evaluate.py). On their own they are a hint, not evidence: unless a
# non-ML signal also fired, their weight is scaled down so ML alone can't make
# an email Suspicious.
_ML_CODES = {"ml_url", "ml_email"}
_UNCORROBORATED_ML = 0.3


def _group_contribution(weights: list[int]) -> float:
    """Strongest weight counts fully; the rest at a diminished rate."""
    if not weights:
        return 0.0
    ordered = sorted(weights, reverse=True)
    return ordered[0] + _DIMINISH * sum(ordered[1:])


def _scoring_weights(signals: list[Signal]) -> dict[str, float]:
    """One weight per signal code: the same rule firing on five links of one
    email is one piece of evidence, not five."""
    best: dict[str, float] = {}
    for s in signals:
        best[s.code] = max(best.get(s.code, 0), s.weight)
    corroborated = any(code not in _ML_CODES and w > 0 for code, w in best.items())
    if not corroborated:
        best = {c: w * _UNCORROBORATED_ML if c in _ML_CODES else w for c, w in best.items()}
    return best


def score_signal(signals: list[Signal]) -> AnalyzeResponse:
    grouped: dict[str, list[float]] = {}
    ungrouped_total = 0.0
    for code, weight in _scoring_weights(signals).items():
        group = _CODE_TO_GROUP.get(code)
        if group is None:
            ungrouped_total += weight
        else:
            grouped.setdefault(group, []).append(weight)

    total = ungrouped_total + sum(_group_contribution(w) for w in grouped.values())
    score = int(min(round(total), 100))

    verdict = "Safe" if score < 30 else "Suspicious" if score < 70 else "Dangerous"
    return AnalyzeResponse(score=score, verdict=verdict, signals=signals)
