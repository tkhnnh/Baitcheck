from app.schemas import (Signal, AnalyzeResponse)
from app.scoring import (score_signal)

def sig(weight):
    """Helper: to build a signature with cusomizable weight"""
    return Signal(code="test", message="x", weight=weight, severity="low")

def test_scoring_with_empty_list():
    result = score_signal([])
    assert result.score ==0
    assert result.verdict == "Safe"
    assert result.signals == []
    
def test_below_threshold():
    result = score_signal([sig(20)])
    assert result.score == 20
    assert result.verdict == "Safe"
    
def test_boundary_at_30():
    result = score_signal([sig(30)])
    assert result.score == 30
    assert result.verdict == "Suspicious"
    
def test_boundary_at_mid_range():
    result = score_signal([sig(40)])
    assert result.verdict == "Suspicious"
    
def test_boundary_at_70():
    result = score_signal([sig(70)])
    assert result.score == 70
    assert result.verdict == "Dangerous"
    
def test_cap_at_100():
    # Distinct codes from independent groups (same-code repeats count once).
    result = score_signal([_sig("safe_browsing", 50), _sig("lookalike", 50), _sig("ip_url", 50)])
    assert result.score == 100
    assert result.verdict == "Dangerous"
    
def test_signals_pass_through():
    result = score_signal([sig(4), sig(10)])
    assert len(result.signals) == 2

def _sig(code, weight):
    return Signal(code=code, message="x", weight=weight, severity="high")


def test_correlated_signals_get_diminished():
    # Two reputation signals: strongest full + half the other (50 + 0.5*40 = 70),
    # not the naive sum of 90.
    result = score_signal([_sig("safe_browsing", 50), _sig("ml_url", 40)])
    assert result.score == 70


def test_independent_groups_sum():
    # Different evidence types reinforce: reputation 50 + content 20 = 70.
    result = score_signal([_sig("safe_browsing", 50), _sig("urgency", 20)])
    assert result.score == 70


def test_same_code_counts_once():
    # One rule firing on five links of an email is one piece of evidence.
    assert score_signal([_sig("domain_mismatch", 35)] * 5).score == 35


def test_uncorroborated_ml_cannot_flag_alone():
    result = score_signal([_sig("ml_url", 45), _sig("ml_email", 40)])
    assert result.verdict == "Safe"


def test_ml_counts_fully_when_corroborated():
    result = score_signal([_sig("ml_url", 45), _sig("lookalike", 40)])
    assert result.score == 85
