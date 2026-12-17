"""Unit tests for evidence fusion (:mod:`uniphish.core.scoring`).

``tests/core/test_engine.py`` checks scoring end to end through the engine; these tests
pin the maths itself: the damping series, polarity and category grouping, the clamp,
threshold boundaries, margin confidence, child propagation and the summary text.
"""

from __future__ import annotations

import math
import random

import pytest
from hypothesis import given
from hypothesis import strategies as st

from uniphish.analyzers import ml
from uniphish.core import scoring
from uniphish.core.config import get_settings
from uniphish.core.scoring import DECAY, LOGIT_CLAMP, PRIOR_LOGIT
from uniphish.core.types import Action, ArtifactKind, BrandMatch, Level, Signal, Verdict


def _sig(sid: str, weight: float, category: str = "url", confidence: float = 1.0) -> Signal:
    return Signal(id=sid, title=sid, weight=weight, category=category, confidence=confidence)


def _verdict(logit: float, level: Level, signals=(), brand=None) -> Verdict:
    risk = scoring.sigmoid(logit)
    return Verdict(
        kind=ArtifactKind.URL,
        target="https://x.test/",
        artifact_id="x",
        risk=risk,
        score=int(round(risk * 100)),
        logit=logit,
        level=level,
        action=Action.ALLOW,
        confidence=0.5,
        signals=list(signals),
        brand=brand,
    )


weights = st.floats(min_value=-8, max_value=8, allow_nan=False).filter(lambda w: abs(w) > 1e-3)
categories = st.sampled_from(["url", "brand", "ml", "page"])
signal_specs = st.lists(st.tuples(weights, categories), max_size=12)


def _signals(specs) -> list[Signal]:
    return [_sig(f"s{i}", w, c) for i, (w, c) in enumerate(specs)]


# --------------------------------------------------------------------------- link maths


def test_sigmoid_and_logit_are_inverse_and_overflow_safe():
    for p in (0.01, 0.12, 0.5, 0.85, 0.99):
        assert scoring.sigmoid(scoring.logit(p)) == pytest.approx(p)
    assert scoring.sigmoid(0) == 0.5
    assert scoring.sigmoid(1000) == 1.0
    assert scoring.sigmoid(-1000) == 0.0
    assert math.isfinite(scoring.logit(0.0)) and math.isfinite(scoring.logit(1.0))


# ------------------------------------------------------------------------------ damping


def test_correlated_signals_decay_geometrically():
    sigs = [_sig("a", 1.0), _sig("b", 1.0), _sig("c", 1.0)]
    total = scoring.apply_contributions(sigs)
    assert [s.contribution for s in sigs] == [1.0, DECAY, round(DECAY**2, 4)]
    assert total == pytest.approx(1 + DECAY + DECAY**2)


def test_strongest_signal_counts_fully_whatever_the_input_order():
    weak, strong = _sig("weak", 0.5), _sig("strong", 3.0)
    scoring.apply_contributions([weak, strong])
    assert strong.contribution == 3.0
    assert weak.contribution == pytest.approx(0.5 * DECAY)


def test_ranking_uses_weight_times_confidence():
    hedged = _sig("hedged", 4.0, confidence=0.25)  # effective 1.0
    sure = _sig("sure", 2.0)  # effective 2.0
    scoring.apply_contributions([hedged, sure])
    assert sure.contribution == 2.0
    assert hedged.contribution == pytest.approx(1.0 * DECAY)


def test_independent_categories_add_without_damping():
    sigs = [_sig("u", 1.0, "url"), _sig("b", 1.0, "brand"), _sig("p", 1.0, "page")]
    assert scoring.apply_contributions(sigs) == pytest.approx(3.0)


def test_malicious_and_benign_evidence_are_damped_separately():
    # Same category, opposite signs: each is the strongest of its own polarity.
    sigs = [_sig("bad", 2.0, "reputation"), _sig("good", -2.0, "reputation")]
    assert scoring.apply_contributions(sigs) == pytest.approx(0.0)
    assert {s.contribution for s in sigs} == {2.0, -2.0}


def test_many_weak_cues_cannot_add_up_to_proof():
    sigs = [_sig(f"w{i}", 1.0) for i in range(50)]
    assert scoring.apply_contributions(sigs) < 1.0 / (1.0 - DECAY)


@given(signal_specs)
def test_fusion_does_not_depend_on_signal_order(specs):
    shuffled = list(specs)
    random.Random(0).shuffle(shuffled)
    a = scoring.apply_contributions(_signals(specs))
    b = scoring.apply_contributions(_signals(shuffled))
    assert a == pytest.approx(b, abs=1e-9)


@given(signal_specs, weights, categories)
def test_new_evidence_moves_risk_only_in_its_own_direction(specs, w, cat):
    before = scoring.apply_contributions(_signals(specs))
    after = scoring.apply_contributions([*_signals(specs), _sig("new", w, cat)])
    if w > 0:
        assert after >= before - 1e-9
    else:
        assert after <= before + 1e-9


# ------------------------------------------------------------------------------- fusion


def test_no_evidence_returns_the_prior():
    out = scoring.fuse([])
    assert out["logit"] == PRIOR_LOGIT
    assert out["risk"] == pytest.approx(scoring.sigmoid(PRIOR_LOGIT), abs=1e-4)
    assert (out["level"], out["action"]) == (Level.BENIGN, Action.ALLOW)


@given(signal_specs)
def test_verdict_decomposes_exactly_into_contributions(specs):
    sigs = _signals(specs)
    out = scoring.fuse(sigs)
    unclamped = PRIOR_LOGIT + sum(s.contribution for s in sigs)
    expected = max(-LOGIT_CLAMP, min(LOGIT_CLAMP, unclamped))
    assert out["logit"] == pytest.approx(expected, abs=1e-3)  # contributions round to 1e-4
    # score comes from the exact risk, the reported risk is rounded to 4 places
    assert abs(out["score"] - 100 * out["risk"]) <= 0.51


def test_logit_is_clamped_both_ways():
    high = scoring.fuse([_sig(f"h{i}", 8.0, f"c{i}") for i in range(5)])
    low = scoring.fuse([_sig(f"l{i}", -8.0, f"c{i}") for i in range(5)])
    assert (high["logit"], high["score"]) == (LOGIT_CLAMP, 100)
    assert (low["logit"], low["score"]) == (-LOGIT_CLAMP, 0)
    assert 0.0 < scoring.sigmoid(-LOGIT_CLAMP) < scoring.sigmoid(LOGIT_CLAMP) < 1.0


# ---------------------------------------------------------------------- decision levels


def test_thresholds_are_inclusive():
    s = get_settings()
    assert scoring.decide(s.suspicious_threshold) == (Level.SUSPICIOUS, Action.WARN)
    assert scoring.decide(s.malicious_threshold) == (Level.MALICIOUS, Action.BLOCK)
    assert scoring.decide(s.suspicious_threshold - 1e-9) == (Level.BENIGN, Action.ALLOW)
    assert scoring.decide(s.malicious_threshold - 1e-9) == (Level.SUSPICIOUS, Action.WARN)


def test_custom_thresholds_are_respected():
    strict = get_settings().model_copy(
        update={"suspicious_threshold": 0.2, "malicious_threshold": 0.4}
    )
    assert scoring.decide(0.3, strict) == (Level.SUSPICIOUS, Action.WARN)
    assert scoring.fuse([_sig("a", 2.0)], strict)["level"] is Level.MALICIOUS  # risk 0.5


def test_confidence_is_zero_on_a_threshold_and_grows_with_margin():
    s = get_settings()
    at_warn = scoring.logit(s.suspicious_threshold)
    at_block = scoring.logit(s.malicious_threshold)
    assert scoring.confidence(at_warn) == 0.0
    assert scoring.confidence(at_block) == 0.0
    ladder = [scoring.confidence(at_block + d) for d in (0.5, 1, 2, 4)]
    assert ladder == sorted(ladder) and all(0 < c < 1 for c in ladder)


# ---------------------------------------------------------------- children and summary


def test_only_risky_children_propagate_their_excess():
    assert scoring.child_weight(_verdict(4.0, Level.MALICIOUS)) == pytest.approx(5.4)
    assert scoring.child_weight(_verdict(-1.0, Level.BENIGN)) == 0.0
    assert scoring.child_weight(_verdict(PRIOR_LOGIT - 1, Level.SUSPICIOUS)) == 0.0


def test_summary_lists_the_strongest_reasons():
    sigs = [_sig("Weak cue", 0.5, "a"), _sig("Strong cue.", 4.0, "b"), _sig("Mid cue", 2.0, "c")]
    scoring.apply_contributions(sigs)
    text = scoring.summarize(_verdict(4.0, Level.MALICIOUS, sigs), max_reasons=2)
    assert text == "Malicious (98/100): Strong cue; Mid cue."


def test_summary_names_an_impersonated_brand_only_when_risky():
    brand = BrandMatch(brand="paypal", name="PayPal", technique="homoglyph", confidence=0.9)
    risky = scoring.summarize(_verdict(2.0, Level.MALICIOUS, brand=brand))
    calm = scoring.summarize(_verdict(-3.0, Level.BENIGN, brand=brand))
    assert "impersonates PayPal" in risky
    assert "PayPal" not in calm and calm.endswith(".")


# ------------------------------------------------------------- cross-module invariants


@pytest.mark.parametrize("url_len", [0, ml.LONG_URL_CHARS + 1])
def test_ml_signal_alone_can_never_warn(url_len):
    """The CNN is corroboration, not a verdict (see uniphish.analyzers.ml)."""
    conf = ml.LONG_URL_CONFIDENCE if url_len > ml.LONG_URL_CHARS else 1.0
    top = _sig("ml.cnn.phishing", ml.ml_weight(1.0, url_len=url_len), "ml", conf)
    assert scoring.fuse([top])["level"] is Level.BENIGN
