import pytest

from blindaudit.governor import PolicyViolation, QueryGovernor, QueryPolicy


def test_query_budget_enforced():
    g = QueryGovernor(QueryPolicy(max_queries=3, rate_limit_per_window=100))
    for _ in range(3):
        g.admit()
    with pytest.raises(PolicyViolation):
        g.admit()
    assert g.remaining == 0
    assert g.rejected == 1


def test_rate_limit_enforced_within_window():
    g = QueryGovernor(
        QueryPolicy(max_queries=100, rate_limit_per_window=2, rate_window_seconds=1000)
    )
    g.admit(now=0.0)
    g.admit(now=0.1)
    with pytest.raises(PolicyViolation):
        g.admit(now=0.2)


def test_rate_window_resets():
    g = QueryGovernor(
        QueryPolicy(max_queries=100, rate_limit_per_window=1, rate_window_seconds=1.0)
    )
    g.admit(now=0.0)
    with pytest.raises(PolicyViolation):
        g.admit(now=0.5)
    g.admit(now=1.5)  # new window


def test_logits_blocked_by_default():
    g = QueryGovernor(QueryPolicy(allow_logits=False))
    with pytest.raises(PolicyViolation):
        g.check_logits()


def test_logits_allowed_when_in_scope():
    g = QueryGovernor(QueryPolicy(allow_logits=True))
    g.check_logits()  # no raise


def test_token_clamp():
    g = QueryGovernor(QueryPolicy(max_new_tokens=16))
    assert g.clamp_tokens(1000) == 16
    assert g.clamp_tokens(4) == 4
    assert g.clamp_tokens(0) == 1


def test_logit_noise_off_is_identity():
    g = QueryGovernor(QueryPolicy(logit_noise=0.0))
    vals = [0.1, 0.2, 0.3]
    assert g.perturb_logits(vals) == vals


def test_logit_noise_perturbs_and_stays_finite():
    import math

    g = QueryGovernor(QueryPolicy(logit_noise=0.5))
    vals = [0.0] * 200
    noised = g.perturb_logits(vals)
    assert noised != vals
    assert all(math.isfinite(x) for x in noised)
    # Zero-mean noise: the average stays near 0 over many samples.
    assert abs(sum(noised) / len(noised)) < 0.3
