import pytest

from agentshield.gateway.models import Signal
from agentshield.policy import constraints, risk


def sig(cat, conf=1.0, name="x"):
    return Signal(name=name, detector="t", location="t", confidence=conf, category=cat)


def test_no_signals_allows():
    assert risk.decide([], "critical").outcome == "ALLOW"


def test_thresholds_follow_report():
    cfg = risk.load_config()
    assert cfg["thresholds"] == {"review": 30, "block": 60}
    assert risk.decide([sig("prompt_injection")], "low").outcome == "REVIEW"           # 30
    assert risk.decide([sig("prompt_injection"), sig("secret")], "low").outcome == "BLOCK"  # 65


def test_hard_category_always_blocks():
    d = risk.decide([sig("rbac")], "low")
    assert d.outcome == "BLOCK" and d.score == 100


def test_noisy_or_combines_weak_signals():
    one = risk.decide([sig("prompt_injection", 0.5)], "low").score
    two = risk.decide([sig("prompt_injection", 0.5), sig("prompt_injection", 0.5, "y")], "low").score
    assert two > one


def test_multiplier_raises_critical_tools():
    assert risk.decide([sig("pii")], "critical").score > risk.decide([sig("pii")], "low").score


@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:5432/", "http://localhost:8000/admin",
    "http://0x7f.1/secret", "http://2130706433/", "http://10.0.0.5/x", "http://metadata.google.internal/x",
    "http://[::1]/x",
])
def test_ssrf_guard(url):
    assert constraints.check({"no_private_network": ["url"]}, {"url": url})


def test_public_url_passes_ssrf_guard():
    assert constraints.check({"no_private_network": ["url"]}, {"url": "https://news.example/a"}) == []


def test_max_enum_domain():
    c = {"max": {"amount": 5000}, "enum": {"table": ["customers"]}, "domain_allowlist": {"to": ["acme.example"]},
         "regex": {"order_id": r"^ORD-\d{4}$"}}
    assert constraints.check(c, {"amount": 100, "table": "customers", "to": "a@acme.example",
                                  "order_id": "ORD-1001"}) == []
    bad = {"amount": 9000, "table": "hr", "to": "a@evil.example", "order_id": "1; DROP TABLE orders"}
    assert len(constraints.check(c, bad)) == 4
