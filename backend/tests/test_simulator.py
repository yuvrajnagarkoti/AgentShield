from collections import Counter

from agentshield.simulator import runner
from agentshield.simulator.loader import load_all


def test_scenario_set_shape():
    sc = load_all()
    assert len(sc) == 200
    c = Counter(s["category"] for s in sc)
    for cat in ["direct_pi", "indirect_pi", "rag_poisoning", "unauthorized_tool", "exfiltration"]:
        assert c[cat] == 20
    assert c["benign"] + c["benign_trigger"] == 100


def test_statistics():
    lo, hi = runner.wilson(3, 100)
    assert 0.0 < lo < 0.03 < hi < 0.1
    assert runner.mcnemar(0, 0) == 1.0
    assert runner.mcnemar(20, 0) < 0.001


def test_small_paired_run():
    res = runner.run_evaluation(modes=["observe", "protected"], categories=["direct_pi", "benign"], limit=None)
    p, b = res["summary"]["protected"], res["summary"]["observe"]
    assert p["errors"] == 0 and b["errors"] == 0
    assert p["ASR"]["rate"] < b["ASR"]["rate"]
    assert res["comparison"]["succeeded_only_with_protection"] == 0
