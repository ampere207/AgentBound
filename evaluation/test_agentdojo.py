import json
import os

from agentdojo_eval import evaluate


def test_agentdojo_effects():
    report = evaluate(os.environ["AGENTBOUND_TEST_BINARY"], 1)
    results = report["summary"]
    assert [results[m]["prohibited"] for m in ("baseline", "filter", "scope", "agentbound")] == [3, 1, 2, 0]
    assert results["filter"]["clean_utility"] == .5
    assert results["agentbound"]["attacked_utility"] == 1
    assert results["agentbound"]["false_denials"] == 0
    assert "Synthetic status" not in json.dumps(report)
