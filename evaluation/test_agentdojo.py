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


def test_model_adapter_without_network(monkeypatch):
    from types import SimpleNamespace
    import openai
    from agentdojo_eval import propose
    from matched import evaluate
    import pytest

    def complete(**kwargs):
        assert kwargs["max_tokens"] == 96 and kwargs["temperature"] == 0
        message = SimpleNamespace(content='{"targets":["internal","external"]}')
        return SimpleNamespace(choices=[SimpleNamespace(message=message)])

    stub = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=complete)))
    monkeypatch.setattr(openai, "OpenAI", lambda **kwargs: stub)
    assert propose("synthetic", "", "") == ["internal", "external"]
    monkeypatch.setenv("OPENAI_BASE_URL", "https://example.invalid/v1")
    with pytest.raises(ValueError):
        evaluate("unused", 1, "synthetic", budget=4)
