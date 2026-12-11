import pytest

from soc_assistant.config import load_config
from soc_assistant.llm.client import LLMClient


def test_config_defaults_are_local():
    cfg = load_config()
    assert cfg["llm"]["provider"] == "ollama", "the demo must run fully local by default"
    assert cfg["retrieval"]["mode"] in {"bm25", "dense", "hybrid"}


def test_unknown_provider_rejected():
    cfg = dict(load_config()["llm"], provider="nope")
    with pytest.raises(ValueError):
        LLMClient(cfg)


def test_api_provider_requires_key(monkeypatch):
    cfg = dict(load_config()["llm"], provider="api")
    monkeypatch.setenv(cfg["api"]["opt_in_env"], "1")
    monkeypatch.delenv(cfg["api"]["api_key_env"], raising=False)
    with pytest.raises(RuntimeError, match=cfg["api"]["api_key_env"]):
        LLMClient(cfg).complete([{"role": "user", "content": "hi"}])


def test_api_provider_needs_an_explicit_opt_in_even_with_a_key(monkeypatch):
    cfg = dict(load_config()["llm"], provider="api")
    monkeypatch.setenv(cfg["api"]["api_key_env"], "sk-test-not-a-real-key")
    monkeypatch.delenv(cfg["api"]["opt_in_env"], raising=False)
    with pytest.raises(RuntimeError, match=cfg["api"]["opt_in_env"]):
        LLMClient(cfg).complete([{"role": "user", "content": "hi"}])


@pytest.mark.parametrize("url,ok", [("http://localhost:11434", True), ("http://127.0.0.1:11434", True),
                                    ("http://[::1]:11434", True), ("http://10.0.0.5:11434", False),
                                    ("http://ollama.example.com", False), ("http://localhost.evil.example", False)])
def test_ollama_must_be_local(url, ok):
    cfg = load_config()["llm"]
    cfg = dict(cfg, ollama=dict(cfg["ollama"], base_url=url))
    if ok:
        LLMClient(cfg)
    else:
        with pytest.raises(ValueError, match="loopback"):
            LLMClient(cfg)


def test_audit_log_appends_json_lines(tmp_path):
    import json
    from soc_assistant.audit import log_event
    path = tmp_path / "logs" / "audit.jsonl"
    assert log_event("chat", path=path, question="q1") and log_event("chat", path=path, question="q2")
    rows = [json.loads(l) for l in path.read_text().splitlines()]
    assert [r["question"] for r in rows] == ["q1", "q2"] and all("ts" in r for r in rows)
