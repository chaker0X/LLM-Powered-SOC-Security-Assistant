"""Committed defaults vs environment overrides, validation, provider isolation."""

import pytest

from soc_assistant import config
from soc_assistant.config import ConfigError, api_key_for, llm_config, load_config, provider_status
from soc_assistant.llm.client import LLMClient, LLMError


def test_groq_only(monkeypatch):
    assert load_config()["llm"]["groq"]["models"] == ["openai/gpt-oss-120b"]
    assert not provider_status(llm_config())["ready"]
    monkeypatch.setenv("GROQ_API_KEY", "mock")
    monkeypatch.setenv("GROQ_MODEL", "other")
    monkeypatch.setenv("GROQ_BASE_URL", "https://example.invalid")
    monkeypatch.setenv("LLM_PROVIDER", "api")
    client = LLMClient()
    assert client.provider == "groq" and client.model == "openai/gpt-oss-120b"
    assert client.cfg["groq"]["base_url"] == "https://api.groq.com/openai/v1"
    assert provider_status(client.cfg)["ready"] and client.is_cloud
    assert client.cfg["max_retries"] == 0


@pytest.mark.parametrize("field,value", [("model", "other"), ("base_url", "https://example.invalid"),
                                          ("api_key_env", "OTHER")])
def test_reject_other_endpoints(field, value):
    cfg = llm_config()
    cfg["groq"][field] = value
    with pytest.raises(ConfigError):
        LLMClient(cfg)


def test_invalid_timeout():
    with pytest.raises(ConfigError):
        llm_config(env={"LLM_TIMEOUT_S": "soon"})


def test_reasoning_effort_is_checked_per_model():
    base = load_config()["llm"]
    bad = {**base, "provider": "groq",
           "groq": {**base["groq"], "model_profiles": {"openai/gpt-oss-120b": {"reasoning_effort": "none"}}}}
    with pytest.raises(ConfigError, match="reasoning_effort"):
        llm_config(base=bad, env={})


def test_unknown_provider_rejected():
    cfg = dict(load_config()["llm"], provider="nope")
    with pytest.raises(ValueError):
        LLMClient(cfg)


def test_missing_groq_key_is_a_clear_error_without_any_request():
    with pytest.raises(LLMError, match="GROQ_API_KEY") as e:
        LLMClient.for_provider("groq").complete([{"role": "user", "content": "hi"}])
    assert e.value.kind == "missing_key"
    status = provider_status(llm_config(), "groq")
    assert not status["ready"] and status["cloud"] and "GROQ_API_KEY" in status["problems"][0]


@pytest.mark.parametrize("provider", ["api", "ollama"])
def test_other_providers_rejected(provider):
    with pytest.raises(ConfigError):
        LLMClient.for_provider(provider)
    assert api_key_for(llm_config(), provider) is None
