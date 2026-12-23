"""Switching to another model when the main one is limited, against the fake server of test_llm_api."""
import pytest

from soc_assistant.config import ConfigError, llm_config
from soc_assistant.llm import client as client_mod
from soc_assistant.llm.client import LEDGER, LLMError
from soc_assistant.llm.pacing import pacer_for
from test_llm_api import KEY, MESSAGES, SCHEMA, FakeAPI, delta, make_client, ok, server, sleeps, sse  # noqa: F401

MAIN, SECOND = "openai/gpt-oss-120b", "openai/gpt-oss-20b"
LIMIT = (429, {"retry-after": "600"}, {"error": {"message": "tokens per day"}})


@pytest.fixture
def app(server, monkeypatch, sleeps):  # noqa: F811
    c = make_client("groq", server, monkeypatch)
    c.cfg["max_retries"], c.allow_fallback, c.pace_max_wait_s = 0, True, 62
    return c


def models():
    return [s["body"]["model"] for s in FakeAPI.seen]


def test_limit_switches_and_the_next_question_goes_straight_to_the_second_model(app):
    FakeAPI.script = [LIMIT, ok("hello")]
    assert app.complete(MESSAGES) == "hello" and models() == [MAIN, SECOND]
    info = app.last_call
    assert (info.model, info.switched_from, info.switch_reason, info.status) == (SECOND, MAIN, "rate_limit", "ok")
    assert app.model == MAIN and app.provider == "groq"
    app.complete(MESSAGES)
    assert models() == [MAIN, SECOND, SECOND]                       # the main model asked for 600 s
    assert LEDGER.totals("groq")["requests"] == 0 and LEDGER.totals(f"groq:{SECOND}")["requests"] == 2


def test_no_switch_when_the_main_model_answers_or_when_not_allowed(app):
    FakeAPI.script = [ok("hello")]
    app.complete(MESSAGES)
    assert models() == [MAIN] and app.last_call.switched_from is None
    FakeAPI.seen, FakeAPI.script, app.allow_fallback = [], [LIMIT], False
    with pytest.raises(LLMError):
        app.complete(MESSAGES)
    assert models() == [MAIN]


def test_daily_budget_switches(app):
    app.cfg["groq"]["daily_request_budget"] = 1
    FakeAPI.script = [ok("hello")]
    for _ in range(2):
        app.complete(MESSAGES)
    assert models() == [MAIN, SECOND]
    with pytest.raises(LLMError) as e:
        app.complete(MESSAGES)
    assert e.value.kind == "daily" and len(FakeAPI.seen) == 2


def test_all_limited_is_one_clear_error(app):
    FakeAPI.script = [LIMIT]
    with pytest.raises(LLMError) as e:
        app.complete(MESSAGES)
    assert e.value.kind == "rate_limit" and models() == [MAIN, SECOND]


def test_when_both_are_busy_it_waits_for_the_first_free(app, monkeypatch):
    now = [0.0]
    for model, hold in ((MAIN, 50), (SECOND, 20)):
        p = pacer_for("groq", model, app.cfg["groq"]["pacing"])
        p.clock, p.sleep = (lambda: now[0]), (lambda s: now.__setitem__(0, now[0] + s))
        p.hold(hold, "test")
    FakeAPI.script = [ok("hello")]
    assert app.complete(MESSAGES) == "hello" and models() == [SECOND] and now[0] == 20


@pytest.mark.parametrize("bad, kind", [((401, {}, {"error": {"message": "bad key"}}), "auth"),
                                       ((413, {}, {"error": {"message": "large"}}), "too_large")])
def test_other_errors_do_not_switch(app, bad, kind):
    FakeAPI.script = [bad]
    with pytest.raises(LLMError) as e:
        app.complete(MESSAGES)
    assert e.value.kind == kind and models() == [MAIN]


def test_no_switch_once_text_was_shown(app):
    FakeAPI.script = [sse(delta("Hello "), done=False), ok("other")]
    with pytest.raises(LLMError) as e:
        "".join(app.chat(MESSAGES))
    assert e.value.kind == "interrupted" and models() == [MAIN]


BACKUP_ENV = {"BACKUP_API_URL": "https://llm.example.org/v1", "BACKUP_API_MODEL": "m", "BACKUP_API_KEY": "other-key"}


def test_second_provider_gets_its_own_key_and_masked_text(app, server, monkeypatch):  # noqa: F811
    for k, v in BACKUP_ENV.items():
        monkeypatch.setenv(k, v)
    app.cfg["backup"] = llm_config(validate=False)["backup"]
    monkeypatch.setattr(client_mod, "validate_llm_config", lambda cfg: None)      # the fake server is http
    app.cfg["backup"]["base_url"] = server
    FakeAPI.script = [LIMIT, LIMIT, ok("hello")]
    text = [{"role": "user", "content": "contact sara@example.org password=Hunter2secret"}]
    assert app.complete(text, schema=SCHEMA) == "hello"
    assert [s["auth"] for s in FakeAPI.seen] == [f"Bearer {KEY}"] * 2 + ["Bearer other-key"]
    last = FakeAPI.seen[-1]["body"]
    assert last["model"] == "m" and "max_tokens" in last and "reasoning_effort" not in last
    assert "sara@example.org" not in str(last) and "Hunter2secret" not in str(last)
    assert app.last_call.provider == "backup"


@pytest.mark.parametrize("url", ["https://api.groq.com/openai/v1", "http://llm.example.org/v1", "https://a:b@example.org/v1"])
def test_unsafe_or_groq_backup_is_refused(url):
    with pytest.raises(ConfigError):
        llm_config(env={**BACKUP_ENV, "BACKUP_API_URL": url})


def test_incomplete_backup_is_ignored():
    assert "backup" not in llm_config(env={**BACKUP_ENV, "BACKUP_API_KEY": ""})
