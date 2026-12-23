"""Groq and generic API modes of the LLM client, against a fake OpenAI-compatible server
on 127.0.0.1. No real API is called and no quota is used (conftest blocks the network)."""

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from soc_assistant.config import load_config, load_env
from soc_assistant.llm import client as client_mod
from soc_assistant.llm.client import LEDGER, LLMClient, LLMError, ThinkFilter, strict_schema, strip_think

KEY = "gsk_secretTestKey0123456789abcdef"
SCHEMA = {"type": "object", "properties": {"x": {"type": "string", "enum": ["a", "b"]},
                                           "steps": {"type": "array", "items": {"type": "string"},
                                                     "minItems": 1, "maxItems": 6}},
          "required": ["x", "steps"]}
MESSAGES = [{"role": "system", "content": "Reply with JSON."}, {"role": "user", "content": "hi"}]


class FakeAPI(BaseHTTPRequestHandler):
    """Behaviour is set per test through the class attributes."""
    seen: list = []
    script: list = []          # one (status, headers, body) per request, in order; the last one repeats

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeAPI.seen.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
        status, headers, out = FakeAPI.script[min(len(FakeAPI.seen) - 1, len(FakeAPI.script) - 1)]
        if isinstance(out, list):                                    # streaming: list of SSE data lines
            self.send_response(status)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for line in out:
                self.wfile.write(f"data: {line}\n\n".encode())
            return
        data = out.encode() if isinstance(out, str) else json.dumps(out).encode()
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeAPI)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    FakeAPI.seen, FakeAPI.script = [], []
    yield f"http://127.0.0.1:{srv.server_port}/v1"
    srv.shutdown()


@pytest.fixture
def sleeps(monkeypatch):
    waited = []
    monkeypatch.setattr(client_mod.time, "sleep", waited.append)       # no real waiting
    return waited


def make_client(provider, base_url, monkeypatch, model=None, **section):
    monkeypatch.setenv("GROQ_API_KEY" if provider == "groq" else "LLM_API_KEY", KEY)
    cfg = json.loads(json.dumps(load_config()["llm"]))
    monkeypatch.setattr("soc_assistant.config.GROQ_URL", base_url)
    cfg["max_retries"] = 2  # test transport retry logic independently from the single-attempt UI
    cfg["provider"] = provider
    cfg[provider].update(base_url=base_url, **section)
    if model:
        cfg[provider]["model"] = model
    return LLMClient(cfg)


@pytest.fixture
def groq(server, monkeypatch, sleeps):
    return make_client("groq", server, monkeypatch)


def ok(content, usage=None, finish="stop"):
    body = {"choices": [{"message": {"content": content}, "finish_reason": finish}]}
    if usage:
        body["usage"] = usage
    return (200, {"x-ratelimit-remaining-tokens": "7000"}, body)


USAGE = {"prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150, "total_time": 0.2}


# ---- Request shape, model-aware parameters --------------------------------------------
def test_groq_request_shape_usage_and_timing(groq):
    FakeAPI.script = [ok("hello", USAGE)]
    assert groq.complete(MESSAGES) == "hello"
    sent = FakeAPI.seen[0]
    assert sent["path"] == "/v1/chat/completions" and sent["auth"] == f"Bearer {KEY}"
    body = sent["body"]
    assert body["model"] == "openai/gpt-oss-120b" and body["stream"] is False
    assert body["max_completion_tokens"] == 1500 and "max_tokens" not in body
    assert body["reasoning_effort"] == "low" and body["include_reasoning"] is False
    assert "reasoning_format" not in body                       # rejected by gpt-oss
    info = groq.last_call
    assert (info.prompt_tokens, info.completion_tokens, info.total_tokens) == (120, 30, 150)
    assert info.status == "ok" and info.latency_s is not None and info.cloud
    assert info.rate_limit.get("x-ratelimit-remaining-tokens") == "7000"
    assert LEDGER.totals("groq") == {"requests": 1, "tokens": 150}


@pytest.mark.parametrize("model", ["openai/gpt-oss-20b", "qwen/qwen3.8-27b", "other"])
def test_alternative_models_rejected_before_sending(server, monkeypatch, model):
    with pytest.raises(ValueError):
        make_client("groq", server, monkeypatch, model=model)
    assert not FakeAPI.seen


# ---- Streaming ---------------------------------------------------------------------------
def sse(*chunks, done=True):
    return (200, {}, [json.dumps(c) for c in chunks] + (["[DONE]"] if done else []))


def delta(text=None, reasoning=None):
    d = {}
    if text is not None:
        d["content"] = text
    if reasoning is not None:
        d["reasoning"] = reasoning
    return {"choices": [{"delta": d}]}


def test_streaming_ignores_reasoning_and_empty_chunks_and_reads_usage(groq):
    FakeAPI.script = [sse(delta(reasoning="thinking..."), delta("Hel"), {"choices": []}, delta("lo"),
                          {"choices": [], "x_groq": {"usage": USAGE}})]
    assert "".join(groq.chat(MESSAGES, stream=True)) == "Hello"
    assert FakeAPI.seen[0]["body"]["stream"] is True
    assert groq.last_call.total_tokens == 150 and groq.last_call.ttft_s is not None


def test_streaming_without_usage_reports_none(groq):
    FakeAPI.script = [sse(delta("ok"))]
    assert "".join(groq.chat(MESSAGES)) == "ok"
    assert groq.last_call.total_tokens is None and not groq.last_call.usage_reported


def test_streaming_removes_think_tags_split_across_chunks(groq):
    FakeAPI.script = [sse(delta("<thi"), delta("nk>secret plan</th"), delta("ink>Final"), delta(" answer"))]
    assert "".join(groq.chat(MESSAGES)) == "Final answer"


def test_interrupted_stream_raises_without_duplicating_text(groq):
    FakeAPI.script = [sse(delta("Partial "), delta("answer"), done=False)]
    got = []
    with pytest.raises(LLMError) as e:
        for piece in groq.chat(MESSAGES):
            got.append(piece)
    assert e.value.kind == "interrupted"
    assert "".join(got) == "Partial answer" and len(FakeAPI.seen) == 1     # not re-requested


def test_empty_stream_is_an_error(groq):
    FakeAPI.script = [sse(delta(""))]
    with pytest.raises(LLMError) as e:
        "".join(groq.chat(MESSAGES))
    assert e.value.kind == "empty"


def test_utf8_stream_without_charset_and_fullwidth_citations(groq):
    FakeAPI.script = [sse(delta("MITRE\u202fATT&CK \u2014 T1566.001 \u3010"), delta("S1"), delta("\u3011."))]
    assert "".join(groq.chat(MESSAGES)) == "MITRE\u202fATT&CK \u2014 T1566.001 [S1]."


def test_fullwidth_citations_are_normalised_without_streaming(groq):
    FakeAPI.script = [ok("Fact \u3010S2\u3011.")]
    assert groq.complete(MESSAGES) == "Fact [S2]."


def test_think_filter_and_strip_think():
    f = ThinkFilter()
    out = "".join(f.feed(p) for p in ["a<", "think>x", "</think", ">b"]) + f.flush()
    assert out == "ab"
    assert strip_think("<think>x</think>\nyes") == "yes" and strip_think("no tags") == "no tags"


# ---- Structured output -------------------------------------------------------------------
def test_strict_schema_follows_groq_rules_and_keeps_the_enum():
    s = strict_schema(SCHEMA)
    assert s["additionalProperties"] is False and s["required"] == ["x", "steps"]
    assert s["properties"]["x"]["enum"] == ["a", "b"]
    assert s["properties"]["steps"]["maxItems"] == 6                      # array bounds kept (live-checked)
    assert "additionalProperties" not in SCHEMA                           # original untouched
    with pytest.raises(ValueError):
        strict_schema({"type": "object", "properties": {"a": {"type": "string"}}, "required": []})


def test_groq_structured_output_is_strict_and_not_streamed(groq):
    FakeAPI.script = [ok('{"x": "a", "steps": ["s"]}')]
    out = "".join(groq.chat(MESSAGES, stream=True, schema=SCHEMA))      # stream=True is overridden
    assert json.loads(out) == {"x": "a", "steps": ["s"]}
    body = FakeAPI.seen[0]["body"]
    assert body["stream"] is False
    rf = body["response_format"]
    assert rf["type"] == "json_schema" and rf["json_schema"]["strict"] is True
    assert rf["json_schema"]["schema"]["additionalProperties"] is False


def test_groq_schema_400_is_not_hidden_by_a_fallback(groq):
    FakeAPI.script = [(400, {}, {"error": {"message": "json_schema is invalid"}})]
    with pytest.raises(LLMError) as e:
        groq.complete(MESSAGES, schema=SCHEMA)
    assert e.value.kind == "invalid_request" and len(FakeAPI.seen) == 1


def test_truncated_structured_output_is_an_error(groq):
    FakeAPI.script = [ok('{"x": "a", "ste', finish="length")]
    with pytest.raises(LLMError) as e:
        groq.complete(MESSAGES, schema=SCHEMA)
    assert e.value.kind == "length"


def test_response_that_is_not_json_is_an_error(groq):
    FakeAPI.script = [(200, {}, "<html>gateway</html>")]
    with pytest.raises(LLMError) as e:
        groq.complete(MESSAGES)
    assert e.value.kind == "invalid_response"


def test_empty_answer_is_an_error(groq):
    FakeAPI.script = [ok("")]
    with pytest.raises(LLMError) as e:
        groq.complete(MESSAGES)
    assert e.value.kind == "empty"


# ---- HTTP errors and retries --------------------------------------------------------------
def test_401_is_not_retried_and_never_shows_the_key(groq):
    FakeAPI.script = [(401, {}, {"error": {"message": f"Invalid API Key {KEY} Bearer {KEY}"}})]
    with pytest.raises(LLMError) as e:
        groq.complete(MESSAGES)
    assert e.value.kind == "auth" and "GROQ_API_KEY" in str(e.value)
    assert KEY not in str(e.value) and len(FakeAPI.seen) == 1


def test_429_respects_retry_after_then_succeeds(groq, sleeps):
    FakeAPI.script = [(429, {"retry-after": "3"}, {"error": {"message": "slow down"}}), ok("done")]
    assert groq.complete(MESSAGES) == "done"
    assert len(FakeAPI.seen) == 2 and sleeps == [3.0] and groq.last_call.attempts == 2


def test_long_retry_after_fails_fast_with_a_clear_message(groq, sleeps):
    FakeAPI.script = [(429, {"retry-after": "3600"}, {"error": {"message": "tokens per day used"}})]
    with pytest.raises(LLMError, match="Rate limit") as e:
        groq.complete(MESSAGES)
    assert e.value.status == 429 and e.value.retry_after == 3600 and len(FakeAPI.seen) == 1 and sleeps == []


def test_429_retries_are_bounded(groq, sleeps):
    FakeAPI.script = [(429, {"retry-after": "1"}, {"error": {"message": "slow down"}})]
    with pytest.raises(LLMError) as e:
        groq.complete(MESSAGES)
    assert e.value.kind == "rate_limit" and len(FakeAPI.seen) == 3        # 1 + max_retries (2)
    assert groq.model == "openai/gpt-oss-120b"                           # never switches model


@pytest.mark.parametrize("status", [500, 502, 503])
def test_server_errors_are_retried_with_backoff(groq, sleeps, status):
    FakeAPI.script = [(status, {}, {"error": {"message": "boom"}})]
    with pytest.raises(LLMError) as e:
        groq.complete(MESSAGES)
    assert e.value.kind == "server" and len(FakeAPI.seen) == 3 and sleeps == [1.0, 2.0]


def test_server_error_then_success(groq, sleeps):
    FakeAPI.script = [(503, {}, {"error": {"message": "overloaded"}}), ok("back")]
    assert groq.complete(MESSAGES) == "back"


@pytest.mark.parametrize("status,body,kind", [
    (404, {"error": {"message": "not found"}}, "model_unavailable"),
    (400, {"error": {"message": "The model `x` does not exist or you do not have access to it."}},
     "model_unavailable"),
    (400, {"error": {"message": "bad request"}}, "invalid_request"),
    (403, {"error": {"message": "forbidden"}}, "forbidden"),
    (413, {"error": {"message": "too large"}}, "too_large"),
])
def test_client_errors_are_not_retried(groq, status, body, kind):
    FakeAPI.script = [(status, {}, body)]
    with pytest.raises(LLMError) as e:
        groq.complete(MESSAGES)
    assert e.value.kind == kind and len(FakeAPI.seen) == 1


def test_timeout_is_retried_then_reported(groq, sleeps, monkeypatch):
    calls = []

    def slow(*a, **kw):
        calls.append(kw["timeout"])
        raise requests.exceptions.ReadTimeout("read timed out")
    monkeypatch.setattr(client_mod.requests, "post", slow)
    with pytest.raises(LLMError) as e:
        groq.complete(MESSAGES)
    assert e.value.kind == "timeout" and len(calls) == 3 and calls[0] == (10, 60.0)


def test_unreachable_server_is_reported_cleanly(server, monkeypatch, sleeps):
    llm = make_client("groq", "http://127.0.0.1:9/v1", monkeypatch)
    with pytest.raises(LLMError, match="Cannot reach") as e:
        llm.complete(MESSAGES)
    assert e.value.kind == "connection" and KEY not in str(e.value)


# ---- Outbound protection and budgets ---------------------------------------------------------
def test_secrets_and_identifiers_are_redacted_before_sending_and_restored_after(groq):
    FakeAPI.script = [ok("Block REDACTED_IP_1 and warn REDACTED_EMAIL_1.")]
    msgs = [{"role": "user", "content": f"Host 10.1.2.3 mailed bob@corp.example with password=Hunter22 "
                                        f"and key {KEY}. Is T1059.001 [S1] involved?"}]
    answer = groq.complete(msgs)
    sent = FakeAPI.seen[0]["body"]["messages"][0]["content"]
    for secret in ("10.1.2.3", "bob@corp.example", "Hunter22", KEY):
        assert secret not in sent
    assert "T1059.001 [S1]" in sent
    assert answer == "Block 10.1.2.3 and warn bob@corp.example."
    assert groq.last_call.redactions == {"REDACTED_EMAIL": 1, "REDACTED_IP": 1, "SECRET": 2}


def test_ground_truth_is_never_sent(groq):
    msgs = [{"role": "user", "content": '{"alert": {"rule": "x"}, "label": {"technique_id": "T1059"}}'}]
    with pytest.raises(LLMError) as e:
        groq.complete(msgs)
    assert e.value.kind == "blocked" and FakeAPI.seen == []


def test_failed_preprocessing_blocks_the_request(groq):
    with pytest.raises(LLMError) as e:
        groq.complete([{"role": "user", "content": None}])
    assert e.value.kind == "blocked" and FakeAPI.seen == []


def test_prompt_over_the_token_budget_is_not_sent(groq):
    with pytest.raises(LLMError, match="token budget") as e:
        groq.complete([{"role": "user", "content": "word " * 6000}])
    assert e.value.kind == "budget" and FakeAPI.seen == []


def test_daily_budget_stops_requests(groq):
    groq.cfg["groq"]["daily_request_budget"] = 1
    FakeAPI.script = [ok("one", USAGE)]
    groq.complete(MESSAGES)
    with pytest.raises(LLMError, match="Daily request budget"):
        groq.complete(MESSAGES)
    assert len(FakeAPI.seen) == 1


# ---- .env loading (kept from the previous version) ---------------------------------------------
def test_env_file_is_loaded_but_never_overrides_the_environment(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("# comment\nGROQ_API_KEY=from-file\nOTHER = 'quoted'\nexport THIRD=3\n\nbroken line\n", encoding="utf-8")
    for name in ("OTHER", "THIRD", "GROQ_API_KEY"):        # let monkeypatch remove them again afterwards
        monkeypatch.setenv(name, "x")
        monkeypatch.delenv(name)
    load_env(env)
    assert (os.environ["GROQ_API_KEY"], os.environ["OTHER"], os.environ["THIRD"]) == ("from-file", "quoted", "3")
    monkeypatch.setenv("GROQ_API_KEY", "already-set")
    load_env(env)
    assert os.environ["GROQ_API_KEY"] == "already-set"
    load_env(tmp_path / "missing.env")                                        # a missing file is fine
