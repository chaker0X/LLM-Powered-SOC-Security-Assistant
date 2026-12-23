"""Groq GPT-OSS 120B with outbound filtering, schema checks and usage accounting."""

from __future__ import annotations

import copy
import json
import re
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import requests

from soc_assistant.config import (
    BACKUP, CLOUD_PROVIDERS, PROVIDERS, ConfigError, api_key_for, llm_config, model_profile, validate_llm_config)
from soc_assistant.llm.outbound import OutboundBlocked, StreamRestorer, protect_messages, scrub_secrets, Redactor
from soc_assistant.llm.pacing import PacingTimeout, pacer_for

Message = dict[str, str]  # {"role": "system"|"user"|"assistant", "content": "..."}
CHARS_PER_TOKEN = 3.5     # conservative estimate for English text and JSON (no tokenizer needed)
CONNECT_TIMEOUT_S = 10
# Problems another model or provider can solve. A refused key, a blocked message or a too large prompt is not one.
SWITCH = {"rate_limit", "rate_limit_wait", "daily", "capacity", "server", "model_unavailable", "timeout", "connection"}
RETRYABLE = {"rate_limit", "server", "capacity", "timeout", "connection"}
# Keywords to remove from a strict-mode schema. Empty: minItems/maxItems are not listed in
# Groq's docs, but a live check (2026-12-13, gpt-oss-120b) showed they are accepted and
# enforced, and removing them let the model return 7 steps for a 4-step limit. The answer
# is validated locally anyway (alerts.schema_errors).
STRICT_UNSUPPORTED: tuple[str, ...] = ()


class LLMError(RuntimeError):
    """A problem with the LLM backend. The message is safe to show to the user: it never
    contains an API key, an Authorization header or the request content.

    kind: missing_key, auth, forbidden, rate_limit, connection, timeout, model_unavailable,
    server, capacity, invalid_request, too_large, invalid_response, empty, length,
    interrupted, blocked, budget, daily (this app's daily budget), config."""

    def __init__(self, message: str, status: int | None = None, kind: str = "error",
                 retry_after: float | None = None):
        super().__init__(message)
        self.status, self.kind, self.retry_after = status, kind, retry_after

    @property
    def retryable(self) -> bool:
        return self.kind in RETRYABLE


@dataclass
class CallInfo:
    """Metadata of the last request: what the UI shows under an answer."""
    provider: str
    model: str
    cloud: bool
    status: str = "running"            # running | ok | error
    latency_s: float | None = None     # request start -> last piece
    ttft_s: float | None = None        # request start -> first piece (streaming)
    prompt_tokens: int | None = None   # as reported by the provider; None = not reported
    completion_tokens: int | None = None
    total_tokens: int | None = None
    estimated_prompt_tokens: int | None = None
    attempts: int = 0
    redactions: dict[str, int] = field(default_factory=dict)   # message-level + alert-field level
    paced_s: float = 0.0               # time waited by the proactive rate limiter
    rate_limit: dict[str, str] = field(default_factory=dict)
    error_kind: str | None = None
    switched_from: str | None = None   # main model, when another one had to answer
    switch_reason: str | None = None   # LLMError kind that caused the switch

    @property
    def usage_reported(self) -> bool:
        return self.total_tokens is not None


class UsageLedger:
    """Requests and tokens used today (UTC) by this process, per provider. Enforces the
    daily budgets of config.yaml so the app stops before the provider's own daily limit."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._day: str | None = None
        self._data: dict[str, dict[str, int]] = {}

    def _roll(self) -> None:
        today = datetime.now(timezone.utc).date().isoformat()
        if today != self._day:
            self._day, self._data = today, {}

    def totals(self, provider: str) -> dict[str, int]:
        with self._lock:
            self._roll()
            return dict(self._data.get(provider, {"requests": 0, "tokens": 0}))

    def check(self, provider: str, max_requests: int | None, max_tokens: int | None, next_tokens: int) -> None:
        t = self.totals(provider)
        if max_requests and t["requests"] + 1 > max_requests:
            raise LLMError(f"Daily request budget reached ({t['requests']}/{max_requests} requests today, "
                           "llm.groq.daily_request_budget). Try tomorrow.", kind="daily")
        if max_tokens and t["tokens"] + next_tokens > max_tokens:
            raise LLMError(f"Daily token budget reached ({t['tokens']}/{max_tokens} tokens today, "
                           "llm.groq.daily_token_budget). Try tomorrow.", kind="daily")

    def add(self, provider: str, tokens: int) -> None:
        with self._lock:
            self._roll()
            d = self._data.setdefault(provider, {"requests": 0, "tokens": 0})
            d["requests"] += 1
            d["tokens"] += max(int(tokens), 0)

    def reset(self) -> None:
        with self._lock:
            self._day, self._data = None, {}


LEDGER = UsageLedger()


def estimate_tokens(messages: list[Message]) -> int:
    return int(sum(len(m.get("content") or "") + 8 for m in messages) / CHARS_PER_TOKEN) + 1


# GPT-OSS cites sources as 【S1】 (fullwidth brackets); the citation validator and the UI
# expect [S1]. A per-character map is safe across streamed pieces.
_BRACKETS = str.maketrans({"\u3010": "[", "\u3011": "]"})


def normalize_answer(text: str) -> str:
    return text.translate(_BRACKETS)


# ---- Reasoning ("thinking") removal ---------------------------------------------------
_THINK_BLOCK = re.compile(r"<think>.*?(?:</think>|$)", re.S)


def strip_think(text: str) -> str:
    return _THINK_BLOCK.sub("", text).lstrip() if "<think>" in text else text


class ThinkFilter:
    """Streaming version of strip_think: drops <think>...</think> even when a tag is split
    across pieces."""
    OPEN, CLOSE = "<think>", "</think>"

    def __init__(self) -> None:
        self.buf, self.inside, self.started = "", False, False

    def feed(self, text: str) -> str:
        self.buf += text
        out = []
        while True:
            tag = self.CLOSE if self.inside else self.OPEN
            i = self.buf.find(tag)
            if i >= 0:
                if not self.inside:
                    out.append(self.buf[:i])
                self.buf, self.inside = self.buf[i + len(tag):], not self.inside
                continue
            keep = next((n for n in range(min(len(tag) - 1, len(self.buf)), 0, -1)
                         if tag.startswith(self.buf[-n:])), 0)
            if not self.inside:
                out.append(self.buf[:len(self.buf) - keep])
            self.buf = self.buf[len(self.buf) - keep:]
            text = "".join(out)
            if not self.started:            # no leading blank line left over by a removed block
                text = text.lstrip()
                self.started = bool(text)
            return text

    def flush(self) -> str:
        out, self.buf = ("" if self.inside else self.buf), ""
        return out


# ---- Schemas ---------------------------------------------------------------------------
def strict_schema(schema: dict) -> dict:
    """A copy of `schema` that follows Groq's strict-mode rules: every object lists all its
    properties in `required` and sets additionalProperties to false; keywords listed in
    STRICT_UNSUPPORTED are removed (the caller validates locally anyway). Enums are kept, so
    the dynamic list of grounded ATT&CK techniques still constrains decoding."""
    def walk(node):
        if isinstance(node, list):
            return [walk(n) for n in node]
        if not isinstance(node, dict):
            return node
        node = {k: walk(v) for k, v in node.items() if k not in STRICT_UNSUPPORTED}
        if node.get("type") == "object" or "properties" in node:
            props = node.get("properties", {})
            optional = set(props) - set(node.get("required", []))
            if optional:
                raise ValueError(f"strict mode needs every property required (optional: {sorted(optional)}); "
                                 "make them nullable and required instead")
            node["required"] = list(props)
            node["additionalProperties"] = False
        return node
    return walk(copy.deepcopy(schema))


class LLMClient:
    def __init__(self, cfg: dict[str, Any] | None = None) -> None:
        self.cfg = llm_config() if cfg is None else copy.deepcopy(cfg)
        validate_llm_config(self.cfg)        # ConfigError (a ValueError) on a bad provider
        self.provider: str = self.cfg["provider"]
        self.last_call: CallInfo | None = None
        self.pace_max_wait_s: float | None = None     # batch jobs raise it; None = config value
        self.allow_fallback = False                   # the app turns it on; an evaluation must not mix models
        self._model: str | None = None                # the model of the route being tried; None = main model

    @classmethod
    def for_provider(cls, provider: str, model: str | None = None) -> "LLMClient":
        """Reject unavailable providers before attempting a request."""
        cfg = llm_config(validate=False)
        cfg["provider"] = provider
        if model and provider in PROVIDERS:
            cfg[provider]["model"] = model
        return cls(cfg)

    @property
    def model(self) -> str:
        return self._model or self.cfg[self.provider]["model"]

    def routes(self) -> list[tuple[str, str]]:
        """(provider, model) in the order they are tried."""
        main = self.cfg["provider"]
        out = [(main, self.cfg[main]["model"])]
        if self.allow_fallback:
            out += [(main, m) for m in self.cfg[main].get("fallback_models") or ()]
            if self.cfg.get(BACKUP):
                out.append((BACKUP, self.cfg[BACKUP]["model"]))
        return out

    def ledger_key(self, provider: str, model: str) -> str:
        """Daily limits are per model, so each fallback has its own count."""
        return provider if (provider, model) == self.routes()[0] else f"{provider}:{model}"

    @property
    def is_cloud(self) -> bool:
        return self.provider in CLOUD_PROVIDERS

    @property
    def context_budget_tokens(self) -> int | None:
        """Token budget for the retrieved sources (cloud only); RagPipeline trims to it."""
        if not self.is_cloud:
            return None
        value = self.cfg[self.provider].get("context_tokens")
        return int(value) if value else None

    def chat(self, messages: list[Message], stream: bool = True,
             schema: dict | None = None) -> Iterator[str]:
        """`schema`: a JSON schema the answer must follow (constrained decoding), or None.
        Structured output is always requested without streaming (Groq does not stream it)."""
        routes, failed = self.routes(), []
        main, main_wait = routes[0], self.pace_max_wait_s
        # First pass: a short wait on each route. Second: a full wait on the one that is free soonest.
        for provider, model in routes:
            if failed and failed[-1][1].kind in ("timeout", "connection") and provider == failed[-1][0][0]:
                failed.append(((provider, model), failed[-1][1]))      # same server: no point in asking again
                continue
            try:
                wait = main_wait if len(routes) == 1 else float(self.cfg[main[0]].get("switch_after_s", 8))
                yield from self._try_route(provider, model, wait, messages, stream, schema, failed)
                return
            except LLMError as e:
                # After the first words, switching would repeat or contradict them.
                if e.kind not in SWITCH or self.last_call.ttft_s is not None or len(routes) == 1:
                    raise
                failed.append(((provider, model), e))
        waiting = [f for f in failed if f[1].kind == "rate_limit_wait" and f[1].retry_after is not None]
        if waiting:
            (provider, model), _ = min(waiting, key=lambda f: f[1].retry_after)
            yield from self._try_route(provider, model, main_wait, messages, stream, schema, failed)
            return
        raise failed[0][1]

    def _try_route(self, provider: str, model: str, wait: float | None, messages: list[Message], stream: bool,
                   schema: dict | None, failed: list) -> Iterator[str]:
        """One request to one model. The filtering of outgoing text runs again for each of them."""
        main = self.routes()[0]
        self.provider, self._model, self._wait = provider, model, wait
        self.last_call = CallInfo(provider, model, self.is_cloud)
        if (provider, model) != main and failed:
            self.last_call.switched_from, self.last_call.switch_reason = main[1], failed[0][1].kind
        try:
            validate_llm_config(self.cfg)
            yield from self._chat_openai(messages, stream and not schema, schema)
            self.last_call.status = "ok"
        except LLMError as e:
            self.last_call.status, self.last_call.error_kind = "error", e.kind
            raise
        finally:
            self.provider, self._model = main[0], None

    def complete(self, messages: list[Message], schema: dict | None = None) -> str:
        """Convenience wrapper: return the full answer as one string."""
        return "".join(self.chat(messages, stream=False, schema=schema))

    def _payload(self, messages: list[Message], stream: bool, schema: dict | None) -> dict[str, Any]:
        c, model = self.cfg[self.provider], self.model
        payload: dict[str, Any] = {"model": model, "messages": messages, "stream": stream,
                                   "temperature": self.cfg["temperature"]}
        profile = model_profile(c, model)
        if self.provider == "groq":
            payload["max_completion_tokens"] = int(c["max_completion_tokens"])
            payload["reasoning_effort"] = profile.get("reasoning_effort", "low")
            payload["include_reasoning"] = False
        else:                                    # the common subset of OpenAI-compatible services
            payload["max_tokens"] = int(c["max_completion_tokens"])
        if schema:
            payload["response_format"] = {"type": "json_schema", "json_schema": {
                "name": "response", "strict": True, "schema": strict_schema(schema)}}
        return payload

    def _chat_openai(self, messages: list[Message], stream: bool, schema: dict | None) -> Iterator[str]:
        c, info = self.cfg[self.provider], self.last_call
        key_env = c["api_key_env"]
        key = api_key_for(self.cfg, self.provider)
        if not key:
            raise LLMError(f"No API key for {self.provider}: set {key_env} in the .env file (see .env.example) "
                           "and retry.", kind="missing_key")
        try:
            protected = protect_messages(messages, extra_secrets=(key,))
        except OutboundBlocked as e:
            raise LLMError(f"Not sent to the cloud: {e}.", kind="blocked") from None
        info.redactions = protected.redactor.summary()
        est = estimate_tokens(protected.messages)
        info.estimated_prompt_tokens = est
        ledger = self.ledger_key(self.provider, self.model)
        if self.provider in CLOUD_PROVIDERS:
            limit = int(c.get("max_prompt_tokens") or 0)
            if limit and est > limit:
                raise LLMError(f"The prompt is too large for the token budget (~{est} > {limit} tokens, "
                               "llm.groq.max_prompt_tokens): lower the number of sources.", kind="budget")
            LEDGER.check(ledger, c.get("daily_request_budget"), c.get("daily_token_budget"),
                         est + int(c.get("max_completion_tokens") or 0))
        pacer = pacer_for(self.provider, self.model, c.get("pacing"))
        reserved = None
        # Conservative: the prompt estimate plus the whole completion cap; corrected with
        # the real usage once the provider reports it.
        want = est + int(c.get("max_completion_tokens") or 0)
        if pacer is not None:
            try:
                info.paced_s = pacer.acquire(want, self._wait)
            except PacingTimeout as e:
                raise LLMError(f"Rate limit pacing: the next {self.provider} request would wait about "
                               f"{e.wait_s:.0f} s for {e.reason}. Wait a moment and retry.",
                               kind="rate_limit_wait", retry_after=e.wait_s) from None
            reserved = pacer.last_event
        self._pacer = pacer
        payload = self._payload(protected.messages, stream, schema)
        t0 = time.perf_counter()
        r = self._post(key, payload, stream)
        output_chars = 0
        try:
            if not stream:
                text = self._read_json_answer(r, schema, protected.redactor)
                info.latency_s = time.perf_counter() - t0
                output_chars = len(text)
                yield text
            else:
                for piece in self._read_stream(r, protected.redactor, t0):
                    output_chars += len(piece)
                    yield piece
                info.latency_s = time.perf_counter() - t0
        finally:
            r.close()
            spent = info.total_tokens if info.total_tokens is not None else est + int(output_chars / CHARS_PER_TOKEN)
            if info.attempts:
                LEDGER.add(ledger, spent)
            if pacer is not None:
                pacer.record_actual(reserved, spent)
                pacer.observe_headers(info.rate_limit, next_tokens=want)

    def _read_json_answer(self, r: requests.Response, schema: dict | None, redactor: Redactor) -> str:
        try:
            data = r.json()
        except ValueError:
            raise LLMError("The provider returned a response that is not JSON.", kind="invalid_response") from None
        self._record_usage(data)
        choices = data.get("choices") or []
        if not choices or not isinstance(choices[0], dict):
            raise LLMError("The provider returned no answer (empty choices).", kind="empty")
        choice = choices[0]
        content = strip_think((choice.get("message") or {}).get("content") or "")
        if choice.get("finish_reason") == "length" and (schema or not content.strip()):
            raise LLMError("The model ran out of tokens before finishing its answer: raise "
                           f"llm.{self.provider}.max_completion_tokens or lower the number of sources.", kind="length")
        if not content.strip():
            raise LLMError("The model returned an empty answer. Retry.", kind="empty")
        return redactor.restore(normalize_answer(content), json_safe=bool(schema))

    def _read_stream(self, r: requests.Response, redactor: Redactor, t0: float) -> Iterator[str]:
        info, think, restorer = self.last_call, ThinkFilter(), StreamRestorer(redactor)
        done, produced = False, False
        try:
            for raw in r.iter_lines():
                # SSE responses carry no charset, so requests would guess Latin-1: decode
                # each complete line as UTF-8 ourselves (a line never splits a character).
                line = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
                if not line or not line.startswith("data:"):
                    continue
                data = line[len("data:"):].strip()
                if data == "[DONE]":
                    done = True
                    break
                try:
                    obj = json.loads(data)
                except ValueError:
                    raise LLMError("The provider sent a malformed stream chunk.", kind="invalid_response") from None
                if obj.get("error"):
                    raise LLMError("The provider reported an error during the answer: "
                                   + self._safe(str(obj["error"].get("message", ""))), kind="interrupted")
                self._record_usage(obj)
                choices = obj.get("choices") or []
                piece = choices[0].get("delta", {}).get("content") if choices else None
                if piece:                        # "reasoning" deltas are never part of the answer
                    out = restorer.feed(think.feed(normalize_answer(piece)))
                    if out:
                        if info.ttft_s is None:
                            info.ttft_s = time.perf_counter() - t0
                        produced = True
                        yield out
        except requests.exceptions.RequestException:
            raise LLMError("The answer stream was interrupted: the text above is incomplete. Retry the "
                           "question (it is not resent automatically, to avoid a duplicated answer).",
                           kind="interrupted") from None
        if not done:
            raise LLMError("The answer stream ended early: the text above is incomplete. Retry the question.",
                           kind="interrupted")
        tail = restorer.feed(think.flush()) + restorer.flush()
        if tail:
            produced = True
            yield tail
        if not produced:
            raise LLMError("The model returned an empty answer. Retry.", kind="empty")

    def _record_usage(self, data: dict) -> None:
        usage = data.get("usage") or (data.get("x_groq") or {}).get("usage")
        if not isinstance(usage, dict) or usage.get("total_tokens") is None:
            return
        info = self.last_call
        info.prompt_tokens = usage.get("prompt_tokens")
        info.completion_tokens = usage.get("completion_tokens")
        info.total_tokens = usage.get("total_tokens")

    def _safe(self, text: str) -> str:
        """Provider text with any key or Authorization value removed, shortened."""
        key = api_key_for(self.cfg, self.provider) if self.is_cloud else None
        return scrub_secrets(text, Redactor(), extra_secrets=(key,) if key else ())[:300]

    def _post(self, key: str, payload: dict, stream: bool) -> requests.Response:
        """POST with bounded retries on transient errors; returns an OK response.
        Retries happen before any text is produced, so a streamed answer is never duplicated."""
        c, info = self.cfg[self.provider], self.last_call
        url = f"{c['base_url'].rstrip('/')}/chat/completions"
        retries = int(c.get("max_retries", self.cfg.get("max_retries", 2)))
        max_wait = float(self.cfg.get("max_retry_wait_s", 30))
        timeout = float(c.get("timeout_s") or self.cfg["timeout_s"])
        for attempt in range(retries + 1):
            info.attempts = attempt + 1
            try:
                r = requests.post(url, json=payload, headers={"Authorization": f"Bearer {key}"},
                                  stream=stream, allow_redirects=False, timeout=(CONNECT_TIMEOUT_S, timeout))
            except requests.exceptions.Timeout:
                err = LLMError(f"{self.provider} did not answer within {timeout:.0f} s.", kind="timeout")
            except requests.exceptions.ConnectionError:
                err = LLMError(f"Cannot reach {self.provider} ({c['base_url'].split('//')[-1].split('/')[0]}). "
                               "Check the internet connection.", kind="connection")
            except requests.exceptions.RequestException as e:
                raise LLMError(f"The request to {self.provider} failed ({type(e).__name__}).",
                               kind="connection") from None
            else:
                info.rate_limit = {k: v for k, v in r.headers.items() if k.lower().startswith("x-ratelimit-")}
                if 200 <= r.status_code < 300:
                    return r
                err = self._error(r)
                r.close()
            pacer = getattr(self, "_pacer", None)
            if pacer is not None and err.retry_after:
                pacer.hold(err.retry_after, "the provider's Retry-After")
            if not err.retryable or attempt >= retries:
                raise err
            wait = err.retry_after if err.retry_after is not None else min(2.0 ** attempt, max_wait)
            if wait > max_wait:
                raise LLMError(f"{err} The provider asks to wait {wait:.0f} s, longer than the "
                               f"{max_wait:.0f} s we accept (llm.max_retry_wait_s).",
                               status=err.status, kind=err.kind, retry_after=wait)
            time.sleep(wait)
        raise LLMError("The provider kept failing.", kind="server")      # not reached

    def _error(self, r: requests.Response) -> LLMError:
        """Map an HTTP error to a user-facing LLMError (no key, no request content)."""
        status, env = r.status_code, self.cfg[self.provider]["api_key_env"]
        try:
            detail = str(r.json()["error"]["message"])
        except Exception:
            detail = r.text[:200]
        detail = self._safe(detail)
        try:
            retry_after = float(r.headers["retry-after"])
        except (KeyError, ValueError):
            retry_after = None
        model_missing = status == 404 or (status == 400 and re.search(
            r"model.*(not found|does not exist|decommissioned|not supported)|model_not_found", detail, re.I))
        if status == 401:
            return LLMError(f"The {self.provider} API key was rejected (401): check {env} in .env.",
                            status=status, kind="auth")
        if status == 403:
            return LLMError(f"Access denied by {self.provider} (403): the key may not be allowed to use "
                            f"{self.model}.", status=status, kind="forbidden")
        if model_missing:
            return LLMError(f"Model {self.model} is not available on {self.provider} ({status}). "
                            "Pick another model in the sidebar or in GROQ_MODEL.", status=status,
                            kind="model_unavailable")
        if status == 413:
            return LLMError("The request is too large for the provider (413): lower the number of sources.",
                            status=status, kind="too_large")
        if status == 429:
            return LLMError(f"Rate limit reached on {self.provider} (429): wait a moment and retry. {detail}",
                            status=status, kind="rate_limit", retry_after=retry_after)
        if status == 498:
            return LLMError(f"{self.provider} is at capacity (498): retry later.", status=status,
                            kind="capacity", retry_after=retry_after)
        if status >= 500:
            return LLMError(f"{self.provider} server error ({status}): retry later.", status=status,
                            kind="server", retry_after=retry_after)
        return LLMError(f"{self.provider} rejected the request ({status}): {detail}", status=status,
                        kind="invalid_request")


__all__ = ["LLMClient", "LLMError", "CallInfo", "LEDGER", "ConfigError", "strict_schema", "strip_think",
           "ThinkFilter", "estimate_tokens"]
