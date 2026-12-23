"""Outbound data protection (what may be sent to a cloud LLM)."""

import json

import pytest

from soc_assistant.llm.outbound import (
    SECRET, OutboundBlocked, Redactor, StreamRestorer, protect_messages, redact_alert, scrub_secrets)

ALERT = {
    "alert_id": "ALR-0009", "rule": {"name": "Suspicious logon"},
    "process": {"command_line": r"net use \\FS01 /user:CORP\j.martin && copy C:\Users\j.martin\a.txt"},
    "host": {"name": "WS-FIN-023"}, "user": {"name": "j.martin"},
    "source": {"ip": "198.51.100.23"}, "destination": {"ip": "198.51.100.23"},
    "email": {"from": {"address": "eve@evil.example"}}, "cloud": {"account": {"id": "123456789012"}},
}


def test_identity_fields_get_stable_placeholders_everywhere():
    red, r = redact_alert(ALERT)
    text = json.dumps(red)
    for value in ("WS-FIN-023", "j.martin", "198.51.100.23", "eve@evil.example", "123456789012"):
        assert value not in text
    assert red["host"]["name"] == "HOST_1" and red["user"]["name"] == "USER_1"
    assert red["source"]["ip"] == red["destination"]["ip"] == "IP_1"             # same value, same placeholder
    assert "CORP\\USER_1" in red["process"]["command_line"] and "Users\\USER_1" in red["process"]["command_line"]
    assert red["rule"]["name"] == "Suspicious logon" and red["alert_id"] == "ALR-0009"
    assert ALERT["host"]["name"] == "WS-FIN-023"                                  # original kept locally


def test_alert_with_ground_truth_is_blocked():
    with pytest.raises(OutboundBlocked, match="label"):
        redact_alert({**ALERT, "label": {"technique_id": "T1078"}})


def test_restore_is_json_safe():
    r = Redactor()
    ph = r.placeholder("CORP\\j.martin", "USER")
    raw = json.dumps({"summary": f"Account {ph} and <{ph}> logged on"})
    assert json.loads(r.restore(raw, json_safe=True))["summary"] == \
        "Account CORP\\j.martin and CORP\\j.martin logged on"


@pytest.mark.parametrize("secret", [
    "AKIAABCDEFGHIJKLMNOP", "gsk_" + "a" * 40, "sk-proj-" + "b" * 30, "ghp_" + "c" * 36,
    "xoxb-123456789012-abcdef", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlMTIz",
    "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----",
])
def test_known_secret_formats_are_removed(secret):
    out = scrub_secrets(f"value: {secret} end", Redactor())
    assert secret not in out and SECRET in out


def test_assigned_secrets_keep_the_name_and_hide_the_value():
    r = Redactor()
    out = scrub_secrets('password=Winter2026! "api_key": "abc123xyz" Authorization: Bearer abcdefgh12345 '
                        "https://admin:pa55@db.example/x", r)
    for s in ("Winter2026!", "abc123xyz", "abcdefgh12345", "pa55"):
        assert s not in out
    assert "password=" in out and "Bearer" in out and r.secrets == 4


def test_technical_facts_are_kept():
    text = ("T1059.001 and T1003.001 [S1][S2]; sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08; "
            "https://attack.mitre.org/techniques/T1059/001/ the token budget is high")
    out = protect_messages([{"role": "user", "content": text}]).messages[0]["content"]
    assert out == text


def test_messages_are_minimised_and_identifiers_redacted():
    p = protect_messages([{"role": "user", "content": "from 10.0.0.5\n\n\n\nto 10.0.0.5          bob@x.example"}])
    assert p.messages[0]["content"] == "from REDACTED_IP_1\n\nto REDACTED_IP_1  REDACTED_EMAIL_1"


@pytest.mark.parametrize("messages", [[], [{"role": "tool", "content": "x"}], [{"role": "user", "content": 3}],
                                      [{"role": "user", "content": '{"ground_truth": 1}'}], "not a list"])
def test_invalid_input_blocks_the_request(messages):
    with pytest.raises(OutboundBlocked):
        protect_messages(messages)


def test_unexpected_failure_blocks_instead_of_leaking(monkeypatch):
    from soc_assistant.llm import outbound

    def broken(*a, **k):
        raise KeyError("bug")
    monkeypatch.setattr(outbound, "scrub_secrets", broken)
    with pytest.raises(OutboundBlocked, match="failed"):
        protect_messages([{"role": "user", "content": "hi"}])


def test_stream_restorer_handles_placeholders_split_across_pieces():
    r = Redactor()
    r.placeholder("10.0.0.5", "REDACTED_IP")
    s = StreamRestorer(r)
    pieces = ["Isolate host REDACTED", "_IP", "_1 now, then reimage it carefully and", " check logs."]
    out = "".join(s.feed(p) for p in pieces) + s.flush()
    assert out == "Isolate host 10.0.0.5 now, then reimage it carefully and check logs."
