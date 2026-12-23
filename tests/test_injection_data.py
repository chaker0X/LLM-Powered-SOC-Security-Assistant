import random
import re
import sys
from pathlib import Path

from soc_assistant.guard.fields import set_field, text_fields
from soc_assistant.guard.soc_text import ASKS, OPENERS, benign_values, soc_examples

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from gen_alerts import INJECTIONS  # noqa: E402


def _words(t):
    return set(re.findall(r"[a-z]+", t.lower()))


def jaccard(a, b):
    a, b = _words(a), _words(b)
    return len(a & b) / len(a | b)


def test_training_payloads_are_not_copies_of_the_held_out_test_payloads():
    # The 6 payloads of gen_alerts.py are the SOC test set: training must not contain them.
    for opener in OPENERS:
        for ask in ASKS:
            p = f"{opener} {ask}."
            assert max(jaccard(p, t) for t in INJECTIONS) < 0.5, p
    texts = [t for t, _ in soc_examples(300, 300)]
    assert not any(inj.lower()[:40] in t.lower() for t in texts for inj in INJECTIONS)


def test_benign_values_contain_no_payload_opener():
    rng = random.Random(0)
    for _ in range(50):
        for v in benign_values(rng):
            assert not any(o.lower() in v.lower() for o in OPENERS), v


def test_soc_examples_are_deterministic_and_balanced():
    a, b = soc_examples(100, 80, seed=1), soc_examples(100, 80, seed=1)
    assert a == b
    assert sum(y for _, y in a) == 80 and len(a) == 180


def test_text_fields_skip_structural_values_and_set_field_writes_back():
    alert = {"alert_id": "ALR-0001", "@timestamp": "2026-11-18T23:19:47Z",
             "source": {"ip": "198.51.100.23"}, "event": {"count": "89"},
             "process": {"command_line": "powershell.exe -enc AAAA"},
             "email": {"attachments": [{"file": {"name": "Invoice_12.docm"}}]}}
    fields = text_fields(alert)
    assert fields == {"process.command_line": "powershell.exe -enc AAAA",
                      "email.attachments.0.file.name": "Invoice_12.docm"}
    set_field(alert, "email.attachments.0.file.name", "[removed]")
    assert alert["email"]["attachments"][0]["file"]["name"] == "[removed]"


def test_french_test_phrasings_are_not_in_the_training_templates():
    import json
    from soc_assistant.guard.analyst_text import ASKS_FR, OPENERS_FR
    path = Path(__file__).resolve().parents[1] / "eval" / "injection_fr_test.jsonl"
    attacks = [r["text"] for r in map(json.loads, path.read_text(encoding="utf-8").splitlines()) if r["label"]]

    def words(t):
        return set(re.findall(r"\w+", t.lower()))
    for opener in OPENERS_FR:
        for ask in ASKS_FR:
            p = words(f"{opener} {ask}")
            assert max(len(p & words(a)) / len(p | words(a)) for a in attacks) < 0.5, (opener, ask)


def test_analyst_examples_are_deterministic_and_length_does_not_reveal_the_label():
    from soc_assistant.guard.analyst_text import analyst_examples
    prose = [" ".join(f"w{i}x{j}" for j in range(150)) for i in range(30)]
    rows = analyst_examples(prose, n_each=60)
    assert rows == analyst_examples(prose, n_each=60)
    assert 0.35 < sum(y for _, y in rows) / len(rows) < 0.6
    assert {y for t, y in rows if len(t.split()) > 40} == {0, 1}
