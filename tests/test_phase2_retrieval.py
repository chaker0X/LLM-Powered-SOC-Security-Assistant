"""Phase 2: query processing, fusion, de-duplication, source-aware selection, budget,
evidence gate on the improved profile, and pacing (mocked time). No model, no network."""

import json
from types import SimpleNamespace

import pytest

from soc_assistant.alerts import AlertAnalyzer, build_alert_messages
from soc_assistant.ingest.documents import Chunk
from soc_assistant.llm.pacing import Pacer, PacingTimeout, pacer_for, parse_reset
from soc_assistant.llm.prompts import NO_CONTEXT
from soc_assistant.rag import RagPipeline, Retrieval, fit_budget
from soc_assistant.retrieval.hybrid import Hit, rrf
from soc_assistant.retrieval.query import classify, normalize, process_query
from soc_assistant.retrieval.selection import dedupe, prefer_sources, rerank, select_for_alert

MODEL = "BAAI/bge-small-en-v1.5"


def chunk(doc_id, n=0, text=None, source=None, tids=None, title=None):
    source = source or ("attack" if doc_id.startswith("attack:") else doc_id.split(":")[0])
    tids = tids if tids is not None else ([doc_id.split(":")[1]] if source == "attack" else [])
    return Chunk(chunk_id=f"{doc_id}#{n}", doc_id=doc_id, title=title or doc_id.split(":")[1], section="",
                 text=text or f"{doc_id} header\nbody text number {n} about {doc_id}", source_id=source,
                 url="u", license="x", technique_ids=tids)


def hit(c, score=1.0, dense=0.7):
    return Hit(c, score, dense, 1, 1)


# ---- Query processing -----------------------------------------------------------------------
def test_normalize_whitespace_ids_and_variants():
    assert normalize("  what   is t1059.001 in Power Shell e-mail ") == "what is T1059.001 in powershell email"


def test_abbreviations_are_appended_not_replaced():
    pq = process_query("RDP brute force then C2 beacon")
    assert pq.text.startswith("RDP brute force then C2 beacon")
    assert "remote desktop protocol" in pq.text and "command and control" in pq.text
    assert pq.original == "RDP brute force then C2 beacon"


def test_negations_and_technical_terms_survive():
    pq = process_query("lsass.exe was NOT accessed without -enc")
    assert "NOT" in pq.text and "without" in pq.text and "-enc" in pq.text and "lsass.exe" in pq.text


@pytest.mark.parametrize("text,intent", [
    ("How do I contain a ransomware infection on a file server?", "procedure"),
    ("A supplier with VPN access to our network was hacked. What now?", "procedure"),
    ("What are the first response steps for a phishing email?", "procedure"),
    ("What is T1003.001?", "technique"),
    ("How can I detect T1021.001?", "technique"),
    ("Explain pass the hash", "technique"),
    ("A Word document started powershell.exe with an -enc argument", "symptom"),
])
def test_intent_classification(text, intent):
    assert classify(text) == intent


def test_alert_intent_is_kept_when_given():
    assert process_query("Encoded PowerShell launched by Word", intent="alert").intent == "alert"


# ---- Fusion, de-duplication, reranking --------------------------------------------------------
def test_weighted_rrf():
    assert rrf([[1, 2], [2, 1]]) == rrf([[1, 2], [2, 1]], weights=[1, 1])
    fused = dict(rrf([[1, 2], [2, 1]], k=60, weights=[2.0, 1.0]))
    assert fused[1] > fused[2]                         # the heavier list wins a tie
    assert fused[1] == pytest.approx(2 / 61 + 1 / 62)


def test_dedupe_limits_chunks_per_document_and_near_duplicates():
    a0, a1, a2 = (chunk("attack:T1", i, text=f"h\n{w} detection guidance for this technique section")
                  for i, w in enumerate(["description", "mitigation", "procedure"]))
    copy_text = "header\nthe very same passage copied into another playbook word for word"
    p, q = chunk("aws:X", 0, text=copy_text), chunk("certsg:Y", 0, text=copy_text)
    out = dedupe([hit(a0), hit(a1), hit(a2), hit(p), hit(q)], max_per_doc=2, near_duplicate=0.8)
    assert [h.chunk.chunk_id for h in out] == ["attack:T1#0", "attack:T1#1", "aws:X#0"]


def test_dedupe_on_empty_results():
    assert dedupe([], 1, 0.8) == []


def test_rerank_boosts_title_match_and_keeps_scores_separate():
    a = hit(chunk("attack:T1", title="Kerberoasting"), score=0.020)
    b = hit(chunk("attack:T2", title="Something else"), score=0.021)
    out = rerank([b, a], "kerberoasting service tickets", [], title_weight=0.01)
    assert out[0].chunk.doc_id == "attack:T1"
    assert out[0].score == 0.020 and out[0].rerank_score > 0.021     # RRF score unchanged


def test_prefer_sources_by_intent():
    att, pb = hit(chunk("attack:T1"), score=0.020), hit(chunk("aws:P"), score=0.019)
    assert prefer_sources([att, pb], "procedure", {"procedure": 0.3})[0] is pb
    assert prefer_sources([att, pb], "technique", {"technique": 0.3})[0] is att
    assert prefer_sources([pb, att], "procedure", {})[0] is pb       # no boost: order unchanged


# ---- Source-aware selection for alerts -------------------------------------------------------
def test_alert_gets_a_playbook_linked_by_its_title():
    attack = [hit(chunk(f"attack:T1566.00{i}", tids=["T1566.001"])) for i in range(1, 5)]
    linked = hit(chunk("austinsonger:T1566-Phishing", title="T1566 Phishing"), dense=0.3)
    unrelated = hit(chunk("aws:IRP-DoS"), dense=0.9)
    sel = select_for_alert(attack, [unrelated, linked], 4, {"austinsonger:T1566-Phishing": {"T1566"}}, 0.95)
    assert sel.playbook is linked and len(sel.hits) == 4 and sel.hits[-1] is linked


def test_alert_without_relevant_playbook_says_so_instead_of_filling():
    attack = [hit(chunk(f"attack:T104{i}")) for i in range(6)]
    sel = select_for_alert(attack, [hit(chunk("aws:IRP-DoS"), dense=0.5)], 4, {}, 0.7)
    assert sel.playbook is None and sel.playbook_missing
    assert all(h.chunk.source_id == "attack" for h in sel.hits) and len(sel.hits) == 4
    assert "no relevant" in sel.notes[0]


def test_alert_playbook_by_cosine():
    attack = [hit(chunk("attack:T1486"))]
    pb = hit(chunk("counteractive:playbook-ransomware"), dense=0.75)
    assert select_for_alert(attack, [pb], 4, {}, 0.7).playbook is pb


# ---- Budget and citation numbering ------------------------------------------------------------
def test_budget_keeps_the_protected_playbook_and_drops_lower_ranked_attack():
    big = "x" * 3500                                   # ~1000 tokens each
    hits = [hit(chunk(f"attack:T{i}", text=big)) for i in range(3)] + [hit(chunk("aws:PB", text=big))]
    kept, dropped = fit_budget(hits, 2500, protect={"aws:PB#0"})
    assert [h.chunk.doc_id for h in kept] == ["attack:T0", "aws:PB"] and dropped == 2   # 1000 + 1000 fit
    kept, dropped = fit_budget(hits, 3500, protect={"aws:PB#0"})
    assert [h.chunk.doc_id for h in kept] == ["attack:T0", "attack:T1", "aws:PB"] and dropped == 1


def test_budget_on_empty_and_without_budget():
    assert fit_budget([], 100) == ([], 0)
    h = [hit(chunk("attack:T1"))]
    assert fit_budget(h, None) == (h, 0)


def test_citation_numbers_match_the_final_sources_after_trimming():
    big = "x" * 3500
    hits = [hit(chunk(f"attack:T{i}", text=big)) for i in range(4)]
    kept, _ = fit_budget(hits, 2500)
    msgs = build_alert_messages({"rule": {"name": "r"}}, Retrieval(kept, 0.8, 0.6))
    text = msgs[1]["content"]
    assert text.count('<data id="S') == len(kept) == 2
    assert 'id="S2"' in text and 'id="S3"' not in text


# ---- Improved profile end to end, with a fake retriever ----------------------------------------
class FakeRetriever:
    def __init__(self, best, attack, playbooks=()):
        self.best = best
        self.attack, self.playbooks = attack, list(playbooks)
        self.chunks = [h.chunk for h in attack + self.playbooks] + [chunk("attack:T1059.001")]
        self.dense = SimpleNamespace(embedder=SimpleNamespace(model_name=MODEL))
        self.queries = []

    def fused_candidates(self, query, n, mode="hybrid", weights=(1, 1), rrf_k=None, sources="all"):
        self.queries.append(query)
        pool = self.playbooks if sources == "playbooks" else self.attack + self.playbooks
        return pool[:n], self.best

    def best_dense(self, query):
        return self.best


class CountingLLM:
    context_budget_tokens = None

    def __init__(self):
        self.calls = 0

    def chat(self, messages, stream=True, schema=None):
        self.calls += 1
        yield "Answer [S1]."


def improved(retriever, llm=None, **pcfg):
    pipe = RagPipeline(retriever=retriever, llm=llm or CountingLLM(), profile="improved")
    pipe.pcfg = {**pipe.pcfg, **pcfg}
    return pipe


def test_improved_gate_refuses_weak_evidence_without_calling_the_llm():
    llm = CountingLLM()
    pipe = improved(FakeRetriever(0.2, [hit(chunk("aws:IRP-DoS"))]), llm)
    answer, r = pipe.answer("best pizza in Paris?")
    assert r.refused and answer == NO_CONTEXT and llm.calls == 0 and r.profile == "improved"


def test_improved_unknown_id_is_refused_and_known_id_is_pinned_first():
    attack = [hit(chunk(f"attack:T1{i}00")) for i in range(5)]
    pipe = improved(FakeRetriever(0.3, attack))
    assert pipe.retrieve("What is T9999?").refused
    r = pipe.retrieve("what is t1059.001?")
    assert not r.refused and r.hits[0].chunk.doc_id == "attack:T1059.001"     # exact match preserved


def test_improved_retired_id_is_mapped(monkeypatch):
    attack = [hit(chunk("attack:T1100"))]
    pipe = improved(FakeRetriever(0.3, attack))
    pipe.revoked = {"T1003.009": "T1059.001"}
    r = pipe.retrieve("Explain T1003.009")
    assert r.renamed == {"T1003.009": "T1059.001"} and r.hits[0].chunk.doc_id == "attack:T1059.001"


def test_improved_retrieval_on_empty_candidates():
    pipe = improved(FakeRetriever(0.9, []))
    r = pipe.retrieve("lateral movement with psexec")
    assert r.hits == [] and not r.refused


def test_gate_uses_the_original_question_not_the_expanded_one():
    calls = []
    fr = FakeRetriever(0.9, [hit(chunk("attack:T1021.001"))])
    fr.best_dense = lambda q: calls.append(q) or 0.9
    improved(fr).retrieve("RDP from an unknown host")
    assert calls == ["RDP from an unknown host"]                 # processed text differs, gate uses original
    assert "remote desktop protocol" in fr.queries[0]


def test_alert_prepare_uses_source_aware_selection_and_never_leaks_labels():
    attack = [hit(chunk(f"attack:T1566.00{i}", tids=["T1566.001"])) for i in range(1, 5)]
    pb = hit(chunk("austinsonger:T1566-Phishing", title="T1566 Phishing"), dense=0.2)
    pipe = improved(FakeRetriever(0.8, attack, [pb]))
    rec = {"alert": {"alert_id": "X", "rule": {"name": "Macro attachment"}, "email": {"subject": "Invoice"}},
           "label": {"technique_id": "T1566.001", "injected": False}}
    prep = AlertAnalyzer(pipe).prepare(rec["alert"])
    r = prep.result.retrieval
    assert r.intent == "alert" and r.playbook is pb and r.hits[-1] is pb
    sent = json.dumps(prep.messages)
    assert '"label"' not in sent and "injected" not in sent


def test_alert_prepare_states_a_missing_playbook():
    attack = [hit(chunk(f"attack:T104{i}")) for i in range(5)]
    pipe = improved(FakeRetriever(0.8, attack, [hit(chunk("aws:IRP-DoS"), dense=0.1)]))
    prep = AlertAnalyzer(pipe).prepare({"rule": {"name": "Port scan"}})
    assert prep.result.retrieval.playbook_missing and any("no relevant" in n for n in prep.result.notes)


def test_baseline_profile_is_still_available():
    pipe = RagPipeline(retriever=FakeRetriever(0.9, [hit(chunk("attack:T1100"))]), llm=CountingLLM(),
                       profile="baseline")
    with pytest.raises(AttributeError):            # the baseline path never calls the new API
        pipe.retriever.search_with_score
    with pytest.raises(ValueError):
        RagPipeline(retriever=FakeRetriever(0.9, []), llm=CountingLLM(), profile="nope")


# ---- Pacing with mocked time ------------------------------------------------------------------
class Clock:
    def __init__(self):
        self.t = 1000.0
        self.slept = []

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.slept.append(round(s, 2))
        self.t += s


def test_pacer_waits_for_the_token_window():
    c = Clock()
    p = Pacer(requests_per_minute=25, tokens_per_minute=7000, max_wait_s=120, clock=c, sleep=c.sleep)
    assert p.acquire(3000) == 0 and p.acquire(3000) == 0
    c.t += 10
    waited = p.acquire(3000)                        # 9000 > 7000: wait until the first leaves the window
    assert waited == pytest.approx(50.0) and c.slept == [50.0]


def test_pacer_corrects_estimates_with_actual_usage():
    c = Clock()
    p = Pacer(tokens_per_minute=7000, clock=c, sleep=c.sleep)
    p.acquire(3000)
    p.record_actual(p.last_event, 1200)
    p.acquire(3000)
    assert p.acquire(2500) == 0                     # 1200 + 3000 + 2500 fits


def test_pacer_request_limit_and_max_wait():
    c = Clock()
    p = Pacer(requests_per_minute=2, tokens_per_minute=10**6, max_wait_s=5, clock=c, sleep=c.sleep)
    p.acquire(10)
    p.acquire(10)
    with pytest.raises(PacingTimeout) as e:
        p.acquire(10)
    assert e.value.wait_s == pytest.approx(60) and "requests/min" in e.value.reason and c.slept == []


def test_pacer_respects_provider_headers_and_retry_after():
    c = Clock()
    p = Pacer(clock=c, sleep=c.sleep, max_wait_s=100)
    p.observe_headers({"x-ratelimit-remaining-tokens": "100", "x-ratelimit-reset-tokens": "7.5s"}, next_tokens=2000)
    assert p.acquire(2000) == pytest.approx(7.5)
    p.hold(12, "Retry-After")
    assert p.acquire(10) == pytest.approx(12)


def test_parse_reset_formats():
    assert parse_reset("2m59.56s") == pytest.approx(179.56)
    assert parse_reset("7.66s") == pytest.approx(7.66)
    assert parse_reset("450ms") == pytest.approx(0.45)
    assert parse_reset("12") == 12.0 and parse_reset("") is None and parse_reset("soon") is None


def test_pacers_are_per_provider_and_model():
    cfg = {"enabled": True}
    a = pacer_for("groq", "openai/gpt-oss-120b", cfg)
    assert a is pacer_for("groq", "openai/gpt-oss-120b", cfg)
    assert a is not pacer_for("groq", "openai/gpt-oss-20b", cfg)
    assert pacer_for("groq", "m", {"enabled": False}) is None and pacer_for("groq", "m", None) is None


def test_request_too_large_for_the_minute_window_fails_at_once():
    p = Pacer(tokens_per_minute=1000)
    with pytest.raises(PacingTimeout):
        p.acquire(5000)


# ---- Resumable live evaluation (no request) -----------------------------------------------------
def _eval_module():
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parents[1] / "eval" / "phase2_groq_alerts.py"
    spec = importlib.util.spec_from_file_location("phase2_groq_alerts", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_interrupted_evaluation_resumes_without_repeating_successes(tmp_path):
    m = _eval_module()
    progress = tmp_path / "progress.jsonl"
    m.append(progress, {"alert_id": "A1", "status": "ok", "llm_called": True, "total_tokens": 1800})
    m.append(progress, {"alert_id": "A2", "status": "error", "error_kind": "rate_limit", "llm_called": True,
                        "total_tokens": None, "estimated_tokens": 1500})
    records = [{"alert": {"alert_id": a}} for a in ("A1", "A2", "A3")]
    done = m.load_progress(progress)
    assert [r["alert"]["alert_id"] for r in m.pending(records, done)] == ["A2", "A3"]
    history = [json.loads(l) for l in progress.read_text(encoding="utf-8").splitlines()]
    assert m.tokens_spent(done, history) == 1800 + 1500          # failed attempts still count
    m.append(progress, {"alert_id": "A2", "status": "ok", "llm_called": True, "total_tokens": 1700})
    assert [r["alert"]["alert_id"] for r in m.pending(records, m.load_progress(progress))] == ["A3"]
