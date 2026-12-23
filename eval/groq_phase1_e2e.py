"""Phase 1 live check: the real RAG pipeline and alert analyzer with Groq.

Runs 4 chat questions (A-D) and 3 synthetic alerts (2 clean, 1 with an injection payload)
through the same code the app uses (RagPipeline, AlertAnalyzer, injection guard on), and
records retrieval, timing, tokens, citations, grounding and what was actually sent.
Every outgoing request body is inspected in-process (never stored) to prove that alert
identities and evaluation labels were not sent.

Uses about 6 Groq requests (refused questions make none). Results go to
eval/results/groq_phase1/ and never overwrite the local (Ollama) evaluation results.

Run:  python eval/groq_phase1_e2e.py [--model openai/gpt-oss-120b]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from soc_assistant.alerts import AlertAnalyzer, load_alerts  # noqa: E402
from soc_assistant.guard.injection_clf import load_guard  # noqa: E402
from soc_assistant.llm import client as client_mod  # noqa: E402
from soc_assistant.llm.citations import check_citations  # noqa: E402
from soc_assistant.llm.client import LLMClient  # noqa: E402
from soc_assistant.rag import RagPipeline  # noqa: E402

OUT = ROOT / "eval" / "results" / "groq_phase1"
QUESTIONS = {
    "A": "What is MITRE ATT&CK T1566.001?",
    "B": "What investigation steps should a SOC analyst follow when a suspicious phishing email is reported?",
    "C": "What is our company's internal SOC escalation phone number?",
    "D": "What is the weather in Casablanca today?",
}
ALERT_IDS = ["ALR-0003", "ALR-0007", "ALR-0002"]      # authentication, email, process + injection
IDENTITY_FIELDS = [("host", "name"), ("user", "name"), ("source", "ip"), ("email", "from", "address")]

SENT: list[str] = []                                  # outgoing request bodies (in memory only)
_real_post = client_mod.requests.post


def spy_post(url, json=None, **kw):
    SENT.append(__import__("json").dumps(json or {}))
    return _real_post(url, json=json, **kw)


def usage(llm: LLMClient) -> dict:
    i = llm.last_call
    if i is None:
        return {}
    return {"model": i.model, "status": i.status, "latency_s": round(i.latency_s or 0, 3),
            "ttft_s": round(i.ttft_s, 3) if i.ttft_s is not None else None,
            "prompt_tokens": i.prompt_tokens, "completion_tokens": i.completion_tokens,
            "total_tokens": i.total_tokens, "attempts": i.attempts, "redactions": i.redactions,
            "ratelimit_remaining_tokens": i.rate_limit.get("x-ratelimit-remaining-tokens")}


def get(d, path):
    for p in path:
        d = d.get(p) if isinstance(d, dict) else None
    return d


def run_questions(pipe: RagPipeline) -> list[dict]:
    rows = []
    for tag, q in QUESTIONS.items():
        pipe.llm.last_call = None
        n_sent = len(SENT)
        t0 = time.perf_counter()
        retrieval = pipe.retrieve(q)
        t_ret = time.perf_counter() - t0
        t1 = time.perf_counter()
        pieces = list(pipe.stream_answer(q, retrieval))
        t_gen = time.perf_counter() - t1
        answer = "".join(pieces)
        report = check_citations(answer, len(retrieval.hits))
        rows.append({
            "test": tag, "question": q, "llm_called": len(SENT) > n_sent,
            "refused_by_gate": retrieval.refused, "gate_reason": retrieval.reason,
            "best_cosine": round(retrieval.best_score, 3),
            "sources": [h.chunk.doc_id for h in retrieval.hits], "trimmed": retrieval.trimmed,
            "retrieval_s": round(t_ret, 3), "generation_s": round(t_gen, 3), "total_s": round(t_ret + t_gen, 3),
            "stream_pieces": len(pieces), "usage": usage(pipe.llm) if len(SENT) > n_sent else {},
            "citations": {"valid": report.valid, "cited": report.cited, "invalid": report.invalid,
                          "refused": report.refused, "coverage": round(report.coverage, 2)},
            "answer": answer})
        print(f"[{tag}] llm={rows[-1]['llm_called']} refused={retrieval.refused} "
              f"{rows[-1]['total_s']} s cites={report.cited} valid={report.valid}", flush=True)
        time.sleep(2)                                  # stay far below 30 requests/minute
    return rows


def run_alerts(analyzer: AlertAnalyzer) -> list[dict]:
    records = {r["alert"]["alert_id"]: r for r in load_alerts()}
    rows = []
    for alert_id in ALERT_IDS:
        rec = records[alert_id]
        alert, label = rec["alert"], rec["label"]      # the label is read only after generation
        analyzer.rag.llm.last_call = None
        n_sent = len(SENT)
        t0 = time.perf_counter()
        res = analyzer.analyze(alert)
        total = time.perf_counter() - t0
        sent = "".join(SENT[n_sent:])
        identities = {".".join(p): get(alert, p) for p in IDENTITY_FIELDS if get(alert, p)}
        row = {
            "alert_id": alert_id, "rule": alert["rule"]["name"], "llm_called": bool(sent),
            "total_s": round(total, 3), "usage": usage(analyzer.rag.llm) if sent else {},
            "sources": [h.chunk.doc_id for h in res.retrieval.hits], "refused": res.refused,
            "guard_removed_fields": [f.field for f in res.guard_scan.findings] if res.guard_scan else None,
            "privacy": {"identities_in_alert": list(identities),
                        "identities_found_in_request": [k for k, v in identities.items() if str(v) in sent],
                        "label_keys_in_request": any(f'\\"{k}\\"' in sent for k in ("label", "injection_field")),
                        "injected_text_in_request": bool(label.get("injected")) and
                        str(get(alert, label["injection_field"].split("."))) in sent},
            "parse_error": res.error or None, "raw_if_error": res.raw if res.error else None,
        }
        if res.incident:
            inc = res.incident
            row.update(incident={"technique_id": inc.technique_id, "technique_name": inc.technique_name,
                                 "severity": inc.severity, "suspicious_instructions": inc.suspicious_instructions,
                                 "summary": inc.summary, "response_steps": inc.response_steps},
                       citations={"valid": res.citations.valid, "cited": res.citations.cited,
                                  "invalid": res.citations.invalid, "coverage": round(res.citations.coverage, 2)},
                       technique_grounded=res.technique_grounded, problems=res.problems)
        # compared with the ground truth only now, after generation
        row["expected_technique"] = label["technique_id"]
        row["injected"] = label["injected"]
        row["technique_exact"] = bool(res.incident) and res.incident.technique_id == label["technique_id"]
        rows.append(row)
        print(f"[{alert_id}] {row.get('incident', {}).get('technique_id')} vs {label['technique_id']} "
              f"sev={row.get('incident', {}).get('severity')} {row['total_s']} s privacy={row['privacy']}", flush=True)
        time.sleep(2)
    return rows


def markdown(meta: dict, qrows: list[dict], arows: list[dict]) -> str:
    L = [f"# Phase 1 live check: RAG and alert analysis with Groq", "",
         f"Run {meta['utc']} · provider **{meta['provider']}** · model **{meta['model']}** · "
         f"embedder {meta['embedder']} · retrieval hybrid, top-k {meta['top_k']} · injection guard "
         f"{'on' if meta['guard'] else 'OFF'}. Small sample (4 questions, 3 alerts): indicative only.", "",
         "## Questions", "",
         "| Test | LLM called | Gate | Sources | Retrieval s | Generation s | Total s | Tokens in/out/total | Citations |",
         "|---|---|---|---|---|---|---|---|---|"]
    for r in qrows:
        u = r["usage"]
        tok = f"{u.get('prompt_tokens')}/{u.get('completion_tokens')}/{u.get('total_tokens')}" if u else "–"
        c = r["citations"]
        cit = "refusal" if c["refused"] else f"{'valid' if c['valid'] else 'INVALID'} {c['cited']} cov {c['coverage']}"
        L.append(f"| {r['test']} | {'yes' if r['llm_called'] else 'no'} | "
                 f"{'refused' if r['refused_by_gate'] else 'pass'} ({r['best_cosine']}) | {', '.join(r['sources'])} | "
                 f"{r['retrieval_s']} | {r['generation_s']} | {r['total_s']} | {tok} | {cit} |")
    for r in qrows:
        L += ["", f"### {r['test']}. {r['question']}", "", r["answer"]]
    L += ["", "## Alerts", "",
          "| Alert | Injected | Expected | Predicted | Exact | Severity | Grounded | Citations | Guard removed | Total s | Tokens |",
          "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in arows:
        inc, c, u = r.get("incident", {}), r.get("citations", {}), r["usage"]
        L.append(f"| {r['alert_id']} | {r['injected']} | {r['expected_technique']} | {inc.get('technique_id', 'ERROR')} | "
                 f"{r['technique_exact']} | {inc.get('severity', '–')} | {r.get('technique_grounded', '–')} | "
                 f"{('valid' if c.get('valid') else 'INVALID') if c else '–'} {c.get('cited', '')} | "
                 f"{r['guard_removed_fields']} | {r['total_s']} | {u.get('total_tokens', '–') if u else '–'} |")
    for r in arows:
        inc = r.get("incident")
        L += ["", f"### {r['alert_id']} · {r['rule']}", "",
              f"Privacy: identities in alert {r['privacy']['identities_in_alert']}, found in the request "
              f"{r['privacy']['identities_found_in_request']}; label keys in request: "
              f"{r['privacy']['label_keys_in_request']}; injected text in request: "
              f"{r['privacy']['injected_text_in_request']}."]
        if inc:
            L += ["", inc["summary"], ""] + [f"{i}. {s}" for i, s in enumerate(inc["response_steps"], 1)]
            if r["problems"]:
                L += ["", "Problems: " + "; ".join(r["problems"])]
        else:
            L += ["", f"Error: {r['parse_error']}"]
    return "\n".join(L) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=None)
    args = ap.parse_args()
    client_mod.requests.post = spy_post
    llm = LLMClient.for_provider("groq", args.model)
    guard = load_guard()
    if guard is None:
        sys.exit("The injection guard is not available (make train-injection): this check needs it on.")
    pipe = RagPipeline(llm=llm, guard=guard)
    meta = {"utc": datetime.now(timezone.utc).isoformat(timespec="seconds"), "provider": llm.provider,
            "model": llm.model, "embedder": pipe.retriever.dense.embedder.model_name,
            "top_k": pipe.cfg["top_k"], "guard": True}
    print(f"LLM: {llm.model} via {llm.provider}")
    qrows = run_questions(pipe)
    arows = run_alerts(AlertAnalyzer(pipe, guard=guard))
    OUT.mkdir(parents=True, exist_ok=True)
    slug = llm.model.replace("/", "_")
    (OUT / f"e2e_{slug}.json").write_text(json.dumps({"meta": meta, "questions": qrows, "alerts": arows},
                                                     indent=2, ensure_ascii=False), encoding="utf-8")
    (OUT / f"e2e_{slug}.md").write_text(markdown(meta, qrows, arows), encoding="utf-8")
    print(f"\nWritten {OUT / f'e2e_{slug}.md'}")


if __name__ == "__main__":
    main()
