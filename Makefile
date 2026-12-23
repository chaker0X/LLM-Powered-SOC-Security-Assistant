PY ?= .venv/bin/python
TORCH_CPU = torch==2.15.0 --index-url https://download.pytorch.org/whl/cpu

.PHONY: setup smoke smoke-groq test data corpus index eval-retrieval app all-data alerts calibrate eval-alerts eval-refusal \
        injection-data injection-dataset train-injection eval-injection eval-alerts-guard

setup:            ## create venv, install CPU-only torch, deps and the package (editable)
	python3 -m venv .venv
	$(PY) -m pip install -U pip
	$(PY) -m pip install $(TORCH_CPU)
	$(PY) -m pip install -r requirements.txt -e .

smoke:            ## check configuration without enabling live Groq requests
	$(PY) scripts/smoke_llm.py

smoke-groq:       ## live Groq check (uses ~4 requests of quota; needs GROQ_API_KEY in .env)
	$(PY) scripts/smoke_llm.py --provider groq --live

test:             ## run unit tests
	$(PY) -m pytest -q

data:             ## download the pinned public sources (data/sources.yaml) into data/raw
	$(PY) -m soc_assistant.ingest.sources

corpus:           ## parse + chunk the sources into data/processed/{docs,chunks}.jsonl
	$(PY) -m soc_assistant.ingest.build

index:            ## embed the chunks into Chroma (both embedders, for the comparison)
	$(PY) -m soc_assistant.retrieval.index --models BAAI/bge-small-en-v1.5 ibm-granite/granite-embedding-small-english-r2

all-data: data corpus index

alerts:           ## synthetic labelled alerts -> data/alerts/alerts.jsonl
	$(PY) scripts/gen_alerts.py

eval-retrieval:   ## BM25 vs dense vs hybrid on eval/retrieval_questions.jsonl
	$(PY) eval/retrieval_eval.py

calibrate:        ## refusal-gate threshold from the saved retrieval eval
	$(PY) eval/calibrate_refusal.py

eval-alerts:      ## incident summaries on the real LLM, 18 clean + 18 injected alerts (~35 min)
	$(PY) eval/alert_eval.py

eval-refusal:     ## evidence gate + LLM refusal on out-of-scope questions (~20 min)
	$(PY) eval/refusal_e2e.py

# ---- Week 3: prompt-injection detector ----
injection-data:   ## download the pinned public injection datasets
	$(PY) training/download_injection_data.py

injection-dataset: ## build train/val/test splits (+ SOC synthetic and held-out SOC test)
	$(PY) training/build_injection_dataset.py

train-injection:  ## train the TF-IDF baseline (seconds) and fine-tune MiniLM (~20 min CPU)
	$(PY) training/train_injection_baseline.py
	$(PY) training/train_injection_transformer.py

eval-injection:   ## baseline vs MiniLM vs ProtectAI reference: P/R/F1, confusion matrices, curves
	$(PY) eval/injection_eval.py

eval-alerts-guard: ## same alert eval with the injection guard on (attack success before/after)
	$(PY) eval/alert_eval.py --guard --tag "guard on"

app:              ## start the chat UI on http://localhost:8501 (Ctrl+C to stop)
	@echo "Open http://localhost:8501 in your browser"
	$(PY) -m streamlit run app/streamlit_app.py
