# Works on Linux/macOS and on Windows (Git Bash or any shell with GNU make).
# Override the interpreter if needed:  make test PY=/path/to/python
ifeq ($(OS),Windows_NT)
  PYTHON ?= python
  PY ?= .venv/Scripts/python.exe
else
  PYTHON ?= python3
  PY ?= .venv/bin/python
endif
TORCH_CPU = torch==2.15.0 --index-url https://download.pytorch.org/whl/cpu

.PHONY: setup lock smoke test data verify-sources corpus index eval-retrieval app all-data alerts \
        guard-data guard-train guard-eval scan-corpus eval-attacks eval-alerts eval-answers guard-plots

setup:            ## create venv, install CPU-only torch, deps and the package (editable)
	$(PYTHON) -m venv .venv
	$(PY) -m pip install -U pip
	$(PY) -m pip install $(TORCH_CPU)
	$(PY) -m pip install -r requirements.txt -e .

lock:             ## pin every transitive dependency with hashes -> requirements.lock
	$(PY) -m pip install pip-tools
	$(PY) -m piptools compile --generate-hashes --strip-extras -o requirements.lock requirements.txt
	@echo "Install with: $(PY) -m pip install --require-hashes -r requirements.lock"

smoke:            ## check the LLM answers, measure speed, compare the model digest
	$(PY) scripts/smoke_llm.py

test:             ## run unit tests (no LLM, no index needed)
	$(PY) -m pytest -q

data:             ## download the pinned public sources into data/raw and update the lockfile
	$(PY) -m soc_assistant.ingest.sources

verify-sources:   ## check data/raw against data/sources.lock.json
	$(PY) -m soc_assistant.ingest.sources --verify

corpus:           ## verify the lockfile, then parse + chunk into data/processed/{docs,chunks}.jsonl
	$(PY) -m soc_assistant.ingest.build

index:            ## embed the chunks into Chroma (both embedders, for the comparison)
	$(PY) -m soc_assistant.retrieval.index --models BAAI/bge-small-en-v1.5 ibm-granite/granite-embedding-small-english-r2

all-data: data corpus index

alerts:           ## synthetic labelled alerts -> data/alerts/alerts.jsonl
	$(PY) scripts/gen_alerts.py

eval-retrieval:   ## BM25 vs dense vs hybrid on eval/retrieval_questions.jsonl (+ held-out set)
	$(PY) eval/retrieval_eval.py

guard-data:       ## injection-detector dataset (+ public deepset set), split by template -> data/guard/
	$(PY) scripts/build_injection_data.py --public

guard-train:      ## train the TF-IDF + logistic regression baseline -> training/artifacts/
	$(PY) training/train_baseline.py

guard-eval:       ## evaluate the guard on the test split and on the alert fields
	$(PY) eval/guard_eval.py

scan-corpus:      ## run the guard over every chunk of the knowledge base (false positives report)
	$(PY) scripts/scan_corpus.py

eval-attacks:     ## attack success rate on the injected alerts, guard on vs off (needs Ollama)
	$(PY) eval/attack_eval.py

eval-alerts:      ## technique mapping per template, descriptive vs opaque rule names (needs Ollama)
	$(PY) eval/alert_eval.py --rule-names both

eval-answers:     ## valid-citation rate and refusal accuracy on generated chat answers (needs Ollama)
	$(PY) eval/answer_eval.py

guard-plots:      ## confusion matrices, per-family chart and backend comparison -> eval/results/figures/
	$(PY) eval/plot_guard.py

app:              ## start the chat UI on http://localhost:8501
	$(PY) -m streamlit run app/streamlit_app.py
