# LLM-Powered SOC Security Assistant

A Streamlit chat for security operations center (SOC) analysts. Ask a security question, paste an alert, add SIEM observations, and export an incident report in one conversation. The assistant retrieves public playbooks and MITRE ATT&CK references locally and uses Groq to generate answers.

[Demo guide (French)](docs/demo.md) · [Groq setup (French)](docs/llm_providers.md) · [Retrieval](docs/retrieval.md) · [Validation report (French)](reports/final_corrections_report.md)

**Already set up?** Run `make app` from the project directory and open [localhost:8501](http://localhost:8501).

## Install on a new laptop

These commands use Linux or Ubuntu on Windows through WSL. You’ll need Git, Make, Python 3.12 with `venv`, internet access, and your own [Groq API key](https://console.groq.com/keys).

### Windows without WSL

In a terminal opened in the project folder (tested with Python 3.13):

```powershell
.\soc.cmd setup
.\soc.cmd build
.\soc.cmd app
```

`setup` installs the dependencies and creates `.env`: add your Groq key there. `build` downloads the public data, builds the search index and trains the injection filter. Training takes about an hour on a two-core laptop. `.\soc.cmd test` runs the offline tests and `.\soc.cmd check-groq` checks your key. The steps below are for Linux and WSL.

### 1. Clone the repository

```bash
git clone https://github.com/AymanDjioui/soc-assistant.git
cd soc-assistant
```

<a id="après-un-clonage"></a>

### 2. Install dependencies

Check that `python3 --version` reports Python 3.12. Run all remaining commands from the `soc-assistant` directory.

```bash
make setup
make test
```

`make setup` creates a virtual environment in `.venv` and installs the dependencies. `make test` runs the offline tests without a Groq key.

### 3. Prepare the search index and security filter

The repository includes synthetic alerts. The search index and trained prompt injection filter are separate. **Choose one setup path.**

**If you only have the GitHub repository**, run these commands in order. They download public data, build the search index, and train the local MiniLM classifier. This one-time step can take a while on a laptop.

```bash
make data
make corpus
.venv/bin/python -m soc_assistant.retrieval.index
make injection-data
make injection-dataset
.venv/bin/python training/train_injection_transformer.py
```

**If the project team gave you the prepared files**, skip the commands above. Copy the files and folders into the locations shown below. Use `chunks.jsonl` and `chroma/` from the same installation.

```text
soc-assistant/
├── data/processed/
│   ├── chunks.jsonl
│   ├── attack_revoked.json
│   └── chroma/
└── training/artifacts/
    └── injection_minilm/
```

### 4. Set your Groq key and start the app

Create a private `.env` file if you don’t already have one.

```bash
test -e .env || (umask 077 && cp .env.example .env)
```

Open `.env` in a text editor, paste your key after `GROQ_API_KEY=`, and save it. Keep `.env` private and leave [`.env.example`](.env.example) empty of credentials.

```bash
make app
```

Open [localhost:8501](http://localhost:8501) and ask **“What is SSH?”** Expand the sources below the answer to check that retrieval works. The BGE embedding model may download on first use. Generated answers consume Groq quota. Press **Ctrl+C** in the terminal to stop the app.

## Ask for a query

The app writes queries for you to run yourself. It never connects to a SIEM or a network.

| Ask | You get |
|---|---|
| “Filtre Wireshark pour ARP spoofing” | Display filters, how to confirm the attack, similar normal traffic |
| “Requête Wazuh pour la force brute” | A Dev Tools query, the logs it needs, its false positives |
| “Je veux des filtres Wireshark” | The list of attacks covered |

## Investigate an alert

**Use only synthetic or previously anonymized data.** The assistant supports English and French. The button labels below match the French interface.

1. Paste a text or JSON alert into the chat, or select a synthetic example with **＋**. You can include a question on a separate line.
2. Review the masked preview. Choose **Modifier** to edit and review again, **Annuler** to discard, or **Analyser** to confirm. If prompted, clarify whether you pasted an alert or a result.
3. Add observations as short sentences, CSV with headers, or a JSON array. Confirm each submission. Ask for a summary to see the combined evidence.
4. Open **Rapport** to download the active case as Markdown or JSON.
5. When you paste another alert, choose whether to add it to the current case or start a separate one. **Nouvelle conversation** clears the chat, active case, and drafts.

![Incident timeline and assessment for a synthetic SSH alert](reports/screenshots/final_corrections/17-synthese-finale.jpg)

## How it works

The app runs MiniLM injection detection, sensitive data masking, and document retrieval locally. It combines BM25 keyword search with BGE vector search in ChromaDB. The [source collection](data/sources.yaml) contains 4,837 passages from MITRE ATT&CK and four public playbook collections.

Groq is the only generation provider. Responses use `openai/gpt-oss-120b`. When that model reaches its limit or is down, the app switches to `openai/gpt-oss-20b` with the same key, because Groq counts limits per model, and says so under the answer. You can add a second OpenAI-compatible provider with the `BACKUP_API_*` settings in `.env` (see `.env.example`); it then receives the masked data too. General questions can be sent immediately. Recognized alerts and results require local review first. Once approved, masked evidence can accompany follow-up questions. If Groq is unavailable, keep the session open, check your connection and quota, then retry.

| Citation | What it refers to |
|---|---|
| `[Alert]` | The confirmed alert and its supplements |
| `[Result 1]`, `[Result 2]` | Observations submitted for the active case |
| `[S1]`, `[S2]` | Public documents retrieved for that answer |

## Limits and verification

- Review the cited passages before acting. Citation checks cannot guarantee that a passage supports a claim. A successful login, a high severity rating, or a suggested MITRE technique alone cannot establish compromise.
- The app suggests read-only Wazuh queries (five reviewed scenarios, `src/soc_assistant/wazuh.py`) and Microsoft Sentinel sign-in queries. It never executes them. The Wazuh queries were checked on sample events, not on a live server. Set the default product with `siem.default` in `config.yaml`. They target Wazuh 4.x: version 5 uses other index and field names. The app also gives Wireshark display filters for 16 network attacks (`src/soc_assistant/wireshark.py`), checked with tshark 4.6.
- Detection and masking can miss information. Use structured input for complex results. The app retains up to 50 rows per submission and includes up to 20 distinct rows per table plus local findings in the model context. It compares normalized rows and may miss duplicates described in different words.

The [validation report](reports/final_corrections_report.md) separates simulated tests from live Streamlit checks. Results in `eval/results/` are historical, except [the current injection filter](eval/results/injection_filter_current.md).

## Contributors

- **Ayman Djioui** led the project, developed weeks 0–1 and 3–4, reviewed week 2, and verified live model responses.
- **Amine Chaker** ([@chaker0X](https://github.com/chaker0X)) developed the week 2 refusal gate, citation validator, synthetic alert generator, and structured incident summaries.

## Attribution

This project uses MITRE ATT&CK®. © The MITRE Corporation. This work is reproduced and
distributed with the permission of The MITRE Corporation. Incident Response Methodologies
by CERT Société Générale (CC BY 3.0). Other playbooks are used under their MIT, MIT-0 and
Apache-2.0 licenses (see `data/sources.yaml`).
