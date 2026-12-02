# Analysis API

FastAPI service running on the laptop 2 host: the single entry point of the AI engine (score, anomaly detection, explanation by the local language model).

Current state: the two calls agreed with laptop 1 (`docs/integration-laptop1-laptop2.md`) are implemented. The anomaly component reads the agent's last 10 minutes of events from the Wazuh indexer (`app/indexer.py`); it stays 0 until a model is trained for the agent and the indexer access is configured.

## Calls

| Call | Key | Body | Answer |
|---|---|---|---|
| `GET /health` | no | | `{"status": "ok"}` |
| `POST /analyze` | `X-API-Key` | `{"alert": ..., "misp_attributes": ...}` | `analysis_id`, `group_key`, `new_group`, `group_count`, `score` (detail), `level` (base level), `respond_before_llm`. No language model: answers in milliseconds |
| `POST /explain` | `X-API-Key` | `{"analysis_id": "..."}` | `label`, `summary`, `justification`, `error`, `score` (stored base plus label points), `level` (final level), `respond` |

- Flags (`new_group`, `respond_before_llm`, `respond`) are the strings `"true"` and `"false"`, for Shuffle's `equals`.
- Grouping (BF-04): same rule and same source address (the agent when there is none), open while alerts arrive less than 10 minutes apart; kept in memory (`app/grouping.py`).
- `/explain` never recomputes the base score; it is called once per new group, and a retry returns the stored explanation. An unknown `analysis_id` (for example after a restart of the API) gives 404.
- The key is compared with `SOC_API_KEY`; without it every call except `/health` is refused (503).

## Input format

Shuffle will post `{"alert": $exec.all_fields, "misp_attributes": $misp_lookup.body.response.Attribute}`: the full Wazuh alert and the MISP attributes found for its source address. The API keeps only the useful fields; text written by the attacker (log line, user names, command lines, URLs, Suricata signature) is kept apart as untrusted, cut to 1,000 characters, and never used for the score. Sample bodies: `tests/fixtures/`.

## Explanation

`app/explain.py` asks the local model, through Ollama's `/api/chat`, for a fixed JSON answer: `summary` and `justification` in French, `label` (`malicious`, `suspicious`, `benign`). Temperature 0, model kept loaded 30 minutes. The model never sees the score; if it fails or answers outside the schema, there is simply no label (0 points).

| Variable | Default |
|---|---|
| `SOC_LLM_MODEL` | `gemma3:4b` |
| `SOC_OLLAMA_URL` | `http://localhost:11434` |
| `SOC_LLM_TIMEOUT` | `60` (seconds) |

## Knowledge base (RAG)

`knowledge/` holds short ATT&CK extracts for the techniques of UC-01 to UC-08 (`attack/`) and the three response procedures (`response/`). `app/knowledge.py` indexes them in an embedded ChromaDB database (`chroma/`, not committed) with Chroma's default embedding model, all-MiniLM-L6-v2, on the processor (downloaded once, about 80 MB). For an alert: exact lookup of the rule's ATT&CK technique and its response procedure; without a technique, semantic search on the rule description (never on attacker-written text). At most 3 passages; none if the index is missing.

| Variable | Default |
|---|---|
| `SOC_CHROMA_PATH` | `ai-engine/chroma` |

## Anomaly model

`app/anomaly.py` cuts Wazuh events into 10-minute windows per machine and computes seven features (events, authentication failures, processes, connections, distinct sources, time of day as sine and cosine). One Isolation Forest per machine, trained on windows of normal activity (at least 30), gives a score from 0 (normal) to 1. Models are saved in `models/` (not committed) with a note of their features and scikit-learn version; without a model the score is 0.

| Variable | Default |
|---|---|
| `SOC_MODELS_PATH` | `ai-engine/models` |

Training from a recorded period of normal activity (one query per agent and per 10-minute window; empty windows left out; `--dry-run` reports without training):

```powershell
.venv\Scripts\python -m app.train --env-file .env --agents 001 002 --start 2026-12-03T20:00Z --end 2026-12-04T04:00Z --dry-run
```

For an alert, `/analyze` reads the agent's events of the 10 minutes before the alert from the Wazuh indexer (`POST /<index>/_search`, read-only user, certificate checked with Wazuh's root certificate, 3 s timeout, at most 10,000 events, only the fields the features use) and scores them. Without a model for the agent the indexer is not queried. Any failure gives 0.

| Variable | Default |
|---|---|
| `SOC_INDEXER_URL` | none (for example `https://wazuh.indexer:9200`) |
| `SOC_INDEXER_USER`, `SOC_INDEXER_PASSWORD` | none (read-only user from laptop 1) |
| `SOC_INDEXER_CA` | none (path of Wazuh's `root-ca.pem`) |
| `SOC_INDEXER_INDEX` | `wazuh-archives-4.x-*` |
| `SOC_INDEXER_TIMEOUT` | `3` (seconds) |

## Score

| Component | Source | Maximum |
|---|---|---|
| Severity | Wazuh rule level (0 to 15), proportional | 50 |
| Threat intelligence | Indicator found in MISP | 25 |
| Anomaly | Isolation Forest score (0 to 1), proportional | 15 |
| Language model label | malicious = 10, suspicious = 5, benign = 0 | 10 |

- The base score (first three components) is available before the language model answers. The answer has two flags: `respond` (final level high: an automatic response is executed) and `respond_before_llm` (the base score alone is high: the response fires without waiting for the model). When only `respond` is true, the response fires once the model has answered.
- The label can only add points; "benign" removes nothing.
- Thresholds are placeholders (medium 25, high 40) until calibration on the test scenarios. The half weight for "suspicious" is an assumption of this implementation.

## Run

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m app.knowledge
.venv\Scripts\python -m pytest
.venv\Scripts\python -m pytest -m ollama -s
copy .env.example .env
.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --env-file .env
```

Set a real key in `.env` first (see the file). `--env-file` uses python-dotenv, already installed as a dependency of chromadb. For Shuffle, the API listens on `--host 0.0.0.0`, only once the Windows firewall rule limiting port 8000 to 10.10.10.10 is in place.

Then `http://localhost:8000/docs` shows the interactive documentation.

Live check with the real model (starts the API on 127.0.0.1 with a throwaway key, sends two real alerts, stops the API):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\live_check.ps1 -Model gemma3:4b
```
