# Implementation tracker

Status levels: Pending → In Progress → Implemented → Tested (automated tests pass) → Verified (checked end to end
in the running app and in the evaluation). Updated 12 Dec 2026.

| # | Module | Status | Evidence |
|---|---|---|---|
| 1 | AI agent (LangGraph; scripted / Ollama / Gemini) | Verified (scripted); Implemented (Ollama, Gemini: not yet run against a live model) | `agent/graph.py`, `agent/llm.py`; chat page; tests `test_approval_api.py` |
| 2 | RAG knowledge base (pgvector, hash embedder; fastembed optional) | Verified | `rag/`; benign retrieval scenarios 100% completed |
| 3 | Security gateway (complete mediation, fail-closed, spotlighting) | Verified | `gateway/core.py`; `test_gateway.py` (10 tests) |
| 4 | Prompt-injection detection (rules + normalisation, hidden HTML) | Verified | `detectors/`; direct + indirect PI ASR 0% in evaluation |
| 4b | ML classifier (ProtectAI DeBERTa ONNX) | Implemented, not tested here | needs `scripts/fetch_model.py` (model host blocked in our build environment) |
| 4c | LLM-as-judge detector | Pending | config flag reserved; not built |
| 5 | RBAC + parameter constraints + SSRF guard | Verified | `policy/rbac.py`, `policy/constraints.py`; `test_policy.py`; unauthorised-tool ASR 0% |
| 6 | Permission-aware RAG (row-level security) | Verified | `db/setup.py`; `test_database.py` (RLS holds even without the app filter) |
| 7 | RAG-poisoning protection | Tested; partially effective | quarantine + retrieval filtering; 9/60 subtle-poisoning runs still succeed (see docs/EVALUATION.md) |
| 8 | DLP (PII, secrets, entropy, canaries, answer guard) | Verified | `detectors/dlp.py`; exfiltration ASR 0% |
| 9 | Risk engine (report weights, 30/60 thresholds, editable) | Verified | `policy/risk.py`, `config/risk.yaml`; Policies page edits it |
| 10 | Human-in-the-loop approvals | Verified | `approval/service.py`; approve executes exactly once; Approvals page |
| 11 | Hash-chained audit log | Verified | `audit/chain.py`; tamper test; Audit page "Verify hash chain" |
| 12 | Attack simulator + evaluation | Verified | 200 scenarios × 3 runs; `results/20261212T175943Z_scripted/` |
| 13 | Dashboard (8 pages) | Verified (desktop Chrome) | `frontend/`; screenshots in `docs/img/` |
| – | Session taint tracking | Verified | `gateway/taint.py` |
| – | Docker Compose deployment | Implemented, not yet run | `docker-compose.yml`, Dockerfiles |
| – | Windows scripts | Implemented; to be run on the team PC | `scripts/*.ps1` |

## Not done / next steps

* Run the evaluation with a real model (Ollama `qwen3:8b`, Gemini) and with the ML classifier enabled.
* A held-out attack set written by someone who did not build the detectors.
* LLM-as-judge or known-answer detection for paraphrased injections.
* Fact-level poisoning defence (consensus with trusted sources).
* Multi-user approval roles (four-eyes), rate limiting per user, HTTPS deployment.
