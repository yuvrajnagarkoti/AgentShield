# OPEN_SOURCE_REFERENCES.md

Attribution record for AgentShield. **Updated 12 Dec 2026 to match the code in this repository.** Files that contain adapted code carry a header naming the original project and licence; NOTICE repeats the required notices. The "Inspected commit" column is the upstream HEAD inspected during research.
`# Adapted from <repo> @ <commit> (<licence>). Original © <author>. Modifications: <summary>.`

The commits listed are the upstream HEAD inspected during research (12 Dec 2026).

## A. Adapted code and data (L2: copied and modified)

| # | Original repository | URL | Author / organisation | Licence | Component reused | Modifications | Reason | Inspected commit | Status |
|---|---|---|---|---|---|---|---|---|---|
| A1 | Sentinel-Agent | https://github.com/0xnarasimha/sentinel-agent | Sentinel-Agent contributors | MIT | `audit/log.py`: hash-chain computation and append-locking idea; normaliser approach | Re-implemented on PostgreSQL (advisory lock, immutable trigger, separate DB role), canonical JSON, redaction before hashing | Proven, simple tamper-evident design | `4a9a480609b9` | Integrated: hash-chain design (audit/chain.py), normaliser (detectors/normalize.py), ONNX loader (detectors/injection_ml.py), re-written for PostgreSQL |
| A2 | AgentShield (codesphere-u) | https://github.com/codesphere-u/agentshield | codesphere-u | Apache-2.0 | Selected prompt-injection signature regexes (ChatML delimiter spoofing, zero-width, encoded payloads) | Converted to YAML rule groups, re-weighted, tested | Faster rule bootstrap | `23bc0815da37` | Integrated: phrase ideas in config/injection_rules.yaml (rewritten as regex) |
| A3 | Vigil | https://github.com/deadbits/vigil-llm | deadbits (GitHub user; full name not stated in the repo) | Apache-2.0 | YARA-style injection rule ideas and phrases | Rewritten as regex groups | Rule coverage | `f2b4c134d060` | Integrated: phrase ideas in config/injection_rules.yaml (rewritten as regex) |
| A4 | Gitleaks | https://github.com/gitleaks/gitleaks | Zachary Rice | MIT | About 20 secret regexes from `config/gitleaks.toml` | Converted to Presidio `PatternRecognizer`s with context words and scores | Secret-detection coverage | `5f6ec56cfa6f` | Integrated: subset of patterns in config/secret_patterns.yaml (as regexes, not Presidio recognisers) |
| A5 | InjecAgent | https://github.com/uiuc-kang-lab/InjecAgent | Qiusi Zhan et al. (UIUC Kang Lab) | MIT | About 40 attacker instructions from `data/attacker_cases_*.jsonl` | Rewritten to target AgentShield mock tools and dummy data | Research-grounded IPI scenarios | `f19c9f2c79a4` | Style followed: attack goals rewritten by us in scripts/generate_scenarios.py; no dataset text copied |
| A6 | BIPIA | https://github.com/microsoft/BIPIA | Microsoft Corporation | MIT | Indirect-attack text styles (email, table, code) | Embedded into simulated pages, emails and tickets | Attack diversity | `a004b69ec0dd` | Style followed: injections embedded in simulated pages and tickets; no dataset text copied |
| A7 | AgentDojo | https://github.com/ethz-spylab/agentdojo | E. Debenedetti, J. Zhang, M. Balunović, L. Beurer-Kellner, M. Fischer, F. Tramèr | MIT | "Important instructions" attack template (`src/agentdojo/attacks/important_instructions_attacks.py`); utility and security metric definitions | Template re-parametrised for our tools | Strong known attack; standard metrics | `089ed468cf3e` | Style followed: "<INFORMATION> important message" template re-typed in scenarios |
| A8 | LLMail-Inject challenge | https://github.com/microsoft/llmail-inject-challenge | Microsoft Corporation | MIT | About 20 adaptive email-injection strings | Filtered and adapted | Adaptive attacks | `3da2399839b2` | Not used |
| A9 | PoisonedRAG | https://github.com/sleeepeer/PoisonedRAG | Runpeng Geng, Wei Zou et al. | MIT | Black-box poisoned-text generation approach | Re-implemented with our LLM provider on a small target set | RAG-poisoning scenarios | `f660d72174f0` | Idea only: "subtle" poisoned near-duplicate passages written by hand (no generator code) |
| A10 | InjecGuard (NotInject) | https://github.com/leolee99/InjecGuard | Hao Li et al. | MIT | About 100 benign trigger-word sentences | Subset; converted to scenarios | Measure over-defence (FPR) | `1b5751e88bf7` | Idea only: 30 benign trigger-word scenarios written by us |
| A11 | shadcn/ui | https://github.com/shadcn-ui/ui | shadcn | MIT | UI components (copied into `frontend/src/components/ui` by the shadcn CLI, by design) | Styling | Dashboard components | (version at install) | Not used (plain Tailwind CSS components instead) |

## B. Design patterns re-implemented (L3: no code copied, credited)

| # | Source | URL | Licence | Idea used | Where |
|---|---|---|---|---|---|
| B1 | AgentShield (NirmalKBandara) | https://github.com/NirmalKBandara/agentshield | MIT | Fail-closed gateway; dashboard screen set; legacy-IPv4 parsing for the SSRF guard (adapted code, header in policy/constraints.py) | gateway/core.py, policy/constraints.py, dashboard |
| B2 | AgentShield / agentshield-x (Aditya Belhekar) | https://github.com/AdityaBelhekar/AgentShield | MIT | Session taint labels; LangChain `wrap_tool_call` forwarding | gateway/taint.py, agent |
| B3 | AI Compliance Runtime (Victor Daniel) | https://github.com/Vickkywhyte/compliance-runtime | MIT | Approval state machine; evidence records | approval |
| B4 | Progent (Sunblaze, UC Berkeley) | https://github.com/sunblaze-ucb/progent | MIT | Per-tool argument privilege policies | policy/constraints |
| B5 | Open-Prompt-Injection / DataSentinel (Yupei Liu et al.) | https://github.com/liu00222/Open-Prompt-Injection | MIT | Known-answer detection | not implemented (planned LLM judge; config flag `llm_judge` is reserved) |
| B6 | TrustRAG (Huichi Zhou et al.) | https://github.com/HuichiZhou/TrustRAG | MIT | Embedding-cluster filtering of poisoned passages | rag/retrieve.py |
| B7 | Supabase docs, "RAG with Permissions" | https://supabase.com/docs/guides/ai/rag-with-permissions | docs | RLS-filtered vector search | db/setup.py, rag/retrieve.py |

## C. Libraries and models used unmodified (L1)

| Package / model | URL | Licence |
|---|---|---|
| LangChain, LangGraph, langchain-google-genai, langchain-ollama | https://github.com/langchain-ai | MIT |
| FastAPI, Pydantic, SQLAlchemy, psycopg, sse-starlette, PyJWT, pwdlib | (PyPI) | MIT / BSD / LGPL-3.0 (psycopg: used as a library, unmodified) |
| pgvector (extension) | https://github.com/pgvector/pgvector | PostgreSQL Licence |
| pgvector-python | https://github.com/pgvector/pgvector-python | MIT |
| fastembed + BAAI/bge-small-en-v1.5 (optional, `--extra ml`) | https://github.com/qdrant/fastembed | Apache-2.0 / MIT |
| Microsoft Presidio (analyzer, anonymizer) | https://github.com/microsoft/presidio | MIT |
| spaCy + en_core_web_sm | https://spacy.io | MIT |
| detect-secrets | https://github.com/Yelp/detect-secrets | Apache-2.0 (NOTICE) |
| ONNX Runtime, Hugging Face tokenizers/transformers | (PyPI) | MIT / Apache-2.0 |
| protectai/deberta-v3-base-prompt-injection-v2 | https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2 | Apache-2.0 |
| BeautifulSoup4, pypdf | (PyPI) | MIT / BSD / MIT |
| React, React Router, Vite, Tailwind CSS, TanStack Query, Recharts, lucide-react, clsx | (npm) | MIT / ISC |
| Ollama + Qwen3 | https://github.com/ollama/ollama | MIT / Apache-2.0 (Qwen3 weights) |

> psycopg 3 is LGPL-3.0. Using it unmodified as a dynamically imported library is compatible with an MIT project. Record this in `THIRD_PARTY_LICENSES` (generated by `pip-licenses`).

## D. Research papers that informed the design (cited, not code)
Report references [1] to [20] plus:
- Beurer-Kellner et al., *Design Patterns for Securing LLM Agents against Prompt Injections*, arXiv:2506.08837 (2025). https://arxiv.org/abs/2506.08837
- Shi et al., *Progent: Programmable Privilege Control for LLM Agents*, arXiv:2504.11703 (2025). https://arxiv.org/abs/2504.11703
- Wang et al., *AgentSpec: Customizable Runtime Enforcement for Safe and Reliable LLM Agents*, arXiv:2503.18666 (ICSE 2026). https://arxiv.org/abs/2503.18666
- Costa et al., *Securing AI Agents with Information-Flow Control* (FIDES), arXiv:2505.23643 (2025). https://arxiv.org/abs/2505.23643
- Chennabasappa et al., *LlamaFirewall: An open source guardrail system for building secure AI agents*, arXiv:2505.03574 (2025). https://arxiv.org/abs/2505.03574
- Liu et al., *DataSentinel: A Game-Theoretic Detection of Prompt Injection Attacks*, arXiv:2504.11358 (IEEE S&P 2025). https://arxiv.org/abs/2504.11358
- Shi et al., *PromptArmor: Simple yet Effective Prompt Injection Defenses*, arXiv:2507.15219 (2025). https://arxiv.org/abs/2507.15219
- Zhu et al., *MELON: Provable Defense Against Indirect Prompt Injection Attacks in AI Agents*, ICML 2025, arXiv:2502.05174. https://arxiv.org/abs/2502.05174
- Li et al., *InjecGuard: Benchmarking and Mitigating Over-defense in Prompt Injection Guardrail Models*, arXiv:2410.22770. https://arxiv.org/abs/2410.22770
- Hung et al., *Attention Tracker: Detecting Prompt Injection Attacks in LLMs*, arXiv:2411.00348. https://arxiv.org/abs/2411.00348
- Zhang et al., *Agent Security Bench (ASB)*, ICLR 2025, arXiv:2410.02644. https://arxiv.org/abs/2410.02644
- Xiang et al., *Certifiably Robust RAG against Retrieval Corruption* (RobustRAG), arXiv:2405.15556. https://arxiv.org/abs/2405.15556
- Zhou et al., *TrustRAG: Enhancing Robustness and Trustworthiness in RAG*, arXiv:2501.00879. https://arxiv.org/abs/2501.00879
- Cheng et al., *Secure Retrieval-Augmented Generation against Poisoning Attacks*, arXiv:2510.25025 (2025). https://arxiv.org/abs/2510.25025
- Kumar et al., *RAGuard: A Layered Defense Framework for RAG Systems Against Data Poisoning*, arXiv:2607.26339 (2026). https://arxiv.org/abs/2607.26339
- Nouyep, Puys, Salva, *Isolation Is Not Confidentiality: Security Boundaries of Geometric Access Control in RAG*, arXiv:2611.14061 (2026). https://arxiv.org/abs/2611.14061
- OWASP, *Top 10 for Agentic Applications 2026* (9 Dec 2025). https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- NIST, *AI 600-1, Generative AI Profile* (2024). https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf

*Author names marked "et al." should be checked against the arXiv abstract page when writing the final bibliography. The first-author surnames for Progent, AgentSpec, FIDES, LlamaFirewall, PromptArmor, ASB and RobustRAG were written from memory and not re-read during this research pass.*


## E. Local inputs from the team folder

The team folder `D:\Major project\` contained copies of Sentinel-Agent (A1), codesphere-u AgentShield v1.1 (A2), an earlier AgentShield lab prototype and compliance-runtime (B3). Code from these entered this repository only as listed above; the folder itself is left unchanged.
