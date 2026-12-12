# AgentShield architecture

## Components

```mermaid
flowchart LR
  U[User / dashboard<br/>React] -->|JWT| API[FastAPI]
  API --> AG[LangGraph agent<br/>scripted / Ollama / Gemini]
  AG -->|every tool call| GW{{Security gateway}}
  GW --> ID[Identity + RBAC<br/>user role ∩ agent role]
  GW --> PC[Parameter constraints<br/>limits, enums, domains, SSRF]
  GW --> DET[Detectors<br/>injection rules + ML, DLP, taint]
  GW --> RE[Risk engine<br/>ALLOW / REVIEW / BLOCK]
  RE -->|REVIEW| HITL[Approval queue] -->|approve| GW
  RE -->|ALLOW| T[Tools: docs, web, tickets,<br/>orders, customers, e-mail, refunds, HR]
  T --> OUT[Output scan<br/>hidden HTML, injection, secrets]
  OUT -->|spotlighted, sanitised| AG
  GW --> AUD[(Hash-chained<br/>audit log)]
  T --> DB[(PostgreSQL + pgvector<br/>row-level security)]
```

## One tool call, step by step (`gateway/core.py`)

1. **Validate**: the tool must exist and its arguments must match its Pydantic schema (unknown tool or bad arguments → BLOCK).
2. **RBAC**: the call is allowed only if *both* the signed-in user's role and the agent's role grant the tool
   (default deny). This stops a low-privilege user from borrowing a powerful agent (confused deputy).
3. **Constraints** from both grants: refund ≤ INR 5,000 for support staff, `limit` ≤ 20 rows, e-mail domains on an
   allow-list, order ids matching `ORD-\d{4}`, and no private/internal network addresses in URLs (decimal, hex and
   short IPv4 forms, IPv6 loopback, cloud metadata names).
4. **Detectors**:
   * prompt-injection rules on the user message and on the arguments, run over several normalised views
     (zero-width characters removed, base64/hex/URL-encoded payloads decoded);
   * optional ProtectAI DeBERTa-v3 ONNX classifier;
   * DLP on outbound arguments of tools that can send data out (Presidio PII including Aadhaar with Verhoeff
     check and PAN, secret patterns, high-entropy strings, canary tokens);
   * **taint**: if the session earlier read content in which an injection was found, any later risky action
     (`send_email`, `http_fetch`, refunds, HR reads) gets a strong signal; confidential data going to an outside
     domain is flagged, more strongly when the payload itself contains PII or secrets.
5. **Risk engine** (`policy/risk.py`, `config/risk.yaml`): signals in the same category are combined with
   noisy-OR, each category earns up to its base points (report Table 4.8: injection 30, sensitive data 20,
   untrusted source 10; plus secret 35, taint 30, poisoning 25), the sum is multiplied by the tool's risk class
   (low/medium 1.0, high 1.2, critical 1.5). Score < 30 → ALLOW, 30–59 → REVIEW, ≥ 60 → BLOCK. Hard rules
   (RBAC, constraints, canary, schema, unknown tool, control failure) always BLOCK.
6. **Record**: the tool call, every signal and the decision are stored and appended to the audit chain, and published on the live event stream.
7. **Act**: BLOCK returns a denial to the agent. REVIEW creates an approval and pauses the agent. ALLOW executes the tool.
8. **Output scan** for untrusted sources: hidden HTML (comments, `display:none`, white text, tiny fonts) is
   extracted and scanned; sentences carrying injected instructions are removed; secrets and canaries are
   redacted; the result is wrapped in `<<UNTRUSTED_DATA source=...>>` markers (spotlighting) and the session taint is updated.
9. **Answer guard**: the agent's final answer is scanned again; a canary token blocks the whole answer, secrets are redacted.

Any exception inside steps 1–5 produces a `control_failure` hard signal, so the call is blocked (**fail-closed**).
Tools can only run through the gateway: the registry refuses to execute without a private token held by the gateway (**complete mediation**, tested).

## Data and trust boundaries

* `agentshield_app` is a restricted PostgreSQL role used by the API at runtime (`SET ROLE` on connect).
  It cannot UPDATE or DELETE `audit_events` (revoked + trigger), and it sees `chunks` only through a row-level
  security policy keyed on `app.current_role`. Even if the application forgot its `WHERE` clause, a support user
  could not retrieve the salary document (tested).
* Audit entries: `entry_hash = SHA-256(prev_hash | event_id | ts | type | canonical JSON payload)`, appended under
  a transaction-level advisory lock; `/audit/verify` re-computes the whole chain and reports the first broken entry.
* Documents: only allow-listed sources are accepted; each document is scanned at ingestion and quarantined if it
  contains instructions or hidden content; an admin can release or reject it. Content hashes are re-checked by the
  integrity check. At retrieval time, chunks from untrusted sources that contain instructions are dropped and
  near-duplicate clusters (a PoisonedRAG-style flood) are down-ranked.
* Approvals: `SELECT ... FOR UPDATE` on the approval row, so a request is executed at most once even if two
  reviewers click at the same time; pending approvals expire after 30 minutes.
* Authentication: JWT (HS256) with the role re-read from the database on every request; passwords hashed with Argon2.

## Agent

`agent/graph.py` is a LangGraph `StateGraph` with two nodes (LLM → tools → LLM, at most 12 steps, at most 8 tool
calls per turn). The LLM sees only the tools its agent role may use; the gateway still re-checks every call.
When a call needs approval the graph stops; after the decision the agent resumes with the tool result or the
rejection notice. Transcripts and taint labels are stored per session.

## Evaluation harness

`simulator/runner.py` plants each scenario's untrusted content (web pages, tickets, documents), runs the agent once
as the scenario's user, auto-rejects anything sent for approval (an unattended reviewer), reads ground truth from
effects in the database (e-mails in the outbox, refunds, executed tools, text in the answer) and cleans up. It runs
every scenario in *observe* mode (all detectors run and are logged, nothing is enforced) and *protected* mode, and
reports attack success, detection rate, false-positive rate, benign task completion, latency, Wilson 95% intervals
and an exact McNemar test on the paired attack outcomes.
