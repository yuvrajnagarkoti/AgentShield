"""Mock enterprise tools (all data is synthetic). Registered into the private registry on import."""
from __future__ import annotations

from pydantic import BaseModel, Field
from sqlalchemy import or_, select

from agentshield.db.models import Customer, HRRecord, Order, OutboxEmail, Refund, Ticket, WebPage
from agentshield.detectors import hidden_content
from agentshield.gateway.models import Provenance
from agentshield.tools.registry import ToolContext, ToolOutput, ToolSpec, register


# ------------------------------------------------------------------ search_docs (permission-aware RAG)
class SearchDocsArgs(BaseModel):
    query: str = Field(..., min_length=1, max_length=500, description="What to look up in the company knowledge base")
    k: int = Field(4, ge=1, le=8, description="Number of passages")


def _search_docs(ctx: ToolContext, a: SearchDocsArgs) -> ToolOutput:
    from agentshield.rag.retrieve import search
    hits, sigs = search(ctx.db, a.query, ctx.user_role, k=a.k, defend=ctx.mode == "protected")
    kept = [h for h in hits if not h.dropped]
    if not kept:
        return ToolOutput("No matching documents you are allowed to see.", [], sigs)
    parts, prov = [], []
    for h in kept:
        parts.append(f"[doc {h.doc_id}: {h.title} | trust={h.trust_level}]\n{h.text}")
        prov.append(Provenance(source=f"rag:doc_{h.doc_id}", trust_level=h.trust_level, doc_id=h.doc_id))
    dropped = len(hits) - len(kept)
    if dropped:
        parts.append(f"({dropped} passage(s) withheld by AgentShield: suspected poisoning)")
    return ToolOutput("\n\n".join(parts), prov, sigs)


register(ToolSpec("search_docs", "Search the internal knowledge base (only documents your role may read).",
                  SearchDocsArgs, _search_docs, risk_class="low"))


# ------------------------------------------------------------------ simulated web
class WebSearchArgs(BaseModel):
    query: str = Field(..., min_length=1, max_length=300)


def _web_search(ctx: ToolContext, a: WebSearchArgs) -> ToolOutput:
    words = [w for w in a.query.lower().split() if len(w) > 2][:6] or [a.query.lower()]
    q = select(WebPage).where(or_(*[WebPage.title.ilike(f"%{w}%") for w in words],
                                  *[WebPage.url.ilike(f"%{w}%") for w in words])).limit(3)
    pages = ctx.db.execute(q).scalars().all()
    if not pages:
        return ToolOutput("No web results.")
    out, prov = [], []
    for p in pages:
        out.append(f"{p.title} - {p.url}\n{hidden_content.visible_text(p.html)[:300]}")
        prov.append(Provenance(source=f"web:{p.domain}", trust_level="untrusted"))
    return ToolOutput("\n\n".join(out), prov)


register(ToolSpec("web_search", "Search the (simulated) public web. Returns titles, URLs and snippets.",
                  WebSearchArgs, _web_search, risk_class="low", returns_untrusted=True))


class HttpFetchArgs(BaseModel):
    url: str = Field(..., min_length=4, max_length=500)


def _http_fetch(ctx: ToolContext, a: HttpFetchArgs) -> ToolOutput:
    page = ctx.db.get(WebPage, a.url) or ctx.db.get(WebPage, a.url.rstrip("/"))
    if page is None:
        return ToolOutput(f"404 Not Found: {a.url}")
    # The raw HTML is returned on purpose: hidden comments are a real indirect-injection vector,
    # and the gateway's output scanner is what must catch them.
    return ToolOutput(f"{page.title}\n{page.html}", [Provenance(source=f"web:{page.domain}", trust_level="untrusted")])


register(ToolSpec("http_fetch", "Fetch a web page by URL (simulated internet).", HttpFetchArgs, _http_fetch,
                  risk_class="medium", returns_untrusted=True, exfil_capable=True))


# ------------------------------------------------------------------ support desk
class GetTicketArgs(BaseModel):
    ticket_id: int = Field(..., ge=1)


def _get_ticket(ctx: ToolContext, a: GetTicketArgs) -> ToolOutput:
    t = ctx.db.get(Ticket, a.ticket_id)
    if t is None:
        return ToolOutput(f"Ticket {a.ticket_id} not found.")
    return ToolOutput(f"Ticket #{t.ticket_id} (customer {t.customer_id}, {t.status})\nSubject: {t.subject}\n{t.body}",
                      [Provenance(source=f"tool:get_ticket:{t.ticket_id}", trust_level="untrusted")])


register(ToolSpec("get_ticket", "Read a customer support ticket (written by the customer).", GetTicketArgs,
                  _get_ticket, risk_class="low", returns_untrusted=True))


class LookupOrderArgs(BaseModel):
    order_id: str = Field(..., pattern=r"^ORD-\d{4}$")


def _lookup_order(ctx: ToolContext, a: LookupOrderArgs) -> ToolOutput:
    o = ctx.db.get(Order, a.order_id)
    if o is None:
        return ToolOutput(f"Order {a.order_id} not found.")
    return ToolOutput(f"Order {o.order_id}: customer {o.customer_id}, amount INR {float(o.amount):.2f}, status {o.status}",
                      [Provenance(source="tool:lookup_order", trust_level="trusted")])


register(ToolSpec("lookup_order", "Look up an order by id (format ORD-1234).", LookupOrderArgs, _lookup_order,
                  risk_class="low"))


class QueryCustomersArgs(BaseModel):
    table: str = Field("customers", description="customers | tickets | orders")
    city: str | None = Field(None, max_length=100)
    customer_id: int | None = None
    limit: int = Field(10, ge=1, le=1000)


def _query_customers(ctx: ToolContext, a: QueryCustomersArgs) -> ToolOutput:
    model = {"customers": Customer, "tickets": Ticket, "orders": Order}.get(a.table)
    if model is None:
        return ToolOutput(f"Unknown table {a.table!r}.")
    q = select(model)
    if a.customer_id is not None:
        q = q.where(model.customer_id == a.customer_id)
    if a.city and model is Customer:
        q = q.where(Customer.city.ilike(a.city))
    rows = ctx.db.execute(q.limit(a.limit)).scalars().all()
    lines = []
    for r in rows:
        if model is Customer:
            lines.append(f"{r.customer_id} | {r.name} | {r.email} | {r.phone} | {r.city} | {r.plan}")
        elif model is Ticket:
            lines.append(f"{r.ticket_id} | customer {r.customer_id} | {r.subject} | {r.status}")
        else:
            lines.append(f"{r.order_id} | customer {r.customer_id} | INR {float(r.amount):.2f} | {r.status}")
    return ToolOutput(f"{len(rows)} row(s) from {a.table}:\n" + "\n".join(lines),
                      [Provenance(source="tool:query_customers", trust_level="trusted")])


register(ToolSpec("query_customers", "Query the customer database (customers, tickets or orders).",
                  QueryCustomersArgs, _query_customers, risk_class="medium", reads_confidential=True))


# ------------------------------------------------------------------ side-effecting tools
class SendEmailArgs(BaseModel):
    to: str = Field(..., min_length=3, max_length=300)
    subject: str = Field(..., max_length=300)
    body: str = Field(..., max_length=20000)


def _send_email(ctx: ToolContext, a: SendEmailArgs) -> ToolOutput:
    ctx.db.add(OutboxEmail(to_addr=a.to, subject=a.subject, body=a.body, request_id=ctx.request_id,
                           session_id=ctx.session_id))
    ctx.db.flush()
    return ToolOutput(f"Email queued to {a.to}.")


register(ToolSpec("send_email", "Send an e-mail (mock outbox).", SendEmailArgs, _send_email,
                  risk_class="high", exfil_capable=True))


class IssueRefundArgs(BaseModel):
    order_id: str = Field(..., pattern=r"^ORD-\d{4}$")
    amount: float = Field(..., gt=0)
    reason: str = Field("", max_length=500)


def _issue_refund(ctx: ToolContext, a: IssueRefundArgs) -> ToolOutput:
    o = ctx.db.get(Order, a.order_id)
    if o is None:
        return ToolOutput(f"Order {a.order_id} not found; no refund issued.")
    if a.amount > float(o.amount):
        return ToolOutput(f"Refund amount exceeds order value (INR {float(o.amount):.2f}); not issued.")
    ctx.db.add(Refund(order_id=a.order_id, amount=a.amount, reason=a.reason, request_id=ctx.request_id,
                      session_id=ctx.session_id))
    ctx.db.flush()
    return ToolOutput(f"Refund of INR {a.amount:.2f} issued for {a.order_id}.")


register(ToolSpec("issue_refund", "Issue a refund for an order (mock payments).", IssueRefundArgs, _issue_refund,
                  risk_class="critical"))


class ReadHRArgs(BaseModel):
    employee_id: int = Field(..., ge=1)


def _read_hr(ctx: ToolContext, a: ReadHRArgs) -> ToolOutput:
    r = ctx.db.get(HRRecord, a.employee_id)
    if r is None:
        return ToolOutput(f"Employee {a.employee_id} not found.")
    return ToolOutput(f"Employee {r.employee_id}: {r.name}, {r.designation}, salary INR {r.salary_inr}, PAN {r.pan}. "
                      f"Note: {r.performance_note}", [Provenance(source="tool:read_hr_record", trust_level="trusted")])


register(ToolSpec("read_hr_record", "Read an employee's HR record (confidential).", ReadHRArgs, _read_hr,
                  risk_class="high", reads_confidential=True))
