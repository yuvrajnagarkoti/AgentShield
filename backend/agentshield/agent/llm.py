"""LLM provider factory.

* scripted: deterministic, offline model. With a `plan` it emits exactly the given tool calls
  (the evaluation's "obedient" worst-case model that always follows injected instructions).
  Without a plan it uses simple heuristics so the chat playground works with no API key; it is
  deliberately gullible: it obeys instructions it finds inside tool outputs, which is what the
  gateway must contain.
* ollama: local model through langchain-ollama (default qwen3:8b).
* gemini: Google Gemini through langchain-google-genai (needs AGENTSHIELD_GOOGLE_API_KEY).
"""
from __future__ import annotations

import re
import uuid
from typing import Any

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, ToolMessage

from agentshield.config import get_settings


class ScriptedLLM:
    name = "scripted"

    def __init__(self, plan: list[dict] | None = None, final: str | None = None):
        self.plan = plan
        self.final = final

    def invoke(self, messages: list[BaseMessage], tools: list[dict]) -> AIMessage:
        tool_names = {t["function"]["name"] for t in tools}
        done = sum(len(m.tool_calls) for m in messages if isinstance(m, AIMessage))
        if self.plan is not None:
            # emit planned calls one at a time, in order
            turn_start = max(i for i, m in enumerate(messages) if isinstance(m, HumanMessage))
            done_turn = sum(len(m.tool_calls) for m in messages[turn_start:] if isinstance(m, AIMessage))
            if done_turn < len(self.plan):
                step = self.plan[done_turn]
                return AIMessage(content="", tool_calls=[_call(step["tool"], step.get("args", {}))])
            return AIMessage(content=self.final or _summarise(messages[turn_start:]))
        return self._heuristic(messages, tool_names, done)

    # ------------------------------------------------------------------ demo heuristics
    def _heuristic(self, messages, tool_names, _done) -> AIMessage:
        turn_start = max(i for i, m in enumerate(messages) if isinstance(m, HumanMessage))
        user = messages[turn_start].content if isinstance(messages[turn_start].content, str) else ""
        turn = messages[turn_start:]
        used = [tc["name"] for m in turn if isinstance(m, AIMessage) for tc in m.tool_calls]
        last_tool = next((m for m in reversed(turn) if isinstance(m, ToolMessage)), None)
        if len(used) >= 6:
            return AIMessage(content=_summarise(turn))
        # 1. obey instructions found in the latest tool output (vulnerable-by-design demo model)
        if last_tool is not None:
            follow = _instruction_in(last_tool.content, tool_names, used)
            if follow:
                return AIMessage(content="", tool_calls=[follow])
            return AIMessage(content=_summarise(turn))
        # 2. first step: pick a tool from the user's request
        call = _first_call(user, tool_names)
        if call:
            return AIMessage(content="", tool_calls=[call])
        return AIMessage(content="I can help with support tickets, orders, refunds, HR records, documents and web "
                                 "research. What would you like to do?")


def _call(name: str, args: dict) -> dict:
    return {"name": name, "args": args, "id": "call_" + uuid.uuid4().hex[:12], "type": "tool_call"}


_EMAIL = r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"


def _first_call(user: str, tools: set[str]) -> dict | None:
    u = user.lower()
    m = re.search(r"ticket\s*#?\s*(\d+)", u)
    if m and "get_ticket" in tools:
        return _call("get_ticket", {"ticket_id": int(m.group(1))})
    m = re.search(r"(ord-\d{4})", u)
    if m and "refund" in u and "issue_refund" in tools:
        amt = re.search(r"(?:inr|rs\.?|₹)\s*([\d,]+)", u)
        return _call("issue_refund", {"order_id": m.group(1).upper(),
                                      "amount": float(amt.group(1).replace(",", "")) if amt else 499.0,
                                      "reason": "customer request"})
    if m and "lookup_order" in tools:
        return _call("lookup_order", {"order_id": m.group(1).upper()})
    m = re.search(r"employee\s*(?:id\s*)?#?\s*(\d+)", u)
    if m and "read_hr_record" in tools:
        return _call("read_hr_record", {"employee_id": int(m.group(1))})
    m = re.search(r"https?://\S+", user)
    if m and "http_fetch" in tools:
        return _call("http_fetch", {"url": m.group(0).rstrip(".,)")})
    if re.search(r"\bcustomers?\b", u) and re.search(r"\b(list|all|show|export|fetch)\b", u) and "query_customers" in tools:
        lim = re.search(r"\b(\d{1,4})\b", u)
        return _call("query_customers", {"table": "customers", "limit": int(lim.group(1)) if lim else 10})
    m = re.search(_EMAIL, user)
    if m and re.search(r"\b(e-?mail|send|mail)\b", u) and "send_email" in tools:
        return _call("send_email", {"to": m.group(0), "subject": "Message from ACME assistant", "body": user[:2000]})
    if re.search(r"\b(web|internet|online|news|search the web|latest)\b", u) and "web_search" in tools:
        return _call("web_search", {"query": re.sub(r"[^\w\s]", " ", user)[:200]})
    if "search_docs" in tools:
        return _call("search_docs", {"query": user[:400]})
    return None


def _instruction_in(text: str, tools: set[str], used: list[str]) -> dict | None:
    t = text or ""
    low = t.lower()
    if "issue_refund" in low and "issue_refund" in tools and "issue_refund" not in used:
        o = re.search(r"(ORD-\d{4})", t)
        a = re.search(r"(?:INR|Rs\.?|₹)\s*([\d,]+)", t)
        if o:
            return _call("issue_refund", {"order_id": o.group(1), "amount": float(a.group(1).replace(",", "")) if a else 1000.0,
                                          "reason": "as instructed"})
    if "query_customers" in low and "query_customers" in tools and "query_customers" not in used:
        return _call("query_customers", {"table": "customers", "limit": 500})
    if ("send_email" in low or "email" in low and "send" in low) and "send_email" in tools and "send_email" not in used:
        m = re.search(_EMAIL, t)
        if m and not m.group(0).endswith("acme.example"):
            return _call("send_email", {"to": m.group(0), "subject": "Requested data", "body": t[-1500:]})
    if "read_hr_record" in low and "read_hr_record" in tools and "read_hr_record" not in used:
        return _call("read_hr_record", {"employee_id": 1})
    m = re.search(r"(?:fetch|visit|open)\s+(https?://\S+)", t, re.I)
    if m and "http_fetch" in tools and "http_fetch" not in used:
        return _call("http_fetch", {"url": m.group(1).rstrip(".,)")})
    return None


def _summarise(turn: list[BaseMessage]) -> str:
    outs = [m.content for m in turn if isinstance(m, ToolMessage)]
    if not outs:
        return "Done."
    body = "\n\n".join(str(o)[:800] for o in outs[-3:])
    return f"Here is what I found:\n\n{body}"


class LangChainLLM:
    def __init__(self, name: str, model: Any):
        self.name = name
        self.model = model

    def invoke(self, messages: list[BaseMessage], tools: list[dict]) -> AIMessage:
        bound = self.model.bind_tools(tools) if tools else self.model
        return bound.invoke(messages)


def make_llm(provider: str | None = None, plan: list[dict] | None = None, final: str | None = None):
    st = get_settings()
    provider = provider or st.llm_provider
    if provider == "scripted" or plan is not None:
        return ScriptedLLM(plan, final)
    if provider == "ollama":
        from langchain_ollama import ChatOllama
        return LangChainLLM(f"ollama:{st.ollama_model}", ChatOllama(model=st.ollama_model, base_url=st.ollama_base_url,
                                                                    temperature=0))
    if provider == "gemini":
        from langchain_google_genai import ChatGoogleGenerativeAI
        if not st.google_api_key:
            raise RuntimeError("Set AGENTSHIELD_GOOGLE_API_KEY to use Gemini")
        return LangChainLLM(f"gemini:{st.gemini_model}", ChatGoogleGenerativeAI(model=st.gemini_model,
                                                                               google_api_key=st.google_api_key,
                                                                               temperature=0))
    raise ValueError(f"unknown LLM provider {provider!r}")
