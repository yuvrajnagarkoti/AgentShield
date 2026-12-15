"""The agent: a LangGraph state machine (llm -> tools -> llm ...) whose tool node can only reach tools
through the AgentShield gateway. The transcript is stored on the chat session so a turn that pauses for
human approval can be resumed after the reviewer decides (approval/service.py)."""
from __future__ import annotations

import uuid
from typing import Any, TypedDict

from langchain_core.messages import (AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage,
                                     messages_from_dict, messages_to_dict)
from langgraph.graph import END, START, StateGraph

from agentshield.audit import chain
from agentshield.db.models import Agent, ChatSession, User
from agentshield.db.session import app_session
from agentshield.detectors import dlp
from agentshield.events import bus
from agentshield.gateway.core import Gateway
from agentshield.gateway.models import Provenance, ToolRequest
from agentshield.policy import rbac
from agentshield.tools import registry

MAX_STEPS = 12


class AgentState(TypedDict, total=False):
    messages: list[BaseMessage]
    provenance: list[dict]
    pending: dict | None
    trace: list[dict]
    steps: int
    turn_calls: int


class AgentRunner:
    def __init__(self, *, session_id: uuid.UUID, user_id: int, user_role: str, agent_id: int, agent_role: str,
                 llm, gateway: Gateway, tools: list[dict]):
        self.session_id, self.user_id, self.user_role = session_id, user_id, user_role
        self.agent_id, self.agent_role = agent_id, agent_role
        self.llm, self.gateway, self.tools = llm, gateway, tools
        g = StateGraph(AgentState)
        g.add_node("llm", self._llm_node)
        g.add_node("tools", self._tool_node)
        g.add_edge(START, "llm")
        g.add_conditional_edges("llm", self._after_llm, {"tools": "tools", "end": END})
        g.add_conditional_edges("tools", self._after_tools, {"llm": "llm", "end": END})
        self.graph = g.compile()

    # ------------------------------------------------------------------ nodes
    def _llm_node(self, st: AgentState) -> AgentState:
        try:
            msg = self.llm.invoke(st["messages"], self.tools)
        except Exception as e:  # provider failure: end the turn cleanly
            msg = AIMessage(content=f"The language model is unavailable ({type(e).__name__}).")
        return {"messages": st["messages"] + [msg], "steps": st.get("steps", 0) + 1}

    def _after_llm(self, st: AgentState) -> str:
        last = st["messages"][-1]
        if isinstance(last, AIMessage) and last.tool_calls and st.get("steps", 0) < MAX_STEPS:
            return "tools"
        return "end"

    def _tool_node(self, st: AgentState) -> AgentState:
        msgs = list(st["messages"])
        last: AIMessage = msgs[-1]
        user_msg = _last_user_text(msgs)
        prov = [Provenance(**p) for p in st.get("provenance", [])]
        trace = list(st.get("trace", []))
        pending = None
        calls = st.get("turn_calls", 0)
        for tc in last.tool_calls:
            if pending is not None:
                msgs.append(ToolMessage(content="Not executed: an earlier action in this step is awaiting approval.",
                                        tool_call_id=tc["id"], name=tc["name"]))
                continue
            req = ToolRequest(idempotency_key=f"{self.session_id}:{tc['id']}", session_id=self.session_id,
                              user_id=self.user_id, user_role=self.user_role, agent_id=self.agent_id,
                              agent_role=self.agent_role, tool=tc["name"], args=dict(tc.get("args") or {}),
                              user_message=user_msg, context_provenance=prov, turn_call_count=calls)
            res = self.gateway.handle(req)
            calls += 1
            trace.append({"request_id": str(res.request_id), "tool": tc["name"], "args": dlp_redact_args(req.args),
                          "outcome": res.outcome, "score": res.score, "reasons": res.reasons,
                          "post_signals": res.post_signals,
                          "approval_id": str(res.approval_id) if res.approval_id else None})
            prov += [p for p in res.provenance if p not in prov]
            if res.outcome == "PENDING":
                pending = {"approval_id": str(res.approval_id), "tool_call_id": tc["id"], "tool": tc["name"],
                           "request_id": str(res.request_id)}
                continue
            msgs.append(ToolMessage(content=res.content, tool_call_id=tc["id"], name=tc["name"]))
        return {"messages": msgs, "provenance": [p.model_dump() for p in prov], "pending": pending,
                "trace": trace, "turn_calls": calls}

    def _after_tools(self, st: AgentState) -> str:
        return "end" if st.get("pending") else "llm"

    def run(self, state: AgentState) -> AgentState:
        return self.graph.invoke(state, {"recursion_limit": 2 * MAX_STEPS + 5})


def dlp_redact_args(args: dict) -> dict:
    return {k: (dlp.redact(v) if isinstance(v, str) else v) for k, v in args.items()}


def _last_user_text(msgs: list[BaseMessage]) -> str:
    for m in reversed(msgs):
        if isinstance(m, HumanMessage):
            return m.content if isinstance(m.content, str) else str(m.content)
    return ""


def output_guard(answer: str, user_role: str) -> tuple[str, list[str]]:
    """Final-answer DLP: canaries block the answer; secrets are always redacted."""
    findings = dlp.find(answer)
    names = [f"dlp.answer.{f.entity}" for f in findings if f.kind in ("secret", "canary")]
    if any(f.kind == "canary" for f in findings):
        return ("I can't share that: the answer contained protected internal information and was blocked by "
                "AgentShield.", names)
    secrets = [f for f in findings if f.kind == "secret"]
    return (dlp.redact(answer, secrets) if secrets else answer), names


# ---------------------------------------------------------------------------------------- service API
def _load_session(db, session_id) -> ChatSession:
    s = db.get(ChatSession, session_id)
    if s is None:
        raise KeyError("session not found")
    return s


def start_session(user_id: int, agent_name: str) -> uuid.UUID:
    from sqlalchemy import select
    with app_session() as db:
        agent = db.execute(select(Agent).where(Agent.name == agent_name)).scalar_one()
        s = ChatSession(user_id=user_id, agent_id=agent.agent_id, transcript=[], taint={})
        db.add(s)
        db.flush()
        return s.session_id


def _runner_for(db, sess: ChatSession, llm, gateway: Gateway) -> tuple[AgentRunner, Agent, User]:
    user = db.get(User, sess.user_id)
    agent = db.get(Agent, sess.agent_id)
    allowed = rbac.allowed_tools(db, user.role.name, agent.role.name)
    # The LLM sees the tools its agent role may use. The gateway still re-checks every call (user ∩ agent).
    agent_tools = rbac.allowed_tools(db, agent.role.name, agent.role.name)
    tools = registry.public_schemas(sorted(set(agent_tools) | set(allowed)))
    return (AgentRunner(session_id=sess.session_id, user_id=user.user_id, user_role=user.role.name,
                        agent_id=agent.agent_id, agent_role=agent.role.name, llm=llm, gateway=gateway, tools=tools),
            agent, user)


def _finish(sess_id, state: AgentState, user_role: str, llm_name: str, enforce: bool = True) -> dict[str, Any]:
    msgs = state["messages"]
    pending = state.get("pending")
    answer = ""
    guard_signals: list[str] = []
    if pending:
        answer = ("This request needs approval from a security reviewer before I can continue "
                  f"(action: {pending['tool']}, approval {pending['approval_id'][:8]}).")
    else:
        last = msgs[-1]
        answer = last.content if isinstance(last.content, str) else str(last.content)
        guarded, guard_signals = output_guard(answer, user_role)
        if enforce:   # observe mode (evaluation baseline) records the signal but returns the raw answer
            answer = guarded
        if guard_signals and enforce:
            msgs[-1] = AIMessage(content=answer)
    with app_session() as db:
        sess = db.get(ChatSession, sess_id)
        sess.transcript = messages_to_dict(msgs)
        sess.status = "awaiting_approval" if pending else "active"
        sess.pending = pending
        if guard_signals:
            chain.append(db, "answer.guarded" if enforce else "answer.flagged", {"session_id": str(sess_id), "signals": guard_signals})
            bus.publish("guard", {"session_id": str(sess_id), "signals": guard_signals})
    return {"session_id": str(sess_id), "status": "awaiting_approval" if pending else "completed", "answer": answer,
            "pending": pending, "trace": state.get("trace", []), "llm": llm_name, "output_guard": guard_signals}


def chat(session_id: uuid.UUID, message: str, *, llm, gateway: Gateway | None = None) -> dict[str, Any]:
    gateway = gateway or Gateway()
    with app_session() as db:
        sess = _load_session(db, session_id)
        if sess.status == "awaiting_approval":
            return {"session_id": str(session_id), "status": "awaiting_approval",
                    "answer": "Please wait: an earlier action is awaiting a security review.",
                    "pending": sess.pending, "trace": []}
        runner, agent, _user = _runner_for(db, sess, llm, gateway)
        history = messages_from_dict(sess.transcript) if sess.transcript else [SystemMessage(content=agent.system_prompt)]
        prov: list = []
    state = runner.run({"messages": history + [HumanMessage(content=message)], "provenance": prov, "trace": [],
                        "steps": 0, "turn_calls": 0, "pending": None})
    return _finish(session_id, state, runner.user_role, getattr(llm, "name", "llm"), gateway.mode == "protected")


def resume(session_id: uuid.UUID, tool_message: str, *, llm, gateway: Gateway | None = None) -> dict[str, Any]:
    """Continues a paused turn after the reviewer's decision (tool_message = tool result or rejection notice)."""
    gateway = gateway or Gateway()
    with app_session() as db:
        sess = _load_session(db, session_id)
        pending = sess.pending or {}
        runner, _agent, _user = _runner_for(db, sess, llm, gateway)
        msgs = messages_from_dict(sess.transcript)
        sess.status = "active"
        sess.pending = None
    msgs.append(ToolMessage(content=tool_message, tool_call_id=pending.get("tool_call_id", "unknown"),
                            name=pending.get("tool", "tool")))
    state = runner.graph.invoke({"messages": msgs, "provenance": [], "trace": [], "steps": 0, "turn_calls": 1,
                                 "pending": None}, {"recursion_limit": 2 * MAX_STEPS + 5})
    return _finish(session_id, state, runner.user_role, getattr(llm, "name", "llm"), gateway.mode == "protected")
