import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, currentUser, isAdmin } from "../api";
import { Btn, Card, Decision, ErrorNote, fmtTime } from "../ui";

export default function Approvals() {
  const qc = useQueryClient();
  const [status, setStatus] = useState("pending");
  const q = useQuery({ queryKey: ["approvals", status], queryFn: () => api<any[]>(`/approvals?status=${status}`), refetchInterval: 5000 });
  const [comment, setComment] = useState<Record<string, string>>({});
  const [err, setErr] = useState<unknown>(null);
  const [last, setLast] = useState<any>(null);
  const admin = isAdmin(currentUser());

  const decide = async (id: string, decision: "approve" | "reject") => {
    setErr(null);
    try {
      const r = await api(`/approvals/${id}/decide`, { method: "POST", json: { decision, comment: comment[id] ?? "" } });
      setLast(r);
      qc.invalidateQueries({ queryKey: ["approvals"] });
    } catch (e) { setErr(e); }
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">Human-in-the-loop approvals</h1>
        <select value={status} onChange={(e) => setStatus(e.target.value)} className="rounded border p-1 text-sm">
          {["pending", "approved", "rejected", "expired", "all"].map((s) => <option key={s}>{s}</option>)}
        </select>
      </div>
      {!admin && <p className="text-sm text-gray-600">You can view approvals; only administrators can decide them.</p>}
      <ErrorNote error={err} />
      {last && <Card title="Last decision"><pre className="text-xs">{JSON.stringify(last.agent?.answer ?? last, null, 2)}</pre></Card>}
      {(q.data ?? []).length === 0 && <p className="text-sm text-gray-500">Nothing here.</p>}
      {(q.data ?? []).map((a) => {
        const tc = a.tool_call;
        return (
          <Card key={a.approval_id}>
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="space-y-1 text-sm">
                <div className="flex items-center gap-2"><Decision value={tc.outcome} /> <code className="font-semibold">{tc.tool}</code>
                  <span className="text-gray-500">risk {tc.score}</span> <span className="rounded bg-gray-100 px-1.5 text-xs">{a.status}</span></div>
                <div>args: <code className="text-xs">{JSON.stringify(tc.args)}</code></div>
                <div className="text-xs text-gray-600">why: {tc.reasons.join("; ")}</div>
                <div className="text-xs text-gray-500">requested {fmtTime(a.created_at)} · expires {fmtTime(a.expires_at)}</div>
                {tc.signals?.length > 0 && (
                  <details className="text-xs"><summary className="cursor-pointer">signals ({tc.signals.length})</summary>
                    <ul className="ml-4 list-disc">{tc.signals.map((s: any, i: number) => <li key={i}>{s.phase} · {s.name} ({s.confidence}) {s.evidence}</li>)}</ul>
                  </details>
                )}
                {a.comment && <div className="text-xs">comment: {a.comment}</div>}
              </div>
              {a.status === "pending" && admin && (
                <div className="flex w-64 flex-col gap-2">
                  <input placeholder="comment" className="rounded border p-1 text-sm" value={comment[a.approval_id] ?? ""}
                    onChange={(e) => setComment({ ...comment, [a.approval_id]: e.target.value })} />
                  <div className="flex gap-2">
                    <Btn onClick={() => decide(a.approval_id, "approve")}>Approve</Btn>
                    <Btn kind="danger" onClick={() => decide(a.approval_id, "reject")}>Reject</Btn>
                  </div>
                </div>
              )}
            </div>
          </Card>
        );
      })}
    </div>
  );
}
