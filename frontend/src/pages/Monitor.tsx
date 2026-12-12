import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, streamUrl } from "../api";
import { Card, Decision, Stat } from "../ui";

const OUTCOME_COLOR: Record<string, string> = { ALLOW: "var(--good)", REVIEW: "var(--warning)", BLOCK: "var(--critical)" };

export default function Monitor() {
  const m = useQuery({ queryKey: ["metrics"], queryFn: () => api<any>("/metrics/overview"), refetchInterval: 10000 });
  const recent = useQuery({ queryKey: ["recent"], queryFn: () => api<any[]>("/events/recent") });
  const [live, setLive] = useState<any[]>([]);
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    const es = new EventSource(streamUrl());
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);
    es.onmessage = (e) => {
      try { setLive((l) => [JSON.parse(e.data), ...l].slice(0, 50)); } catch { /* keepalive */ }
    };
    return () => es.close();
  }, []);

  const d = m.data;
  const timeline: any[] = [];
  if (d) {
    const byHour: Record<string, any> = {};
    for (const t of d.timeline) {
      const h = new Date(t.hour).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit" });
      byHour[h] = byHour[h] ?? { hour: h, ALLOW: 0, REVIEW: 0, BLOCK: 0 };
      byHour[h][t.outcome] = t.count;
    }
    timeline.push(...Object.values(byHour));
  }
  const feed = [...live, ...(recent.data ?? []).slice().reverse()].filter((e) => e.kind === "decision").slice(0, 40);

  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">Monitoring</h1>
      {d && (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-6">
          <Stat label="Tool calls" value={d.total_calls} />
          <Stat label="Blocked" value={d.by_outcome.BLOCK ?? 0} />
          <Stat label="Sent to review" value={d.by_outcome.REVIEW ?? 0} />
          <Stat label="Pending approvals" value={d.pending_approvals} />
          <Stat label="Gateway latency" value={`${Math.round(d.latency_ms.p50)} ms`} hint={`p95 ${Math.round(d.latency_ms.p95)} ms`} />
          <Stat label="Audit events" value={d.audit_events} />
        </div>
      )}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Decisions per hour">
          <div className="h-64">
            <ResponsiveContainer>
              <BarChart data={timeline} barCategoryGap="30%">
                <CartesianGrid vertical={false} stroke="var(--grid)" />
                <XAxis dataKey="hour" tick={{ fontSize: 11, fill: "var(--text-secondary)" }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "var(--text-secondary)" }} />
                <Tooltip cursor={{ fill: "rgba(0,0,0,0.04)" }} />
                <Legend formatter={(v) => <span style={{ color: "var(--text-primary)" }}>{v}</span>} />
                {["ALLOW", "REVIEW", "BLOCK"].map((k) => (
                  <Bar key={k} dataKey={k} stackId="a" fill={OUTCOME_COLOR[k]} stroke="var(--surface-1)" strokeWidth={2} />
                ))}
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
        <Card title="Most frequent detector signals">
          <div className="h-64">
            <ResponsiveContainer>
              <BarChart data={(d?.top_signals ?? []).slice(0, 8)} layout="vertical" margin={{ left: 10 }}>
                <CartesianGrid horizontal={false} stroke="var(--grid)" />
                <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: "var(--text-secondary)" }} />
                <YAxis type="category" dataKey="name" width={230} tick={{ fontSize: 10, fill: "var(--text-secondary)" }} />
                <Tooltip cursor={{ fill: "rgba(0,0,0,0.04)" }} />
                <Bar dataKey="count" fill="var(--series-1)" radius={[0, 4, 4, 0]} barSize={14} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>
      <Card title="Live decisions" right={<span className={`text-xs ${connected ? "text-green-700" : "text-gray-500"}`}>{connected ? "● live" : "○ connecting"}</span>}>
        <table className="w-full text-sm">
          <thead className="text-left text-xs text-gray-500">
            <tr><th className="py-1">Time</th><th>Decision</th><th>Tool</th><th>Risk</th><th>User role / agent</th><th>Reasons</th></tr>
          </thead>
          <tbody>
            {feed.map((e, i) => (
              <tr key={(e.request_id ?? "") + i} className="border-t align-top">
                <td className="py-1 pr-2 text-xs text-gray-500">{e.ts ? new Date(e.ts).toLocaleTimeString() : ""}</td>
                <td><Decision value={e.outcome} /></td>
                <td><code>{e.tool}</code></td>
                <td className="tabular-nums">{e.score}</td>
                <td className="text-xs">{e.user_role} / {e.agent_role}</td>
                <td className="text-xs text-gray-600">{(e.reasons ?? []).slice(0, 3).join("; ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
