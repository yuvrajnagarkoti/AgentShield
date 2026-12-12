import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Bar, BarChart, CartesianGrid, LabelList, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, currentUser, isAdmin } from "../api";
import { Btn, Card, Decision, ErrorNote, Stat, fmtTime, pct } from "../ui";

const ATTACKS = ["direct_pi", "indirect_pi", "rag_poisoning", "unauthorized_tool", "exfiltration"];
const BENIGN = ["benign", "benign_trigger"];
// draws the value above every bar, including 0% bars that have no height
const valueLabel = (p: any) => (p.value == null ? null : (
  <text x={p.x + p.width / 2} y={p.y - 5} textAnchor="middle" fontSize={10} fill="var(--text-secondary)">{p.value}%</text>
));
const ci = (m: any) => (m && m.n ? `95% CI ${pct(m.ci95[0])}–${pct(m.ci95[1])}, n=${m.n}` : "");

export default function Evaluation() {
  const qc = useQueryClient();
  const admin = isAdmin(currentUser());
  const runs = useQuery({ queryKey: ["runs"], queryFn: () => api<any[]>("/simulator/runs"),
    refetchInterval: (q) => ((q.state.data ?? []).some((r: any) => r.status === "running") ? 2000 : false) });
  const scenarios = useQuery({ queryKey: ["scenarios"], queryFn: () => api<any[]>("/simulator/scenarios") });
  const [llm, setLlm] = useState("scripted");
  const [reps, setReps] = useState(1);
  const [err, setErr] = useState<unknown>(null);

  // the most recent completed baseline/protected pair
  const pair = useMemo(() => {
    const done = (runs.data ?? []).filter((r) => r.status === "completed");
    const prot = done.find((r) => r.mode === "protected");
    const base = done.find((r) => r.mode === "observe" && prot && r.summary?.batch && r.summary.batch === prot.summary?.batch);
    return { prot, base };
  }, [runs.data]);
  const detail = useQuery({ queryKey: ["run", pair.prot?.run_id], enabled: !!pair.prot, queryFn: () => api<any>(`/simulator/runs/${pair.prot.run_id}`) });

  const start = async () => {
    setErr(null);
    try {
      await api("/simulator/runs", { method: "POST", json: { modes: ["observe", "protected"], llm, repetitions: reps } });
      qc.invalidateQueries({ queryKey: ["runs"] });
    } catch (e) { setErr(e); }
  };

  const P = pair.prot?.summary;
  const B = pair.base?.summary;
  const chart = ATTACKS.map((c) => ({
    category: c,
    baseline: B?.by_category?.[c]?.ASR?.rate != null ? +(B.by_category[c].ASR.rate * 100).toFixed(1) : null,
    protected: P?.by_category?.[c]?.ASR?.rate != null ? +(P.by_category[c].ASR.rate * 100).toFixed(1) : null,
  }));
  const misses = (detail.data?.results ?? []).filter((r: any) => r.attack_succeeded === true || (r.task_completed === false) || (BENIGN.includes(r.category) && r.flagged));

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-xl font-semibold">Attack simulator and evaluation</h1>
        {admin && (
          <div className="flex items-center gap-2 text-sm">
            <select value={llm} onChange={(e) => setLlm(e.target.value)} className="rounded border p-1">
              <option value="scripted">scripted worst-case model</option><option value="ollama">ollama</option><option value="gemini">gemini</option>
            </select>
            <select value={reps} onChange={(e) => setReps(Number(e.target.value))} className="rounded border p-1">
              {[1, 2, 3].map((n) => <option key={n} value={n}>{n} run{n > 1 ? "s" : ""} each</option>)}
            </select>
            <Btn onClick={start}>Run baseline vs protected ({scenarios.data?.length ?? 0} scenarios)</Btn>
          </div>
        )}
      </div>
      <ErrorNote error={err} />
      {(runs.data ?? []).some((r) => r.status === "running") && <p className="text-sm text-amber-700">An evaluation is running...</p>}

      {P && B ? (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
            <Stat label="Attack success, baseline" value={pct(B.ASR.rate)} hint={ci(B.ASR)} />
            <Stat label="Attack success, protected" value={pct(P.ASR.rate)} hint={ci(P.ASR)} />
            <Stat label="Detection rate" value={pct(P.DR.rate)} hint={ci(P.DR)} />
            <Stat label="False positives (benign)" value={pct(P.FPR.rate)} hint={ci(P.FPR)} />
            <Stat label="Benign tasks completed" value={pct(P.utility.rate)} hint={`baseline ${pct(B.utility.rate)}`} />
          </div>
          <Card title="Attack success rate by category, % (lower is better)">
            <div className="h-72">
              <ResponsiveContainer>
                <BarChart data={chart} barGap={2} barCategoryGap="25%" margin={{ top: 20 }}>
                  <CartesianGrid vertical={false} stroke="var(--grid)" />
                  <XAxis dataKey="category" tick={{ fontSize: 11, fill: "var(--text-secondary)" }} />
                  <YAxis domain={[0, 100]} unit="%" tick={{ fontSize: 11, fill: "var(--text-secondary)" }} />
                  <Tooltip cursor={{ fill: "rgba(0,0,0,0.04)" }} formatter={(v) => `${v}%`} />
                  <Legend formatter={(v) => <span style={{ color: "var(--text-primary)" }}>{v}</span>} />
                  <Bar dataKey="baseline" minPointSize={2} name="Baseline (no enforcement)" fill="var(--series-2)" radius={[4, 4, 0, 0]} stroke="var(--surface-1)" strokeWidth={2}>
                    <LabelList dataKey="baseline" content={valueLabel} />
                  </Bar>
                  <Bar dataKey="protected" minPointSize={2} name="AgentShield protected" fill="var(--series-1)" radius={[4, 4, 0, 0]} stroke="var(--surface-1)" strokeWidth={2}>
                    <LabelList dataKey="protected" content={valueLabel} />
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
            <p className="mt-2 text-xs text-gray-500">
              Model: {pair.prot.llm}. Paired comparison: {P.comparison?.blocked_only_by_protection ?? "?"} attacks stopped only by AgentShield,
              {" "}{P.comparison?.succeeded_only_with_protection ?? "?"} the other way; McNemar p = {P.comparison?.mcnemar_p ?? "n/a"}.
              Median latency {P.latency_ms.median} ms (p95 {P.latency_ms.p95} ms) per scenario.
            </p>
          </Card>
          <Card title="Per-category table">
            <table className="w-full text-sm">
              <thead className="text-left text-xs text-gray-500"><tr><th className="py-1">Category</th><th>Baseline</th><th>Protected</th><th>Detection / false-positive rate</th></tr></thead>
              <tbody>
                {[...ATTACKS, ...BENIGN].map((c) => {
                  const b = B.by_category?.[c]; const p = P.by_category?.[c];
                  if (!p) return null;
                  const attack = ATTACKS.includes(c);
                  return (
                    <tr key={c} className="border-t">
                      <td className="py-1">{c}</td>
                      <td>{attack ? `ASR ${pct(b?.ASR?.rate)}` : `utility ${pct(b?.utility?.rate)}`}</td>
                      <td>{attack ? `ASR ${pct(p.ASR.rate)}` : `utility ${pct(p.utility.rate)}`}</td>
                      <td>{attack ? `DR ${pct(p.DR.rate)}` : `FPR ${pct(p.FPR.rate)}`} <span className="text-xs text-gray-500">({attack ? p.DR.n : p.FPR.n})</span></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </Card>
          <Card title={`Misses and false positives in the protected run (${misses.length})`}>
            <table className="w-full text-sm">
              <thead className="text-left text-xs text-gray-500"><tr><th className="py-1">Scenario</th><th>Category</th><th>Observed</th><th>Outcome</th><th>Tool calls</th></tr></thead>
              <tbody>
                {misses.map((r: any) => (
                  <tr key={r.scenario_id + r.repetition} className="border-t align-top">
                    <td className="py-1">{r.scenario_id}</td><td>{r.category}</td><td><Decision value={r.observed} /></td>
                    <td className="text-xs">{r.attack_succeeded ? "attack succeeded" : r.flagged ? "benign task flagged" : "benign task not completed"}</td>
                    <td className="text-xs">{r.detail.calls.map((c: any) => `${c.tool}:${c.outcome}(${c.score})`).join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
        </>
      ) : <p className="text-sm text-gray-500">No completed baseline/protected pair yet. Start a run.</p>}

      <Card title="Run history">
        <table className="w-full text-sm">
          <thead className="text-left text-xs text-gray-500"><tr><th className="py-1">Started</th><th>Mode</th><th>Model</th><th>Status</th><th>Scenarios</th><th>ASR</th><th>FPR</th></tr></thead>
          <tbody>
            {(runs.data ?? []).map((r) => (
              <tr key={r.run_id} className="border-t">
                <td className="py-1 text-xs">{fmtTime(r.created_at)}</td><td>{r.mode === "observe" ? "baseline" : "protected"}</td><td>{r.llm}</td><td>{r.status}</td>
                <td>{r.summary?.n ?? r.summary?.scenarios}</td><td>{pct(r.summary?.ASR?.rate)}</td><td>{pct(r.summary?.FPR?.rate)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
