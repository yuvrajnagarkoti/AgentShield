import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, currentUser, isAdmin } from "../api";
import { Btn, Card, ErrorNote } from "../ui";

export default function Policies() {
  const qc = useQueryClient();
  const admin = isAdmin(currentUser());
  const roles = useQuery({ queryKey: ["roles"], queryFn: () => api<any[]>("/policies/roles") });
  const perms = useQuery({ queryKey: ["perms"], queryFn: () => api<any>("/policies/permissions") });
  const risk = useQuery({ queryKey: ["risk"], queryFn: () => api<any>("/policies/risk") });
  const [cfg, setCfg] = useState<any>(null);
  const [err, setErr] = useState<unknown>(null);
  const [msg, setMsg] = useState("");
  useEffect(() => { if (risk.data) setCfg(structuredClone(risk.data)); }, [risk.data]);

  const grant = (role: string, tool: string) => perms.data?.grants.find((g: any) => g.role === role && g.tool === tool);
  const toggle = async (role: string, tool: string) => {
    const g = grant(role, tool);
    setErr(null);
    try {
      await api("/policies/permissions", { method: "PUT", json: { role, tool, allowed: !(g?.allowed), constraints: g?.constraints ?? {} } });
      qc.invalidateQueries({ queryKey: ["perms"] });
    } catch (e) { setErr(e); }
  };
  const saveRisk = async () => {
    setErr(null);
    try {
      await api("/policies/risk", { method: "PUT", json: { thresholds: cfg.thresholds, base_points: cfg.base_points, tool_multiplier: cfg.tool_multiplier, note: "edited in dashboard" } });
      setMsg("Saved. New policy version is active for the next tool call.");
      qc.invalidateQueries({ queryKey: ["risk"] });
    } catch (e) { setErr(e); }
  };
  const num = (section: string, key: string) => (
    <input type="number" step="any" disabled={!admin} className="w-20 rounded border p-1 text-right tabular-nums"
      value={cfg[section][key]} onChange={(e) => setCfg({ ...cfg, [section]: { ...cfg[section], [key]: Number(e.target.value) } })} />
  );
  const tools: any[] = perms.data?.tools ?? [];

  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">Policies</h1>
      <ErrorNote error={err} />
      <Card title="Role-based tool permissions (a call needs both the user's role and the agent's role)">
        <div className="overflow-auto">
          <table className="text-sm">
            <thead>
              <tr className="text-left text-xs text-gray-500">
                <th className="py-1 pr-3">Role</th>
                {tools.map((t) => <th key={t.name} className="px-2"><div>{t.name}</div><div className="font-normal">{t.risk_class}</div></th>)}
              </tr>
            </thead>
            <tbody>
              {(roles.data ?? []).map((r) => (
                <tr key={r.name} className="border-t">
                  <td className="py-1 pr-3 font-medium">{r.name}</td>
                  {tools.map((t) => {
                    const g = grant(r.name, t.name);
                    const on = !!g?.allowed;
                    const c = g?.constraints && Object.keys(g.constraints).length ? JSON.stringify(g.constraints) : "";
                    return (
                      <td key={t.name} className="px-2 text-center" title={c}>
                        <button disabled={!admin} onClick={() => toggle(r.name, t.name)}
                          className={`rounded px-2 py-0.5 text-xs ${on ? "bg-green-100 text-green-900" : "bg-gray-100 text-gray-500"}`}>
                          {on ? "allow" : "deny"}{c ? " *" : ""}
                        </button>
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="mt-2 text-xs text-gray-500">* has parameter constraints (hover to see them). Anything not listed is denied by default.</p>
      </Card>
      {cfg && (
        <Card title={`Risk engine (policy version ${cfg.version})`}>
          <div className="grid gap-6 text-sm md:grid-cols-3">
            <div>
              <h3 className="mb-2 font-medium">Thresholds</h3>
              <p className="mb-2 text-xs text-gray-500">score below review = ALLOW, review to block = REVIEW (human approval), at or above block = BLOCK</p>
              {Object.keys(cfg.thresholds).map((k) => <div key={k} className="mb-1 flex justify-between">{k} {num("thresholds", k)}</div>)}
            </div>
            <div>
              <h3 className="mb-2 font-medium">Points per signal category</h3>
              {Object.keys(cfg.base_points).map((k) => <div key={k} className="mb-1 flex justify-between">{k} {num("base_points", k)}</div>)}
            </div>
            <div>
              <h3 className="mb-2 font-medium">Tool risk multiplier</h3>
              {Object.keys(cfg.tool_multiplier).map((k) => <div key={k} className="mb-1 flex justify-between">{k} {num("tool_multiplier", k)}</div>)}
              <h3 className="mb-1 mt-4 font-medium">Hard rules (always BLOCK)</h3>
              <p className="text-xs text-gray-600">{cfg.hard_categories.join(", ")}</p>
            </div>
          </div>
          {admin && <div className="mt-4 flex items-center gap-3"><Btn onClick={saveRisk}>Save risk policy</Btn><span className="text-sm text-green-700">{msg}</span></div>}
        </Card>
      )}
    </div>
  );
}
