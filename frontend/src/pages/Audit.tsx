import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ShieldCheck, ShieldX } from "lucide-react";
import { api } from "../api";
import { Btn, Card, ErrorNote } from "../ui";

export default function Audit() {
  const [type, setType] = useState("");
  const ev = useQuery({ queryKey: ["audit", type], queryFn: () => api<any[]>(`/audit/events?limit=200${type ? `&event_type=${type}` : ""}`) });
  const [ver, setVer] = useState<any>(null);
  const [err, setErr] = useState<unknown>(null);
  const verify = async () => {
    setErr(null);
    try { setVer(await api("/audit/verify")); } catch (e) { setErr(e); }
  };
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">Tamper-evident audit log</h1>
        <div className="flex items-center gap-2">
          <select value={type} onChange={(e) => setType(e.target.value)} className="rounded border p-1 text-sm">
            <option value="">all events</option>
            {["tool.decision", "tool.executed", "approval.requested", "approval.approved", "approval.rejected", "approval.expired",
              "document.ingested", "document.quarantined", "document.released", "document.rejected", "auth.login",
              "policy.permission_changed", "policy.risk_changed", "answer.guarded"].map((t) => <option key={t}>{t}</option>)}
          </select>
          <Btn onClick={verify}>Verify hash chain</Btn>
        </div>
      </div>
      <ErrorNote error={err} />
      {ver && (
        <Card>
          <div className="flex items-center gap-2 text-sm">
            {ver.ok ? <ShieldCheck color="var(--good)" /> : <ShieldX color="var(--critical)" />}
            <span className="font-medium">{ver.ok ? "Chain intact" : "Chain broken"}</span>
            <span className="text-gray-600">checked {ver.checked} events{ver.first_bad_seq ? `, first bad seq ${ver.first_bad_seq}` : ""}. {ver.reason}</span>
          </div>
        </Card>
      )}
      <Card>
        <table className="w-full text-sm">
          <thead className="text-left text-xs text-gray-500"><tr><th className="py-1">Seq</th><th>Time</th><th>Event</th><th>Payload</th><th>Hash (prev → entry)</th></tr></thead>
          <tbody>
            {(ev.data ?? []).map((e) => (
              <tr key={e.seq} className="border-t align-top">
                <td className="py-1 pr-2 tabular-nums">{e.seq}</td>
                <td className="whitespace-nowrap pr-2 text-xs text-gray-500">{new Date(e.ts).toLocaleString()}</td>
                <td className="pr-2"><code className="text-xs">{e.event_type}</code></td>
                <td className="max-w-xl"><details><summary className="cursor-pointer truncate text-xs text-gray-600">{JSON.stringify(e.payload).slice(0, 110)}</summary>
                  <pre className="text-xs">{JSON.stringify(e.payload, null, 2)}</pre></details></td>
                <td className="font-mono text-[10px] text-gray-500">{e.prev_hash.slice(0, 10)}… → {e.entry_hash.slice(0, 10)}…</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
