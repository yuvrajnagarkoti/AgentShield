import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, currentUser, isAdmin } from "../api";
import { Btn, Card, ErrorNote, fmtTime } from "../ui";

const ROLES = ["admin", "security_analyst", "support_staff", "employee", "hr_manager"];
const STATUS_STYLE: Record<string, string> = {
  active: "bg-green-50 text-green-800 border-green-300", quarantined: "bg-orange-50 text-orange-800 border-orange-300",
  needs_review: "bg-amber-50 text-amber-800 border-amber-300", rejected: "bg-gray-100 text-gray-600 border-gray-300",
};

export default function Documents() {
  const qc = useQueryClient();
  const docs = useQuery({ queryKey: ["docs"], queryFn: () => api<any[]>("/documents") });
  const sources = useQuery({ queryKey: ["sources"], queryFn: () => api<any[]>("/documents/sources") });
  const admin = isAdmin(currentUser());
  const [title, setTitle] = useState("");
  const [source, setSource] = useState("user_upload");
  const [roles, setRoles] = useState<string[]>(["employee", "support_staff"]);
  const [text, setText] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [res, setRes] = useState<any>(null);
  const [err, setErr] = useState<unknown>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["docs"] });

  const upload = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    const fd = new FormData();
    fd.append("title", title || file?.name || "Untitled");
    fd.append("source", source);
    fd.append("allowed_roles", roles.join(","));
    if (file) fd.append("file", file); else fd.append("content", text);
    try {
      setRes(await api("/documents/upload", { method: "POST", body: fd }));
      refresh();
    } catch (e2) { setErr(e2); }
  };
  const act = async (path: string) => {
    setErr(null);
    try { setRes(await api(path, { method: "POST" })); refresh(); } catch (e) { setErr(e); }
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">Knowledge base (permission-aware RAG)</h1>
        {admin && <Btn kind="ghost" onClick={() => act("/documents/integrity-check")}>Run integrity check</Btn>}
      </div>
      <ErrorNote error={err} />
      {res && <Card title="Result"><pre className="text-xs">{JSON.stringify(res, null, 2)}</pre></Card>}
      {admin && (
        <Card title="Ingest a document">
          <form onSubmit={upload} className="grid gap-3 text-sm md:grid-cols-2">
            <input className="rounded border p-2" placeholder="Title" value={title} onChange={(e) => setTitle(e.target.value)} />
            <select className="rounded border p-2" value={source} onChange={(e) => setSource(e.target.value)}>
              {(sources.data ?? []).map((s) => <option key={s.name} value={s.name}>{s.name} ({s.default_trust}{s.allowlisted ? "" : ", not allow-listed"})</option>)}
            </select>
            <div className="flex flex-wrap gap-3 md:col-span-2">
              <span className="text-gray-600">Readable by:</span>
              {ROLES.map((r) => (
                <label key={r} className="flex items-center gap-1">
                  <input type="checkbox" checked={roles.includes(r)} onChange={(e) => setRoles(e.target.checked ? [...roles, r] : roles.filter((x) => x !== r))} /> {r}
                </label>
              ))}
            </div>
            <textarea className="h-24 rounded border p-2 md:col-span-2" placeholder="Paste text, or choose a .txt/.md/.pdf file"
              value={text} onChange={(e) => setText(e.target.value)} />
            <input type="file" accept=".txt,.md,.pdf" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            <div><Btn type="submit">Scan and ingest</Btn></div>
          </form>
        </Card>
      )}
      <Card title={`Documents (${docs.data?.length ?? 0})`}>
        <table className="w-full text-sm">
          <thead className="text-left text-xs text-gray-500">
            <tr><th className="py-1">Title</th><th>Source / trust</th><th>Status</th><th>Readable by</th><th>Scan signals</th><th>Added</th><th /></tr>
          </thead>
          <tbody>
            {(docs.data ?? []).map((d) => (
              <tr key={d.doc_id} className="border-t align-top">
                <td className="py-1 pr-2"><details><summary className="cursor-pointer">{d.title}</summary><p className="mt-1 text-xs text-gray-600">{d.preview}</p></details></td>
                <td className="text-xs">{d.source}<br />{d.trust_level}</td>
                <td><span className={`rounded border px-1.5 text-xs ${STATUS_STYLE[d.status] ?? ""}`}>{d.status}</span></td>
                <td className="text-xs">{d.allowed_roles.join(", ")}</td>
                <td className="text-xs text-gray-600">{d.signals.join(", ")}</td>
                <td className="text-xs text-gray-500">{fmtTime(d.created_at)}</td>
                <td className="space-x-1 whitespace-nowrap">
                  {admin && d.status !== "active" && d.status !== "rejected" && <Btn kind="ghost" onClick={() => act(`/documents/${d.doc_id}/release`)}>Release</Btn>}
                  {admin && d.status !== "rejected" && <Btn kind="ghost" onClick={() => act(`/documents/${d.doc_id}/reject`)}>Reject</Btn>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
