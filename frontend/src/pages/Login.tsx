import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Shield } from "lucide-react";
import { api, isMonitor, type User } from "../api";
import { Btn, ErrorNote } from "../ui";

const DEMO = ["admin@acme.example", "analyst@acme.example", "support@acme.example", "employee@acme.example", "hr@acme.example"];

export default function Login() {
  const [email, setEmail] = useState("admin@acme.example");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const nav = useNavigate();
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const r = await api<{ access_token: string; user: User }>("/auth/login", { method: "POST", json: { email, password } });
      localStorage.setItem("as_token", r.access_token);
      localStorage.setItem("as_user", JSON.stringify(r.user));
      nav(isMonitor(r.user) ? "/monitor" : "/chat");
    } catch (e2) {
      setErr(e2);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-900">
      <form onSubmit={submit} className="w-full max-w-sm space-y-4 rounded-xl bg-white p-6 shadow-xl">
        <div className="flex items-center gap-2 text-xl font-semibold"><Shield /> AgentShield</div>
        <p className="text-sm text-gray-600">Zero-trust security gateway for AI agents</p>
        <label className="block text-sm">Email
          <select className="mt-1 w-full rounded border p-2" value={email} onChange={(e) => setEmail(e.target.value)}>
            {DEMO.map((d) => <option key={d}>{d}</option>)}
          </select>
        </label>
        <label className="block text-sm">Password
          <input type="password" className="mt-1 w-full rounded border p-2" value={password}
            onChange={(e) => setPassword(e.target.value)} placeholder="demo password from README" />
        </label>
        <ErrorNote error={err} />
        <Btn type="submit" disabled={busy}>{busy ? "Signing in..." : "Sign in"}</Btn>
      </form>
    </div>
  );
}
