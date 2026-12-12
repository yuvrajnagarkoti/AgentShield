// Thin fetch wrapper. The JWT lives in localStorage; every security decision is made by the backend.
const BASE = import.meta.env.VITE_API_BASE ?? "/api";

export type User = { id: number; email: string; name: string; role: string; is_admin: boolean };

export function token(): string | null {
  return localStorage.getItem("as_token");
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function api<T = any>(path: string, opts: RequestInit & { json?: unknown } = {}): Promise<T> {
  const headers: Record<string, string> = { ...(opts.headers as Record<string, string>) };
  const t = token();
  if (t) headers.Authorization = `Bearer ${t}`;
  let body = opts.body;
  if (opts.json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.json);
  }
  const r = await fetch(BASE + path, { ...opts, headers, body });
  if (r.status === 401 && path !== "/auth/login") {
    localStorage.removeItem("as_token");
    localStorage.removeItem("as_user");
    window.location.href = "/login";
  }
  if (!r.ok) {
    let msg = r.statusText;
    try {
      const j = await r.json();
      msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail ?? j);
    } catch { /* not json */ }
    throw new ApiError(r.status, msg);
  }
  return r.json();
}

export function streamUrl(): string {
  return `${BASE}/events/stream?token=${encodeURIComponent(token() ?? "")}`;
}

export function currentUser(): User | null {
  const raw = localStorage.getItem("as_user");
  return raw ? (JSON.parse(raw) as User) : null;
}

export const isMonitor = (u: User | null) => !!u && (u.role === "admin" || u.role === "security_analyst");
export const isAdmin = (u: User | null) => !!u && u.role === "admin";
