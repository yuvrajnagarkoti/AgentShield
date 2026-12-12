import clsx from "clsx";
import type { ReactNode } from "react";
import { CheckCircle2, AlertTriangle, XCircle, ShieldAlert } from "lucide-react";

const STATUS: Record<string, { color: string; Icon: typeof CheckCircle2 }> = {
  ALLOW: { color: "var(--good)", Icon: CheckCircle2 },
  REVIEW: { color: "var(--warning)", Icon: AlertTriangle },
  BLOCK: { color: "var(--critical)", Icon: XCircle },
  QUARANTINE: { color: "var(--serious)", Icon: ShieldAlert },
};

// Status colour never carries meaning alone: icon + label always accompany it.
export function Decision({ value }: { value: string }) {
  const s = STATUS[value] ?? STATUS.ALLOW;
  return (
    <span className="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium"
      style={{ borderColor: s.color }}>
      <s.Icon size={13} color={s.color} aria-hidden /> {value}
    </span>
  );
}

export function Card({ title, children, className, right }: { title?: string; children: ReactNode; className?: string; right?: ReactNode }) {
  return (
    <section className={clsx("rounded-lg border border-gray-200 bg-white p-4 shadow-sm", className)}>
      {(title || right) && (
        <div className="mb-3 flex items-center justify-between">
          {title && <h2 className="text-sm font-semibold text-gray-700">{title}</h2>}
          {right}
        </div>
      )}
      {children}
    </section>
  );
}

export function Stat({ label, value, hint }: { label: string; value: ReactNode; hint?: string }) {
  return (
    <div className="rounded-lg border border-gray-200 bg-white p-4 shadow-sm">
      <div className="text-xs uppercase tracking-wide text-gray-500">{label}</div>
      <div className="mt-1 text-2xl font-semibold tabular-nums">{value}</div>
      {hint && <div className="mt-1 text-xs text-gray-500">{hint}</div>}
    </div>
  );
}

export function Btn({ children, onClick, kind = "primary", disabled, type = "button" }:
  { children: ReactNode; onClick?: () => void; kind?: "primary" | "danger" | "ghost"; disabled?: boolean; type?: "button" | "submit" }) {
  return (
    <button type={type} onClick={onClick} disabled={disabled}
      className={clsx("rounded-md px-3 py-1.5 text-sm font-medium disabled:opacity-50",
        kind === "primary" && "bg-slate-900 text-white hover:bg-slate-700",
        kind === "danger" && "bg-red-700 text-white hover:bg-red-600",
        kind === "ghost" && "border border-gray-300 bg-white hover:bg-gray-50")}>
      {children}
    </button>
  );
}

export function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  return <div className="rounded-md border border-red-300 bg-red-50 p-2 text-sm text-red-800">{String((error as Error).message ?? error)}</div>;
}

export const fmtTime = (s?: string | null) => (s ? new Date(s).toLocaleString() : "");
export const pct = (x?: number | null) => (x === null || x === undefined ? "n/a" : `${(x * 100).toFixed(1)}%`);
