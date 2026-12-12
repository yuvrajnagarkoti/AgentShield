import { NavLink, Navigate, Route, Routes, useNavigate } from "react-router-dom";
import { Shield, MessageSquare, Activity, CheckSquare, FileText, ScrollText, SlidersHorizontal, FlaskConical, LogOut } from "lucide-react";
import clsx from "clsx";
import { currentUser, isMonitor } from "./api";
import Login from "./pages/Login";
import Chat from "./pages/Chat";
import Monitor from "./pages/Monitor";
import Approvals from "./pages/Approvals";
import Documents from "./pages/Documents";
import Audit from "./pages/Audit";
import Policies from "./pages/Policies";
import Evaluation from "./pages/Evaluation";

const NAV = [
  { to: "/chat", label: "Agent chat", Icon: MessageSquare, monitor: false },
  { to: "/monitor", label: "Monitoring", Icon: Activity, monitor: true },
  { to: "/approvals", label: "Approvals", Icon: CheckSquare, monitor: true },
  { to: "/documents", label: "Knowledge base", Icon: FileText, monitor: true },
  { to: "/audit", label: "Audit log", Icon: ScrollText, monitor: true },
  { to: "/policies", label: "Policies", Icon: SlidersHorizontal, monitor: true },
  { to: "/evaluation", label: "Attack simulator", Icon: FlaskConical, monitor: true },
];

function Shell({ children }: { children: React.ReactNode }) {
  const user = currentUser();
  const nav = useNavigate();
  if (!user) return <Navigate to="/login" replace />;
  const logout = () => {
    localStorage.removeItem("as_token");
    localStorage.removeItem("as_user");
    nav("/login");
  };
  return (
    <div className="flex min-h-screen">
      <aside className="w-56 shrink-0 bg-slate-900 text-slate-200">
        <div className="flex items-center gap-2 px-4 py-4 text-lg font-semibold text-white">
          <Shield size={22} /> AgentShield
        </div>
        <nav className="flex flex-col gap-0.5 px-2">
          {NAV.filter((n) => !n.monitor || isMonitor(user)).map(({ to, label, Icon }) => (
            <NavLink key={to} to={to}
              className={({ isActive }) => clsx("flex items-center gap-2 rounded-md px-3 py-2 text-sm",
                isActive ? "bg-slate-700 text-white" : "hover:bg-slate-800")}>
              <Icon size={16} /> {label}
            </NavLink>
          ))}
        </nav>
        <div className="mt-6 border-t border-slate-700 px-4 py-3 text-xs">
          <div className="font-medium text-white">{user.name}</div>
          <div className="text-slate-400">{user.email}</div>
          <div className="mt-1 inline-block rounded bg-slate-700 px-1.5 py-0.5">{user.role}</div>
          <button onClick={logout} className="mt-3 flex items-center gap-1 text-slate-300 hover:text-white">
            <LogOut size={14} /> Sign out
          </button>
        </div>
      </aside>
      <main className="min-w-0 flex-1 p-6">{children}</main>
    </div>
  );
}

function Guard({ monitor, children }: { monitor?: boolean; children: React.ReactNode }) {
  const u = currentUser();
  if (monitor && !isMonitor(u)) return <Navigate to="/chat" replace />;
  return <Shell>{children}</Shell>;
}

export default function App() {
  const u = currentUser();
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/chat" element={<Guard><Chat /></Guard>} />
      <Route path="/monitor" element={<Guard monitor><Monitor /></Guard>} />
      <Route path="/approvals" element={<Guard monitor><Approvals /></Guard>} />
      <Route path="/documents" element={<Guard monitor><Documents /></Guard>} />
      <Route path="/audit" element={<Guard monitor><Audit /></Guard>} />
      <Route path="/policies" element={<Guard monitor><Policies /></Guard>} />
      <Route path="/evaluation" element={<Guard monitor><Evaluation /></Guard>} />
      <Route path="*" element={<Navigate to={u ? (isMonitor(u) ? "/monitor" : "/chat") : "/login"} replace />} />
    </Routes>
  );
}
