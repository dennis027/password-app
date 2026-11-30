import { useEffect } from "react";
import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router";
import { boot, useSession } from "./lib/session";
import { Spinner, ToastProvider } from "./components/ui";
import Layout from "./components/Layout";
import { Login, Register, VerifyEmail, ApproveDevice, Recover, ResetAccount, UnlockScreen } from "./pages/Auth";
import SharedLink from "./pages/SharedLink";
import Dashboard from "./pages/Dashboard";
import Vault from "./pages/Vault";
import Generator from "./pages/Generator";
import Health from "./pages/Health";
import Sharing from "./pages/Sharing";
import Devices from "./pages/Devices";
import Security from "./pages/Security";
import Audit from "./pages/Audit";
import Orgs, { OrgDetail } from "./pages/Orgs";
import Billing from "./pages/Billing";
import Settings from "./pages/Settings";
import Admin from "./pages/Admin";

function Gate() {
  const phase = useSession((s) => s.phase);
  const loc = useLocation();
  if (phase === "boot") return <div className="h-full grid place-items-center"><Spinner className="size-6" /></div>;
  if (phase === "signed-out") return <Navigate to="/login" replace state={{ from: loc.pathname }} />;
  if (phase === "locked") return <UnlockScreen />;
  return <Layout />;
}

export default function App() {
  useEffect(() => { void boot(); }, []);
  return (
    <ToastProvider>
      <BrowserRouter basename={import.meta.env.BASE_URL.replace(/\/+$/, "") || "/"}>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={<Register />} />
          <Route path="/verify-email" element={<VerifyEmail />} />
          <Route path="/approve-device" element={<ApproveDevice />} />
          <Route path="/recover" element={<Recover />} />
          <Route path="/reset-account" element={<ResetAccount />} />
          <Route path="/s/:id" element={<SharedLink />} />
          <Route element={<Gate />}>
            <Route index element={<Dashboard />} />
            <Route path="vault" element={<Vault />} />
            <Route path="generator" element={<Generator />} />
            <Route path="health" element={<Health />} />
            <Route path="sharing" element={<Sharing />} />
            <Route path="devices" element={<Devices />} />
            <Route path="security" element={<Security />} />
            <Route path="audit" element={<Audit />} />
            <Route path="orgs" element={<Orgs />} />
            <Route path="orgs/:id" element={<OrgDetail />} />
            <Route path="billing" element={<Billing />} />
            <Route path="settings" element={<Settings />} />
            <Route path="admin" element={<Admin />} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </ToastProvider>
  );
}
