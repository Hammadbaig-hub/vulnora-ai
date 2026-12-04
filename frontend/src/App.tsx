import { Route, Routes } from "react-router";
import Layout from "./components/Layout";
import AIAnalysisPage from "./pages/AIAnalysis";
import AISettings from "./pages/AISettings";
import AuditLog from "./pages/AuditLog";
import Dashboard from "./pages/Dashboard";
import Findings from "./pages/Findings";
import Programs from "./pages/Programs";
import Recon from "./pages/Recon";
import Reports from "./pages/Reports";
import Scope from "./pages/Scope";
import Upcoming from "./pages/Upcoming";

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="programs" element={<Programs />} />
        <Route path="audit" element={<AuditLog />} />
        <Route path="scope" element={<Scope />} />
        <Route path="recon" element={<Recon />} />
        <Route path="ai" element={<AIAnalysisPage />} />
        <Route path="ai-settings" element={<AISettings />} />
        <Route path="findings" element={<Findings />} />
        <Route path="reports" element={<Reports />} />
        <Route path="*" element={<Upcoming title="Not found" description="This page does not exist." />} />
      </Route>
    </Routes>
  );
}
