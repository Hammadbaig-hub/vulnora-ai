import { Route, Routes } from "react-router";
import Layout from "./components/Layout";
import AIAnalysisPage from "./pages/AIAnalysis";
import AISettings from "./pages/AISettings";
import AuditLog from "./pages/AuditLog";
import Dashboard from "./pages/Dashboard";
import Programs from "./pages/Programs";
import Recon from "./pages/Recon";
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
        <Route
          path="findings"
          element={
            <Upcoming
              title="Findings"
              phase={5}
              description="Potential and confirmed vulnerabilities with redacted evidence, confidence scores and false-positive analysis."
            />
          }
        />
        <Route
          path="reports"
          element={
            <Upcoming
              title="Reports"
              phase={7}
              description="HackerOne / Bugcrowd style reports exported as Markdown, HTML and PDF."
            />
          }
        />
        <Route path="*" element={<Upcoming title="Not found" phase={1} description="This page does not exist." />} />
      </Route>
    </Routes>
  );
}
