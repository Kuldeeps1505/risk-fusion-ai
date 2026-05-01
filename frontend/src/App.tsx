import { Toaster } from "@/components/ui/toaster";
import { Toaster as Sonner } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { ThemeProvider } from "next-themes";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Routes, Route } from "react-router-dom";
import { Navigation } from "@/components/layout/Navigation";
import Dashboard from "./pages/Dashboard";
import Incidents from "./pages/Incidents";
import IncidentDetail from "./pages/IncidentDetail";
import PlaybookViewer from "./pages/PlaybookViewer";
import Analytics from "./pages/Analytics";
import Baselines from "./pages/Baselines";
import SettingsPage from "./pages/Settings";
import CorrelatedIncidents from "./pages/CorrelatedIncidents";
import SocChat from "./pages/SocChat";
import AttackGraph from "./pages/AttackGraph";
import MitreHeatmap from "./pages/MitreHeatmap";
import DeceptionManager from "./pages/DeceptionManager";
import TriageQueue from "./pages/TriageQueue";
import LateralMovement from "./pages/LateralMovement";
import ExplainableAI from "./pages/ExplainableAI";
import ThreatHunting from "./pages/ThreatHunting";
import NotFound from "./pages/NotFound";

const queryClient = new QueryClient();

const App = () => (
  <QueryClientProvider client={queryClient}>
    <ThemeProvider attribute="class" defaultTheme="dark" enableSystem={false}>
      <TooltipProvider>
        <Toaster />
        <Sonner />
        <BrowserRouter>
          <div className="min-h-screen bg-background flex">
            <Navigation />
            <main className="flex-1 ml-56 min-h-screen overflow-auto cyber-grid">
              <Routes>
                <Route path="/" element={<Dashboard />} />
                <Route path="/incidents" element={<Incidents />} />
                <Route path="/incidents/:id" element={<IncidentDetail />} />
                <Route path="/correlated" element={<CorrelatedIncidents />} />
                <Route path="/chat" element={<SocChat />} />
                <Route path="/graph" element={<AttackGraph />} />
                <Route path="/graph/:id" element={<AttackGraph />} />
                <Route path="/triage" element={<TriageQueue />} />
                <Route path="/mitre" element={<MitreHeatmap />} />
                <Route path="/deception" element={<DeceptionManager />} />
                <Route path="/playbooks" element={<PlaybookViewer />} />
                <Route path="/playbooks/:id" element={<PlaybookViewer />} />
                <Route path="/analytics" element={<Analytics />} />
                <Route path="/baselines" element={<Baselines />} />
                <Route path="/settings" element={<SettingsPage />} />
                <Route path="/lateral" element={<LateralMovement />} />
                <Route path="/explain" element={<ExplainableAI />} />
                <Route path="/hunting" element={<ThreatHunting />} />
                <Route path="*" element={<NotFound />} />
              </Routes>
            </main>
          </div>
        </BrowserRouter>
      </TooltipProvider>
    </ThemeProvider>
  </QueryClientProvider>
);

export default App;
