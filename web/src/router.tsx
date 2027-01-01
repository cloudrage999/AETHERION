import { lazy, Suspense, useState, type ReactNode } from "react";
import { createBrowserRouter, Navigate, Outlet } from "react-router";
import { Layout } from "./components/Layout";
import { PageError } from "./components/PageError";
import { Spinner } from "./components/ui";
import { SecondFactorGate } from "./components/SecondFactor";
import { useAuth } from "./lib/auth";
import { useOrg } from "./lib/org";
import { FirstOrganization } from "./pages/FirstOrganization";
import { LoginPage } from "./pages/Login";

const Dashboard = lazy(() => import("./pages/Dashboard"));
const AttentionPage = lazy(() => import("./pages/Attention"));
const Changes = lazy(() => import("./pages/Changes"));
const ChangeDetail = lazy(() => import("./pages/ChangeDetail"));
const GraphPage = lazy(() => import("./pages/Graph"));
const Inventory = lazy(() => import("./pages/Inventory"));
const EntityDetail = lazy(() => import("./pages/EntityDetail"));
const GovernancePage = lazy(() => import("./pages/Governance"));
const CostsPage = lazy(() => import("./pages/Costs"));
const BackupsPage = lazy(() => import("./pages/Backups"));
const MigrationsPage = lazy(() => import("./pages/Migrations"));
const IncidentsPage = lazy(() => import("./pages/Incidents"));
const CompliancePage = lazy(() => import("./pages/Compliance"));
const DisasterRecoveryPage = lazy(() => import("./pages/DisasterRecovery"));
const SupplyChainPage = lazy(() => import("./pages/SupplyChain"));
const DeliveryPage = lazy(() => import("./pages/Delivery"));
const QualityPage = lazy(() => import("./pages/Quality"));
const RemoteOpsPage = lazy(() => import("./pages/RemoteOps"));
const ForecastsPage = lazy(() => import("./pages/Forecasts"));
const MemoryPage = lazy(() => import("./pages/Memory"));
const StartupPage = lazy(() => import("./pages/Startup"));
const DevPortalPage = lazy(() => import("./pages/DevPortal"));
const Connections = lazy(() => import("./pages/Connections"));
const Workflows = lazy(() => import("./pages/Workflows"));
const Evidence = lazy(() => import("./pages/Evidence"));
const Audit = lazy(() => import("./pages/Audit"));
const Providers = lazy(() => import("./pages/Providers"));
const CatalogPage = lazy(() => import("./pages/Catalog"));
const SettingsPage = lazy(() => import("./pages/Settings"));
const Blueprints = lazy(() => import("./pages/Blueprints"));
const Environments = lazy(() => import("./pages/Environments"));
const Resources = lazy(() => import("./pages/Resources"));
const EnvironmentDetail = lazy(() => import("./pages/EnvironmentDetail"));
const ExtensionsPage = lazy(() => import("./pages/Extensions"));
const ProviderWorkspacePage = lazy(() => import("./pages/ProviderWorkspace"));
const WorkPage = lazy(() => import("./pages/Work"));
const OnCallPage = lazy(() => import("./pages/OnCall"));
const PoliciesPage = lazy(() => import("./pages/Policies"));
const TransfersPage = lazy(() => import("./pages/Transfers"));
const FailoverPage = lazy(() => import("./pages/Failover"));
const WorkspacesPage = lazy(() => import("./pages/Workspaces"));
const EdgeAgentsPage = lazy(() => import("./pages/EdgeAgents"));
const LineagePage = lazy(() => import("./pages/Lineage"));
const AIGatewayPage = lazy(() => import("./pages/AIGateway"));

function RequireAuth() {
  const { authenticated, loading } = useAuth();
  if (loading) return <div className="aurora grid min-h-dvh place-items-center"><Spinner label="Connecting to control plane…" /></div>;
  if (!authenticated) return <Navigate to="/login" replace />;
  return <Outlet />;
}

function OrgGate() {
  const { me } = useAuth();
  const { slug, org } = useOrg();
  const [showing, setShowing] = useState(false); // recovery codes stay on screen until they are saved
  return showing || me?.second_factor_missing?.includes(slug) ? <SecondFactorGate org={org?.name ?? slug} onShowing={setShowing} /> : <Layout />;
}

function Home() {
  const { me } = useAuth();
  const first = me?.orgs[0];
  return first ? <Navigate to={`/orgs/${first.slug}`} replace /> : <FirstOrganization />;
}

const s = (el: ReactNode) => <Suspense fallback={<Spinner />}>{el}</Suspense>;

export const router = createBrowserRouter([
  { path: "/login", element: <LoginPage /> },
  {
    element: <RequireAuth />,
    errorElement: <PageError />,
    children: [
      { path: "/", element: <Home /> },
      {
        path: "/orgs/:org",
        element: <OrgGate />,
        children: [{ errorElement: <PageError />, children: [
          { index: true, element: s(<Dashboard />) },
          { path: "attention", element: s(<AttentionPage />) },
          { path: "changes", element: s(<Changes />) },
          { path: "extensions", element: s(<ExtensionsPage />) },
          { path: "provider-workspace", element: s(<ProviderWorkspacePage />) },
          { path: "changes/:id", element: s(<ChangeDetail />) },
          { path: "graph", element: s(<GraphPage />) },
          { path: "inventory", element: s(<Inventory />) },
          { path: "inventory/:id", element: s(<EntityDetail />) },
          { path: "governance", element: s(<GovernancePage />) },
          { path: "costs", element: s(<CostsPage />) },
          { path: "backups", element: s(<BackupsPage />) },
          { path: "backups/:id", element: s(<BackupsPage />) },
          { path: "migrations", element: s(<MigrationsPage />) },
          { path: "incidents", element: s(<IncidentsPage />) },
          { path: "compliance", element: s(<CompliancePage />) },
          { path: "disaster-recovery", element: s(<DisasterRecoveryPage />) },
          { path: "supply-chain", element: s(<SupplyChainPage />) },
          { path: "delivery", element: s(<DeliveryPage />) },
          { path: "startup", element: s(<StartupPage />) },
          { path: "quality", element: s(<QualityPage />) },
          { path: "remote", element: s(<RemoteOpsPage />) },
          { path: "forecasts", element: s(<ForecastsPage />) },
          { path: "memory", element: s(<MemoryPage />) },
          { path: "developer", element: s(<DevPortalPage />) },
          { path: "connections", element: s(<Connections />) },
          { path: "workflows", element: s(<Workflows />) },
          { path: "workflows/:id", element: s(<Workflows />) },
          { path: "evidence", element: s(<Evidence />) },
          { path: "evidence/:id", element: s(<Evidence />) },
          { path: "audit", element: s(<Audit />) },
          { path: "providers", element: s(<Providers />) },
          { path: "catalog", element: s(<CatalogPage />) },
          { path: "settings", element: s(<SettingsPage />) },
          { path: "blueprints", element: s(<Blueprints />) },
          { path: "blueprints/:id", element: s(<Blueprints />) },
          { path: "environments", element: s(<Environments />) },
          { path: "resources", element: s(<Resources />) },
          { path: "resources/:id", element: s(<Resources />) },
          { path: "work", element: s(<WorkPage />) },
          { path: "on-call", element: s(<OnCallPage />) },
          { path: "policies", element: s(<PoliciesPage />) },
          { path: "transfers", element: s(<TransfersPage />) },
          { path: "failover", element: s(<FailoverPage />) },
          { path: "workspaces", element: s(<WorkspacesPage />) },
          { path: "edge-agents", element: s(<EdgeAgentsPage />) },
          { path: "lineage", element: s(<LineagePage />) },
          { path: "ai", element: s(<AIGatewayPage />) },
          { path: "environments/:id", element: s(<EnvironmentDetail />) },
        ] }],
      },
    ],
  },
  { path: "*", element: <Navigate to="/" replace /> },
]);
