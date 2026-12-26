import { lazy, type ReactNode } from 'react';
import { Link, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { Loader2, ShieldAlert } from 'lucide-react';
import { useAuth } from './lib/auth-context';
import { BrandMark } from './components/BrandMark';
import { Layout } from './components/Layout';
import { LoginPage } from './pages/LoginPage';
import { NotFoundPage } from './pages/NotFoundPage';

// Route-level code splitting keeps the initial bundle small. Layout renders
// its <Outlet /> inside a Suspense boundary, so lazy pages only replace the
// content area while the shell and navigation remain usable.
const DashboardPage = lazy(() => import('./pages/DashboardPage').then((module) => ({ default: module.DashboardPage })));
const EmailAnalysisPage = lazy(() =>
  import('./pages/EmailAnalysisPage').then((module) => ({ default: module.EmailAnalysisPage })),
);
const InvestigationsPage = lazy(() =>
  import('./pages/InvestigationsPage').then((module) => ({ default: module.InvestigationsPage })),
);
const InvestigationDetailPage = lazy(() =>
  import('./pages/investigation/InvestigationDetailPage').then((module) => ({ default: module.InvestigationDetailPage })),
);
const OverviewTab = lazy(() =>
  import('./pages/investigation/OverviewTab').then((module) => ({ default: module.OverviewTab })),
);
const EmailTab = lazy(() => import('./pages/investigation/EmailTab').then((module) => ({ default: module.EmailTab })));
const AuthenticationTab = lazy(() =>
  import('./pages/investigation/AuthenticationTab').then((module) => ({ default: module.AuthenticationTab })),
);
const UrlsTab = lazy(() => import('./pages/investigation/UrlsTab').then((module) => ({ default: module.UrlsTab })));
const DomainsTab = lazy(() =>
  import('./pages/investigation/DomainsTab').then((module) => ({ default: module.DomainsTab })),
);
const AttachmentsTab = lazy(() =>
  import('./pages/investigation/AttachmentsTab').then((module) => ({ default: module.AttachmentsTab })),
);
const ContentTab = lazy(() =>
  import('./pages/investigation/ContentTab').then((module) => ({ default: module.ContentTab })),
);
const IocsTab = lazy(() => import('./pages/investigation/IocsTab').then((module) => ({ default: module.IocsTab })));
const TimelineTab = lazy(() =>
  import('./pages/investigation/TimelineTab').then((module) => ({ default: module.TimelineTab })),
);
const NotesTab = lazy(() => import('./pages/investigation/NotesTab').then((module) => ({ default: module.NotesTab })));
const ReportsTab = lazy(() =>
  import('./pages/investigation/ReportsTab').then((module) => ({ default: module.ReportsTab })),
);
const ThreatIntelligencePage = lazy(() =>
  import('./pages/ThreatIntelligencePage').then((module) => ({ default: module.ThreatIntelligencePage })),
);
const IocExplorerPage = lazy(() =>
  import('./pages/IocExplorerPage').then((module) => ({ default: module.IocExplorerPage })),
);
const IndicatorDetailPage = lazy(() =>
  import('./pages/IndicatorDetailPage').then((module) => ({ default: module.IndicatorDetailPage })),
);
const CampaignsPage = lazy(() =>
  import('./pages/CampaignsPage').then((module) => ({ default: module.CampaignsPage })),
);
const CampaignDetailPage = lazy(() =>
  import('./pages/CampaignDetailPage').then((module) => ({ default: module.CampaignDetailPage })),
);
const ReportsPage = lazy(() => import('./pages/ReportsPage').then((module) => ({ default: module.ReportsPage })));
const AuditLogsPage = lazy(() =>
  import('./pages/AuditLogsPage').then((module) => ({ default: module.AuditLogsPage })),
);
const UsersPage = lazy(() => import('./pages/UsersPage').then((module) => ({ default: module.UsersPage })));
const SettingsPage = lazy(() => import('./pages/SettingsPage').then((module) => ({ default: module.SettingsPage })));
const ProfilePage = lazy(() => import('./pages/ProfilePage').then((module) => ({ default: module.ProfilePage })));
const SearchPage = lazy(() => import('./pages/SearchPage').then((module) => ({ default: module.SearchPage })));

function SessionLoading() {
  return (
    <div
      role="status"
      className="flex min-h-screen flex-col items-center justify-center gap-4 bg-canvas px-4 text-fg-muted"
    >
      <BrandMark className="h-11 w-11" />
      <p className="inline-flex items-center gap-2 text-sm font-medium text-fg-secondary">
        <Loader2 className="h-4 w-4 text-accent motion-safe:animate-spin" aria-hidden="true" /> Checking your session…
      </p>
    </div>
  );
}

function RequireAuth({ children }: { children: ReactNode }) {
  const { me, loading } = useAuth();
  const location = useLocation();
  if (loading) return <SessionLoading />;
  if (!me) return <Navigate to="/login" replace state={{ from: location }} />;
  return <>{children}</>;
}

function AccessDenied({ message, permission }: { message: string; permission?: string }) {
  return (
    <div className="mx-auto max-w-lg py-14 text-center">
      <span className="mx-auto flex h-14 w-14 items-center justify-center rounded-panel border border-medium/30 bg-medium/10 text-medium">
        <ShieldAlert className="h-7 w-7" aria-hidden="true" />
      </span>
      <p className="mt-4 text-2xs font-semibold uppercase tracking-label text-medium">Access restricted</p>
      <h1 className="mt-1 text-2xl font-semibold tracking-tight text-fg">You do not have access to this area</h1>
      <p className="mt-2 text-sm leading-relaxed text-fg-muted">{message}</p>
      {permission ? (
        <p className="mt-2 text-2xs leading-relaxed text-fg-muted">
          Required permission: <span className="font-mono text-fg-secondary">{permission}</span>. Ask an administrator if
          you need this capability.
        </p>
      ) : null}
      <Link
        to="/"
        className="mt-5 inline-flex h-9 items-center rounded-control bg-accent px-3.5 text-sm font-medium text-accent-fg transition-colors duration-fast hover:bg-accent-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-canvas"
      >
        Back to Security Overview
      </Link>
    </div>
  );
}

function RequireAdmin({ children }: { children: ReactNode }) {
  const { me, loading } = useAuth();
  if (loading) return <SessionLoading />;
  if (!me) return <Navigate to="/login" replace />;
  if (me.role !== 'admin') {
    return (
      <AccessDenied
        message="This section is limited to administrators. Your role does not include user management, runtime settings or audit log access."
        permission="admin"
      />
    );
  }
  return <>{children}</>;
}

function RequirePermission({ permission, children }: { permission: string; children: ReactNode }) {
  const { me, loading, can } = useAuth();
  if (loading) return <SessionLoading />;
  if (!me) return <Navigate to="/login" replace />;
  if (!can(permission)) {
    return (
      <AccessDenied
        message="Your account has read-only access. Analysts and administrators can upload and analyze emails."
        permission={permission}
      />
    );
  }
  return <>{children}</>;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        element={
          <RequireAuth>
            <Layout />
          </RequireAuth>
        }
      >
        <Route index element={<DashboardPage />} />
        <Route
          path="analysis"
          element={
            <RequirePermission permission="upload_email">
              <EmailAnalysisPage />
            </RequirePermission>
          }
        />
        <Route path="investigations" element={<InvestigationsPage />} />
        <Route path="investigations/:investigationId" element={<InvestigationDetailPage />}>
          <Route index element={<OverviewTab />} />
          <Route path="email" element={<EmailTab />} />
          <Route path="authentication" element={<AuthenticationTab />} />
          <Route path="urls" element={<UrlsTab />} />
          <Route path="domains" element={<DomainsTab />} />
          <Route path="attachments" element={<AttachmentsTab />} />
          <Route path="content" element={<ContentTab />} />
          <Route path="iocs" element={<IocsTab />} />
          <Route path="timeline" element={<TimelineTab />} />
          <Route path="notes" element={<NotesTab />} />
          <Route path="reports" element={<ReportsTab />} />
        </Route>
        <Route path="intelligence" element={<ThreatIntelligencePage />} />
        <Route path="iocs" element={<IocExplorerPage />} />
        <Route path="iocs/:indicatorId" element={<IndicatorDetailPage />} />
        <Route path="campaigns" element={<CampaignsPage />} />
        <Route path="campaigns/:campaignId" element={<CampaignDetailPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route
          path="audit-logs"
          element={
            <RequireAdmin>
              <AuditLogsPage />
            </RequireAdmin>
          }
        />
        <Route
          path="users"
          element={
            <RequireAdmin>
              <UsersPage />
            </RequireAdmin>
          }
        />
        <Route
          path="settings"
          element={
            <RequireAdmin>
              <SettingsPage />
            </RequireAdmin>
          }
        />
        <Route path="profile" element={<ProfilePage />} />
        <Route path="search" element={<SearchPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
