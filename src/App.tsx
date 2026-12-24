import React, { Suspense, lazy } from "react";
import { BrowserRouter, Routes, Route, Navigate, useLocation } from "react-router";
import { QueryClientProvider } from "@tanstack/react-query";
import { APP_PATHS, getAppRouteMeta } from "@/app/route-metadata";

import { Toaster } from "@/components/ui/toaster";
import { Toaster as Sonner } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";

import { AuthProvider, useAuth } from "@/contexts/AuthContext";
import StepUpRecoveryDialog from "@/components/auth/StepUpRecoveryDialog";
import HelpAssistantWidget from "@/components/help/HelpAssistantWidget";
import { CookieConsentBanner } from "@/components/trust/CookieConsentBanner";
import { getRoleHelpHome } from "@/help/contextual-help";
import RouteMetricsTracker from "@/components/RouteMetricsTracker";
import { RouteScrollReset } from "@/components/RouteScrollReset";
import { SeoController } from "@/components/seo/SeoController";
import { MutationEventBridge, queryClient } from "@/lib/query-client";
import { clientSecurityScope } from "@/lib/api/request-coordinator";

import { overview, printerRuntime } from "@/app/dashboard-route";

const Login = lazy(() => import("@/pages/Login"));
const AcceptInvite = lazy(() => import("@/pages/AcceptInvite"));
const VerifyEmail = lazy(() => import("@/pages/VerifyEmail"));
const ConnectorDownload = lazy(() => import("@/pages/ConnectorDownload"));
const PrinterSetup = lazy(() => import("@/pages/PrinterSetup"));
const ForgotPassword = lazy(() => import("@/pages/ForgotPassword"));
const ResetPassword = lazy(() => import("@/pages/ResetPassword"));
const Licensees = lazy(() => import("@/pages/Licensees"));
const QRRequests = lazy(() => import("@/pages/QRRequests"));
const Batches = lazy(() => import("@/pages/Batches"));
const PrinterDiagnostics = lazy(() => import("@/pages/PrinterDiagnostics"));
const QRTracking = lazy(() => import("@/pages/QRTracking"));
const Manufacturers = lazy(() => import("@/pages/Manufacturers"));
const AuditLogs = lazy(() => import("@/pages/AuditLogs"));
const Incidents = lazy(() => import("@/pages/Incidents"));
const IR = lazy(() => import("@/pages/IR"));
const IRIncidentDetail = lazy(() => import("@/pages/IRIncidentDetail"));
const SupportCenter = lazy(() => import("@/pages/SupportCenter"));
const Governance = lazy(() => import("@/pages/Governance"));
const ReleaseReadiness = lazy(() => import("@/pages/ReleaseReadiness"));
const Verify = lazy(() => import("@/pages/Verify"));
const VerifyLanding = lazy(() => import("@/pages/VerifyLanding"));
const Index = lazy(() => import("@/pages/Index"));
const TrustCenter = lazy(() => import("@/pages/TrustCenter"));
const PrivacyPolicy = lazy(() => import("@/pages/PrivacyPolicy"));
const TermsOfUse = lazy(() => import("@/pages/TermsOfUse"));
const CookieNotice = lazy(() => import("@/pages/CookieNotice"));
const PlatformPage = lazy(() => import("@/pages/PublicMarketing").then((module) => ({ default: module.PlatformPage })));
const BrandsMarketingPage = lazy(() =>
  import("@/pages/PublicMarketing").then((module) => ({ default: module.BrandsPage })),
);
const GarmentManufacturersMarketingPage = lazy(() =>
  import("@/pages/PublicMarketing").then((module) => ({ default: module.GarmentManufacturersPage })),
);
const ApparelAuthenticityPage = lazy(() =>
  import("@/pages/PublicMarketing").then((module) => ({ default: module.ApparelAuthenticityPage })),
);
const HowScanningWorksPage = lazy(() =>
  import("@/pages/PublicMarketing").then((module) => ({ default: module.HowScanningWorksPage })),
);
const RequestAccessPage = lazy(() => import("@/pages/PublicMarketing").then((module) => ({ default: module.RequestAccessPage })));
const AboutPage = lazy(() => import("@/pages/PublicCompanyPages").then((module) => ({ default: module.AboutPage })));
const ContactPage = lazy(() => import("@/pages/PublicCompanyPages").then((module) => ({ default: module.ContactPage })));
const BlogPage = lazy(() => import("@/pages/PublicMarketing").then((module) => ({ default: module.BlogPage })));
const NotFound = lazy(() => import("@/pages/NotFound"));
const SettingsPage = lazy(() => import("@/pages/Settings"));
const AccountSettings = lazy(() => import("@/pages/AccountSettings"));
const HelpHub = lazy(() => import("@/pages/help/HelpHub"));
const HelpAuthOverview = lazy(() => import("@/pages/help/AuthOverview"));
const HelpGettingAccess = lazy(() => import("@/pages/help/GettingAccess"));
const HelpSettingPassword = lazy(() => import("@/pages/help/SettingPassword"));
const HelpRolesPermissions = lazy(() => import("@/pages/help/RolesPermissions"));
const HelpSuperAdmin = lazy(() => import("@/pages/help/SuperAdmin"));
const HelpLicenseeAdmin = lazy(() => import("@/pages/help/LicenseeAdmin"));
const HelpManufacturer = lazy(() => import("@/pages/help/Manufacturer"));
const HelpCustomer = lazy(() => import("@/pages/help/Customer"));
const HelpIncidentResponse = lazy(() => import("@/pages/help/IncidentResponse"));
const HelpPolicyAlerts = lazy(() => import("@/pages/help/PolicyAlerts"));
const HelpIncidentActions = lazy(() => import("@/pages/help/IncidentActions"));
const HelpCommunications = lazy(() => import("@/pages/help/Communications"));
const HelpSupport = lazy(() => import("@/pages/help/Support"));
const HelpGovernance = lazy(() => import("@/pages/help/Governance"));
const HelpIncidents = lazy(() => import("@/pages/help/Incidents"));

function RedirectWithQuery({ to }: { to: string }) {
  const location = useLocation();
  return <Navigate to={`${to}${location.search}`} replace />;
}

function CanonicalPathRedirects() {
  const location = useLocation();

  if (location.pathname === "/verify/") {
    return <Navigate to={{ pathname: "/verify", search: location.search, hash: location.hash }} replace />;
  }

  return null;
}

/* =========================
   Route Guards
========================= */
function LoadingScreen() {
  return (
    <div className="min-h-screen flex items-center justify-center bg-background">
      <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary" />
    </div>
  );
}

function ProtectedRoute({
  children,
  allowedRoles,
  allowedRawRoles,
}: {
  children: React.ReactNode;
  allowedRoles?: string[];
  allowedRawRoles?: string[];
}) {
  const { user, isAuthenticated, isLoading } = useAuth();

  if (isLoading) return <LoadingScreen />;
  if (!isAuthenticated) return <Navigate to="/login" replace />;

  if (allowedRoles && user && !allowedRoles.includes(user.role)) {
    return <Navigate to="/dashboard" replace />;
  }

  if (allowedRawRoles && user) {
    const rawRole = String(user.rawRole || "").trim().toUpperCase();
    if (!allowedRawRoles.includes(rawRole)) {
      return <Navigate to="/dashboard" replace />;
    }
  }

  return <>{children}</>;
}

function AuthRoute({ children }: { children: React.ReactNode }) {
  const { isAuthenticated, isLoading } = useAuth();

  if (isLoading) return <LoadingScreen />;
  if (isAuthenticated) return <Navigate to="/dashboard" replace />;

  return <>{children}</>;
}

function HelpRoleRoute({
  children,
  allowedRoles,
  allowPublic = true,
}: {
  children: React.ReactNode;
  allowedRoles?: string[];
  allowPublic?: boolean;
}) {
  const { user, isAuthenticated, isLoading } = useAuth();

  if (isLoading) return <LoadingScreen />;

  if (!isAuthenticated) {
    if (allowPublic) return <>{children}</>;
    return <Navigate to="/help/customer" replace />;
  }

  if (user?.role === "super_admin") return <>{children}</>;

  if (allowedRoles && user && !allowedRoles.includes(user.role)) {
    return <Navigate to={getRoleHelpHome(user.role)} replace />;
  }

  return <>{children}</>;
}

/* =========================
   Routes
========================= */
function AppRoutes() {
  const location = useLocation();
  const { user, navigationValidationPending } = useAuth();
  const renderedLocation = React.useRef(location);
  const displayScope = clientSecurityScope(user);
  const renderedScope = React.useRef(displayScope);
  React.useLayoutEffect(() => {
    if (!navigationValidationPending) {
      renderedLocation.current = location;
      renderedScope.current = displayScope;
    }
  }, [location, displayScope, navigationValidationPending]);
  const preparingDashboard = navigationValidationPending && location.pathname === "/dashboard";
  React.useEffect(() => {
    if (!preparingDashboard) return;
    overview.prepare();
    if (user?.role === "manufacturer") printerRuntime.prepare();
  }, [preparingDashboard, user?.role]);
  const Dashboard = overview.component();
  const ManufacturerPrinterRuntimeProvider = printerRuntime.component();
  const keepPreviousRoute = navigationValidationPending && renderedScope.current === displayScope;
  if (navigationValidationPending && !keepPreviousRoute) return <LoadingScreen />;

  const visibleLocation = keepPreviousRoute ? renderedLocation.current : location;
  const routes = (
    <Suspense fallback={<LoadingScreen />}>
      <Routes location={visibleLocation}>
        {/* Public */}
        <Route path="/" element={<Index />} />
        <Route path="/trust" element={<TrustCenter />} />
        <Route path="/privacy" element={<PrivacyPolicy />} />
        <Route path="/terms" element={<TermsOfUse />} />
        <Route path="/cookies" element={<CookieNotice />} />
        <Route path="/platform" element={<PlatformPage />} />
        <Route path="/solutions/brands" element={<BrandsMarketingPage />} />
        <Route path="/solutions/garment-manufacturers" element={<GarmentManufacturersMarketingPage />} />
        <Route path="/solutions/manufacturers" element={<Navigate to="/solutions/garment-manufacturers" replace />} />
        <Route path="/solutions/apparel-authenticity" element={<ApparelAuthenticityPage />} />
        <Route path="/how-scanning-works" element={<HowScanningWorksPage />} />
        <Route path="/solutions/licensees" element={<Navigate to="/solutions/brands" replace />} />
        <Route path="/industries" element={<Navigate to="/solutions/apparel-authenticity" replace />} />
        <Route path="/industries/industrial-components" element={<Navigate to="/solutions/apparel-authenticity" replace />} />
        <Route path="/industries/spare-parts" element={<Navigate to="/solutions/apparel-authenticity" replace />} />
        <Route path="/industries/regulated-supply-chains" element={<Navigate to="/solutions/apparel-authenticity" replace />} />
        <Route path="/about" element={<AboutPage />} />
        <Route path="/contact" element={<ContactPage />} />
        <Route path="/request-access" element={<RequestAccessPage />} />
        <Route path="/blog" element={<BlogPage />} />
        <Route path="/verify" element={<VerifyLanding />} />
        <Route path="/verify/:code" element={<Verify />} />
        <Route path="/scan" element={<Verify />} />
        <Route path="/connector-download" element={<ConnectorDownload />} />
        <Route path="/help" element={<HelpHub />} />
        <Route
          path="/help/auth-overview"
          element={
            <HelpRoleRoute>
              <HelpAuthOverview />
            </HelpRoleRoute>
          }
        />
        <Route
          path="/help/getting-access"
          element={
            <HelpRoleRoute>
              <HelpGettingAccess />
            </HelpRoleRoute>
          }
        />
        <Route
          path="/help/setting-password"
          element={
            <HelpRoleRoute>
              <HelpSettingPassword />
            </HelpRoleRoute>
          }
        />
        <Route
          path="/help/roles-permissions"
          element={
            <HelpRoleRoute>
              <HelpRolesPermissions />
            </HelpRoleRoute>
          }
        />
        <Route
          path="/help/super-admin"
          element={
            <HelpRoleRoute allowedRoles={["super_admin"]} allowPublic={false}>
              <HelpSuperAdmin />
            </HelpRoleRoute>
          }
        />
        <Route path="/help/superadmin" element={<Navigate to="/help/super-admin" replace />} />
        <Route
          path="/help/licensee-admin"
          element={
            <HelpRoleRoute allowedRoles={["licensee_admin"]} allowPublic={true}>
              <HelpLicenseeAdmin />
            </HelpRoleRoute>
          }
        />
        <Route path="/help/licensee" element={<Navigate to="/help/licensee-admin" replace />} />
        <Route
          path="/help/manufacturer"
          element={
            <HelpRoleRoute allowedRoles={["manufacturer"]} allowPublic={true}>
              <HelpManufacturer />
            </HelpRoleRoute>
          }
        />
        <Route
          path="/help/customer"
          element={
            <HelpRoleRoute allowPublic={true}>
              <HelpCustomer />
            </HelpRoleRoute>
          }
        />
        <Route
          path="/help/incident-response"
          element={
            <HelpRoleRoute allowedRoles={["super_admin"]} allowPublic={false}>
              <HelpIncidentResponse />
            </HelpRoleRoute>
          }
        />
        <Route
          path="/help/policy-alerts"
          element={
            <HelpRoleRoute allowedRoles={["super_admin"]} allowPublic={false}>
              <HelpPolicyAlerts />
            </HelpRoleRoute>
          }
        />
        <Route
          path="/help/incident-actions"
          element={
            <HelpRoleRoute allowedRoles={["super_admin"]} allowPublic={false}>
              <HelpIncidentActions />
            </HelpRoleRoute>
          }
        />
        <Route
          path="/help/communications"
          element={
            <HelpRoleRoute allowedRoles={["super_admin"]} allowPublic={false}>
              <HelpCommunications />
            </HelpRoleRoute>
          }
        />
        <Route
          path="/help/support"
          element={
            <HelpRoleRoute allowPublic={true}>
              <HelpSupport />
            </HelpRoleRoute>
          }
        />
        <Route
          path="/help/governance"
          element={
            <HelpRoleRoute allowedRoles={["super_admin"]} allowPublic={false}>
              <HelpGovernance />
            </HelpRoleRoute>
          }
        />
        <Route
          path="/help/incidents"
          element={
            <HelpRoleRoute allowedRoles={["super_admin"]} allowPublic={false}>
              <HelpIncidents />
            </HelpRoleRoute>
          }
        />

        {/* Auth */}
        <Route
          path="/login"
          element={
            <AuthRoute>
              <Login />
            </AuthRoute>
          }
        />
        <Route
          path="/accept-invite"
          element={
            <AuthRoute>
              <AcceptInvite />
            </AuthRoute>
          }
        />
        <Route path="/verify-email" element={<VerifyEmail />} />
        <Route
          path="/forgot-password"
          element={
            <AuthRoute>
              <ForgotPassword />
            </AuthRoute>
          }
        />
        <Route
          path="/reset-password"
          element={
            <AuthRoute>
              <ResetPassword />
            </AuthRoute>
          }
        />

        {/* Protected */}
        <Route
          path="/dashboard"
          element={
            <ProtectedRoute>
              <Dashboard />
            </ProtectedRoute>
          }
        />

        <Route
          path="/licensees"
          element={
            <ProtectedRoute allowedRoles={["super_admin"]}>
              <Licensees />
            </ProtectedRoute>
          }
        />

        <Route
          path="/batches"
          element={
            <ProtectedRoute allowedRoles={["super_admin", "licensee_admin", "manufacturer"]}>
              <Batches />
            </ProtectedRoute>
          }
        />

        <Route
          path={APP_PATHS.printerSetup}
          element={
            <ProtectedRoute allowedRoles={["manufacturer"]}>
              <PrinterSetup />
            </ProtectedRoute>
          }
        />

        <Route
          path={APP_PATHS.codeRequests}
          element={
            <ProtectedRoute allowedRoles={["super_admin", "licensee_admin"]}>
              <QRRequests />
            </ProtectedRoute>
          }
        />
        <Route
          path="/qr-requests"
          element={
            <ProtectedRoute allowedRoles={["super_admin", "licensee_admin"]}>
              <RedirectWithQuery to={APP_PATHS.codeRequests} />
            </ProtectedRoute>
          }
        />

        <Route path="/product-batches" element={<Navigate to="/batches" replace />} />

        <Route
          path={APP_PATHS.scanActivity}
          element={
            <ProtectedRoute allowedRoles={["super_admin", "licensee_admin", "manufacturer"]}>
              <QRTracking />
            </ProtectedRoute>
          }
        />
        <Route
          path="/qr-tracking"
          element={
            <ProtectedRoute allowedRoles={["super_admin", "licensee_admin", "manufacturer"]}>
              <RedirectWithQuery to={APP_PATHS.scanActivity} />
            </ProtectedRoute>
          }
        />
        <Route
          path="/qr-codes"
          element={
            <ProtectedRoute allowedRoles={["super_admin", "licensee_admin", "manufacturer"]}>
              <RedirectWithQuery to={APP_PATHS.scanActivity} />
            </ProtectedRoute>
          }
        />

        <Route
          path="/manufacturers"
          element={
            <ProtectedRoute allowedRoles={["super_admin", "licensee_admin"]}>
              <Manufacturers />
            </ProtectedRoute>
          }
        />

        <Route
          path={APP_PATHS.auditHistory}
          element={
            <ProtectedRoute allowedRoles={["super_admin", "licensee_admin", "manufacturer"]}>
              <AuditLogs />
            </ProtectedRoute>
          }
        />
        <Route
          path="/audit-logs"
          element={
            <ProtectedRoute allowedRoles={["super_admin", "licensee_admin", "manufacturer"]}>
              <RedirectWithQuery to={APP_PATHS.auditHistory} />
            </ProtectedRoute>
          }
        />

        <Route
          path={APP_PATHS.incidentResponse}
          element={
            <ProtectedRoute allowedRoles={["super_admin"]}>
              <IR />
            </ProtectedRoute>
          }
        />
        <Route
          path="/ir"
          element={
            <ProtectedRoute allowedRoles={["super_admin"]}>
              <RedirectWithQuery to={APP_PATHS.incidentResponse} />
            </ProtectedRoute>
          }
        />
        <Route
          path="/incidents"
          element={
            <ProtectedRoute allowedRoles={["super_admin"]}>
              <RedirectWithQuery to={APP_PATHS.incidentResponse} />
            </ProtectedRoute>
          }
        />

        <Route
          path="/support"
          element={
            <ProtectedRoute allowedRoles={["super_admin"]}>
              <SupportCenter />
            </ProtectedRoute>
          }
        />

        <Route
          path={APP_PATHS.releaseReadiness}
          element={
            <ProtectedRoute allowedRoles={["super_admin"]}>
              <ReleaseReadiness />
            </ProtectedRoute>
          }
        />

        <Route
          path="/governance"
          element={
            <ProtectedRoute allowedRoles={["super_admin"]}>
              <Governance />
            </ProtectedRoute>
          }
        />

        <Route
          path={`${APP_PATHS.incidentDetailPrefix}/:id`}
          element={
            <ProtectedRoute allowedRoles={["super_admin"]}>
              <IRIncidentDetail />
            </ProtectedRoute>
          }
        />
        <Route
          path="/ir/incidents/:id"
          element={
            <ProtectedRoute allowedRoles={["super_admin"]}>
              <IRIncidentDetail />
            </ProtectedRoute>
          }
        />

        <Route
          path={APP_PATHS.settings}
          element={
            <ProtectedRoute>
              <SettingsPage />
            </ProtectedRoute>
          }
        />

        <Route
          path="/account"
          element={
            <ProtectedRoute>
              <AccountSettings />
            </ProtectedRoute>
          }
        />

        {/* Catch-all */}
        <Route path="*" element={<NotFound />} />
      </Routes>
    </Suspense>
  );
  const path = visibleLocation.pathname;
  const manufacturerWorkspace = user?.role === "manufacturer" &&
    getAppRouteMeta(path)?.roles?.includes("manufacturer");
  return manufacturerWorkspace
    ? <Suspense fallback={<LoadingScreen />}>
        <ManufacturerPrinterRuntimeProvider user={user}>{routes}</ManufacturerPrinterRuntimeProvider>
      </Suspense>
    : routes;
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <MutationEventBridge />
      <BrowserRouter>
        <AuthProvider>
          <TooltipProvider>
            <Toaster />
            <Sonner />
            <StepUpRecoveryDialog />
            <SeoController />
            <RouteScrollReset />
            <CanonicalPathRedirects />
            <AppRoutes />
            <RouteMetricsTracker />
            <HelpAssistantWidget />
            <CookieConsentBanner />
          </TooltipProvider>
        </AuthProvider>
      </BrowserRouter>
    </QueryClientProvider>
  );
}
