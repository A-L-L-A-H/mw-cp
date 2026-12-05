import {
  Card,
  Spinner,
  ThemeProvider,
} from "@moonwitness/ui";
import "@moonwitness/ui/styles/tokens.css";
import "@moonwitness/ui/components.css";
import "./styles.css";

import { Nav, AuthProvider, useAuth, type View, getCurrentView, navigateTo } from "./components/Nav";
import { Setup } from "./pages/Setup";
import { Status } from "./pages/Status";
import { Deploy } from "./pages/Deploy";
import { Domains } from "./pages/Domains";
import { HealthRollback } from "./pages/HealthRollback";

function PageWrapper({ children }: { children: React.ReactNode }) {
  return (
    <main className="page-shell" role="main">
      {children}
    </main>
  );
}

function LoadingPage() {
  return (
    <PageWrapper>
      <Card variant="elevated" padding="lg" className="loading-card">
        <Spinner size="lg" aria-label="Loading" />
        <p className="loading-text">Loading…</p>
      </Card>
    </PageWrapper>
  );
}

import { useEffect, useState } from "react";

function ViewContent() {
  const { authStatus, viewer, isLoading, refetch } = useAuth();
  const [view, setView] = useState<View>(getCurrentView());

  // Sync view with hash on mount and hashchange
  useEffect(() => {
    const onHashChange = () => {
      const newView = getCurrentView();
      setView(newView);
      // Re-check auth on hash change (e.g., after setup/login)
      refetch();
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, [refetch]);

  // Initial view from hash
  useEffect(() => {
    setView(getCurrentView());
  }, []);

  // First run: no owner yet — send the user straight to the setup form.
  useEffect(() => {
    if (!isLoading && authStatus?.setupRequired && getCurrentView() !== "setup") {
      navigateTo("setup");
    }
  }, [isLoading, authStatus?.setupRequired]);

  // Guard protected views
  const isAuthenticated = !!viewer && viewer.authClass === "web_session";
  const protectedViews: View[] = ["status", "deploy", "domains", "health", "rollback"];
  const isProtected = protectedViews.includes(view);

  if (isLoading) {
    return <LoadingPage />;
  }

  if (isProtected && !isAuthenticated && view !== "setup") {
    // Show auth guard in Nav, but still render the view content
    // The Nav component will show the auth guard banner
  }

  const renderView = () => {
    switch (view) {
      case "setup":
        return <Setup onSuccess={() => { void refetch(); navigateTo("status"); }} />;
      case "status":
        return <Status authStatus={authStatus} />;
      case "deploy":
        return <Deploy />;
      case "domains":
        return <Domains />;
      case "health":
        return <HealthRollback view="health" />;
      case "rollback":
        return <HealthRollback view="rollback" />;
      default:
        return <Status authStatus={authStatus} />;
    }
  };

  return (
    <>
      <Nav
        view={view}
        onViewChange={(next) => { window.location.hash = next; }}
        viewer={viewer}
        isLoadingAuth={isLoading}
      />
      {renderView()}
    </>
  );
}

function App() {
  return (
    <ThemeProvider defaultMode="dark" defaultSkin="moonwitness-riot" defaultDensity="comfortable">
      <AuthProvider>
        <ViewContent />
      </AuthProvider>
    </ThemeProvider>
  );
}

export default App;