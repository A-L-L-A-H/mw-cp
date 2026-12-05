/**
 * Layout shell + navbar with hash-based navigation and auth guard.
 * Uses @moonwitness/ui components only.
 */

import React, { useEffect, useState } from "react";
import {
  Alert,
  Button,
} from "@moonwitness/ui";
import { api, type AuthStatusResponse, type Viewer } from "../lib/api";

/** View identifiers for hash routing */
export type View =
  | "setup"
  | "status"
  | "deploy"
  | "domains"
  | "health"
  | "rollback";

/** Protected views (require web_session) */
const PROTECTED_VIEWS: View[] = ["status", "deploy", "domains", "health", "rollback"];

/** Parse current view from window.location.hash */
export function getCurrentView(): View {
  const hash = window.location.hash.slice(1); // remove #
  const view = hash.split("/")[0] as View;
  return (["setup", "status", "deploy", "domains", "health", "rollback"] as View[]).includes(view)
    ? view
    : "status";
}

/** Navigate to a view by updating hash */
export function navigateTo(view: View): void {
  window.location.hash = view;
}

/** Nav props */
export interface NavProps {
  view: View;
  onViewChange: (view: View) => void;
  viewer: Viewer | null;
  isLoadingAuth: boolean;
}

/** Navbar with links and auth state display */
export function Nav({
  view,
  onViewChange,
  viewer,
  isLoadingAuth,
}: NavProps) {
  const isAuthenticated = !!viewer && viewer.authClass === "web_session";

  const navItems: { view: View; label: string; protected: boolean }[] = [
    { view: "status", label: "Status", protected: true },
    { view: "deploy", label: "Deploy", protected: true },
    { view: "domains", label: "Domains", protected: true },
    { view: "health", label: "Health", protected: true },
    { view: "rollback", label: "Rollback", protected: true },
  ];

  return (
    <header className="nav-shell" role="banner">
      <nav className="nav-inner" aria-label="Main navigation">
        <div className="nav-brand">
          <span className="nav-logo" aria-hidden="true">MW</span>
          <span className="nav-title">MoonWitness Control Plane</span>
        </div>

        <ul className="nav-links" role="menubar">
          {navItems.map((item) => (
            <li key={item.view} role="none">
              <button
                role="menuitem"
                className={`nav-link ${view === item.view ? "active" : ""}`}
                onClick={() => onViewChange(item.view)}
                disabled={item.protected && !isAuthenticated && !isLoadingAuth}
                aria-current={view === item.view ? "page" : undefined}
                aria-disabled={item.protected && !isAuthenticated && !isLoadingAuth}
              >
                {item.label}
                {item.protected && !isAuthenticated && !isLoadingAuth && (
                  <span className="nav-lock" aria-hidden="true" title="Requires login">🔒</span>
                )}
              </button>
            </li>
          ))}
        </ul>

        <div className="nav-user" aria-live="polite">
          {isLoadingAuth ? (
            <span className="nav-loading" aria-busy="true">Loading…</span>
          ) : isAuthenticated ? (
            <>
              <span className="nav-email">{viewer?.subject}</span>
              <Button variant="outline" size="sm" onClick={handleLogout}>
                Logout
              </Button>
            </>
          ) : (
            <Button variant="secondary" size="sm" onClick={() => navigateTo("setup")}>
              Setup
            </Button>
          )}
        </div>
      </nav>

      {/* Public setup link */}
      {view === "setup" && (
        <span className="nav-setup-link">
          <Button variant="secondary" size="sm" onClick={() => navigateTo("setup")}>
            Setup
          </Button>
        </span>
      )}
      {/* Auth guard notice for protected views */}
      {PROTECTED_VIEWS.includes(view) && !isAuthenticated && !isLoadingAuth && (
        <Alert
          role="alert"
          variant="warning"
          className="auth-guard-banner"
          title="Authentication required"
        >
          This view requires an active session. Please complete setup or log in.
          <Button
            variant="secondary"
            size="sm"
            onClick={() => navigateTo("setup")}
            style={{ marginLeft: "0.75rem" }}
          >
            Go to Setup
          </Button>
        </Alert>
      )}
    </header>
  );
}

async function handleLogout() {
  try {
    await api.logout();
    window.location.reload();
  } catch (e) {
    console.error("Logout failed:", e);
    window.location.reload();
  }
}

/** AuthProvider - fetches auth status on mount and provides context */
interface AuthContextValue {
  authStatus: AuthStatusResponse | null;
  viewer: Viewer | null;
  isLoading: boolean;
  refetch: () => Promise<void>;
}

const AuthContext = React.createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [viewer, setViewer] = useState<Viewer | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  const refetch = async () => {
    setIsLoading(true);
    try {
      const status = await api.authStatus();
      setAuthStatus(status);

      // If setup not required, we might have a session - try to get /api/status
      // which will fail with 401 if no session, giving us the auth state
      if (!status.setupRequired) {
        try {
          await api.status();
          // /api/status is web_session-protected: success means an active session.
          // Viewer details are not returned by this endpoint, so use a placeholder.
          setViewer({
            subject: "session",
            tenantId: "",
            role: "member",
            authClass: "web_session",
          });
        } catch (e) {
          if (e instanceof api.ApiError && e.code === "UNAUTHORIZED") {
            // No valid session
            setViewer(null);
          } else {
            throw e;
          }
        }
      } else {
        setViewer(null);
      }
    } catch (e) {
      console.error("Auth status fetch failed:", e);
      setAuthStatus({ setupRequired: true, version: "unknown", buildDate: "" });
      setViewer(null);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    refetch();
  }, []);

  // Listen for hash changes that might indicate login/setup completion
  useEffect(() => {
    const onHashChange = () => {
      // Re-check auth when hash changes (e.g., after setup/login redirect)
      refetch();
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  return (
    <AuthContext.Provider value={{ authStatus, viewer, isLoading, refetch }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = React.useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}