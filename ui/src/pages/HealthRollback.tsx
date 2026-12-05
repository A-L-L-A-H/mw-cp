/**
 * Health + Rollback views (#/health, #/rollback).
 * GET /api/health (public) - system checks only, no per-app array.
 * Rollback: one "Rollback to previous" action per app from GET /api/apps.
 */

import { useEffect, useState } from "react";
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
  ConfirmDialog,
  Spinner,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@moonwitness/ui";
import { api, type HealthResponse, type App, type ApiErrorCode } from "../lib/api";
import { navigateTo, type View } from "../components/Nav";

const checkLabels: Record<keyof HealthResponse["checks"], string> = {
  database: "Database",
  docker: "Docker",
  caddyReconcile: "Caddy Reconciliation",
};

const checkVariants: Record<"ok" | "fail" | "stale", "success" | "destructive" | "warning"> = {
  ok: "success",
  fail: "destructive",
  stale: "warning",
};

export function HealthRollback({ view }: { view: View }) {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [apps, setApps] = useState<App[]>([]);
  const [isLoadingHealth, setIsLoadingHealth] = useState(true);
  const [isLoadingApps, setIsLoadingApps] = useState(true);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [appsError, setAppsError] = useState<string | null>(null);

  // Rollback state
  const [rollbackApp, setRollbackApp] = useState<App | null>(null);
  const [showRollbackConfirm, setShowRollbackConfirm] = useState(false);
  const [isRollingBack, setIsRollingBack] = useState(false);
  const [rollbackError, setRollbackError] = useState<string | null>(null);

  useEffect(() => {
    loadHealth();
  }, []);

  useEffect(() => {
    // Load apps for rollback view (need to show per-app rollback)
    if (view === "rollback") {
      loadApps();
    }
  }, [view]);

  async function loadHealth() {
    setIsLoadingHealth(true);
    setHealthError(null);
    try {
      const data = await api.health();
      setHealth(data);
    } catch (e) {
      setHealthError(e instanceof Error ? e.message : "Failed to load health");
    } finally {
      setIsLoadingHealth(false);
    }
  }

  async function loadApps() {
    setIsLoadingApps(true);
    setAppsError(null);
    try {
      const data = await api.apps();
      setApps(data.apps);
    } catch (e) {
      if (e instanceof api.ApiError && e.code === "UNAUTHORIZED") {
        setAppsError("UNAUTHORIZED");
      } else {
        setAppsError(e instanceof Error ? e.message : "Failed to load apps");
      }
    } finally {
      setIsLoadingApps(false);
    }
  }

  const handleRollbackClick = (app: App) => {
    setRollbackApp(app);
    setShowRollbackConfirm(true);
    setRollbackError(null);
  };

  const handleRollbackConfirm = async () => {
    if (!rollbackApp) return;
    setIsRollingBack(true);
    setRollbackError(null);
    try {
      await api.rollback({ appId: rollbackApp.id }); // omit deploymentId = previous
      setShowRollbackConfirm(false);
      setRollbackApp(null);
      await loadApps();
    } catch (e) {
      if (e instanceof api.ApiError) {
        const messages: Record<ApiErrorCode, string> = {
          NOT_FOUND: "App not found",
          INVALID_STATE: "App is not in a state that can be rolled back",
          NO_PREVIOUS_DEPLOYMENT: "No previous deployment to roll back to",
          UNKNOWN_ERROR: "Rollback failed",
          UNAUTHORIZED: "Session expired",
          CSRF_INVALID: "CSRF validation failed",
          VALIDATION_FAILED: "Validation failed",
          NAME_CONFLICT: "Name conflict",
          IMAGE_PULL_FAILED: "Image pull failed",
          QUOTA_EXCEEDED: "Quota exceeded",
          SETUP_CLOSED: "Setup closed",
          INVALID_TOKEN: "Invalid token",
          TOKEN_EXPIRED: "Token expired",
          EMAIL_EXISTS: "Email exists",
          SETUP_REQUIRED: "Setup required",
          RID_BINDING_FAILED: "RID binding failed",
          INVALID_CREDENTIALS: "Invalid credentials",
        };
        setRollbackError(messages[e.code] || e.message);
      } else {
        setRollbackError("An unexpected error occurred");
      }
    } finally {
      setIsRollingBack(false);
    }
  };

  const getStatusBadge = (status: HealthResponse["status"]) => {
    switch (status) {
      case "healthy":
        return <Badge variant="success" size="md">Healthy</Badge>;
      case "degraded":
        return <Badge variant="warning" size="md">Degraded</Badge>;
      case "unhealthy":
        return <Badge variant="destructive" size="md">Unhealthy</Badge>;
    }
  };

  const getCheckBadge = (value: "ok" | "fail" | "stale") => {
    return (
      <Badge variant={checkVariants[value]} size="sm">
        {value === "ok" ? "OK" : value === "fail" ? "FAIL" : "STALE"}
      </Badge>
    );
  };

  // Health view content
  const renderHealthView = () => {
    if (isLoadingHealth) {
      return (
        <Card variant="elevated" padding="lg" className="loading-card">
          <Spinner size="lg" aria-label="Loading health" />
          <p className="loading-text">Loading system health…</p>
        </Card>
      );
    }

    if (healthError) {
      return (
        <Alert variant="destructive" title="Failed to load health">
          {healthError}
          <Button variant="outline" size="sm" onClick={loadHealth} style={{ marginLeft: "0.75rem" }}>
            Retry
          </Button>
        </Alert>
      );
    }

    if (!health) return null;

    return (
      <>
        <Card variant="elevated" padding="lg" className="health-card">
          <CardHeader className="health-header">
            <div>
              <p className="eyebrow">MoonWitness Control Plane</p>
              <CardTitle>System Health</CardTitle>
              <CardDescription>
                Liveness and readiness checks for orchestrators. Always returns 200; check <code>status</code> for readiness.
              </CardDescription>
            </div>
            <div className="health-status-badge">{getStatusBadge(health.status)}</div>
          </CardHeader>

          <CardContent>
            <section aria-label="Health checks" className="health-checks">
              <h3 className="section-title">System Checks</h3>
              <div className="checks-grid">
                {(Object.keys(health.checks) as Array<keyof HealthResponse["checks"]>).map((key) => (
                  <div key={key} className="check-card">
                    <div className="check-header">
                      <span className="check-label">{checkLabels[key]}</span>
                      {getCheckBadge(health.checks[key])}
                    </div>
                  </div>
                ))}
              </div>
            </section>

            <section aria-label="Health metadata" className="health-meta">
              <h3 className="section-title">Metadata</h3>
              <Table density="compact" scrollLabel="Health metadata table" fx={false}>
                <TableHead>
                  <TableRow>
                    <TableHeader>Property</TableHeader>
                    <TableHeader>Value</TableHeader>
                  </TableRow>
                </TableHead>
                <TableBody>
                  <TableRow>
                    <TableCell>Status</TableCell>
                    <TableCell>{getStatusBadge(health.status)}</TableCell>
                  </TableRow>
                  <TableRow>
                    <TableCell>Timestamp</TableCell>
                    <TableCell>{new Date(health.timestamp).toLocaleString()}</TableCell>
                  </TableRow>
                </TableBody>
              </Table>
            </section>
          </CardContent>

          <CardFooter className="health-footer">
            <span>Data from /api/health (public) · Readiness signal in <code>status</code> field</span>
          </CardFooter>
        </Card>

        {/* Link to apps for rollback */}
        <Card variant="elevated" padding="md" className="health-link-card">
          <CardContent>
            <p className="link-card-text">
              Need to roll back an app? View deployed apps in the{" "}
              <Button variant="secondary" size="sm" onClick={() => navigateTo("deploy")}>
                Deploy
              </Button>{" "}
              view, or use the{" "}
              <Button variant="secondary" size="sm" onClick={() => navigateTo("rollback")}>
                Rollback
              </Button>{" "}
              view for per-app rollback actions.
            </p>
          </CardContent>
        </Card>
      </>
    );
  };

  // Rollback view content
  const renderRollbackView = () => {
    if (isLoadingApps) {
      return (
        <Card variant="elevated" padding="lg" className="loading-card">
          <Spinner size="lg" aria-label="Loading apps for rollback" />
          <p className="loading-text">Loading deployed apps…</p>
        </Card>
      );
    }

    if (appsError === "UNAUTHORIZED") {
      return (
        <Alert variant="warning" title="Authentication required">
          Please log in to perform rollbacks.
          <Button variant="secondary" size="sm" onClick={() => navigateTo("setup")} style={{ marginLeft: "0.75rem" }}>
            Go to Setup
          </Button>
        </Alert>
      );
    }

    if (appsError) {
      return (
        <Alert variant="destructive" title="Failed to load apps">
          {appsError}
          <Button variant="outline" size="sm" onClick={loadApps} style={{ marginLeft: "0.75rem" }}>
            Retry
          </Button>
        </Alert>
      );
    }

    return (
      <Card variant="elevated" padding="lg" className="rollback-card">
        <CardHeader className="rollback-header">
          <div>
            <p className="eyebrow">MoonWitness Control Plane</p>
            <CardTitle>Rollback Deployments</CardTitle>
            <CardDescription>
              Roll back an app to its previous deployment. Each app shows one <strong>Rollback to previous</strong> action.
            </CardDescription>
          </div>
        </CardHeader>

        <CardContent>
          {apps.length === 0 ? (
            <div className="empty-state">
              <p>No deployments available to roll back.</p>
              <Button variant="secondary" size="sm" onClick={() => navigateTo("deploy")}>
                Create a Deployment
              </Button>
            </div>
          ) : (
            <Table density="compact" scrollLabel="Rollback actions table" fx={false}>
              <TableHead>
                <TableRow>
                  <TableHeader>App</TableHeader>
                  <TableHeader>Slug</TableHeader>
                  <TableHeader>Current Status</TableHeader>
                  <TableHeader>Image</TableHeader>
                  <TableHeader>Action</TableHeader>
                </TableRow>
              </TableHead>
              <TableBody>
                {apps.map((app) => (
                  <TableRow key={app.id}>
                    <TableCell>{app.name}</TableCell>
                    <TableCell>
                      <code className="slug-code">{app.slug}</code>
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={
                          app.status === "running" ? "success" :
                          app.status === "stopped" ? "default" :
                          app.status === "failed" ? "destructive" : "warning"
                        }
                        size="sm"
                      >
                        {app.status}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <code className="image-code">{app.image}</code>
                    </TableCell>
                    <TableCell>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => handleRollbackClick(app)}
                        disabled={isRollingBack || app.status === "deploying"}
                        className="rollback-btn"
                      >
                        Rollback to Previous
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>

        <CardFooter className="rollback-footer">
          <span>Rollback via POST /api/rollback (web_session, CSRF) · Omits deploymentId = previous deployment</span>
        </CardFooter>
      </Card>
    );
  };

  return (
    <main className="page-shell" role="main">
      {view === "health" ? renderHealthView() : renderRollbackView()}

      {/* Rollback Confirm Dialog */}
      <ConfirmDialog
        open={showRollbackConfirm}
        onOpenChange={setShowRollbackConfirm}
        title="Rollback to Previous Deployment"
        description={
          <>
            Are you sure you want to roll back <strong>{rollbackApp?.name}</strong> to its previous
            deployment? This will replace the currently running version.
            {rollbackError && <Alert variant="destructive" className="rollback-error" style={{ marginTop: "0.75rem" }}>{rollbackError}</Alert>}
          </>
        }
        confirmLabel="Rollback"
        cancelLabel="Cancel"
        onConfirm={handleRollbackConfirm}
      />
    </main>
  );
}