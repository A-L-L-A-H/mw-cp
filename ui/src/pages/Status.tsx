/**
 * Status view (#/status) - Aggregated health + activation state.
 * GET /api/auth/status (public) + GET /api/status (web_session).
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
  MetricTile,
  Spinner,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@moonwitness/ui";
import { api, type StatusResponse, type AuthStatusResponse } from "../lib/api";
import { navigateTo } from "../components/Nav";

interface FlagItem {
  label: string;
  value: boolean;
  description: string;
}

export function Status({ authStatus }: { authStatus: AuthStatusResponse | null }) {
  const [status, setStatus] = useState<StatusResponse | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let mounted = true;
    async function load() {
      setIsLoading(true);
      setError(null);
      try {
        // If setup is required, we can't call /api/status (requires web_session)
        if (authStatus?.setupRequired) {
          setStatus(null);
          setError("SETUP_REQUIRED");
        } else {
          const data = await api.status();
          if (mounted) setStatus(data);
        }
      } catch (e) {
        if (mounted) {
          if (e instanceof api.ApiError && e.code === "UNAUTHORIZED") {
            setError("UNAUTHORIZED");
          } else {
            setError(e instanceof Error ? e.message : "Failed to load status");
          }
        }
      } finally {
        if (mounted) setIsLoading(false);
      }
    }
    load();
    return () => { mounted = false; };
  }, [authStatus]);

  if (isLoading) {
    return (
      <main className="page-shell" role="main">
        <Card variant="elevated" padding="lg" className="status-loading-card">
          <Spinner size="lg" aria-label="Loading status" />
          <p className="loading-text">Loading system status…</p>
        </Card>
      </main>
    );
  }

  if (error === "SETUP_REQUIRED" || !status) {
    return (
      <main className="page-shell" role="main">
        <Card variant="elevated" padding="lg" className="setup-required-card">
          <CardHeader>
            <CardTitle>Setup Required</CardTitle>
            <CardDescription>
              No owner account exists yet. Complete first-run setup to continue.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Alert variant="info" title="First-run setup">
              The control plane needs an owner account. Run
              <code>mw-cp setup token --regenerate</code> to generate a setup token,
              then complete setup via the Setup page.
            </Alert>
          </CardContent>
          <CardFooter>
            <Button variant="secondary" onClick={() => navigateTo("setup")}>
              Go to Setup
            </Button>
          </CardFooter>
        </Card>
      </main>
    );
  }

  if (error) {
    return (
      <main className="page-shell" role="main">
        <Alert variant="destructive" title="Failed to load status">
          {error}
          <Button variant="outline" size="sm" onClick={() => window.location.reload()}>
            Retry
          </Button>
        </Alert>
      </main>
    );
  }

  const flags: FlagItem[] = [
    {
      label: "v2.1 Activation",
      value: status.activation.v21Enabled,
      description: "Master switch for all v2.1 features",
    },
    {
      label: "Dynamic Caddy",
      value: status.activation.dynamicCaddyEnabled,
      description: "DB-backed Caddy ask handler with reconciliation",
    },
    {
      label: "Embedded MWUI",
      value: status.activation.mwuiEmbeddedEnabled,
      description: "React SPA served from Go binary at /",
    },
  ];

  const appHealthItems = [
    { label: "Version", value: status.app.version },
    { label: "Uptime", value: formatUptime(status.app.uptimeSeconds) },
    { label: "Database", value: status.app.database },
    { label: "Docker", value: status.app.docker },
  ];

  const setupItems = [
    { label: "Completed", value: status.setup.completed ? "Yes" : "No" },
    { label: "Owner Email", value: status.setup.ownerEmail || "—" },
  ];

  return (
    <main className="page-shell" role="main">
      <Card variant="elevated" padding="lg" className="status-card">
        <CardHeader className="status-header">
          <div>
            <p className="eyebrow">MoonWitness Control Plane</p>
            <CardTitle>System Status</CardTitle>
            <CardDescription>
              Aggregated health, activation flags, and setup state.
            </CardDescription>
          </div>
        </CardHeader>

        <CardContent className="status-content">
          {/* Metric tiles */}
          <section aria-label="System metrics" className="metric-grid">
            <MetricTile
              label="Version"
              value={status.app.version}
              detail={`Uptime: ${formatUptime(status.app.uptimeSeconds)}`}
              accent="cyan"
              size="compact"
              surface="ink"
              fx={false}
            />
            <MetricTile
              label="Database"
              value={status.app.database}
              detail="Connection status"
              accent={status.app.database === "connected" ? "green" : "magenta"}
              size="compact"
              surface="ink"
              fx={false}
            />
            <MetricTile
              label="Docker"
              value={status.app.docker}
              detail="Daemon reachability"
              accent={status.app.docker === "reachable" ? "green" : "magenta"}
              size="compact"
              surface="ink"
              fx={false}
            />
            <MetricTile
              label="Setup"
              value={status.setup.completed ? "Complete" : "Pending"}
              detail={status.setup.ownerEmail || "No owner configured"}
              accent={status.setup.completed ? "green" : "yellow"}
              size="compact"
              surface="ink"
              fx={false}
            />
          </section>

          {/* Activation flags */}
          <section aria-label="Activation flags" className="flags-section">
            <h3 className="section-title">Activation Flags</h3>
            <div className="flags-grid">
              {flags.map((flag) => (
                <div key={flag.label} className="flag-card">
                  <div className="flag-header">
                    <span className="flag-label">{flag.label}</span>
                    <Badge
                      variant={flag.value ? "success" : "default"}
                      size="sm"
                    >
                      {flag.value ? "Enabled" : "Disabled"}
                    </Badge>
                  </div>
                  <p className="flag-desc">{flag.description}</p>
                </div>
              ))}
            </div>
          </section>

          {/* System details table */}
          <section aria-label="System details" className="details-section">
            <h3 className="section-title">System Details</h3>
            <Table density="compact" scrollLabel="System details table" fx={false}>
              <TableHead>
                <TableRow>
                  <TableHeader>Property</TableHeader>
                  <TableHeader>Value</TableHeader>
                </TableRow>
              </TableHead>
              <TableBody>
                {appHealthItems.map((item) => (
                  <TableRow key={item.label}>
                    <TableCell>{item.label}</TableCell>
                    <TableCell>
                      {item.value === "connected" || item.value === "reachable" ? (
                        <Badge variant="success" size="sm">{item.value}</Badge>
                      ) : item.value === "disconnected" || item.value === "unreachable" ? (
                        <Badge variant="destructive" size="sm">{item.value}</Badge>
                      ) : (
                        item.value
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </section>

          {/* Setup info */}
          <section aria-label="Setup information" className="details-section">
            <h3 className="section-title">Setup Information</h3>
            <Table density="compact" scrollLabel="Setup information table" fx={false}>
              <TableHead>
                <TableRow>
                  <TableHeader>Property</TableHeader>
                  <TableHeader>Value</TableHeader>
                </TableRow>
              </TableHead>
              <TableBody>
                {setupItems.map((item) => (
                  <TableRow key={item.label}>
                    <TableCell>{item.label}</TableCell>
                    <TableCell>
                      {item.value === "Yes" ? (
                        <Badge variant="success" size="sm">Yes</Badge>
                      ) : item.value === "No" ? (
                        <Badge variant="default" size="sm">No</Badge>
                      ) : (
                        item.value
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </section>
        </CardContent>

        <CardFooter className="status-footer">
          <span>Data from /api/status (web_session) + /api/auth/status (public)</span>
        </CardFooter>
      </Card>
    </main>
  );
}

function formatUptime(seconds: number): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;
  const parts: string[] = [];
  if (days) parts.push(`${days}d`);
  if (hours) parts.push(`${hours}h`);
  if (mins) parts.push(`${mins}m`);
  if (secs || parts.length === 0) parts.push(`${secs}s`);
  return parts.join(" ");
}