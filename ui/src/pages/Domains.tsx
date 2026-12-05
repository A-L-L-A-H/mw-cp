/**
 * Domains view (#/domains) - List custom domains with status badges.
 * GET /api/domains.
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
  Spinner,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@moonwitness/ui";
import { api, type Domain } from "../lib/api";
import { navigateTo } from "../components/Nav";

const statusVariants: Record<Domain["status"], "success" | "warning" | "destructive" | "default"> = {
  pending: "default",
  verifying: "warning",
  verified: "success",
  failed: "destructive",
  expired: "default",
};

const methodLabels: Record<Domain["verificationMethod"], string> = {
  dns: "DNS (TXT/CNAME)",
  http: "HTTP Challenge",
  email: "Email Verification",
};

export function Domains() {
  const [domains, setDomains] = useState<Domain[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    loadDomains();
  }, []);

  async function loadDomains() {
    setIsLoading(true);
    setError(null);
    try {
      const data = await api.domains();
      setDomains(data.domains);
    } catch (e) {
      if (e instanceof api.ApiError && e.code === "UNAUTHORIZED") {
        setError("UNAUTHORIZED");
      } else {
        setError(e instanceof Error ? e.message : "Failed to load domains");
      }
    } finally {
      setIsLoading(false);
    }
  }

  const formatDate = (dateStr: string | null): string => {
    if (!dateStr) return "—";
    try {
      return new Date(dateStr).toLocaleString(undefined, {
        year: "numeric",
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return dateStr;
    }
  };

  if (isLoading) {
    return (
      <main className="page-shell" role="main">
        <Card variant="elevated" padding="lg" className="loading-card">
          <Spinner size="lg" aria-label="Loading domains" />
          <p className="loading-text">Loading custom domains…</p>
        </Card>
      </main>
    );
  }

  if (error === "UNAUTHORIZED") {
    return (
      <main className="page-shell" role="main">
        <Alert variant="warning" title="Authentication required">
          Please log in to view custom domains.
          <Button variant="secondary" size="sm" onClick={() => navigateTo("setup")} style={{ marginLeft: "0.75rem" }}>
            Go to Setup
          </Button>
        </Alert>
      </main>
    );
  }

  if (error) {
    return (
      <main className="page-shell" role="main">
        <Alert variant="destructive" title="Failed to load domains">
          {error}
          <Button variant="outline" size="sm" onClick={loadDomains} style={{ marginLeft: "0.75rem" }}>
            Retry
          </Button>
        </Alert>
      </main>
    );
  }

  return (
    <main className="page-shell" role="main">
      <Card variant="elevated" padding="lg" className="domains-card">
        <CardHeader className="domains-header">
          <div>
            <p className="eyebrow">MoonWitness Control Plane</p>
            <CardTitle>Custom Domains</CardTitle>
            <CardDescription>
              Manage custom domains for your deployed apps. Verified domains are allowed by Caddy.
            </CardDescription>
          </div>
        </CardHeader>

        <CardContent>
          {domains.length === 0 ? (
            <div className="empty-state">
              <p>No custom domains configured.</p>
              <p className="empty-hint">
                Add a custom domain when creating or editing an app in the Deploy view.
              </p>
            </div>
          ) : (
            <Table density="compact" scrollLabel="Custom domains table" fx={false}>
              <TableHead>
                <TableRow>
                  <TableHeader>Domain</TableHeader>
                  <TableHeader>App</TableHeader>
                  <TableHeader>Status</TableHeader>
                  <TableHeader>Verification</TableHeader>
                  <TableHeader>Verified At</TableHeader>
                  <TableHeader>Expires At</TableHeader>
                </TableRow>
              </TableHead>
              <TableBody>
                {domains.map((domain) => (
                  <TableRow key={domain.id}>
                    <TableCell>
                      <code className="domain-code">{domain.domain}</code>
                    </TableCell>
                    <TableCell>{domain.appId}</TableCell>
                    <TableCell>
                      <Badge
                        variant={statusVariants[domain.status]}
                        size="sm"
                      >
                        {domain.status}
                      </Badge>
                    </TableCell>
                    <TableCell>{methodLabels[domain.verificationMethod]}</TableCell>
                    <TableCell>{formatDate(domain.verifiedAt)}</TableCell>
                    <TableCell>{formatDate(domain.expiresAt)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>

        <CardFooter className="domains-footer">
          <span>Data from /api/domains (web_session) · Verified domains are allowed by Caddy ask handler</span>
        </CardFooter>
      </Card>
    </main>
  );
}