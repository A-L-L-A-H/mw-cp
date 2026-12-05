/**
 * Deploy view (#/deploy) - List apps + create/update deployments.
 * GET /api/apps (list), POST /api/apps (deploy), rollback button per app.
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
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
  Field,
  Input,
  Spinner,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@moonwitness/ui";
import { api, type App, type DeployRequest, type ApiErrorCode } from "../lib/api";
import { navigateTo } from "../components/Nav";

type DeployFormData = {
  name: string;
  slug: string;
  image: string;
  port: string;
  env: string;
  minInstances: string;
};

const initialForm: DeployFormData = {
  name: "",
  slug: "",
  image: "",
  port: "8080",
  env: "{}",
  minInstances: "0",
};

export function Deploy() {
  const [apps, setApps] = useState<App[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Deploy modal state
  const [form, setForm] = useState<DeployFormData>(initialForm);
  const [formErrors, setFormErrors] = useState<Partial<Record<keyof DeployFormData, string>>>({});
  const [deployError, setDeployError] = useState<string | null>(null);
  const [isDeploying, setIsDeploying] = useState(false);


  // Rollback confirm state
  const [rollbackApp, setRollbackApp] = useState<App | null>(null);
  const [showRollbackConfirm, setShowRollbackConfirm] = useState(false);
  const [isRollingBack, setIsRollingBack] = useState(false);
  const [rollbackError, setRollbackError] = useState<string | null>(null);

  useEffect(() => {
    loadApps();
  }, []);

  async function loadApps() {
    setIsLoading(true);
    setError(null);
    try {
      const data = await api.apps();
      setApps(data.apps);
    } catch (e) {
      if (e instanceof api.ApiError && e.code === "UNAUTHORIZED") {
        setError("UNAUTHORIZED");
      } else {
        setError(e instanceof Error ? e.message : "Failed to load apps");
      }
    } finally {
      setIsLoading(false);
    }
  }

  const validateField = (name: keyof DeployFormData, value: string): string | null => {
    switch (name) {
      case "name":
        if (!value.trim()) return "Name is required";
        if (!/^[a-z0-9-]{1,63}$/i.test(value)) return "1-63 chars, alphanumeric and hyphens only";
        return null;
      case "slug":
        if (!value.trim()) return "Slug is required";
        if (!/^[a-z0-9-]{1,63}$/i.test(value)) return "1-63 chars, alphanumeric and hyphens only";
        return null;
      case "image":
        if (!value.trim()) return "Image reference is required";
        return null;
      case "port":
        const port = parseInt(value, 10);
        if (isNaN(port) || port < 1 || port > 65535) return "Port must be 1-65535";
        return null;
      case "minInstances":
        const min = parseInt(value, 10);
        if (isNaN(min) || min < 0 || min > 10) return "Min instances must be 0-10";
        return null;
      case "env":
        try {
          JSON.parse(value || "{}");
          return null;
        } catch {
          return "Invalid JSON";
        }
      default:
        return null;
    }
  };

  const handleFormChange = (name: keyof DeployFormData, value: string) => {
    setForm((prev) => ({ ...prev, [name]: value }));
    const error = validateField(name, value);
    setFormErrors((prev) => ({ ...prev, [name]: error || undefined }));
  };

  const handleDeploySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setDeployError(null);

    const newErrors: Partial<Record<keyof DeployFormData, string>> = {};
    let hasErrors = false;
    (Object.keys(form) as Array<keyof DeployFormData>).forEach((key) => {
      const error = validateField(key, form[key]);
      if (error) {
        newErrors[key] = error;
        hasErrors = true;
      }
    });
    if (hasErrors) {
      setFormErrors(newErrors);
      return;
    }

    setIsDeploying(true);
    try {
      let env: Record<string, string> = {};
      try {
        env = JSON.parse(form.env || "{}");
      } catch {
        env = {};
      }

      const body: DeployRequest = {
        name: form.name.trim(),
        slug: form.slug.trim(),
        image: form.image.trim(),
        port: parseInt(form.port, 10),
        env,
        minInstances: parseInt(form.minInstances, 10),
      };

      await api.deploy(body);
      
      setForm(initialForm);
      setFormErrors({});
      await loadApps();
    } catch (e) {
      if (e instanceof api.ApiError) {
        const messages: Record<ApiErrorCode, string> = {
          VALIDATION_FAILED: "Validation failed - check your input",
          NAME_CONFLICT: "An app with this slug already exists",
          IMAGE_PULL_FAILED: "Failed to pull the container image",
          QUOTA_EXCEEDED: "Deployment quota exceeded",
          UNKNOWN_ERROR: "Deployment failed - please try again",
          INVALID_CREDENTIALS: "Invalid credentials",
          SETUP_REQUIRED: "Setup is required first",
          RID_BINDING_FAILED: "RID binding failed",
          UNAUTHORIZED: "Session expired - please log in again",
          CSRF_INVALID: "CSRF validation failed",
          SETUP_CLOSED: "Setup is closed",
          INVALID_TOKEN: "Invalid token",
          TOKEN_EXPIRED: "Token expired",
          EMAIL_EXISTS: "Email exists",
          NOT_FOUND: "Not found",
          INVALID_STATE: "Invalid state",
          NO_PREVIOUS_DEPLOYMENT: "No previous deployment",
        };
        setDeployError(messages[e.code] || e.message);
      } else {
        setDeployError("An unexpected error occurred");
      }
    } finally {
      setIsDeploying(false);
    }
  };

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

  const getStatusBadge = (status: App["status"]) => {
    switch (status) {
      case "running":
        return <Badge variant="success" size="sm">Running</Badge>;
      case "stopped":
        return <Badge variant="default" size="sm">Stopped</Badge>;
      case "failed":
        return <Badge variant="destructive" size="sm">Failed</Badge>;
      case "deploying":
        return <Badge variant="warning" size="sm">Deploying</Badge>;
    }
  };

  if (isLoading) {
    return (
      <main className="page-shell" role="main">
        <Card variant="elevated" padding="lg" className="loading-card">
          <Spinner size="lg" aria-label="Loading apps" />
          <p className="loading-text">Loading deployed apps…</p>
        </Card>
      </main>
    );
  }

  if (error === "UNAUTHORIZED") {
    return (
      <main className="page-shell" role="main">
        <Alert variant="warning" title="Authentication required">
          Please log in to view and manage deployments.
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
        <Alert variant="destructive" title="Failed to load apps">
          {error}
          <Button variant="outline" size="sm" onClick={loadApps} style={{ marginLeft: "0.75rem" }}>
            Retry
          </Button>
        </Alert>
      </main>
    );
  }

  return (
    <main className="page-shell" role="main">
      <Card variant="elevated" padding="lg" className="deploy-card">
        <CardHeader className="deploy-header">
          <div>
            <p className="eyebrow">MoonWitness Control Plane</p>
            <CardTitle>Deployments</CardTitle>
            <CardDescription>
              Manage container app deployments. Create new apps or roll back to previous versions.
            </CardDescription>
          </div>
          <Dialog>
            <DialogTrigger asChild>
              <Button variant="secondary" size="sm">
                New Deployment
              </Button>
            </DialogTrigger>
            <DialogContent aria-describedby="deploy-dialog-desc">
              <DialogHeader>
                <DialogTitle>New Deployment</DialogTitle>
                <DialogDescription id="deploy-dialog-desc">
                  Configure and deploy a new container application.
                </DialogDescription>
              </DialogHeader>
              <form onSubmit={handleDeploySubmit} className="deploy-form" noValidate>
                <Field htmlFor="deploy-name" label="App Name">
                  <Input
                    id="deploy-name"
                    type="text"
                    value={form.name}
                    onChange={(e) => handleFormChange("name", e.target.value)}
                    onBlur={() => handleFormChange("name", form.name)}
                    placeholder="my-app"
                    aria-invalid={!!formErrors.name}
                    aria-describedby={formErrors.name ? "name-error" : undefined}
                    disabled={isDeploying}
                  />
                  {formErrors.name && <span id="name-error" className="field-error" role="alert">{formErrors.name}</span>}
                </Field>
                <Field htmlFor="deploy-slug" label="Slug (DNS label, unique)">
                  <Input
                    id="deploy-slug"
                    type="text"
                    value={form.slug}
                    onChange={(e) => handleFormChange("slug", e.target.value)}
                    onBlur={() => handleFormChange("slug", form.slug)}
                    placeholder="my-app"
                    aria-invalid={!!formErrors.slug}
                    aria-describedby={formErrors.slug ? "slug-error" : undefined}
                    disabled={isDeploying}
                  />
                  {formErrors.slug && <span id="slug-error" className="field-error" role="alert">{formErrors.slug}</span>}
                </Field>
                <Field htmlFor="deploy-image" label="Container Image">
                  <Input
                    id="deploy-image"
                    type="text"
                    value={form.image}
                    onChange={(e) => handleFormChange("image", e.target.value)}
                    onBlur={() => handleFormChange("image", form.image)}
                    placeholder="ghcr.io/user/repo:tag"
                    aria-invalid={!!formErrors.image}
                    aria-describedby={formErrors.image ? "image-error" : undefined}
                    disabled={isDeploying}
                  />
                  {formErrors.image && <span id="image-error" className="field-error" role="alert">{formErrors.image}</span>}
                </Field>
                <Field htmlFor="deploy-port" label="Port">
                  <Input
                    id="deploy-port"
                    type="number"
                    value={form.port}
                    onChange={(e) => handleFormChange("port", e.target.value)}
                    onBlur={() => handleFormChange("port", form.port)}
                    placeholder="8080"
                    min="1"
                    max="65535"
                    aria-invalid={!!formErrors.port}
                    aria-describedby={formErrors.port ? "port-error" : undefined}
                    disabled={isDeploying}
                  />
                  {formErrors.port && <span id="port-error" className="field-error" role="alert">{formErrors.port}</span>}
                </Field>
                <Field htmlFor="deploy-min-instances" label="Min Instances">
                  <Input
                    id="deploy-min-instances"
                    type="number"
                    value={form.minInstances}
                    onChange={(e) => handleFormChange("minInstances", e.target.value)}
                    onBlur={() => handleFormChange("minInstances", form.minInstances)}
                    placeholder="0"
                    min="0"
                    max="10"
                    aria-invalid={!!formErrors.minInstances}
                    aria-describedby={formErrors.minInstances ? "min-error" : undefined}
                    disabled={isDeploying}
                  />
                  {formErrors.minInstances && <span id="min-error" className="field-error" role="alert">{formErrors.minInstances}</span>}
                </Field>
                <Field htmlFor="deploy-env" label="Environment Variables (JSON)">
                  <Input
                    id="deploy-env"
                    type="text"
                    value={form.env}
                    onChange={(e) => handleFormChange("env", e.target.value)}
                    onBlur={() => handleFormChange("env", form.env)}
                    placeholder='{"KEY": "value"}'
                    aria-invalid={!!formErrors.env}
                    aria-describedby={formErrors.env ? "env-error" : undefined}
                    disabled={isDeploying}
                  />
                  {formErrors.env && <span id="env-error" className="field-error" role="alert">{formErrors.env}</span>}
                  <span className="field-hint">JSON object with string values.</span>
                </Field>
                {deployError && (
                  <Alert variant="destructive" className="deploy-form-error" title="Deployment failed">
                    {deployError}
                  </Alert>
                )}
                <DialogFooter>
                  <DialogClose asChild>
                    <Button variant="outline" size="sm" disabled={isDeploying}>
                      Cancel
                    </Button>
                  </DialogClose>
                  <Button type="submit" variant="secondary" size="sm" disabled={isDeploying}>
                    {isDeploying ? <Spinner size="sm" /> : "Deploy"}
                  </Button>
                </DialogFooter>
              </form>
            </DialogContent>
          </Dialog>
        </CardHeader>

        <CardContent>
          {apps.length === 0 ? (
            <div className="empty-state">
              <p>No deployments yet. Use “New Deployment” above to create one.</p>
            </div>
          ) : (
            <Table density="compact" scrollLabel="Deployments table" fx={false}>
              <TableHead>
                <TableRow>
                  <TableHeader>Name</TableHeader>
                  <TableHeader>Slug</TableHeader>
                  <TableHeader>Status</TableHeader>
                  <TableHeader>Image</TableHeader>
                  <TableHeader>Port</TableHeader>
                  <TableHeader>Min Instances</TableHeader>
                  <TableHeader>Custom Domains</TableHeader>
                  <TableHeader>Actions</TableHeader>
                </TableRow>
              </TableHead>
              <TableBody>
                {apps.map((app) => (
                  <TableRow key={app.id}>
                    <TableCell>{app.name}</TableCell>
                    <TableCell>
                      <code className="slug-code">{app.slug}</code>
                    </TableCell>
                    <TableCell>{getStatusBadge(app.status)}</TableCell>
                    <TableCell>
                      <code className="image-code">{app.image}</code>
                    </TableCell>
                    <TableCell>{app.port}</TableCell>
                    <TableCell>{app.minInstances}</TableCell>
                    <TableCell>
                      {app.customDomains.length > 0 ? (
                        <span className="domains-list">{app.customDomains.join(", ")}</span>
                      ) : (
                        <span className="no-domains">—</span>
                      )}
                    </TableCell>
                    <TableCell>
                      <div className="action-buttons">
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => handleRollbackClick(app)}
                          disabled={isRollingBack || app.status === "deploying"}
                          title="Rollback to previous deployment"
                        >
                          Rollback
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>

        <CardFooter className="deploy-footer">
          <span>Data from /api/apps (web_session) · Deploy via POST /api/apps · Rollback via POST /api/rollback</span>
        </CardFooter>
      </Card>

      {/* Rollback Confirm Dialog */}
      <ConfirmDialog
        open={showRollbackConfirm}
        onOpenChange={setShowRollbackConfirm}
        title="Rollback Deployment"
        description={
          <>
            Are you sure you want to roll back <strong>{rollbackApp?.name}</strong> to its previous
            deployment? This will replace the current running version.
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