/**
 * Setup view (#/setup) - First-run super-user onboarding.
 * POST /api/auth/setup with token in body + header (never query string).
 */

import { useState } from "react";
import {
  Alert,
  Button,
  Card,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
  Field,
  Input,
  Spinner,
} from "@moonwitness/ui";
import { api, type SetupRequest, type ApiErrorCode } from "../lib/api";

interface FormState {
  token: string;
  name: string;
  email: string;
  ridSubject: string;
  password: string;
}

const initialState: FormState = {
  token: "",
  name: "",
  email: "",
  ridSubject: "",
  password: "",
};

export function Setup({ onSuccess }: { onSuccess: () => void }) {
  const [form, setForm] = useState<FormState>(initialState);
  const [errors, setErrors] = useState<Partial<Record<keyof FormState, string>>>({});
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const validateField = (name: keyof FormState, value: string): string | null => {
    switch (name) {
      case "token":
        if (!value) return "Setup token is required";
        if (!/^[0-9a-f]{64}$/i.test(value)) return "Token must be 64 hex characters";
        return null;
      case "name":
        if (!value.trim()) return "Name is required";
        if (value.length > 100) return "Name must be 100 characters or fewer";
        return null;
      case "email":
        if (!value.trim()) return "Email is required";
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) return "Invalid email format";
        return null;
      case "password":
        if (value && value.length < 12) return "Password must be at least 12 characters";
        return null;
      default:
        return null;
    }
  };

  const handleChange = (name: keyof FormState, value: string) => {
    setForm((prev) => ({ ...prev, [name]: value }));
    const error = validateField(name, value);
    setErrors((prev) => ({ ...prev, [name]: error || undefined }));
  };

  const handleBlur = (name: keyof FormState) => {
    const error = validateField(name, form[name]);
    setErrors((prev) => ({ ...prev, [name]: error || undefined }));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitError(null);

    // Validate all fields
    const newErrors: Partial<Record<keyof FormState, string>> = {};
    let hasErrors = false;
    (Object.keys(form) as Array<keyof FormState>).forEach((key) => {
      const error = validateField(key, form[key]);
      if (error) {
        newErrors[key] = error;
        hasErrors = true;
      }
    });
    if (hasErrors) {
      setErrors(newErrors);
      return;
    }

    setIsSubmitting(true);
    try {
      const body: SetupRequest = {
        token: form.token,
        name: form.name.trim(),
        email: form.email.trim(),
        ...(form.ridSubject.trim() && { ridSubject: form.ridSubject.trim() }),
        ...(form.password && { password: form.password }),
      };

      await api.setup(body);
      onSuccess();
    } catch (e) {
      if (e instanceof api.ApiError) {
        const messages: Record<ApiErrorCode, string> = {
          SETUP_CLOSED: "Setup is closed or already completed",
          INVALID_TOKEN: "Invalid setup token",
          TOKEN_EXPIRED: "Setup token has expired",
          EMAIL_EXISTS: "An account with this email already exists",
          VALIDATION_FAILED: "Validation failed - check your input",
          UNKNOWN_ERROR: "Setup failed - please try again",
          INVALID_CREDENTIALS: "Invalid credentials",
          SETUP_REQUIRED: "Setup is required first",
          RID_BINDING_FAILED: "RID binding failed",
          UNAUTHORIZED: "Unauthorized",
          CSRF_INVALID: "CSRF validation failed",
          NAME_CONFLICT: "Name conflict",
          IMAGE_PULL_FAILED: "Image pull failed",
          QUOTA_EXCEEDED: "Quota exceeded",
          NOT_FOUND: "Not found",
          INVALID_STATE: "Invalid state",
          NO_PREVIOUS_DEPLOYMENT: "No previous deployment to rollback to",
        };
        setSubmitError(messages[e.code] || e.message);
      } else {
        setSubmitError("An unexpected error occurred");
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <main className="page-shell" role="main">
      <Card variant="elevated" padding="lg" className="setup-card">
        <CardHeader className="setup-header">
          <p className="eyebrow">MoonWitness Control Plane</p>
          <CardTitle>Owner Setup</CardTitle>
          <CardDescription>
            Create the first owner account. This requires the one-time setup token from
            the <code>mw-cp setup token --regenerate</code> command.
          </CardDescription>
        </CardHeader>

        {submitError && (
          <Alert role="alert" variant="destructive" className="submit-error" title="Setup failed">
            {submitError}
          </Alert>
        )}

        <form onSubmit={handleSubmit} className="setup-form" noValidate>
          <Field htmlFor="token" label="Setup Token">
            <Input
              id="token"
              type="password"
              value={form.token}
              onChange={(e) => handleChange("token", e.target.value)}
              onBlur={() => handleBlur("token")}
              placeholder="64-character hex token from 'mw-cp setup token --regenerate'"
              aria-invalid={!!errors.token}
              aria-describedby={errors.token ? "token-error" : undefined}
              disabled={isSubmitting}
            />
            {errors.token && <span id="token-error" className="field-error" role="alert">{errors.token}</span>}
          </Field>

          <Field htmlFor="name" label="Full Name">
            <Input
              id="name"
              type="text"
              value={form.name}
              onChange={(e) => handleChange("name", e.target.value)}
              onBlur={() => handleBlur("name")}
              placeholder="Your name"
              aria-invalid={!!errors.name}
              aria-describedby={errors.name ? "name-error" : undefined}
              disabled={isSubmitting}
            />
            {errors.name && <span id="name-error" className="field-error" role="alert">{errors.name}</span>}
          </Field>

          <Field htmlFor="email" label="Email Address">
            <Input
              id="email"
              type="email"
              value={form.email}
              onChange={(e) => handleChange("email", e.target.value)}
              onBlur={() => handleBlur("email")}
              placeholder="you@example.com"
              aria-invalid={!!errors.email}
              aria-describedby={errors.email ? "email-error" : undefined}
              disabled={isSubmitting}
            />
            {errors.email && <span id="email-error" className="field-error" role="alert">{errors.email}</span>}
          </Field>

          <Field htmlFor="ridSubject" label="RID Subject (Optional)">
            <Input
              id="ridSubject"
              type="text"
              value={form.ridSubject}
              onChange={(e) => handleChange("ridSubject", e.target.value)}
              onBlur={() => handleBlur("ridSubject")}
              placeholder="OIDC subject identifier to bind"
              aria-invalid={!!errors.ridSubject}
              aria-describedby={errors.ridSubject ? "rid-error" : undefined}
              disabled={isSubmitting}
            />
            {errors.ridSubject && <span id="rid-error" className="field-error" role="alert">{errors.ridSubject}</span>}
            <span className="field-hint">
              Bind an existing OIDC identity for RID authentication.
            </span>
          </Field>

          <Field htmlFor="password" label="Break-Glass Password (Optional)">
            <Input
              id="password"
              type="password"
              value={form.password}
              onChange={(e) => handleChange("password", e.target.value)}
              onBlur={() => handleBlur("password")}
              placeholder="Min 12 characters — Argon2id stored"
              aria-invalid={!!errors.password}
              aria-describedby={errors.password ? "pwd-error" : undefined}
              disabled={isSubmitting}
            />
            {errors.password && <span id="pwd-error" className="field-error" role="alert">{errors.password}</span>}
            <span className="field-hint">
              Optional break-glass credential. Stored as Argon2id hash.
            </span>
          </Field>

          <CardFooter className="setup-footer">
            <Button
              type="submit"
              variant="secondary"
              size="lg"
              disabled={isSubmitting}
              className="setup-submit"
            >
              {isSubmitting ? <Spinner size="sm" /> : "Complete Setup"}
            </Button>
          </CardFooter>
        </form>

        <CardFooter className="setup-footer-note">
          <p className="setup-note">
            Token is sent in request body <code>token</code> and header
            <code>X-MW-Setup-Token</code> — never in URL query string.
          </p>
        </CardFooter>
      </Card>
    </main>
  );
}