import { useEffect, useState } from 'react';
import { useLocation } from 'react-router-dom';
import { AlertCircle, HardDrive, Info, LogIn, Moon, ShieldCheck, Sun } from 'lucide-react';
import { getOidcConfig } from '@/api/endpoints';
import type { OidcConfigResponse } from '@/api/types';
import { useTheme } from '@/context/ThemeContext';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Skeleton } from '@/components/ui/skeleton';

const OIDC_ERROR_MESSAGES: Record<string, { title: string; description: string }> = {
  access_denied: {
    title: 'Access denied',
    description:
      'Your identity was verified, but this account is not authorized to access this admin console.',
  },
  invalid_state: {
    title: 'Sign-in session expired',
    description:
      'The OIDC state or browser binding cookie was missing, expired, or already used. Please try again.',
  },
  idp_error: {
    title: 'Identity provider error',
    description: 'The identity provider canceled or rejected the sign-in request.',
  },
  auth_failed: {
    title: 'Authentication failed',
    description: 'Could not verify the OIDC token returned by your identity provider.',
  },
};

export function LoginPage() {
  const { theme, toggleTheme } = useTheme();
  const location = useLocation();

  const [config, setConfig] = useState<OidcConfigResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const searchParams = new URLSearchParams(location.search);
  const errorKey = searchParams.get('error');
  const oidcError = errorKey
    ? (OIDC_ERROR_MESSAGES[errorKey] ?? {
        title: 'Sign-in error',
        description: `Authentication could not be completed (${errorKey}).`,
      })
    : null;

  const stateFrom = (location.state as { from?: { pathname?: string; search?: string } } | null)
    ?.from;
  const redirectTarget =
    stateFrom?.pathname && stateFrom.pathname !== '/login'
      ? `${stateFrom.pathname}${stateFrom.search ?? ''}`
      : '/';

  useEffect(() => {
    let active = true;
    setLoading(true);
    setLoadError(null);
    getOidcConfig()
      .then((res) => {
        if (active) setConfig(res);
      })
      .catch(() => {
        if (active) setLoadError('Unable to reach the control plane to load SSO settings.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const handleStartOidc = () => {
    if (!config?.enabled) return;
    const url = `${config.authorize_url}?redirect=${encodeURIComponent(redirectTarget)}`;
    window.location.assign(url);
  };

  return (
    <div className="relative flex min-h-screen flex-col items-center justify-center bg-muted/30 px-4 py-12">
      <div className="absolute top-4 right-4">
        <Button
          type="button"
          variant="outline"
          size="icon-sm"
          onClick={toggleTheme}
          aria-label="Toggle color theme"
        >
          {theme === 'dark' ? <Sun className="size-4" /> : <Moon className="size-4" />}
        </Button>
      </div>

      <div className="w-full max-w-sm space-y-6">
        <div className="flex flex-col items-center gap-2 text-center">
          <div className="flex size-11 items-center justify-center rounded-xl bg-primary text-primary-foreground shadow-sm">
            <HardDrive className="size-5" />
          </div>
          <div>
            <h1 className="text-xl font-semibold tracking-tight">File API</h1>
            <p className="text-sm text-muted-foreground">
              Object storage control plane &amp; admin console
            </p>
          </div>
        </div>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldCheck className="size-4 text-primary" />
              Single Sign-On
            </CardTitle>
            <CardDescription>
              Sign in with your organization&apos;s OpenID Connect identity provider.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {oidcError && (
              <Alert variant="destructive">
                <AlertCircle className="size-4" />
                <AlertTitle>{oidcError.title}</AlertTitle>
                <AlertDescription>{oidcError.description}</AlertDescription>
              </Alert>
            )}

            {loadError && (
              <Alert variant="destructive">
                <AlertCircle className="size-4" />
                <AlertTitle>Configuration unavailable</AlertTitle>
                <AlertDescription>{loadError}</AlertDescription>
              </Alert>
            )}

            {loading ? (
              <Skeleton className="h-10 w-full rounded-md" />
            ) : config && !config.enabled ? (
              <>
                <Alert>
                  <Info className="size-4" />
                  <AlertTitle>OIDC is not configured</AlertTitle>
                  <AlertDescription>
                    Set <code className="font-mono text-xs">OIDC_ISSUER_URL</code>,{' '}
                    <code className="font-mono text-xs">OIDC_CLIENT_ID</code>, and{' '}
                    <code className="font-mono text-xs">OIDC_ADMIN_EMAILS</code> on the server to
                    enable sign-in.
                  </AlertDescription>
                </Alert>
                <Button type="button" className="w-full" disabled>
                  <LogIn className="size-4" />
                  Continue with {config.provider_name}
                </Button>
              </>
            ) : (
              <Button
                type="button"
                className="w-full"
                onClick={handleStartOidc}
                disabled={!config?.enabled}
              >
                <LogIn className="size-4" />
                Continue with {config?.provider_name ?? 'SSO'}
              </Button>
            )}
          </CardContent>
        </Card>

        <p className="text-center text-xs text-muted-foreground">
          Protected with OIDC PKCE + HttpOnly session +{' '}
          <code className="font-mono">X-CSRF-Token</code>
        </p>
      </div>
    </div>
  );
}
