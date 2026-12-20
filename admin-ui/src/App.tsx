import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { Loader2 } from 'lucide-react';
import { AuthProvider, useAuth } from '@/context/AuthContext';
import { ThemeProvider } from '@/context/ThemeContext';
import { ToastProvider } from '@/context/ToastContext';
import { Layout } from '@/components/Layout';
import { LoginPage } from '@/pages/LoginPage';
import { DashboardPage } from '@/pages/DashboardPage';
import { FilesPage } from '@/pages/FilesPage';
import { PermissionsPage } from '@/pages/PermissionsPage';
import { UsersPage } from '@/pages/UsersPage';
import { ApiKeysPage } from '@/pages/ApiKeysPage';
import { SystemPage } from '@/pages/SystemPage';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5_000,
      refetchOnWindowFocus: false,
      retry: (failureCount, err) => {
        if (err && typeof err === 'object' && 'status' in err) {
          const status = (err as { status: number }).status;
          if (status >= 400 && status < 500) return false;
        }
        return failureCount < 1;
      },
    },
  },
});

function AdminOnly({ children }: { children: React.ReactNode }) {
  const { isAdmin } = useAuth();
  if (!isAdmin) {
    return <Navigate to="/files" replace />;
  }
  return <>{children}</>;
}

function ProtectedRoutes() {
  const { session, isAdmin, loading } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background text-muted-foreground">
        <Loader2 className="mr-2 size-5 animate-spin" />
        Loading session…
      </div>
    );
  }

  if (!session) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  const defaultHome = isAdmin ? '/' : '/files';

  return (
    <Layout>
      <Routes>
        <Route
          path="/"
          element={isAdmin ? <DashboardPage /> : <Navigate to="/files" replace />}
        />
        <Route path="/files" element={<FilesPage />} />
        <Route
          path="/permissions"
          element={
            <AdminOnly>
              <PermissionsPage />
            </AdminOnly>
          }
        />
        <Route
          path="/users"
          element={
            <AdminOnly>
              <UsersPage />
            </AdminOnly>
          }
        />
        <Route path="/api-keys" element={<ApiKeysPage />} />
        <Route
          path="/system"
          element={
            <AdminOnly>
              <SystemPage />
            </AdminOnly>
          }
        />
        <Route path="*" element={<Navigate to={defaultHome} replace />} />
      </Routes>
    </Layout>
  );
}

function LoginGuard() {
  const { session, isAdmin, loading } = useAuth();
  if (loading) return null;
  if (session) return <Navigate to={isAdmin ? '/' : '/files'} replace />;
  return <LoginPage />;
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        <ToastProvider>
          <AuthProvider>
            <BrowserRouter>
              <Routes>
                <Route path="/login" element={<LoginGuard />} />
                <Route path="/*" element={<ProtectedRoutes />} />
              </Routes>
            </BrowserRouter>
          </AuthProvider>
        </ToastProvider>
      </ThemeProvider>
    </QueryClientProvider>
  );
}
