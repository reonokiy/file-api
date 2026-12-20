import { useState, type ReactNode } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  Files,
  HardDrive,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  ShieldCheck,
  Sun,
  Users,
  type LucideIcon,
} from 'lucide-react';
import { getHealthReady } from '@/api/endpoints';
import { useAuth } from '@/context/AuthContext';
import { useTheme } from '@/context/ThemeContext';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Separator } from '@/components/ui/separator';
import { Sheet, SheetContent, SheetTitle } from '@/components/ui/sheet';
import { RoleBadge, NetworkZoneBadge } from '@/components/StatusBadges';

interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  end: boolean;
  adminOnly?: boolean;
}

const NAV_ITEMS: NavItem[] = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true, adminOnly: true },
  { to: '/files', label: 'Files', icon: Files, end: false },
  { to: '/permissions', label: 'Permissions', icon: ShieldCheck, end: false, adminOnly: true },
  { to: '/users', label: 'Users', icon: Users, end: false, adminOnly: true },
  { to: '/api-keys', label: 'API Keys', icon: KeyRound, end: false },
  { to: '/system', label: 'System', icon: Activity, end: false, adminOnly: true },
];

function SidebarContent({ onNavigate }: { onNavigate?: () => void }) {
  const { session, isAdmin, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const healthQuery = useQuery({
    queryKey: ['health-ready'],
    queryFn: getHealthReady,
    refetchInterval: 30_000,
    retry: 1,
  });

  const isHealthy = healthQuery.data?.status === 'ok' || healthQuery.data?.status === 'ready';
  const visibleItems = NAV_ITEMS.filter((item) => !item.adminOnly || isAdmin);

  return (
    <div className="flex h-full flex-col bg-sidebar text-sidebar-foreground">
      <div className="flex h-14 items-center gap-2.5 px-4">
        <div className="flex size-8 items-center justify-center rounded-lg bg-primary text-primary-foreground shadow-xs">
          <HardDrive className="size-4" />
        </div>
        <div className="min-w-0 leading-tight">
          <div className="truncate text-sm font-semibold tracking-tight">File API</div>
          <div className="truncate text-[11px] text-muted-foreground">
            {isAdmin ? 'Admin Console' : 'VFS Workspace'}
          </div>
        </div>
      </div>

      <Separator />

      <nav className="flex-1 space-y-1 p-3" aria-label="Primary navigation">
        {visibleItems.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            onClick={onNavigate}
            className={({ isActive }) =>
              cn(
                'flex items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium transition-colors',
                isActive
                  ? 'bg-accent text-accent-foreground shadow-xs'
                  : 'text-muted-foreground hover:bg-accent/60 hover:text-foreground',
              )
            }
          >
            <Icon className="size-4 shrink-0" />
            <span>{label}</span>
          </NavLink>
        ))}
      </nav>

      <div className="space-y-3 p-3">
        <div className="flex items-center justify-between rounded-md border bg-card px-3 py-2 text-xs">
          <span className="flex items-center gap-2 text-muted-foreground">
            <span
              className={cn(
                'size-2 rounded-full',
                healthQuery.isLoading
                  ? 'animate-pulse bg-muted-foreground/50'
                  : isHealthy
                    ? 'bg-emerald-500'
                    : 'bg-destructive',
              )}
            />
            Control Plane
          </span>
          <span className="font-mono font-medium">
            {healthQuery.isLoading ? 'checking' : isHealthy ? 'ready' : 'degraded'}
          </span>
        </div>

        <Separator />

        {session && (
          <div className="flex flex-col gap-2 px-1">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <p className="truncate text-xs font-medium">
                  {session.display_name || session.handle}
                </p>
                <p className="truncate font-mono text-[11px] text-muted-foreground">
                  {session.home_path}
                </p>
              </div>
              <RoleBadge role={session.role} />
            </div>

            <div className="flex items-center gap-1.5">
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="flex-1 justify-center"
                onClick={toggleTheme}
              >
                {theme === 'dark' ? <Sun className="size-3.5" /> : <Moon className="size-3.5" />}
                <span>{theme === 'dark' ? 'Light' : 'Dark'}</span>
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="flex-1 justify-center"
                onClick={() => void logout()}
              >
                <LogOut className="size-3.5" />
                <span>Sign out</span>
              </Button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

const ROUTE_TITLES: Record<string, { title: string; subtitle: string }> = {
  '/': {
    title: 'Dashboard',
    subtitle: 'Health, system storage quota, foyer cache metrics, worker jobs, and VFS quickstart.',
  },
  '/files': {
    title: 'Files',
    subtitle: 'Virtual filesystem explorer with directory ACLs, direct uploads, and safe preview.',
  },
  '/permissions': {
    title: 'Permissions',
    subtitle: 'Directory ACL rules, built-in role defaults, and effective permission simulator.',
  },
  '/users': {
    title: 'Users',
    subtitle: 'OIDC user accounts, roles, activation state, and per-user storage quotas.',
  },
  '/api-keys': {
    title: 'API Keys',
    subtitle: 'Manage your scoped Bearer credentials intersected with your directory permissions.',
  },
  '/system': {
    title: 'System',
    subtitle: 'Audit log stream and background PostgreSQL job queue inspection.',
  },
};

export function Layout({ children }: { children: ReactNode }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const { session } = useAuth();
  const location = useLocation();
  const meta = ROUTE_TITLES[location.pathname] ?? ROUTE_TITLES['/files'];

  return (
    <div className="flex min-h-screen bg-background text-foreground">
      <aside className="hidden w-64 shrink-0 border-r border-sidebar-border md:sticky md:top-0 md:block md:h-screen">
        <SidebarContent />
      </aside>

      <Sheet open={mobileOpen} onOpenChange={setMobileOpen}>
        <SheetContent side="left" className="w-64 p-0">
          <SheetTitle className="sr-only">Navigation menu</SheetTitle>
          <SidebarContent onNavigate={() => setMobileOpen(false)} />
        </SheetContent>
      </Sheet>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center gap-3 border-b bg-background/95 px-4 backdrop-blur md:px-6">
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            className="md:hidden"
            onClick={() => setMobileOpen(true)}
            aria-label="Open navigation menu"
          >
            <Menu className="size-4" />
          </Button>
          <div className="min-w-0 flex-1">
            <h1 className="truncate text-base font-semibold tracking-tight">{meta.title}</h1>
            <p className="hidden truncate text-xs text-muted-foreground sm:block">{meta.subtitle}</p>
          </div>
          {session && <NetworkZoneBadge zone={session.network_zone} />}
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 p-4 md:p-6">{children}</main>
      </div>
    </div>
  );
}
