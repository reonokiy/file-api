import { useMemo, useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Info,
  Loader2,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  checkAdminPermission,
  createAdminAcl,
  deleteAdminAcl,
  listAdminAcls,
  listAdminUsers,
} from '@/api/endpoints';
import { toProblemDetails } from '@/api/client';
import type {
  AclSubjectType,
  DirectoryAclDto,
  Permission,
  PermissionCheckResponse,
  ProblemDetails,
  Role,
  UserId,
} from '@/api/types';
import { formatRelativeTime, normalizeFsPath } from '@/lib/format';
import { useToast } from '@/context/ToastContext';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Skeleton } from '@/components/ui/skeleton';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { ConfirmDialog } from '@/components/ConfirmDialog';
import { EmptyState } from '@/components/EmptyState';
import { ProblemBanner } from '@/components/ProblemBanner';
import { PermissionBadge, RoleBadge } from '@/components/StatusBadges';

export function PermissionsPage() {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [prefixFilter, setPrefixFilter] = useState('');
  const [appliedFilter, setAppliedFilter] = useState('');

  const aclsQuery = useQuery({
    queryKey: ['admin-acls', appliedFilter],
    queryFn: () => listAdminAcls({ path_prefix: appliedFilter || undefined }),
  });

  const usersQuery = useQuery({
    queryKey: ['admin-users-picker'],
    queryFn: () => listAdminUsers({ limit: 100 }),
  });

  const users = usersQuery.data?.data ?? [];
  const userMap = useMemo(() => new Map(users.map((u) => [u.id, u])), [users]);

  // Create/Upsert ACL dialog
  const [createOpen, setCreateOpen] = useState(false);
  const [pathPrefix, setPathPrefix] = useState('/shared');
  const [subjectType, setSubjectType] = useState<AclSubjectType>('role');
  const [subjectRole, setSubjectRole] = useState<Role>('member');
  const [subjectUserId, setSubjectUserId] = useState<string>('');
  const [permission, setPermission] = useState<Permission>('read');
  const [createProblem, setCreateProblem] = useState<ProblemDetails | null>(null);

  const openCreateDialog = () => {
    setPathPrefix('/shared');
    setSubjectType('role');
    setSubjectRole('member');
    setSubjectUserId(users[0]?.id ?? '');
    setPermission('read');
    setCreateProblem(null);
    setCreateOpen(true);
  };

  const createMutation = useMutation({
    mutationFn: () =>
      createAdminAcl({
        path_prefix: normalizeFsPath(pathPrefix),
        subject_type: subjectType,
        subject_role: subjectType === 'role' ? subjectRole : null,
        subject_user_id: subjectType === 'user' ? (subjectUserId as UserId) : null,
        permission,
      }),
    onSuccess: (rule) => {
      toast('ACL rule saved', {
        description: `${rule.path_prefix} → ${rule.permission}`,
        variant: 'success',
      });
      setCreateOpen(false);
      void queryClient.invalidateQueries({ queryKey: ['admin-acls'] });
      void queryClient.invalidateQueries({ queryKey: ['admin-usage'] });
    },
    onError: (err) => setCreateProblem(toProblemDetails(err)),
  });

  const handleCreateSubmit = (event: FormEvent) => {
    event.preventDefault();
    setCreateProblem(null);
    if (!pathPrefix.trim()) {
      setCreateProblem({
        type: 'about:blank',
        title: 'Validation Error',
        status: 400,
        code: 'validation_error',
        detail: 'Path prefix is required.',
        retryable: false,
      });
      return;
    }
    if (subjectType === 'user' && !subjectUserId) {
      setCreateProblem({
        type: 'about:blank',
        title: 'Validation Error',
        status: 400,
        code: 'validation_error',
        detail: 'Please select a user.',
        retryable: false,
      });
      return;
    }
    createMutation.mutate();
  };

  // Delete ACL dialog
  const [deletingAcl, setDeletingAcl] = useState<DirectoryAclDto | null>(null);

  const deleteMutation = useMutation({
    mutationFn: (acl: DirectoryAclDto) => deleteAdminAcl(acl.id),
    onSuccess: (_res, acl) => {
      toast('ACL rule deleted', {
        description: `Removed rule on ${acl.path_prefix}.`,
        variant: 'success',
      });
      setDeletingAcl(null);
      void queryClient.invalidateQueries({ queryKey: ['admin-acls'] });
      void queryClient.invalidateQueries({ queryKey: ['admin-usage'] });
    },
    onError: (err) => {
      toast('Delete failed', {
        description: toProblemDetails(err).detail ?? 'Unable to delete ACL rule.',
        variant: 'error',
      });
    },
  });

  // Permission Simulator
  const [simUserId, setSimUserId] = useState<string>('');
  const [simPath, setSimPath] = useState('/shared');
  const [simResult, setSimResult] = useState<PermissionCheckResponse | null>(null);
  const [simProblem, setSimProblem] = useState<ProblemDetails | null>(null);

  const effectiveSimUserId = simUserId || users[0]?.id || '';

  const simMutation = useMutation({
    mutationFn: () =>
      checkAdminPermission({
        user_id: effectiveSimUserId as UserId,
        path: normalizeFsPath(simPath),
      }),
    onSuccess: (res) => {
      setSimResult(res);
      setSimProblem(null);
    },
    onError: (err) => {
      setSimResult(null);
      setSimProblem(toProblemDetails(err));
    },
  });

  const handleSimSubmit = (event: FormEvent) => {
    event.preventDefault();
    if (!effectiveSimUserId || !simPath.trim()) return;
    simMutation.mutate();
  };

  const acls = aclsQuery.data ?? [];

  return (
    <div className="space-y-6">
      {/* Built-in Defaults Summary */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Info className="size-4 text-muted-foreground" />
            Built-in Permission Defaults &amp; Precedence
          </CardTitle>
          <CardDescription>
            Custom database rules override these defaults using longest-prefix matching.
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3 text-xs sm:grid-cols-2">
          <div className="space-y-1.5 rounded-lg border bg-muted/25 p-3">
            <div className="flex items-center gap-2">
              <RoleBadge role="admin" />
              <PermissionBadge permission="write" />
            </div>
            <p className="text-muted-foreground">
              Full <code className="font-mono">write</code> access across all 4 built-in roots (
              <code className="font-mono">/users/{'{handle}'}</code>,{' '}
              <code className="font-mono">/shared</code>,{' '}
              <code className="font-mono">/public</code>, and{' '}
              <code className="font-mono">/internal</code>); always bypasses ACL denial.
            </p>
          </div>
          <div className="space-y-1.5 rounded-lg border bg-muted/25 p-3">
            <div className="flex items-center gap-2">
              <RoleBadge role="member" />
              <span className="font-medium text-foreground">Default paths</span>
            </div>
            <p className="text-muted-foreground">
              <code className="font-mono">write</code> on{' '}
              <code className="font-mono">/users/{'{handle}'}</code>;{' '}
              <code className="font-mono">read</code> on{' '}
              <code className="font-mono">/shared</code>,{' '}
              <code className="font-mono">/public</code>, and{' '}
              <code className="font-mono">/internal</code>;{' '}
              <code className="font-mono">none</code> elsewhere.
            </p>
          </div>
          <div className="space-y-1.5 rounded-lg border bg-muted/25 p-3">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="outline" className="text-[11px]">
                Anonymous
              </Badge>
              <span className="font-medium text-foreground">Unified /v1/fs/* zone rules</span>
            </div>
            <ul className="space-y-1 text-muted-foreground">
              <li>
                <span className="font-medium text-foreground">External</span> (
                <code className="font-mono">:8080</code>):{' '}
                <code className="font-mono">/public</code> single-file read only, no listing,{' '}
                <code className="font-mono">/internal</code> blocked.
              </li>
              <li>
                <span className="font-medium text-foreground">Internal</span> (
                <code className="font-mono">:8082</code>):{' '}
                <code className="font-mono">/public</code> single-file read +{' '}
                <code className="font-mono">/internal</code> browse &amp; download.
              </li>
            </ul>
          </div>
          <div className="space-y-1.5 rounded-lg border bg-muted/25 p-3">
            <p className="font-medium text-foreground">Evaluation order</p>
            <p className="text-muted-foreground">
              Longest matching path prefix wins. At equal prefix length, explicit{' '}
              <code className="font-mono">user</code> rules override{' '}
              <code className="font-mono">role</code> rules, and DB rules override built-in
              defaults.
            </p>
          </div>
        </CardContent>
      </Card>

      {/* Interactive Permission Simulator */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Search className="size-4 text-muted-foreground" />
            Permission Simulator
          </CardTitle>
          <CardDescription>
            Test the effective permission a user receives on any VFS path via{' '}
            <code className="font-mono">GET /v1/admin/permissions/check</code>.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <form onSubmit={handleSimSubmit} className="grid gap-3 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
            <div className="space-y-1.5">
              <Label htmlFor="sim-user">User</Label>
              <Select
                value={effectiveSimUserId}
                onValueChange={(value) => setSimUserId(value)}
                disabled={users.length === 0}
              >
                <SelectTrigger id="sim-user">
                  <SelectValue placeholder="Select a user" />
                </SelectTrigger>
                <SelectContent>
                  {users.map((user) => (
                    <SelectItem key={user.id} value={user.id}>
                      {user.handle} ({user.role}) — {user.email}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="sim-path">VFS Path</Label>
              <Input
                id="sim-path"
                value={simPath}
                onChange={(e) => setSimPath(e.target.value)}
                placeholder="/shared/reports"
                className="font-mono text-xs"
                required
              />
            </div>

            <Button
              type="submit"
              disabled={!effectiveSimUserId || !simPath.trim() || simMutation.isPending}
            >
              {simMutation.isPending ? (
                <Loader2 className="size-4 animate-spin" />
              ) : (
                <ShieldCheck className="size-4" />
              )}
              Evaluate
            </Button>
          </form>

          {simProblem && <ProblemBanner problem={simProblem} />}

          {simResult && (
            <div className="space-y-2 rounded-lg border bg-muted/25 p-4 text-xs">
              <div className="flex flex-wrap items-center gap-3">
                <span className="text-muted-foreground">Effective permission:</span>
                <PermissionBadge permission={simResult.effective_permission} />
                <Badge variant="outline" className="font-mono text-[11px]">
                  source: {simResult.source}
                </Badge>
              </div>
              <div className="flex flex-wrap items-center gap-4 text-muted-foreground">
                <span>
                  Path: <code className="font-mono text-foreground">{simResult.path}</code>
                </span>
                <span>
                  User:{' '}
                  <code className="font-mono text-foreground">
                    {userMap.get(simResult.user_id)?.handle ?? simResult.user_id}
                  </code>
                </span>
              </div>
              {simResult.matched_rule && (
                <div className="mt-2 rounded border bg-background p-3 font-mono text-[11px]">
                  Matched rule <span className="text-foreground">{simResult.matched_rule.id}</span>:{' '}
                  prefix <span className="text-foreground">{simResult.matched_rule.path_prefix}</span>{' '}
                  · subject{' '}
                  <span className="text-foreground">
                    {simResult.matched_rule.subject_type === 'role'
                      ? `role:${simResult.matched_rule.subject_role}`
                      : `user:${
                          simResult.matched_rule.subject_user_id
                            ? (userMap.get(simResult.matched_rule.subject_user_id)?.handle ??
                                simResult.matched_rule.subject_user_id)
                            : ''
                        }`}
                  </span>{' '}
                  → <span className="text-foreground">{simResult.matched_rule.permission}</span>
                </div>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Custom ACL Rules Table */}
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setAppliedFilter(prefixFilter.trim());
            }}
            className="flex items-center gap-2"
          >
            <Input
              value={prefixFilter}
              onChange={(e) => setPrefixFilter(e.target.value)}
              placeholder="Filter by path prefix (e.g. /shared)"
              className="w-64 font-mono text-xs"
            />
            <Button type="submit" variant="outline" size="sm">
              Filter
            </Button>
            {appliedFilter && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => {
                  setPrefixFilter('');
                  setAppliedFilter('');
                }}
              >
                Clear
              </Button>
            )}
          </form>

          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void aclsQuery.refetch()}
              disabled={aclsQuery.isFetching}
            >
              <RefreshCw className={`size-3.5 ${aclsQuery.isFetching ? 'animate-spin' : ''}`} />
              Refresh
            </Button>
            <Button type="button" size="sm" onClick={openCreateDialog}>
              <Plus className="size-4" />
              Add ACL Rule
            </Button>
          </div>
        </div>

        {aclsQuery.error != null && <ProblemBanner error={aclsQuery.error} />}

        <Card className="overflow-hidden py-0">
          {aclsQuery.isLoading ? (
            <div className="space-y-3 p-5">
              {Array.from({ length: 4 }).map((_, i) => (
                <Skeleton key={i} className="h-10 w-full" />
              ))}
            </div>
          ) : acls.length === 0 ? (
            <div className="p-6">
              <EmptyState
                icon={ShieldCheck}
                title="No custom ACL rules"
                description="Built-in defaults apply everywhere. Add a rule to grant or deny access on a specific directory prefix."
                action={
                  <Button type="button" size="sm" onClick={openCreateDialog}>
                    <Plus className="size-4" />
                    Add ACL Rule
                  </Button>
                }
              />
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Path Prefix</TableHead>
                  <TableHead>Subject Type</TableHead>
                  <TableHead>Subject</TableHead>
                  <TableHead>Permission</TableHead>
                  <TableHead>Updated</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {acls.map((rule) => {
                  const targetUser = rule.subject_user_id
                    ? userMap.get(rule.subject_user_id)
                    : undefined;

                  return (
                    <TableRow key={rule.id}>
                      <TableCell className="font-mono text-xs font-medium">
                        {rule.path_prefix}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline" className="font-mono text-[11px]">
                          {rule.subject_type}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs">
                        {rule.subject_type === 'role' && rule.subject_role ? (
                          <RoleBadge role={rule.subject_role} />
                        ) : targetUser ? (
                          <div>
                            <span className="font-medium">{targetUser.handle}</span>
                            <span className="ml-1.5 text-muted-foreground">{targetUser.email}</span>
                          </div>
                        ) : (
                          <span className="font-mono text-muted-foreground">
                            {rule.subject_user_id ?? '—'}
                          </span>
                        )}
                      </TableCell>
                      <TableCell>
                        <PermissionBadge permission={rule.permission} />
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                        {formatRelativeTime(rule.updated_at)}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          onClick={() => setDeletingAcl(rule)}
                          className="text-destructive hover:text-destructive"
                        >
                          <Trash2 className="size-3.5" />
                          Delete
                        </Button>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </Card>
      </div>

      {/* Add / Upsert ACL Rule Dialog */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Add / Update ACL Rule</DialogTitle>
            <DialogDescription>
              Rules are upserted by <code className="font-mono">(path_prefix, subject)</code>.
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={handleCreateSubmit} className="space-y-4">
            {createProblem && <ProblemBanner problem={createProblem} />}

            <div className="space-y-1.5">
              <Label htmlFor="acl-prefix">Path Prefix</Label>
              <Input
                id="acl-prefix"
                value={pathPrefix}
                onChange={(e) => setPathPrefix(e.target.value)}
                placeholder="/shared/engineering"
                className="font-mono text-xs"
                required
              />
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="acl-subject-type">Subject Type</Label>
                <Select
                  value={subjectType}
                  onValueChange={(value) => setSubjectType(value as AclSubjectType)}
                >
                  <SelectTrigger id="acl-subject-type">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="role">role</SelectItem>
                    <SelectItem value="user">user</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="acl-permission">Permission</Label>
                <Select
                  value={permission}
                  onValueChange={(value) => setPermission(value as Permission)}
                >
                  <SelectTrigger id="acl-permission">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="none">none (deny)</SelectItem>
                    <SelectItem value="read">read</SelectItem>
                    <SelectItem value="write">write</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            {subjectType === 'role' ? (
              <div className="space-y-1.5">
                <Label htmlFor="acl-role">Role</Label>
                <Select
                  value={subjectRole}
                  onValueChange={(value) => setSubjectRole(value as Role)}
                >
                  <SelectTrigger id="acl-role">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="member">member</SelectItem>
                    <SelectItem value="admin">admin</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            ) : (
              <div className="space-y-1.5">
                <Label htmlFor="acl-user">User</Label>
                <Select
                  value={subjectUserId}
                  onValueChange={(value) => setSubjectUserId(value)}
                  disabled={users.length === 0}
                >
                  <SelectTrigger id="acl-user">
                    <SelectValue placeholder="Select a user" />
                  </SelectTrigger>
                  <SelectContent>
                    {users.map((user) => (
                      <SelectItem key={user.id} value={user.id}>
                        {user.handle} ({user.email})
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            )}

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setCreateOpen(false)}
                disabled={createMutation.isPending}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={createMutation.isPending}>
                {createMutation.isPending && <Loader2 className="size-4 animate-spin" />}
                Save Rule
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Delete Confirmation */}
      <ConfirmDialog
        open={Boolean(deletingAcl)}
        onOpenChange={(open) => {
          if (!open) setDeletingAcl(null);
        }}
        title="Delete ACL rule?"
        description={
          deletingAcl
            ? `Removing the rule on "${deletingAcl.path_prefix}" immediately reverts matching access to lower-precedence rules or built-in defaults.`
            : ''
        }
        confirmLabel="Delete rule"
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (deletingAcl) deleteMutation.mutate(deletingAcl);
        }}
      />
    </div>
  );
}
