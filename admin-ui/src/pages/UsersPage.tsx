import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ChevronLeft,
  ChevronRight,
  Loader2,
  Pencil,
  RefreshCw,
  Users,
} from 'lucide-react';
import { listAdminUsers, patchAdminUser } from '@/api/endpoints';
import { toProblemDetails } from '@/api/client';
import type { ProblemDetails, Role, UserDto } from '@/api/types';
import { formatBytes, formatPercent } from '@/lib/format';
import { useToast } from '@/context/ToastContext';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Progress } from '@/components/ui/progress';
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
import { EmptyState } from '@/components/EmptyState';
import { ProblemBanner } from '@/components/ProblemBanner';
import { RoleBadge } from '@/components/StatusBadges';

export function UsersPage() {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [cursorStack, setCursorStack] = useState<(string | undefined)[]>([undefined]);
  const currentCursor = cursorStack[cursorStack.length - 1];

  const usersQuery = useQuery({
    queryKey: ['admin-users', currentCursor],
    queryFn: () => listAdminUsers({ limit: 50, cursor: currentCursor }),
  });

  const [editing, setEditing] = useState<UserDto | null>(null);
  const [displayName, setDisplayName] = useState('');
  const [role, setRole] = useState<Role>('member');
  const [isActive, setIsActive] = useState(true);
  const [quotaBytes, setQuotaBytes] = useState('');
  const [editProblem, setEditProblem] = useState<ProblemDetails | null>(null);

  const openEditDialog = (user: UserDto) => {
    setEditing(user);
    setDisplayName(user.display_name ?? '');
    setRole(user.role);
    setIsActive(user.is_active);
    setQuotaBytes(String(user.quota_bytes));
    setEditProblem(null);
  };

  const patchMutation = useMutation({
    mutationFn: () => {
      const parsedQuota = Number.parseInt(quotaBytes.trim(), 10);
      return patchAdminUser(editing!.id, {
        display_name: displayName.trim() || null,
        role,
        is_active: isActive,
        quota_bytes: Number.isFinite(parsedQuota) && parsedQuota >= 0 ? parsedQuota : undefined,
      });
    },
    onSuccess: (updated) => {
      toast('User updated', {
        description: `${updated.handle} (${updated.role}) saved.`,
        variant: 'success',
      });
      setEditing(null);
      void queryClient.invalidateQueries({ queryKey: ['admin-users'] });
      void queryClient.invalidateQueries({ queryKey: ['admin-users-picker'] });
      void queryClient.invalidateQueries({ queryKey: ['admin-usage'] });
    },
    onError: (err) => setEditProblem(toProblemDetails(err)),
  });

  const handleEditSubmit = (event: FormEvent) => {
    event.preventDefault();
    setEditProblem(null);
    const parsedQuota = Number.parseInt(quotaBytes.trim(), 10);
    if (!Number.isFinite(parsedQuota) || parsedQuota < 0) {
      setEditProblem({
        type: 'about:blank',
        title: 'Validation Error',
        status: 400,
        code: 'validation_error',
        detail: 'Quota bytes must be a non-negative integer.',
        retryable: false,
      });
      return;
    }
    patchMutation.mutate();
  };

  const users = usersQuery.data?.data ?? [];
  const parsedQuotaPreview = Number.parseInt(quotaBytes.trim(), 10);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-muted-foreground">
          Manage OIDC-provisioned accounts, roles, activation state, and per-user storage quotas.
        </p>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => void usersQuery.refetch()}
          disabled={usersQuery.isFetching}
        >
          <RefreshCw className={`size-3.5 ${usersQuery.isFetching ? 'animate-spin' : ''}`} />
          Refresh
        </Button>
      </div>

      {usersQuery.error != null && <ProblemBanner error={usersQuery.error} />}

      <Card className="overflow-hidden py-0">
        {usersQuery.isLoading ? (
          <div className="space-y-3 p-5">
            {Array.from({ length: 5 }).map((_, i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </div>
        ) : users.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={Users}
              title="No users found"
              description="Users are automatically provisioned on their first successful OIDC login."
            />
          </div>
        ) : (
          <>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Handle / Home</TableHead>
                  <TableHead>Email</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead className="w-64">Storage Usage</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {users.map((user) => {
                  const committedAndReserved = user.used_bytes + user.reserved_bytes;
                  const pct =
                    user.quota_bytes > 0
                      ? Math.min(100, (committedAndReserved / user.quota_bytes) * 100)
                      : 0;

                  return (
                    <TableRow key={user.id} className={!user.is_active ? 'opacity-65' : undefined}>
                      <TableCell>
                        <div className="space-y-0.5">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs font-medium">{user.handle}</span>
                            {user.display_name && (
                              <span className="text-xs text-muted-foreground">
                                ({user.display_name})
                              </span>
                            )}
                          </div>
                          <p className="font-mono text-[11px] text-muted-foreground">
                            {user.home_path}
                          </p>
                        </div>
                      </TableCell>
                      <TableCell className="text-xs">{user.email}</TableCell>
                      <TableCell>
                        <RoleBadge role={user.role} />
                      </TableCell>
                      <TableCell>
                        {user.is_active ? (
                          <Badge variant="success">active</Badge>
                        ) : (
                          <Badge variant="destructive">disabled</Badge>
                        )}
                      </TableCell>
                      <TableCell>
                        <div className="space-y-1">
                          <div className="flex items-center justify-between text-[11px] tabular-nums">
                            <span>
                              {formatBytes(user.used_bytes)}
                              {user.reserved_bytes > 0
                                ? ` (+${formatBytes(user.reserved_bytes)})`
                                : ''}{' '}
                              / {formatBytes(user.quota_bytes)}
                            </span>
                            <span className="text-muted-foreground">
                              {formatPercent(committedAndReserved, user.quota_bytes)}
                            </span>
                          </div>
                          <Progress value={pct} />
                          <p className="text-[11px] text-muted-foreground tabular-nums">
                            {user.file_count.toLocaleString()} file
                            {user.file_count === 1 ? '' : 's'}
                          </p>
                        </div>
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          onClick={() => openEditDialog(user)}
                        >
                          <Pencil className="size-3.5" />
                          Edit
                        </Button>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>

            {(cursorStack.length > 1 || usersQuery.data?.page.has_more) && (
              <div className="flex items-center justify-between border-t px-4 py-3 text-xs text-muted-foreground">
                <span>Page {cursorStack.length}</span>
                <div className="flex items-center gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={cursorStack.length <= 1}
                    onClick={() => setCursorStack((prev) => prev.slice(0, -1))}
                  >
                    <ChevronLeft className="size-3.5" />
                    Previous
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={!usersQuery.data?.page.has_more || !usersQuery.data?.page.next_cursor}
                    onClick={() => {
                      const next = usersQuery.data?.page.next_cursor;
                      if (next) setCursorStack((prev) => [...prev, next]);
                    }}
                  >
                    Next
                    <ChevronRight className="size-3.5" />
                  </Button>
                </div>
              </div>
            )}
          </>
        )}
      </Card>

      {/* Edit User Dialog */}
      <Dialog
        open={Boolean(editing)}
        onOpenChange={(open) => {
          if (!open) setEditing(null);
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Edit User</DialogTitle>
            <DialogDescription>
              {editing?.handle} · <span className="font-mono">{editing?.email}</span>
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={handleEditSubmit} className="space-y-4">
            {editProblem && <ProblemBanner problem={editProblem} />}

            <div className="space-y-1.5">
              <Label htmlFor="edit-user-name">Display Name (optional)</Label>
              <Input
                id="edit-user-name"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Jane Doe"
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="edit-user-role">Role</Label>
              <Select value={role} onValueChange={(value) => setRole(value as Role)}>
                <SelectTrigger id="edit-user-role">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="member">member</SelectItem>
                  <SelectItem value="admin">admin</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="edit-user-quota">Quota Bytes</Label>
              <Input
                id="edit-user-quota"
                type="number"
                min={0}
                value={quotaBytes}
                onChange={(e) => setQuotaBytes(e.target.value)}
                className="font-mono text-xs tabular-nums"
                required
              />
              <p className="text-xs text-muted-foreground tabular-nums">
                {Number.isFinite(parsedQuotaPreview) && parsedQuotaPreview >= 0
                  ? `≈ ${formatBytes(parsedQuotaPreview)}`
                  : 'Enter a non-negative byte count'}
              </p>
            </div>

            <label className="flex cursor-pointer items-center gap-2 text-sm">
              <Checkbox
                checked={isActive}
                onCheckedChange={(checked) => setIsActive(checked === true)}
              />
              <span>Account is active (allows sign-in &amp; API key access)</span>
            </label>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setEditing(null)}
                disabled={patchMutation.isPending}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={patchMutation.isPending}>
                {patchMutation.isPending && <Loader2 className="size-4 animate-spin" />}
                Save Changes
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
