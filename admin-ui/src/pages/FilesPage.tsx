import { Fragment, useMemo, useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ChevronLeft,
  ChevronRight,
  Download,
  Eye,
  FileText,
  Folder,
  FolderOpen,
  FolderPlus,
  Globe,
  Home,
  Loader2,
  Move,
  Network,
  RefreshCw,
  Trash2,
  Users,
} from 'lucide-react';
import { createDownloadUrl, deleteFs, listFs, mkdirFs, moveFs } from '@/api/endpoints';
import { toProblemDetails } from '@/api/client';
import type { FsNodeDto, ProblemDetails } from '@/api/types';
import { useAuth } from '@/context/AuthContext';
import { useToast } from '@/context/ToastContext';
import {
  formatBytes,
  formatRelativeTime,
  getBreadcrumbs,
  joinFsPath,
  normalizeBaseMime,
  normalizeFsPath,
} from '@/lib/format';
import { cn } from '@/lib/utils';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Skeleton } from '@/components/ui/skeleton';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { EmptyState } from '@/components/EmptyState';
import { NodeDetailSheet } from '@/components/NodeDetailSheet';
import { ProblemBanner } from '@/components/ProblemBanner';
import {
  NodeKindBadge,
  PermissionBadge,
  SystemLockBadge,
} from '@/components/StatusBadges';
import { UploadZone } from '@/components/UploadZone';

const PAGE_LIMIT = 50;

export function FilesPage() {
  const { session } = useAuth();
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();

  const rawPath = searchParams.get('path') || '/me';
  const [cursorState, setCursorState] = useState<{ path: string; stack: (string | undefined)[] }>({
    path: rawPath,
    stack: [undefined],
  });
  const cursorStack = cursorState.path === rawPath ? cursorState.stack : [undefined];
  const currentCursor = cursorStack[cursorStack.length - 1];

  const listQuery = useQuery({
    queryKey: ['fs-list', rawPath, currentCursor],
    queryFn: () => listFs({ path: rawPath, limit: PAGE_LIMIT, cursor: currentCursor }),
  });

  const normalizedPath = listQuery.data?.path ?? (rawPath === '/me' ? session?.home_path ?? '/me' : normalizeFsPath(rawPath));
  const effectivePermission = listQuery.data?.effective_permission ?? 'none';
  const canWrite = effectivePermission === 'write';
  const breadcrumbs = useMemo(() => getBreadcrumbs(normalizedPath), [normalizedPath]);

  const sortedNodes = useMemo(() => {
    const items = [...(listQuery.data?.data ?? [])];
    items.sort((a, b) => {
      if (a.kind !== b.kind) {
        return a.kind === 'dir' ? -1 : 1;
      }
      return a.name.localeCompare(b.name);
    });
    return items;
  }, [listQuery.data]);

  const navigateTo = (targetPath: string) => {
    setSearchParams({ path: targetPath });
  };

  // Detail / Safe preview sheet
  const [selectedNode, setSelectedNode] = useState<FsNodeDto | null>(null);

  // New Folder dialog
  const [mkdirOpen, setMkdirOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState('');
  const [mkdirProblem, setMkdirProblem] = useState<ProblemDetails | null>(null);

  const mkdirMutation = useMutation({
    mutationFn: (path: string) => mkdirFs({ path }),
    onSuccess: (created) => {
      toast('Folder created', { description: created.path, variant: 'success' });
      setMkdirOpen(false);
      setNewFolderName('');
      setMkdirProblem(null);
      void queryClient.invalidateQueries({ queryKey: ['fs-list'] });
      void queryClient.invalidateQueries({ queryKey: ['admin-usage'] });
    },
    onError: (err) => setMkdirProblem(toProblemDetails(err)),
  });

  const handleMkdirSubmit = (event: FormEvent) => {
    event.preventDefault();
    setMkdirProblem(null);
    const trimmed = newFolderName.trim();
    if (!trimmed) {
      setMkdirProblem({
        type: 'about:blank',
        title: 'Validation Error',
        status: 400,
        code: 'validation_error',
        detail: 'Folder name is required.',
        retryable: false,
      });
      return;
    }
    const target = trimmed.startsWith('/') ? normalizeFsPath(trimmed) : joinFsPath(normalizedPath, trimmed);
    mkdirMutation.mutate(target);
  };

  // Move / Rename dialog
  const [movingNode, setMovingNode] = useState<FsNodeDto | null>(null);
  const [moveTargetPath, setMoveTargetPath] = useState('');
  const [moveOverwrite, setMoveOverwrite] = useState(false);
  const [moveProblem, setMoveProblem] = useState<ProblemDetails | null>(null);

  const openMoveDialog = (node: FsNodeDto) => {
    setMovingNode(node);
    setMoveTargetPath(node.path);
    setMoveOverwrite(false);
    setMoveProblem(null);
  };

  const moveMutation = useMutation({
    mutationFn: () =>
      moveFs({
        from_path: movingNode!.path,
        to_path: normalizeFsPath(moveTargetPath),
        overwrite: moveOverwrite,
      }),
    onSuccess: (moved) => {
      toast('Moved successfully', {
        description: `${movingNode?.path} → ${moved.path}`,
        variant: 'success',
      });
      if (selectedNode?.id === moved.id) {
        setSelectedNode(moved);
      }
      setMovingNode(null);
      void queryClient.invalidateQueries({ queryKey: ['fs-list'] });
    },
    onError: (err) => setMoveProblem(toProblemDetails(err)),
  });

  const handleMoveSubmit = (event: FormEvent) => {
    event.preventDefault();
    setMoveProblem(null);
    if (!movingNode) return;
    const dest = normalizeFsPath(moveTargetPath);
    if (!dest || dest === movingNode.path) {
      setMoveProblem({
        type: 'about:blank',
        title: 'Validation Error',
        status: 400,
        code: 'validation_error',
        detail: 'Destination path must differ from the source path.',
        retryable: false,
      });
      return;
    }
    moveMutation.mutate();
  };

  // Delete dialog
  const [deletingNode, setDeletingNode] = useState<FsNodeDto | null>(null);
  const [deleteRecursive, setDeleteRecursive] = useState(false);
  const [deleteProblem, setDeleteProblem] = useState<ProblemDetails | null>(null);

  const openDeleteDialog = (node: FsNodeDto) => {
    setDeletingNode(node);
    setDeleteRecursive(false);
    setDeleteProblem(null);
  };

  const deleteMutation = useMutation({
    mutationFn: () => deleteFs(deletingNode!.path, deletingNode!.kind === 'dir' && deleteRecursive),
    onSuccess: (res) => {
      toast('Deleted', {
        description: `${res.path} (${res.deleted_nodes} node${res.deleted_nodes === 1 ? '' : 's'})`,
        variant: 'success',
      });
      if (selectedNode?.path === res.path) {
        setSelectedNode(null);
      }
      setDeletingNode(null);
      void queryClient.invalidateQueries({ queryKey: ['fs-list'] });
      void queryClient.invalidateQueries({ queryKey: ['admin-usage'] });
    },
    onError: (err) => setDeleteProblem(toProblemDetails(err)),
  });

  const handleQuickDownload = async (node: FsNodeDto) => {
    try {
      const res = await createDownloadUrl({
        path: node.path,
        disposition: 'attachment',
        filename: node.name,
      });
      const anchor = document.createElement('a');
      anchor.href = res.url;
      anchor.download = node.name;
      anchor.rel = 'noopener noreferrer';
      anchor.target = '_blank';
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
    } catch (err) {
      toast('Download failed', {
        description: toProblemDetails(err).detail ?? 'Could not create download URL.',
        variant: 'error',
      });
    }
  };

  const homePath = session?.home_path ?? '/me';
  const isHomeActive =
    rawPath === '/me' ||
    normalizedPath === homePath ||
    normalizedPath.startsWith(`${homePath}/`);
  const isSharedActive = normalizedPath === '/shared' || normalizedPath.startsWith('/shared/');
  const isPublicActive = normalizedPath === '/public' || normalizedPath.startsWith('/public/');
  const isInternalActive =
    normalizedPath === '/internal' || normalizedPath.startsWith('/internal/');
  const isRootActive = normalizedPath === '/';

  return (
    <div className="space-y-5">
      {/* Top Toolbar: Quick Root Pills + Actions */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant={isHomeActive ? 'default' : 'outline'}
            size="sm"
            onClick={() => navigateTo('/me')}
          >
            <Home className="size-3.5" />
            My Home
          </Button>
          <Button
            type="button"
            variant={isSharedActive ? 'default' : 'outline'}
            size="sm"
            onClick={() => navigateTo('/shared')}
          >
            <Users className="size-3.5" />
            Shared
          </Button>
          <Button
            type="button"
            variant={isPublicActive ? 'default' : 'outline'}
            size="sm"
            onClick={() => navigateTo('/public')}
          >
            <Globe className="size-3.5" />
            Public
          </Button>
          <Button
            type="button"
            variant={isInternalActive ? 'default' : 'outline'}
            size="sm"
            onClick={() => navigateTo('/internal')}
          >
            <Network className="size-3.5" />
            Internal
          </Button>
          <Button
            type="button"
            variant={isRootActive ? 'default' : 'outline'}
            size="sm"
            onClick={() => navigateTo('/')}
          >
            <FolderOpen className="size-3.5" />
            Root
          </Button>
        </div>

        <div className="flex items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void listQuery.refetch()}
            disabled={listQuery.isFetching}
          >
            <RefreshCw className={cn('size-3.5', listQuery.isFetching && 'animate-spin')} />
            Refresh
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={!canWrite}
            title={!canWrite ? 'Write permission required in this directory' : undefined}
            onClick={() => {
              setNewFolderName('');
              setMkdirProblem(null);
              setMkdirOpen(true);
            }}
          >
            <FolderPlus className="size-4" />
            New Folder
          </Button>
        </div>
      </div>

      {/* Breadcrumbs & Effective Permission */}
      <Card className="px-4 py-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <nav
            aria-label="Directory breadcrumbs"
            className="flex min-w-0 flex-wrap items-center gap-1 text-sm"
          >
            {breadcrumbs.map((crumb, index) => {
              const isLast = index === breadcrumbs.length - 1;
              return (
                <Fragment key={crumb.path}>
                  {index > 0 && (
                    <ChevronRight className="size-3.5 shrink-0 text-muted-foreground" />
                  )}
                  <button
                    type="button"
                    onClick={() => navigateTo(crumb.path)}
                    className={cn(
                      'rounded px-1.5 py-0.5 font-mono text-xs transition-colors cursor-pointer',
                      isLast
                        ? 'bg-accent font-semibold text-accent-foreground'
                        : 'text-muted-foreground hover:bg-muted hover:text-foreground',
                    )}
                  >
                    {crumb.label}
                  </button>
                </Fragment>
              );
            })}
          </nav>

          <div className="flex shrink-0 items-center gap-2">
            <span className="hidden text-xs text-muted-foreground sm:inline">Effective access:</span>
            <PermissionBadge permission={effectivePermission} />
          </div>
        </div>
        <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2">
          <p className="font-mono text-[11px] text-muted-foreground">
            Normalized path: <span className="text-foreground">{normalizedPath}</span>
          </p>
          {isPublicActive && (
            <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
              <Badge variant="outline" className="text-[11px]">
                <Globe className="size-3" />
                Anonymous file read
              </Badge>
              <span>
                Single-file anonymous access via unified{' '}
                <code className="font-mono">/v1/fs/*</code> (listing requires auth).
              </span>
            </div>
          )}
          {isInternalActive && (
            <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
              <Badge variant="info" className="text-[11px]">
                <Network className="size-3" />
                Intranet anonymous
              </Badge>
              <span>
                Anonymous browse &amp; download via unified{' '}
                <code className="font-mono">/v1/fs/*</code> on the internal port only.
              </span>
            </div>
          )}
        </div>
      </Card>

      {listQuery.error != null && <ProblemBanner error={listQuery.error} />}

      {/* Direct Presigned PUT Upload Zone */}
      <UploadZone
        targetDir={normalizedPath}
        canWrite={canWrite}
        onUploaded={(node, overwritten) => {
          toast(overwritten ? 'File overwritten' : 'File uploaded', {
            description: node.path,
            variant: 'success',
          });
          void queryClient.invalidateQueries({ queryKey: ['fs-list'] });
          void queryClient.invalidateQueries({ queryKey: ['admin-usage'] });
        }}
      />

      {/* Directory Listing Table */}
      <Card className="overflow-hidden py-0">
        {listQuery.isLoading ? (
          <div className="space-y-3 p-5">
            {Array.from({ length: 5 }).map((_, i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </div>
        ) : sortedNodes.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={FolderOpen}
              title="Directory is empty"
              description={
                canWrite
                  ? 'Upload files above or create a new folder to start organizing content here.'
                  : 'No readable files or folders are visible in this directory.'
              }
              action={
                canWrite ? (
                  <Button
                    type="button"
                    size="sm"
                    onClick={() => {
                      setNewFolderName('');
                      setMkdirProblem(null);
                      setMkdirOpen(true);
                    }}
                  >
                    <FolderPlus className="size-4" />
                    New Folder
                  </Button>
                ) : undefined
              }
            />
          </div>
        ) : (
          <>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-28">Kind</TableHead>
                  <TableHead>Name</TableHead>
                  <TableHead className="w-28 text-right">Size</TableHead>
                  <TableHead className="hidden md:table-cell">Content-Type</TableHead>
                  <TableHead className="hidden sm:table-cell">Updated</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {sortedNodes.map((node) => {
                  const isDir = node.kind === 'dir';
                  const mutateDisabled = !canWrite || node.is_system;
                  const mutateTitle = node.is_system
                    ? 'System directories are protected'
                    : !canWrite
                      ? 'Write permission required'
                      : undefined;

                  return (
                    <TableRow key={node.id}>
                      <TableCell>
                        <NodeKindBadge kind={node.kind} isSystem={node.is_system} />
                      </TableCell>
                      <TableCell>
                        <button
                          type="button"
                          onClick={() => (isDir ? navigateTo(node.path) : setSelectedNode(node))}
                          className="flex items-center gap-2 text-left font-medium hover:underline cursor-pointer"
                        >
                          {isDir ? (
                            <Folder className="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
                          ) : (
                            <FileText className="size-4 shrink-0 text-muted-foreground" />
                          )}
                          <span className="truncate">{node.name}</span>
                          {node.is_system && <SystemLockBadge />}
                        </button>
                      </TableCell>
                      <TableCell className="text-right font-mono text-xs tabular-nums text-muted-foreground">
                        {isDir ? '—' : formatBytes(node.size_bytes)}
                      </TableCell>
                      <TableCell className="hidden max-w-52 truncate font-mono text-xs text-muted-foreground md:table-cell">
                        {isDir ? '—' : normalizeBaseMime(node.content_type) || 'application/octet-stream'}
                      </TableCell>
                      <TableCell className="hidden whitespace-nowrap text-xs text-muted-foreground sm:table-cell">
                        {formatRelativeTime(node.updated_at)}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center justify-end gap-1">
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-sm"
                            title="Inspect details"
                            onClick={() => setSelectedNode(node)}
                          >
                            <Eye className="size-3.5" />
                          </Button>
                          {!isDir && (
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-sm"
                              title="Download"
                              onClick={() => void handleQuickDownload(node)}
                            >
                              <Download className="size-3.5" />
                            </Button>
                          )}
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-sm"
                            disabled={mutateDisabled}
                            title={mutateTitle ?? 'Move / Rename'}
                            onClick={() => openMoveDialog(node)}
                          >
                            <Move className="size-3.5" />
                          </Button>
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-sm"
                            disabled={mutateDisabled}
                            title={mutateTitle ?? 'Delete'}
                            onClick={() => openDeleteDialog(node)}
                            className="text-destructive hover:text-destructive disabled:text-muted-foreground"
                          >
                            <Trash2 className="size-3.5" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>

            {(cursorStack.length > 1 || listQuery.data?.page.has_more) && (
              <div className="flex items-center justify-between border-t px-4 py-3 text-xs text-muted-foreground">
                <span>Page {cursorStack.length}</span>
                <div className="flex items-center gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={cursorStack.length <= 1}
                    onClick={() =>
                      setCursorState({
                        path: rawPath,
                        stack: cursorStack.length > 1 ? cursorStack.slice(0, -1) : [undefined],
                      })
                    }
                  >
                    <ChevronLeft className="size-3.5" />
                    Previous
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={!listQuery.data?.page.has_more || !listQuery.data?.page.next_cursor}
                    onClick={() => {
                      const next = listQuery.data?.page.next_cursor;
                      if (next) {
                        setCursorState({
                          path: rawPath,
                          stack: [...cursorStack, next],
                        });
                      }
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

      {/* New Folder Dialog */}
      <Dialog open={mkdirOpen} onOpenChange={setMkdirOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>New Folder</DialogTitle>
            <DialogDescription>
              Create a directory inside <code className="font-mono">{normalizedPath}</code> (missing
              parent segments are created automatically).
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleMkdirSubmit} className="space-y-4">
            {mkdirProblem && <ProblemBanner problem={mkdirProblem} />}
            <div className="space-y-1.5">
              <Label htmlFor="mkdir-name">Folder name or path</Label>
              <Input
                id="mkdir-name"
                value={newFolderName}
                onChange={(e) => setNewFolderName(e.target.value)}
                placeholder="e.g. invoices or 2026/q4"
                className="font-mono text-xs"
                autoFocus
                required
              />
            </div>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setMkdirOpen(false)}
                disabled={mkdirMutation.isPending}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={mkdirMutation.isPending}>
                {mkdirMutation.isPending && <Loader2 className="size-4 animate-spin" />}
                Create
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Move / Rename Dialog */}
      <Dialog
        open={Boolean(movingNode)}
        onOpenChange={(open) => {
          if (!open) setMovingNode(null);
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Move / Rename</DialogTitle>
            <DialogDescription>
              Atomic PostgreSQL rename for{' '}
              <code className="font-mono break-all">{movingNode?.path}</code> (zero object-storage
              copy).
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleMoveSubmit} className="space-y-4">
            {moveProblem && <ProblemBanner problem={moveProblem} />}
            <div className="space-y-1.5">
              <Label htmlFor="move-dest">Destination path</Label>
              <Input
                id="move-dest"
                value={moveTargetPath}
                onChange={(e) => setMoveTargetPath(e.target.value)}
                className="font-mono text-xs"
                autoFocus
                required
              />
            </div>
            {movingNode?.kind === 'file' && (
              <label className="flex cursor-pointer items-center gap-2 text-xs">
                <Checkbox
                  checked={moveOverwrite}
                  onCheckedChange={(checked) => setMoveOverwrite(checked === true)}
                />
                <span>Overwrite if destination file already exists</span>
              </label>
            )}
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setMovingNode(null)}
                disabled={moveMutation.isPending}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={moveMutation.isPending}>
                {moveMutation.isPending && <Loader2 className="size-4 animate-spin" />}
                Move
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Delete Dialog */}
      <Dialog
        open={Boolean(deletingNode)}
        onOpenChange={(open) => {
          if (!open) setDeletingNode(null);
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>
              Delete {deletingNode?.kind === 'dir' ? 'directory' : 'file'}?
            </DialogTitle>
            <DialogDescription>
              <code className="font-mono break-all">{deletingNode?.path}</code> will be removed and
              its underlying storage scheduled for async hard deletion.
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4">
            {deleteProblem && <ProblemBanner problem={deleteProblem} />}

            {deletingNode?.kind === 'dir' && (
              <div className="space-y-3">
                <Alert variant="warning">
                  <AlertTitle>Non-empty directory protection</AlertTitle>
                  <AlertDescription>
                    Deleting a non-empty folder requires enabling recursive delete, which removes
                    all nested files and subdirectories permanently.
                  </AlertDescription>
                </Alert>
                <label className="flex cursor-pointer items-center gap-2 text-sm">
                  <Checkbox
                    checked={deleteRecursive}
                    onCheckedChange={(checked) => setDeleteRecursive(checked === true)}
                  />
                  <span>Delete recursively (include all children)</span>
                </label>
              </div>
            )}
          </div>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => setDeletingNode(null)}
              disabled={deleteMutation.isPending}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="destructive"
              onClick={() => deleteMutation.mutate()}
              disabled={deleteMutation.isPending}
            >
              {deleteMutation.isPending && <Loader2 className="size-4 animate-spin" />}
              Delete
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Node Metadata & Safe Preview Sheet */}
      <NodeDetailSheet node={selectedNode} onClose={() => setSelectedNode(null)} />
    </div>
  );
}
