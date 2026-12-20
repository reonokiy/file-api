import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ChevronLeft,
  ChevronRight,
  Download,
  Eye,
  Files,
  Pencil,
  RefreshCw,
  Search,
  Trash2,
} from 'lucide-react';
import { createDownloadUrl, deleteFile, listBuckets, listFiles } from '@/api/endpoints';
import { toProblemDetails } from '@/api/client';
import type { BucketId, FileDto, FileStatus } from '@/api/types';
import { formatBytes, formatRelativeTime } from '@/lib/format';
import { useToast } from '@/context/ToastContext';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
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
import { Skeleton } from '@/components/ui/skeleton';
import { ProblemBanner } from '@/components/ProblemBanner';
import { ChecksumBadge, FileStatusBadge } from '@/components/StatusBadges';
import { EmptyState } from '@/components/EmptyState';
import { UploadZone } from '@/components/UploadZone';
import { FilePreviewModal } from '@/components/FilePreviewModal';
import { FileEditDrawer } from '@/components/FileEditDrawer';
import { ConfirmDialog } from '@/components/ConfirmDialog';

const ALL_VALUE = '__all__';

export function FilesPage() {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [bucketFilter, setBucketFilter] = useState<string>(ALL_VALUE);
  const [statusFilter, setStatusFilter] = useState<string>(ALL_VALUE);
  const [prefixInput, setPrefixInput] = useState('');
  const [appliedPrefix, setAppliedPrefix] = useState('');
  const [cursorStack, setCursorStack] = useState<(string | undefined)[]>([undefined]);

  const [previewFile, setPreviewFile] = useState<FileDto | null>(null);
  const [editingFile, setEditingFile] = useState<FileDto | null>(null);
  const [deletingFile, setDeletingFile] = useState<FileDto | null>(null);

  const currentCursor = cursorStack[cursorStack.length - 1];

  const bucketsQuery = useQuery({
    queryKey: ['buckets'],
    queryFn: () => listBuckets({ limit: 100 }),
  });

  const buckets = bucketsQuery.data?.data ?? [];
  const bucketMap = new Map(buckets.map((b) => [b.id, b]));

  const filesQuery = useQuery({
    queryKey: ['files', bucketFilter, statusFilter, appliedPrefix, currentCursor],
    queryFn: () =>
      listFiles({
        bucket_id: bucketFilter === ALL_VALUE ? undefined : bucketFilter,
        status: statusFilter === ALL_VALUE ? undefined : (statusFilter as FileStatus),
        prefix: appliedPrefix || undefined,
        limit: 25,
        cursor: currentCursor,
      }),
  });

  const deleteMutation = useMutation({
    mutationFn: (file: FileDto) => deleteFile(file.id),
    onSuccess: (_res, file) => {
      toast('Deletion queued (202 Accepted)', {
        description: `${file.filename} transitioned to deleting for async hard deletion.`,
        variant: 'success',
      });
      setDeletingFile(null);
      void queryClient.invalidateQueries({ queryKey: ['files'] });
      void queryClient.invalidateQueries({ queryKey: ['admin-usage'] });
    },
    onError: (err) => {
      toast('Delete failed', {
        description: toProblemDetails(err).detail,
        variant: 'error',
      });
    },
  });

  const handleDownload = async (file: FileDto) => {
    try {
      const res = await createDownloadUrl(file.id, {
        disposition: 'attachment',
        ttl_seconds: 300,
        filename: file.filename,
      });
      window.open(res.url, '_blank', 'noopener,noreferrer');
      if (res.delivery) {
        toast(`Opened signed link (${res.delivery})`, {
          description: `URL expires shortly for ${file.filename}.`,
          variant: 'info',
        });
      }
    } catch (err) {
      toast('Unable to create download URL', {
        description: toProblemDetails(err).detail,
        variant: 'error',
      });
    }
  };

  const resetPagination = () => setCursorStack([undefined]);

  const applySearch = () => {
    setAppliedPrefix(prefixInput.trim());
    resetPagination();
  };

  const files = filesQuery.data?.data ?? [];
  const pageMeta = filesQuery.data?.page;
  const defaultUploadBucketId = (
    bucketFilter !== ALL_VALUE ? bucketFilter : buckets[0]?.id ?? ''
  ) as BucketId | '';

  return (
    <div className="space-y-6">
      <UploadZone
        buckets={buckets}
        defaultBucketId={defaultUploadBucketId}
        onUploaded={(created) => {
          toast('Upload completed', {
            description: `${created.filename} is now ready.`,
            variant: 'success',
          });
          void queryClient.invalidateQueries({ queryKey: ['files'] });
          void queryClient.invalidateQueries({ queryKey: ['admin-usage'] });
        }}
      />

      {/* Filter Bar */}
      <Card className="py-4">
        <CardContent className="flex flex-wrap items-center gap-3 px-4">
          <div className="w-full sm:w-48">
            <Select
              value={bucketFilter}
              onValueChange={(value) => {
                setBucketFilter(value);
                resetPagination();
              }}
            >
              <SelectTrigger>
                <SelectValue placeholder="All buckets" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ALL_VALUE}>All buckets</SelectItem>
                {buckets.map((bucket) => (
                  <SelectItem key={bucket.id} value={bucket.id}>
                    {bucket.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="w-full sm:w-36">
            <Select
              value={statusFilter}
              onValueChange={(value) => {
                setStatusFilter(value);
                resetPagination();
              }}
            >
              <SelectTrigger>
                <SelectValue placeholder="All statuses" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ALL_VALUE}>All statuses</SelectItem>
                <SelectItem value="ready">ready</SelectItem>
                <SelectItem value="pending">pending</SelectItem>
                <SelectItem value="deleting">deleting</SelectItem>
                <SelectItem value="deleted">deleted</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <form
            className="flex min-w-52 flex-1 items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              applySearch();
            }}
          >
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={prefixInput}
                onChange={(e) => setPrefixInput(e.target.value)}
                placeholder="Filter by virtual path prefix…"
                className="pl-8 font-mono text-xs"
              />
            </div>
            <Button type="submit" variant="secondary" size="sm">
              Filter
            </Button>
          </form>

          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void filesQuery.refetch()}
            disabled={filesQuery.isFetching}
          >
            <RefreshCw className={`size-3.5 ${filesQuery.isFetching ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
        </CardContent>
      </Card>

      {filesQuery.error != null && <ProblemBanner error={filesQuery.error} />}

      {/* Files Table */}
      <Card className="py-0 overflow-hidden">
        {filesQuery.isLoading ? (
          <div className="space-y-3 p-5">
            {Array.from({ length: 5 }).map((_, i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </div>
        ) : files.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={Files}
              title="No files found"
              description="Upload a file above or adjust your bucket, status, or path prefix filters."
            />
          </div>
        ) : (
          <>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>File</TableHead>
                  <TableHead>Bucket</TableHead>
                  <TableHead>MIME Type</TableHead>
                  <TableHead className="text-right">Size</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Checksum</TableHead>
                  <TableHead>Created</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {files.map((file) => (
                  <TableRow key={file.id}>
                    <TableCell className="max-w-64">
                      <div className="min-w-0">
                        <p className="truncate font-medium">{file.filename}</p>
                        <p className="truncate font-mono text-[11px] text-muted-foreground">
                          {file.path || file.id}
                        </p>
                      </div>
                    </TableCell>
                    <TableCell className="text-xs">
                      <span className="font-medium">
                        {bucketMap.get(file.bucket_id)?.name ?? file.bucket_id}
                      </span>
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      {file.content_type}
                    </TableCell>
                    <TableCell className="text-right font-mono text-xs tabular-nums">
                      {formatBytes(file.size_bytes)}
                    </TableCell>
                    <TableCell>
                      <FileStatusBadge status={file.status} />
                    </TableCell>
                    <TableCell>
                      <ChecksumBadge verified={file.checksum_verified} />
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {formatRelativeTime(file.created_at)}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex items-center justify-end gap-1">
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-sm"
                          title="Safe preview"
                          disabled={file.status !== 'ready'}
                          onClick={() => setPreviewFile(file)}
                        >
                          <Eye className="size-4" />
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-sm"
                          title="Open signed download link"
                          disabled={file.status !== 'ready'}
                          onClick={() => void handleDownload(file)}
                        >
                          <Download className="size-4" />
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-sm"
                          title="Edit metadata"
                          disabled={file.status === 'deleted' || file.status === 'deleting'}
                          onClick={() => setEditingFile(file)}
                        >
                          <Pencil className="size-4" />
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-sm"
                          title="Delete file (202 async)"
                          disabled={file.status === 'deleted' || file.status === 'deleting'}
                          onClick={() => setDeletingFile(file)}
                          className="text-destructive hover:text-destructive"
                        >
                          <Trash2 className="size-4" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>

            <div className="flex items-center justify-between border-t px-4 py-3 text-xs text-muted-foreground">
              <span>
                Page {cursorStack.length} · {files.length} item{files.length === 1 ? '' : 's'}
              </span>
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
                  disabled={!pageMeta?.has_more || !pageMeta?.next_cursor}
                  onClick={() => {
                    if (pageMeta?.next_cursor) {
                      setCursorStack((prev) => [...prev, pageMeta.next_cursor]);
                    }
                  }}
                >
                  Next
                  <ChevronRight className="size-3.5" />
                </Button>
              </div>
            </div>
          </>
        )}
      </Card>

      <FilePreviewModal
        file={previewFile}
        onOpenChange={(open) => {
          if (!open) setPreviewFile(null);
        }}
      />

      <FileEditDrawer
        file={editingFile}
        onOpenChange={(open) => {
          if (!open) setEditingFile(null);
        }}
        onSaved={(updated) => {
          toast('Metadata updated', {
            description: `${updated.filename} saved (v${updated.version}).`,
            variant: 'success',
          });
          void queryClient.invalidateQueries({ queryKey: ['files'] });
        }}
      />

      <ConfirmDialog
        open={Boolean(deletingFile)}
        onOpenChange={(open) => {
          if (!open) setDeletingFile(null);
        }}
        title="Delete file?"
        description={
          deletingFile
            ? `This submits an asynchronous hard delete (HTTP 202) for "${deletingFile.filename}", evicting cache immediately and removing all B2 versions via the worker queue.`
            : ''
        }
        confirmLabel="Queue hard delete"
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (deletingFile) deleteMutation.mutate(deletingFile);
        }}
      />
    </div>
  );
}
