import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Database, Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { deleteBucket, listBuckets } from '@/api/endpoints';
import { toProblemDetails } from '@/api/client';
import type { BucketDto } from '@/api/types';
import { formatBytes, formatDurationSeconds } from '@/lib/format';
import { useToast } from '@/context/ToastContext';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Skeleton } from '@/components/ui/skeleton';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { ProblemBanner } from '@/components/ProblemBanner';
import { VisibilityBadge } from '@/components/StatusBadges';
import { EmptyState } from '@/components/EmptyState';
import { BucketModal } from '@/components/BucketModal';
import { ConfirmDialog } from '@/components/ConfirmDialog';

export function BucketsPage() {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<BucketDto | null>(null);
  const [deleting, setDeleting] = useState<BucketDto | null>(null);

  const bucketsQuery = useQuery({
    queryKey: ['buckets'],
    queryFn: () => listBuckets({ limit: 100 }),
  });

  const deleteMutation = useMutation({
    mutationFn: (bucket: BucketDto) => deleteBucket(bucket.id, bucket.version),
    onSuccess: (_res, bucket) => {
      toast('Bucket deleted', {
        description: `${bucket.name} was removed.`,
        variant: 'success',
      });
      setDeleting(null);
      void queryClient.invalidateQueries({ queryKey: ['buckets'] });
      void queryClient.invalidateQueries({ queryKey: ['admin-usage'] });
    },
    onError: (err) => {
      toast('Unable to delete bucket', {
        description: toProblemDetails(err).detail,
        variant: 'error',
      });
    },
  });

  const buckets = bucketsQuery.data?.data ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-muted-foreground">
          Logical buckets enforce upload size caps, allowed MIME types, default TTL, and path
          uniqueness over pooled physical B2 buckets.
        </p>
        <div className="flex items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void bucketsQuery.refetch()}
            disabled={bucketsQuery.isFetching}
          >
            <RefreshCw className={`size-3.5 ${bucketsQuery.isFetching ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
          <Button
            type="button"
            size="sm"
            onClick={() => {
              setEditing(null);
              setModalOpen(true);
            }}
          >
            <Plus className="size-4" />
            Create Bucket
          </Button>
        </div>
      </div>

      {bucketsQuery.error != null && <ProblemBanner error={bucketsQuery.error} />}

      <Card className="py-0 overflow-hidden">
        {bucketsQuery.isLoading ? (
          <div className="space-y-3 p-5">
            {Array.from({ length: 3 }).map((_, i) => (
              <Skeleton key={i} className="h-12 w-full" />
            ))}
          </div>
        ) : buckets.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={Database}
              title="No logical buckets"
              description="Create your first bucket to start accepting direct Presigned PUT uploads."
              action={
                <Button
                  type="button"
                  size="sm"
                  onClick={() => {
                    setEditing(null);
                    setModalOpen(true);
                  }}
                >
                  <Plus className="size-4" />
                  Create Bucket
                </Button>
              }
            />
          </div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Bucket</TableHead>
                <TableHead>Visibility</TableHead>
                <TableHead>Max File Size</TableHead>
                <TableHead>Allowed MIME Types</TableHead>
                <TableHead>Policies</TableHead>
                <TableHead>Version</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {buckets.map((bucket) => (
                <TableRow key={bucket.id}>
                  <TableCell>
                    <div>
                      <p className="font-medium">{bucket.name}</p>
                      <p className="font-mono text-[11px] text-muted-foreground">
                        {bucket.id} · {bucket.region}
                      </p>
                    </div>
                  </TableCell>
                  <TableCell>
                    <VisibilityBadge visibility={bucket.visibility} />
                  </TableCell>
                  <TableCell className="font-mono text-xs tabular-nums">
                    {formatBytes(bucket.max_file_bytes)}
                  </TableCell>
                  <TableCell>
                    {bucket.allowed_mime_types && bucket.allowed_mime_types.length > 0 ? (
                      <div className="flex max-w-52 flex-wrap gap-1">
                        {bucket.allowed_mime_types.map((mime) => (
                          <Badge key={mime} variant="outline" className="font-mono text-[11px]">
                            {mime}
                          </Badge>
                        ))}
                      </div>
                    ) : (
                      <span className="text-xs text-muted-foreground">Any MIME</span>
                    )}
                  </TableCell>
                  <TableCell>
                    <div className="flex flex-wrap gap-1">
                      <Badge variant="secondary" className="text-[11px]">
                        TTL: {formatDurationSeconds(bucket.default_ttl_seconds)}
                      </Badge>
                      {bucket.path_uniqueness && (
                        <Badge variant="info" className="text-[11px]">
                          unique path
                        </Badge>
                      )}
                      {bucket.cors_origins.length > 0 && (
                        <Badge variant="outline" className="text-[11px]">
                          {bucket.cors_origins.length} CORS
                        </Badge>
                      )}
                    </div>
                  </TableCell>
                  <TableCell className="font-mono text-xs text-muted-foreground">
                    v{bucket.version}
                  </TableCell>
                  <TableCell className="text-right">
                    <div className="flex items-center justify-end gap-1">
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-sm"
                        title="Edit bucket policy"
                        onClick={() => {
                          setEditing(bucket);
                          setModalOpen(true);
                        }}
                      >
                        <Pencil className="size-4" />
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-sm"
                        title="Delete empty bucket"
                        onClick={() => setDeleting(bucket)}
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
        )}
      </Card>

      <BucketModal
        open={modalOpen}
        editing={editing}
        onOpenChange={setModalOpen}
        onSaved={(saved) => {
          toast(editing ? 'Bucket updated' : 'Bucket created', {
            description: `${saved.name} (v${saved.version}) saved.`,
            variant: 'success',
          });
          void queryClient.invalidateQueries({ queryKey: ['buckets'] });
          void queryClient.invalidateQueries({ queryKey: ['admin-usage'] });
        }}
      />

      <ConfirmDialog
        open={Boolean(deleting)}
        onOpenChange={(open) => {
          if (!open) setDeleting(null);
        }}
        title="Delete bucket?"
        description={
          deleting
            ? `Only empty buckets can be deleted (non-empty buckets return HTTP 409). Delete "${deleting.name}"?`
            : ''
        }
        confirmLabel="Delete bucket"
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (deleting) deleteMutation.mutate(deleting);
        }}
      />
    </div>
  );
}
