import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { KeyRound, Plus, RefreshCw, ShieldOff } from 'lucide-react';
import { listApiKeys, listBuckets, revokeApiKey } from '@/api/endpoints';
import { toProblemDetails } from '@/api/client';
import type { ApiKeyDto, CreateApiKeyResponse } from '@/api/types';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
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
import { EmptyState } from '@/components/EmptyState';
import { CreateApiKeyModal } from '@/components/CreateApiKeyModal';
import { SecretRevealModal } from '@/components/SecretRevealModal';
import { ConfirmDialog } from '@/components/ConfirmDialog';

export function ApiKeysPage() {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [createOpen, setCreateOpen] = useState(false);
  const [revealed, setRevealed] = useState<CreateApiKeyResponse | null>(null);
  const [revoking, setRevoking] = useState<ApiKeyDto | null>(null);

  const keysQuery = useQuery({
    queryKey: ['api-keys'],
    queryFn: () => listApiKeys({ limit: 100 }),
  });

  const bucketsQuery = useQuery({
    queryKey: ['buckets'],
    queryFn: () => listBuckets({ limit: 100 }),
  });

  const buckets = bucketsQuery.data?.data ?? [];
  const bucketNameMap = new Map(buckets.map((b) => [b.id, b.name]));

  const revokeMutation = useMutation({
    mutationFn: (key: ApiKeyDto) => revokeApiKey(key.id),
    onSuccess: (_res, key) => {
      toast('API key revoked', {
        description: `${key.name} can no longer authenticate requests.`,
        variant: 'success',
      });
      setRevoking(null);
      void queryClient.invalidateQueries({ queryKey: ['api-keys'] });
      void queryClient.invalidateQueries({ queryKey: ['admin-usage'] });
    },
    onError: (err) => {
      toast('Revoke failed', {
        description: toProblemDetails(err).detail,
        variant: 'error',
      });
    },
  });

  const keys = keysQuery.data?.data ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-muted-foreground">
          Scoped Bearer tokens for SDKs and backend services. Secrets are HMAC-hashed and shown only
          once upon creation.
        </p>
        <div className="flex items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void keysQuery.refetch()}
            disabled={keysQuery.isFetching}
          >
            <RefreshCw className={`size-3.5 ${keysQuery.isFetching ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
          <Button type="button" size="sm" onClick={() => setCreateOpen(true)}>
            <Plus className="size-4" />
            Create API Key
          </Button>
        </div>
      </div>

      {keysQuery.error != null && <ProblemBanner error={keysQuery.error} />}

      <Card className="py-0 overflow-hidden">
        {keysQuery.isLoading ? (
          <div className="space-y-3 p-5">
            {Array.from({ length: 4 }).map((_, i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </div>
        ) : keys.length === 0 ? (
          <div className="p-6">
            <EmptyState
              icon={KeyRound}
              title="No API keys yet"
              description="Generate a scoped API key to call /v1/uploads, /v1/files, and /v1/buckets programmatically."
              action={
                <Button type="button" size="sm" onClick={() => setCreateOpen(true)}>
                  <Plus className="size-4" />
                  Create API Key
                </Button>
              }
            />
          </div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name / Prefix</TableHead>
                <TableHead>Scopes</TableHead>
                <TableHead>Restrictions</TableHead>
                <TableHead>Last Used</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="text-right">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {keys.map((key) => {
                const isExpired = key.expires_at ? new Date(key.expires_at) < new Date() : false;
                const isRevoked = Boolean(key.revoked_at);

                return (
                  <TableRow key={key.id} className={isRevoked ? 'opacity-65' : undefined}>
                    <TableCell>
                      <div className="space-y-1">
                        <div className="flex items-center gap-2">
                          <span className="font-medium">{key.name}</span>
                          <Badge variant={key.environment === 'live' ? 'default' : 'warning'}>
                            {key.environment}
                          </Badge>
                        </div>
                        <p className="font-mono text-xs text-muted-foreground">
                          fapi_{key.environment}_{key.prefix}_••••
                        </p>
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="flex max-w-64 flex-wrap gap-1">
                        {key.scopes.map((scope) => (
                          <Badge key={scope} variant="secondary" className="font-mono text-[11px]">
                            {scope}
                          </Badge>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell className="text-xs">
                      <div className="space-y-1">
                        <div>
                          <span className="text-muted-foreground">Buckets: </span>
                          {key.allowed_bucket_ids.includes('*') ? (
                            <Badge variant="outline" className="font-mono text-[11px]">
                              *
                            </Badge>
                          ) : (
                            <span className="font-mono">
                              {key.allowed_bucket_ids
                                .map((id) => bucketNameMap.get(id as `bkt_${string}`) ?? id)
                                .join(', ')}
                            </span>
                          )}
                        </div>
                        {key.allowed_prefixes && key.allowed_prefixes.length > 0 && (
                          <div className="font-mono text-[11px] text-muted-foreground">
                            Prefixes: {key.allowed_prefixes.join(', ')}
                          </div>
                        )}
                        {key.expires_at && (
                          <div className="text-[11px] text-muted-foreground">
                            Expires: {formatDateTime(key.expires_at)}
                          </div>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {key.last_used_at ? formatRelativeTime(key.last_used_at) : 'Never'}
                    </TableCell>
                    <TableCell>
                      {isRevoked ? (
                        <Badge variant="destructive">revoked</Badge>
                      ) : isExpired ? (
                        <Badge variant="warning">expired</Badge>
                      ) : (
                        <Badge variant="success">active</Badge>
                      )}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        disabled={isRevoked}
                        onClick={() => setRevoking(key)}
                        className="text-destructive hover:text-destructive"
                      >
                        <ShieldOff className="size-3.5" />
                        Revoke
                      </Button>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
      </Card>

      <CreateApiKeyModal
        open={createOpen}
        buckets={buckets}
        onOpenChange={setCreateOpen}
        onCreated={(res) => {
          setRevealed(res);
          void queryClient.invalidateQueries({ queryKey: ['api-keys'] });
          void queryClient.invalidateQueries({ queryKey: ['admin-usage'] });
        }}
      />

      <SecretRevealModal created={revealed} onClose={() => setRevealed(null)} />

      <ConfirmDialog
        open={Boolean(revoking)}
        onOpenChange={(open) => {
          if (!open) setRevoking(null);
        }}
        title="Revoke API key?"
        description={
          revoking
            ? `Revoking "${revoking.name}" (${revoking.prefix}) takes effect immediately and cannot be undone.`
            : ''
        }
        confirmLabel="Revoke key"
        loading={revokeMutation.isPending}
        onConfirm={() => {
          if (revoking) revokeMutation.mutate(revoking);
        }}
      />
    </div>
  );
}
