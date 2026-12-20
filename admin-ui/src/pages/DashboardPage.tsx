import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  Database,
  Files,
  HardDrive,
  KeyRound,
  RefreshCw,
  Terminal,
  Zap,
} from 'lucide-react';
import { getAdminUsage, getHealthReady, listBuckets, listJobs } from '@/api/endpoints';
import { formatBytes, formatDateTime, formatPercent } from '@/lib/format';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Progress } from '@/components/ui/progress';
import { Skeleton } from '@/components/ui/skeleton';
import { ProblemBanner } from '@/components/ProblemBanner';
import { HealthBadge } from '@/components/StatusBadges';
import { CopyButton } from '@/components/CopyButton';

export function DashboardPage() {
  const usageQuery = useQuery({
    queryKey: ['admin-usage'],
    queryFn: getAdminUsage,
    refetchInterval: 15_000,
  });

  const healthQuery = useQuery({
    queryKey: ['health-ready'],
    queryFn: getHealthReady,
    refetchInterval: 15_000,
  });

  const jobsQuery = useQuery({
    queryKey: ['admin-jobs-summary'],
    queryFn: () => listJobs({ limit: 100 }),
    refetchInterval: 15_000,
  });

  const bucketsQuery = useQuery({
    queryKey: ['buckets-snippet'],
    queryFn: () => listBuckets({ limit: 1 }),
  });

  const apiBase = useMemo(() => {
    const configured = import.meta.env.VITE_API_BASE_URL as string | undefined;
    return (configured || window.location.origin).replace(/\/+$/, '');
  }, []);

  const firstBucketId = bucketsQuery.data?.data[0]?.id ?? 'bkt_YOUR_BUCKET_ID';

  const curlSnippet = useMemo(
    () =>
      `# 1. Initialize direct Presigned PUT upload (returns staging URL & headers)
RESP=$(curl -sS -X POST "${apiBase}/v1/uploads" \\
  -H "Authorization: Bearer fapi_live_YOUR_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"bucket_id":"${firstBucketId}","filename":"hello.txt","content_type":"text/plain","size_bytes":12}')
UPLOAD_ID=$(echo "$RESP" | jq -r '.upload_id')
PUT_URL=$(echo "$RESP" | jq -r '.upload.url')

# 2. Upload bytes directly to B2 / RustFS (do NOT send Content-Length manually in browsers)
curl -sS -X PUT "$PUT_URL" -H "Content-Type: text/plain" --data-binary "hello world\\n"

# 3. Verify & promote staging/ object to immutable key
curl -sS -X POST "${apiBase}/v1/uploads/\${UPLOAD_ID}/complete" \\
  -H "Authorization: Bearer fapi_live_YOUR_API_KEY" \\
  -H "Content-Type: application/json" -d '{}'`,
    [apiBase, firstBucketId],
  );

  const jobCounts = useMemo(() => {
    const counts = { pending: 0, running: 0, done: 0, dead: 0 };
    for (const job of jobsQuery.data?.data ?? []) {
      counts[job.status] = (counts[job.status] ?? 0) + 1;
    }
    return counts;
  }, [jobsQuery.data]);

  const usage = usageQuery.data;
  const quota = usage?.quota;
  const cache = usage?.cache;

  const totalQuotaBytes = quota?.quota_bytes ?? 0;
  const usedBytes = quota?.used_bytes ?? 0;
  const reservedBytes = quota?.reserved_bytes ?? 0;
  const freeBytes = Math.max(0, totalQuotaBytes - usedBytes - reservedBytes);

  const usedPct = totalQuotaBytes > 0 ? Math.min(100, (usedBytes / totalQuotaBytes) * 100) : 0;
  const reservedPct =
    totalQuotaBytes > 0
      ? Math.min(100 - usedPct, (reservedBytes / totalQuotaBytes) * 100)
      : 0;

  const totalLookups = (cache?.hits ?? 0) + (cache?.misses ?? 0);
  const hitRatePct = totalLookups > 0 ? ((cache?.hits ?? 0) / totalLookups) * 100 : 0;

  const dbOk = healthQuery.data?.db === 'ok' || healthQuery.data?.status === 'ok' || healthQuery.data?.status === 'ready';
  const storageOk =
    healthQuery.data?.storage === 'ok' ||
    (!healthQuery.data?.storage && (healthQuery.data?.status === 'ok' || healthQuery.data?.status === 'ready'));

  const handleRefresh = () => {
    void usageQuery.refetch();
    void healthQuery.refetch();
    void jobsQuery.refetch();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <HealthBadge
            ok={Boolean(healthQuery.data && (healthQuery.data.status === 'ok' || healthQuery.data.status === 'ready'))}
            label={`API: ${healthQuery.data?.status ?? (healthQuery.isLoading ? 'checking' : 'unreachable')}`}
          />
          <HealthBadge ok={dbOk} label={`DB: ${healthQuery.data?.db ?? (dbOk ? 'ok' : 'unknown')}`} />
          <HealthBadge
            ok={storageOk}
            label={`B2 Storage: ${healthQuery.data?.storage ?? (storageOk ? 'ok' : 'unknown')}`}
          />
        </div>

        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={handleRefresh}
          disabled={usageQuery.isFetching}
        >
          <RefreshCw className={`size-3.5 ${usageQuery.isFetching ? 'animate-spin' : ''}`} />
          Refresh
        </Button>
      </div>

      {usageQuery.error != null && <ProblemBanner error={usageQuery.error} />}
      {healthQuery.error != null && <ProblemBanner error={healthQuery.error} />}

      {/* Top KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card className="py-5 gap-3">
          <CardHeader className="px-5 pb-0">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <Files className="size-3.5" />
              Active Files
            </CardDescription>
            <CardTitle className="text-2xl tabular-nums">
              {usageQuery.isLoading ? (
                <Skeleton className="h-7 w-16" />
              ) : (
                quota?.file_count.toLocaleString()
              )}
            </CardTitle>
          </CardHeader>
          <CardContent className="px-5 text-xs text-muted-foreground tabular-nums">
            {quota?.quota_file_count
              ? `Limit: ${quota.quota_file_count.toLocaleString()} files`
              : 'No file count limit configured'}
          </CardContent>
        </Card>

        <Card className="py-5 gap-3">
          <CardHeader className="px-5 pb-0">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <HardDrive className="size-3.5" />
              Pending Uploads
            </CardDescription>
            <CardTitle className="text-2xl tabular-nums">
              {usageQuery.isLoading ? (
                <Skeleton className="h-7 w-20" />
              ) : (
                <>
                  {quota?.reserved_file_count ?? 0}
                  <span className="ml-1 text-sm font-normal text-muted-foreground">
                    / {quota?.max_concurrent_pending_uploads ?? 0}
                  </span>
                </>
              )}
            </CardTitle>
          </CardHeader>
          <CardContent className="px-5 text-xs text-muted-foreground tabular-nums">
            {formatBytes(reservedBytes)} reserved · {quota?.deleting_file_count ?? 0} deleting
          </CardContent>
        </Card>

        <Card className="py-5 gap-3">
          <CardHeader className="px-5 pb-0">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <Database className="size-3.5" />
              Logical Buckets
            </CardDescription>
            <CardTitle className="text-2xl tabular-nums">
              {usageQuery.isLoading ? (
                <Skeleton className="h-7 w-12" />
              ) : (
                usage?.bucket_count ?? 0
              )}
            </CardTitle>
          </CardHeader>
          <CardContent className="px-5 text-xs text-muted-foreground tabular-nums">
            Max file size: {formatBytes(quota?.quota_max_file_bytes ?? 0)}
          </CardContent>
        </Card>

        <Card className="py-5 gap-3">
          <CardHeader className="px-5 pb-0">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <KeyRound className="size-3.5" />
              Active API Keys
            </CardDescription>
            <CardTitle className="text-2xl tabular-nums">
              {usageQuery.isLoading ? (
                <Skeleton className="h-7 w-12" />
              ) : (
                usage?.active_api_key_count ?? 0
              )}
            </CardTitle>
          </CardHeader>
          <CardContent className="px-5 text-xs text-muted-foreground">
            Updated {formatDateTime(quota?.updated_at)}
          </CardContent>
        </Card>
      </div>

      {/* Quota Allocation Card */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Storage Quota Allocation</CardTitle>
          <CardDescription>
            Atomic PostgreSQL ledger tracking committed objects, reserved in-flight uploads, and
            remaining capacity.
          </CardDescription>
          <CardAction>
            <Badge variant="outline" className="font-mono tabular-nums">
              {formatBytes(usedBytes + reservedBytes)} / {formatBytes(totalQuotaBytes)}
            </Badge>
          </CardAction>
        </CardHeader>
        <CardContent className="space-y-4">
          {usageQuery.isLoading ? (
            <Skeleton className="h-4 w-full rounded-full" />
          ) : (
            <div
              className="flex h-3.5 w-full overflow-hidden rounded-full bg-muted"
              role="progressbar"
              aria-label="Storage quota utilization"
            >
              <div
                className="h-full bg-primary transition-all duration-300"
                style={{ width: `${usedPct}%` }}
                title={`Used: ${formatBytes(usedBytes)}`}
              />
              <div
                className="h-full bg-amber-500 transition-all duration-300"
                style={{ width: `${reservedPct}%` }}
                title={`Reserved: ${formatBytes(reservedBytes)}`}
              />
            </div>
          )}

          <div className="grid gap-3 sm:grid-cols-4 text-xs">
            <div className="flex items-center gap-2 rounded-lg border p-3">
              <span className="size-2.5 shrink-0 rounded-full bg-primary" />
              <div className="min-w-0">
                <p className="text-muted-foreground">Used</p>
                <p className="font-semibold tabular-nums">
                  {formatBytes(usedBytes)} ({formatPercent(usedBytes, totalQuotaBytes)})
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2 rounded-lg border p-3">
              <span className="size-2.5 shrink-0 rounded-full bg-amber-500" />
              <div className="min-w-0">
                <p className="text-muted-foreground">Reserved</p>
                <p className="font-semibold tabular-nums">
                  {formatBytes(reservedBytes)} ({formatPercent(reservedBytes, totalQuotaBytes)})
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2 rounded-lg border p-3">
              <span className="size-2.5 shrink-0 rounded-full bg-destructive" />
              <div className="min-w-0">
                <p className="text-muted-foreground">Deleting</p>
                <p className="font-semibold tabular-nums">
                  {quota?.deleting_file_count ?? 0} file
                  {(quota?.deleting_file_count ?? 0) === 1 ? '' : 's'} queued
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2 rounded-lg border p-3">
              <span className="size-2.5 shrink-0 rounded-full bg-muted-foreground/30" />
              <div className="min-w-0">
                <p className="text-muted-foreground">Free</p>
                <p className="font-semibold tabular-nums">
                  {formatBytes(freeBytes)} ({formatPercent(freeBytes, totalQuotaBytes)})
                </p>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* foyer Cache + Background Jobs Row */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Zap className="size-4 text-muted-foreground" />
              foyer Hybrid Cache
            </CardTitle>
            <CardDescription>
              Small objects (&le; {formatBytes(cache?.max_object_bytes ?? 4 * 1024 * 1024)}) are
              served from RAM/disk cache; larger files redirect directly to B2.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex items-end justify-between">
              <div>
                <p className="text-xs text-muted-foreground">Cache Hit Rate</p>
                <p className="text-3xl font-semibold tracking-tight tabular-nums">
                  {totalLookups > 0 ? `${hitRatePct.toFixed(1)}%` : '—'}
                </p>
              </div>
              <div className="text-right text-xs text-muted-foreground tabular-nums space-y-0.5">
                <p>{(cache?.hits ?? 0).toLocaleString()} hits</p>
                <p>{(cache?.misses ?? 0).toLocaleString()} misses</p>
              </div>
            </div>

            <Progress value={hitRatePct} />

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="rounded-lg border p-3">
                <p className="text-muted-foreground">In-flight Downloads</p>
                <p className="mt-0.5 font-semibold tabular-nums">
                  {cache?.inflight_downloads ?? 0} / {cache?.max_inflight_downloads ?? 0}
                </p>
              </div>
              <div className="rounded-lg border p-3">
                <p className="text-muted-foreground">Cache Threshold</p>
                <p className="mt-0.5 font-semibold tabular-nums">
                  {formatBytes(cache?.max_object_bytes ?? 0)}
                </p>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Activity className="size-4 text-muted-foreground" />
              Background Job Queue
            </CardTitle>
            <CardDescription>
              PostgreSQL <code className="font-mono">SKIP LOCKED</code> worker queue for hard
              deletes, staging cleanup, and TTL expiry.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {jobsQuery.error != null ? (
              <ProblemBanner error={jobsQuery.error} />
            ) : (
              <>
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <div className="rounded-lg border p-3">
                    <p className="text-xs text-muted-foreground">Pending</p>
                    <p className="mt-1 text-2xl font-semibold tabular-nums">{jobCounts.pending}</p>
                  </div>
                  <div className="rounded-lg border p-3">
                    <p className="text-xs text-muted-foreground">Running</p>
                    <p className="mt-1 text-2xl font-semibold tabular-nums">{jobCounts.running}</p>
                  </div>
                  <div className="rounded-lg border p-3">
                    <p className="text-xs text-muted-foreground">Done</p>
                    <p className="mt-1 text-2xl font-semibold tabular-nums">{jobCounts.done}</p>
                  </div>
                  <div className="rounded-lg border p-3">
                    <p className="text-xs text-muted-foreground">Dead</p>
                    <p className="mt-1 text-2xl font-semibold tabular-nums text-destructive">
                      {jobCounts.dead}
                    </p>
                  </div>
                </div>
                <p className="text-xs text-muted-foreground">
                  {jobsQuery.data?.page.has_more
                    ? 'Counts reflect the 100 most recent jobs. Inspect full history under System.'
                    : `Showing ${jobsQuery.data?.data.length ?? 0} total recent jobs.`}
                </p>
              </>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Quick-Start curl Snippet */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Terminal className="size-4 text-muted-foreground" />
            Quick-Start Upload Snippet
          </CardTitle>
          <CardDescription>
            Standard 3-step Presigned PUT workflow using a scoped API key.
          </CardDescription>
          <CardAction>
            <CopyButton value={curlSnippet} variant="outline" size="sm" label="Copy snippet" />
          </CardAction>
        </CardHeader>
        <CardContent>
          <pre className="overflow-x-auto rounded-lg border bg-muted/50 p-4 font-mono text-xs leading-relaxed">
            {curlSnippet}
          </pre>
        </CardContent>
      </Card>
    </div>
  );
}
