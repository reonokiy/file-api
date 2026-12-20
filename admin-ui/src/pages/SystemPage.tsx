import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity, ChevronLeft, ChevronRight, RefreshCw, ScrollText } from 'lucide-react';
import { listAuditLogs, listJobs } from '@/api/endpoints';
import type { AuditLogDto, JobDto, JobStatus } from '@/api/types';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Skeleton } from '@/components/ui/skeleton';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { ProblemBanner } from '@/components/ProblemBanner';
import { AuditOutcomeBadge, JobStatusBadge } from '@/components/StatusBadges';
import { EmptyState } from '@/components/EmptyState';

const ALL_VALUE = '__all__';

export function SystemPage() {
  const [auditStack, setAuditStack] = useState<(string | undefined)[]>([undefined]);
  const [pathFilterInput, setPathFilterInput] = useState('');
  const [pathFilter, setPathFilter] = useState('');

  const [jobsStack, setJobsStack] = useState<(string | undefined)[]>([undefined]);
  const [jobStatusFilter, setJobStatusFilter] = useState<string>(ALL_VALUE);

  const [selectedAudit, setSelectedAudit] = useState<AuditLogDto | null>(null);
  const [selectedJob, setSelectedJob] = useState<JobDto | null>(null);

  const auditCursor = auditStack[auditStack.length - 1];
  const jobCursor = jobsStack[jobsStack.length - 1];

  const auditQuery = useQuery({
    queryKey: ['audit-logs', pathFilter, auditCursor],
    queryFn: () =>
      listAuditLogs({
        limit: 30,
        cursor: auditCursor,
        resource_path: pathFilter || undefined,
      }),
  });

  const jobsQuery = useQuery({
    queryKey: ['admin-jobs', jobStatusFilter, jobCursor],
    queryFn: () =>
      listJobs({
        status: jobStatusFilter === ALL_VALUE ? undefined : (jobStatusFilter as JobStatus),
        limit: 30,
        cursor: jobCursor,
      }),
    refetchInterval: 10_000,
  });

  const auditLogs = auditQuery.data?.data ?? [];
  const jobs = jobsQuery.data?.data ?? [];

  return (
    <div className="space-y-6">
      <Tabs defaultValue="audit">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <TabsList>
            <TabsTrigger value="audit">
              <ScrollText className="size-3.5" />
              Audit Logs
            </TabsTrigger>
            <TabsTrigger value="jobs">
              <Activity className="size-3.5" />
              Jobs
            </TabsTrigger>
          </TabsList>

          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                void auditQuery.refetch();
                void jobsQuery.refetch();
              }}
              disabled={auditQuery.isFetching || jobsQuery.isFetching}
            >
              <RefreshCw
                className={`size-3.5 ${auditQuery.isFetching || jobsQuery.isFetching ? 'animate-spin' : ''}`}
              />
              Refresh
            </Button>
          </div>
        </div>

        {/* Audit Logs Tab */}
        <TabsContent value="audit" className="space-y-4">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setPathFilter(pathFilterInput.trim());
              setAuditStack([undefined]);
            }}
            className="flex flex-wrap items-center gap-2"
          >
            <Input
              value={pathFilterInput}
              onChange={(e) => setPathFilterInput(e.target.value)}
              placeholder="Filter by resource_path (e.g. /shared)"
              className="w-72 font-mono text-xs"
            />
            <Button type="submit" variant="outline" size="sm">
              Filter
            </Button>
            {pathFilter && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => {
                  setPathFilterInput('');
                  setPathFilter('');
                  setAuditStack([undefined]);
                }}
              >
                Clear
              </Button>
            )}
          </form>

          {auditQuery.error != null && <ProblemBanner error={auditQuery.error} />}

          <Card className="overflow-hidden py-0">
            {auditQuery.isLoading ? (
              <div className="space-y-3 p-5">
                {Array.from({ length: 6 }).map((_, i) => (
                  <Skeleton key={i} className="h-9 w-full" />
                ))}
              </div>
            ) : auditLogs.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  icon={ScrollText}
                  title="No audit events found"
                  description="VFS operations, auth events, API key changes, and ACL mutations appear here."
                />
              </div>
            ) : (
              <>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Time</TableHead>
                      <TableHead>Action</TableHead>
                      <TableHead>Outcome</TableHead>
                      <TableHead>Actor</TableHead>
                      <TableHead>Resource Path</TableHead>
                      <TableHead className="text-right">Details</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {auditLogs.map((entry) => (
                      <TableRow key={entry.id}>
                        <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                          {formatRelativeTime(entry.created_at)}
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline" className="font-mono text-[11px]">
                            {entry.action}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <AuditOutcomeBadge outcome={entry.outcome} />
                        </TableCell>
                        <TableCell className="text-xs">
                          <span className="font-medium">{entry.actor_type}</span>
                          {entry.actor_id && (
                            <span className="ml-1 font-mono text-[11px] text-muted-foreground">
                              {entry.actor_id.slice(0, 8)}
                            </span>
                          )}
                        </TableCell>
                        <TableCell className="max-w-72 truncate font-mono text-xs">
                          {entry.resource_path ||
                            `${entry.resource_type}${entry.resource_id ? `:${entry.resource_id.slice(0, 8)}` : ''}`}
                        </TableCell>
                        <TableCell className="text-right">
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            onClick={() => setSelectedAudit(entry)}
                          >
                            Inspect
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>

                <div className="flex items-center justify-between border-t px-4 py-3 text-xs text-muted-foreground">
                  <span>Page {auditStack.length}</span>
                  <div className="flex items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={auditStack.length <= 1}
                      onClick={() => setAuditStack((prev) => prev.slice(0, -1))}
                    >
                      <ChevronLeft className="size-3.5" />
                      Previous
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={!auditQuery.data?.page.has_more || !auditQuery.data?.page.next_cursor}
                      onClick={() => {
                        const next = auditQuery.data?.page.next_cursor;
                        if (next) setAuditStack((prev) => [...prev, next]);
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
        </TabsContent>

        {/* Background Jobs Tab */}
        <TabsContent value="jobs" className="space-y-4">
          <div className="flex items-center gap-3">
            <div className="w-44">
              <Select
                value={jobStatusFilter}
                onValueChange={(value) => {
                  setJobStatusFilter(value);
                  setJobsStack([undefined]);
                }}
              >
                <SelectTrigger>
                  <SelectValue placeholder="All statuses" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL_VALUE}>All statuses</SelectItem>
                  <SelectItem value="pending">pending</SelectItem>
                  <SelectItem value="running">running</SelectItem>
                  <SelectItem value="done">done</SelectItem>
                  <SelectItem value="dead">dead</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <span className="text-xs text-muted-foreground">Auto-refreshes every 10s</span>
          </div>

          {jobsQuery.error != null && <ProblemBanner error={jobsQuery.error} />}

          <Card className="overflow-hidden py-0">
            {jobsQuery.isLoading ? (
              <div className="space-y-3 p-5">
                {Array.from({ length: 6 }).map((_, i) => (
                  <Skeleton key={i} className="h-9 w-full" />
                ))}
              </div>
            ) : jobs.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  icon={Activity}
                  title="No jobs matching filter"
                  description="Async jobs (hard delete, staging cleanup, TTL expiration, maintenance) appear here."
                />
              </div>
            ) : (
              <>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Job Type / Queue</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Attempts</TableHead>
                      <TableHead>Updated</TableHead>
                      <TableHead>Last Error</TableHead>
                      <TableHead className="text-right">Payload</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {jobs.map((job) => (
                      <TableRow key={job.id}>
                        <TableCell className="font-mono text-xs font-medium">{job.queue}</TableCell>
                        <TableCell>
                          <JobStatusBadge status={job.status} />
                        </TableCell>
                        <TableCell className="font-mono text-xs tabular-nums">
                          {job.attempts} / {job.max_attempts}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                          {formatRelativeTime(job.updated_at)}
                        </TableCell>
                        <TableCell className="max-w-60 truncate text-xs text-destructive">
                          {job.last_error || '—'}
                        </TableCell>
                        <TableCell className="text-right">
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            onClick={() => setSelectedJob(job)}
                          >
                            Inspect
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>

                <div className="flex items-center justify-between border-t px-4 py-3 text-xs text-muted-foreground">
                  <span>Page {jobsStack.length}</span>
                  <div className="flex items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={jobsStack.length <= 1}
                      onClick={() => setJobsStack((prev) => prev.slice(0, -1))}
                    >
                      <ChevronLeft className="size-3.5" />
                      Previous
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={!jobsQuery.data?.page.has_more || !jobsQuery.data?.page.next_cursor}
                      onClick={() => {
                        const next = jobsQuery.data?.page.next_cursor;
                        if (next) setJobsStack((prev) => [...prev, next]);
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
        </TabsContent>
      </Tabs>

      {/* Audit Log Detail Modal */}
      <Dialog
        open={Boolean(selectedAudit)}
        onOpenChange={(open) => {
          if (!open) setSelectedAudit(null);
        }}
      >
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 font-mono text-base">
              <span>{selectedAudit?.action}</span>
              {selectedAudit && <AuditOutcomeBadge outcome={selectedAudit.outcome} />}
            </DialogTitle>
            <DialogDescription>
              {selectedAudit ? formatDateTime(selectedAudit.created_at) : ''}
            </DialogDescription>
          </DialogHeader>
          {selectedAudit && (
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-2 rounded-lg border bg-muted/30 p-3">
                <div>
                  <span className="text-muted-foreground">Actor: </span>
                  <span className="font-mono">{selectedAudit.actor_type}</span>
                </div>
                <div>
                  <span className="text-muted-foreground">IP: </span>
                  <span className="font-mono">{selectedAudit.ip || '—'}</span>
                </div>
                <div className="col-span-2">
                  <span className="text-muted-foreground">Resource Path: </span>
                  <span className="font-mono break-all">
                    {selectedAudit.resource_path || '—'}
                  </span>
                </div>
                <div className="col-span-2">
                  <span className="text-muted-foreground">Request ID: </span>
                  <span className="font-mono">{selectedAudit.request_id || '—'}</span>
                </div>
                <div className="col-span-2">
                  <span className="text-muted-foreground">User Agent: </span>
                  <span className="break-all">{selectedAudit.user_agent || '—'}</span>
                </div>
              </div>
              <pre className="max-h-72 overflow-auto rounded-lg border bg-muted/40 p-3 font-mono text-xs">
                {JSON.stringify(selectedAudit.metadata ?? {}, null, 2)}
              </pre>
            </div>
          )}
        </DialogContent>
      </Dialog>

      {/* Job Detail Modal */}
      <Dialog
        open={Boolean(selectedJob)}
        onOpenChange={(open) => {
          if (!open) setSelectedJob(null);
        }}
      >
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 font-mono text-base">
              <span>{selectedJob?.queue}</span>
              {selectedJob && <JobStatusBadge status={selectedJob.status} />}
            </DialogTitle>
            <DialogDescription className="font-mono text-xs">{selectedJob?.id}</DialogDescription>
          </DialogHeader>
          {selectedJob && (
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-2 rounded-lg border bg-muted/30 p-3">
                <div>
                  <span className="text-muted-foreground">Attempts: </span>
                  <span className="font-mono">
                    {selectedJob.attempts}/{selectedJob.max_attempts}
                  </span>
                </div>
                <div>
                  <span className="text-muted-foreground">Locked By: </span>
                  <span className="font-mono">{selectedJob.locked_by || '—'}</span>
                </div>
                <div className="col-span-2">
                  <span className="text-muted-foreground">Run At: </span>
                  <span>{formatDateTime(selectedJob.run_at)}</span>
                </div>
                <div className="col-span-2">
                  <span className="text-muted-foreground">Updated: </span>
                  <span>{formatDateTime(selectedJob.updated_at)}</span>
                </div>
              </div>

              {selectedJob.last_error && (
                <div className="break-words rounded-lg border border-destructive/40 bg-destructive/10 p-3 font-mono text-destructive">
                  {selectedJob.last_error}
                </div>
              )}

              <pre className="max-h-72 overflow-auto rounded-lg border bg-muted/40 p-3 font-mono text-xs">
                {JSON.stringify(selectedJob.payload, null, 2)}
              </pre>
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
