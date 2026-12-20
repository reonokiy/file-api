import { useRef, useState, type DragEvent } from 'react';
import { CheckCircle2, FileUp, Loader2, UploadCloud, X, XCircle } from 'lucide-react';
import { runDirectUpload } from '@/api/upload';
import { toProblemDetails } from '@/api/client';
import type { BucketDto, BucketId, FileDto, ProblemDetails } from '@/api/types';
import { formatBytes } from '@/lib/format';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Progress } from '@/components/ui/progress';
import { Badge } from '@/components/ui/badge';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { ProblemBanner } from '@/components/ProblemBanner';

interface UploadTask {
  localId: string;
  file: File;
  phase: 'initiating' | 'uploading' | 'completing' | 'done' | 'error' | 'aborted';
  loaded: number;
  total: number;
  problem?: ProblemDetails;
  controller: AbortController;
}

interface UploadZoneProps {
  buckets: BucketDto[];
  defaultBucketId: BucketId | '';
  onUploaded: (file: FileDto) => void;
}

let uploadSeq = 1;

export function UploadZone({ buckets, defaultBucketId, onUploaded }: UploadZoneProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [selectedBucketId, setSelectedBucketId] = useState<string>(defaultBucketId);
  const [pathPrefix, setPathPrefix] = useState('');
  const [ttlSeconds, setTtlSeconds] = useState('');
  const [isDragging, setIsDragging] = useState(false);
  const [tasks, setTasks] = useState<UploadTask[]>([]);

  const effectiveBucketId = (selectedBucketId || defaultBucketId || buckets[0]?.id || '') as
    | BucketId
    | '';

  const updateTask = (localId: string, patch: Partial<UploadTask>) => {
    setTasks((prev) => prev.map((t) => (t.localId === localId ? { ...t, ...patch } : t)));
  };

  const enqueueFiles = (fileList: FileList | File[]) => {
    if (!effectiveBucketId) return;
    const files = Array.from(fileList);
    if (files.length === 0) return;

    const parsedTtl = ttlSeconds.trim() ? Number.parseInt(ttlSeconds.trim(), 10) : undefined;
    const validTtl =
      parsedTtl !== undefined && Number.isFinite(parsedTtl) && parsedTtl > 0
        ? parsedTtl
        : undefined;

    for (const file of files) {
      const localId = `upl-task-${uploadSeq++}`;
      const controller = new AbortController();
      const basePath = pathPrefix.trim().replace(/^\/+|\/+$/g, '');
      const virtualPath = basePath ? `${basePath}/${file.name}` : undefined;

      const task: UploadTask = {
        localId,
        file,
        phase: 'initiating',
        loaded: 0,
        total: file.size,
        controller,
      };
      setTasks((prev) => [task, ...prev].slice(0, 8));

      void runDirectUpload({
        bucketId: effectiveBucketId,
        file,
        path: virtualPath,
        ttlSeconds: validTtl,
        signal: controller.signal,
        onPhase: (phase) => updateTask(localId, { phase }),
        onProgress: (loaded, total) => updateTask(localId, { loaded, total }),
      })
        .then((created) => {
          updateTask(localId, { phase: 'done', loaded: file.size, total: file.size });
          onUploaded(created);
        })
        .catch((err) => {
          if (err instanceof DOMException && err.name === 'AbortError') {
            updateTask(localId, { phase: 'aborted' });
          } else {
            updateTask(localId, {
              phase: 'error',
              problem: toProblemDetails(err),
            });
          }
        });
    }
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setIsDragging(false);
    if (event.dataTransfer.files?.length) {
      enqueueFiles(event.dataTransfer.files);
    }
  };

  const clearFinished = () => {
    setTasks((prev) =>
      prev.filter((t) => t.phase === 'initiating' || t.phase === 'uploading' || t.phase === 'completing'),
    );
  };

  const hasFinished = tasks.some(
    (t) => t.phase === 'done' || t.phase === 'error' || t.phase === 'aborted',
  );

  return (
    <Card className="py-5 gap-4">
      <CardHeader className="px-5 pb-0">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileUp className="size-4 text-muted-foreground" />
          Direct Presigned PUT Upload
        </CardTitle>
        <CardDescription className="text-xs">
          Browser uploads directly to object storage <code className="font-mono">staging/</code>{' '}
          without proxying bytes through the API server.
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-4 px-5">
        <div className="grid gap-3 sm:grid-cols-3">
          <div className="space-y-1.5">
            <Label htmlFor="upload-bucket" className="text-xs">
              Target Bucket
            </Label>
            <Select
              value={effectiveBucketId}
              onValueChange={(value) => setSelectedBucketId(value)}
              disabled={buckets.length === 0}
            >
              <SelectTrigger id="upload-bucket">
                <SelectValue placeholder="Select bucket" />
              </SelectTrigger>
              <SelectContent>
                {buckets.map((bucket) => (
                  <SelectItem key={bucket.id} value={bucket.id}>
                    {bucket.name} ({bucket.visibility})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="upload-prefix" className="text-xs">
              Virtual Path Prefix (optional)
            </Label>
            <Input
              id="upload-prefix"
              value={pathPrefix}
              onChange={(e) => setPathPrefix(e.target.value)}
              placeholder="e.g. invoices/2026"
              className="font-mono text-xs"
            />
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="upload-ttl" className="text-xs">
              TTL Seconds (optional)
            </Label>
            <Input
              id="upload-ttl"
              type="number"
              min={1}
              value={ttlSeconds}
              onChange={(e) => setTtlSeconds(e.target.value)}
              placeholder="Use bucket default"
              className="tabular-nums text-xs"
            />
          </div>
        </div>

        <div
          role="button"
          tabIndex={0}
          onClick={() => effectiveBucketId && inputRef.current?.click()}
          onKeyDown={(e) => {
            if ((e.key === 'Enter' || e.key === ' ') && effectiveBucketId) {
              e.preventDefault();
              inputRef.current?.click();
            }
          }}
          onDragOver={(e) => {
            e.preventDefault();
            if (effectiveBucketId) setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
          className={cn(
            'flex flex-col items-center justify-center rounded-lg border-2 border-dashed px-6 py-7 text-center transition-colors',
            effectiveBucketId ? 'cursor-pointer hover:bg-muted/50' : 'cursor-not-allowed opacity-60',
            isDragging && 'border-primary bg-accent/60',
          )}
        >
          <UploadCloud className="size-7 text-muted-foreground" />
          <p className="mt-2 text-sm font-medium">
            {effectiveBucketId
              ? 'Drop files here or click to browse'
              : 'Create a bucket first to enable uploads'}
          </p>
          <p className="mt-1 text-xs text-muted-foreground">
            Presigned single PUT · live XHR progress · <code className="font-mono">Content-Length</code>{' '}
            omitted per browser spec
          </p>
          <input
            ref={inputRef}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => {
              if (e.target.files?.length) {
                enqueueFiles(e.target.files);
              }
              e.target.value = '';
            }}
          />
        </div>

        {tasks.length > 0 && (
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-muted-foreground">
                Upload Queue ({tasks.length})
              </span>
              {hasFinished && (
                <Button type="button" variant="ghost" size="sm" onClick={clearFinished}>
                  Clear finished
                </Button>
              )}
            </div>

            <div className="space-y-2">
              {tasks.map((task) => {
                const pct =
                  task.total > 0 ? Math.min(100, Math.round((task.loaded / task.total) * 100)) : 0;
                const active =
                  task.phase === 'initiating' ||
                  task.phase === 'uploading' ||
                  task.phase === 'completing';

                return (
                  <div key={task.localId} className="rounded-lg border bg-muted/25 p-3 space-y-2">
                    <div className="flex items-center justify-between gap-3">
                      <div className="flex min-w-0 items-center gap-2">
                        {active && <Loader2 className="size-4 shrink-0 animate-spin text-muted-foreground" />}
                        {task.phase === 'done' && (
                          <CheckCircle2 className="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                        )}
                        {(task.phase === 'error' || task.phase === 'aborted') && (
                          <XCircle className="size-4 shrink-0 text-destructive" />
                        )}
                        <span className="truncate text-xs font-medium">{task.file.name}</span>
                        <span className="shrink-0 text-[11px] text-muted-foreground tabular-nums">
                          {formatBytes(task.file.size)}
                        </span>
                      </div>

                      <div className="flex shrink-0 items-center gap-2">
                        <Badge
                          variant={
                            task.phase === 'done'
                              ? 'success'
                              : task.phase === 'error' || task.phase === 'aborted'
                                ? 'destructive'
                                : 'secondary'
                          }
                        >
                          {task.phase === 'uploading' ? `${pct}%` : task.phase}
                        </Badge>
                        {active && (
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-sm"
                            className="size-6"
                            onClick={() => task.controller.abort()}
                            aria-label={`Cancel ${task.file.name}`}
                          >
                            <X className="size-3.5" />
                          </Button>
                        )}
                      </div>
                    </div>

                    {active && <Progress value={task.phase === 'completing' ? 100 : pct} />}

                    {task.problem && <ProblemBanner problem={task.problem} className="py-2 text-xs" />}
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
