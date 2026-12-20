import { useRef, useState, type DragEvent } from 'react';
import { CheckCircle2, FileUp, Loader2, UploadCloud, X, XCircle } from 'lucide-react';
import { runDirectUpload } from '@/api/upload';
import { toProblemDetails } from '@/api/client';
import type { FsNodeDto, ProblemDetails, UploadId } from '@/api/types';
import { formatBytes, joinFsPath } from '@/lib/format';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Progress } from '@/components/ui/progress';
import { Badge } from '@/components/ui/badge';
import { ProblemBanner } from '@/components/ProblemBanner';

interface UploadTask {
  localId: string;
  file: File;
  targetPath: string;
  uploadId?: UploadId;
  phase: 'initiating' | 'uploading' | 'completing' | 'done' | 'error' | 'aborted';
  loaded: number;
  total: number;
  overwritten?: boolean;
  problem?: ProblemDetails;
  controller: AbortController;
}

interface UploadZoneProps {
  targetDir: string;
  canWrite: boolean;
  onUploaded: (node: FsNodeDto, overwritten: boolean) => void;
}

let uploadSeq = 1;

export function UploadZone({ targetDir, canWrite, onUploaded }: UploadZoneProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [contentTypeOverride, setContentTypeOverride] = useState('');
  const [overwrite, setOverwrite] = useState(true);
  const [ttlSeconds, setTtlSeconds] = useState('');
  const [isDragging, setIsDragging] = useState(false);
  const [tasks, setTasks] = useState<UploadTask[]>([]);

  const updateTask = (localId: string, patch: Partial<UploadTask>) => {
    setTasks((prev) => prev.map((t) => (t.localId === localId ? { ...t, ...patch } : t)));
  };

  const enqueueFiles = (fileList: FileList | File[]) => {
    if (!canWrite) return;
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
      const targetPath = joinFsPath(targetDir, file.name);

      const task: UploadTask = {
        localId,
        file,
        targetPath,
        phase: 'initiating',
        loaded: 0,
        total: file.size,
        controller,
      };
      setTasks((prev) => [task, ...prev].slice(0, 8));

      void runDirectUpload({
        path: targetPath,
        file,
        contentType: contentTypeOverride.trim() || undefined,
        overwrite,
        ttlSeconds: validTtl,
        signal: controller.signal,
        onPhase: (phase, uploadId) => updateTask(localId, { phase, uploadId }),
        onProgress: (loaded, total) => updateTask(localId, { loaded, total }),
      })
        .then((res) => {
          updateTask(localId, {
            phase: 'done',
            loaded: file.size,
            total: file.size,
            overwritten: res.overwritten,
          });
          onUploaded(res.node, res.overwritten);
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
    if (canWrite && event.dataTransfer.files?.length) {
      enqueueFiles(event.dataTransfer.files);
    }
  };

  const clearFinished = () => {
    setTasks((prev) =>
      prev.filter(
        (t) => t.phase === 'initiating' || t.phase === 'uploading' || t.phase === 'completing',
      ),
    );
  };

  const hasFinished = tasks.some(
    (t) => t.phase === 'done' || t.phase === 'error' || t.phase === 'aborted',
  );

  return (
    <Card className="gap-4 py-4">
      <CardHeader className="px-5 pb-0">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-sm">
              <FileUp className="size-4 text-muted-foreground" />
              Direct Presigned PUT Upload
            </CardTitle>
            <CardDescription className="text-xs">
              Uploads straight to object storage staging and promotes atomically into{' '}
              <code className="font-mono text-foreground">{targetDir}</code>.
            </CardDescription>
          </div>
          <label className="flex cursor-pointer items-center gap-2 text-xs font-medium">
            <Checkbox
              checked={overwrite}
              disabled={!canWrite}
              onCheckedChange={(checked) => setOverwrite(checked === true)}
            />
            <span>Overwrite existing</span>
          </label>
        </div>
      </CardHeader>

      <CardContent className="space-y-3 px-5">
        <div
          role="button"
          tabIndex={canWrite ? 0 : -1}
          aria-disabled={!canWrite}
          onClick={() => canWrite && inputRef.current?.click()}
          onKeyDown={(e) => {
            if ((e.key === 'Enter' || e.key === ' ') && canWrite) {
              e.preventDefault();
              inputRef.current?.click();
            }
          }}
          onDragOver={(e) => {
            e.preventDefault();
            if (canWrite) setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
          className={cn(
            'flex flex-col items-center justify-center rounded-lg border-2 border-dashed px-6 py-5 text-center transition-colors',
            canWrite ? 'cursor-pointer hover:bg-muted/50' : 'cursor-not-allowed opacity-60',
            isDragging && 'border-primary bg-accent/60',
          )}
        >
          <UploadCloud className="size-6 text-muted-foreground" />
          <p className="mt-1.5 text-sm font-medium">
            {canWrite
              ? 'Drop files here or click to select'
              : 'Read-only directory — write permission required to upload'}
          </p>
          <p className="mt-0.5 text-xs text-muted-foreground">
            3-step Presigned PUT · live progress · <code className="font-mono">overwrite</code> is{' '}
            <code className="font-mono">{overwrite ? 'true' : 'false'}</code>
          </p>
          <input
            ref={inputRef}
            type="file"
            multiple
            disabled={!canWrite}
            className="hidden"
            onChange={(e) => {
              if (e.target.files?.length) {
                enqueueFiles(e.target.files);
              }
              e.target.value = '';
            }}
          />
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <Label htmlFor="upload-content-type" className="text-xs text-muted-foreground">
              Content-Type override (optional)
            </Label>
            <Input
              id="upload-content-type"
              value={contentTypeOverride}
              onChange={(e) => setContentTypeOverride(e.target.value)}
              disabled={!canWrite}
              placeholder="Auto-detect from browser / path"
              className="h-8 font-mono text-xs"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="upload-ttl" className="text-xs text-muted-foreground">
              TTL Seconds (optional)
            </Label>
            <Input
              id="upload-ttl"
              type="number"
              min={1}
              value={ttlSeconds}
              onChange={(e) => setTtlSeconds(e.target.value)}
              disabled={!canWrite}
              placeholder="No expiration"
              className="h-8 text-xs tabular-nums"
            />
          </div>
        </div>

        {tasks.length > 0 && (
          <div className="space-y-2 pt-1">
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
                  <div key={task.localId} className="space-y-2 rounded-lg border bg-muted/25 p-3">
                    <div className="flex items-center justify-between gap-3">
                      <div className="flex min-w-0 items-center gap-2">
                        {active && (
                          <Loader2 className="size-4 shrink-0 animate-spin text-muted-foreground" />
                        )}
                        {task.phase === 'done' && (
                          <CheckCircle2 className="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                        )}
                        {(task.phase === 'error' || task.phase === 'aborted') && (
                          <XCircle className="size-4 shrink-0 text-destructive" />
                        )}
                        <div className="min-w-0">
                          <p className="truncate text-xs font-medium">{task.file.name}</p>
                          <p className="truncate font-mono text-[11px] text-muted-foreground">
                            {task.targetPath} · {formatBytes(task.file.size)}
                          </p>
                        </div>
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
                          {task.phase === 'uploading'
                            ? `${pct}%`
                            : task.phase === 'done' && task.overwritten
                              ? 'overwritten'
                              : task.phase}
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

                    {task.problem && (
                      <ProblemBanner problem={task.problem} className="py-2 text-xs" />
                    )}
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
