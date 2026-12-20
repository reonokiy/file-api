import { AlertCircle } from 'lucide-react';
import { toProblemDetails } from '@/api/client';
import type { ProblemDetails } from '@/api/types';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { CopyButton } from '@/components/CopyButton';

interface ProblemBannerProps {
  error?: unknown;
  problem?: ProblemDetails | null;
  className?: string;
}

export function ProblemBanner({ error, problem, className }: ProblemBannerProps) {
  const resolved = problem ?? (error ? toProblemDetails(error) : null);
  if (!resolved) return null;

  return (
    <Alert variant="destructive" className={className}>
      <AlertCircle className="size-4" />
      <AlertTitle className="flex flex-wrap items-center gap-2">
        <span>{resolved.title}</span>
        {resolved.status > 0 && (
          <Badge variant="destructive" className="font-mono text-[11px] py-0">
            HTTP {resolved.status}
          </Badge>
        )}
        <Badge variant="outline" className="font-mono text-[11px] py-0 border-destructive/30 text-current">
          {resolved.code}
        </Badge>
        {resolved.retryable && (
          <Badge variant="warning" className="text-[11px] py-0">
            retryable
          </Badge>
        )}
      </AlertTitle>
      <AlertDescription className="mt-1 space-y-2 w-full">
        {resolved.detail && <p className="text-sm">{resolved.detail}</p>}
        {resolved.errors && resolved.errors.length > 0 && (
          <ul className="list-disc pl-5 text-xs space-y-0.5">
            {resolved.errors.map((fieldErr, idx) => (
              <li key={`${fieldErr.field}-${idx}`}>
                <span className="font-mono font-medium">{fieldErr.field}</span>: {fieldErr.message}{' '}
                <span className="opacity-70 font-mono">({fieldErr.code})</span>
              </li>
            ))}
          </ul>
        )}
        {resolved.request_id && (
          <div className="flex flex-wrap items-center gap-1.5 pt-0.5 text-xs opacity-85">
            <span>request_id:</span>
            <code className="rounded bg-destructive/10 px-1.5 py-0.5 font-mono text-[11px]">
              {resolved.request_id}
            </code>
            <CopyButton value={resolved.request_id} size="icon-sm" label="" className="size-6" />
          </div>
        )}
      </AlertDescription>
    </Alert>
  );
}
