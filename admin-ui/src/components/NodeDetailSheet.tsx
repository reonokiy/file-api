import { useEffect, useState } from 'react';
import {
  Download,
  FileText,
  Folder,
  Link2,
  Loader2,
  ShieldAlert,
} from 'lucide-react';
import { buildFsContentUrl, createDownloadUrl } from '@/api/endpoints';
import { toProblemDetails } from '@/api/client';
import type { FsNodeDto, ProblemDetails } from '@/api/types';
import { copyToClipboard } from '@/lib/copy';
import {
  formatBytes,
  formatDateTime,
  getSafePreviewKind,
  normalizeBaseMime,
} from '@/lib/format';
import { useToast } from '@/context/ToastContext';
import { useAuth } from '@/context/AuthContext';
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Separator } from '@/components/ui/separator';
import { CopyButton } from '@/components/CopyButton';
import { ProblemBanner } from '@/components/ProblemBanner';
import {
  ChecksumBadge,
  DeliveryBadge,
  NodeKindBadge,
  NodeStatusBadge,
  SystemLockBadge,
} from '@/components/StatusBadges';

const MAX_INLINE_TEXT_BYTES = 256 * 1024;

interface NodeDetailSheetProps {
  node: FsNodeDto | null;
  onClose: () => void;
}

export function NodeDetailSheet({ node, onClose }: NodeDetailSheetProps) {
  const { toast } = useToast();
  const { session } = useAuth();

  const [actionBusy, setActionBusy] = useState<'download' | 'copy' | null>(null);
  const [actionProblem, setActionProblem] = useState<ProblemDetails | null>(null);

  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewImageUrl, setPreviewImageUrl] = useState<string | null>(null);
  const [previewText, setPreviewText] = useState<string | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [previewDelivery, setPreviewDelivery] = useState<'cache' | 'direct' | null>(null);

  const isFile = node?.kind === 'file';
  const previewKind = isFile ? getSafePreviewKind(node.content_type) : 'unsafe';
  const baseMime = isFile ? normalizeBaseMime(node.content_type) || 'application/octet-stream' : '';

  useEffect(() => {
    setActionProblem(null);
    setActionBusy(null);
    setPreviewImageUrl(null);
    setPreviewText(null);
    setPreviewError(null);
    setPreviewDelivery(null);

    if (!node || node.kind !== 'file') return;

    const kind = getSafePreviewKind(node.content_type);
    if (kind === 'unsafe') return;

    let cancelled = false;
    setPreviewLoading(true);

    if (kind === 'image') {
      createDownloadUrl({
        path: node.path,
        disposition: 'inline',
        filename: node.name,
      })
        .then((res) => {
          if (cancelled) return;
          setPreviewImageUrl(res.url);
          setPreviewDelivery(res.delivery ?? null);
        })
        .catch((err) => {
          if (cancelled) return;
          setPreviewError(toProblemDetails(err).detail || 'Failed to load image preview.');
        })
        .finally(() => {
          if (!cancelled) setPreviewLoading(false);
        });
    } else if (kind === 'text') {
      if (node.size_bytes > MAX_INLINE_TEXT_BYTES) {
        setPreviewError(
          `File is ${formatBytes(node.size_bytes)}; inline text preview is limited to ${formatBytes(MAX_INLINE_TEXT_BYTES)}. Download to view.`,
        );
        setPreviewLoading(false);
        return;
      }

      const contentUrl = buildFsContentUrl(node.path, {
        disposition: 'attachment',
        filename: node.name,
      });

      fetch(contentUrl, { credentials: 'include' })
        .then(async (res) => {
          if (!res.ok) {
            throw new Error(`HTTP ${res.status}`);
          }
          const text = await res.text();
          if (!cancelled) {
            setPreviewText(text);
          }
        })
        .catch(() => {
          if (!cancelled) {
            setPreviewError('Could not load inline text preview. Use Download instead.');
          }
        })
        .finally(() => {
          if (!cancelled) setPreviewLoading(false);
        });
    }

    return () => {
      cancelled = true;
    };
  }, [node]);

  const handleDownload = async () => {
    if (!node || node.kind !== 'file') return;
    setActionBusy('download');
    setActionProblem(null);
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
      setActionProblem(toProblemDetails(err));
    } finally {
      setActionBusy(null);
    }
  };

  const handleCopyDownloadUrl = async () => {
    if (!node || node.kind !== 'file') return;
    setActionBusy('copy');
    setActionProblem(null);
    try {
      const res = await createDownloadUrl({
        path: node.path,
        disposition: 'attachment',
        filename: node.name,
      });
      const ok = await copyToClipboard(res.url);
      if (ok) {
        toast('Signed download URL copied', {
          description: `Expires ${formatDateTime(res.expires_at)}${res.delivery ? ` · via ${res.delivery}` : ''}`,
          variant: 'success',
        });
      } else {
        toast('Clipboard unavailable', {
          description: 'Could not copy the signed URL automatically.',
          variant: 'error',
        });
      }
    } catch (err) {
      setActionProblem(toProblemDetails(err));
    } finally {
      setActionBusy(null);
    }
  };

  const ownerDisplay = !node?.owner_user_id
    ? 'System'
    : session?.user_id === node.owner_user_id
      ? `${session.handle} (you)`
      : node.owner_user_id;

  const publicApiBase = session?.public_api_base_url?.replace(/\/+$/, '');
  const internalApiBase = session?.internal_api_base_url?.replace(/\/+$/, '');
  const directApiLink = !isFile
    ? null
    : node.path.startsWith('/public/') && publicApiBase
      ? {
          label: 'Direct Public API URL',
          badge: 'anonymous file read',
          description: 'Accessible anonymously on both listeners via unified /v1/fs/content.',
          url: `${publicApiBase}/v1/fs/content?path=${encodeURIComponent(node.path)}`,
        }
      : node.path.startsWith('/internal/') && internalApiBase
        ? {
            label: 'Direct Internal API URL',
            badge: 'intranet anonymous',
            description: 'Accessible anonymously on the internal listener via unified /v1/fs/content.',
            url: `${internalApiBase}/v1/fs/content?path=${encodeURIComponent(node.path)}`,
          }
        : null;

  return (
    <Sheet open={Boolean(node)} onOpenChange={(open) => !open && onClose()}>
      <SheetContent side="right" className="w-full overflow-y-auto sm:max-w-xl">
        {node && (
          <div className="space-y-5 p-6">
            <SheetHeader className="space-y-2 p-0 pr-6">
              <div className="flex flex-wrap items-center gap-2">
                <NodeKindBadge kind={node.kind} isSystem={node.is_system} />
                <NodeStatusBadge status={node.status} />
                {node.is_system && <SystemLockBadge />}
                {previewDelivery && <DeliveryBadge delivery={previewDelivery} />}
              </div>
              <SheetTitle className="flex items-center gap-2 break-all text-base">
                {node.kind === 'dir' ? (
                  <Folder className="size-4 shrink-0 text-muted-foreground" />
                ) : (
                  <FileText className="size-4 shrink-0 text-muted-foreground" />
                )}
                <span>{node.name}</span>
              </SheetTitle>
              <SheetDescription className="break-all font-mono text-xs">
                {node.path}
              </SheetDescription>
            </SheetHeader>

            {actionProblem && <ProblemBanner problem={actionProblem} />}

            {isFile && (
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  size="sm"
                  onClick={() => void handleDownload()}
                  disabled={actionBusy !== null}
                >
                  {actionBusy === 'download' ? (
                    <Loader2 className="size-4 animate-spin" />
                  ) : (
                    <Download className="size-4" />
                  )}
                  Download
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => void handleCopyDownloadUrl()}
                  disabled={actionBusy !== null}
                >
                  {actionBusy === 'copy' ? (
                    <Loader2 className="size-4 animate-spin" />
                  ) : (
                    <Link2 className="size-4" />
                  )}
                  Copy Download URL
                </Button>
              </div>
            )}

            {directApiLink && (
              <div className="space-y-2 rounded-lg border bg-muted/25 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-medium text-foreground">
                      {directApiLink.label}
                    </span>
                    <Badge
                      variant={node.path.startsWith('/internal/') ? 'info' : 'outline'}
                      className="text-[10px]"
                    >
                      {directApiLink.badge}
                    </Badge>
                  </div>
                  <CopyButton
                    value={directApiLink.url}
                    variant="outline"
                    size="sm"
                    label="Copy URL"
                  />
                </div>
                <div className="rounded border bg-background px-2.5 py-2 font-mono text-[11px] break-all text-foreground">
                  {directApiLink.url}
                </div>
                <p className="text-[11px] text-muted-foreground">{directApiLink.description}</p>
              </div>
            )}

            <Separator />

            {/* Metadata grid */}
            <div className="space-y-3">
              <h3 className="text-xs font-semibold tracking-wider text-muted-foreground uppercase">
                Metadata
              </h3>
              <dl className="grid gap-3 rounded-lg border bg-muted/25 p-4 text-xs sm:grid-cols-2">
                <div className="sm:col-span-2">
                  <dt className="text-muted-foreground">Path</dt>
                  <dd className="mt-0.5 flex items-center gap-1.5 font-mono break-all">
                    <span>{node.path}</span>
                    <CopyButton value={node.path} size="icon-sm" label="" className="size-6 shrink-0" />
                  </dd>
                </div>

                <div className="sm:col-span-2">
                  <dt className="text-muted-foreground">Node ID</dt>
                  <dd className="mt-0.5 flex items-center gap-1.5 font-mono break-all">
                    <span>{node.id}</span>
                    <CopyButton value={node.id} size="icon-sm" label="" className="size-6 shrink-0" />
                  </dd>
                </div>

                <div>
                  <dt className="text-muted-foreground">Size</dt>
                  <dd className="mt-0.5 font-mono tabular-nums">
                    {isFile ? `${formatBytes(node.size_bytes)} (${node.size_bytes.toLocaleString()} B)` : '—'}
                  </dd>
                </div>

                <div>
                  <dt className="text-muted-foreground">Content-Type</dt>
                  <dd className="mt-0.5 font-mono break-all">
                    {isFile ? baseMime : 'directory'}
                  </dd>
                </div>

                <div>
                  <dt className="text-muted-foreground">Owner</dt>
                  <dd className="mt-0.5 font-mono break-all">{ownerDisplay}</dd>
                </div>

                <div>
                  <dt className="text-muted-foreground">Version</dt>
                  <dd className="mt-0.5 font-mono tabular-nums">v{node.version}</dd>
                </div>

                {isFile && (
                  <>
                    <div className="sm:col-span-2">
                      <dt className="text-muted-foreground">ETag</dt>
                      <dd className="mt-0.5 font-mono break-all">{node.etag || '—'}</dd>
                    </div>

                    <div className="sm:col-span-2">
                      <dt className="flex items-center gap-2 text-muted-foreground">
                        <span>SHA-256 Checksum</span>
                        <ChecksumBadge verified={node.checksum_verified} />
                      </dt>
                      <dd className="mt-0.5 flex items-center gap-1.5 font-mono break-all">
                        <span>{node.checksum_sha256 || '—'}</span>
                        {node.checksum_sha256 && (
                          <CopyButton
                            value={node.checksum_sha256}
                            size="icon-sm"
                            label=""
                            className="size-6 shrink-0"
                          />
                        )}
                      </dd>
                      {node.checksum_source && (
                        <Badge variant="outline" className="mt-1 font-mono text-[10px]">
                          source: {node.checksum_source}
                        </Badge>
                      )}
                    </div>
                  </>
                )}

                <div>
                  <dt className="text-muted-foreground">Created</dt>
                  <dd className="mt-0.5">{formatDateTime(node.created_at)}</dd>
                </div>

                <div>
                  <dt className="text-muted-foreground">Updated</dt>
                  <dd className="mt-0.5">{formatDateTime(node.updated_at)}</dd>
                </div>

                {node.expires_at && (
                  <div className="sm:col-span-2">
                    <dt className="text-muted-foreground">Expires</dt>
                    <dd className="mt-0.5">{formatDateTime(node.expires_at)}</dd>
                  </div>
                )}
              </dl>
            </div>

            {/* Safe inline preview (files only) */}
            {isFile && (
              <>
                <Separator />
                <div className="space-y-3">
                  <h3 className="text-xs font-semibold tracking-wider text-muted-foreground uppercase">
                    Safe Preview
                  </h3>

                  {previewKind === 'unsafe' ? (
                    <Alert variant="warning">
                      <ShieldAlert className="size-4" />
                      <AlertTitle>Download required</AlertTitle>
                      <AlertDescription>
                        Inline preview is disabled for{' '}
                        <code className="font-mono text-xs">{baseMime}</code> to prevent active
                        content execution (SVG, HTML, XML, scripts, and PDFs are never rendered
                        inline). Use Download to inspect this file safely.
                      </AlertDescription>
                    </Alert>
                  ) : previewLoading ? (
                    <div className="flex items-center justify-center rounded-lg border py-10 text-xs text-muted-foreground">
                      <Loader2 className="mr-2 size-4 animate-spin" />
                      Loading preview…
                    </div>
                  ) : previewError ? (
                    <Alert>
                      <ShieldAlert className="size-4" />
                      <AlertTitle>Preview unavailable</AlertTitle>
                      <AlertDescription>{previewError}</AlertDescription>
                    </Alert>
                  ) : previewKind === 'image' && previewImageUrl ? (
                    <div className="overflow-hidden rounded-lg border bg-muted/30 p-2">
                      <img
                        src={previewImageUrl}
                        alt={node.name}
                        className="mx-auto max-h-96 max-w-full rounded object-contain"
                      />
                    </div>
                  ) : previewKind === 'text' && previewText !== null ? (
                    <pre className="max-h-96 overflow-auto rounded-lg border bg-muted/40 p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words">
                      {previewText}
                    </pre>
                  ) : null}
                </div>
              </>
            )}
          </div>
        )}
      </SheetContent>
    </Sheet>
  );
}
