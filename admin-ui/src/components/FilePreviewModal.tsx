import { useEffect, useState } from 'react';
import { ExternalLink, Loader2, ShieldAlert } from 'lucide-react';
import { createDownloadUrl } from '@/api/endpoints';
import type { DownloadUrlResponse, FileDto } from '@/api/types';
import { formatBytes, getSafePreviewKind, isDifferentOrigin } from '@/lib/format';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { DeliveryBadge } from '@/components/StatusBadges';
import { ProblemBanner } from '@/components/ProblemBanner';

const MAX_TEXT_PREVIEW_BYTES = 256 * 1024;

interface FilePreviewModalProps {
  file: FileDto | null;
  onOpenChange: (open: boolean) => void;
}

export function FilePreviewModal({ file, onOpenChange }: FilePreviewModalProps) {
  const [download, setDownload] = useState<DownloadUrlResponse | null>(null);
  const [textContent, setTextContent] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const previewKind = file ? getSafePreviewKind(file.content_type) : 'unsafe';

  useEffect(() => {
    if (!file) {
      setDownload(null);
      setTextContent(null);
      setError(null);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setError(null);
    setTextContent(null);
    setDownload(null);

    const disposition = previewKind === 'unsafe' ? 'attachment' : 'inline';

    createDownloadUrl(file.id, {
      disposition,
      ttl_seconds: 300,
      filename: file.filename,
    })
      .then(async (res) => {
        if (cancelled) return;
        setDownload(res);

        if (previewKind === 'text' && file.size_bytes <= MAX_TEXT_PREVIEW_BYTES) {
          const textRes = await fetch(res.url, { credentials: 'omit' });
          if (!textRes.ok) {
            throw new Error(`Unable to fetch text content (HTTP ${textRes.status}).`);
          }
          const raw = await textRes.text();
          if (!cancelled) {
            setTextContent(raw);
          }
        }
      })
      .catch((err) => {
        if (!cancelled) setError(err);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [file, previewKind]);

  const openAttachment = async () => {
    if (!file) return;
    try {
      const res = await createDownloadUrl(file.id, {
        disposition: 'attachment',
        ttl_seconds: 300,
        filename: file.filename,
      });
      window.open(res.url, '_blank', 'noopener,noreferrer');
    } catch (err) {
      setError(err);
    }
  };

  const crossOriginPdf = download ? isDifferentOrigin(download.url) : false;

  return (
    <Dialog open={Boolean(file)} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle className="flex flex-wrap items-center gap-2 pr-6 break-all">
            <span>{file?.filename}</span>
            {download?.delivery && <DeliveryBadge delivery={download.delivery} />}
          </DialogTitle>
          <DialogDescription className="font-mono text-xs">
            {file?.content_type} · {file ? formatBytes(file.size_bytes) : ''} · {file?.id}
          </DialogDescription>
        </DialogHeader>

        <div className="min-h-48">
          {loading && (
            <div className="flex h-56 items-center justify-center gap-2 text-sm text-muted-foreground">
              <Loader2 className="size-4 animate-spin" />
              Preparing signed URL…
            </div>
          )}

          {!loading && error != null && <ProblemBanner error={error} />}

          {!loading && !error && file && download && previewKind === 'image' && (
            <div className="flex items-center justify-center rounded-lg border bg-muted/30 p-4">
              <img
                src={download.url}
                alt={file.filename}
                referrerPolicy="no-referrer"
                className="max-h-[60vh] max-w-full rounded object-contain"
              />
            </div>
          )}

          {!loading && !error && file && download && previewKind === 'pdf' && (
            crossOriginPdf ? (
              <iframe
                src={download.url}
                title={file.filename}
                referrerPolicy="no-referrer"
                className="h-[62vh] w-full rounded-lg border bg-muted/20"
              />
            ) : (
              <Alert variant="warning">
                <ShieldAlert className="size-4" />
                <AlertTitle>Inline PDF preview isolated</AlertTitle>
                <AlertDescription>
                  This signed download URL shares the Admin Console origin. Open it in a separate tab
                  to download safely.
                </AlertDescription>
              </Alert>
            )
          )}

          {!loading && !error && file && download && previewKind === 'text' && (
            file.size_bytes > MAX_TEXT_PREVIEW_BYTES ? (
              <Alert>
                <ShieldAlert className="size-4" />
                <AlertTitle>Text file too large for inline preview</AlertTitle>
                <AlertDescription>
                  Inline previews are capped at {formatBytes(MAX_TEXT_PREVIEW_BYTES)}. Use the download
                  link to view the full file.
                </AlertDescription>
              </Alert>
            ) : (
              <pre className="max-h-[60vh] overflow-auto rounded-lg border bg-muted/40 p-4 font-mono text-xs whitespace-pre-wrap break-words">
                {textContent ?? ''}
              </pre>
            )
          )}

          {!loading && !error && file && previewKind === 'unsafe' && (
            <Alert variant="warning">
              <ShieldAlert className="size-4" />
              <AlertTitle>Inline preview disabled for security</AlertTitle>
              <AlertDescription className="space-y-2">
                <p>
                  Files of type <code className="font-mono font-semibold">{file.content_type}</code>{' '}
                  (including SVG, HTML, XML, JavaScript, and binary formats) are never rendered inline
                  in the Admin Console origin to prevent stored XSS.
                </p>
                <p>Use the isolated signed download link below to save it as an attachment.</p>
              </AlertDescription>
            </Alert>
          )}
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            Close
          </Button>
          <Button type="button" onClick={() => void openAttachment()} disabled={!file}>
            <ExternalLink className="size-4" />
            Open download link
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
