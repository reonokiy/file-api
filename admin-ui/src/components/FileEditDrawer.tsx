import { useEffect, useState, type FormEvent } from 'react';
import { Loader2 } from 'lucide-react';
import { patchFile } from '@/api/endpoints';
import type { FileDto } from '@/api/types';
import { formatBytes, formatDateTime, toDatetimeLocalValue } from '@/lib/format';
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { Separator } from '@/components/ui/separator';
import { ProblemBanner } from '@/components/ProblemBanner';
import { CopyButton } from '@/components/CopyButton';

interface FileEditDrawerProps {
  file: FileDto | null;
  onOpenChange: (open: boolean) => void;
  onSaved: (updated: FileDto) => void;
}

export function FileEditDrawer({ file, onOpenChange, onSaved }: FileEditDrawerProps) {
  const [filename, setFilename] = useState('');
  const [metadataText, setMetadataText] = useState('{}');
  const [expiresAt, setExpiresAt] = useState('');
  const [jsonError, setJsonError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (!file) return;
    setFilename(file.filename);
    setMetadataText(JSON.stringify(file.metadata ?? {}, null, 2));
    setExpiresAt(toDatetimeLocalValue(file.expires_at));
    setJsonError(null);
    setError(null);
  }, [file]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!file) return;

    setError(null);
    setJsonError(null);

    let parsedMetadata: Record<string, unknown>;
    try {
      const val = JSON.parse(metadataText.trim() || '{}') as unknown;
      if (!val || typeof val !== 'object' || Array.isArray(val)) {
        setJsonError('Metadata must be a JSON object (e.g. {"tag": "invoice"}).');
        return;
      }
      parsedMetadata = val as Record<string, unknown>;
    } catch (err) {
      setJsonError(err instanceof Error ? err.message : 'Invalid JSON.');
      return;
    }

    setSaving(true);
    try {
      const updated = await patchFile(
        file.id,
        {
          filename: filename.trim() || undefined,
          metadata: parsedMetadata,
          expires_at: expiresAt ? new Date(expiresAt).toISOString() : undefined,
        },
        file.version,
      );
      onSaved(updated);
      onOpenChange(false);
    } catch (err) {
      setError(err);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Sheet open={Boolean(file)} onOpenChange={onOpenChange}>
      <SheetContent className="sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>Edit File Metadata</SheetTitle>
          <SheetDescription className="font-mono text-xs break-all">{file?.id}</SheetDescription>
        </SheetHeader>

        {file && (
          <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-1 flex-col gap-4">
            {error != null && <ProblemBanner error={error} />}

            <div className="rounded-lg border bg-muted/30 p-3 text-xs space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">Virtual Path (immutable)</span>
                <span className="font-mono truncate max-w-[60%]">{file.path || '—'}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">MIME / Size</span>
                <span className="font-mono">
                  {file.content_type} · {formatBytes(file.size_bytes)}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">Version / ETag</span>
                <span className="font-mono flex items-center gap-1">
                  v{file.version} {file.etag ? `(${file.etag.slice(0, 12)})` : ''}
                  <CopyButton value={file.id} label="" size="icon-sm" className="size-6" />
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">Created</span>
                <span>{formatDateTime(file.created_at)}</span>
              </div>
            </div>

            <Separator />

            <div className="space-y-1.5">
              <Label htmlFor="edit-file-name">Filename</Label>
              <Input
                id="edit-file-name"
                value={filename}
                onChange={(e) => setFilename(e.target.value)}
                required
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="edit-file-expires">Expires At (optional)</Label>
              <div className="flex items-center gap-2">
                <Input
                  id="edit-file-expires"
                  type="datetime-local"
                  value={expiresAt}
                  onChange={(e) => setExpiresAt(e.target.value)}
                />
                {expiresAt && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => setExpiresAt('')}
                  >
                    Clear
                  </Button>
                )}
              </div>
              <p className="text-[11px] text-muted-foreground">
                Note: changing visibility is disallowed in MVP (server responds HTTP 422).
              </p>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="edit-file-metadata">Metadata & Tags (JSON object)</Label>
              <Textarea
                id="edit-file-metadata"
                value={metadataText}
                onChange={(e) => setMetadataText(e.target.value)}
                className="min-h-40 font-mono text-xs"
                spellCheck={false}
              />
              {jsonError && <p className="text-xs text-destructive">{jsonError}</p>}
            </div>

            <SheetFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => onOpenChange(false)}
                disabled={saving}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={saving}>
                {saving && <Loader2 className="size-4 animate-spin" />}
                Save changes
              </Button>
            </SheetFooter>
          </form>
        )}
      </SheetContent>
    </Sheet>
  );
}
