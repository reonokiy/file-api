import { useEffect, useState, type FormEvent } from 'react';
import { Loader2 } from 'lucide-react';
import { createBucket, patchBucket } from '@/api/endpoints';
import type { BucketDto, Visibility } from '@/api/types';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Checkbox } from '@/components/ui/checkbox';
import { Textarea } from '@/components/ui/textarea';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { ProblemBanner } from '@/components/ProblemBanner';

interface BucketModalProps {
  open: boolean;
  editing: BucketDto | null;
  onOpenChange: (open: boolean) => void;
  onSaved: (bucket: BucketDto) => void;
}

function splitList(raw: string): string[] {
  return raw
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function BucketModal({ open, editing, onOpenChange, onSaved }: BucketModalProps) {
  const [name, setName] = useState('');
  const [region, setRegion] = useState('');
  const [visibility, setVisibility] = useState<Visibility>('private');
  const [maxFileMb, setMaxFileMb] = useState('64');
  const [allowedMime, setAllowedMime] = useState('');
  const [defaultTtl, setDefaultTtl] = useState('');
  const [corsOrigins, setCorsOrigins] = useState('');
  const [pathUniqueness, setPathUniqueness] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    if (editing) {
      setName(editing.name);
      setRegion(editing.region);
      setVisibility(editing.visibility);
      setMaxFileMb(String(Math.round((editing.max_file_bytes / (1024 * 1024)) * 100) / 100));
      setAllowedMime((editing.allowed_mime_types ?? []).join('\n'));
      setDefaultTtl(editing.default_ttl_seconds ? String(editing.default_ttl_seconds) : '');
      setCorsOrigins((editing.cors_origins ?? []).join('\n'));
      setPathUniqueness(editing.path_uniqueness);
    } else {
      setName('');
      setRegion('');
      setVisibility('private');
      setMaxFileMb('64');
      setAllowedMime('');
      setDefaultTtl('');
      setCorsOrigins('http://localhost:5173');
      setPathUniqueness(false);
    }
  }, [open, editing]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    const parsedMb = Number.parseFloat(maxFileMb);
    const maxBytes =
      Number.isFinite(parsedMb) && parsedMb > 0 ? Math.round(parsedMb * 1024 * 1024) : undefined;
    const mimes = splitList(allowedMime);
    const origins = splitList(corsOrigins);
    const parsedTtl = defaultTtl.trim() ? Number.parseInt(defaultTtl.trim(), 10) : undefined;

    setSaving(true);
    try {
      const saved = editing
        ? await patchBucket(
            editing.id,
            {
              max_file_bytes: maxBytes,
              allowed_mime_types: mimes.length > 0 ? mimes : undefined,
              default_ttl_seconds:
                parsedTtl !== undefined && Number.isFinite(parsedTtl) && parsedTtl > 0
                  ? parsedTtl
                  : undefined,
              cors_origins: origins,
              path_uniqueness: pathUniqueness,
            },
            editing.version,
          )
        : await createBucket({
            name: name.trim(),
            region: region.trim() || undefined,
            visibility,
            max_file_bytes: maxBytes,
            allowed_mime_types: mimes.length > 0 ? mimes : undefined,
            default_ttl_seconds:
              parsedTtl !== undefined && Number.isFinite(parsedTtl) && parsedTtl > 0
                ? parsedTtl
                : undefined,
            cors_origins: origins,
            path_uniqueness: pathUniqueness,
          });
      onSaved(saved);
      onOpenChange(false);
    } catch (err) {
      setError(err);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{editing ? `Edit Bucket: ${editing.name}` : 'Create Logical Bucket'}</DialogTitle>
          <DialogDescription>
            {editing
              ? 'Updates are guarded with optimistic concurrency (If-Match ETag).'
              : 'Configure upload limits, MIME policies, default TTL, and path uniqueness.'}
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
          {error != null && <ProblemBanner error={error} />}

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="bucket-name">Name</Label>
              <Input
                id="bucket-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. user-avatars"
                disabled={Boolean(editing)}
                required
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="bucket-region">Region (optional)</Label>
              <Input
                id="bucket-region"
                value={region}
                onChange={(e) => setRegion(e.target.value)}
                placeholder="us-west-004"
                disabled={Boolean(editing)}
                className="font-mono text-xs"
              />
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div className="space-y-1.5">
              <Label htmlFor="bucket-visibility">Visibility</Label>
              <Select
                value={visibility}
                onValueChange={(v) => setVisibility(v as Visibility)}
                disabled={Boolean(editing)}
              >
                <SelectTrigger id="bucket-visibility">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="private">private</SelectItem>
                  <SelectItem value="public">public</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="bucket-max-mb">Max File (MiB)</Label>
              <Input
                id="bucket-max-mb"
                type="number"
                min={0.1}
                step="any"
                value={maxFileMb}
                onChange={(e) => setMaxFileMb(e.target.value)}
                className="tabular-nums"
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="bucket-ttl">Default TTL (s)</Label>
              <Input
                id="bucket-ttl"
                type="number"
                min={1}
                value={defaultTtl}
                onChange={(e) => setDefaultTtl(e.target.value)}
                placeholder="Never"
                className="tabular-nums"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="bucket-mimes">Allowed MIME Types (comma or newline separated)</Label>
            <Textarea
              id="bucket-mimes"
              value={allowedMime}
              onChange={(e) => setAllowedMime(e.target.value)}
              placeholder="image/*, application/pdf (leave empty to allow any)"
              className="min-h-16 font-mono text-xs"
            />
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="bucket-cors">CORS Origins (comma or newline separated)</Label>
            <Textarea
              id="bucket-cors"
              value={corsOrigins}
              onChange={(e) => setCorsOrigins(e.target.value)}
              placeholder="http://localhost:5173"
              className="min-h-16 font-mono text-xs"
            />
          </div>

          <label className="flex items-start gap-2.5 rounded-lg border p-3 cursor-pointer">
            <Checkbox
              checked={pathUniqueness}
              onCheckedChange={(checked) => setPathUniqueness(checked === true)}
              className="mt-0.5"
            />
            <span className="space-y-0.5 leading-tight">
              <span className="block text-sm font-medium">Enforce path uniqueness</span>
              <span className="block text-xs text-muted-foreground">
                Prevent multiple active files from sharing the same virtual path within this bucket.
              </span>
            </span>
          </label>

          <DialogFooter>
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
              {editing ? 'Save policy' : 'Create bucket'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
