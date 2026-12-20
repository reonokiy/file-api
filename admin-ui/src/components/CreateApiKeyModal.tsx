import { useEffect, useState, type FormEvent } from 'react';
import { Loader2 } from 'lucide-react';
import { createApiKey } from '@/api/endpoints';
import type { ApiKeyEnvironment, BucketDto, CreateApiKeyResponse } from '@/api/types';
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

const AVAILABLE_SCOPES = [
  { id: 'files:read', label: 'files:read', desc: 'List, inspect, and generate download URLs' },
  { id: 'files:write', label: 'files:write', desc: 'Initiate uploads, complete, and patch metadata' },
  { id: 'files:delete', label: 'files:delete', desc: 'Trigger asynchronous hard deletion' },
  { id: 'buckets:read', label: 'buckets:read', desc: 'List and inspect logical bucket policies' },
  { id: 'buckets:admin', label: 'buckets:admin', desc: 'Create, update, and delete buckets' },
  { id: 'api_keys:admin', label: 'api_keys:admin', desc: 'Manage project API keys' },
];

interface CreateApiKeyModalProps {
  open: boolean;
  buckets: BucketDto[];
  onOpenChange: (open: boolean) => void;
  onCreated: (res: CreateApiKeyResponse) => void;
}

export function CreateApiKeyModal({ open, buckets, onOpenChange, onCreated }: CreateApiKeyModalProps) {
  const [name, setName] = useState('');
  const [environment, setEnvironment] = useState<ApiKeyEnvironment>('live');
  const [scopes, setScopes] = useState<string[]>(['files:read', 'files:write']);
  const [allBuckets, setAllBuckets] = useState(true);
  const [selectedBuckets, setSelectedBuckets] = useState<string[]>([]);
  const [prefixesText, setPrefixesText] = useState('');
  const [expiresAt, setExpiresAt] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (!open) return;
    setName('');
    setEnvironment('live');
    setScopes(['files:read', 'files:write']);
    setAllBuckets(true);
    setSelectedBuckets([]);
    setPrefixesText('');
    setExpiresAt('');
    setError(null);
  }, [open]);

  const toggleScope = (scopeId: string) => {
    setScopes((prev) =>
      prev.includes(scopeId) ? prev.filter((s) => s !== scopeId) : [...prev, scopeId],
    );
  };

  const toggleBucket = (bucketId: string) => {
    setSelectedBuckets((prev) =>
      prev.includes(bucketId) ? prev.filter((id) => id !== bucketId) : [...prev, bucketId],
    );
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (scopes.length === 0) {
      setError(new Error('Select at least one permission scope.'));
      return;
    }
    if (!allBuckets && selectedBuckets.length === 0) {
      setError(new Error('Select at least one bucket or allow all buckets.'));
      return;
    }

    const prefixes = prefixesText
      .split(/[,\n]/)
      .map((s) => s.trim())
      .filter(Boolean);

    setSaving(true);
    try {
      const res = await createApiKey({
        name: name.trim(),
        environment,
        scopes,
        allowed_bucket_ids: allBuckets ? ['*'] : selectedBuckets,
        allowed_prefixes: prefixes.length > 0 ? prefixes : undefined,
        expires_at: expiresAt ? new Date(expiresAt).toISOString() : undefined,
      });
      onCreated(res);
      onOpenChange(false);
    } catch (err) {
      setError(err);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>Create API Key</DialogTitle>
          <DialogDescription>
            API keys authenticate Data Plane calls via{' '}
            <code className="font-mono">Authorization: Bearer</code>. Admin routes are never
            accessible with an API key.
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
          {error != null && <ProblemBanner error={error} />}

          <div className="grid gap-3 sm:grid-cols-3">
            <div className="space-y-1.5 sm:col-span-2">
              <Label htmlFor="key-name">Key Name</Label>
              <Input
                id="key-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. backend-upload-service"
                required
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="key-env">Environment</Label>
              <Select
                value={environment}
                onValueChange={(v) => setEnvironment(v as ApiKeyEnvironment)}
              >
                <SelectTrigger id="key-env">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="live">live</SelectItem>
                  <SelectItem value="test">test</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className="space-y-2">
            <Label>Scopes</Label>
            <div className="grid gap-2 sm:grid-cols-2">
              {AVAILABLE_SCOPES.map((scope) => (
                <label
                  key={scope.id}
                  className="flex items-start gap-2 rounded-lg border p-2.5 text-xs hover:bg-muted/40 cursor-pointer"
                >
                  <Checkbox
                    checked={scopes.includes(scope.id)}
                    onCheckedChange={() => toggleScope(scope.id)}
                    className="mt-0.5"
                  />
                  <span>
                    <span className="block font-mono font-medium">{scope.label}</span>
                    <span className="block text-muted-foreground">{scope.desc}</span>
                  </span>
                </label>
              ))}
            </div>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <Label>Allowed Buckets</Label>
              <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer">
                <Checkbox
                  checked={allBuckets}
                  onCheckedChange={(checked) => setAllBuckets(checked === true)}
                />
                All buckets (*)
              </label>
            </div>
            {!allBuckets && (
              <div className="max-h-32 overflow-y-auto rounded-lg border p-2 space-y-1">
                {buckets.length === 0 ? (
                  <p className="p-2 text-xs text-muted-foreground">No buckets available yet.</p>
                ) : (
                  buckets.map((bucket) => (
                    <label
                      key={bucket.id}
                      className="flex items-center gap-2 rounded px-2 py-1.5 text-xs hover:bg-muted/50 cursor-pointer"
                    >
                      <Checkbox
                        checked={selectedBuckets.includes(bucket.id)}
                        onCheckedChange={() => toggleBucket(bucket.id)}
                      />
                      <span className="font-medium">{bucket.name}</span>
                      <span className="font-mono text-muted-foreground truncate">{bucket.id}</span>
                    </label>
                  ))
                )}
              </div>
            )}
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="key-prefixes">Allowed Path Prefixes (optional)</Label>
              <Textarea
                id="key-prefixes"
                value={prefixesText}
                onChange={(e) => setPrefixesText(e.target.value)}
                placeholder="uploads/, avatars/"
                className="min-h-16 font-mono text-xs"
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="key-expires">Expires At (optional)</Label>
              <Input
                id="key-expires"
                type="datetime-local"
                value={expiresAt}
                onChange={(e) => setExpiresAt(e.target.value)}
              />
              <p className="text-[11px] text-muted-foreground">
                Leave empty for a non-expiring credential.
              </p>
            </div>
          </div>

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
              Generate key
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
