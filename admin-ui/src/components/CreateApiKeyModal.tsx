import { useEffect, useState, type FormEvent } from 'react';
import { useMutation } from '@tanstack/react-query';
import { Loader2, Plus, X } from 'lucide-react';
import { createApiKey } from '@/api/endpoints';
import { toProblemDetails } from '@/api/client';
import type {
  ApiKeyEnvironment,
  CreateApiKeyResponse,
  Permission,
  ProblemDetails,
} from '@/api/types';
import { normalizeFsPath } from '@/lib/format';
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
import { Badge } from '@/components/ui/badge';
import { Textarea } from '@/components/ui/textarea';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { ProblemBanner } from '@/components/ProblemBanner';

interface CreateApiKeyModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: (res: CreateApiKeyResponse) => void;
}

function parsePrefixes(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => normalizeFsPath(part));
}

export function CreateApiKeyModal({ open, onOpenChange, onCreated }: CreateApiKeyModalProps) {
  const [name, setName] = useState('');
  const [environment, setEnvironment] = useState<ApiKeyEnvironment>('live');
  const [permission, setPermission] = useState<'read' | 'write'>('read');
  const [prefixInput, setPrefixInput] = useState('');
  const [prefixes, setPrefixes] = useState<string[]>([]);
  const [expiresAt, setExpiresAt] = useState('');
  const [problem, setProblem] = useState<ProblemDetails | null>(null);

  useEffect(() => {
    if (open) {
      setName('');
      setEnvironment('live');
      setPermission('read');
      setPrefixInput('');
      setPrefixes([]);
      setExpiresAt('');
      setProblem(null);
    }
  }, [open]);

  const mutation = useMutation({
    mutationFn: () => {
      const pending = parsePrefixes(prefixInput);
      const mergedPrefixes = Array.from(new Set([...prefixes, ...pending]));

      let isoExpiry: string | undefined;
      if (expiresAt.trim()) {
        const dt = new Date(expiresAt);
        if (!Number.isNaN(dt.getTime())) {
          isoExpiry = dt.toISOString();
        }
      }

      return createApiKey({
        name: name.trim(),
        environment,
        permission: permission as Permission,
        allowed_prefixes: mergedPrefixes,
        expires_at: isoExpiry ?? null,
      });
    },
    onSuccess: (res) => {
      onCreated(res);
      onOpenChange(false);
    },
    onError: (err) => {
      setProblem(toProblemDetails(err));
    },
  });

  const addPrefixesFromInput = () => {
    const parsed = parsePrefixes(prefixInput);
    if (parsed.length === 0) return;
    setPrefixes((prev) => Array.from(new Set([...prev, ...parsed])));
    setPrefixInput('');
  };

  const removePrefix = (target: string) => {
    setPrefixes((prev) => prev.filter((p) => p !== target));
  };

  const handleSubmit = (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    if (!name.trim()) {
      setProblem({
        type: 'about:blank',
        title: 'Validation Error',
        status: 400,
        code: 'validation_error',
        detail: 'API key name is required.',
        retryable: false,
      });
      return;
    }
    mutation.mutate();
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Create API Key</DialogTitle>
          <DialogDescription>
            Generate a scoped Bearer token owned by your account. Effective access is always
            intersected with your user permissions.
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleSubmit} className="space-y-4">
          {problem && <ProblemBanner problem={problem} />}

          <div className="space-y-1.5">
            <Label htmlFor="api-key-name">Name</Label>
            <Input
              id="api-key-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. CI backup uploader"
              required
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="api-key-permission">Permission</Label>
              <Select
                value={permission}
                onValueChange={(value) => setPermission(value as 'read' | 'write')}
              >
                <SelectTrigger id="api-key-permission">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="read">read (list, stat, download)</SelectItem>
                  <SelectItem value="write">write (read + upload, mkdir, move, delete)</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="api-key-env">Environment</Label>
              <Select
                value={environment}
                onValueChange={(value) => setEnvironment(value as ApiKeyEnvironment)}
              >
                <SelectTrigger id="api-key-env">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="live">live (fapi_live_...)</SelectItem>
                  <SelectItem value="test">test (fapi_test_...)</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className="space-y-2">
            <Label htmlFor="api-key-prefixes">Allowed Directory Prefixes (optional)</Label>
            <div className="flex items-start gap-2">
              <Textarea
                id="api-key-prefixes"
                value={prefixInput}
                onChange={(e) => setPrefixInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !e.shiftKey) {
                    e.preventDefault();
                    addPrefixesFromInput();
                  }
                }}
                placeholder="One per line or comma-separated, e.g. /me/exports, /shared/reports"
                rows={2}
                className="font-mono text-xs"
              />
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={addPrefixesFromInput}
                disabled={!prefixInput.trim()}
                className="shrink-0"
              >
                <Plus className="size-3.5" />
                Add
              </Button>
            </div>

            {prefixes.length > 0 && (
              <div className="flex flex-wrap gap-1.5 pt-1">
                {prefixes.map((prefix) => (
                  <Badge key={prefix} variant="secondary" className="gap-1 font-mono text-[11px]">
                    <span>{prefix}</span>
                    <button
                      type="button"
                      onClick={() => removePrefix(prefix)}
                      className="rounded-sm hover:text-destructive cursor-pointer"
                      aria-label={`Remove ${prefix}`}
                    >
                      <X className="size-3" />
                    </button>
                  </Badge>
                ))}
              </div>
            )}

            <p className="text-xs text-muted-foreground">
              Empty = unrestricted within your own account&apos;s effective directory permissions.
              Note: <code className="font-mono">/me</code> is normalized or expanded according to
              your home path on the server.
            </p>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="api-key-expiry">Expiration (optional)</Label>
            <Input
              id="api-key-expiry"
              type="datetime-local"
              value={expiresAt}
              onChange={(e) => setExpiresAt(e.target.value)}
            />
          </div>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
              disabled={mutation.isPending}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={mutation.isPending}>
              {mutation.isPending && <Loader2 className="size-4 animate-spin" />}
              Create Key
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
