import { useEffect, useState } from 'react';
import { AlertTriangle } from 'lucide-react';
import type { CreateApiKeyResponse } from '@/api/types';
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
import { Checkbox } from '@/components/ui/checkbox';
import { CopyButton } from '@/components/CopyButton';

interface SecretRevealModalProps {
  created: CreateApiKeyResponse | null;
  onClose: () => void;
}

export function SecretRevealModal({ created, onClose }: SecretRevealModalProps) {
  const [acknowledged, setAcknowledged] = useState(false);

  useEffect(() => {
    setAcknowledged(false);
  }, [created]);

  return (
    <Dialog
      open={Boolean(created)}
      onOpenChange={(open) => {
        if (!open && acknowledged) {
          onClose();
        }
      }}
    >
      <DialogContent
        showCloseButton={false}
        onEscapeKeyDown={(e) => {
          if (!acknowledged) e.preventDefault();
        }}
        onPointerDownOutside={(e) => {
          if (!acknowledged) e.preventDefault();
        }}
        className="sm:max-w-lg"
      >
        <DialogHeader>
          <DialogTitle>Save your API Key secret</DialogTitle>
          <DialogDescription>
            Key <span className="font-medium text-foreground">{created?.api_key.name}</span> was
            created successfully.
          </DialogDescription>
        </DialogHeader>

        <Alert variant="warning">
          <AlertTriangle className="size-4" />
          <AlertTitle>Shown only once</AlertTitle>
          <AlertDescription>
            Only an HMAC hash of this credential is stored on the server. Once you close this dialog,
            it cannot be retrieved again.
          </AlertDescription>
        </Alert>

        {created && (
          <div className="space-y-2">
            <div className="flex items-center gap-2 rounded-lg border bg-muted/50 p-3">
              <code className="flex-1 font-mono text-xs break-all select-all">
                {created.secret}
              </code>
              <CopyButton value={created.secret} variant="outline" size="sm" />
            </div>
            <p className="text-[11px] text-muted-foreground font-mono">
              Prefix: {created.api_key.prefix} · ID: {created.api_key.id}
            </p>
          </div>
        )}

        <label className="flex items-center gap-2.5 text-sm cursor-pointer">
          <Checkbox
            checked={acknowledged}
            onCheckedChange={(checked) => setAcknowledged(checked === true)}
          />
          <span>I have copied and stored this secret securely.</span>
        </label>

        <DialogFooter>
          <Button type="button" onClick={onClose} disabled={!acknowledged}>
            Done
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
