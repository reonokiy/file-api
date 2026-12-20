import { CheckCircle2, Globe, Lock, ShieldCheck, Zap, HardDrive } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import type { DeliveryMode, FileStatus, JobStatus, Role, Visibility } from '@/api/types';

export function FileStatusBadge({ status }: { status: FileStatus }) {
  switch (status) {
    case 'ready':
      return <Badge variant="success">ready</Badge>;
    case 'pending':
      return <Badge variant="warning">pending</Badge>;
    case 'deleting':
      return <Badge variant="destructive">deleting</Badge>;
    case 'deleted':
      return <Badge variant="secondary">deleted</Badge>;
  }
}

export function JobStatusBadge({ status }: { status: JobStatus }) {
  switch (status) {
    case 'done':
      return <Badge variant="success">done</Badge>;
    case 'running':
      return <Badge variant="info">running</Badge>;
    case 'pending':
      return <Badge variant="warning">pending</Badge>;
    case 'dead':
      return <Badge variant="destructive">dead</Badge>;
  }
}

export function VisibilityBadge({ visibility }: { visibility: Visibility }) {
  return visibility === 'public' ? (
    <Badge variant="info">
      <Globe className="size-3" />
      public
    </Badge>
  ) : (
    <Badge variant="secondary">
      <Lock className="size-3" />
      private
    </Badge>
  );
}

export function DeliveryBadge({ delivery }: { delivery?: DeliveryMode }) {
  if (!delivery) return null;
  return delivery === 'cache' ? (
    <Badge variant="success">
      <Zap className="size-3" />
      cache
    </Badge>
  ) : (
    <Badge variant="info">
      <HardDrive className="size-3" />
      direct
    </Badge>
  );
}

export function ChecksumBadge({ verified }: { verified: boolean }) {
  return verified ? (
    <Badge variant="success" title="SHA-256 checksum verified">
      <ShieldCheck className="size-3" />
      verified
    </Badge>
  ) : (
    <Badge variant="outline" className="text-muted-foreground">
      unverified
    </Badge>
  );
}

export function RoleBadge({ role }: { role: Role }) {
  const variant =
    role === 'owner'
      ? 'default'
      : role === 'admin'
        ? 'info'
        : role === 'developer'
          ? 'secondary'
          : 'outline';
  return <Badge variant={variant}>{role}</Badge>;
}

export function HealthBadge({ ok, label }: { ok: boolean; label: string }) {
  return ok ? (
    <Badge variant="success">
      <CheckCircle2 className="size-3" />
      {label}
    </Badge>
  ) : (
    <Badge variant="destructive">{label}</Badge>
  );
}
