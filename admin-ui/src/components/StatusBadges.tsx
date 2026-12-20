import {
  CheckCircle2,
  Eye,
  File,
  Folder,
  Globe,
  HardDrive,
  Lock,
  Network,
  PencilLine,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import type {
  AuditOutcome,
  DeliveryMode,
  JobStatus,
  NetworkZone,
  NodeKind,
  NodeStatus,
  Permission,
  Role,
} from '@/api/types';

export function PermissionBadge({ permission }: { permission: Permission }) {
  switch (permission) {
    case 'write':
      return (
        <Badge variant="success">
          <PencilLine className="size-3" />
          write
        </Badge>
      );
    case 'read':
      return (
        <Badge variant="info">
          <Eye className="size-3" />
          read
        </Badge>
      );
    case 'none':
      return (
        <Badge variant="destructive">
          <ShieldAlert className="size-3" />
          none
        </Badge>
      );
  }
}

export function NodeKindBadge({ kind, isSystem }: { kind: NodeKind; isSystem?: boolean }) {
  if (kind === 'dir') {
    return (
      <Badge variant={isSystem ? 'secondary' : 'outline'} className="font-mono text-[11px]">
        <Folder className="size-3" />
        {isSystem ? 'system dir' : 'dir'}
      </Badge>
    );
  }
  return (
    <Badge variant="outline" className="font-mono text-[11px] text-muted-foreground">
      <File className="size-3" />
      file
    </Badge>
  );
}

export function NodeStatusBadge({ status }: { status: NodeStatus }) {
  switch (status) {
    case 'active':
      return <Badge variant="success">active</Badge>;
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

export function AuditOutcomeBadge({ outcome }: { outcome: AuditOutcome }) {
  switch (outcome) {
    case 'success':
      return <Badge variant="success">success</Badge>;
    case 'denied':
      return <Badge variant="warning">denied</Badge>;
    case 'error':
      return <Badge variant="destructive">error</Badge>;
  }
}

export function DeliveryBadge({ delivery }: { delivery?: DeliveryMode | null }) {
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
  return <Badge variant={role === 'admin' ? 'default' : 'secondary'}>{role}</Badge>;
}

export function NetworkZoneBadge({ zone }: { zone: NetworkZone }) {
  return zone === 'internal' ? (
    <Badge variant="info" title="Served via internal listener zone">
      <Network className="size-3" />
      Internal
    </Badge>
  ) : (
    <Badge variant="outline" title="Served via external listener zone">
      <Globe className="size-3" />
      External
    </Badge>
  );
}

export function SystemLockBadge() {
  return (
    <Badge variant="secondary" className="text-[11px]">
      <Lock className="size-3" />
      system
    </Badge>
  );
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
