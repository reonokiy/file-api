export function formatBytes(bytes: number, decimals = 1): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes === 0) return '0 B';
  const k = 1024;
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(k)), units.length - 1);
  const value = bytes / Math.pow(k, i);
  const formatted = i === 0 ? String(Math.round(value)) : value.toFixed(decimals).replace(/\.0+$/, '');
  return `${formatted} ${units[i]}`;
}

export function formatPercent(value: number, total: number, decimals = 1): string {
  if (!Number.isFinite(total) || total <= 0) return '0%';
  const pct = (value / total) * 100;
  return `${pct.toFixed(decimals).replace(/\.0+$/, '')}%`;
}

export function formatDateTime(iso?: string | null): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }).format(date);
}

export function formatRelativeTime(iso?: string | null): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const diffMs = date.getTime() - Date.now();
  const absSec = Math.round(Math.abs(diffMs) / 1000);
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });

  if (absSec < 60) return rtf.format(Math.round(diffMs / 1000), 'second');
  const absMin = Math.round(absSec / 60);
  if (absMin < 60) return rtf.format(Math.round(diffMs / 60000), 'minute');
  const absHr = Math.round(absMin / 60);
  if (absHr < 24) return rtf.format(Math.round(diffMs / 3600000), 'hour');
  const absDay = Math.round(absHr / 24);
  if (absDay < 30) return rtf.format(Math.round(diffMs / 86400000), 'day');
  return formatDateTime(iso);
}

export function formatDurationSeconds(seconds?: number | null): string {
  if (seconds === undefined || seconds === null || seconds <= 0) return 'None';
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) {
    const m = Math.round(seconds / 60);
    return `${m}m`;
  }
  if (seconds < 86400) {
    const h = seconds / 3600;
    return `${Number.isInteger(h) ? h : h.toFixed(1)}h`;
  }
  const d = seconds / 86400;
  return `${Number.isInteger(d) ? d : d.toFixed(1)}d`;
}

export function truncateMiddle(value: string, head = 12, tail = 8): string {
  if (value.length <= head + tail + 3) return value;
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

export function normalizeBaseMime(contentType?: string | null): string {
  if (!contentType) return '';
  return contentType.split(';')[0]?.trim().toLowerCase() ?? '';
}

const SAFE_IMAGE_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
  'image/avif',
]);

const SAFE_TEXT_MIMES = new Set([
  'text/plain',
  'text/markdown',
  'text/csv',
  'text/tab-separated-values',
  'application/json',
]);

const ACTIVE_DENY_MIMES = new Set([
  'image/svg+xml',
  'text/html',
  'application/xhtml+xml',
  'text/javascript',
  'application/javascript',
  'application/xml',
  'text/xml',
  'application/x-shockwave-flash',
]);

export type SafePreviewKind = 'image' | 'text' | 'unsafe';

/**
 * Classifies whether a file MIME type may be previewed inline inside the console.
 * Only safe raster images and plain text (rendered strictly as escaped `<pre>` text)
 * are allowed. Active content (SVG, HTML, XHTML, XML, JS, Flash, etc.) and PDFs are
 * ALWAYS blocked from inline rendering and require download.
 */
export function getSafePreviewKind(contentType?: string | null): SafePreviewKind {
  const mime = normalizeBaseMime(contentType);
  if (
    !mime ||
    ACTIVE_DENY_MIMES.has(mime) ||
    mime.includes('+xml') ||
    mime.includes('xml') ||
    mime.includes('svg') ||
    mime.includes('html') ||
    mime.includes('javascript')
  ) {
    return 'unsafe';
  }
  if (SAFE_IMAGE_MIMES.has(mime)) return 'image';
  if (SAFE_TEXT_MIMES.has(mime)) return 'text';
  return 'unsafe';
}

export function isDifferentOrigin(url: string): boolean {
  try {
    const parsed = new URL(url, window.location.origin);
    return parsed.origin !== window.location.origin;
  } catch {
    return false;
  }
}

export function toDatetimeLocalValue(iso?: string | null): string {
  if (!iso) return '';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

/** Normalizes a VFS path for display/navigation without resolving `/me`. */
export function normalizeFsPath(raw: string): string {
  const cleaned = raw.trim().replace(/\\/g, '/').replace(/\/+/g, '/');
  if (!cleaned || cleaned === '/') return '/';
  const withLeading = cleaned.startsWith('/') ? cleaned : `/${cleaned}`;
  return withLeading.length > 1 && withLeading.endsWith('/')
    ? withLeading.slice(0, -1)
    : withLeading;
}

/** Joins a parent directory path and child name into a clean VFS path. */
export function joinFsPath(dirPath: string, name: string): string {
  const base = normalizeFsPath(dirPath);
  const child = name.trim().replace(/^\/+|\/+$/g, '');
  if (!child) return base;
  return base === '/' ? `/${child}` : `${base}/${child}`;
}

export interface BreadcrumbSegment {
  label: string;
  path: string;
}

export function getBreadcrumbs(path: string): BreadcrumbSegment[] {
  const normalized = normalizeFsPath(path);
  const crumbs: BreadcrumbSegment[] = [{ label: '/', path: '/' }];
  if (normalized === '/') return crumbs;
  const parts = normalized.split('/').filter(Boolean);
  let acc = '';
  for (const part of parts) {
    acc = `${acc}/${part}`;
    crumbs.push({ label: part, path: acc });
  }
  return crumbs;
}
