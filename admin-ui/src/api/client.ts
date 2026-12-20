import type { ProblemDetails } from './types';

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/** In-memory CSRF token updated from `/v1/auth/me`. */
let csrfToken: string | null = null;

/** Callback invoked when an authenticated request receives 401 Unauthorized. */
let unauthorizedHandler: (() => void) | null = null;

/** Latest ETag observed per resource key (e.g. `fs:/users/alice/doc.pdf`). */
const etagCache = new Map<string, string>();

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

export function getCsrfToken(): string | null {
  return csrfToken;
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

export function handleUnauthorized(): void {
  if (unauthorizedHandler) {
    unauthorizedHandler();
  }
}

export function rememberEtag(key: string, etag: string | null): void {
  if (etag) {
    etagCache.set(key, etag);
  }
}

export function getCachedEtag(key: string, fallbackVersion?: number): string | undefined {
  const cached = etagCache.get(key);
  if (cached) return cached;
  if (typeof fallbackVersion === 'number') return `"${fallbackVersion}"`;
  return undefined;
}

export class ApiError extends Error {
  public readonly problem: ProblemDetails;
  public readonly status: number;

  constructor(problem: ProblemDetails) {
    super(problem.detail || problem.title || `HTTP ${problem.status}`);
    this.name = 'ApiError';
    this.problem = problem;
    this.status = problem.status;
  }
}

export function toProblemDetails(err: unknown): ProblemDetails {
  if (err instanceof ApiError) {
    return err.problem;
  }
  if (err instanceof Error) {
    return {
      type: 'about:blank',
      title: 'Request Failed',
      status: 0,
      code: 'network_error',
      detail: err.message,
      retryable: true,
    };
  }
  return {
    type: 'about:blank',
    title: 'Unexpected Error',
    status: 0,
    code: 'unknown_error',
    detail: 'An unexpected error occurred.',
    retryable: false,
  };
}

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  headers?: Record<string, string>;
  query?: Record<string, string | number | boolean | undefined | null>;
  signal?: AbortSignal;
  /** Suppress global 401 session-clear hook (used for initial /v1/auth/me check). */
  skipUnauthorizedHook?: boolean;
  /** Optional key used to cache returned ETag header. */
  etagKey?: string;
}

export function buildQueryString(
  query?: Record<string, string | number | boolean | undefined | null>,
): string {
  if (!query) return '';
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (v === undefined || v === null || v === '') continue;
    params.set(k, String(v));
  }
  const s = params.toString();
  return s ? `?${s}` : '';
}

export async function parseErrorResponse(res: Response): Promise<ProblemDetails> {
  const headerReqId = res.headers.get('x-request-id') ?? undefined;
  const contentType = res.headers.get('content-type') ?? '';

  if (contentType.includes('json')) {
    try {
      const json = (await res.json()) as Partial<ProblemDetails>;
      if (json && typeof json === 'object' && ('title' in json || 'code' in json || 'detail' in json)) {
        return {
          type: json.type ?? 'about:blank',
          title: json.title ?? res.statusText ?? `HTTP ${res.status}`,
          status: json.status ?? res.status,
          detail: json.detail,
          instance: json.instance,
          code: json.code ?? `http_${res.status}`,
          retryable: Boolean(json.retryable),
          request_id: json.request_id ?? headerReqId,
          errors: Array.isArray(json.errors) ? json.errors : undefined,
        };
      }
    } catch {
      // fall through to generic ProblemDetails
    }
  }

  let textDetail: string | undefined;
  try {
    const raw = (await res.text()).trim();
    if (raw) {
      textDetail = raw.length > 400 ? `${raw.slice(0, 400)}…` : raw;
    }
  } catch {
    textDetail = undefined;
  }

  return {
    type: 'about:blank',
    title: res.statusText || `Request failed (${res.status})`,
    status: res.status,
    detail: textDetail || `The server responded with HTTP ${res.status}.`,
    code: `http_${res.status}`,
    retryable: res.status >= 500 || res.status === 429,
    request_id: headerReqId,
  };
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = options.method ?? 'GET';
  const url = `${path}${buildQueryString(options.query)}`;

  const headers: Record<string, string> = {
    Accept: 'application/json, application/problem+json',
    ...options.headers,
  };

  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  if (MUTATING_METHODS.has(method) && csrfToken) {
    headers['X-CSRF-Token'] = csrfToken;
  }

  let res: Response;
  try {
    res = await fetch(url, {
      method,
      headers,
      credentials: 'include',
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      signal: options.signal,
    });
  } catch (err) {
    throw new ApiError(toProblemDetails(err));
  }

  if (options.etagKey) {
    rememberEtag(options.etagKey, res.headers.get('etag'));
  }

  if (!res.ok) {
    const problem = await parseErrorResponse(res);
    if (res.status === 401 && !options.skipUnauthorizedHook) {
      handleUnauthorized();
    }
    throw new ApiError(problem);
  }

  if (res.status === 204 || res.headers.get('content-length') === '0') {
    return undefined as T;
  }

  const contentType = res.headers.get('content-type') ?? '';
  if (!contentType.includes('json')) {
    const text = await res.text();
    if (!text) return undefined as T;
    return JSON.parse(text) as T;
  }

  return (await res.json()) as T;
}
