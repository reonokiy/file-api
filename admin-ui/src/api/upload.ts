import {
  ApiError,
  buildQueryString,
  getCsrfToken,
  handleUnauthorized,
  parseErrorResponse,
  toProblemDetails,
} from './client';
import { abortUpload, completeUpload, initUpload } from './endpoints';
import type { FsNodeDto, UploadCompleteResponse, UploadId } from './types';

/** Forbidden browser headers that must never be set manually on XMLHttpRequest. */
const FORBIDDEN_XHR_HEADERS = new Set([
  'content-length',
  'host',
  'origin',
  'referer',
  'connection',
  'expect',
  'user-agent',
  'transfer-encoding',
]);

export interface PresignedPutResult {
  etag?: string;
}

export interface DirectPutOptions {
  method: string;
  url: string;
  headers: Record<string, string>;
  file: File;
  onProgress?: (loaded: number, total: number) => void;
  signal?: AbortSignal;
}

/**
 * Performs a direct browser Presigned PUT to object storage (B2 / RustFS / MinIO)
 * using XMLHttpRequest so we can report live upload progress.
 *
 * IMPORTANT: Never sets `Content-Length` manually (browsers forbid it), and never
 * attaches session cookies or `X-CSRF-Token` to cross-origin storage URLs.
 */
export function putToPresignedUrl(options: DirectPutOptions): Promise<PresignedPutResult> {
  const { method, url, headers, file, onProgress, signal } = options;

  return new Promise<PresignedPutResult>((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open(method || 'PUT', url, true);

    for (const [key, value] of Object.entries(headers)) {
      if (FORBIDDEN_XHR_HEADERS.has(key.toLowerCase())) {
        continue;
      }
      xhr.setRequestHeader(key, value);
    }

    const handleAbort = () => {
      xhr.abort();
    };

    if (signal) {
      if (signal.aborted) {
        reject(new DOMException('Upload aborted', 'AbortError'));
        return;
      }
      signal.addEventListener('abort', handleAbort, { once: true });
    }

    const cleanup = () => {
      if (signal) {
        signal.removeEventListener('abort', handleAbort);
      }
    };

    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable && onProgress) {
        onProgress(event.loaded, event.total);
      } else if (onProgress) {
        onProgress(event.loaded, file.size);
      }
    };

    xhr.onload = () => {
      cleanup();
      if (xhr.status >= 200 && xhr.status < 300) {
        const rawEtag = xhr.getResponseHeader('etag') ?? xhr.getResponseHeader('ETag');
        const cleaned = rawEtag ? rawEtag.replace(/^"|"$/g, '') : undefined;
        resolve({ etag: cleaned });
      } else {
        reject(
          new Error(
            `Direct storage upload failed (HTTP ${xhr.status}${xhr.statusText ? `: ${xhr.statusText}` : ''}).`,
          ),
        );
      }
    };

    xhr.onerror = () => {
      cleanup();
      reject(
        new Error(
          'Direct storage upload failed due to a network or CORS error. Verify storage CORS allows this origin and PUT method.',
        ),
      );
    };

    xhr.onabort = () => {
      cleanup();
      reject(new DOMException('Upload aborted', 'AbortError'));
    };

    xhr.send(file);
  });
}

export interface RunDirectUploadParams {
  path: string;
  file: File;
  /** Optional explicit MIME type; when omitted, backend infers from `path`. */
  contentType?: string;
  /** Defaults to `true` (atomically replaces an existing file at `path`). */
  overwrite?: boolean;
  ttlSeconds?: number;
  checksumSha256?: string;
  signal?: AbortSignal;
  onPhase?: (phase: 'initiating' | 'uploading' | 'completing', uploadId?: UploadId) => void;
  onProgress?: (loaded: number, total: number) => void;
}

/**
 * Full 3-phase direct VFS upload flow:
 * 1. `POST /v1/fs/uploads` -> allocate quota + receive staging presigned PUT URL
 * 2. Browser `PUT` directly to `upload.url` (no `Content-Length` header)
 * 3. `POST /v1/fs/uploads/{upload_id}/complete` -> verify and promote atomically to `fs_nodes`
 */
export async function runDirectUpload(
  params: RunDirectUploadParams,
): Promise<UploadCompleteResponse> {
  const {
    path,
    file,
    contentType,
    overwrite = true,
    ttlSeconds,
    checksumSha256,
    signal,
    onPhase,
    onProgress,
  } = params;

  const trimmedType = contentType?.trim() || (file.type?.trim() ? file.type.trim() : undefined);

  onPhase?.('initiating');
  const init = await initUpload({
    path,
    size_bytes: file.size,
    content_type: trimmedType,
    overwrite,
    ttl_seconds: ttlSeconds,
    checksum_sha256: checksumSha256,
  });

  if (init.upload.mode !== 'single') {
    await abortUpload(init.upload_id).catch(() => undefined);
    throw new Error(`Unsupported upload mode "${init.upload.mode}".`);
  }

  onPhase?.('uploading', init.upload_id);
  let putResult: PresignedPutResult;
  try {
    putResult = await putToPresignedUrl({
      method: init.upload.method,
      url: init.upload.url,
      headers: init.upload.headers,
      file,
      onProgress,
      signal,
    });
  } catch (err) {
    // Best-effort abort so reserved quota is released promptly on failure/cancel.
    await abortUpload(init.upload_id).catch(() => undefined);
    throw err;
  }

  onPhase?.('completing', init.upload_id);
  onProgress?.(file.size, file.size);

  return completeUpload(init.upload_id, {
    etag: putResult.etag,
  });
}

export interface PutSmallContentParams {
  path: string;
  body: Blob | File | ArrayBuffer;
  contentType?: string;
  overwrite?: boolean;
  checksumSha256?: string;
  ttlSeconds?: number;
  signal?: AbortSignal;
}

/**
 * 1-step small file upload (`PUT /v1/fs/content`) through the control plane.
 * Respects `PROXY_UPLOAD_MAX_BYTES` on the server and includes `X-CSRF-Token`.
 */
export async function putSmallContent(params: PutSmallContentParams): Promise<FsNodeDto> {
  const { path, body, contentType, overwrite = true, checksumSha256, ttlSeconds, signal } = params;
  const query = buildQueryString({
    path,
    overwrite,
    checksum_sha256: checksumSha256,
    ttl_seconds: ttlSeconds,
  });

  const headers: Record<string, string> = {
    Accept: 'application/json, application/problem+json',
  };
  if (contentType?.trim()) {
    headers['Content-Type'] = contentType.trim();
  } else if (body instanceof File && body.type) {
    headers['Content-Type'] = body.type;
  } else {
    headers['Content-Type'] = 'application/octet-stream';
  }

  const csrf = getCsrfToken();
  if (csrf) {
    headers['X-CSRF-Token'] = csrf;
  }

  let res: Response;
  try {
    res = await fetch(`/v1/fs/content${query}`, {
      method: 'PUT',
      headers,
      credentials: 'include',
      body,
      signal,
    });
  } catch (err) {
    throw new ApiError(toProblemDetails(err));
  }

  if (!res.ok) {
    const problem = await parseErrorResponse(res);
    if (res.status === 401) {
      handleUnauthorized();
    }
    throw new ApiError(problem);
  }

  return (await res.json()) as FsNodeDto;
}
