import { abortUpload, completeUpload, initUpload } from './endpoints';
import type { BucketId, FileDto, UploadId } from './types';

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
 * Performs a direct browser Presigned PUT to B2 / RustFS using XMLHttpRequest
 * so we can report live upload progress.
 *
 * IMPORTANT: Never sets `Content-Length` manually (browsers forbid it).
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
          'Direct storage upload failed due to a network or CORS error. Verify bucket CORS allows this origin and PUT method.',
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
  bucketId: BucketId;
  file: File;
  path?: string;
  ttlSeconds?: number;
  signal?: AbortSignal;
  onPhase?: (phase: 'initiating' | 'uploading' | 'completing', uploadId?: UploadId) => void;
  onProgress?: (loaded: number, total: number) => void;
}

/**
 * Full 3-phase direct upload flow:
 * 1. `POST /v1/uploads` -> allocate quota + receive staging presigned PUT URL
 * 2. Browser `PUT` directly to `upload.url` (no `Content-Length` header)
 * 3. `POST /v1/uploads/{upload_id}/complete` -> verify, copy to immutable key, commit `ready`
 */
export async function runDirectUpload(params: RunDirectUploadParams): Promise<FileDto> {
  const { bucketId, file, path, ttlSeconds, signal, onPhase, onProgress } = params;
  const contentType = file.type && file.type.trim() !== '' ? file.type : 'application/octet-stream';

  onPhase?.('initiating');
  const init = await initUpload({
    bucket_id: bucketId,
    filename: file.name,
    path: path?.trim() || undefined,
    content_type: contentType,
    size_bytes: file.size,
    ttl_seconds: ttlSeconds,
    mode: 'single',
  });

  if (init.upload.mode !== 'single') {
    await abortUpload(init.upload_id).catch(() => undefined);
    throw new Error(`Unsupported upload mode "${init.upload.mode}" in MVP console.`);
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
    // Best-effort abort so reserved quota is freed promptly on failure/cancel.
    await abortUpload(init.upload_id).catch(() => undefined);
    throw err;
  }

  onPhase?.('completing', init.upload_id);
  onProgress?.(file.size, file.size);

  return completeUpload(init.upload_id, {
    etag: putResult.etag,
  });
}
