export const API_BASE = (import.meta.env.VITE_API_BASE_URL ?? '/api/v1').replace(/\/+$/, '');

const CSRF_COOKIE = 'phishlab_csrf';
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export class ApiError extends Error {
  status: number;
  code: string;
  details?: Record<string, any>;

  constructor(status: number, code: string, message: string, details?: Record<string, any>) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export type QueryValue = string | number | boolean | null | undefined;

export function withQuery(path: string, params: Record<string, QueryValue> = {}): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue;
    search.set(key, String(value));
  }
  const query = search.toString();
  return query ? `${path}?${query}` : path;
}

export function readCookie(name: string): string | null {
  if (typeof document === 'undefined') return null;
  for (const part of document.cookie.split(';')) {
    const [rawKey, ...rest] = part.trim().split('=');
    if (rawKey === name) return decodeURIComponent(rest.join('='));
  }
  return null;
}

async function toApiError(response: Response): Promise<ApiError> {
  let payload: any = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }
  const envelope = payload && typeof payload === 'object' ? payload.error : null;
  if (envelope && typeof envelope === 'object') {
    return new ApiError(
      response.status,
      typeof envelope.code === 'string' ? envelope.code : 'request_failed',
      typeof envelope.message === 'string' ? envelope.message : `Request failed with status ${response.status}.`,
      envelope.details,
    );
  }
  const message =
    payload && typeof payload === 'object' && typeof payload.detail === 'string'
      ? payload.detail
      : `Request failed with status ${response.status}.`;
  return new ApiError(response.status, 'request_failed', message);
}

interface RequestOptions {
  method?: string;
  json?: unknown;
  body?: BodyInit;
  signal?: AbortSignal;
  headers?: Record<string, string>;
}

export async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = (options.method ?? 'GET').toUpperCase();
  const headers: Record<string, string> = { Accept: 'application/json', ...(options.headers ?? {}) };
  let body = options.body;

  if (options.json !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(options.json);
  }
  if (!SAFE_METHODS.has(method)) {
    const csrf = readCookie(CSRF_COOKIE);
    if (csrf) headers['X-CSRF-Token'] = csrf;
  }
  if (body instanceof FormData) {
    delete headers['Content-Type'];
  }

  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path.startsWith('/') ? path : `/${path}`}`, {
      method,
      headers,
      body,
      credentials: 'include',
      cache: 'no-store',
      redirect: 'error',
      signal: options.signal,
    });
  } catch (error) {
    if ((error as Error)?.name === 'AbortError') throw error;
    throw new ApiError(0, 'network_error', 'Could not reach the PhishLab API. Check your connection and try again.');
  }

  if (!response.ok) {
    const apiError = await toApiError(response);
    if (response.status === 401 && path !== '/auth/login' && apiError.code !== 'invalid_current_password') {
      window.dispatchEvent(new Event('phishlab:auth-expired'));
    }
    throw apiError;
  }

  if (response.status === 204) return undefined as T;
  const text = await response.text();
  if (!text) return undefined as T;
  const contentType = response.headers.get('content-type') ?? '';
  if (contentType.includes('json')) return JSON.parse(text) as T;
  return text as unknown as T;
}

function filenameFromDisposition(header: string | null, fallback: string): string {
  if (!header) return fallback;
  const utfMatch = /filename\*=UTF-8''([^;]+)/i.exec(header);
  if (utfMatch) {
    try {
      return decodeURIComponent(utfMatch[1]);
    } catch {
      return fallback;
    }
  }
  const plain = /filename="?([^";]+)"?/i.exec(header);
  return plain ? plain[1] : fallback;
}

export async function downloadFile(path: string, fallbackName = 'phishlab-download', expected?: unknown): Promise<string> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path.startsWith('/') ? path : `/${path}`}`, {
      method: 'GET',
      credentials: 'include',
      cache: 'no-store',
      redirect: 'error',
      headers: { Accept: '*/*' },
    });
  } catch {
    throw new ApiError(0, 'network_error', 'Could not reach the PhishLab API to download this file.');
  }
  if (!response.ok) {
    if (response.status === 401) window.dispatchEvent(new Event('phishlab:auth-expired'));
    throw await toApiError(response);
  }
  const blob = await response.blob();
  let status = 'SHA-256 verification unavailable: no valid checksum recorded.';
  if (typeof expected === 'string' && /^[0-9a-f]{64}$/i.test(expected)) {
    if (globalThis.crypto?.subtle) {
      const digest = await crypto.subtle.digest('SHA-256', await blob.arrayBuffer());
      const actual = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2,'0')).join('');
      if (actual !== expected.toLowerCase()) {
        throw new Error('SHA-256 mismatch. Download blocked. Check the report with an administrator.');
      }
      status = 'SHA-256 verified against the stored checksum.';
    } else {
      status = 'SHA-256 verification unavailable in this browser context.';
    }
  }
  const filename = filenameFromDisposition(response.headers.get('content-disposition'), fallbackName);
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = objectUrl;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(objectUrl);
  return status;
}

export const api = {
  get: <T>(path: string, signal?: AbortSignal) => request<T>(path, { signal }),
  post: <T>(path: string, json?: unknown, signal?: AbortSignal) => request<T>(path, { method: 'POST', json, signal }),
  put: <T>(path: string, json?: unknown) => request<T>(path, { method: 'PUT', json }),
  patch: <T>(path: string, json?: unknown) => request<T>(path, { method: 'PATCH', json }),
  delete: <T>(path: string) => request<T>(path, { method: 'DELETE' }),
  upload: <T>(path: string, form: FormData) => request<T>(path, { method: 'POST', body: form }),
};

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return 'Something went wrong.';
}
