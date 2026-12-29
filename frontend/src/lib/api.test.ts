import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, api, downloadFile, errorMessage, readCookie, request, withQuery } from './api';

describe('withQuery', () => {
  it('drops empty values and encodes parameters', () => {
    expect(withQuery('/indicators', { page: 2, q: 'evil domain', empty: '', missing: undefined, none: null })).toBe(
      '/indicators?page=2&q=evil+domain',
    );
  });

  it('returns the bare path when no parameters remain', () => {
    expect(withQuery('/reports', { page: undefined })).toBe('/reports');
  });
});

describe('readCookie', () => {
  afterEach(() => {
    document.cookie = 'phishlab_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
  });

  it('reads and decodes a cookie value', () => {
    document.cookie = 'phishlab_csrf=csrf%2Btoken%3D1; path=/';
    expect(readCookie('phishlab_csrf')).toBe('csrf+token=1');
    expect(readCookie('missing_cookie')).toBeNull();
  });
});

describe('request', () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    document.cookie = 'phishlab_csrf=test-csrf-token; path=/';
    fetchMock.mockReset();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    document.cookie = 'phishlab_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
  });

  it('sends JSON bodies with credentials and the CSRF header on unsafe methods', async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    );

    const result = await api.put('/settings', { score_cap: 90 });

    expect(result).toEqual({ ok: true });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('/api/v1/settings');
    expect(init.method).toBe('PUT');
    expect(init.credentials).toBe('include');
    expect(init.body).toBe(JSON.stringify({ score_cap: 90 }));
    const headers = init.headers as Record<string, string>;
    expect(headers['Content-Type']).toBe('application/json');
    expect(headers['X-CSRF-Token']).toBe('test-csrf-token');
    expect(headers.Accept).toBe('application/json');
  });

  it('does not add a CSRF header to safe GET requests', async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ items: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    );

    await api.get('/investigations');

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(init.method).toBe('GET');
    expect(headers['X-CSRF-Token']).toBeUndefined();
    expect(init.credentials).toBe('include');
  });

  it('uploads FormData without overriding Content-Type but keeps CSRF protection', async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ investigation: { id: '1' } }), {
        status: 201,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
    const form = new FormData();
    form.append('file', new File(['From: a@example.com\r\n\r\nhello'], 'sample.eml', { type: 'message/rfc822' }));

    await api.upload('/analysis/upload', form);

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('/api/v1/analysis/upload');
    expect(init.method).toBe('POST');
    expect(init.body).toBe(form);
    const headers = init.headers as Record<string, string>;
    expect(headers['Content-Type']).toBeUndefined();
    expect(headers['X-CSRF-Token']).toBe('test-csrf-token');
  });

  it('maps the backend error envelope to ApiError', async () => {
    fetchMock.mockResolvedValue(
      new Response(
        JSON.stringify({
          error: {
            code: 'duplicate_email',
            message: 'This email has already been uploaded.',
            details: { duplicate_action: 'new', investigation_id: 'inv-1' },
          },
        }),
        { status: 409, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    await expect(api.post('/analysis/upload', {})).rejects.toMatchObject({
      name: 'ApiError',
      status: 409,
      code: 'duplicate_email',
      message: 'This email has already been uploaded.',
      details: { duplicate_action: 'new', investigation_id: 'inv-1' },
    });
  });

  it('falls back to a generic error when the response is not an envelope', async () => {
    fetchMock.mockResolvedValue(new Response('gateway down', { status: 502 }));

    const error = await request('/dashboard').catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).status).toBe(502);
    expect((error as ApiError).message).toBe('Request failed with status 502.');
    expect(errorMessage(error)).toBe('Request failed with status 502.');
  });

  it('returns undefined for empty 204 responses', async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 204 }));
    await expect(api.delete('/reports/123')).resolves.toBeUndefined();
  });

  it('reports network failures as network_error', async () => {
    fetchMock.mockRejectedValue(new TypeError('Failed to fetch'));
    await expect(api.get('/dashboard')).rejects.toMatchObject({ code: 'network_error', status: 0 });
  });

  it('dispatches the auth-expired event on 401 responses outside /auth', async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ error: { code: 'unauthorized', message: 'Not authenticated.' } }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
    const listener = vi.fn();
    window.addEventListener('phishlab:auth-expired', listener);

    await expect(api.get('/investigations')).rejects.toMatchObject({ status: 401, code: 'unauthorized' });
    expect(listener).toHaveBeenCalledTimes(1);

    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ error: { code: 'unauthorized', message: 'Invalid username or password.' } }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
    await expect(api.post('/auth/login', { username: 'x', password: 'y' })).rejects.toMatchObject({ status: 401 });
    expect(listener).toHaveBeenCalledTimes(1);

    window.removeEventListener('phishlab:auth-expired', listener);
  });
});

describe('downloadFile', () => {
  it('expires a stale session on a protected download and disallows redirects and caching', async () => {
    const expired = vi.fn();
    window.addEventListener('phishlab:auth-expired', expired, { once: true });
    fetchMock.mockResolvedValue(new Response('', {status: 401}));
    await expect(downloadFile('/reports/1/download')).rejects.toMatchObject({status: 401});
    expect(expired).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls[0][1]).toMatchObject({cache: 'no-store', redirect: 'error'});
  });
  const fetchMock = vi.fn();
  const originalCreateObjectURL = URL.createObjectURL;
  const originalRevokeObjectURL = URL.revokeObjectURL;

  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal('fetch', fetchMock);
    URL.createObjectURL = vi.fn(() => 'blob:phishlab-report');
    URL.revokeObjectURL = vi.fn();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    URL.createObjectURL = originalCreateObjectURL;
    URL.revokeObjectURL = originalRevokeObjectURL;
  });

  it('downloads using the server-provided filename', async () => {
    fetchMock.mockResolvedValue(
      new Response('pdf-bytes', {
        status: 200,
        headers: {
          'Content-Type': 'application/pdf',
          'Content-Disposition': 'attachment; filename="phishlab-INV-0001-pdf-abc.pdf"',
        },
      }),
    );
    let capturedName = '';
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      capturedName = this.download;
    });

    await downloadFile('/reports/report-1/download', 'fallback.pdf');

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('/api/v1/reports/report-1/download');
    expect(init.method).toBe('GET');
    expect(init.credentials).toBe('include');
    expect(capturedName).toBe('phishlab-INV-0001-pdf-abc.pdf');
    expect(URL.createObjectURL).toHaveBeenCalledTimes(1);
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:phishlab-report');
  });

  it('uses the fallback name when no disposition header is present', async () => {
    fetchMock.mockResolvedValue(new Response('data', { status: 200 }));
    let capturedName = '';
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      capturedName = this.download;
    });

    await downloadFile('/reports/report-2/download', 'fallback.csv');

    expect(capturedName).toBe('fallback.csv');
  });

  it('throws an ApiError when the download is rejected', async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ error: { code: 'report_file_missing', message: 'This report is not available for download.' } }), {
        status: 409,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    await expect(downloadFile('/reports/missing/download')).rejects.toMatchObject({
      status: 409,
      code: 'report_file_missing',
    });
  });
});
