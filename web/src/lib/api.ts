// The one place that talks HTTP to the vault API.
//
// Every request is counted by a Meter when one is active, so a page can show
// what an action actually cost: how many requests, how many bytes sent.

export class ApiError extends Error {
  constructor(message: string, public status: number, public body: unknown) {
    super(message);
  }
}

export interface Meter {
  requests: number;
  bytesSent: number;
}

let base = '';
let token: string | null = null;
let meter: Meter | null = null;
let onUnauthorized: (() => void) | null = null;

export function configure(options: { base?: string; onUnauthorized?: () => void }) {
  if (options.base !== undefined) base = options.base.replace(/\/$/, '');
  if (options.onUnauthorized) onUnauthorized = options.onUnauthorized;
}

export function setToken(value: string | null) {
  token = value;
}

/** Run `work` and report how many requests and bytes it sent. */
export async function metered<T>(work: () => Promise<T>): Promise<{ result: T; meter: Meter }> {
  const previous = meter;
  const mine: Meter = { requests: 0, bytesSent: 0 };
  meter = mine;
  try {
    return { result: await work(), meter: mine };
  } finally {
    meter = previous;
    if (previous) {
      previous.requests += mine.requests;
      previous.bytesSent += mine.bytesSent;
    }
  }
}

function detailOf(body: unknown, status: number): string {
  if (body && typeof body === 'object') {
    const record = body as Record<string, unknown>;
    if (typeof record.detail === 'string') return record.detail;
    const first = Object.entries(record)[0];
    if (first) return `${first[0]}: ${Array.isArray(first[1]) ? first[1].join(' ') : String(first[1])}`;
  }
  return `Request failed (${status})`;
}

async function send(path: string, init: RequestInit, sentBytes: number): Promise<Response> {
  const headers = new Headers(init.headers);
  if (token) headers.set('Authorization', `Token ${token}`);
  if (meter) {
    meter.requests += 1;
    meter.bytesSent += sentBytes;
  }
  const response = await fetch(base + path, { ...init, headers });
  if (response.status === 401 && token && onUnauthorized) onUnauthorized();
  return response;
}

async function parse(response: Response): Promise<unknown> {
  if (response.status === 204) return null;
  const text = await response.text();
  try {
    return text ? JSON.parse(text) : null;
  } catch {
    return { detail: text.slice(0, 300) };
  }
}

export async function getJson<T>(path: string): Promise<T> {
  const response = await send(path, { method: 'GET' }, 0);
  const body = await parse(response);
  if (!response.ok) throw new ApiError(detailOf(body, response.status), response.status, body);
  return body as T;
}

export async function sendJson<T>(path: string, payload: unknown, method = 'POST'): Promise<T> {
  const text = JSON.stringify(payload);
  const response = await send(
    path,
    { method, headers: { 'Content-Type': 'application/json' }, body: text },
    text.length,
  );
  const body = await parse(response);
  if (!response.ok) throw new ApiError(detailOf(body, response.status), response.status, body);
  return body as T;
}

export async function putBytes<T>(path: string, data: Uint8Array, headers: Record<string, string>): Promise<T> {
  const response = await send(
    path,
    { method: 'PUT', headers: { 'Content-Type': 'application/octet-stream', ...headers }, body: data as BodyInit },
    data.length,
  );
  const body = await parse(response);
  if (!response.ok) throw new ApiError(detailOf(body, response.status), response.status, body);
  return body as T;
}

export async function del(path: string): Promise<void> {
  await send(path, { method: 'DELETE' }, 0);
}

/** A response body as a stream of byte pieces. */
export async function* getStream(path: string): AsyncGenerator<Uint8Array> {
  const response = await send(path, { method: 'GET' }, 0);
  if (!response.ok) {
    const body = await parse(response);
    throw new ApiError(detailOf(body, response.status), response.status, body);
  }
  const reader = response.body!.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return;
    yield value;
  }
}
