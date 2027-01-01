// Thin typed client for the aetherd v1 API. The session token is held in
// sessionStorage by default (cleared with the tab) or localStorage when the
// user chooses "remember me". It is never written anywhere else.

const TOKEN_KEY = "aether.token";

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public requestId?: string, public details?: unknown) {
    super(message);
  }
}

export const tokenStore = {
  get(): string | null {
    return sessionStorage.getItem(TOKEN_KEY) ?? localStorage.getItem(TOKEN_KEY);
  },
  set(token: string, remember: boolean) {
    this.clear();
    (remember ? localStorage : sessionStorage).setItem(TOKEN_KEY, token);
  },
  clear() {
    sessionStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(TOKEN_KEY);
  },
};

let onUnauthorized: (() => void) | null = null;
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn;
}

type Body = Record<string, unknown> | unknown[] | undefined;

export async function request<T>(method: string, path: string, body?: Body, init?: { idempotencyKey?: string; signal?: AbortSignal }): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  const tok = tokenStore.get();
  if (tok) headers.Authorization = `Bearer ${tok}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (init?.idempotencyKey) headers["Idempotency-Key"] = init.idempotencyKey;
  const res = await fetch(`/api/v1${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: init?.signal,
  });
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  const data = text ? safeJSON(text) : undefined;
  if (!res.ok) {
    const e = (data as { error?: { code?: string; message?: string; request_id?: string; details?: unknown } })?.error;
    if (res.status === 401 && onUnauthorized) onUnauthorized();
    throw new ApiError(res.status, e?.code ?? "http_error", e?.message ?? `${res.status} ${res.statusText}`, e?.request_id, e?.details);
  }
  return data as T;
}

function safeJSON(t: string): unknown {
  try {
    return JSON.parse(t);
  } catch {
    return { error: { code: "bad_response", message: t.slice(0, 200) } };
  }
}

export const api = {
  get: <T>(p: string, signal?: AbortSignal) => request<T>("GET", p, undefined, { signal }),
  post: <T>(p: string, body?: Body, idempotencyKey?: string) => request<T>("POST", p, body ?? {}, { idempotencyKey }),
  put: <T>(p: string, body?: Body) => request<T>("PUT", p, body ?? {}),
  patch: <T>(p: string, body?: Body) => request<T>("PATCH", p, body ?? {}),
  del: <T>(p: string, body?: Body) => request<T>("DELETE", p, body),
};

export function qs(params: Record<string, string | number | undefined | null | false>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "" && v !== false) u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : "";
}

/** Raw download with auth (for evidence bundles). */
export async function download(path: string): Promise<Blob> {
  const tok = tokenStore.get();
  const res = await fetch(`/api/v1${path}`, { headers: tok ? { Authorization: `Bearer ${tok}` } : {} });
  if (!res.ok) {
    const e = ((await res.json().catch(() => null)) as { error?: { code?: string; message?: string } } | null)?.error;
    throw new ApiError(res.status, e?.code ?? "download_failed", e?.message ?? `download failed: ${res.status}`);
  }
  return res.blob();
}

/** Hands a file to the browser to keep. */
export function saveFile(blob: Blob, name: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
}
