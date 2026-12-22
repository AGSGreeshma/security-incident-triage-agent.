/**
 * Talking to the console's own route handlers from the browser.
 *
 * Nothing here holds a credential. The session cookie travels automatically
 * and the route handler attaches the bearer token; an approval credential is
 * passed in for the one call that needs it and is not kept afterwards.
 *
 * Failures are values, not exceptions to swallow: every screen is expected to
 * render the server's refusal rather than a blank panel, so the shape of a
 * failure is part of the contract.
 */

import { APPROVAL_HEADER } from "@/lib/session";
import type { Metrics } from "@/lib/types";

export interface ApiFailure {
  ok: false;
  status: number;
  /** What to show the analyst. Comes from the server wherever possible. */
  detail: string;
  /** The whole body, when the server sent structure worth showing. */
  body: Record<string, unknown> | null;
  unreachable: boolean;
}

export interface ApiSuccess<T> {
  ok: true;
  status: number;
  data: T;
}

export type ApiResult<T> = ApiSuccess<T> | ApiFailure;

function detailFrom(body: unknown, status: number): string {
  if (body && typeof body === "object") {
    const record = body as Record<string, unknown>;
    const detail = record.detail;
    if (typeof detail === "string" && detail) return detail;
    if (detail && typeof detail === "object") {
      const nested = (detail as Record<string, unknown>).detail;
      if (typeof nested === "string" && nested) return nested;
    }
    if (typeof record.error === "string" && record.error) return record.error;
  }
  return `the API answered ${status}`;
}

async function call<T>(
  path: string,
  init: RequestInit & { credential?: string } = {},
): Promise<ApiResult<T>> {
  const { credential, ...rest } = init;
  const headers = new Headers(rest.headers);
  headers.set("Accept", "application/json");
  if (rest.body) headers.set("Content-Type", "application/json");
  if (credential) headers.set(APPROVAL_HEADER, credential);

  let response: Response;
  try {
    response = await fetch(`/api/triage/${path}`, {
      ...rest,
      headers,
      cache: "no-store",
    });
  } catch {
    return {
      ok: false,
      status: 0,
      detail: "the console could not reach its own server. Nothing was changed.",
      body: null,
      unreachable: true,
    };
  }

  let body: unknown = null;
  const text = await response.text();
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      body = { detail: text.slice(0, 500) };
    }
  }

  if (!response.ok) {
    const record =
      body && typeof body === "object" ? (body as Record<string, unknown>) : null;
    return {
      ok: false,
      status: response.status,
      detail: detailFrom(body, response.status),
      body: record,
      unreachable:
        response.status === 503 || Boolean(record && record.unreachable === true),
    };
  }
  return { ok: true, status: response.status, data: (body ?? {}) as T };
}

export const api = {
  incidents: (limit = 50) => call<{ count: number; incidents: unknown[] }>(`incidents?limit=${limit}`),
  incident: (id: string) => call<unknown>(`incidents/${encodeURIComponent(id)}`),
  evidence: (id: string) => call<unknown>(`incidents/${encodeURIComponent(id)}/evidence`),
  alert: (id: string) => call<unknown>(`alerts/${encodeURIComponent(id)}`),
  plan: (id: string, force = false) =>
    call<unknown>(`incidents/${encodeURIComponent(id)}/plan${force ? "?force=true" : ""}`, {
      method: "POST",
      body: "{}",
    }),
  approve: (id: string, note: string, credential: string) =>
    call<unknown>(`incidents/${encodeURIComponent(id)}/plan/approve`, {
      method: "POST",
      body: JSON.stringify({ note }),
      credential,
    }),
  reject: (id: string, note: string, credential: string) =>
    call<unknown>(`incidents/${encodeURIComponent(id)}/plan/reject`, {
      method: "POST",
      body: JSON.stringify({ note }),
      credential,
    }),
  execute: (id: string, credential: string) =>
    call<unknown>(`incidents/${encodeURIComponent(id)}/plan/execute`, {
      method: "POST",
      body: "{}",
      credential,
    }),
  audit: (params: { limit?: number; offset?: number; incident_id?: string }) => {
    const query = new URLSearchParams();
    if (params.limit) query.set("limit", String(params.limit));
    if (params.offset) query.set("offset", String(params.offset));
    if (params.incident_id) query.set("incident_id", params.incident_id);
    return call<unknown>(`audit?${query.toString()}`);
  },
  verify: () => call<unknown>("audit/verify"),
  metrics: () => call<Metrics>("metrics"),
};

export async function signOut(): Promise<void> {
  await fetch("/api/session", { method: "DELETE" });
}
