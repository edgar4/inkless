import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import type { components } from "./schema.js";

type Schemas = components["schemas"];
export type Document = Schemas["Document"];
export type SignerInput = Schemas["SignerInput"];
export type SignatureField = Schemas["SignatureField"];
export type CreateSigningRequest = Schemas["CreateSigningRequest"];
export type Signer = Schemas["Signer"];
export type SigningRequest = Schemas["SigningRequest"];
export type SigningRequestList = Schemas["SigningRequestList"];
export type Assertion = Schemas["Assertion"];
export type Session = Schemas["Session"];
export type Event = Schemas["Event"];
export type WebhookDelivery = Schemas["WebhookDelivery"];
export type CreateSession = { assertion: Assertion; return_url: string };
export type Artifact = "final.pdf" | "evidence.zip";

export const DEFAULT_BASE_URL = "http://127.0.0.1:8080";
export const DEV_ENV_FILE = ".inkless/dev.env";
export const WEBHOOK_TOLERANCE_SECONDS = 300;
const TIMEOUT_MS = 30_000;

/** An error response from the API. `hint` suggests a fix for common mistakes. */
export class InklessError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly hint?: string,
  ) {
    super(hint ? `${message} (${hint})` : message);
    this.name = "InklessError";
  }
}

/** Thrown by waitForArtifacts when a request is declined, expires or is revoked. */
export class RequestEndedError extends Error {
  constructor(readonly request: SigningRequest) {
    super(`inkless: request ${request.id} ended ${request.state} without being completed`);
    this.name = "RequestEndedError";
  }
}

/** Thrown by verifyWebhook when the headers or signature are invalid. */
export class WebhookSignatureError extends Error {
  constructor(reason: string) {
    super(`inkless: invalid webhook signature: ${reason}`);
    this.name = "WebhookSignatureError";
  }
}

export function idempotencyKey(): string {
  return randomUUID();
}

/**
 * Returns the environment variable, or in development the value `inkless dev`
 * wrote to .inkless/dev.env. The file is read only when neither INKLESS_API_URL
 * nor INKLESS_API_KEY is set, so a key never goes to a URL from another source.
 */
export function getenv(name: string): string {
  const env = process.env;
  if (env.INKLESS_API_URL || env.INKLESS_API_KEY) return env[name] ?? "";
  if (env[name]) return env[name];
  try {
    for (const line of readFileSync(DEV_ENV_FILE, "utf8").split("\n")) {
      const i = line.indexOf("=");
      if (i > 0 && line.slice(0, i).trim() === name) return line.slice(i + 1).trim();
    }
  } catch {
    // No dev.env: not in development.
  }
  return "";
}

export interface ClientOptions {
  apiKey: string;
  baseUrl?: string;
  fetch?: typeof fetch;
}

interface Call {
  key?: string;
  body?: BodyInit;
  contentType?: string;
  headers?: Record<string, string>;
  raw?: boolean;
  signal?: AbortSignal;
}

export class Inkless {
  readonly baseUrl: string;
  readonly apiKey: string;
  private readonly fetch: typeof fetch;

  constructor(opts: ClientOptions) {
    this.baseUrl = (opts.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.apiKey = opts.apiKey;
    this.fetch = opts.fetch ?? fetch;
  }

  /** A client from INKLESS_API_URL and INKLESS_API_KEY, or from `inkless dev`'s settings. */
  static fromEnv(): Inkless {
    return new Inkless({ baseUrl: getenv("INKLESS_API_URL"), apiKey: getenv("INKLESS_API_KEY") });
  }

  private async call<T>(method: string, path: string, c: Call = {}): Promise<T> {
    const headers: Record<string, string> = { Authorization: `Bearer ${this.apiKey}`, ...c.headers };
    if (c.contentType) headers["Content-Type"] = c.contentType;
    if (method === "POST") headers["Idempotency-Key"] = c.key || idempotencyKey();
    const timeout = AbortSignal.timeout(TIMEOUT_MS);
    const signal = c.signal ? AbortSignal.any([c.signal, timeout]) : timeout;
    const resp = await this.fetch(this.baseUrl + path, { method, headers, body: c.body, redirect: "manual", signal });
    if (resp.status >= 300) {
      const text = await resp.text();
      let err: { code?: string; message?: string; hint?: string } = {};
      try {
        err = (JSON.parse(text) as { error?: typeof err }).error ?? {};
      } catch {
        // Not an API error body.
      }
      throw new InklessError(resp.status, err.code || "http_error", err.message || resp.statusText, err.hint);
    }
    if (c.raw) return new Uint8Array(await resp.arrayBuffer()) as T;
    return (await resp.json()) as T;
  }

  private post<T>(path: string, input: unknown, key?: string): Promise<T> {
    return this.call<T>("POST", path, { key, body: JSON.stringify(input), contentType: "application/json" });
  }

  uploadDocument(pdf: Uint8Array, key?: string): Promise<Document> {
    return this.upload([pdf], "application/pdf", key);
  }

  /** Merges PDFs, in order, into one stored document. */
  uploadDocuments(pdfs: Uint8Array[], key?: string): Promise<Document> {
    // Derived from the files: a retry must send identical bytes to match the idempotency record.
    const boundary = sha256(pdfs);
    const head = `--${boundary}\r\nContent-Disposition: form-data; name="pdf"; filename="document.pdf"\r\nContent-Type: application/pdf\r\n\r\n`;
    const parts = pdfs.flatMap((pdf) => [head, pdf, "\r\n"]);
    return this.upload([...parts, `--${boundary}--\r\n`], `multipart/form-data; boundary=${boundary}`, key);
  }

  private upload(parts: (string | Uint8Array)[], contentType: string, key?: string): Promise<Document> {
    return this.call<Document>("POST", "/v1/documents", {
      key,
      body: new Blob(parts as BlobPart[]),
      contentType,
      headers: { "X-Expected-SHA256": sha256(parts) },
    });
  }

  createSigningRequest(input: CreateSigningRequest, key?: string): Promise<SigningRequest> {
    // A server older than signature_fields would ignore it; naming the consent version makes it refuse instead.
    if (input.signature_fields?.length && !input.consent_version) {
      input = { ...input, consent_version: input.assurance === "app_session" ? "v4" : "v2" };
    }
    return this.post("/v1/signing-requests", input, key);
  }

  issue(id: string, key?: string): Promise<SigningRequest> {
    return this.post(`${requestPath(id)}/issue`, {}, key);
  }

  revoke(id: string, reason: string, key?: string): Promise<SigningRequest> {
    return this.post(`${requestPath(id)}/revoke`, { reason }, key);
  }

  /** A single-use signing link for a signer your app has signed in. */
  createSession(id: string, signerRef: string, input: CreateSession, key?: string): Promise<Session> {
    return this.post(`${requestPath(id)}/signers/${encodeURIComponent(signerRef)}/sessions`, input, key);
  }

  getSigningRequest(id: string, opts: { signal?: AbortSignal } = {}): Promise<SigningRequest> {
    return this.call("GET", requestPath(id), { signal: opts.signal });
  }

  /** Requests updated at or after updatedSince, oldest first. Pass nextCursor to continue. */
  listSigningRequests(opts: { updatedSince?: Date; cursor?: string } = {}): Promise<SigningRequestList> {
    const q = new URLSearchParams();
    if (opts.updatedSince) q.set("updated_since", opts.updatedSince.toISOString());
    if (opts.cursor) q.set("cursor", opts.cursor);
    return this.call("GET", `/v1/signing-requests?${q}`);
  }

  artifact(id: string, name: Artifact): Promise<Uint8Array> {
    return this.call("GET", `${requestPath(id)}/artifacts/${name}`, { raw: true });
  }

  /** Webhook deliveries that ran out of retries. */
  failedWebhookDeliveries(): Promise<{ data: WebhookDelivery[] }> {
    return this.call("GET", "/v1/webhook-deliveries?state=failed");
  }

  /**
   * Uploads pdf, creates the request and issues it. Each step's idempotency key
   * is derived from key, so calling again within 24 hours with the same key and
   * identical arguments, for example after a crash, resumes and returns the same
   * request. Use a key that names this signing in your app, such as
   * "contract-1042-v1", of at most 240 bytes. Without a key the call can't be retried.
   */
  async startSigning(pdf: Uint8Array, input: Omit<CreateSigningRequest, "document_id">, key?: string): Promise<SigningRequest> {
    const k = key || idempotencyKey();
    const doc = await this.uploadDocument(pdf, `${k}.upload`);
    const r = await this.createSigningRequest({ ...input, document_id: doc.id }, `${k}.create`);
    return this.issue(r.id, `${k}.issue`);
  }

  /**
   * Polls the request until final.pdf and evidence.zip can be downloaded and
   * returns it. Throws RequestEndedError if it ends without being completed, and
   * the signal's reason if it is aborted.
   */
  async waitForArtifacts(id: string, opts: { intervalMs?: number; signal?: AbortSignal } = {}): Promise<SigningRequest> {
    const interval = opts.intervalMs ?? 2000;
    for (;;) {
      opts.signal?.throwIfAborted();
      const r = await this.getSigningRequest(id, { signal: opts.signal });
      opts.signal?.throwIfAborted();
      if (r.artifacts_ready) return r;
      if (r.state === "declined" || r.state === "expired" || r.state === "revoked") throw new RequestEndedError(r);
      await sleep(interval, opts.signal);
    }
  }
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason);
    const abort = () => (clearTimeout(t), reject(signal?.reason));
    const t = setTimeout(() => (signal?.removeEventListener("abort", abort), resolve()), ms);
    signal?.addEventListener("abort", abort, { once: true });
  });
}

function sha256(parts: (string | Uint8Array)[]): string {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest("hex");
}

function requestPath(id: string): string {
  return `/v1/signing-requests/${encodeURIComponent(id)}`;
}

function base64(s: string): Buffer | undefined {
  const b = Buffer.from(s, "base64");
  return b.toString("base64") === s ? b : undefined;
}

type HeaderSource = Headers | Record<string, string | string[] | undefined>;

function header(h: HeaderSource, name: string): string {
  if (h instanceof Headers) return h.get(name) ?? "";
  const v = h[name] ?? Object.entries(h).find(([k]) => k.toLowerCase() === name)?.[1];
  return (Array.isArray(v) ? v[0] : v) ?? "";
}

/**
 * Checks the Standard Webhooks headers against any of the secrets
 * ("whsec_..."; several during rotation) and returns the event. Pass the raw
 * body, before parsing. Receivers must still skip event IDs they've handled
 * and ignore events whose sequence isn't above the last one saved for the request.
 */
export function verifyWebhook(secrets: string[], headers: HeaderSource, body: string | Uint8Array, now = new Date()): Event {
  const id = header(headers, "webhook-id");
  const ts = header(headers, "webhook-timestamp");
  const sigs = header(headers, "webhook-signature");
  if (!id || !ts || !sigs) throw new WebhookSignatureError("missing headers");
  if (!/^\d+$/.test(ts)) throw new WebhookSignatureError("bad timestamp");
  if (Math.abs(now.getTime() / 1000 - Number(ts)) > WEBHOOK_TOLERANCE_SECONDS) {
    throw new WebhookSignatureError("timestamp outside tolerance");
  }
  const raw = typeof body === "string" ? Buffer.from(body) : Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  const keys = secrets.map((secret) => {
    const key = base64(secret.replace(/^whsec_/, ""));
    if (!key?.length) throw new Error("inkless: malformed webhook secret");
    return key;
  });
  const got = sigs
    .split(/\s+/)
    .filter((part) => part.startsWith("v1,"))
    .map((part) => base64(part.slice(3)));
  const ok = keys.some((key) => {
    const want = createHmac("sha256", key).update(`${id}.${ts}.`).update(raw).digest();
    return got.some((g) => g !== undefined && g.length === want.length && timingSafeEqual(g, want));
  });
  if (!ok) throw new WebhookSignatureError("no matching signature");
  const event = JSON.parse(raw.toString("utf8")) as Event;
  if (event.id !== id) throw new WebhookSignatureError("id mismatch");
  return event;
}
