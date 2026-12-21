import assert from "node:assert/strict";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { createHmac } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { after, before, test } from "node:test";
import {
  Inkless,
  InklessError,
  RequestEndedError,
  WebhookSignatureError,
  verifyWebhook,
  type Event,
} from "../src/index.js";

const repo = resolve(import.meta.dirname, "../../../..");
const origin = "http://localhost:3000";
let dir: string;
let server: ChildProcess;
let logs = "";
let hooks: Server;
const events: Event[] = [];
let secret: string;
let api: Inkless;

async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  const port = (s.address() as { port: number }).port;
  await new Promise((r) => s.close(r));
  return port;
}

async function until<T>(what: string, fn: () => T | undefined | Promise<T | undefined>): Promise<T> {
  for (let i = 0; i < 300; i++) {
    const v = await fn();
    if (v) return v;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`timed out waiting for ${what}\n${logs}`);
}

before(async () => {
  dir = mkdtempSync(join(tmpdir(), "inkless-ts-"));
  execFileSync("go", ["build", "-o", join(dir, "inkless"), "./cmd/inkless"], { cwd: repo, stdio: "inherit" });
  const hookPort = await freePort();
  hooks = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      try {
        secret ||= /INKLESS_WEBHOOK_SECRET=(\S+)/.exec(readFileSync(join(dir, ".inkless/dev.env"), "utf8"))?.[1] ?? "";
        events.push(verifyWebhook([secret], req.headers, Buffer.concat(chunks)));
        res.writeHead(204).end();
      } catch {
        res.writeHead(401).end();
      }
    });
  });
  await new Promise<void>((r) => hooks.listen(hookPort, "127.0.0.1", r));
  const port = await freePort();
  const env: NodeJS.ProcessEnv = { ...process.env, INKLESS_ADDR: `127.0.0.1:${port}`, INKLESS_PUBLIC_URL: `http://127.0.0.1:${port}` };
  for (const k of ["INKLESS_API_URL", "INKLESS_API_KEY", "INKLESS_SIGNING_KEY", "INKLESS_DATABASE_URL", "INKLESS_BLOB_URL", "INKLESS_SMTP_URL"]) {
    delete env[k];
  }
  server = spawn(join(dir, "inkless"), ["dev", "-origin", origin, "-webhook-url", `http://127.0.0.1:${hookPort}/hooks`], { cwd: dir, env });
  server.stdout?.on("data", (d: Buffer) => (logs += d));
  server.stderr?.on("data", (d: Buffer) => (logs += d));
  await until("inkless dev", () => existsSync(join(dir, ".inkless/dev.env")) && logs.includes("listening"));
  const cwd = process.cwd();
  const saved = { url: process.env.INKLESS_API_URL, key: process.env.INKLESS_API_KEY };
  delete process.env.INKLESS_API_URL;
  delete process.env.INKLESS_API_KEY;
  process.chdir(dir);
  try {
    api = Inkless.fromEnv();
  } finally {
    process.chdir(cwd);
    if (saved.url !== undefined) process.env.INKLESS_API_URL = saved.url;
    if (saved.key !== undefined) process.env.INKLESS_API_KEY = saved.key;
  }
  secret ||= /INKLESS_WEBHOOK_SECRET=(\S+)/.exec(readFileSync(join(dir, ".inkless/dev.env"), "utf8"))?.[1] ?? "";
  assert.equal(api.baseUrl, `http://127.0.0.1:${port}`);
});

after(() => {
  server?.kill();
  hooks?.close();
  if (dir) rmSync(dir, { recursive: true, force: true });
});

const pdf = () => new Uint8Array(readFileSync(join(repo, "cmd/inkless/sample.pdf")));
const signer = { ref: "tenant", name: "Sam Sample", email: "sam@example.test" };

/** Signs a session link like a person in a browser: start, email code, review, sign. */
async function sign(link: string): Promise<void> {
  const base = new URL(link).origin;
  const cookies = new Map<string, string>();
  let page = "";
  const go = async (path: string, form?: Record<string, string>) => {
    const body = form && new URLSearchParams({ ...hidden(page), ...form });
    const resp = await fetch(new URL(path, base), {
      method: form ? "POST" : "GET",
      body,
      redirect: "manual",
      headers: { Cookie: [...cookies].map(([k, v]) => `${k}=${v}`).join("; ") },
    });
    for (const c of resp.headers.getSetCookie()) {
      const [kv = ""] = c.split(";");
      const i = kv.indexOf("=");
      cookies.set(kv.slice(0, i), kv.slice(i + 1));
    }
    const text = await resp.text();
    if (resp.headers.get("content-type")?.startsWith("text/html")) page = text;
    assert.ok(resp.status < 400, `${path}: ${resp.status}`);
  };
  const path = new URL(link).pathname + new URL(link).search;
  await go(path);
  await go(path, {});
  await go("/c");
  const sent = logs.split("code=").length;
  await go("/c/code", {});
  const code = await until("the email code", () =>
    logs.split("code=").length > sent ? /code=(\d{6})/.exec(logs.slice(logs.lastIndexOf("code=")))?.[1] : undefined,
  );
  await go("/c");
  await go("/c/verify", { code });
  await go("/c");
  await go("/c/document.pdf");
  const form: Record<string, string> = { consent: "yes" };
  if (page.includes("data-required")) form.drawing = "[[[20,120],[110,20],[150,70],[319,136],[618,130]]]";
  await go("/c/sign", form);
}

function hidden(page: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const name of ["nonce", "document_sha256"]) {
    const m = new RegExp(`name="${name}" value="([^"]+)"`).exec(page);
    if (m?.[1]) out[name] = m[1];
  }
  return out;
}

test("signs a PDF from start to finish and receives verified webhooks", async () => {
  const req = await api.startSigning(pdf(), { signers: [signer] }, `ts-${Date.now()}`);
  assert.equal(req.state, "issued");
  assert.equal(req.routing, "parallel");
  const session = await api.createSession(req.id, "tenant", {
    assertion: { subject: "user-1", email: signer.email, method: "password", authenticated_at: new Date().toISOString() },
    return_url: `${origin}/done`,
  });
  await sign(session.url);
  const done = await api.waitForArtifacts(req.id, { intervalMs: 200 });
  assert.equal(done.state, "completed");
  const final = await api.artifact(req.id, "final.pdf");
  assert.equal(Buffer.from(final.subarray(0, 5)).toString(), "%PDF-");
  assert.ok((await api.artifact(req.id, "evidence.zip")).length > 0);
  const completed = await until("request.completed", () => events.find((e) => e.request_id === req.id && e.type === "request.completed"));
  assert.equal(completed.request.artifacts_ready, true);
  const list = await api.listSigningRequests({ updatedSince: new Date(Date.parse(req.created_at) - 1000) });
  assert.ok(list.data.some((r) => r.id === req.id));
});

test("resumes startSigning with the same key", async () => {
  const key = `ts-resume-${Date.now()}`;
  const a = await api.startSigning(pdf(), { signers: [signer] }, key);
  const b = await api.startSigning(pdf(), { signers: [signer] }, key);
  assert.equal(a.id, b.id);
  await assert.rejects(api.startSigning(pdf(), { signers: [{ ...signer, name: "Someone Else" }] }, key), (e: unknown) => {
    return e instanceof InklessError && e.code === "idempotency_key_reused" && e.status === 422 && !!e.hint;
  });
});

test("reports errors with hints and ended requests", async () => {
  const req = await api.startSigning(pdf(), { signers: [signer] });
  await assert.rejects(
    api.createSession(req.id, "tenant", {
      assertion: { subject: "u", email: signer.email, method: "password", authenticated_at: new Date().toISOString() },
      return_url: "https://elsewhere.example.test/done",
    }),
    (e: unknown) => e instanceof InklessError && e.code === "return_url_not_allowed" && !!e.hint && e.message.includes(e.hint),
  );
  await api.revoke(req.id, "test");
  await assert.rejects(api.waitForArtifacts(req.id, { intervalMs: 50 }), (e: unknown) => e instanceof RequestEndedError && e.request.state === "revoked");
  await assert.rejects(new Inkless({ baseUrl: api.baseUrl, apiKey: "wrong" }).getSigningRequest(req.id), (e: unknown) => {
    return e instanceof InklessError && e.status === 401 && e.code === "unauthorized";
  });
  const ac = new AbortController();
  const issued = await api.startSigning(pdf(), { signers: [signer] });
  const waiting = api.waitForArtifacts(issued.id, { intervalMs: 10_000, signal: ac.signal });
  ac.abort(new Error("stop"));
  await assert.rejects(waiting, /stop/);
});

test("rejects forged and stale webhooks", () => {
  const body = JSON.stringify({ id: "evt_1" });
  const ts = Math.floor(Date.now() / 1000);
  const sign = (s: string, t = ts) => `v1,${hmac(s, `evt_1.${t}.${body}`)}`;
  const headers = (sig: string, t = ts) => ({ "webhook-id": "evt_1", "webhook-timestamp": String(t), "webhook-signature": sig });
  assert.equal(verifyWebhook(["whsec_b2xk", secret], headers(`v1,bad ${sign(secret)}`), body).id, "evt_1");
  assert.throws(() => verifyWebhook([secret], headers(sign(secret)), body + " "), WebhookSignatureError);
  assert.throws(() => verifyWebhook([secret], headers(sign(secret, ts - 600), ts - 600), body), WebhookSignatureError);
  assert.throws(() => verifyWebhook([secret], {}, body), WebhookSignatureError);
  assert.throws(() => verifyWebhook([secret], headers(`${sign(secret)}!`), body), WebhookSignatureError);
  assert.throws(() => verifyWebhook([secret], headers(`${sign(secret)},junk`), body), WebhookSignatureError);
  assert.throws(() => verifyWebhook([secret, "whsec_not base64"], headers(sign(secret)), body), /malformed webhook secret/);
  assert.equal(verifyWebhook([secret], new Headers(headers(sign(secret))), new TextEncoder().encode(body)).id, "evt_1");
});

function hmac(secret: string, data: string): string {
  return createHmac("sha256", Buffer.from(secret.replace(/^whsec_/, ""), "base64")).update(data).digest("base64");
}
