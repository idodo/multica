import { parseWithFallback } from "@multica/core/api/schema";
import { z } from "zod";

const base = "/auth/passport";
const statusSchema = z.object({ enabled: z.boolean() });
const beginSchema = z.object({ url: z.url({ protocol: /^https?$/ }) });
const verifySchema = z.object({ next: z.string().optional() });
const errorSchema = z.object({ code: z.string() });

async function passportPost(action: string, body: object) {
  return fetch(`${base}/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    redirect: "error",
  });
}

export async function passportEnabled(signal: AbortSignal) {
  const response = await fetch(`${base}/status`, { signal, cache: "no-store" });
  return response.ok && parseWithFallback(await response.json(), statusSchema,
    { enabled: false }, { endpoint: `${base}/status` }).enabled;
}

export async function beginPassportLogin(next?: string | null) {
  const response = await passportPost("begin", { next: next ?? "" });
  if (!response.ok) throw new Error("passport_begin_failed");
  const result = parseWithFallback<{ url: string } | null>(await response.json(), beginSchema,
    null, { endpoint: `${base}/begin` });
  if (!result) throw new Error("passport_begin_failed");
  return result.url;
}

export async function verifyPassportLogin(code: string, state: string) {
  const response = await passportPost("verify", { code, state });
  const data: unknown = await response.json();
  if (!response.ok) {
    const error = parseWithFallback(data, errorSchema, { code: "" }, { endpoint: `${base}/verify` });
    throw new Error(error.code);
  }
  const result = parseWithFallback<{ next?: string } | null>(data, verifySchema,
    null, { endpoint: `${base}/verify` });
  if (!result) throw new Error("passport_verify_failed");
  return result.next;
}
