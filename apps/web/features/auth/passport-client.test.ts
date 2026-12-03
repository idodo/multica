// @vitest-environment node
import { afterEach, expect, it, vi } from "vitest";
import { beginPassportLogin, passportEnabled, verifyPassportLogin } from "./passport-client";

afterEach(() => vi.unstubAllGlobals());

it("fails closed on malformed status or begin responses", async () => {
  const fetchMock = vi.fn()
    .mockResolvedValueOnce(Response.json({ enabled: "true" }))
    .mockResolvedValueOnce(Response.json({ url: "javascript:void(0)" }));
  vi.stubGlobal("fetch", fetchMock);
  await expect(passportEnabled(new AbortController().signal)).resolves.toBe(false);
  await expect(beginPassportLogin()).rejects.toThrow("passport_begin_failed");
});

it("accepts an optional post-login path and rejects malformed verify responses", async () => {
  const fetchMock = vi.fn()
    .mockResolvedValueOnce(Response.json({ next: "/invite/example" }))
    .mockResolvedValueOnce(Response.json({ next: 123 }));
  vi.stubGlobal("fetch", fetchMock);
  await expect(verifyPassportLogin("code", "state")).resolves.toBe("/invite/example");
  await expect(verifyPassportLogin("code", "state")).rejects.toThrow("passport_verify_failed");
});
