// @vitest-environment node
import { expect, it } from "vitest";
import { runtimeRewriteDestination } from "./runtime-urls";

it("serves the Passport callback in Next.js and proxies its API endpoints", () => {
  const env = { REMOTE_API_URL: "http://backend:8080" };
  const base = "/auth/passport";
  expect(runtimeRewriteDestination(`${base}/callback`, env)).toBeUndefined();
  for (const action of ["status", "begin", "verify"]) {
    expect(runtimeRewriteDestination(`${base}/${action}`, env)).toBe(`http://backend:8080${base}/${action}`);
  }
});
