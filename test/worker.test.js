import { afterEach, expect, test, vi } from "vitest";
import worker from "../src/worker.js";

afterEach(() => vi.restoreAllMocks());

const env = { APP_ENV: "test", RELEASE_VERSION: "v1.2.3", ASSETS: { fetch: async () => new Response("asset") } };

test("health reports the environment and release", async () => {
  const response = await worker.fetch(new Request("https://example.test/api/health"), env);
  expect(response.headers.get("Cache-Control")).toBe("no-store");
  expect(await response.json()).toEqual({ ok: true, environment: "test", version: "v1.2.3" });
});

test("everything else is served from static assets", async () => {
  const response = await worker.fetch(new Request("https://example.test/"), env);
  expect(await response.text()).toBe("asset");
});

test("each request is logged and measured by its route template, never its path", async () => {
  const logged = vi.spyOn(console, "log").mockImplementation(() => {});
  const warned = vi.spyOn(console, "warn").mockImplementation(() => {});
  const REQUESTS = { writeDataPoint: vi.fn() };
  const paths = ["/api/health", "/v1/deploy-credentials/secret-token-id", "/approve/secret-page", "/somewhere/else"];
  for (const path of paths) await worker.fetch(new Request(`https://example.test${path}`), { ...env, REQUESTS });
  const routes = ["/api/health", "/v1/deploy-credentials/:param", "/approve/:param", "other"];
  const lines = [...logged.mock.calls, ...warned.mock.calls]
    .map(([line]) => JSON.parse(line))
    .filter(line => line.event === "request");
  expect(lines.map(line => line.route).sort()).toEqual([...routes].sort());
  const points = REQUESTS.writeDataPoint.mock.calls.map(([point]) => point);
  expect(points.map(point => point.blobs[0])).toEqual(routes);
  expect(JSON.stringify([lines, points])).not.toMatch(/secret|somewhere/);
});
