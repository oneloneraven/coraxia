import { expect, test } from "vitest";
import raw from "../wrangler.jsonc?raw";

const config = JSON.parse(raw.replace(/^\s*\/\/.*$/gm, ""));

test("every environment, previews included, writes request metrics to coraxia_requests", () => {
  const scopes = { top: config, ...config.env, previews: config.env.preview.previews };
  for (const [name, env] of Object.entries(scopes)) {
    expect(env.analytics_engine_datasets, name).toEqual([{ binding: "REQUESTS", dataset: "coraxia_requests" }]);
  }
});
