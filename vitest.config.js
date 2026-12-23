import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

// The Workers pool can't read the filesystem, so migrations go in as a binding.
const migrations = await readD1Migrations("./migrations");

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        // Tests never reach a real service: one that wants a reply stubs fetch, and anything else lands here.
        outboundService: request => new Response(`Tests can't reach ${new URL(request.url).hostname}`, { status: 599 }),
        bindings: { TEST_D1_MIGRATIONS: migrations },
      },
    }),
  ],
  test: {
    include: ["test/**/*.test.js"],
    exclude: ["test/apply-migrations.js"],
    setupFiles: ["./test/apply-migrations.js"],
    passWithNoTests: true,
    coverage: {
      provider: "v8",
      include: ["**/*.{js,mjs}"],
      exclude: [".*/**", "dist/**", "test/**", "e2e/**", "*.config.js", "*.conf.js"],
      reporter: ["text", "lcov"],
    },
  },
});
