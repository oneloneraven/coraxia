import { env as testEnv } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, test, vi } from "vitest";
import { clearJwksCache } from "../src/broker/oidc.js";
import { handleDeployCredentials } from "../src/broker/credentials.js";
import { handleRevokeCredential, sweepExpiredMints } from "../src/broker/revoke.js";
import { encodePolicy } from "../src/broker/policies.js";
import fixture from "./fixtures/policies.json?raw";

const REPO = "oneloneraven/example-app";
const SHA = "0123456789abcdef0123456789abcdef01234567";
const TOKEN = "cf-secret-token-value-4f9a1c";
const policies = JSON.parse(fixture.replaceAll("oneloneraven/example-app", REPO));
policies[REPO].production.workflows.push({ path: ".github/workflows/promote.yml", ref: "refs/heads/main" });
policies[REPO].infra = structuredClone(policies[REPO].production);
policies[REPO].plan = structuredClone(policies[REPO].preview);
policies[REPO].plan.workflows[0].path = ".github/workflows/infra.yml";
policies[REPO].preview.workflows.push({ path: ".github/workflows/preview-db.yml", ref: "refs/heads/main" });
policies[REPO].beta = structuredClone(policies[REPO].preview);
policies[REPO].beta.workflows = [
  { path: ".github/workflows/deploy-beta.yml", ref: "refs/heads/main" },
  { path: ".github/workflows/deploy-beta.yml", ref: "refs/tags/v*" },
];
policies[REPO].release = {
  workflows: [{ path: ".github/workflows/release-artefacts.yml", ref: "refs/tags/v*" }],
  permissions: [],
  policies: [],
};

const b64url = value =>
  btoa(String.fromCharCode(...(typeof value === "string" ? new TextEncoder().encode(value) : value)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

let keys;
let jwk;
beforeAll(async () => {
  keys = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
  const exported = await crypto.subtle.exportKey("jwk", keys.publicKey);
  jwk = { kid: "key-1", kty: "RSA", n: exported.n, e: exported.e };
});

const claimsFor = (overrides = {}) => {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: "https://token.actions.githubusercontent.com",
    aud: "coraxia",
    exp: now + 300,
    nbf: now - 10,
    repository: REPO,
    repository_owner: "oneloneraven",
    job_workflow_ref: `${REPO}/.github/workflows/deploy.yml@refs/tags/v1.2.3`,
    ref: "refs/tags/v1.2.3",
    sha: SHA,
    environment: "production",
    run_id: "4242",
    run_attempt: "1",
    runner_environment: "github-hosted",
    event_name: "push",
    ...overrides,
  };
};

const sign = async overrides => {
  const head = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "key-1" }));
  const body = b64url(JSON.stringify(claimsFor(overrides)));
  const signature = new Uint8Array(
    await crypto.subtle.sign("RSASSA-PKCS1-v1_5", keys.privateKey, new TextEncoder().encode(`${head}.${body}`)),
  );
  return `${head}.${body}.${b64url(signature)}`;
};

/** A stand-in for Cloudflare's token API. */
const cloudflare = ({ status = 200, body, delayMs = 0, revokeStatus = 200 } = {}) => {
  const requests = [];
  let count = 0;
  const fetchImpl = async (input, init) => {
    const url = new URL(String(input));
    const request = {
      method: init?.method ?? "GET",
      url: url.href,
      headers: init?.headers,
      body: init?.body ? JSON.parse(init.body) : null,
    };
    requests.push(request);
    if (request.method === "DELETE") return Response.json({ success: true }, { status: revokeStatus });
    count += 1;
    if (delayMs) await new Promise(resolve => setTimeout(resolve, delayMs));
    return Response.json(body ?? { success: true, result: { id: `token-id-${count}`, value: TOKEN } }, { status });
  };
  return { requests, fetchImpl };
};

const baseEnv = {
  DB: testEnv.DB,
  APP_ENV: "production",
  BROKER_LIMITER: { limit: async () => ({ success: true }) },
  BROKER_POLICY_EXAMPLE_APP: await encodePolicy(policies[REPO]),
  CLOUDFLARE_BROKER_TOKEN: "broker-parent-secret",
  CLOUDFLARE_ACCOUNT_ID: "00000000000000000000000000000000",
};

const call = async ({ claims, env = baseEnv, stub = cloudflare(), token, headers = {} } = {}) => {
  const bearer = token ?? (await sign(claims));
  const request = new Request("https://coraxia.example.test/v1/deploy-credentials", {
    method: "POST",
    headers: { Authorization: `Bearer ${bearer}`, "CF-Connecting-IP": "203.0.113.9", ...headers },
  });
  return handleDeployCredentials(request, env, { fetchJwks: async () => ({ keys: [jwk] }), fetchImpl: stub.fetchImpl });
};

const approve = (overrides = {}) => {
  const row = {
    id: crypto.randomUUID(),
    repo: REPO,
    environment: "production",
    sha: SHA,
    run_id: 4242,
    run_attempt: 1,
    ...overrides,
  };
  return testEnv.DB.prepare(
    "INSERT INTO approvals (id, repo, environment, sha, run_id, run_attempt, access_iat, expires_at, spent_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)",
  )
    .bind(
      row.id,
      row.repo,
      row.environment,
      row.sha,
      row.run_id,
      row.run_attempt,
      row.expires_at ?? new Date(Date.now() + 1_800_000).toISOString(),
      row.spent_at ?? null,
    )
    .run()
    .then(() => row.id);
};

const rows = async table => (await testEnv.DB.prepare(`SELECT * FROM ${table}`).all()).results;
const previewClaims = (overrides = {}) => ({
  environment: undefined,
  event_name: "pull_request",
  ref: "refs/pull/12/merge",
  job_workflow_ref: `${REPO}/.github/workflows/preview.yml@refs/pull/12/merge`,
  ...overrides,
});

beforeEach(async () => {
  clearJwksCache();
  for (const table of ["mints", "approvals", "audit"]) await testEnv.DB.prepare(`DELETE FROM ${table}`).run();
});
afterEach(() => vi.restoreAllMocks());

describe("an approved run", () => {
  test("an approved run gets one token with the policy and a 30-minute expiry", async () => {
    const approvalId = await approve();
    const stub = cloudflare();
    const before = Date.now();
    const response = await call({ stub });
    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    const body = await response.json();
    expect(body.token).toBe(TOKEN);
    expect(body.tokenId).toBe("token-id-1");
    const lifetime = Date.parse(body.expiresAt) - before;
    expect(lifetime).toBeGreaterThan(30 * 60_000 - 5000);
    expect(lifetime).toBeLessThanOrEqual(30 * 60_000 + 5000);

    expect(stub.requests).toHaveLength(1);
    const [mint] = stub.requests;
    expect(mint.method).toBe("POST");
    expect(mint.url).toBe(`https://api.cloudflare.com/client/v4/accounts/${baseEnv.CLOUDFLARE_ACCOUNT_ID}/tokens`);
    expect(mint.headers.Authorization).toBe("Bearer broker-parent-secret");
    expect(mint.body.name).toBe(`Coraxia: ${REPO} production run 4242`);
    expect(mint.body.policies).toEqual(policies[REPO].production.policies);
    expect(mint.body.expires_on).toBe(body.expiresAt);

    const [spent] = await rows("approvals");
    expect(spent.id).toBe(approvalId);
    expect(spent.spent_at).not.toBeNull();
    const [recorded] = await rows("mints");
    expect(recorded).toMatchObject({
      approval_id: approvalId,
      repo: REPO,
      environment: "production",
      run_id: 4242,
      run_attempt: 1,
      token_id: "token-id-1",
    });
    expect(recorded.expires_at).toBe(body.expiresAt);
    expect((await rows("audit")).map(row => row.action)).toEqual(["credential.minted"]);
  });

  test("an infra run is approved and minted the same way", async () => {
    await approve({ environment: "infra" });
    const response = await call({ claims: { environment: "infra" } });
    expect(response.status).toBe(200);
  });

  test("a second request for the same approval is 409 and mints nothing", async () => {
    await approve();
    expect((await call()).status).toBe(200);
    const stub = cloudflare();
    const second = await call({ stub });
    expect(second.status).toBe(409);
    expect(await second.json()).toEqual({ error: "already-issued" });
    expect(stub.requests).toEqual([]);
    expect(await rows("mints")).toHaveLength(1);
  });

  test("two concurrent requests mint once", async () => {
    await approve();
    const stub = cloudflare({ delayMs: 25 });
    const responses = await Promise.all([call({ stub }), call({ stub }), call({ stub })]);
    expect(responses.map(response => response.status).sort()).toEqual([200, 409, 409]);
    expect(stub.requests.filter(request => request.method === "POST")).toHaveLength(1);
    expect(await rows("mints")).toHaveLength(1);
  });

  test("another attempt's token is refused", async () => {
    await approve();
    const stub = cloudflare();
    const response = await call({ claims: { run_attempt: "2" }, stub });
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: "no approval found for this run: approve it in Engage" });
    expect(stub.requests).toEqual([]);
    expect((await rows("approvals"))[0].spent_at).toBeNull();
    expect(await rows("mints")).toEqual([]);
  });

  test("a different commit, run or environment finds no approval", async () => {
    await approve();
    for (const claims of [
      { sha: "f".repeat(40) },
      { run_id: "4243" },
      { environment: "infra", job_workflow_ref: `${REPO}/.github/workflows/deploy.yml@refs/tags/v1.2.3` },
    ]) {
      expect((await call({ claims })).status).toBe(403);
    }
    expect((await rows("approvals"))[0].spent_at).toBeNull();
  });

  test("an expired approval finds no approval", async () => {
    await approve({ expires_at: new Date(Date.now() - 1000).toISOString() });
    expect((await call()).status).toBe(403);
  });

  test("the repository matches without regard to case", async () => {
    await approve({ repo: "Oneloneraven/Example-App" });
    expect((await call()).status).toBe(200);
  });

  test("a spent approval for another attempt doesn't make this one 409", async () => {
    await approve({ run_attempt: 2, spent_at: new Date().toISOString() });
    expect((await call()).status).toBe(403);
  });
});

describe("refusals", () => {
  test("a bad token is 401", async () => {
    for (const headers of [
      { Authorization: "" },
      { Authorization: "Bearer not.a.jwt" },
      { Authorization: "Basic abc" },
    ]) {
      const request = new Request("https://coraxia.example.test/v1/deploy-credentials", { method: "POST", headers });
      const response = await handleDeployCredentials(request, baseEnv, { fetchJwks: async () => ({ keys: [jwk] }) });
      expect(response.status).toBe(401);
    }
    expect((await call({ claims: { aud: "engage" } })).status).toBe(401);
    expect((await call({ claims: { iss: "https://evil.example" } })).status).toBe(401);
  });

  test("a self-hosted runner or another owner is refused", async () => {
    await approve();
    const stub = cloudflare();
    for (const claims of [
      { runner_environment: "self-hosted" },
      { repository_owner: "someone-else" },
      { repository: "someone-else/example-app", repository_owner: "someone-else" },
    ]) {
      expect((await call({ claims, stub })).status).toBe(403);
    }
    expect(stub.requests).toEqual([]);
    expect((await rows("approvals"))[0].spent_at).toBeNull();
  });

  test("a repository whose owner differs from the owner claim is refused", async () => {
    await approve();
    expect((await call({ claims: { repository: "other-owner/example-app" } })).status).toBe(403);
  });

  test("a disallowed workflow is refused", async () => {
    await approve();
    const stub = cloudflare();
    for (const job_workflow_ref of [
      `${REPO}/.github/workflows/other.yml@refs/tags/v1.2.3`,
      `${REPO}/.github/workflows/deploy.yml@refs/heads/main`,
      `${REPO}/.github/workflows/promote.yml@refs/tags/v1.2.3`,
      `other-owner/other-app/.github/workflows/deploy.yml@refs/tags/v1.2.3`,
      "garbage",
    ]) {
      expect((await call({ claims: { job_workflow_ref }, stub })).status).toBe(403);
    }
    expect(stub.requests).toEqual([]);
    expect((await rows("approvals"))[0].spent_at).toBeNull();
  });

  test("a repository or environment with no policy is refused", async () => {
    await approve({ repo: "oneloneraven/unknown" });
    expect((await call({ claims: { repository: "oneloneraven/unknown" } })).status).toBe(403);
    expect((await call({ claims: { environment: "staging" } })).status).toBe(403);
  });

  test("a refusal logs the run's repository and deploy environment without replacing the app's environment", async () => {
    const warned = vi.spyOn(console, "warn").mockImplementation(() => {});
    await call({ claims: { environment: "staging" } });
    const line = JSON.parse(warned.mock.calls.at(-1)[0]);
    expect(line).toMatchObject({ event: "broker.refused", environment: "production", repo: REPO });
    expect(line.deployEnvironment).not.toBeUndefined();
    expect(JSON.stringify(warned.mock.calls)).not.toContain(TOKEN);
    warned.mockRestore();
  });

  test("a run with no environment is refused unless it is a preview or plan run", async () => {
    expect((await call({ claims: { environment: undefined } })).status).toBe(403);
    expect((await call({ claims: previewClaims({ event_name: "push" }) })).status).toBe(403);
    expect(
      (
        await call({
          claims: previewClaims({ job_workflow_ref: `${REPO}/.github/workflows/deploy.yml@refs/pull/12/merge` }),
        })
      ).status,
    ).toBe(403);
  });

  test("a preview environment claim without a pull request is refused", async () => {
    expect((await call({ claims: { environment: "preview", event_name: "push" } })).status).toBe(403);
  });

  test("missing configuration is 503", async () => {
    await approve();
    for (const override of [{ CLOUDFLARE_BROKER_TOKEN: undefined }, { CLOUDFLARE_ACCOUNT_ID: "" }]) {
      const stub = cloudflare();
      const response = await call({ env: { ...baseEnv, ...override }, stub });
      expect(response.status).toBe(503);
      expect(stub.requests).toEqual([]);
    }
    expect((await rows("approvals"))[0].spent_at).toBeNull();
  });

  test("a repository with no policy secret isn't covered: 403, and nothing is minted", async () => {
    await approve();
    const stub = cloudflare();
    const response = await call({ env: { ...baseEnv, BROKER_POLICY_EXAMPLE_APP: undefined }, stub });
    expect(response.status).toBe(403);
    expect(stub.requests).toEqual([]);
    expect((await rows("approvals"))[0].spent_at).toBeNull();
  });

  test("a policy secret that is corrupt is 503, mints nothing and logs no content", async () => {
    await approve();
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    for (const BROKER_POLICY_EXAMPLE_APP of ["{", "SECRET-CONTENT", btoa("SECRET-CONTENT")]) {
      const stub = cloudflare();
      const response = await call({ env: { ...baseEnv, BROKER_POLICY_EXAMPLE_APP }, stub });
      expect(response.status).toBe(503);
      expect((await response.json()).error).toBe("the broker's policy for this repository is invalid");
      expect(stub.requests).toEqual([]);
    }
    expect(JSON.stringify(log.mock.calls)).not.toContain("SECRET-CONTENT");
    expect((await rows("approvals"))[0].spent_at).toBeNull();
  });

  test("another repository's secret is never read", async () => {
    await approve();
    const reads = [];
    const env = new Proxy(
      { ...baseEnv, BROKER_POLICY_OTHER_APP: "poison" },
      {
        get: (target, key) => {
          if (typeof key === "string" && key.startsWith("BROKER_POLICY_")) reads.push(key);
          return target[key];
        },
      },
    );
    expect((await call({ env })).status).toBe(200);
    expect(reads).toEqual(["BROKER_POLICY_EXAMPLE_APP"]);
  });

  test("a caller over the limit is 429, and a missing limiter limits everyone", async () => {
    await approve();
    expect(
      (await call({ env: { ...baseEnv, BROKER_LIMITER: { limit: async () => ({ success: false }) } } })).status,
    ).toBe(429);
    expect((await call({ env: { ...baseEnv, BROKER_LIMITER: undefined } })).status).toBe(429);
  });

  test("the limit is checked before anything else", async () => {
    const response = await call({
      token: "garbage",
      env: { ...baseEnv, BROKER_LIMITER: undefined, BROKER_POLICY_EXAMPLE_APP: undefined },
    });
    expect(response.status).toBe(429);
  });
});

describe("preview and plan runs", () => {
  test("a preview run mints without an approval and records it", async () => {
    const stub = cloudflare();
    const response = await call({ claims: previewClaims(), stub });
    expect(response.status).toBe(200);
    expect(stub.requests[0].body.name).toBe(`Coraxia: ${REPO} preview run 4242`);
    expect(stub.requests[0].body.policies).toEqual(policies[REPO].preview.policies);
    const [recorded] = await rows("mints");
    expect(recorded).toMatchObject({
      approval_id: null,
      repo: REPO,
      environment: "preview",
      run_id: 4242,
      token_id: "token-id-1",
    });
    expect(await rows("approvals")).toEqual([]);
  });

  test("an infra plan run mints as plan", async () => {
    const stub = cloudflare();
    const claims = previewClaims({ job_workflow_ref: `${REPO}/.github/workflows/infra.yml@refs/pull/12/merge` });
    expect((await call({ claims, stub })).status).toBe(200);
    expect(stub.requests[0].body.name).toBe(`Coraxia: ${REPO} plan run 4242`);
    expect((await rows("mints"))[0].environment).toBe("plan");
  });

  test("a preview run from a pull request's head ref is refused", async () => {
    const claims = previewClaims({
      ref: "refs/pull/12/head",
      job_workflow_ref: `${REPO}/.github/workflows/preview.yml@refs/pull/12/head`,
    });
    expect((await call({ claims })).status).toBe(403);
  });

  test("a preview mint can be requested again for another run", async () => {
    expect((await call({ claims: previewClaims() })).status).toBe(200);
    expect((await call({ claims: previewClaims({ run_id: "4243" }) })).status).toBe(200);
    expect(await rows("mints")).toHaveLength(2);
  });
});

const pushToMain = (workflow, overrides = {}) => ({
  environment: undefined,
  event_name: "push",
  ref: "refs/heads/main",
  job_workflow_ref: `${REPO}/.github/workflows/${workflow}@refs/heads/main`,
  ...overrides,
});

describe("unattended mints", () => {
  test("a push to main from a workflow the preview entry names mints preview without an approval", async () => {
    const stub = cloudflare();
    const response = await call({ claims: pushToMain("preview-db.yml"), stub });
    expect(response.status).toBe(200);
    expect(stub.requests[0].body.name).toBe(`Coraxia: ${REPO} preview run 4242`);
    expect(stub.requests[0].body.policies).toEqual(policies[REPO].preview.policies);
    expect(await rows("mints")).toMatchObject([{ approval_id: null, environment: "preview", token_id: "token-id-1" }]);
    expect(await rows("approvals")).toEqual([]);
    expect(JSON.parse((await rows("audit"))[0].detail)).toMatchObject({ environment: "preview" });
  });

  test("a push from another branch is refused", async () => {
    const stub = cloudflare();
    const claims = pushToMain("preview-db.yml", {
      ref: "refs/heads/feature",
      job_workflow_ref: `${REPO}/.github/workflows/preview-db.yml@refs/heads/feature`,
    });
    expect((await call({ claims, stub })).status).toBe(403);
    expect((await call({ claims: { ...claims, environment: "preview" }, stub })).status).toBe(403);
    expect((await call({ claims: { ...claims, environment: "beta" }, stub })).status).toBe(403);
    for (const event_name of ["schedule", "release", "pull_request_target"]) {
      expect((await call({ claims: pushToMain("preview-db.yml", { event_name }), stub })).status).toBe(403);
    }
    expect(stub.requests).toEqual([]);
    expect(await rows("mints")).toEqual([]);
    const reasons = (await rows("audit")).map(row => JSON.parse(row.detail).reason);
    expect(reasons).toContain("environment");
    expect(reasons).toContain("event");
  });

  test("a dispatch from main of a workflow the preview entry names mints preview", async () => {
    const stub = cloudflare();
    const response = await call({ claims: pushToMain("preview-db.yml", { event_name: "workflow_dispatch" }), stub });
    expect(response.status).toBe(200);
    expect(await rows("mints")).toMatchObject([{ approval_id: null, environment: "preview" }]);
  });

  test("a dispatch from another branch is refused", async () => {
    const stub = cloudflare();
    const claims = pushToMain("preview-db.yml", {
      event_name: "workflow_dispatch",
      ref: "refs/heads/feature",
      job_workflow_ref: `${REPO}/.github/workflows/preview-db.yml@refs/heads/feature`,
    });
    expect((await call({ claims, stub })).status).toBe(403);
    expect((await call({ claims: { ...claims, environment: "preview" }, stub })).status).toBe(403);
    expect(stub.requests).toEqual([]);
  });

  test("a beta deploy from main mints without an approval", async () => {
    const stub = cloudflare();
    const claims = pushToMain("deploy-beta.yml", { environment: "beta" });
    const response = await call({ claims, stub });
    expect(response.status).toBe(200);
    expect(stub.requests[0].body.name).toBe(`Coraxia: ${REPO} beta run 4242`);
    expect(await rows("mints")).toMatchObject([{ approval_id: null, environment: "beta" }]);
    expect(await rows("approvals")).toEqual([]);
    const picked = await call({ claims: pushToMain("deploy-beta.yml", { run_id: "4243" }), stub });
    expect(picked.status).toBe(200);
    expect((await rows("mints")).map(row => row.environment)).toEqual(["beta", "beta"]);
  });

  const betaFrom = (ref, overrides = {}) => ({
    environment: "beta",
    event_name: "push",
    ref,
    job_workflow_ref: `${REPO}/.github/workflows/deploy-beta.yml@${ref}`,
    ...overrides,
  });

  test("a beta deploy from a release tag mints without an approval", async () => {
    const stub = cloudflare();
    for (const [index, overrides] of [{}, { event_name: "workflow_dispatch" }, { environment: undefined }].entries()) {
      const response = await call({
        claims: betaFrom("refs/tags/v1.2.3", { run_id: String(5000 + index), ...overrides }),
        stub,
      });
      expect(response.status, JSON.stringify(overrides)).toBe(200);
    }
    expect((await rows("mints")).map(row => [row.environment, row.approval_id])).toEqual([
      ["beta", null],
      ["beta", null],
      ["beta", null],
    ]);
    expect(await rows("approvals")).toEqual([]);
  });

  test("a beta deploy from a branch other than main is refused", async () => {
    const stub = cloudflare();
    for (const ref of [
      "refs/heads/feature",
      "refs/heads/v1.2.3",
      "refs/tags/release-1",
      "refs/tags/v1/x",
      "refs/tags/v",
    ]) {
      expect((await call({ claims: betaFrom(ref), stub })).status, ref).toBe(403);
      expect((await call({ claims: betaFrom(ref, { environment: undefined }), stub })).status, ref).toBe(403);
    }
    expect(stub.requests).toEqual([]);
    expect(await rows("mints")).toEqual([]);
  });

  test("a preview workflow from a tag is refused", async () => {
    const stub = cloudflare();
    const claims = {
      environment: undefined,
      event_name: "push",
      ref: "refs/tags/v1.2.3",
      job_workflow_ref: `${REPO}/.github/workflows/preview-db.yml@refs/tags/v1.2.3`,
    };
    expect((await call({ claims, stub })).status).toBe(403);
    expect((await call({ claims: { ...claims, environment: "preview" }, stub })).status).toBe(403);
    expect(stub.requests).toEqual([]);
  });

  test("a beta claim on a pull request is refused", async () => {
    const claims = previewClaims({
      environment: "beta",
      job_workflow_ref: `${REPO}/.github/workflows/deploy-beta.yml@refs/pull/12/merge`,
    });
    expect((await call({ claims })).status).toBe(403);
    expect(await rows("mints")).toEqual([]);
    expect(JSON.parse((await rows("audit"))[0].detail).reason).toBe("event");
  });

  test("a workflow two no-approval entries both allow is refused", async () => {
    const both = structuredClone(policies);
    both[REPO].plan.workflows.push({ path: ".github/workflows/preview-db.yml", ref: "refs/heads/main" });
    const stub = cloudflare();
    const env = { ...baseEnv, BROKER_POLICY_EXAMPLE_APP: await encodePolicy(both[REPO]) };
    expect((await call({ claims: pushToMain("preview-db.yml"), env, stub })).status).toBe(403);
    expect(stub.requests).toEqual([]);
    expect(JSON.parse((await rows("audit"))[0].detail).reason).toBe("environment");
  });

  test("a refused request's audit record says which ref and event it came from", async () => {
    const closed = previewClaims({ job_workflow_ref: `${REPO}/.github/workflows/preview.yml@refs/heads/main` });
    expect((await call({ claims: closed })).status).toBe(403);
    const detail = JSON.parse((await rows("audit"))[0].detail);
    expect(detail).toMatchObject({ reason: "environment", ref: "refs/heads/main", event: "pull_request" });
    expect(JSON.stringify(detail)).not.toContain("Bearer");
  });

  describe("a policy entry that names events", () => {
    const cleanupEnv = async () => {
      const withCleanup = structuredClone(policies);
      withCleanup[REPO].preview.workflows.push({
        path: ".github/workflows/preview.yml",
        ref: "refs/heads/main",
        events: ["pull_request"],
      });
      return { ...baseEnv, BROKER_POLICY_EXAMPLE_APP: await encodePolicy(withCleanup[REPO]) };
    };
    const fromMain = overrides => ({
      environment: undefined,
      event_name: "pull_request",
      ref: "refs/heads/main",
      job_workflow_ref: `${REPO}/.github/workflows/preview.yml@refs/heads/main`,
      ...overrides,
    });

    test("a merged PR's cleanup from main mints preview", async () => {
      const stub = cloudflare();
      const response = await call({ claims: fromMain(), env: await cleanupEnv(), stub });
      expect(response.status).toBe(200);
      expect(await rows("mints")).toMatchObject([{ approval_id: null, environment: "preview" }]);
    });

    test("a push from main of preview.yml is refused", async () => {
      const stub = cloudflare();
      const response = await call({ claims: fromMain({ event_name: "push" }), env: await cleanupEnv(), stub });
      expect(response.status).toBe(403);
      expect(stub.requests).toEqual([]);
    });

    test("a dispatch from main of preview.yml is refused", async () => {
      const stub = cloudflare();
      const claims = fromMain({ event_name: "workflow_dispatch" });
      expect((await call({ claims, env: await cleanupEnv(), stub })).status).toBe(403);
      expect(
        (await call({ claims: { ...claims, environment: "preview" }, env: await cleanupEnv(), stub })).status,
      ).toBe(403);
      expect(stub.requests).toEqual([]);
    });

    test("without the entry, the same cleanup from main is still refused", async () => {
      expect((await call({ claims: fromMain() })).status).toBe(403);
    });
  });

  test("an environment claim wins over the policy's workflows", async () => {
    const both = structuredClone(policies);
    both[REPO].plan.workflows.push({ path: ".github/workflows/preview-db.yml", ref: "refs/heads/main" });
    const env = { ...baseEnv, BROKER_POLICY_EXAMPLE_APP: await encodePolicy(both[REPO]) };
    const response = await call({ claims: pushToMain("preview-db.yml", { environment: "preview" }), env });
    expect(response.status).toBe(200);
    expect((await rows("mints"))[0].environment).toBe("preview");
  });

  test("production still needs an approval on a push", async () => {
    const stub = cloudflare();
    const promote = pushToMain("promote.yml", { environment: "production" });
    const refused = await call({ claims: promote, stub });
    expect(refused.status).toBe(403);
    expect(await refused.json()).toEqual({ error: "no approval found for this run: approve it in Engage" });
    expect((await call({ claims: { ...promote, environment: "infra" }, stub })).status).toBe(403);
    expect(stub.requests).toEqual([]);
    await approve();
    expect((await call({ claims: promote, stub })).status).toBe(200);
  });

  test("a workflow with no environment that only production names is refused", async () => {
    await approve();
    const claims = pushToMain("promote.yml");
    expect((await call({ claims })).status).toBe(403);
    expect((await rows("approvals"))[0].spent_at).toBeNull();
  });
});

describe("a mint that goes wrong", () => {
  test("a mint failure restores the approval and records nothing", async () => {
    const approvalId = await approve();
    const stub = cloudflare({
      status: 403,
      body: { success: false, errors: [{ message: "denied" }], result: { id: "x", value: TOKEN } },
    });
    const response = await call({ stub });
    expect(response.status).toBe(502);
    expect(await response.json()).toEqual({ error: "mint-failed" });
    const [restored] = await rows("approvals");
    expect(restored.id).toBe(approvalId);
    expect(restored.spent_at).toBeNull();
    expect(await rows("mints")).toEqual([]);
    const audit = await rows("audit");
    expect(audit.map(row => row.action)).toEqual(["credential.mint-failed"]);
    expect(audit[0].detail).toContain("cloudflare-403");
    expect((await call({ stub: cloudflare() })).status).toBe(200);
  });

  test("a network failure is a mint failure too", async () => {
    await approve();
    const response = await call({ stub: { requests: [], fetchImpl: async () => Promise.reject(new Error("down")) } });
    expect(response.status).toBe(502);
    expect((await rows("approvals"))[0].spent_at).toBeNull();
  });

  test("a reply without a token is a mint failure", async () => {
    await approve();
    const response = await call({ stub: cloudflare({ body: { success: true, result: { id: "x" } } }) });
    expect(response.status).toBe(502);
    expect((await rows("approvals"))[0].spent_at).toBeNull();
    expect(await rows("mints")).toEqual([]);
  });

  test("only the row that was spent is restored", async () => {
    const other = await approve({ run_id: 9999 });
    await testEnv.DB.prepare("UPDATE approvals SET spent_at = ? WHERE id = ?")
      .bind("2026-01-01T00:00:00.000Z", other)
      .run();
    await approve();
    await call({ stub: cloudflare({ status: 500 }) });
    const spentRows = (await rows("approvals")).filter(row => row.spent_at !== null);
    expect(spentRows.map(row => row.id)).toEqual([other]);
  });

  test("a mint that can't be recorded is revoked and the approval restored", async () => {
    await approve();
    const failing = {
      ...testEnv.DB,
      prepare: sql =>
        sql.startsWith("INSERT INTO mints")
          ? { bind: () => ({ run: async () => Promise.reject(new Error("d1 down")) }) }
          : testEnv.DB.prepare(sql),
    };
    const stub = cloudflare();
    const response = await call({ env: { ...baseEnv, DB: failing }, stub });
    expect(response.status).toBe(502);
    expect(stub.requests.map(request => request.method)).toEqual(["POST", "DELETE"]);
    expect(stub.requests[1].url).toBe(
      `https://api.cloudflare.com/client/v4/accounts/${baseEnv.CLOUDFLARE_ACCOUNT_ID}/tokens/token-id-1`,
    );
    expect((await rows("approvals"))[0].spent_at).toBeNull();
    expect(await rows("mints")).toEqual([]);
  });
});

describe("secrets", () => {
  test("no response or log line contains the token, except the success body", async () => {
    const consoleCalls = [];
    for (const level of ["log", "info", "warn", "error", "debug"]) {
      vi.spyOn(console, level).mockImplementation((...args) => consoleCalls.push(args));
    }
    const writes = [];
    const spyDb = {
      ...testEnv.DB,
      prepare: sql => {
        const statement = testEnv.DB.prepare(sql);
        return {
          bind: (...values) => {
            writes.push([sql, ...values]);
            return statement.bind(...values);
          },
          first: () => statement.first(),
          all: () => statement.all(),
          run: () => statement.run(),
        };
      },
    };
    const env = { ...baseEnv, DB: spyDb };
    const texts = [];
    const record = async response => {
      const text = await response.text();
      if (response.status === 200) expect(text).toContain(TOKEN);
      else texts.push(text);
    };

    await approve();
    const success = await call({ env });
    expect(success.status).toBe(200);
    expect(await success.text()).toContain(TOKEN);
    await record(await call({ env }));
    await record(await call({ env, claims: { run_attempt: "2" } }));
    await record(await call({ env, token: "garbage" }));
    await record(await call({ env, claims: { runner_environment: "self-hosted" } }));
    await approve({ run_id: 777 });
    const leaking = { success: false, errors: [{ message: TOKEN }], result: { id: "x", value: TOKEN } };
    await record(await call({ env, claims: { run_id: "777" }, stub: cloudflare({ status: 400, body: leaking }) }));
    await record(await call({ env, claims: previewClaims() }));

    expect(texts.length).toBeGreaterThanOrEqual(5);
    for (const text of texts) expect(text).not.toContain(TOKEN);
    expect(JSON.stringify(consoleCalls)).not.toContain(TOKEN);
    expect(JSON.stringify(consoleCalls)).not.toContain("broker-parent-secret");
    expect(JSON.stringify(writes)).not.toContain(TOKEN);
    for (const table of ["approvals", "mints", "audit"]) expect(JSON.stringify(await rows(table))).not.toContain(TOKEN);
    expect(JSON.stringify(writes)).not.toContain("broker-parent-secret");
  });

  test("the audit trail names no email and no token", async () => {
    await approve();
    await call();
    const audit = JSON.stringify(await rows("audit"));
    expect(audit).not.toContain("@");
    expect(audit).not.toContain(TOKEN);
  });
});

const revoke = async ({ tokenId = "token-id-1", claims, env = baseEnv, stub = cloudflare(), token } = {}) => {
  const bearer = token ?? (await sign(claims));
  const request = new Request(`https://coraxia.example.test/v1/deploy-credentials/${tokenId}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${bearer}`, "CF-Connecting-IP": "203.0.113.9" },
  });
  return handleRevokeCredential(request, env, tokenId, {
    fetchJwks: async () => ({ keys: [jwk] }),
    fetchImpl: stub.fetchImpl,
  });
};

const deletes = stub => stub.requests.filter(request => request.method === "DELETE");

describe("a job revoking its own token", () => {
  test("the run that was issued a token can revoke it", async () => {
    await approve();
    await call();
    const stub = cloudflare();
    const response = await revoke({ stub });
    expect(response.status).toBe(204);
    expect(deletes(stub).map(request => request.url)).toEqual([
      `https://api.cloudflare.com/client/v4/accounts/${baseEnv.CLOUDFLARE_ACCOUNT_ID}/tokens/token-id-1`,
    ]);
    const [mint] = await rows("mints");
    expect(mint.revoked_at).not.toBeNull();
    const revoked = (await rows("audit")).find(row => row.action === "credential.revoked");
    expect(JSON.parse(revoked.detail)).toMatchObject({ tokenId: "token-id-1", by: "job", repo: REPO });
  });

  test("a token Cloudflare no longer has counts as revoked", async () => {
    await approve();
    await call();
    expect((await revoke({ stub: cloudflare({ revokeStatus: 404 }) })).status).toBe(204);
    expect((await rows("mints"))[0].revoked_at).not.toBeNull();
  });

  test("another run or attempt can't revoke the token", async () => {
    await approve();
    await call();
    const stub = cloudflare();
    expect((await revoke({ stub, claims: { run_id: "999" } })).status).toBe(404);
    expect((await revoke({ stub, claims: { run_attempt: "2" } })).status).toBe(404);
    expect((await revoke({ stub, claims: { repository: "oneloneraven/other" } })).status).toBe(404);
    expect(deletes(stub)).toEqual([]);
    expect((await rows("mints"))[0].revoked_at).toBeNull();
  });

  test("a revoked token isn't deleted twice", async () => {
    await approve();
    await call();
    await revoke();
    const stub = cloudflare();
    expect((await revoke({ stub })).status).toBe(404);
    expect(deletes(stub)).toEqual([]);
  });

  test("a failed deletion leaves the mint for the sweep", async () => {
    await approve();
    await call();
    expect((await revoke({ stub: cloudflare({ revokeStatus: 500 }) })).status).toBe(502);
    expect((await rows("mints"))[0].revoked_at).toBeNull();
  });

  test("a bad identity token or token id is refused", async () => {
    expect((await revoke({ token: "garbage" })).status).toBe(401);
    expect((await revoke({ tokenId: "../tokens" })).status).toBe(404);
  });
});

const mint = (tokenId, expiresAt, revokedAt = null) =>
  testEnv.DB.prepare(
    "INSERT INTO mints (repo, environment, run_id, run_attempt, token_id, expires_at, revoked_at) VALUES (?, 'preview', 1, 1, ?, ?, ?)",
  )
    .bind(REPO, tokenId, expiresAt, revokedAt)
    .run();

describe("the sweep of expired mints", () => {
  const NOW = Date.UTC(2026, 10, 30, 12, 0);
  const at = minutes => new Date(NOW + minutes * 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");

  test("deletes mints that expired over an hour ago and nothing else", async () => {
    await mint("old", at(-61));
    await mint("gone", at(-120));
    await mint("recent", at(-30));
    await mint("live", at(10));
    await mint("done", at(-300), at(-280));
    const stub = cloudflare();
    const swept = await sweepExpiredMints(baseEnv, { now: NOW, fetchImpl: stub.fetchImpl });
    expect(swept).toEqual({ revoked: 2, failed: 0 });
    expect(
      deletes(stub)
        .map(request => request.url.split("/").at(-1))
        .sort(),
    ).toEqual(["gone", "old"]);
    const left = (await rows("mints")).filter(row => row.revoked_at === null).map(row => row.token_id);
    expect(left.sort()).toEqual(["live", "recent"]);
    const audited = (await rows("audit")).filter(row => row.action === "credential.revoked");
    expect(audited.map(row => JSON.parse(row.detail).by)).toEqual(["sweep", "sweep"]);
  });

  test("a failed deletion is left for the next sweep", async () => {
    const warned = vi.spyOn(console, "warn").mockImplementation(() => {});
    await mint("old", at(-61));
    const swept = await sweepExpiredMints(baseEnv, {
      now: NOW,
      fetchImpl: cloudflare({ revokeStatus: 500 }).fetchImpl,
    });
    expect(swept).toEqual({ revoked: 0, failed: 1 });
    expect((await rows("mints"))[0].revoked_at).toBeNull();
    const lines = warned.mock.calls.map(([line]) => JSON.parse(line));
    expect(lines.at(-1)).toMatchObject({ event: "broker.swept", revoked: 0, failed: 1 });
    warned.mockRestore();
  });

  test("does nothing when the broker isn't configured", async () => {
    await mint("old", at(-61));
    const stub = cloudflare();
    const swept = await sweepExpiredMints(
      { ...baseEnv, CLOUDFLARE_BROKER_TOKEN: undefined },
      { now: NOW, fetchImpl: stub.fetchImpl },
    );
    expect(swept).toEqual({ revoked: 0, failed: 0 });
    expect(stub.requests).toEqual([]);
  });
});

describe("approval-only runs", () => {
  test("a release run is refused even with an approval, and nothing is minted or spent", async () => {
    const approvalId = await approve({ environment: "release" });
    const stub = cloudflare();
    const response = await call({
      stub,
      claims: {
        environment: "release",
        job_workflow_ref: `${REPO}/.github/workflows/release-artefacts.yml@refs/tags/v1.2.3`,
        event_name: "release",
      },
    });
    expect(response.status).toBe(403);
    expect(stub.requests).toHaveLength(0);
    expect(await rows("mints")).toEqual([]);
    const [kept] = await rows("approvals");
    expect(kept.id).toBe(approvalId);
    expect(kept.spent_at).toBeNull();
    const [refusal] = await rows("audit");
    expect(refusal.action).toBe("credential.refused");
    expect(JSON.parse(refusal.detail).reason).toBe("approval-only");
  });
});
