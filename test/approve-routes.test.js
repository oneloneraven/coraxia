import { env as testEnv } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { routeApprove } from "../src/approve/routes.js";
import { encodePolicy } from "../src/broker/policies.js";
import { clearInstallationToken } from "../src/github/app.js";
import fixture from "./fixtures/policies.json?raw";
import { appPrivateKey, AUD, createSigner, REPO, runFixture, SHA, stubFetch, TEAM } from "./support.js";

const ORIGIN = "https://coraxia.example.test";
const RELEASES = "https://engage.example.test/releases";
const policies = JSON.parse(fixture);
policies[REPO].production.workflows.push({ path: ".github/workflows/promote.yml", ref: "refs/heads/main" });
policies[REPO].release = {
  workflows: [{ path: ".github/workflows/release-artefacts.yml", ref: "refs/tags/v*" }],
  permissions: [],
  policies: [],
};

const privateKey = await appPrivateKey();
const baseEnv = {
  DB: testEnv.DB,
  APP_ENV: "e2e",
  ADMIN_ACCESS_CHECK: "off",
  GITHUB_APP_CLIENT_ID: "123",
  GITHUB_APP_PRIVATE_KEY: privateKey,
  BROKER_POLICY_EXAMPLE_APP: await encodePolicy(policies[REPO]),
  ENGAGE_RELEASES_URL: RELEASES,
};
const productionEnv = {
  ...baseEnv,
  APP_ENV: "production",
  ADMIN_ACCESS_CHECK: undefined,
  ACCESS_TEAM_DOMAIN: TEAM,
  ACCESS_APPROVE_AUD: AUD,
  OWNER_EMAIL: "Owner@Example.test",
};

const query = (overrides = {}) =>
  new URLSearchParams({ repo: REPO, environment: "production", run_id: "1", run_attempt: "1", ...overrides });
const form = (overrides = {}) => query({ sha: SHA, ...overrides });

const get = (params = query(), { env = baseEnv, fetchImpl = stubFetch().fetchImpl, headers = {} } = {}) =>
  routeApprove(new Request(`${ORIGIN}/approve?${params}`, { headers }), env, { fetchImpl });

const post = (
  body = form(),
  {
    env = baseEnv,
    fetchImpl = stubFetch().fetchImpl,
    headers = { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin" },
  } = {},
) =>
  routeApprove(
    new Request(`${ORIGIN}/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers },
      body: String(body),
    }),
    env,
    { fetchImpl },
  );

const approvals = async () => (await testEnv.DB.prepare("SELECT * FROM approvals").all()).results;
const audits = async () => (await testEnv.DB.prepare("SELECT * FROM audit").all()).results;

beforeEach(async () => {
  clearInstallationToken();
  for (const table of ["approvals", "audit"]) await testEnv.DB.prepare(`DELETE FROM ${table}`).run();
});
afterEach(() => vi.restoreAllMocks());

describe("showing a run", () => {
  test("a waiting run in policy shows its details", async () => {
    const response = await get();
    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(response.headers.get("Content-Security-Policy")).toBe(
      "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    );
    const html = await response.text();
    for (const shown of [
      REPO,
      "production",
      "refs/tags/v1.2.3",
      "0123456",
      "Add the thing",
      "Pat Example",
      "3 minutes ago",
      ".github/workflows/deploy.yml",
      "Run 7",
      `https://github.com/${REPO}/actions/runs/1`,
      "Workers Scripts Write",
    ]) {
      expect(html).toContain(shown);
    }
    expect(html).not.toContain("A longer description");
    expect(html).toContain(`<form method="post" action="/approve?${String(query()).replaceAll("&", "&amp;")}">`);
    expect(html).toContain(">Approve deploy</button>");
    expect(html).toContain(`name="sha" value="${SHA}"`);
    expect(html).not.toContain("<script");
    expect(html).not.toContain("existing tag");
  });

  test("an approval-only release run says it gets no credential, and approving it stores a release approval", async () => {
    const fetchImpl = () =>
      stubFetch({ run: runFixture({ path: ".github/workflows/release-artefacts.yml", event: "release" }) }).fetchImpl;
    const response = await get(query({ environment: "release" }), { fetchImpl: fetchImpl() });
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(html).toContain(".github/workflows/release-artefacts.yml");
    expect(html).toContain("<dt>The credential can</dt><dd>Nothing: this run gets no Cloudflare credential</dd>");
    const approved = await post(form({ environment: "release" }), { fetchImpl: fetchImpl() });
    expect(approved.status).toBeLessThan(400);
    const [stored] = await approvals();
    expect(stored).toMatchObject({ repo: REPO, environment: "release", sha: SHA });
  });

  test("a dispatched run of another workflow says it deploys an existing tag", async () => {
    const run = runFixture({
      event: "workflow_dispatch",
      path: ".github/workflows/promote.yml",
      head_branch: "main",
      display_title: "Promote v1.2.0",
    });
    const html = await (
      await get(query(), { fetchImpl: stubFetch({ run, tags: [], branches: ["main"] }).fetchImpl })
    ).text();
    expect(html).toContain("This run deploys an existing tag");
    expect(html).toContain("Promote v1.2.0");
    expect(html).toContain("refs/heads/main");
  });

  test("every value is escaped", async () => {
    const run = runFixture({
      head_commit: {
        message: "<script>alert(1)</script>",
        timestamp: new Date().toISOString(),
        author: { name: '"><img src=x>' },
      },
    });
    const html = await (await get(query(), { fetchImpl: stubFetch({ run }).fetchImpl })).text();
    expect(html).not.toContain("<script>alert");
    expect(html).not.toContain("<img src=x>");
    expect(html).toContain("&lt;script&gt;");
  });

  test("a run in another repository, not waiting, or on an uncovered environment shows why and stores no approval", async () => {
    const cases = [
      [query({ run_id: "2" }), stubFetch().fetchImpl, "isn't in that repository"],
      [query({ repo: "oneloneraven/other" }), stubFetch().fetchImpl, "doesn't cover"],
      [
        query(),
        stubFetch({ run: runFixture({ repository: { full_name: "oneloneraven/other" } }) }).fetchImpl,
        "isn't in that repository",
      ],
      [query(), stubFetch({ run: runFixture({ status: "completed" }) }).fetchImpl, "isn't waiting"],
      [query({ environment: "infra" }), stubFetch().fetchImpl, "doesn't cover"],
      [query({ run_attempt: "2" }), stubFetch().fetchImpl, "attempt"],
      [query(), stubFetch({ run: runFixture({ path: ".github/workflows/other.yml" }) }).fetchImpl, "workflow"],
      [
        query(),
        stubFetch({ run: runFixture({ head_branch: "v9" }), tags: [], branches: ["v9"] }).fetchImpl,
        "workflow",
      ],
    ];
    for (const [params, fetchImpl, reason] of cases) {
      const getResponse = await get(params, { fetchImpl });
      expect(getResponse.status).toBeGreaterThanOrEqual(400);
      const html = await getResponse.text();
      expect(html).toContain(reason);
      expect(html).not.toContain("<form");
      const postResponse = await post(new URLSearchParams([...params, ["sha", SHA]]), { fetchImpl });
      expect(postResponse.status).toBeGreaterThanOrEqual(400);
    }
    expect(await approvals()).toEqual([]);
  });

  test("a ref that is both a tag and a branch is refused", async () => {
    const response = await get(query(), { fetchImpl: stubFetch({ tags: ["v1.2.3"], branches: ["v1.2.3"] }).fetchImpl });
    expect(await response.text()).toContain("which ref");
  });

  test("a repository with no policy secret isn't covered", async () => {
    const response = await get(query(), { env: { ...baseEnv, BROKER_POLICY_EXAMPLE_APP: undefined } });
    expect(response.status).toBe(403);
    expect(await response.text()).toContain("doesn't cover");
  });

  test("a corrupt policy secret says the policy is invalid", async () => {
    for (const BROKER_POLICY_EXAMPLE_APP of ["{", "SECRET-CONTENT", btoa("{}")]) {
      const response = await get(query(), { env: { ...baseEnv, BROKER_POLICY_EXAMPLE_APP } });
      expect(response.status).toBe(503);
      const html = await response.text();
      expect(html).toContain("policy for this repository is invalid");
      expect(html).not.toContain("SECRET-CONTENT");
    }
  });

  test("a GitHub failure says so and shows nothing", async () => {
    const response = await get(query(), { fetchImpl: stubFetch({ githubStatus: 500 }).fetchImpl });
    expect(response.status).toBe(502);
    expect(await response.text()).not.toContain("<form");
  });

  test("GET with a bad query is refused without calling GitHub", async () => {
    const { calls, fetchImpl } = stubFetch();
    const bad = [
      query({ repo: "no-slash" }),
      query({ repo: "a/b/c" }),
      query({ repo: "../x" }),
      query({ environment: "preview" }),
      query({ environment: "staging" }),
      query({ run_id: "0" }),
      query({ run_id: "-1" }),
      query({ run_id: "1.5" }),
      query({ run_id: "abc" }),
      query({ run_attempt: "0" }),
      query({ release: "a/b" }),
      query({ release: "https://evil.example" }),
      query({ release: "x".repeat(65) }),
    ];
    for (const params of bad) {
      const response = await get(params, { fetchImpl });
      expect(response.status).toBe(400);
      expect(await response.text()).not.toContain("<form");
    }
    expect(calls).toEqual([]);
  });

  test("a release id with a slash or a URL is refused", async () => {
    const response = await post(form({ release: "../../evil" }));
    expect(response.status).toBe(400);
    expect(await approvals()).toEqual([]);
  });
});

describe("approving", () => {
  test("a valid approval is stored for 30 minutes and answers approved", async () => {
    const before = Date.now();
    const response = await post();
    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(await response.text()).toContain("Approved");
    const [stored] = await approvals();
    expect(stored).toMatchObject({
      repo: REPO,
      environment: "production",
      sha: SHA,
      run_id: 1,
      run_attempt: 1,
      spent_at: null,
    });
    expect(stored.access_iat).toBeGreaterThan(0);
    const lifetime = Date.parse(stored.expires_at) - before;
    expect(lifetime).toBeGreaterThan(30 * 60_000 - 5000);
    expect(lifetime).toBeLessThanOrEqual(30 * 60_000 + 5000);
    const [entry] = await audits();
    expect(entry.action).toBe("approval.created");
    expect(JSON.stringify(entry)).not.toContain("@");
  });

  test("the approval's sha comes from the run as GitHub reports it now", async () => {
    const moved = "f".repeat(40);
    const fetchImpl = stubFetch({ run: runFixture({ head_sha: moved }) }).fetchImpl;
    expect((await post(form(), { fetchImpl })).status).toBe(409);
    expect(await approvals()).toEqual([]);
    expect((await post(form({ sha: moved }), { fetchImpl })).status).toBe(200);
    expect((await approvals())[0].sha).toBe(moved);
  });

  test("a posted sha that isn't the run's stores nothing", async () => {
    for (const sha of ["f".repeat(40), "short", ""]) {
      expect((await post(form({ sha }))).status).toBeGreaterThanOrEqual(400);
    }
    expect(await approvals()).toEqual([]);
  });

  test("a re-approval of the same run and attempt doesn't create a second approval", async () => {
    expect((await post()).status).toBe(200);
    const again = await post();
    expect(again.status).toBe(200);
    expect(await approvals()).toHaveLength(1);
  });

  test("an attempt whose approval is spent or expired can't be approved again", async () => {
    await post();
    await testEnv.DB.prepare("UPDATE approvals SET spent_at = ?").bind(new Date().toISOString()).run();
    const spent = await post();
    expect(spent.status).toBe(409);
    expect(await spent.text()).toContain("new attempt");
    expect(await approvals()).toHaveLength(1);
  });

  test("a second attempt is a separate approval", async () => {
    await post();
    const fetchImpl = stubFetch({ run: runFixture({ run_attempt: 2 }) }).fetchImpl;
    expect((await post(form({ run_attempt: "2" }), { fetchImpl })).status).toBe(200);
    expect(await approvals()).toHaveLength(2);
  });

  test("with a release it redirects to Engage's release page only", async () => {
    const response = await post(form({ release: "rel_123-abc" }));
    expect(response.status).toBe(303);
    expect(response.headers.get("Location")).toBe(`${RELEASES}/rel_123-abc`);
    expect(await approvals()).toHaveLength(1);
  });

  test("a missing releases base URL approves without redirecting", async () => {
    const response = await post(form({ release: "rel_1" }), { env: { ...baseEnv, ENGAGE_RELEASES_URL: undefined } });
    expect(response.status).toBe(200);
  });

  test("a changed or malformed form stores nothing", async () => {
    expect((await post(new URLSearchParams({ repo: REPO }))).status).toBe(400);
    expect((await post(form({ run_id: "abc" }))).status).toBe(400);
    expect(
      (
        await post("not a form", {
          headers: { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Content-Type": "text/plain" },
        })
      ).status,
    ).toBe(400);
    expect(await approvals()).toEqual([]);
  });
});

describe("presence", () => {
  test("another origin, no origin or a same-site request is refused and stores nothing", async () => {
    const refused = [
      { "Sec-Fetch-Site": "same-origin" },
      { Origin: ORIGIN },
      { Origin: "https://evil.example", "Sec-Fetch-Site": "same-origin" },
      { Origin: "https://engage.example.test", "Sec-Fetch-Site": "same-origin" },
      { Origin: "http://coraxia.example.test", "Sec-Fetch-Site": "same-origin" },
      { Origin: ORIGIN, "Sec-Fetch-Site": "same-site" },
      { Origin: ORIGIN, "Sec-Fetch-Site": "cross-site" },
      { Origin: "null", "Sec-Fetch-Site": "same-origin" },
    ];
    for (const headers of refused) {
      expect((await post(form(), { headers })).status).toBe(403);
    }
    expect(await approvals()).toEqual([]);
  });

  test("a token 61 seconds old is refused and stores nothing", async () => {
    const sign = await createSigner();
    const { token, jwk } = await sign({ iat: Math.floor(Date.now() / 1000) - 61 });
    const { fetchImpl } = stubFetch({ jwk });
    const headers = { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Cf-Access-Jwt-Assertion": token };
    const response = await post(form(), { env: productionEnv, fetchImpl, headers });
    expect(response.status).toBe(401);
    const html = await response.text();
    expect(html).toContain("Sign in again");
    expect(html).toContain(`href="/approve?`);
    expect(html).toContain("run_id=1");
    expect(await approvals()).toEqual([]);
  });

  test("a fresh token is accepted and its issue time stored", async () => {
    const sign = await createSigner();
    const iat = Math.floor(Date.now() / 1000) - 30;
    const { token, jwk } = await sign({ iat });
    const { fetchImpl } = stubFetch({ jwk });
    const headers = { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Cf-Access-Jwt-Assertion": token };
    expect((await post(form(), { env: productionEnv, fetchImpl, headers })).status).toBe(200);
    expect((await approvals())[0].access_iat).toBe(iat);
  });

  test("the owner's identity is required, and no detail is given", async () => {
    const sign = await createSigner();
    const stranger = await sign({ email: "someone@example.test" });
    for (const [headers, jwk] of [
      [{}, undefined],
      [{ "Cf-Access-Jwt-Assertion": stranger.token }, stranger.jwk],
    ]) {
      const { fetchImpl } = stubFetch({ jwk });
      const getResponse = await get(query(), { env: productionEnv, fetchImpl, headers });
      expect(getResponse.status).toBe(403);
      expect(await getResponse.text()).toBe("");
      const postResponse = await post(form(), {
        env: productionEnv,
        fetchImpl,
        headers: { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", ...headers },
      });
      expect(postResponse.status).toBe(403);
    }
    expect(await approvals()).toEqual([]);
  });

  test("an old token can still view the page", async () => {
    const sign = await createSigner();
    const { token, jwk } = await sign({ iat: Math.floor(Date.now() / 1000) - 600 });
    const { fetchImpl } = stubFetch({ jwk });
    const response = await get(query(), {
      env: productionEnv,
      fetchImpl,
      headers: { "Cf-Access-Jwt-Assertion": token },
    });
    expect(response.status).toBe(200);
  });

  test("production logs the names of the token's claims, never their values", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const sign = await createSigner();
    const { token, jwk } = await sign({ amr: ["hwk"] });
    const { fetchImpl } = stubFetch({ jwk });
    await get(query(), { env: productionEnv, fetchImpl, headers: { "Cf-Access-Jwt-Assertion": token } });
    expect(log).toHaveBeenCalledTimes(1);
    const line = JSON.parse(log.mock.calls[0][0]);
    expect(line.event).toBe("approve.claims");
    expect(line.claims).toEqual(expect.arrayContaining(["aud", "iss", "iat", "exp", "email", "amr"]));
    expect(JSON.stringify(log.mock.calls)).not.toContain("owner@example.test");
    expect(JSON.stringify(log.mock.calls)).not.toContain("hwk");
  });

  test("outside production nothing is logged", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    await get();
    expect(log).not.toHaveBeenCalled();
  });
});

describe("routing", () => {
  test("only GET and POST on /approve exist", async () => {
    expect((await routeApprove(new Request(`${ORIGIN}/approve`, { method: "DELETE" }), baseEnv, {})).status).toBe(405);
    expect((await routeApprove(new Request(`${ORIGIN}/approve/x`), baseEnv, {})).status).toBe(404);
  });
});

describe("the Core Suite shell", () => {
  const ENGAGE = "https://engage.example.test";
  const GUARDIAN = "https://guardian.example.test";
  const shellEnv = { ...baseEnv, ENGAGE_ADMIN_URL: ENGAGE, GUARDIAN_ADMIN_URL: GUARDIAN };

  const expectShell = html => {
    expect(html).toContain('<link rel="stylesheet" href="/ui/core.css">');
    expect(html).toContain('<link rel="icon" type="image/png" sizes="32x32" href="/marks/c-32.png">');
    expect(html).toContain('<link rel="apple-touch-icon" href="/marks/c-180.png">');
    expect(html).toContain('<div class="cs-app">');
    expect(html).toContain('<header class="cs-topbar">');
    expect(html).toContain('<main class="cs-main cs-narrow" id="main">');
    expect(html).not.toContain("approve.css");
    expect(html).not.toContain("<script");
    expect(html).not.toContain("cs-nav");
    expect(html).not.toContain("cs-menu");
    expect(html).not.toContain("<use");
    expect(html).not.toMatch(/<svg[^>]*\shidden/);
    expect(html).not.toContain("display: none");
    expect(html).not.toContain(" style=");
  };

  const pages = async () => {
    const sign = await createSigner();
    const { token, jwk } = await sign({ iat: Math.floor(Date.now() / 1000) - 61 });
    const stale = await post(form(), {
      env: { ...productionEnv, ENGAGE_ADMIN_URL: ENGAGE, GUARDIAN_ADMIN_URL: GUARDIAN },
      fetchImpl: stubFetch({ jwk }).fetchImpl,
      headers: { Origin: ORIGIN, "Sec-Fetch-Site": "same-origin", "Cf-Access-Jwt-Assertion": token },
    });
    return {
      run: [await get(query(), { env: shellEnv }), 200, "Approve a deploy"],
      refused: [await get(query({ run_id: "2" }), { env: shellEnv }), 404, "That run isn't in that repository"],
      approved: [await post(form(), { env: shellEnv }), 200, "can now ask for its credential"],
      signIn: [stale, 401, "Your sign-in is too old to approve"],
      notFound: [
        await routeApprove(new Request(`${ORIGIN}/approve/x`), shellEnv, {}),
        404,
        "There is nothing at this address",
      ],
    };
  };

  test("every page renders in the shell with its message and no script", async () => {
    for (const [name, [response, status, message]] of Object.entries(await pages())) {
      expect(response.status, name).toBe(status);
      expect(response.headers.get("Content-Type"), name).toBe("text/html; charset=utf-8");
      const html = await response.text();
      expectShell(html);
      expect(html, name).toContain(message);
      expect(html, name).toMatch(/<section class="cs-panel"/);
      expect(html, name).toMatch(/<h1 class="cs-title"/);
    }
  });

  test("the pages that refuse or ask again keep their alerts and links", async () => {
    const { refused, signIn, notFound } = await pages();
    const refusedHtml = await refused[0].text();
    expect(refusedHtml).toContain('<p role="alert">');
    expect(refusedHtml).not.toContain("<form");
    const signInHtml = await signIn[0].text();
    expect(signInHtml).toContain('<p role="alert">');
    expect(signInHtml).toContain('href="/approve?');
    expect(signInHtml).not.toContain("<form");
    expect(await notFound[0].text()).not.toContain("<form");
  });

  test("a stale commit page offers to open the page again inside the shell", async () => {
    const response = await post(form({ sha: "f".repeat(40) }), { env: shellEnv });
    expect(response.status).toBe(409);
    const html = await response.text();
    expectShell(html);
    expect(html).toContain("The commit changed since you opened the page");
    expect(html).toContain(">Open the page again</a>");
  });

  test("the top bar links to Engage and Guardian from configuration", async () => {
    const html = await (await get(query(), { env: shellEnv })).text();
    expect(html).toContain(`<a class="cs-suite-link" href="${ENGAGE}">`);
    expect(html).toContain(`<a class="cs-suite-link" href="${GUARDIAN}">`);
    expect(html).toContain('<nav class="cs-suite" aria-label="Core Suite">');
  });

  test("a link that isn't set, or isn't http or https, is left out", async () => {
    for (const unusable of [undefined, "", "javascript:alert(1)", "data:text/html,x", "//evil.example", "not a url"]) {
      const html = await (
        await get(query(), { env: { ...baseEnv, ENGAGE_ADMIN_URL: unusable, GUARDIAN_ADMIN_URL: unusable } })
      ).text();
      expectShell(html);
      expect(html).not.toContain("cs-suite");
      expect(html).not.toContain("javascript:");
      expect(html).not.toContain("evil.example");
    }
    const onlyEngage = await (await get(query(), { env: { ...baseEnv, ENGAGE_ADMIN_URL: ENGAGE } })).text();
    expect(onlyEngage).toContain(`href="${ENGAGE}"`);
    expect(onlyEngage).not.toContain(">Guardian<");
  });

  test("configured links are escaped", async () => {
    const hostile = 'https://engage.example.test/"><script>alert(1)</script>';
    const html = await (await get(query(), { env: { ...baseEnv, ENGAGE_ADMIN_URL: hostile } })).text();
    expect(html).not.toContain("<script");
    expect(html).toContain('href="https://engage.example.test/&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"');
  });

  test("the marks are inline, each with its own gradient", async () => {
    const html = await (await get(query(), { env: shellEnv })).text();
    const gradients = [...html.matchAll(/<linearGradient id="([^"]+)"/g)].map(match => match[1]);
    expect(gradients).toEqual(["fire-c", "fire-e", "fire-g"]);
    for (const id of gradients) expect(html).toContain(`fill="url(#${id})"`);
    expect(html.match(/<svg[^>]*aria-hidden="true"[^>]*focusable="false"/g)).toHaveLength(3);
  });

  test("the approval page has the breadcrumb, the status, the details and the checks", async () => {
    const html = await (await get(query(), { env: shellEnv })).text();
    expect(html).toContain('<nav class="cs-context" aria-label="Breadcrumb">');
    expect(html).toContain(`<li>${REPO}</li>`);
    expect(html).toContain('<li aria-current="page">production</li>');
    expect(html).toContain('<h1 class="cs-title">Approve a deploy</h1>');
    expect(html).toContain("Waiting for you");
    expect(html).toContain(">What deploys</h2>");
    expect(html).toContain('<dl class="cs-kv">');
    expect(html).toContain(">Checks before approval</h2>");
    for (const check of [
      "The policy covers this repository and environment",
      "The run belongs to this repository",
      "The run is the current attempt",
      "The run is waiting for approval",
      "The run's ref is a single tag or branch",
      "The policy allows the run's workflow from that ref",
    ]) {
      expect(html).toContain(check);
    }
    expect(html).toContain("The approval lasts 30 minutes and covers this run attempt only.");
    expect(html).not.toContain("Recent decisions");
  });

  test("Approve deploy submits the form and sits inside it", async () => {
    const html = await (await get(query(), { env: shellEnv })).text();
    const formHtml = html.slice(html.indexOf("<form"), html.indexOf("</form>"));
    expect(formHtml).toContain('<button class="cs-button cs-attention" type="submit">Approve deploy</button>');
    for (const name of ["repo", "environment", "sha", "run_id", "run_attempt"]) {
      expect(formHtml).toContain(`<input type="hidden" name="${name}"`);
    }
    expect(html.match(/<form/g)).toHaveLength(1);
    expect(html.match(/type="submit"/g)).toHaveLength(1);
  });

  test("Reject never submits the form: it opens the release in Engage, when there is one", async () => {
    const withRelease = await (await get(query({ release: "rel_1" }), { env: shellEnv })).text();
    const reject = `<a class="cs-button cs-destructive" href="${RELEASES}/rel_1">Reject in Engage</a>`;
    expect(withRelease).toContain(reject);
    expect(withRelease.indexOf(reject)).toBeLessThan(withRelease.indexOf("<form"));
    const formHtml = withRelease.slice(withRelease.indexOf("<form"), withRelease.indexOf("</form>"));
    expect(formHtml).not.toContain("Reject");
    for (const without of [
      await (await get(query(), { env: shellEnv })).text(),
      await (await get(query({ release: "rel_1" }), { env: { ...shellEnv, ENGAGE_RELEASES_URL: undefined } })).text(),
    ]) {
      expect(without).not.toContain("Reject");
    }
  });

  test("the run link is escaped and the existing-tag notice keeps its words", async () => {
    const run = runFixture({
      event: "workflow_dispatch",
      path: ".github/workflows/promote.yml",
      head_branch: "main",
      display_title: "<b>Promote</b>",
    });
    const html = await (
      await get(query(), { env: shellEnv, fetchImpl: stubFetch({ run, tags: [], branches: ["main"] }).fetchImpl })
    ).text();
    expect(html).toContain("This run deploys an existing tag. &lt;b&gt;Promote&lt;/b&gt;");
    expect(html).not.toContain("<b>");
  });
});
