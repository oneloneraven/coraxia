import { beforeEach, describe, expect, test, vi } from "vitest";
import {
  allowsWorkflow,
  clearPolicyCache,
  decodePolicy,
  encodePolicy,
  InvalidPolicy,
  policyFor,
  refMatches,
  secretNameFor,
  validatePolicies,
} from "../src/broker/policies.js";
import { run } from "../scripts/policies.mjs";
import fixture from "./fixtures/policies.json?raw";

const valid = () => JSON.parse(fixture);
const withEntry = change => {
  const policies = valid();
  change(policies["oneloneraven/example-app"].production);
  return policies;
};
const problems = value => validatePolicies(value).join("\n");
const APP = "oneloneraven/example-app";
const SECRET = "BROKER_POLICY_EXAMPLE_APP";
const envFor = async (policies = valid()) => ({ [SECRET]: await encodePolicy(policies[APP]) });

beforeEach(() => clearPolicyCache());

describe("encoding", () => {
  test("a repository's entries round-trip through the secret's encoding", async () => {
    const entries = valid()[APP];
    expect(await decodePolicy(await encodePolicy(entries))).toEqual(entries);
  });

  test("the encoding is base64 of gzip, far smaller than the JSON", async () => {
    const encoded = await encodePolicy(valid()[APP]);
    expect(encoded).toMatch(/^[A-Za-z0-9+/]+=*$/);
    expect(atob(encoded).startsWith("\x1f\x8b")).toBe(true);
  });

  test("text that isn't base64 gzip JSON won't decode", async () => {
    for (const bad of ["not base64!", btoa("plain text"), btoa(JSON.stringify({ a: 1 }))]) {
      await expect(decodePolicy(bad)).rejects.toThrow();
    }
  });
});

describe("secret names", () => {
  test("the name is the repository without its owner, upper-cased, with other characters as underscores", () => {
    expect(secretNameFor("oneloneraven/climbing-logbook")).toBe("BROKER_POLICY_CLIMBING_LOGBOOK");
    expect(secretNameFor("oneloneraven/deaftly-website")).toBe("BROKER_POLICY_DEAFTLY_WEBSITE");
    expect(secretNameFor("OneLoneRaven/a.b")).toBe("BROKER_POLICY_A_B");
  });

  test("only the fixed owner has a secret", () => {
    for (const repo of ["other/app", "oneloneraven", "oneloneraven/a/b", "oneloneraven/", undefined, 42]) {
      expect(secretNameFor(repo)).toBeNull();
    }
  });

  test("two repositories that map to one name are a validation error", () => {
    const policies = valid();
    policies["oneloneraven/example_app"] = structuredClone(policies[APP]);
    expect(problems(policies)).toContain("stores its policy in BROKER_POLICY_EXAMPLE_APP");
    const caseOnly = valid();
    caseOnly["oneloneraven/Example-App"] = structuredClone(caseOnly[APP]);
    expect(problems(caseOnly)).toContain("BROKER_POLICY_EXAMPLE_APP");
  });

  test("a repository the broker can't store a policy for is a validation error", () => {
    const policies = valid();
    policies["other-owner/app"] = structuredClone(policies[APP]);
    expect(problems(policies)).toContain("other-owner/app: not a repository the broker can store a policy for");
  });
});

describe("loading", () => {
  test("a repository's secret is found", async () => {
    const entry = await policyFor(await envFor(), APP, "production");
    expect(entry.workflows).toHaveLength(1);
    expect(entry.repo).toBe(APP);
  });

  test("a missing or empty secret means the repository isn't covered", async () => {
    for (const value of [undefined, "", "   "]) {
      expect(await policyFor({ [SECRET]: value }, APP, "production")).toBeNull();
    }
    expect(await policyFor({}, APP, "production")).toBeNull();
  });

  test("a secret that won't decode is invalid, and logs no content", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    const content = "SECRET-CONTENT-DO-NOT-LOG";
    for (const value of [content, btoa(content), "{"]) {
      clearPolicyCache();
      await expect(policyFor({ [SECRET]: value }, APP, "production")).rejects.toBeInstanceOf(InvalidPolicy);
    }
    expect(JSON.stringify(log.mock.calls)).not.toContain(content);
    log.mockRestore();
  });

  test("a secret that decodes but fails validation is invalid", async () => {
    const broken = withEntry(entry => delete entry.workflows);
    await expect(policyFor(await envFor(broken), APP, "production")).rejects.toBeInstanceOf(InvalidPolicy);
  });

  test("the decoded result is reused for the same secret, and replaced when the secret changes", async () => {
    const env = await envFor();
    const first = await policyFor(env, APP, "production");
    expect((await policyFor({ ...env }, APP, "production")).workflows).toEqual(first.workflows);
    const changed = valid();
    changed[APP].production.workflows[0].path = ".github/workflows/other.yml";
    expect((await policyFor(await envFor(changed), APP, "production")).workflows[0].path).toBe(
      ".github/workflows/other.yml",
    );
  });

  test("a repository's policy never reads another's secret", async () => {
    const reads = [];
    const env = new Proxy(
      { [SECRET]: await encodePolicy(valid()[APP]), BROKER_POLICY_OTHER: "poison" },
      {
        get: (target, key) => {
          reads.push(key);
          return target[key];
        },
      },
    );
    await policyFor(env, APP, "production");
    await policyFor(env, "oneloneraven/other", "production").catch(() => {});
    await policyFor(env, "someone-else/example-app", "production");
    expect(reads).toEqual([SECRET, "BROKER_POLICY_OTHER"]);
  });
});

describe("lookup", () => {
  test("a repository is found case-insensitively", async () => {
    expect(await policyFor(await envFor(), "OneLoneRaven/EXAMPLE-app", "production")).not.toBeNull();
  });

  test("an unknown repository or environment is null", async () => {
    const env = await envFor();
    expect(await policyFor(env, "oneloneraven/other", "production")).toBeNull();
    expect(await policyFor(env, APP, "infra")).toBeNull();
    expect(await policyFor(env, APP, "__proto__")).toBeNull();
    expect(await policyFor(env, "__proto__", "production")).toBeNull();
    expect(await policyFor(env, "other-owner/example-app", "production")).toBeNull();
  });
});

const productionEntry = await policyFor(await envFor(), APP, "production");

describe("workflows", () => {
  const entry = productionEntry;
  const ref = "oneloneraven/example-app/.github/workflows/deploy.yml@refs/tags/v1.2.3";

  test("a matching workflow is allowed, whatever the repository's case", () => {
    expect(allowsWorkflow(entry, ref)).toBe(true);
    expect(allowsWorkflow(entry, ref.replace("oneloneraven/example-app", "OneLoneRaven/Example-App"))).toBe(true);
  });

  test("a workflow from another repository is refused", () => {
    expect(allowsWorkflow(entry, ref.replace("example-app/", "other-app/"))).toBe(false);
    expect(allowsWorkflow(entry, ref.replace("oneloneraven/", "other-owner/"))).toBe(false);
  });

  test("another workflow file, or a lookalike path, is refused", () => {
    expect(allowsWorkflow(entry, ref.replace("deploy.yml", "other.yml"))).toBe(false);
    expect(allowsWorkflow(entry, ref.replace("deploy.yml", "Deploy.yml"))).toBe(false);
    expect(allowsWorkflow(entry, ref.replace(".github/workflows/deploy.yml", "x/.github/workflows/deploy.yml"))).toBe(
      false,
    );
  });

  test("anything that isn't owner/repo/path@ref is refused", () => {
    for (const bad of [
      "",
      "no-at-sign",
      "@refs/tags/v1",
      "oneloneraven/example-app@refs/tags/v1",
      `${ref}@`,
      undefined,
      42,
    ]) {
      expect(allowsWorkflow(entry, bad)).toBe(false);
    }
  });

  test("the ref is split on the last @", () => {
    expect(allowsWorkflow(entry, "oneloneraven/example-app/.github/workflows/deploy.yml@x@refs/tags/v1")).toBe(false);
  });

  test("a tag pattern matches tags only", () => {
    expect(allowsWorkflow(entry, ref)).toBe(true);
    expect(allowsWorkflow(entry, ref.replace("refs/tags/v1.2.3", "refs/tags/v1/x"))).toBe(false);
    expect(allowsWorkflow(entry, ref.replace("refs/tags/v1.2.3", "refs/heads/v1"))).toBe(false);
    expect(allowsWorkflow(entry, ref.replace("refs/tags/v1.2.3", "refs/heads/main"))).toBe(false);
    expect(allowsWorkflow(entry, ref.replace("refs/tags/v1.2.3", "refs/tags/v"))).toBe(false);
    expect(allowsWorkflow(entry, ref.replace("refs/tags/v1.2.3", "xrefs/tags/v1"))).toBe(false);
  });

  test("a preview entry matches only pull-request merge refs", async () => {
    const preview = await policyFor(await envFor(), APP, "preview");
    const base = "oneloneraven/example-app/.github/workflows/preview.yml@";
    expect(allowsWorkflow(preview, `${base}refs/pull/12/merge`)).toBe(true);
    expect(allowsWorkflow(preview, `${base}refs/pull/12/head`)).toBe(false);
    expect(allowsWorkflow(preview, `${base}refs/pull//merge`)).toBe(false);
    expect(allowsWorkflow(preview, `${base}refs/pull/1/2/merge`)).toBe(false);
    expect(allowsWorkflow(preview, `${base}refs/heads/main`)).toBe(false);
  });
});

describe("ref patterns", () => {
  test("a star matches one or more characters that aren't a slash, anywhere", () => {
    expect(refMatches("refs/tags/v*", "refs/tags/v1.2.3")).toBe(true);
    expect(refMatches("refs/tags/v*", "refs/tags/v")).toBe(false);
    expect(refMatches("refs/pull/*/merge", "refs/pull/12/merge")).toBe(true);
    expect(refMatches("refs/pull/*/merge", "refs/pull/12/head")).toBe(false);
  });

  test("every other character is literal", () => {
    expect(refMatches("refs/heads/a.b", "refs/heads/aXb")).toBe(false);
    expect(refMatches("refs/heads/a.b", "refs/heads/a.b")).toBe(true);
    expect(refMatches("refs/heads/(x)", "refs/heads/(x)")).toBe(true);
    expect(refMatches("refs/heads/[ab]", "refs/heads/a")).toBe(false);
    expect(refMatches("refs/heads/main", "refs/heads/main")).toBe(true);
    expect(refMatches("refs/heads/main", "refs/heads/main2")).toBe(false);
  });
});

describe("validation", () => {
  test("the fixture is valid", () => {
    expect(validatePolicies(valid())).toEqual([]);
  });

  test("keys must be owner/repo and environments a known one", () => {
    const policies = valid();
    policies["not a repo"] = policies["oneloneraven/example-app"];
    policies["oneloneraven/example-app"].staging = policies["oneloneraven/example-app"].production;
    const text = problems(policies);
    expect(text).toContain("repository #2: not owner/repo");
    expect(text).toContain("oneloneraven/example-app.staging: unknown environment");
  });

  test("workflows need a path under .github/workflows and a ref", () => {
    const text = problems(
      withEntry(entry => {
        entry.workflows = [{ path: "deploy.yml", ref: "refs/tags/v*" }, { path: ".github/workflows/a.yml" }, "x"];
      }),
    );
    expect(text).toContain("production.workflows[0].path");
    expect(text).toContain("production.workflows[1].ref");
    expect(text).toContain("production.workflows[2]");
  });

  test("a missing or empty workflows or policies array is a problem", () => {
    expect(problems(withEntry(entry => (entry.workflows = [])))).toContain("production.workflows: ");
    expect(problems(withEntry(entry => delete entry.policies))).toContain("production.policies: ");
  });

  test("policy objects need an effect, resources and permission groups with ids", () => {
    const text = problems(
      withEntry(entry => {
        entry.policies = [
          { effect: "allow", resources: [], permission_groups: [] },
          { resources: {}, permission_groups: [{}] },
        ];
      }),
    );
    expect(text).toContain("production.policies[0].resources");
    expect(text).toContain("production.policies[0].permission_groups");
    expect(text).toContain("production.policies[1].effect");
    expect(text).toContain("production.policies[1].permission_groups[0].id");
  });

  test("permissions are an array of strings", () => {
    expect(problems(withEntry(entry => (entry.permissions = "Workers")))).toContain("production.permissions");
    expect(problems(withEntry(entry => (entry.permissions = [1])))).toContain("production.permissions[0]");
  });

  test("a preview or plan entry takes pull-request merge refs or main, and nothing else", () => {
    const policies = valid();
    const preview = policies["oneloneraven/example-app"].preview;
    preview.workflows[0].ref = "refs/heads/main";
    expect(validatePolicies(policies)).toEqual([]);
    for (const ref of ["refs/heads/feature", "refs/heads/*", "refs/tags/v*", "refs/pull/*/head"]) {
      preview.workflows[0].ref = ref;
      expect(problems(policies)).toContain("example-app.preview.workflows[0].ref: ");
    }
  });

  test("a release entry is approval-only: release-tag workflows, no permissions and no Cloudflare policies", () => {
    const policies = valid();
    const app = policies["oneloneraven/example-app"];
    app.release = {
      workflows: [{ path: ".github/workflows/release-artefacts.yml", ref: "refs/tags/v*" }],
      permissions: [],
      policies: [],
    };
    expect(validatePolicies(policies)).toEqual([]);
    app.release.workflows[0].ref = "refs/heads/main";
    expect(problems(policies)).toContain("example-app.release.workflows[0].ref: must be refs/tags/v* for release");
    app.release.workflows[0].ref = "refs/tags/v*";
    app.release.permissions = ["Workers Scripts Write"];
    app.release.policies = structuredClone(app.production.policies);
    const text = problems(policies);
    expect(text).toContain("example-app.release.permissions: must be empty: release gets no credential");
    expect(text).toContain("example-app.release.policies: must be empty: release gets no credential");
  });

  test("only a release entry may have no Cloudflare policies", () => {
    expect(problems(withEntry(entry => (entry.policies = [])))).toContain(
      "production.policies: must be a non-empty array",
    );
  });

  test("a beta entry may name main or release tags", () => {
    const policies = valid();
    const app = policies["oneloneraven/example-app"];
    app.beta = structuredClone(app.production);
    for (const ref of ["refs/heads/main", "refs/tags/v*"]) {
      app.beta.workflows = [{ path: ".github/workflows/deploy-beta.yml", ref }];
      expect(validatePolicies(policies), ref).toEqual([]);
    }
  });

  test("a beta entry naming a branch other than main fails validation", () => {
    const policies = valid();
    const app = policies["oneloneraven/example-app"];
    app.beta = structuredClone(app.production);
    for (const ref of [
      "refs/pull/*/merge",
      "refs/heads/feature",
      "refs/heads/*",
      "refs/tags/*",
      "refs/tags/v1.2.3",
      "refs/tags/release-*",
    ]) {
      app.beta.workflows = [{ path: ".github/workflows/deploy-beta.yml", ref }];
      expect(problems(policies), ref).toContain("example-app.beta.workflows[0].ref: ");
    }
  });

  test("preview and plan entries still take no tag", () => {
    const policies = valid();
    policies["oneloneraven/example-app"].preview.workflows[0].ref = "refs/tags/v*";
    expect(problems(policies)).toContain("example-app.preview.workflows[0].ref: ");
  });

  test("a beta policy is found by repository and environment", async () => {
    const policies = valid();
    policies["oneloneraven/example-app"].beta = structuredClone(policies["oneloneraven/example-app"].production);
    policies["oneloneraven/example-app"].beta.workflows = [
      { path: ".github/workflows/deploy-beta.yml", ref: "refs/heads/main" },
    ];
    expect(await policyFor(await envFor(policies), APP, "beta")).not.toBeNull();
  });

  test("events with an unknown value fails validation", () => {
    const events = value => withEntry(entry => (entry.workflows[0].events = value));
    expect(problems(events(["pull_request"]))).toBe("");
    expect(problems(events(["push", "workflow_dispatch", "pull_request"]))).toBe("");
    for (const bad of [["release"], [], "push", [1], ["push", "SECRET-EVENT"], null]) {
      expect(problems(events(bad))).toContain("workflows[0].events: must be a non-empty array of");
      expect(problems(events(bad))).not.toContain("SECRET-EVENT");
    }
  });

  test("a workflow rule that names events allows only those events", async () => {
    const withEvents = valid();
    withEvents[APP].production.workflows[0].events = ["push"];
    const entry = await policyFor(await envFor(withEvents), APP, "production");
    const ref = "oneloneraven/example-app/.github/workflows/deploy.yml@refs/tags/v1.2.3";
    expect(allowsWorkflow(entry, ref, "push")).toBe(true);
    expect(allowsWorkflow(entry, ref, "pull_request")).toBe(false);
    expect(allowsWorkflow(entry, ref, undefined)).toBe(false);
    expect(allowsWorkflow(productionEntry, ref, "anything")).toBe(true);
  });

  test("unknown fields in an entry are refused", () => {
    expect(problems(withEntry(entry => (entry.extra = true)))).toContain("production.extra: unknown field");
  });

  test("problems never repeat values", () => {
    const text = problems(
      withEntry(
        entry => (entry.policies = [{ effect: "SECRET-EFFECT", resources: "SECRET", permission_groups: [{ id: 5 }] }]),
      ),
    );
    expect(text).not.toContain("SECRET");
  });
});

describe("the check script", () => {
  const scriptRun = (text, options) => run(text, "policies.json", options);

  test("a valid file prints valid and one command per repository", async () => {
    const { lines, exitCode } = await scriptRun(fixture);
    expect(exitCode).toBe(0);
    expect(lines).toEqual([
      "valid",
      "node scripts/policies.mjs policies.json --encode oneloneraven/example-app | pnpm exec wrangler secret put BROKER_POLICY_EXAMPLE_APP --env production",
    ]);
  });

  test("--encode prints only that repository's encoded value", async () => {
    const { lines, exitCode } = await scriptRun(fixture, { encode: "OneLoneRaven/Example-App" });
    expect(exitCode).toBe(0);
    expect(lines).toHaveLength(1);
    expect(await decodePolicy(lines[0])).toEqual(valid()[APP]);
  });

  test("--encode for a repository that isn't in the file fails", async () => {
    const { lines, exitCode } = await scriptRun(fixture, { encode: "oneloneraven/other" });
    expect(exitCode).toBe(1);
    expect(lines).toEqual(["oneloneraven/other: not in the file"]);
  });

  test("an encoded value over 5,000 bytes fails, naming the repository", async () => {
    const big = valid();
    big[APP].production.policies = Array.from({ length: 400 }, (_, index) => ({
      effect: "allow",
      resources: {
        [`com.cloudflare.api.account.${index.toString(16).padStart(32, "0")}${Math.random().toString(36).slice(2)}`]:
          "*",
      },
      permission_groups: [{ id: Math.random().toString(36).repeat(3) }],
    }));
    const { lines, exitCode } = await scriptRun(JSON.stringify(big));
    expect(exitCode).toBe(1);
    expect(lines[0]).toMatch(/^oneloneraven\/example-app: the encoded policy is \d+ bytes, over 5000$/);
    expect((await scriptRun(JSON.stringify(big), { encode: APP })).exitCode).toBe(1);
  });

  test("an invalid file prints its problems by path, never its contents, and fails", async () => {
    const broken = withEntry(entry => (entry.workflows[0].ref = "bad ref"));
    const { lines, exitCode } = await scriptRun(JSON.stringify(broken));
    expect(exitCode).toBe(1);
    expect(lines.join("\n")).toContain("oneloneraven/example-app.production.workflows[0].ref: ");
    expect(lines.join("\n")).not.toContain("wrangler");
    expect(lines.join("\n")).not.toContain("00000000");
  });

  test("text that isn't JSON fails without echoing it", async () => {
    const { lines, exitCode } = await scriptRun("{ secret");
    expect(exitCode).toBe(1);
    expect(lines.join("\n")).not.toContain("secret");
  });
});
