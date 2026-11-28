import { describe, expect, test } from "vitest";
import { allowsWorkflow, loadPolicies, policyFor, refMatches, validatePolicies } from "../src/broker/policies.js";
import { run } from "../scripts/policies.mjs";
import fixture from "./fixtures/policies.json?raw";

const valid = () => JSON.parse(fixture);
const withEntry = change => {
  const policies = valid();
  change(policies["example-owner/example-app"].production);
  return policies;
};
const problems = value => validatePolicies(value).join("\n");

describe("loading", () => {
  test("a valid file loads", () => {
    const policies = loadPolicies({ BROKER_POLICIES: fixture });
    expect(Object.keys(policies)).toEqual(["example-owner/example-app"]);
    expect(policyFor(policies, "example-owner/example-app", "production").workflows).toHaveLength(1);
  });

  test("a malformed or empty secret is null", () => {
    for (const value of [undefined, "", "   ", "{", "[]", "null", "{}", '"text"', "42"]) {
      expect(loadPolicies({ BROKER_POLICIES: value })).toBeNull();
    }
  });

  test("a file that fails validation is null", () => {
    const broken = withEntry(entry => delete entry.workflows);
    expect(loadPolicies({ BROKER_POLICIES: JSON.stringify(broken) })).toBeNull();
  });

  test("the parsed result is reused for the same secret", () => {
    expect(loadPolicies({ BROKER_POLICIES: fixture })).toBe(loadPolicies({ BROKER_POLICIES: fixture }));
  });
});

describe("lookup", () => {
  const policies = valid();

  test("a repository is found case-insensitively", () => {
    expect(policyFor(policies, "Example-Owner/EXAMPLE-app", "production")).not.toBeNull();
  });

  test("an unknown repository or environment is null", () => {
    expect(policyFor(policies, "example-owner/other", "production")).toBeNull();
    expect(policyFor(policies, "example-owner/example-app", "infra")).toBeNull();
    expect(policyFor(policies, "example-owner/example-app", "__proto__")).toBeNull();
    expect(policyFor(policies, "__proto__", "production")).toBeNull();
  });
});

describe("workflows", () => {
  const entry = policyFor(valid(), "example-owner/example-app", "production");
  const ref = "example-owner/example-app/.github/workflows/deploy.yml@refs/tags/v1.2.3";

  test("a matching workflow is allowed, whatever the repository's case", () => {
    expect(allowsWorkflow(entry, ref)).toBe(true);
    expect(allowsWorkflow(entry, ref.replace("example-owner/example-app", "Example-Owner/Example-App"))).toBe(true);
  });

  test("a workflow from another repository is refused", () => {
    expect(allowsWorkflow(entry, ref.replace("example-app/", "other-app/"))).toBe(false);
    expect(allowsWorkflow(entry, ref.replace("example-owner/", "other-owner/"))).toBe(false);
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
      "example-owner/example-app@refs/tags/v1",
      `${ref}@`,
      undefined,
      42,
    ]) {
      expect(allowsWorkflow(entry, bad)).toBe(false);
    }
  });

  test("the ref is split on the last @", () => {
    expect(allowsWorkflow(entry, "example-owner/example-app/.github/workflows/deploy.yml@x@refs/tags/v1")).toBe(false);
  });

  test("a tag pattern matches tags only", () => {
    expect(allowsWorkflow(entry, ref)).toBe(true);
    expect(allowsWorkflow(entry, ref.replace("refs/tags/v1.2.3", "refs/tags/v1/x"))).toBe(false);
    expect(allowsWorkflow(entry, ref.replace("refs/tags/v1.2.3", "refs/heads/v1"))).toBe(false);
    expect(allowsWorkflow(entry, ref.replace("refs/tags/v1.2.3", "refs/heads/main"))).toBe(false);
    expect(allowsWorkflow(entry, ref.replace("refs/tags/v1.2.3", "refs/tags/v"))).toBe(false);
    expect(allowsWorkflow(entry, ref.replace("refs/tags/v1.2.3", "xrefs/tags/v1"))).toBe(false);
  });

  test("a preview entry matches only pull-request merge refs", () => {
    const preview = policyFor(valid(), "example-owner/example-app", "preview");
    const base = "example-owner/example-app/.github/workflows/preview.yml@";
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
    policies["not a repo"] = policies["example-owner/example-app"];
    policies["example-owner/example-app"].staging = policies["example-owner/example-app"].production;
    const text = problems(policies);
    expect(text).toContain("repository #2: not owner/repo");
    expect(text).toContain("example-owner/example-app.staging: unknown environment");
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
    const preview = policies["example-owner/example-app"].preview;
    preview.workflows[0].ref = "refs/heads/main";
    expect(validatePolicies(policies)).toEqual([]);
    for (const ref of ["refs/heads/feature", "refs/heads/*", "refs/tags/v*", "refs/pull/*/head"]) {
      preview.workflows[0].ref = ref;
      expect(problems(policies)).toContain("example-app.preview.workflows[0].ref: ");
    }
  });

  test("a beta entry may name main or release tags", () => {
    const policies = valid();
    const app = policies["example-owner/example-app"];
    app.beta = structuredClone(app.production);
    for (const ref of ["refs/heads/main", "refs/tags/v*"]) {
      app.beta.workflows = [{ path: ".github/workflows/deploy-beta.yml", ref }];
      expect(validatePolicies(policies), ref).toEqual([]);
    }
  });

  test("a beta entry naming a branch other than main fails validation", () => {
    const policies = valid();
    const app = policies["example-owner/example-app"];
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
    policies["example-owner/example-app"].preview.workflows[0].ref = "refs/tags/v*";
    expect(problems(policies)).toContain("example-app.preview.workflows[0].ref: ");
  });

  test("a beta policy is found by repository and environment", () => {
    const policies = valid();
    policies["example-owner/example-app"].beta = structuredClone(policies["example-owner/example-app"].production);
    policies["example-owner/example-app"].beta.workflows = [
      { path: ".github/workflows/deploy-beta.yml", ref: "refs/heads/main" },
    ];
    expect(policyFor(policies, "example-owner/example-app", "beta")).not.toBeNull();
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
  const scriptRun = text => run(text, "policies.json");

  test("a valid file prints valid and the command to store it", () => {
    const { lines, exitCode } = scriptRun(fixture);
    expect(exitCode).toBe(0);
    expect(lines).toEqual(["valid", "pnpm exec wrangler secret put BROKER_POLICIES --env production < policies.json"]);
  });

  test("an invalid file prints its problems by path, never its contents, and fails", () => {
    const broken = withEntry(entry => (entry.workflows[0].ref = "bad ref"));
    const { lines, exitCode } = scriptRun(JSON.stringify(broken));
    expect(exitCode).toBe(1);
    expect(lines.join("\n")).toContain("example-owner/example-app.production.workflows[0].ref: ");
    expect(lines.join("\n")).not.toContain("wrangler");
    expect(lines.join("\n")).not.toContain("00000000");
  });

  test("text that isn't JSON fails without echoing it", () => {
    const { lines, exitCode } = scriptRun("{ secret");
    expect(exitCode).toBe(1);
    expect(lines.join("\n")).not.toContain("secret");
  });
});
