export const ENVIRONMENTS = ["production", "infra", "preview", "plan", "beta"];
export const APPROVED_ENVIRONMENTS = ["production", "infra"];
const PULL_REQUEST_REF = "refs/pull/*/merge";
const MAIN_REF = "refs/heads/main";
export const RELEASE_TAG_REF = "refs/tags/v*";
const REPOSITORY = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const OWNER_OR_NAME = /^[A-Za-z0-9_.-]+$/;
const WORKFLOW_PATH = /^\.github\/workflows\/[A-Za-z0-9_.-]+\.yml$/;
const REF_PATTERN = /^refs\/[A-Za-z0-9_.*/-]+$/;
const ENTRY_FIELDS = ["workflows", "permissions", "policies"];

/**
 * @typedef {{ path: string, ref: string }} WorkflowRule
 * @typedef {{ workflows: WorkflowRule[], permissions: string[], policies: Record<string, any>[] }} PolicyEntry
 * @typedef {Record<string, Record<string, PolicyEntry>>} Policies
 * @typedef {PolicyEntry & { repo: string }} FoundPolicy
 */

/** @param {unknown} value @returns {value is Record<string, unknown>} */
const isObject = value => typeof value === "object" && value !== null && !Array.isArray(value);
/** @param {unknown} value */
const isText = value => typeof value === "string" && value.length > 0;

/**
 * Matches a whole ref against a pattern where `*` stands for one or more characters other than `/`.
 * @param {string} pattern
 * @param {string} ref
 */
export function refMatches(pattern, ref) {
  const escaped = pattern.split("*").map(part => part.replace(/[\\^$.*+?()[\]{}|/-]/g, "\\$&"));
  return new RegExp(`^${escaped.join("[^/]+")}$`).test(ref);
}

/**
 * Lists what is wrong with a policy file, by path. A problem never quotes a value.
 * @param {unknown} value
 * @returns {string[]}
 */
export function validatePolicies(value) {
  /** @type {string[]} */
  const problems = [];
  if (!isObject(value)) return ["policies: must be an object keyed by owner/repo"];
  const repositories = Object.entries(value);
  if (repositories.length === 0) return ["policies: has no repositories"];
  repositories.forEach(([repo, environments], index) => {
    const name = REPOSITORY.test(repo) ? repo : `repository #${index + 1}`;
    if (!REPOSITORY.test(repo)) problems.push(`${name}: not owner/repo`);
    if (!isObject(environments)) {
      problems.push(`${name}: must be an object keyed by environment`);
      return;
    }
    for (const [environment, entry] of Object.entries(environments)) {
      if (!ENVIRONMENTS.includes(environment)) {
        problems.push(`${name}.${environment.replace(/[^A-Za-z0-9_-]/g, "?")}: unknown environment`);
        continue;
      }
      problems.push(...validateEntry(`${name}.${environment}`, environment, entry));
    }
  });
  return problems;
}

/** @param {string} path @param {string} environment @param {unknown} entry */
function validateEntry(path, environment, entry) {
  /** @type {string[]} */
  const problems = [];
  if (!isObject(entry)) return [`${path}: must be an object`];
  for (const field of Object.keys(entry)) {
    if (!ENTRY_FIELDS.includes(field)) problems.push(`${path}.${field.replace(/[^A-Za-z0-9_-]/g, "?")}: unknown field`);
  }
  const allowedRefs =
    environment === "beta"
      ? [MAIN_REF, RELEASE_TAG_REF]
      : environment === "preview" || environment === "plan"
        ? [PULL_REQUEST_REF, MAIN_REF]
        : null;

  if (!Array.isArray(entry.workflows) || entry.workflows.length === 0) {
    problems.push(`${path}.workflows: must be a non-empty array`);
  } else {
    entry.workflows.forEach((rule, index) => {
      const at = `${path}.workflows[${index}]`;
      if (!isObject(rule)) {
        problems.push(`${at}: must be an object with path and ref`);
        return;
      }
      for (const field of Object.keys(rule)) {
        if (field !== "path" && field !== "ref")
          problems.push(`${at}.${field.replace(/[^A-Za-z0-9_-]/g, "?")}: unknown field`);
      }
      if (typeof rule.path !== "string" || !WORKFLOW_PATH.test(rule.path)) {
        problems.push(`${at}.path: must be .github/workflows/<name>.yml`);
      }
      if (typeof rule.ref !== "string" || !REF_PATTERN.test(rule.ref)) {
        problems.push(`${at}.ref: must be a ref or a ref pattern starting refs/`);
      } else if (allowedRefs && !allowedRefs.includes(rule.ref)) {
        problems.push(`${at}.ref: must be ${allowedRefs.join(" or ")} for ${environment}`);
      }
    });
  }

  if (!Array.isArray(entry.permissions)) {
    problems.push(`${path}.permissions: must be an array of strings`);
  } else {
    entry.permissions.forEach((name, index) => {
      if (!isText(name)) problems.push(`${path}.permissions[${index}]: must be a non-empty string`);
    });
  }

  if (!Array.isArray(entry.policies) || entry.policies.length === 0) {
    problems.push(`${path}.policies: must be a non-empty array`);
  } else {
    entry.policies.forEach((policy, index) => {
      const at = `${path}.policies[${index}]`;
      if (!isObject(policy)) {
        problems.push(`${at}: must be an object`);
        return;
      }
      if (!isText(policy.effect)) problems.push(`${at}.effect: must be a non-empty string`);
      if (!isObject(policy.resources)) problems.push(`${at}.resources: must be an object`);
      if (!Array.isArray(policy.permission_groups) || policy.permission_groups.length === 0) {
        problems.push(`${at}.permission_groups: must be a non-empty array`);
      } else {
        policy.permission_groups.forEach((group, groupIndex) => {
          if (!isObject(group) || !isText(group.id))
            problems.push(`${at}.permission_groups[${groupIndex}].id: must be a non-empty string`);
        });
      }
    });
  }
  return problems;
}

/** @type {{ raw: string, policies: Policies | null } | null} */
let cached = null;

/**
 * @param {{ BROKER_POLICIES?: string }} env
 * @returns {Policies | null} null when the secret is missing or invalid
 */
export function loadPolicies(env) {
  const raw = env.BROKER_POLICIES;
  if (typeof raw !== "string" || raw.trim() === "") return null;
  if (cached?.raw === raw) return cached.policies;
  /** @type {Policies | null} */
  let policies = null;
  try {
    const parsed = JSON.parse(raw);
    if (validatePolicies(parsed).length === 0) policies = parsed;
  } catch {}
  cached = { raw, policies };
  return policies;
}

/**
 * @param {Policies} policies
 * @param {string} repo owner/name, compared case-insensitively
 * @param {string} environment
 * @returns {FoundPolicy | null}
 */
export function policyFor(policies, repo, environment) {
  if (typeof repo !== "string" || !ENVIRONMENTS.includes(environment)) return null;
  for (const [key, environments] of Object.entries(policies)) {
    if (key.toLowerCase() !== repo.toLowerCase()) continue;
    const entry = Object.hasOwn(environments, environment) ? environments[environment] : null;
    return entry ? { ...entry, repo: key } : null;
  }
  return null;
}

/**
 * @param {FoundPolicy} entry
 * @param {unknown} jobWorkflowRef `<owner>/<repo>/<path>@<ref>`
 */
export function allowsWorkflow(entry, jobWorkflowRef) {
  if (typeof jobWorkflowRef !== "string") return false;
  const at = jobWorkflowRef.lastIndexOf("@");
  if (at < 1) return false;
  const ref = jobWorkflowRef.slice(at + 1);
  const [owner, name, ...rest] = jobWorkflowRef.slice(0, at).split("/");
  const path = rest.join("/");
  if (!ref || !OWNER_OR_NAME.test(owner ?? "") || !OWNER_OR_NAME.test(name ?? "") || !WORKFLOW_PATH.test(path))
    return false;
  if (`${owner}/${name}`.toLowerCase() !== entry.repo.toLowerCase()) return false;
  return entry.workflows.some(rule => rule.path === path && refMatches(rule.ref, ref));
}
