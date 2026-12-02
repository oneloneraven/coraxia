export const ENVIRONMENTS = ["production", "infra", "release", "preview", "plan", "beta"];
export const APPROVED_ENVIRONMENTS = ["production", "infra", "release"];
/** Environments whose runs need an approval but never get a credential. */
export const APPROVAL_ONLY_ENVIRONMENTS = ["release"];
const PULL_REQUEST_REF = "refs/pull/*/merge";
const MAIN_REF = "refs/heads/main";
export const RELEASE_TAG_REF = "refs/tags/v*";
const REPOSITORY = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const OWNER_OR_NAME = /^[A-Za-z0-9_.-]+$/;
const WORKFLOW_PATH = /^\.github\/workflows\/[A-Za-z0-9_.-]+\.yml$/;
const REF_PATTERN = /^refs\/[A-Za-z0-9_.*/-]+$/;
const WORKFLOW_EVENTS = ["pull_request", "push", "workflow_dispatch"];
const ENTRY_FIELDS = ["workflows", "permissions", "policies"];
export const OWNER = "oneloneraven";
export const MAX_ENCODED_BYTES = 5000;
const MAX_DECODED_BYTES = 64 * 1024;
const SECRET_PREFIX = "BROKER_POLICY_";

/**
 * @typedef {{ path: string, ref: string, events?: string[] }} WorkflowRule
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
  /** @type {Map<string, string>} */
  const secrets = new Map();
  repositories.forEach(([repo, environments], index) => {
    const name = REPOSITORY.test(repo) ? repo : `repository #${index + 1}`;
    if (!REPOSITORY.test(repo)) problems.push(`${name}: not owner/repo`);
    else {
      const secret = secretNameFor(repo);
      if (!secret) problems.push(`${name}: not a repository the broker can store a policy for`);
      else if (secrets.has(secret))
        problems.push(`${name}: stores its policy in ${secret}, as ${secrets.get(secret)} does`);
      else secrets.set(secret, repo);
    }
    problems.push(...validateRepository(name, environments));
  });
  return problems;
}

/**
 * Lists what is wrong with one repository's environments, by path. A problem never quotes a value.
 * @param {string} name the repository, for the problems' paths
 * @param {unknown} environments
 * @returns {string[]}
 */
export function validateRepository(name, environments) {
  if (!isObject(environments)) return [`${name}: must be an object keyed by environment`];
  /** @type {string[]} */
  const problems = [];
  for (const [environment, entry] of Object.entries(environments)) {
    if (!ENVIRONMENTS.includes(environment)) {
      problems.push(`${name}.${environment.replace(/[^A-Za-z0-9_-]/g, "?")}: unknown environment`);
      continue;
    }
    problems.push(...validateEntry(`${name}.${environment}`, environment, entry));
  }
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
  const approvalOnly = APPROVAL_ONLY_ENVIRONMENTS.includes(environment);
  const allowedRefs =
    environment === "beta"
      ? [MAIN_REF, RELEASE_TAG_REF]
      : approvalOnly
        ? [RELEASE_TAG_REF]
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
        if (field !== "path" && field !== "ref" && field !== "events")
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
      if (Object.hasOwn(rule, "events")) {
        const events = rule.events;
        if (!Array.isArray(events) || events.length === 0 || !events.every(event => WORKFLOW_EVENTS.includes(event))) {
          problems.push(`${at}.events: must be a non-empty array of ${WORKFLOW_EVENTS.join(", ")}`);
        }
      }
    });
  }

  if (approvalOnly) {
    if (!Array.isArray(entry.permissions) || entry.permissions.length > 0)
      problems.push(`${path}.permissions: must be empty: ${environment} gets no credential`);
    if (!Array.isArray(entry.policies) || entry.policies.length > 0)
      problems.push(`${path}.policies: must be empty: ${environment} gets no credential`);
    return problems;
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

/**
 * The secret that holds a repository's policy, `BROKER_POLICY_<NAME>`: the repository's name without its owner, upper-cased,
 * with every character that isn't a letter or digit replaced by `_`. The owner is always {@link OWNER}.
 * @param {string} repo owner/name
 * @returns {string | null} null for a repository the broker doesn't store policies for
 */
export function secretNameFor(repo) {
  if (typeof repo !== "string") return null;
  const [owner, name, ...rest] = repo.split("/");
  if (rest.length > 0 || !name || !OWNER_OR_NAME.test(name) || owner?.toLowerCase() !== OWNER) return null;
  return `${SECRET_PREFIX}${name.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`;
}

/** @param {Uint8Array<ArrayBuffer>} bytes @param {CompressionStream | DecompressionStream} stream @param {number} [limit] */
async function pipe(bytes, stream, limit = Number.POSITIVE_INFINITY) {
  const reader = new Blob([bytes]).stream().pipeThrough(stream).getReader();
  /** @type {Uint8Array[]} */
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > limit) {
      await reader.cancel();
      throw new Error("too large");
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.length;
  }
  return out;
}

/**
 * A repository's environments as the secret holds them: minified JSON, gzip-compressed, then base64.
 * @param {Record<string, PolicyEntry>} environments
 * @returns {Promise<string>}
 */
export async function encodePolicy(environments) {
  const gzip = await pipe(new TextEncoder().encode(JSON.stringify(environments)), new CompressionStream("gzip"));
  let binary = "";
  for (const byte of gzip) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/**
 * @param {string} encoded
 * @returns {Promise<Record<string, PolicyEntry>>}
 */
export async function decodePolicy(encoded) {
  const binary = atob(encoded.trim());
  const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
  const text = new TextDecoder("utf-8", { fatal: true }).decode(
    await pipe(bytes, new DecompressionStream("gzip"), MAX_DECODED_BYTES),
  );
  return JSON.parse(text);
}

export class InvalidPolicy extends Error {}

/** @type {Map<string, { raw: string, environments: Record<string, PolicyEntry> | null }>} */
const cache = new Map();

/** For tests: the cache lives as long as the isolate. */
export function clearPolicyCache() {
  cache.clear();
}

/**
 * Reads only this repository's secret. A missing secret, or a repository the broker has no secret name for, isn't covered
 * (null). A secret that won't decode or validate throws {@link InvalidPolicy}, with nothing about its content.
 * @param {object} env
 * @param {string} repo owner/name, compared case-insensitively
 * @returns {Promise<{ repo: string, environments: Record<string, PolicyEntry> } | null>}
 */
export async function loadRepositoryPolicy(env, repo) {
  const secret = secretNameFor(repo);
  if (!secret) return null;
  const raw = /** @type {Record<string, unknown>} */ (env)[secret];
  if (typeof raw !== "string" || raw.trim() === "") return null;
  let cached = cache.get(secret);
  if (cached?.raw !== raw) {
    /** @type {Record<string, PolicyEntry> | null} */
    let environments = null;
    try {
      const decoded = await decodePolicy(raw);
      if (validateRepository(repo, decoded).length === 0) environments = decoded;
    } catch {}
    cached = { raw, environments };
    cache.set(secret, cached);
  }
  if (!cached.environments) throw new InvalidPolicy("the broker's policy for this repository is invalid");
  return { repo, environments: cached.environments };
}

/**
 * @param {{ repo: string, environments: Record<string, PolicyEntry> } | null} loaded
 * @param {string} environment
 * @returns {FoundPolicy | null}
 */
export function entryFor(loaded, environment) {
  if (!loaded || !ENVIRONMENTS.includes(environment) || !Object.hasOwn(loaded.environments, environment)) return null;
  return { ...loaded.environments[environment], repo: loaded.repo };
}

/**
 * @param {object} env
 * @param {string} repo owner/name, compared case-insensitively
 * @param {string} environment
 * @returns {Promise<FoundPolicy | null>}
 * @throws {InvalidPolicy}
 */
export async function policyFor(env, repo, environment) {
  return entryFor(await loadRepositoryPolicy(env, repo), environment);
}

/**
 * @param {FoundPolicy} entry
 * @param {unknown} jobWorkflowRef `<owner>/<repo>/<path>@<ref>`
 * @param {unknown} [eventName] the event that triggered the run, checked only against rules that name events
 */
export function allowsWorkflow(entry, jobWorkflowRef, eventName) {
  if (typeof jobWorkflowRef !== "string") return false;
  const at = jobWorkflowRef.lastIndexOf("@");
  if (at < 1) return false;
  const ref = jobWorkflowRef.slice(at + 1);
  const [owner, name, ...rest] = jobWorkflowRef.slice(0, at).split("/");
  const path = rest.join("/");
  if (!ref || !OWNER_OR_NAME.test(owner ?? "") || !OWNER_OR_NAME.test(name ?? "") || !WORKFLOW_PATH.test(path))
    return false;
  if (`${owner}/${name}`.toLowerCase() !== entry.repo.toLowerCase()) return false;
  return entry.workflows.some(
    rule =>
      rule.path === path &&
      refMatches(rule.ref, ref) &&
      (rule.events === undefined || (typeof eventName === "string" && rule.events.includes(eventName))),
  );
}
