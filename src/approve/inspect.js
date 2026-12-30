import { githubGet, GithubUnavailable, installationToken } from "../github/app.js";
import { allowsWorkflow, APPROVED_ENVIRONMENTS, InvalidPolicy, policyFor } from "../broker/policies.js";

const REPO = /^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/;
const RELEASE = /^[A-Za-z0-9_-]{1,64}$/;
const SHA = /^[0-9a-f]{40}$/;
const ID = /^[1-9][0-9]{0,14}$/;
export const APPROVABLE = APPROVED_ENVIRONMENTS;

/**
 * @typedef {{ repo: string, environment: string, runId: number, runAttempt: number, release: string | null, fromApp: boolean, sha: string | null }} Params
 */

/**
 * @param {URLSearchParams} source
 * @param {{ withSha?: boolean }} [options]
 * @returns {{ params: Params } | { error: string }}
 */
export function parseParams(source, { withSha = false } = {}) {
  const repo = source.get("repo") ?? "";
  const environment = source.get("environment") ?? "";
  const runId = source.get("run_id") ?? "";
  const runAttempt = source.get("run_attempt") ?? "";
  const release = source.get("release");
  const sha = source.get("sha");
  if (!REPO.test(repo)) return { error: "The repository isn't in the form owner/name." };
  if (!APPROVABLE.includes(environment)) return { error: "The environment must be production, infra or release." };
  if (!ID.test(runId)) return { error: "The run id isn't a positive whole number." };
  if (!ID.test(runAttempt)) return { error: "The run attempt isn't a positive whole number." };
  if (release !== null && !RELEASE.test(release)) return { error: "The release id isn't valid." };
  if (withSha && !SHA.test(sha ?? "")) return { error: "The commit isn't a full commit sha." };
  return {
    params: {
      repo,
      environment,
      runId: Number(runId),
      runAttempt: Number(runAttempt),
      release,
      fromApp: source.get("app") === "1",
      sha: withSha ? sha : null,
    },
  };
}

/** @param {string} name */
const refPath = name => name.split("/").map(encodeURIComponent).join("/");

/**
 * Tells a tag from a branch of the same name. A name that is both, or neither, can't be told.
 * @param {any} env @param {string} token @param {string} repo @param {string} name @param {typeof fetch} fetchImpl
 */
async function refFor(env, token, repo, name, fetchImpl) {
  const [tag, branch] = await Promise.all([
    githubGet(env, token, `/repos/${repo}/git/ref/tags/${refPath(name)}`, fetchImpl),
    githubGet(env, token, `/repos/${repo}/git/ref/heads/${refPath(name)}`, fetchImpl),
  ]);
  if (tag && !branch) return `refs/tags/${name}`;
  if (branch && !tag) return `refs/heads/${name}`;
  return null;
}

/**
 * @typedef {{
 *   number: number, attempt: number, sha: string, ref: string, path: string, event: string, title: string,
 *   url: string | null, commitTitle: string, commitAuthor: string, pushedAt: string | null, permissions: string[],
 * }} RunView
 */

/**
 * Reads the run from GitHub and checks it against the policy.
 * @param {any} env
 * @param {Params} params
 * @param {typeof fetch} fetchImpl
 * @returns {Promise<{ ok: true, run: RunView } | { ok: false, status: number, reason: string, message: string }>}
 */
export async function inspectRun(env, params, fetchImpl) {
  /** @param {number} status @param {string} reason @param {string} message */
  const refuse = (status, reason, message) => ({ ok: /** @type {const} */ (false), status, reason, message });
  /** @type {Awaited<ReturnType<typeof policyFor>>} */
  let entry;
  try {
    entry = await policyFor(env, params.repo, params.environment);
  } catch (error) {
    if (!(error instanceof InvalidPolicy)) throw error;
    return refuse(
      503,
      "invalid-policy",
      "The broker's policy for this repository is invalid, so nothing can be approved.",
    );
  }
  if (!entry) return refuse(403, "not-covered", "The policy doesn't cover that repository and environment.");
  try {
    const token = await installationToken(env, params.repo.split("/")[0], fetchImpl);
    const run = await githubGet(env, token, `/repos/${params.repo}/actions/runs/${params.runId}`, fetchImpl);
    if (
      !run ||
      run.id !== params.runId ||
      String(run.repository?.full_name).toLowerCase() !== params.repo.toLowerCase()
    ) {
      return refuse(404, "not-found", "That run isn't in that repository.");
    }
    if (run.run_attempt !== params.runAttempt) return refuse(409, "attempt", "That isn't the run's current attempt.");
    if (run.status !== "waiting") return refuse(409, "not-waiting", "That run isn't waiting for approval.");
    const path = String(run.path ?? "").split("@")[0];
    const ref =
      typeof run.head_branch === "string" && run.head_branch
        ? await refFor(env, token, params.repo, run.head_branch, fetchImpl)
        : null;
    if (!ref) return refuse(409, "ref", "Couldn't tell which ref the run is on.");
    if (!allowsWorkflow(entry, `${params.repo}/${path}@${ref}`, run.event)) {
      return refuse(403, "workflow", "The run's workflow isn't one the policy allows from that ref.");
    }
    const url =
      typeof run.html_url === "string" && run.html_url.startsWith("https://github.com/") ? run.html_url : null;
    return {
      ok: true,
      run: {
        number: run.run_number,
        attempt: run.run_attempt,
        sha: String(run.head_sha),
        ref,
        path,
        event: String(run.event),
        title: String(run.display_title ?? ""),
        url,
        commitTitle: String(run.head_commit?.message ?? "").split("\n")[0],
        commitAuthor: String(run.head_commit?.author?.name ?? ""),
        pushedAt: typeof run.head_commit?.timestamp === "string" ? run.head_commit.timestamp : null,
        permissions: entry.permissions,
      },
    };
  } catch (error) {
    if (error instanceof GithubUnavailable)
      return refuse(502, "github", "Couldn't read GitHub just now: try again in a minute.");
    throw error;
  }
}
