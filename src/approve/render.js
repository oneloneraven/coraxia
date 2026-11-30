/** @param {unknown} value */
export const esc = value =>
  String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");

/** @param {string | null} iso @param {number} [nowMs] */
export function ago(iso, nowMs = Date.now()) {
  const then = iso ? Date.parse(iso) : Number.NaN;
  if (Number.isNaN(then)) return "at an unknown time";
  const seconds = Math.max(0, Math.round((nowMs - then) / 1000));
  if (seconds < 60) return "just now";
  /** @param {number} count @param {string} unit */
  const plural = (count, unit) => `${count} ${unit}${count === 1 ? "" : "s"} ago`;
  if (seconds < 3600) return plural(Math.floor(seconds / 60), "minute");
  if (seconds < 86_400) return plural(Math.floor(seconds / 3600), "hour");
  return plural(Math.floor(seconds / 86_400), "day");
}

/** @param {string} title @param {string} body */
export const page = (title, body) => `<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>${esc(title)}</title>
<link rel="stylesheet" href="/ui/approve.css">
</head>
<body>
<main class="page">
<header class="masthead"><h1>Coraxia</h1></header>
${body}
</main>
</body>
</html>
`;

/** @param {string} message @param {string} [backHref] */
export const refusedPage = (message, backHref) =>
  page(
    "Coraxia: can't approve",
    `<section aria-labelledby="refused-heading" class="refused">
<h2 id="refused-heading">Can't approve this</h2>
<p role="alert">${esc(message)}</p>${backHref ? `\n<p><a href="${esc(backHref)}">Open the page again</a></p>` : ""}
</section>`,
  );

/**
 * The run's page, which is also where Access returns after an expired sign-in interrupts the approval.
 * @param {import("./inspect.js").Params} params
 */
export const reopenLink = params => {
  const query = new URLSearchParams({
    repo: params.repo,
    environment: params.environment,
    run_id: String(params.runId),
    run_attempt: String(params.runAttempt),
  });
  if (params.release) query.set("release", params.release);
  return `/approve?${query}`;
};

/**
 * @param {import("./inspect.js").Params} params
 * @param {import("./inspect.js").RunView} run
 */
export function runPage(params, run) {
  const hidden = [
    ["repo", params.repo],
    ["environment", params.environment],
    ["sha", run.sha],
    ["run_id", params.runId],
    ["run_attempt", params.runAttempt],
    ...(params.release ? [["release", params.release]] : []),
  ]
    .map(([name, value]) => `<input type="hidden" name="${name}" value="${esc(value)}">`)
    .join("\n");
  const workflowName = run.path.split("/").pop();
  const existingTag =
    run.event === "workflow_dispatch" && workflowName !== "deploy.yml"
      ? `<p class="notice">This run deploys an existing tag.${run.title ? ` ${esc(run.title)}` : ""}</p>\n`
      : "";
  const runLabel = `Run ${esc(run.number)}${run.attempt > 1 ? `, attempt ${esc(run.attempt)}` : ""}`;
  return page(
    "Coraxia: approve a deploy",
    `<section aria-labelledby="approve-heading">
<h2 id="approve-heading">Approve a deploy</h2>
${existingTag}<dl>
<div><dt>Repository</dt><dd>${esc(params.repo)}</dd></div>
<div><dt>Environment</dt><dd>${esc(params.environment)}</dd></div>
<div><dt>Ref</dt><dd>${esc(run.ref)}</dd></div>
<div><dt>Commit</dt><dd><code>${esc(run.sha.slice(0, 7))}</code> ${esc(run.commitTitle)}</dd></div>
<div><dt>Author</dt><dd>${esc(run.commitAuthor)}, pushed ${esc(ago(run.pushedAt))}</dd></div>
<div><dt>Workflow</dt><dd>${esc(run.path)} on ${esc(run.ref)}</dd></div>
<div><dt>Run</dt><dd>${run.url ? `<a href="${esc(run.url)}">${runLabel}</a>` : runLabel}</dd></div>
<div><dt>The credential can</dt><dd><ul>${run.permissions.map(name => `<li>${esc(name)}</li>`).join("")}</ul></dd></div>
</dl>
<form method="post" action="${esc(reopenLink(params))}">
${hidden}
<div class="actions"><button class="primary" type="submit">Approve</button></div>
</form>
<p class="muted">The approval lasts 30 minutes and covers this run attempt only.</p>
</section>`,
  );
}

/** @param {string} repo */
export const approvedPage = repo =>
  page(
    "Coraxia: approved",
    `<section aria-labelledby="approved-heading">
<h2 id="approved-heading">Approved</h2>
<p role="status">${esc(repo)} can now ask for its credential. The approval lasts 30 minutes.</p>
</section>`,
  );

/** @param {string} href */
export const signInAgainPage = href =>
  page(
    "Coraxia: sign in again",
    `<section aria-labelledby="stale-heading" class="refused">
<h2 id="stale-heading">Sign in again</h2>
<p role="alert">Your sign-in is too old to approve. Open the page again to check your key or fingerprint, then approve.</p>
<p><a href="${esc(href)}">Open the page again</a></p>
</section>`,
  );
