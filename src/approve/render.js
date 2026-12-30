import { MARK } from "./marks.js";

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

const TOPBAR = `<header class="cs-topbar">
<span class="cs-brand"><span class="cs-mark">${MARK}</span>Coraxia</span>
</header>`;

/** @param {string} title @param {string} body */
export const page = (title, body) => `<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>${esc(title)}</title>
<link rel="icon" type="image/png" sizes="32x32" href="/marks/c-32.png">
<link rel="icon" type="image/png" sizes="16x16" href="/marks/c-16.png">
<link rel="icon" type="image/svg+xml" href="/marks/c.svg">
<link rel="apple-touch-icon" href="/marks/c-180.png">
<link rel="stylesheet" href="/ui/core.css">
</head>
<body>
<div class="cs-app">
${TOPBAR}
<div class="cs-body">
<main class="cs-main cs-narrow" id="main">
${body}
</main>
</div>
</div>
</body>
</html>
`;

/** @param {string} title */
const pageHeader = title => `<div class="cs-page-header">
<h1 class="cs-title">${esc(title)}</h1>
</div>`;

/** @param {string} id @param {string} heading @param {string} content */
const messagePanel = (id, heading, content) => `<section class="cs-panel" aria-labelledby="${id}">
<div class="cs-panel-header"><h2 class="cs-heading" id="${id}">${esc(heading)}</h2></div>
<div class="cs-message">
${content}
</div>
</section>`;

/** @param {string} message @param {string} [backHref] */
export const refusedPage = (message, backHref) =>
  page(
    "Coraxia: can't approve",
    `${pageHeader("Can't approve this")}
${messagePanel(
  "refused-heading",
  "Why",
  `<p role="alert">${esc(message)}</p>${backHref ? `\n<p><a href="${esc(backHref)}">Open the page again</a></p>` : ""}`,
)}`,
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
  if (params.fromApp) query.set("app", "1");
  return `/approve?${query}`;
};

const CHECKS = [
  "The policy covers this repository and environment",
  "The run belongs to this repository",
  "The run is the current attempt",
  "The run is waiting for approval",
  "The run's ref is a single tag or branch",
  "The policy allows the run's workflow from that ref",
];

/**
 * @param {import("./inspect.js").Params} params
 * @param {import("./inspect.js").RunView} run
 * @param {string | null} releaseHref
 */
export function runPage(params, run, releaseHref) {
  const hidden = [
    ["repo", params.repo],
    ["environment", params.environment],
    ["sha", run.sha],
    ["run_id", params.runId],
    ["run_attempt", params.runAttempt],
    ...(params.release ? [["release", params.release]] : []),
    ...(params.fromApp ? [["app", "1"]] : []),
  ]
    .map(([name, value]) => `<input type="hidden" name="${name}" value="${esc(value)}">`)
    .join("\n");
  const workflowName = run.path.split("/").pop();
  const existingTag =
    run.event === "workflow_dispatch" && workflowName !== "deploy.yml"
      ? `<p class="notice">This run deploys an existing tag.${run.title ? ` ${esc(run.title)}` : ""}</p>\n`
      : "";
  const runLabel = `Run ${esc(run.number)}${run.attempt > 1 ? `, attempt ${esc(run.attempt)}` : ""}`;
  const reject = releaseHref
    ? `<a class="cs-button cs-destructive" href="${esc(releaseHref)}">Reject in Engage</a>\n`
    : "";
  return page(
    "Coraxia: approve a deploy",
    `<nav class="cs-context" aria-label="Breadcrumb">
<ol class="breadcrumb">
<li>Approvals</li>
<li>${esc(params.repo)}</li>
<li aria-current="page">${esc(params.environment)}</li>
</ol>
</nav>
<div class="cs-page-header">
<h1 class="cs-title">Approve a deploy</h1>
<span class="cs-pill"><span class="cs-dot cs-dot-attention"></span>Waiting for you</span>
<div class="cs-page-actions">
${reject}<form method="post" action="${esc(reopenLink(params))}">
${hidden}
<button class="cs-button cs-attention" type="submit">Approve deploy</button>
</form>
</div>
</div>
<p class="cs-context">The approval lasts 30 minutes and covers this run attempt only.</p>
${existingTag}<div class="cs-split">
<section class="cs-panel" aria-labelledby="deploys-heading">
<div class="cs-panel-header"><h2 class="cs-heading" id="deploys-heading">What deploys</h2></div>
<dl class="cs-kv">
<dt>Repository</dt><dd>${esc(params.repo)}</dd>
<dt>Environment</dt><dd>${esc(params.environment)}</dd>
<dt>Ref</dt><dd>${esc(run.ref)}</dd>
<dt>Commit</dt><dd><code>${esc(run.sha.slice(0, 7))}</code> ${esc(run.commitTitle)}</dd>
<dt>Author</dt><dd>${esc(run.commitAuthor)}, pushed ${esc(ago(run.pushedAt))}</dd>
<dt>Workflow</dt><dd>${esc(run.path)} on ${esc(run.ref)}</dd>
<dt>Run</dt><dd>${run.url ? `<a href="${esc(run.url)}">${runLabel}</a>` : runLabel}</dd>
<dt>The credential can</dt><dd>${
      run.permissions.length === 0
        ? "Nothing: this run gets no Cloudflare credential"
        : `<ul class="plain">${run.permissions.map(name => `<li>${esc(name)}</li>`).join("")}</ul>`
    }</dd>
</dl>
</section>
<section class="cs-panel checks" aria-labelledby="checks-heading">
<div class="cs-panel-header"><h2 class="cs-heading" id="checks-heading">Checks before approval</h2><span class="cs-panel-meta">All passed</span></div>
<ul class="checklist">
${CHECKS.map(check => `<li><span aria-hidden="true">✓</span>${esc(check)}</li>`).join("\n")}
</ul>
</section>
</div>`,
  );
}

/** @param {string} repo */
export const approvedPage = repo =>
  page(
    "Coraxia: approved",
    `${pageHeader("Approved")}
${messagePanel(
  "approved-heading",
  "Credential",
  `<p role="status">${esc(repo)} can now ask for its credential. The approval lasts 30 minutes.</p>`,
)}`,
  );

/** @param {string} href */
export const signInAgainPage = href =>
  page(
    "Coraxia: sign in again",
    `${pageHeader("Sign in again")}
${messagePanel(
  "stale-heading",
  "Why",
  `<p role="alert">Your sign-in is too old to approve. Open the page again to check your key or fingerprint, then approve.</p>
<p><a href="${esc(href)}">Open the page again</a></p>`,
)}`,
  );

export const notFoundPage = () =>
  page(
    "Coraxia: not found",
    `${pageHeader("Not found")}
${messagePanel("missing-heading", "Nothing here", "<p>There is nothing at this address.</p>")}`,
  );
