const $ = id => /** @type {HTMLElement} */ (document.getElementById(id));

const SIGNED_OUT = "You're not signed in any more: reload the page to sign in again.";
const UNREACHABLE = "Couldn't reach Coraxia: check your connection and try again.";
const UNSUPPORTED = "This browser can't make passkeys: use a current Chrome, Firefox or Safari.";

class PageError extends Error {}

/** @param {string} method @param {string} path @param {unknown} [body] */
async function request(method, path, body) {
  /** @type {Response} */
  let response;
  try {
    response = await fetch(path, {
      method,
      redirect: "manual",
      ...(body !== undefined && { headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }),
    });
  } catch {
    throw new PageError(UNREACHABLE);
  }
  if (response.type === "opaqueredirect" || response.status === 403) throw new PageError(SIGNED_OUT);
  /** @type {any} */
  let payload = null;
  try {
    payload = await response.json();
  } catch {}
  if (!response.ok) throw new PageError(payload?.error ?? "Coraxia couldn't do that just now: try again in a minute.");
  return payload;
}

/** @param {string} text */
const say = text => {
  $("status").textContent = text;
  $("error").textContent = "";
};

/** @param {unknown} error */
const fail = error => {
  $("status").textContent = "";
  $("error").textContent =
    error instanceof PageError ? error.message : "The passkey prompt was cancelled or isn't available here: try again.";
};

/** @param {boolean} value */
const busy = value => {
  for (const button of document.querySelectorAll("button")) button.disabled = value;
};

const supported = () =>
  "PublicKeyCredential" in window &&
  "parseCreationOptionsFromJSON" in PublicKeyCredential &&
  "parseRequestOptionsFromJSON" in PublicKeyCredential;

/** @param {any} options */
async function createCredential(options) {
  const credential = await navigator.credentials.create({
    publicKey: /** @type {any} */ (PublicKeyCredential).parseCreationOptionsFromJSON(options),
  });
  return /** @type {any} */ (credential).toJSON();
}

/** @param {any} options */
async function getAssertion(options) {
  const credential = await navigator.credentials.get({
    publicKey: /** @type {any} */ (PublicKeyCredential).parseRequestOptionsFromJSON(options),
  });
  return /** @type {any} */ (credential).toJSON();
}

/** @type {{ id: string, label: string, createdAt: string, lastUsedAt: string | null }[]} */
let passkeys = [];

/** @param {string | null} iso */
const when = iso => (iso ? new Date(iso).toLocaleString("en-GB") : "never");

function render() {
  $("empty").hidden = passkeys.length > 0;
  $("code-field").hidden = passkeys.length > 0;
  $("submit").textContent = passkeys.length > 0 ? "Add passkey" : "Register first passkey";
  const list = $("passkeys");
  list.replaceChildren(
    ...passkeys.map(passkey => {
      const item = document.createElement("li");
      const details = document.createElement("div");
      const title = document.createElement("p");
      title.className = "row-title";
      title.textContent = passkey.label;
      const meta = document.createElement("p");
      meta.className = "muted";
      meta.textContent = `Added ${when(passkey.createdAt)}. Last used ${when(passkey.lastUsedAt)}.`;
      details.append(title, meta);
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "danger";
      remove.textContent = "Remove";
      remove.setAttribute("aria-label", `Remove ${passkey.label}`);
      remove.disabled = passkeys.length < 2;
      remove.title = passkeys.length < 2 ? "The last passkey can't be removed." : "";
      remove.addEventListener("click", () => run(() => removePasskey(passkey)));
      item.append(details, remove);
      return item;
    }),
  );
}

async function load() {
  passkeys = (await request("GET", "/passkeys/list")).passkeys;
  render();
}

/** @param {() => Promise<void>} action */
async function run(action) {
  busy(true);
  try {
    await action();
  } catch (error) {
    fail(error);
  } finally {
    busy(false);
    render();
  }
}

async function addPasskey() {
  if (!supported()) throw new PageError(UNSUPPORTED);
  const label = /** @type {HTMLInputElement} */ ($("label")).value.trim();
  if (!label) throw new PageError("Give the passkey a name.");
  const first = passkeys.length === 0;
  const code = /** @type {HTMLInputElement} */ ($("code")).value;
  const issued = await request(
    "POST",
    "/passkeys/options",
    first ? { purpose: "register", code } : { purpose: "add-passkey" },
  );
  say("Follow your device's prompt.");
  const assertion = first ? undefined : await getAssertion(issued.options);
  const response = await createCredential(first ? issued.options : issued.creation);
  await request("POST", "/passkeys", { challengeId: issued.challengeId, label, response, assertion });
  /** @type {HTMLInputElement} */ ($("label")).value = "";
  /** @type {HTMLInputElement} */ ($("code")).value = "";
  await load();
  say(`Added ${label}.`);
}

/** @param {{ id: string, label: string }} passkey */
async function removePasskey(passkey) {
  if (!supported()) throw new PageError(UNSUPPORTED);
  const issued = await request("POST", "/passkeys/options", { purpose: "remove-passkey", credentialId: passkey.id });
  say("Use a different passkey to confirm.");
  const response = await getAssertion(issued.options);
  await request("POST", `/passkeys/${encodeURIComponent(passkey.id)}/remove`, {
    challengeId: issued.challengeId,
    response,
  });
  await load();
  say(`Removed ${passkey.label}.`);
}

$("add").addEventListener("submit", event => {
  event.preventDefault();
  run(addPasskey);
});

load().catch(fail);
