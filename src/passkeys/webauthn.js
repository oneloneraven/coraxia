const ES256 = -7;
const EDDSA = -8;
const USER_PRESENT = 0x01;
const USER_VERIFIED = 0x04;
const ATTESTED = 0x40;
const OWNER_HANDLE = "Y29yYXhpYS1vd25lcg";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

/** @typedef {{ RP_ID: string }} RelyingParty */
/** @typedef {{ credential_id: string, public_key: string, algorithm: number }} StoredPasskey */

/** @param {string} value */
const fromBase64Url = value => {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]*$/.test(value)) throw new Error("not base64url");
  const binary = atob(value.replaceAll("-", "+").replaceAll("_", "/"));
  return Uint8Array.from(binary, character => character.charCodeAt(0));
};

/** @param {ArrayBuffer | Uint8Array} bytes */
const toBase64Url = bytes => {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
};

/** @param {...Uint8Array} parts */
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};

/** @param {Uint8Array} a @param {Uint8Array} b */
const equalBytes = (a, b) => a.length === b.length && a.every((byte, index) => byte === b[index]);

/**
 * @param {Uint8Array} bytes
 * @param {number} start
 * @returns {{ value: unknown, end: number }}
 */
function decodeCbor(bytes, start = 0, depth = 0) {
  if (depth > 8 || start >= bytes.length) throw new Error("bad cbor");
  const major = bytes[start] >> 5;
  const info = bytes[start] & 31;
  let offset = start + 1;
  let length = info;
  if (info === 24) {
    length = bytes[offset];
    offset += 1;
  } else if (info === 25) {
    length = (bytes[offset] << 8) | bytes[offset + 1];
    offset += 2;
  } else if (info > 25) {
    throw new Error("unsupported cbor length");
  }
  if (!Number.isInteger(length)) throw new Error("bad cbor");
  if (major === 0) return { value: length, end: offset };
  if (major === 1) return { value: -1 - length, end: offset };
  if (major === 2 || major === 3) {
    if (offset + length > bytes.length) throw new Error("bad cbor");
    const slice = bytes.slice(offset, offset + length);
    return { value: major === 2 ? slice : decoder.decode(slice), end: offset + length };
  }
  if (major === 4 || major === 5) {
    const items = [];
    let cursor = offset;
    for (let index = 0; index < length * (major === 5 ? 2 : 1); index++) {
      const item = decodeCbor(bytes, cursor, depth + 1);
      items.push(item.value);
      cursor = item.end;
    }
    if (major === 4) return { value: items, end: cursor };
    return {
      value: new Map(Array.from({ length }, (_, index) => [items[index * 2], items[index * 2 + 1]])),
      end: cursor,
    };
  }
  throw new Error("unsupported cbor type");
}

/** @param {string} hex */
const fromHex = hex => Uint8Array.from(hex.match(/../g) ?? [], pair => Number.parseInt(pair, 16));

const ES256_SPKI_PREFIX = fromHex("3059301306072a8648ce3d020106082a8648ce3d03010703420004");
const ED25519_SPKI_PREFIX = fromHex("302a300506032b6570032100");

/** @param {Map<number, unknown>} cose */
function spkiFromCose(cose) {
  const algorithm = cose.get(3);
  if (algorithm === ES256 && cose.get(1) === 2 && cose.get(-1) === 1) {
    const x = cose.get(-2);
    const y = cose.get(-3);
    if (x instanceof Uint8Array && y instanceof Uint8Array && x.length === 32 && y.length === 32) {
      return { algorithm, spki: concat(ES256_SPKI_PREFIX, x, y) };
    }
  }
  if (algorithm === EDDSA && cose.get(1) === 1 && cose.get(-1) === 6) {
    const x = cose.get(-2);
    if (x instanceof Uint8Array && x.length === 32) return { algorithm, spki: concat(ED25519_SPKI_PREFIX, x) };
  }
  throw new Error("unsupported key");
}

/** @param {number} algorithm */
const importParameters = algorithm =>
  algorithm === ES256 ? { name: "ECDSA", namedCurve: "P-256" } : { name: "Ed25519" };

/** @param {Uint8Array} der */
function rawFromDerSignature(der) {
  if (der[0] !== 0x30 || der[1] !== der.length - 2) throw new Error("bad signature");
  const raw = new Uint8Array(64);
  let offset = 2;
  for (const slot of [0, 32]) {
    if (der[offset] !== 0x02) throw new Error("bad signature");
    let length = der[offset + 1];
    offset += 2;
    let start = offset;
    while (length > 32 && der[start] === 0) {
      start++;
      length--;
    }
    if (length > 32) throw new Error("bad signature");
    raw.set(der.slice(start, start + length), slot + 32 - length);
    offset += der[offset - 1];
  }
  if (offset !== der.length) throw new Error("bad signature");
  return raw;
}

/**
 * @param {RelyingParty} env
 * @param {string} clientDataJSON
 * @param {string} type
 * @param {string} challenge
 */
function checkClientData(env, clientDataJSON, type, challenge) {
  const bytes = fromBase64Url(clientDataJSON);
  const clientData = JSON.parse(decoder.decode(bytes));
  const valid =
    clientData.type === type &&
    clientData.challenge === challenge &&
    clientData.origin === `https://${env.RP_ID}` &&
    clientData.crossOrigin !== true;
  return valid ? bytes : null;
}

/** @param {RelyingParty} env @param {Uint8Array} authData @param {number} required */
async function checkAuthenticatorData(env, authData, required) {
  if (authData.length < 37) return false;
  const rpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(env.RP_ID)));
  return equalBytes(authData.slice(0, 32), rpIdHash) && (authData[32] & required) === required;
}

/**
 * @param {RelyingParty} env
 * @param {string} challenge
 */
export function registrationOptions(env, challenge) {
  return {
    rp: { id: env.RP_ID, name: "Coraxia" },
    user: { id: OWNER_HANDLE, name: "owner", displayName: "Owner" },
    challenge,
    pubKeyCredParams: [
      { type: "public-key", alg: ES256 },
      { type: "public-key", alg: EDDSA },
    ],
    authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
    attestation: "none",
    timeout: 300000,
  };
}

/**
 * @param {RelyingParty} env
 * @param {string} challenge
 * @param {string[]} credentialIds
 */
export function assertionOptions(env, challenge, credentialIds) {
  return {
    challenge,
    rpId: env.RP_ID,
    allowCredentials: credentialIds.map(id => ({ type: "public-key", id })),
    userVerification: "required",
    timeout: 300000,
  };
}

/**
 * @param {RelyingParty} env
 * @param {any} response
 * @param {string} challenge
 * @returns {Promise<{ credentialId: string, publicKey: string, algorithm: number } | null>}
 */
export async function verifyRegistration(env, response, challenge) {
  try {
    if (!checkClientData(env, response.response.clientDataJSON, "webauthn.create", challenge)) return null;
    const attestation = /** @type {{ value: Map<string, unknown> }} */ (
      decodeCbor(fromBase64Url(response.response.attestationObject))
    ).value;
    const authData = attestation.get("authData");
    if (!(authData instanceof Uint8Array)) return null;
    if (!(await checkAuthenticatorData(env, authData, USER_PRESENT | USER_VERIFIED | ATTESTED))) return null;
    const idLength = (authData[53] << 8) | authData[54];
    const credentialId = authData.slice(55, 55 + idLength);
    if (credentialId.length !== idLength || idLength === 0 || toBase64Url(credentialId) !== response.id) return null;
    const cose = /** @type {{ value: Map<number, unknown> }} */ (decodeCbor(authData, 55 + idLength)).value;
    const { algorithm, spki } = spkiFromCose(cose);
    await crypto.subtle.importKey("spki", spki, importParameters(algorithm), false, ["verify"]);
    return { credentialId: response.id, publicKey: toBase64Url(spki), algorithm };
  } catch {
    return null;
  }
}

/**
 * @param {RelyingParty} env
 * @param {any} response
 * @param {string} challenge
 * @param {StoredPasskey} passkey
 * @returns {Promise<{ signCount: number } | null>}
 */
export async function verifyAssertion(env, response, challenge, passkey) {
  try {
    if (response.id !== passkey.credential_id) return null;
    const clientData = checkClientData(env, response.response.clientDataJSON, "webauthn.get", challenge);
    if (!clientData) return null;
    const authData = fromBase64Url(response.response.authenticatorData);
    if (!(await checkAuthenticatorData(env, authData, USER_PRESENT | USER_VERIFIED))) return null;
    const key = await crypto.subtle.importKey(
      "spki",
      fromBase64Url(passkey.public_key),
      importParameters(passkey.algorithm),
      false,
      ["verify"],
    );
    const signed = concat(authData, new Uint8Array(await crypto.subtle.digest("SHA-256", clientData)));
    const signature = fromBase64Url(response.response.signature);
    const valid =
      passkey.algorithm === ES256
        ? await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, rawFromDerSignature(signature), signed)
        : await crypto.subtle.verify("Ed25519", key, signature, signed);
    if (!valid) return null;
    return { signCount: new DataView(authData.buffer, authData.byteOffset + 33, 4).getUint32(0) };
  } catch {
    return null;
  }
}
