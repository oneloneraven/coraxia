const encoder = new TextEncoder();

export const toBase64Url = bytes => {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
};

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};

const head = (major, value) => {
  if (value < 24) return Uint8Array.of((major << 5) | value);
  if (value < 256) return Uint8Array.of((major << 5) | 24, value);
  return Uint8Array.of((major << 5) | 25, value >> 8, value & 255);
};

const cbor = value => {
  if (value instanceof Uint8Array) return concat(head(2, value.length), value);
  if (typeof value === "string") {
    const bytes = encoder.encode(value);
    return concat(head(3, bytes.length), bytes);
  }
  if (typeof value === "number") return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (value instanceof Map) {
    return concat(head(5, value.size), ...[...value].flatMap(([key, item]) => [cbor(key), cbor(item)]));
  }
  throw new Error("unsupported cbor value");
};

const derInteger = bytes => {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start++;
  let body = bytes.slice(start);
  if (body[0] & 0x80) body = concat(Uint8Array.of(0), body);
  return concat(Uint8Array.of(0x02, body.length), body);
};

const rawToDer = raw => {
  const body = concat(derInteger(raw.slice(0, 32)), derInteger(raw.slice(32)));
  return concat(Uint8Array.of(0x30, body.length), body);
};

export const FLAGS = { UP: 0x01, UV: 0x04, BE: 0x08, BS: 0x10, AT: 0x40 };

const sha256 = async data => new Uint8Array(await crypto.subtle.digest("SHA-256", data));

export async function createAuthenticator({ algorithm = -7, rpId, origin = `https://${rpId}` } = {}) {
  const credentialId = crypto.getRandomValues(new Uint8Array(32));
  const keyAlgorithm = algorithm === -7 ? { name: "ECDSA", namedCurve: "P-256" } : { name: "Ed25519" };
  const keys = await crypto.subtle.generateKey(keyAlgorithm, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", keys.publicKey);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", keys.publicKey));
  const fromJwk = field =>
    Uint8Array.from(atob(jwk[field].replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0));
  const coseKey =
    algorithm === -7
      ? cbor(
          new Map([
            [1, 2],
            [3, -7],
            [-1, 1],
            [-2, fromJwk("x")],
            [-3, fromJwk("y")],
          ]),
        )
      : cbor(
          new Map([
            [1, 1],
            [3, -8],
            [-1, 6],
            [-2, fromJwk("x")],
          ]),
        );

  const clientData = (type, challenge, overrides = {}) =>
    encoder.encode(JSON.stringify({ type, challenge, origin, crossOrigin: false, ...overrides }));

  const authData = async ({ flags, rpIdHash, withCredential }) => {
    const hash = rpIdHash ?? (await sha256(encoder.encode(rpId)));
    const base = concat(hash, Uint8Array.of(flags), Uint8Array.of(0, 0, 0, 0));
    if (!withCredential) return base;
    return concat(base, new Uint8Array(16), Uint8Array.of(0, credentialId.length), credentialId, coseKey);
  };

  return {
    credentialId: toBase64Url(credentialId),
    publicKey: toBase64Url(spki),
    algorithm,

    async register(
      challenge,
      { flags = FLAGS.UP | FLAGS.UV | FLAGS.AT, type = "webauthn.create", clientOverrides } = {},
    ) {
      const data = await authData({ flags, withCredential: true });
      const attestationObject = cbor(
        new Map([
          ["fmt", "none"],
          ["attStmt", new Map()],
          ["authData", data],
        ]),
      );
      return {
        id: toBase64Url(credentialId),
        rawId: toBase64Url(credentialId),
        type: "public-key",
        response: {
          clientDataJSON: toBase64Url(clientData(type, challenge, clientOverrides)),
          attestationObject: toBase64Url(attestationObject),
        },
      };
    },

    async assert(
      challenge,
      { flags = FLAGS.UP | FLAGS.UV, type = "webauthn.get", clientOverrides, signedChallenge } = {},
    ) {
      const data = await authData({ flags });
      const client = clientData(type, challenge, clientOverrides);
      const signedClient = signedChallenge ? clientData(type, signedChallenge, clientOverrides) : client;
      const message = concat(data, await sha256(signedClient));
      const signature = new Uint8Array(
        await crypto.subtle.sign(
          algorithm === -7 ? { name: "ECDSA", hash: "SHA-256" } : "Ed25519",
          keys.privateKey,
          message,
        ),
      );
      return {
        id: toBase64Url(credentialId),
        rawId: toBase64Url(credentialId),
        type: "public-key",
        response: {
          clientDataJSON: toBase64Url(client),
          authenticatorData: toBase64Url(data),
          signature: toBase64Url(algorithm === -7 ? rawToDer(signature) : signature),
        },
      };
    },
  };
}
