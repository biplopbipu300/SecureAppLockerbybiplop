// Crypto helpers for the Cloudflare relay. Mirrors
// SecureAppLocker.Protocol (Crypto.cs) so both relays speak the
// same formats where it matters:
//  - Password hashes: pbkdf2-sha256$<iterations>$<salt-b64>$<hash-b64>
//  - Tokens/codes hashed at rest with SHA-256 (uppercase hex).
//  - Command envelopes: ECDSA P-256 over the same canonical string,
//    signature base64 of raw r||s (IEEE P1363), which is both what
//    WebCrypto produces and what .NET ECDsa.VerifyData expects by
//    default, so the Windows agent verifies Cloudflare-signed
//    envelopes with its existing code path.
//
// Platform constraint: the Workers WebCrypto runtime refuses PBKDF2
// iteration counts above 100,000 (the ASP.NET relay uses 600,000).
// 100k is therefore the ceiling here, not a tuning choice. The
// iteration count travels inside the stored hash, so lowering
// PBKDF2_ITERATIONS later (e.g. if a free-plan deployment hits CPU
// limits on login) only affects new hashes; old ones still verify.

export const PBKDF2_ITERATIONS = 100_000;
const PBKDF2_MIN_ITERATIONS = 10_000;
const PBKDF2_MAX_ITERATIONS = 100_000; // Workers runtime ceiling

const encoder = new TextEncoder();

export function base64(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

export function base64Url(bytes) {
  return base64(bytes).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function fromBase64(text) {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function randomBytes(count) {
  return crypto.getRandomValues(new Uint8Array(count));
}

/** Session tokens / device credentials (shown once, stored hashed). */
export function newToken(bytes = 32) {
  return base64Url(randomBytes(bytes));
}

export function newId() {
  return crypto.randomUUID().replaceAll("-", "");
}

export async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(text));
  // Uppercase hex to match .NET Convert.ToHexString (canonical form).
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
    .join("");
}

/** Constant-time string comparison (lengths must match to pass). */
export function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ea = encoder.encode(a);
  const eb = encoder.encode(b);
  if (ea.length !== eb.length) return false;
  // Workers provides crypto.subtle.timingSafeEqual; fall back to a
  // manual loop so this file also runs under plain Node for tests.
  if (typeof crypto.subtle.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(ea, eb);
  }
  let diff = 0;
  for (let i = 0; i < ea.length; i++) diff |= ea[i] ^ eb[i];
  return diff === 0;
}

// ------------------------- password hashing ------------------------

async function pbkdf2(password, salt, iterations, lengthBytes) {
  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    key, lengthBytes * 8);
  return new Uint8Array(bits);
}

export async function hashPassword(password) {
  const salt = randomBytes(16);
  const hash = await pbkdf2(password, salt, PBKDF2_ITERATIONS, 32);
  return `pbkdf2-sha256$${PBKDF2_ITERATIONS}$${base64(salt)}$${base64(hash)}`;
}

export async function verifyPassword(password, stored) {
  if (typeof password !== "string" || !password ||
      password.length > 256 || typeof stored !== "string" || !stored) {
    return false;
  }
  try {
    const parts = stored.split("$");
    if (parts.length !== 4 || parts[0] !== "pbkdf2-sha256") return false;
    const iterations = Number.parseInt(parts[1], 10);
    if (!Number.isInteger(iterations) ||
        iterations < PBKDF2_MIN_ITERATIONS ||
        iterations > PBKDF2_MAX_ITERATIONS) {
      // A hash above the Workers ceiling (e.g. imported from the
      // ASP.NET relay at 600k) can never verify here; fail closed
      // instead of throwing. Such an account needs a password reset.
      return false;
    }
    const salt = fromBase64(parts[2]);
    const expected = fromBase64(parts[3]);
    if (salt.length < 8 || salt.length > 64 ||
        expected.length < 16 || expected.length > 64) return false;
    const actual = await pbkdf2(password, salt, iterations, expected.length);
    if (typeof crypto.subtle.timingSafeEqual === "function") {
      return crypto.subtle.timingSafeEqual(actual, expected);
    }
    let diff = 0;
    for (let i = 0; i < actual.length; i++) diff |= actual[i] ^ expected[i];
    return diff === 0;
  } catch {
    return false; // malformed stored value: fail closed
  }
}

// ------------------------- pairing codes ---------------------------

// Unambiguous alphabet (no 0/O, 1/I/L), same as Protocol.Tokens.
const CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";

/** Human-typed one-time pairing code, e.g. "K7QX-9MDP". */
export function newPairingCode() {
  // Rejection sampling: 31-char alphabet, accept bytes < 248
  // (31*8) so every character is exactly uniform, no modulo bias.
  let code = "";
  while (code.replace("-", "").length < 8) {
    for (const byte of randomBytes(16)) {
      if (byte >= 248) continue;
      if (code.length === 4) code += "-";
      code += CODE_ALPHABET[byte % CODE_ALPHABET.length];
      if (code.replace("-", "").length === 8) break;
    }
  }
  return code;
}

export function normalizePairingCode(code) {
  if (typeof code !== "string") return "";
  return code.trim().toUpperCase().replace(/[\s-]/g, "");
}

// ----------------------- command signing ---------------------------

/** Canonical signed string; must byte-match Protocol.CommandSigning. */
export async function canonicalEnvelope(envelope) {
  const passwordHash = envelope.password
    ? await sha256Hex(envelope.password)
    : "";
  return [
    "v1", envelope.id, envelope.deviceId, envelope.type,
    String(envelope.minutes), String(envelope.issuedAtUnix),
    String(envelope.expiresAtUnix), envelope.nonce, passwordHash,
  ].join("|");
}

export async function signEnvelope(privateKey, envelope) {
  const data = encoder.encode(await canonicalEnvelope(envelope));
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, privateKey, data);
  envelope.signature = base64(new Uint8Array(signature));
  return envelope;
}

/**
 * Generate the relay signing keypair. Returns JWKs for storage in
 * the Durable Object plus the SPKI PEM the agent pins at pairing
 * (same format the ASP.NET relay sends).
 */
export async function generateSigningKey() {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const publicJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const spki = await crypto.subtle.exportKey("spki", pair.publicKey);
  return {
    privateJwk,
    publicJwk,
    publicKeyPem: pemEncode("PUBLIC KEY", new Uint8Array(spki)),
  };
}

export async function importSigningKey(privateJwk) {
  return crypto.subtle.importKey(
    "jwk", privateJwk,
    { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
}

function pemEncode(label, der) {
  const b64 = base64(der);
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}
