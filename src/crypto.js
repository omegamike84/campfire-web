/**
 * WebCrypto primitives (AES-256-GCM, HKDF-SHA384, HMAC-SHA384, SHA-384)
 * plus a pluggable Post-Quantum provider (ML-KEM-768 + ML-DSA-65).
 *
 * SECURITY INVARIANT:
 * This module FAILS CLOSED whenever a required PQ provider is absent.
 * It NEVER downgrades to classical-only X25519 / Ed25519 operations.
 */

export const PQC_SUITE_VERSION = "mlkem768-mldsa65-aes256gcm-v1";
export const AES_KEY_BYTES = 32;
export const AES_IV_BYTES = 12;
export const BASE64_CHUNK_BYTES = 0x8000;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export class PqProviderUnavailableError extends Error {
  constructor(message = "Post-quantum WebAssembly provider (ML-KEM-768 / ML-DSA-65) is required but not loaded. Refusing to downgrade to classical-only cryptography.") {
    super(message);
    this.name = "PqProviderUnavailableError";
    this.code = "PQ_PROVIDER_UNAVAILABLE";
  }
}

let activePqProvider = null;

function getSubtle() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto SubtleCrypto is unavailable in this runtime (HTTPS required).");
  }
  return subtle;
}

export function getRandomBytes(length) {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function utf8Encode(str) {
  return textEncoder.encode(String(str));
}

export function utf8Decode(bytes) {
  return textDecoder.decode(bytes);
}

export function toBase64(bytes) {
  const arr =
    bytes instanceof Uint8Array
      ? bytes
      : ArrayBuffer.isView(bytes)
        ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
        : new Uint8Array(bytes);
  if (typeof btoa !== "function" && typeof Buffer !== "undefined") {
    return Buffer.from(arr.buffer, arr.byteOffset, arr.byteLength).toString("base64");
  }
  const chunks = [];
  for (let i = 0; i < arr.length; i += BASE64_CHUNK_BYTES) {
    chunks.push(String.fromCharCode.apply(null, arr.subarray(i, i + BASE64_CHUNK_BYTES)));
  }
  return btoa(chunks.join(""));
}

const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_STD_PADDED_RE = /^[A-Za-z0-9+/]+={1,2}$/;
const BASE64_URL_PADDED_RE = /^[A-Za-z0-9\-_]+={1,2}$/;
const BASE64_STD_UNPADDED_RE = /^[A-Za-z0-9+/]+$/;
const BASE64_URL_UNPADDED_RE = /^[A-Za-z0-9\-_]+$/;

export function fromBase64(b64) {
  if (typeof b64 !== "string") {
    throw new TypeError("Base64 input must be a string.");
  }
  if (b64.length === 0) {
    return new Uint8Array(0);
  }
  if (/\s/.test(b64)) {
    throw new Error("Invalid base64 whitespace.");
  }
  const hasStd = b64.includes("+") || b64.includes("/");
  const hasUrl = b64.includes("-") || b64.includes("_");
  if (hasStd && hasUrl) {
    throw new Error("Invalid base64: mixed standard and URL-safe alphabets.");
  }
  const hasPadding = b64.includes("=");
  const rem = b64.length % 4;

  if (hasPadding) {
    const paddedRe = hasUrl ? BASE64_URL_PADDED_RE : BASE64_STD_PADDED_RE;
    if (!paddedRe.test(b64) || rem !== 0) {
      throw new Error("Invalid base64 padding or characters.");
    }
  } else {
    const unpaddedRe = hasUrl ? BASE64_URL_UNPADDED_RE : BASE64_STD_UNPADDED_RE;
    if (!unpaddedRe.test(b64) || rem === 1) {
      throw new Error("Invalid base64 length or characters.");
    }
  }

  let normalized = hasUrl ? b64.replaceAll("-", "+").replaceAll("_", "/") : b64;
  if (!hasPadding) {
    if (rem === 2) {
      normalized += "==";
    } else if (rem === 3) {
      normalized += "=";
    }
  }

  if (normalized.endsWith("==")) {
    const val = BASE64_ALPHABET.indexOf(normalized[normalized.length - 3]);
    if (val < 0 || (val & 0x0f) !== 0) {
      throw new Error("Invalid base64: non-canonical trailing bits.");
    }
  } else if (normalized.endsWith("=")) {
    const val = BASE64_ALPHABET.indexOf(normalized[normalized.length - 2]);
    if (val < 0 || (val & 0x03) !== 0) {
      throw new Error("Invalid base64: non-canonical trailing bits.");
    }
  }

  const bin = atob(normalized);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function toHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function formatFingerprint(hexDigest, groupSize = 4, groups = 12) {
  const clean = String(hexDigest ?? "").toLowerCase().replace(/[^0-9a-f]/g, "");
  const slice = clean.slice(0, groupSize * groups);
  const out = [];
  for (let i = 0; i < slice.length; i += groupSize) {
    out.push(slice.slice(i, i + groupSize));
  }
  return out.join(" ");
}

export async function sha384(data) {
  const bytes = typeof data === "string" ? utf8Encode(data) : data;
  return new Uint8Array(await getSubtle().digest("SHA-384", bytes));
}

export async function sha384Hex(data) {
  return toHex(await sha384(data));
}

export async function importAesKey(rawKeyBytes, usages = ["encrypt", "decrypt"]) {
  if (!(rawKeyBytes instanceof Uint8Array) || rawKeyBytes.byteLength !== AES_KEY_BYTES) {
    throw new TypeError(`AES-256-GCM key must be exactly ${AES_KEY_BYTES} bytes.`);
  }
  return getSubtle().importKey("raw", rawKeyBytes, { name: "AES-GCM" }, false, usages);
}

export async function generateAesKeyBytes() {
  return getRandomBytes(AES_KEY_BYTES);
}

/**
 * Derive a deterministic, non-extractable AES-256-GCM CryptoKey for the
 * encrypted IndexedDB cache using HKDF-SHA384 over the user's 32-byte vaultKey
 * and a server/user scope string. Zeroes intermediate key material in `finally`.
 */
export async function deriveCacheCryptoKey(vaultKeyBytes, scope = "default") {
  if (!(vaultKeyBytes instanceof Uint8Array) || vaultKeyBytes.byteLength !== AES_KEY_BYTES) {
    throw new TypeError(`vaultKeyBytes must be a ${AES_KEY_BYTES}-byte Uint8Array.`);
  }
  const info = utf8Encode(`campfire-web-idb-cache-v1|${String(scope || "default")}`);
  let derived = null;
  try {
    derived = await hkdfSha384(vaultKeyBytes, new Uint8Array(0), info, AES_KEY_BYTES);
    return await getSubtle().importKey("raw", derived, { name: "AES-GCM" }, false, [
      "encrypt",
      "decrypt",
    ]);
  } finally {
    if (derived) zeroBytes(derived);
  }
}

/**
 * Encrypt plaintext with AES-256-GCM and optional Associated Authenticated Data (AAD).
 */
export async function aesGcmEncrypt(keyOrBytes, plaintext, aad = null, iv = null) {
  const key = keyOrBytes instanceof Uint8Array ? await importAesKey(keyOrBytes) : keyOrBytes;
  const nonce = iv ?? getRandomBytes(AES_IV_BYTES);
  if (nonce.byteLength !== AES_IV_BYTES) {
    throw new TypeError(`AES-256-GCM IV must be exactly ${AES_IV_BYTES} bytes.`);
  }
  const ptBytes = typeof plaintext === "string" ? utf8Encode(plaintext) : plaintext;
  const params = { name: "AES-GCM", iv: nonce, tagLength: 128 };
  if (aad !== null && aad !== undefined) {
    params.additionalData = typeof aad === "string" ? utf8Encode(aad) : aad;
  }
  const ctBuf = await getSubtle().encrypt(params, key, ptBytes);
  return {
    iv: new Uint8Array(nonce),
    ciphertext: new Uint8Array(ctBuf),
  };
}

/**
 * Decrypt AES-256-GCM ciphertext verifying tag and optional AAD.
 */
export async function aesGcmDecrypt(keyOrBytes, iv, ciphertext, aad = null) {
  const key = keyOrBytes instanceof Uint8Array ? await importAesKey(keyOrBytes) : keyOrBytes;
  const params = { name: "AES-GCM", iv, tagLength: 128 };
  if (aad !== null && aad !== undefined) {
    params.additionalData = typeof aad === "string" ? utf8Encode(aad) : aad;
  }
  const ptBuf = await getSubtle().decrypt(params, key, ciphertext);
  return new Uint8Array(ptBuf);
}

export function zeroBytes(buf) {
  if (!ArrayBuffer.isView(buf)) {
    return;
  }
  const ab = buf.buffer;
  if (!ab || ab.detached || ab.byteLength === 0 || buf.byteLength === 0) {
    return;
  }
  if (buf instanceof Uint8Array) {
    buf.fill(0);
    return;
  }
  new Uint8Array(ab, buf.byteOffset, buf.byteLength).fill(0);
}

function concatBytes(...parts) {
  let total = 0;
  for (const part of parts) {
    total += part.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

const SHA384_HASH_BYTES = 48;

export async function hkdfSha384(ikm, salt, info, lengthBytes = 32) {
  if (!Number.isInteger(lengthBytes) || lengthBytes < 0) {
    throw new RangeError("HKDF-SHA384 lengthBytes must be a non-negative integer.");
  }
  const blocks = Math.ceil(lengthBytes / SHA384_HASH_BYTES);
  if (blocks > 255) {
    throw new RangeError("HKDF-SHA384 output length exceeds RFC 5869 maximum.");
  }
  if (lengthBytes === 0) {
    return new Uint8Array(0);
  }

  const ikmBytes = typeof ikm === "string" ? utf8Encode(ikm) : ikm;
  const rawSalt = typeof salt === "string" ? utf8Encode(salt) : salt;
  const infoBytes = typeof info === "string" ? utf8Encode(info) : info;
  // RFC 5869 Section 2.2: empty/absent salt defaults to HashLen (48) zero bytes.
  const effectiveSalt = !rawSalt || rawSalt.byteLength === 0 ? new Uint8Array(SHA384_HASH_BYTES) : rawSalt;

  // Implemented directly via HMAC-SHA384 (Extract + Expand) so info > 1024 B
  // (e.g. 2336 B hybrid KEM combiner info) works identically in Node 24 & browsers.
  const prk = await hmacSha384(effectiveSalt, ikmBytes);
  const okm = new Uint8Array(blocks * SHA384_HASH_BYTES);
  let prev = new Uint8Array(0);
  try {
    for (let i = 1; i <= blocks; i += 1) {
      const stepInput = concatBytes(prev, infoBytes, Uint8Array.of(i));
      const next = await hmacSha384(prk, stepInput);
      zeroBytes(stepInput);
      zeroBytes(prev);
      okm.set(next, (i - 1) * SHA384_HASH_BYTES);
      prev = next;
    }
    return okm.slice(0, lengthBytes);
  } finally {
    zeroBytes(prk);
    zeroBytes(prev);
    zeroBytes(okm);
  }
}

export async function hmacSha384(keyBytes, message) {
  const rawKey = typeof keyBytes === "string" ? utf8Encode(keyBytes) : keyBytes;
  const msgBytes = typeof message === "string" ? utf8Encode(message) : message;
  const key = await getSubtle().importKey(
    "raw",
    rawKey,
    { name: "HMAC", hash: "SHA-384" },
    false,
    ["sign"],
  );
  const sig = await getSubtle().sign("HMAC", key, msgBytes);
  return new Uint8Array(sig);
}

export async function verifyHmacSha384(keyBytes, message, expectedTag) {
  const rawKey = typeof keyBytes === "string" ? utf8Encode(keyBytes) : keyBytes;
  const msgBytes = typeof message === "string" ? utf8Encode(message) : message;
  const key = await getSubtle().importKey(
    "raw",
    rawKey,
    { name: "HMAC", hash: "SHA-384" },
    false,
    ["verify"],
  );
  return getSubtle().verify("HMAC", key, expectedTag, msgBytes);
}

const REQUIRED_PQ_METHODS = [
  "kemKeypair",
  "kemEncapsulate",
  "kemDecapsulate",
  "sigKeypair",
  "sigSign",
  "sigVerify",
];

/**
 * Register a post-quantum provider implementing ML-KEM-768 and ML-DSA-65.
 * Rejects incomplete providers or providers declaring classical-only mode.
 */
export function registerPqProvider(provider) {
  if (provider === null) {
    activePqProvider = null;
    return;
  }
  if (typeof provider !== "object") {
    throw new TypeError("PqProvider must be an object implementing ML-KEM-768 and ML-DSA-65.");
  }
  if (provider.suite !== PQC_SUITE_VERSION || provider.mlKem !== "ML-KEM-768" || provider.mlDsa !== "ML-DSA-65") {
    throw new Error("PqProvider must explicitly declare ML-KEM-768 and ML-DSA-65 support (no classical downgrade).");
  }
  for (const method of REQUIRED_PQ_METHODS) {
    if (typeof provider[method] !== "function") {
      throw new TypeError(`PqProvider missing required method: ${method}`);
    }
  }
  activePqProvider = provider;
}

export function isPqAvailable() {
  return activePqProvider !== null;
}

export function getPqStatus() {
  if (!activePqProvider) {
    return {
      available: false,
      suite: PQC_SUITE_VERSION,
      reason: "No ML-KEM-768 / ML-DSA-65 WebAssembly provider loaded. E2EE operations fail closed.",
    };
  }
  return {
    available: true,
    suite: PQC_SUITE_VERSION,
    mlKem: activePqProvider.mlKem ?? "ML-KEM-768",
    mlDsa: activePqProvider.mlDsa ?? "ML-DSA-65",
  };
}

export function requirePqProvider() {
  if (!activePqProvider) {
    throw new PqProviderUnavailableError();
  }
  return activePqProvider;
}

export async function pqKemKeypair() {
  return requirePqProvider().kemKeypair();
}

export async function pqKemEncapsulate(recipientPub) {
  return requirePqProvider().kemEncapsulate(recipientPub);
}

export async function pqKemDecapsulate(ciphertext, secretKey, recipientPub = null) {
  const provider = requirePqProvider();
  if (recipientPub !== null && recipientPub !== undefined) {
    return provider.kemDecapsulate(ciphertext, secretKey, recipientPub);
  }
  return provider.kemDecapsulate(ciphertext, secretKey);
}

export async function pqSigKeypair() {
  return requirePqProvider().sigKeypair();
}

export async function pqSigSign(message, secretKey) {
  return requirePqProvider().sigSign(message, secretKey);
}

export async function pqSigVerify(message, signature, publicKey) {
  return requirePqProvider().sigVerify(message, signature, publicKey);
}

export async function pqArgon2id(passwordBytes, saltBytes, params = {}) {
  const provider = requirePqProvider();
  if (typeof provider.argon2id !== "function") {
    throw new PqProviderUnavailableError(
      "Active post-quantum provider does not implement Argon2id KDF.",
    );
  }
  return provider.argon2id(passwordBytes, saltBytes, params);
}

export async function computeSafetyFingerprint(localPubBytes, remotePubBytes) {
  const a = typeof localPubBytes === "string" ? fromBase64(localPubBytes) : localPubBytes;
  const b = typeof remotePubBytes === "string" ? fromBase64(remotePubBytes) : remotePubBytes;
  const pair = [toHex(a), toHex(b)].sort();
  const digestHex = await sha384Hex(`campfire:safety-number:v1:${pair[0]}:${pair[1]}`);
  return formatFingerprint(digestHex);
}
