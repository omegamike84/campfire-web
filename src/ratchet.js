/**
 * Phase 14.5 Post-Quantum Ratchets for Campfire Web (portable ES module).
 *
 * Implements the locked Phase 14.5 normative protocol matching
 * `campfire-sdk/vectors/pqc_ratchet_v1_vectors.json` byte-for-byte:
 * - Sender-chain symmetric HKDF-SHA384 ratchet (`SenderChainRatchet`)
 *   with bounded skipped-key cache (`MAX_SKIPPED_CHAIN_KEYS = 256`) and
 *   immediate `.fill(0)` zeroization.
 * - Prekey signing payload builder (`buildPrekeySigPayload`, `PREKEY_SIG_DOMAIN`).
 * - PQXDH shared-secret derivation (`derivePqxdhSk`).
 * - SPQR Double Ratchet step primitives (`spqrDhRatchetStep`, `spqrPqRatchetStep`,
 *   `spqrChainStep`) with `SPQR_KEM_INTERVAL = 16`.
 * - Disappearing-message retention TTL options & validation helpers.
 *
 * Uses WebCrypto (`globalThis.crypto.subtle`) for `HKDF-SHA384`, `X25519`, and
 * `AES-256-GCM`, plus a pluggable post-quantum provider interface (fail-closed).
 * Zero Node-only imports, zero DOM sinks, zero hardcoded hex literals.
 */

import {
  isPqAvailable,
  pqKemDecapsulate,
  pqKemEncapsulate,
  pqKemKeypair,
} from "./crypto.js";

export const PQC_RATCHET_PROTOCOL = "campfire-pqc-ratchet-v1";
export const SENDER_CHAIN_INIT_PREFIX = "campfire-sender-chain-v1|";
export const MSG_RATCHET_STEP_INFO = "campfire-msg-ratchet-v1";
export const MSG_RATCHET_AAD_PREFIX = "campfire-msg-ratchet-aad-v1|";
export const MAX_SKIPPED_CHAIN_KEYS = 256;

export const PREKEY_SIG_DOMAIN = "campfire-prekey-sig-v1|";
export const PQXDH_SALT = "campfire-pqxdh-v1";

export const SPQR_DH_RATCHET_INFO = "campfire-dm-dh-ratchet-v1";
export const SPQR_PQ_RATCHET_INFO = "campfire-dm-pq-ratchet-v1";
export const SPQR_CHAIN_STEP_INFO = "campfire-dm-chain-v1";
export const SPQR_KEM_INTERVAL = 16;
export const SPQR_AAD_PREFIX = "campfire-dm-ratchet-aad-v1|";

export const MIN_DISAPPEARING_TTL_SECONDS = 300;
export const MAX_DISAPPEARING_TTL_SECONDS = 2592000;

export const DISAPPEARING_TTL_OPTIONS = Object.freeze([
  Object.freeze({ value: null, label: "Off" }),
  Object.freeze({ value: 300, label: "5m" }),
  Object.freeze({ value: 3600, label: "1h" }),
  Object.freeze({ value: 86400, label: "24h" }),
  Object.freeze({ value: 604800, label: "7d" }),
  Object.freeze({ value: 2592000, label: "30d" }),
]);

const KEY_LEN = 32;
const NONCE_LEN = 12;
const X25519_KEY_LEN = 32;
const MLKEM768_PUB_LEN = 1184;
const MLKEM768_SS_LEN = 32;
const ZERO_X25519 = new Uint8Array(X25519_KEY_LEN);
// DER PKCS#8 prefix for a raw 32-byte X25519 private key (decimal bytes; RFC 8410).
const X25519_PKCS8_PREFIX = new Uint8Array([
  48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 110, 4, 34, 4, 32,
]);
const BASE64_CHUNK = 32768;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export class RatchetError extends Error {
  constructor(message) {
    super(message);
    this.name = "RatchetError";
  }
}

export class SkippedKeyLimitError extends RatchetError {
  constructor(message) {
    super(message);
    this.name = "SkippedKeyLimitError";
  }
}

export class ReplayOrExpiredKeyError extends RatchetError {
  constructor(message) {
    super(message);
    this.name = "ReplayOrExpiredKeyError";
  }
}

export class RatchetPqUnavailableError extends RatchetError {
  constructor(
    message = "Post-quantum provider is required for ML-KEM / hybrid signature ratchet operations.",
  ) {
    super(message);
    this.name = "RatchetPqUnavailableError";
  }
}

// ---------------------------------------------------------------------------
// Pluggable PQ Provider (fail-closed)
// ---------------------------------------------------------------------------

let activeRatchetPqProvider = null;

export function setRatchetPqProvider(provider) {
  if (provider === null) {
    activeRatchetPqProvider = null;
    return;
  }
  if (typeof provider !== "object") {
    throw new TypeError("Ratchet PQ provider must be an object or null.");
  }
  const required = [
    "mlkemKeygen",
    "mlkemEncapsulate",
    "mlkemDecapsulate",
    "hybridSign",
    "hybridVerify",
  ];
  for (const method of required) {
    if (typeof provider[method] !== "function") {
      throw new TypeError(`Ratchet PQ provider missing required method: ${method}`);
    }
  }
  activeRatchetPqProvider = provider;
}

export function getRatchetPqProvider() {
  return activeRatchetPqProvider;
}

export function requireRatchetPqProvider() {
  if (!activeRatchetPqProvider) {
    throw new RatchetPqUnavailableError();
  }
  return activeRatchetPqProvider;
}

// ---------------------------------------------------------------------------
// Disappearing Message TTL Helpers
// ---------------------------------------------------------------------------

export function normalizeDisappearingTtl(value) {
  if (value === null || value === undefined || value === "" || value === "off") {
    return null;
  }
  const num = typeof value === "number" ? value : Number(String(value).trim());
  if (
    !Number.isInteger(num) ||
    num < MIN_DISAPPEARING_TTL_SECONDS ||
    num > MAX_DISAPPEARING_TTL_SECONDS
  ) {
    throw new RangeError(
      `Disappearing TTL must be null or an integer between ${MIN_DISAPPEARING_TTL_SECONDS} and ${MAX_DISAPPEARING_TTL_SECONDS} seconds.`,
    );
  }
  return num;
}

export function formatDisappearingTtlLabel(seconds) {
  if (seconds === null || seconds === undefined) return "Off";
  const found = DISAPPEARING_TTL_OPTIONS.find((opt) => opt.value === seconds);
  if (found) return found.label;
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds <= 0) return "Off";
  if (seconds % 86400 === 0) return `${seconds / 86400}d`;
  if (seconds % 3600 === 0) return `${seconds / 3600}h`;
  if (seconds % 60 === 0) return `${seconds / 60}m`;
  return `${seconds}s`;
}

// ---------------------------------------------------------------------------
// Internal Byte & WebCrypto Helpers
// ---------------------------------------------------------------------------

function getSubtle() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new RatchetError("WebCrypto SubtleCrypto is unavailable in this runtime.");
  }
  return subtle;
}

function utf8Encode(str) {
  return textEncoder.encode(String(str));
}

function zeroize(buf) {
  if (buf instanceof Uint8Array && buf.byteLength > 0) {
    buf.fill(0);
  }
}

function cloneBytes(bytes) {
  const out = new Uint8Array(bytes.byteLength);
  out.set(bytes);
  return out;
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

function toArrayBuffer(view) {
  const copy = new Uint8Array(view.byteLength);
  copy.set(view);
  return copy.buffer;
}

function isAllZero(bytes) {
  let acc = 0;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    acc |= bytes[i];
  }
  return acc === 0;
}

function requireBytes(value, expectedLen, name) {
  if (!(value instanceof Uint8Array) || value.byteLength !== expectedLen) {
    const got = value instanceof Uint8Array ? value.byteLength : typeof value;
    throw new RatchetError(`${name} must be ${expectedLen} bytes, got ${got}`);
  }
  return value;
}

function strictInt(value, name, minValue = 0) {
  if (typeof value !== "number" || !Number.isInteger(value) || value < minValue) {
    throw new RatchetError(`${name} must be an integer >= ${minValue}, got ${String(value)}`);
  }
  return value;
}

function normId(value, name, allowEmpty = false) {
  if (typeof value !== "string") {
    throw new RatchetError(`${name} must be a string`);
  }
  if (value.includes("|")) {
    throw new RatchetError(`${name} must not contain '|'`);
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 32 || code === 127) {
      throw new RatchetError(`${name} must not contain control characters`);
    }
  }
  const norm = value.trim().toLowerCase();
  if (!allowEmpty && !norm) {
    throw new RatchetError(`${name} must be non-empty`);
  }
  return norm;
}

function encodeBase64(bytes) {
  const chunks = [];
  for (let i = 0; i < bytes.length; i += BASE64_CHUNK) {
    chunks.push(String.fromCharCode.apply(null, bytes.subarray(i, i + BASE64_CHUNK)));
  }
  return btoa(chunks.join(""));
}

function decodeBase64(b64, expectedLen, name) {
  if (typeof b64 !== "string" || !b64) {
    throw new RatchetError(`${name} must be a non-empty base64 string`);
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  if (out.byteLength !== expectedLen) {
    zeroize(out);
    throw new RatchetError(`${name} must decode to ${expectedLen} bytes, got ${out.byteLength}`);
  }
  return out;
}

async function hkdfSha384(ikm, salt, info, length) {
  if (!(ikm instanceof Uint8Array) || ikm.byteLength === 0) {
    throw new RatchetError("HKDF IKM must be non-empty Uint8Array");
  }
  if (!Number.isInteger(length) || length <= 0 || length > 255 * 48) {
    throw new RatchetError(`Invalid HKDF-SHA384 output length: ${length}`);
  }
  const saltBytes = salt instanceof Uint8Array ? salt : utf8Encode(salt ?? "");
  const infoBytes = info instanceof Uint8Array ? info : utf8Encode(info ?? "");
  const subtle = getSubtle();
  const key = await subtle.importKey("raw", toArrayBuffer(ikm), "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-384",
      salt: toArrayBuffer(saltBytes),
      info: toArrayBuffer(infoBytes),
    },
    key,
    length * 8,
  );
  return new Uint8Array(bits);
}

async function aeadEncrypt(keyBytes, nonce, plaintext, aad) {
  const subtle = getSubtle();
  const cryptoKey = await subtle.importKey(
    "raw",
    toArrayBuffer(keyBytes),
    { name: "AES-GCM" },
    false,
    ["encrypt"],
  );
  const ptBytes = typeof plaintext === "string" ? utf8Encode(plaintext) : plaintext;
  const ct = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(nonce),
      additionalData: toArrayBuffer(aad),
      tagLength: 128,
    },
    cryptoKey,
    toArrayBuffer(ptBytes),
  );
  return new Uint8Array(ct);
}

async function aeadDecrypt(keyBytes, nonce, ciphertext, aad) {
  const subtle = getSubtle();
  const cryptoKey = await subtle.importKey(
    "raw",
    toArrayBuffer(keyBytes),
    { name: "AES-GCM" },
    false,
    ["decrypt"],
  );
  try {
    const pt = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(nonce),
        additionalData: toArrayBuffer(aad),
        tagLength: 128,
      },
      cryptoKey,
      toArrayBuffer(ciphertext),
    );
    return new Uint8Array(pt);
  } catch {
    throw new RatchetError("AEAD authentication failed");
  }
}

// ---------------------------------------------------------------------------
// WebCrypto X25519 Primitives
// ---------------------------------------------------------------------------

export async function x25519Keygen() {
  const subtle = getSubtle();
  const kp = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const publicKey = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
  const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", kp.privateKey));
  const privateKey = cloneBytes(pkcs8.subarray(pkcs8.byteLength - X25519_KEY_LEN));
  zeroize(pkcs8);
  return { publicKey, privateKey };
}

export async function x25519Dh(privBytes, peerPubBytes) {
  requireBytes(privBytes, X25519_KEY_LEN, "x25519_priv");
  requireBytes(peerPubBytes, X25519_KEY_LEN, "x25519_pub");
  const subtle = getSubtle();
  const pkcs8 = concatBytes(X25519_PKCS8_PREFIX, privBytes);
  let privKey;
  let pubKey;
  try {
    privKey = await subtle.importKey("pkcs8", toArrayBuffer(pkcs8), { name: "X25519" }, false, [
      "deriveBits",
    ]);
    pubKey = await subtle.importKey(
      "raw",
      toArrayBuffer(peerPubBytes),
      { name: "X25519" },
      false,
      [],
    );
  } finally {
    zeroize(pkcs8);
  }
  const bits = new Uint8Array(
    await subtle.deriveBits({ name: "X25519", public: pubKey }, privKey, 256),
  );
  if (bits.byteLength !== ZERO_X25519.byteLength || isAllZero(bits)) {
    zeroize(bits);
    throw new RatchetError("Rejected all-zero X25519 shared secret (RFC 7748 Section 6.1)");
  }
  return bits;
}

// ---------------------------------------------------------------------------
// Normative Phase 14.5 Derivations (pqc_ratchet_v1_vectors.json)
// ---------------------------------------------------------------------------

export function buildSenderChainInfo(channelId, epoch, senderDeviceId) {
  const ep = strictInt(epoch, "epoch", 1);
  const ch = normId(channelId, "channel_id");
  const dev = normId(senderDeviceId, "sender_device_id");
  return concatBytes(utf8Encode(SENDER_CHAIN_INIT_PREFIX), utf8Encode(`${ch}|${ep}|${dev}`));
}

export async function deriveSenderChainKey0(cek, channelId, epoch, senderDeviceId) {
  requireBytes(cek, KEY_LEN, "cek");
  const info = buildSenderChainInfo(channelId, epoch, senderDeviceId);
  return hkdfSha384(cek, new Uint8Array(0), info, KEY_LEN);
}

export async function msgRatchetStep(chainKey) {
  requireBytes(chainKey, KEY_LEN, "chain_key");
  const okm = await hkdfSha384(
    chainKey,
    new Uint8Array(0),
    utf8Encode(MSG_RATCHET_STEP_INFO),
    KEY_LEN * 2,
  );
  try {
    return {
      nextChainKey: cloneBytes(okm.subarray(0, KEY_LEN)),
      messageKey: cloneBytes(okm.subarray(KEY_LEN, KEY_LEN * 2)),
    };
  } finally {
    zeroize(okm);
  }
}

export function buildMsgRatchetAad(
  channelId,
  objUuid,
  authorId,
  epoch,
  senderDeviceId,
  chainIndex,
  replyToId = null,
) {
  const ep = strictInt(epoch, "epoch", 1);
  const idx = strictInt(chainIndex, "chain_index", 0);
  const ch = normId(channelId, "channel_id");
  const obj = normId(objUuid, "obj_uuid");
  const auth = normId(authorId, "author_id");
  const dev = normId(senderDeviceId, "sender_device_id");
  const rep = replyToId ? normId(replyToId, "reply_to_id", true) : "";
  return concatBytes(
    utf8Encode(MSG_RATCHET_AAD_PREFIX),
    utf8Encode(`${ch}|${obj}|${auth}|${ep}|${dev}|${idx}|${rep}`),
  );
}

export function buildPrekeySigPayload(deviceId, signedPrekeyId, spkX25519Pub, spkMlkemPub) {
  const dev = normId(deviceId, "device_id");
  const spkId = strictInt(signedPrekeyId, "signed_prekey_id", 0);
  requireBytes(spkX25519Pub, X25519_KEY_LEN, "spk_x25519_pub");
  requireBytes(spkMlkemPub, MLKEM768_PUB_LEN, "spk_mlkem_pub");
  return concatBytes(utf8Encode(`${dev}|${spkId}|`), spkX25519Pub, spkMlkemPub);
}

export function buildPrekeySigningInput(deviceId, signedPrekeyId, spkX25519Pub, spkMlkemPub) {
  return concatBytes(
    utf8Encode(PREKEY_SIG_DOMAIN),
    buildPrekeySigPayload(deviceId, signedPrekeyId, spkX25519Pub, spkMlkemPub),
  );
}

export async function derivePqxdhSk({
  dhEkSpk,
  dhIkSpk,
  kemSsSpk,
  dmId,
  initDeviceId,
  respDeviceId,
  dhEkOpk = null,
  kemSsOpk = null,
} = {}) {
  requireBytes(dhEkSpk, X25519_KEY_LEN, "dh_ek_spk");
  requireBytes(dhIkSpk, X25519_KEY_LEN, "dh_ik_spk");
  requireBytes(kemSsSpk, MLKEM768_SS_LEN, "kem_ss_spk");
  if (isAllZero(dhEkSpk) || isAllZero(dhIkSpk)) {
    throw new RatchetError("Rejected all-zero X25519 shared secret in PQXDH");
  }
  const hasOpkDh = dhEkOpk !== undefined && dhEkOpk !== null;
  const hasOpkKem = kemSsOpk !== undefined && kemSsOpk !== null;
  if (hasOpkDh !== hasOpkKem) {
    throw new RatchetError("dhEkOpk and kemSsOpk must both be provided or both omitted");
  }
  let ikm;
  if (hasOpkDh && hasOpkKem) {
    requireBytes(dhEkOpk, X25519_KEY_LEN, "dh_ek_opk");
    if (isAllZero(dhEkOpk)) {
      throw new RatchetError("Rejected all-zero X25519 OPK shared secret in PQXDH");
    }
    requireBytes(kemSsOpk, MLKEM768_SS_LEN, "kem_ss_opk");
    ikm = concatBytes(dhEkSpk, dhIkSpk, kemSsSpk, dhEkOpk, kemSsOpk);
  } else {
    ikm = concatBytes(dhEkSpk, dhIkSpk, kemSsSpk);
  }
  const info = utf8Encode(
    `${normId(dmId, "dm_id")}|${normId(initDeviceId, "init_device_id")}|${normId(respDeviceId, "resp_device_id")}`,
  );
  try {
    return await hkdfSha384(ikm, utf8Encode(PQXDH_SALT), info, KEY_LEN);
  } finally {
    zeroize(ikm);
  }
}

export async function spqrDhRatchetStep(rootKey, x25519SharedSecret) {
  requireBytes(rootKey, KEY_LEN, "root_key");
  requireBytes(x25519SharedSecret, X25519_KEY_LEN, "x25519_dh");
  if (isAllZero(x25519SharedSecret)) {
    throw new RatchetError("Rejected all-zero X25519 shared secret in SPQR DH ratchet");
  }
  const ikm = concatBytes(rootKey, x25519SharedSecret);
  let okm = null;
  try {
    okm = await hkdfSha384(ikm, new Uint8Array(0), utf8Encode(SPQR_DH_RATCHET_INFO), KEY_LEN * 2);
    return {
      nextRootKey: cloneBytes(okm.subarray(0, KEY_LEN)),
      newChainKey: cloneBytes(okm.subarray(KEY_LEN, KEY_LEN * 2)),
    };
  } finally {
    zeroize(ikm);
    if (okm) zeroize(okm);
  }
}

export async function spqrPqRatchetStep(rootKey, kemSs) {
  requireBytes(rootKey, KEY_LEN, "root_key");
  requireBytes(kemSs, MLKEM768_SS_LEN, "kem_ss");
  const ikm = concatBytes(rootKey, kemSs);
  let okm = null;
  try {
    okm = await hkdfSha384(ikm, new Uint8Array(0), utf8Encode(SPQR_PQ_RATCHET_INFO), KEY_LEN * 2);
    return {
      nextRootKey: cloneBytes(okm.subarray(0, KEY_LEN)),
      newChainKey: cloneBytes(okm.subarray(KEY_LEN, KEY_LEN * 2)),
    };
  } finally {
    zeroize(ikm);
    if (okm) zeroize(okm);
  }
}

export async function spqrChainStep(chainKey) {
  requireBytes(chainKey, KEY_LEN, "chain_key");
  const okm = await hkdfSha384(
    chainKey,
    new Uint8Array(0),
    utf8Encode(SPQR_CHAIN_STEP_INFO),
    KEY_LEN * 2,
  );
  try {
    return {
      nextChainKey: cloneBytes(okm.subarray(0, KEY_LEN)),
      messageKey: cloneBytes(okm.subarray(KEY_LEN, KEY_LEN * 2)),
    };
  } finally {
    zeroize(okm);
  }
}

// ---------------------------------------------------------------------------
// SenderChainRatchet (PQ-Megolm Per-Sender Symmetric Ratchet)
// ---------------------------------------------------------------------------

export class SenderChainRatchet {
  constructor(
    chainKey,
    channelId,
    epoch,
    senderDeviceId,
    { nextIndex = 0, skippedKeys = null } = {},
  ) {
    this._chainKey = cloneBytes(requireBytes(chainKey, KEY_LEN, "chain_key"));
    this.channelId = normId(channelId, "channel_id");
    this.epoch = strictInt(epoch, "epoch", 1);
    this.senderDeviceId = normId(senderDeviceId, "sender_device_id");
    this.nextIndex = strictInt(nextIndex, "next_index", 0);
    this._skippedKeys = new Map();
    this._wiped = false;

    if (skippedKeys) {
      const entries =
        skippedKeys instanceof Map
          ? [...skippedKeys.entries()]
          : Object.entries(skippedKeys).map(([k, v]) => [Number.parseInt(k, 10), v]);
      if (entries.length > MAX_SKIPPED_CHAIN_KEYS) {
        zeroize(this._chainKey);
        throw new SkippedKeyLimitError(
          `skippedKeys count ${entries.length} exceeds MAX_SKIPPED_CHAIN_KEYS (${MAX_SKIPPED_CHAIN_KEYS})`,
        );
      }
      for (const [idx, keyBytes] of entries) {
        const normIdx = strictInt(idx, "skipped_key_index", 0);
        if (normIdx >= this.nextIndex) {
          this.wipe();
          throw new RatchetError(
            `skipped_key index ${normIdx} must be < nextIndex (${this.nextIndex})`,
          );
        }
        this._skippedKeys.set(
          normIdx,
          cloneBytes(requireBytes(keyBytes, KEY_LEN, "skipped_message_key")),
        );
      }
    }
  }

  static async fromCek(cek, channelId, epoch, senderDeviceId) {
    const ck0 = await deriveSenderChainKey0(cek, channelId, epoch, senderDeviceId);
    try {
      return new SenderChainRatchet(ck0, channelId, epoch, senderDeviceId, { nextIndex: 0 });
    } finally {
      zeroize(ck0);
    }
  }

  static fromChainKey(chainKey, channelId, epoch, senderDeviceId, nextIndex = 0) {
    return new SenderChainRatchet(chainKey, channelId, epoch, senderDeviceId, { nextIndex });
  }

  _ensureAlive() {
    if (this._wiped) {
      throw new RatchetError("SenderChainRatchet has been wiped");
    }
  }

  get skippedKeyCount() {
    return this._skippedKeys.size;
  }

  chainKeySnapshot() {
    this._ensureAlive();
    return cloneBytes(this._chainKey);
  }

  async encryptNext(objUuid, authorId, plaintext, { replyToId = null, nonce = null } = {}) {
    this._ensureAlive();
    const idx = this.nextIndex;
    const aad = buildMsgRatchetAad(
      this.channelId,
      objUuid,
      authorId,
      this.epoch,
      this.senderDeviceId,
      idx,
      replyToId,
    );
    const iv = nonce
      ? cloneBytes(requireBytes(nonce, NONCE_LEN, "nonce"))
      : globalThis.crypto.getRandomValues(new Uint8Array(NONCE_LEN));
    const { nextChainKey, messageKey } = await msgRatchetStep(this._chainKey);
    try {
      const ciphertext = await aeadEncrypt(messageKey, iv, plaintext, aad);
      zeroize(this._chainKey);
      this._chainKey = nextChainKey;
      this.nextIndex = idx + 1;
      return {
        channelId: this.channelId,
        epoch: this.epoch,
        senderDeviceId: this.senderDeviceId,
        chainIndex: idx,
        nonce: iv,
        ciphertext,
        aad,
      };
    } catch (err) {
      zeroize(nextChainKey);
      throw err;
    } finally {
      zeroize(messageKey);
    }
  }

  async decryptAt(chainIndex, objUuid, authorId, nonce, ciphertext, { replyToId = null } = {}) {
    this._ensureAlive();
    const idx = strictInt(chainIndex, "chain_index", 0);
    requireBytes(nonce, NONCE_LEN, "nonce");
    const aad = buildMsgRatchetAad(
      this.channelId,
      objUuid,
      authorId,
      this.epoch,
      this.senderDeviceId,
      idx,
      replyToId,
    );

    const cached = this._skippedKeys.get(idx);
    if (cached) {
      const plaintext = await aeadDecrypt(cached, nonce, ciphertext, aad);
      this._skippedKeys.delete(idx);
      zeroize(cached);
      return plaintext;
    }

    if (idx < this.nextIndex) {
      throw new ReplayOrExpiredKeyError(
        `Chain index ${idx} is behind current nextIndex ${this.nextIndex} and not cached`,
      );
    }

    const skipCount = idx - this.nextIndex;
    if (skipCount > MAX_SKIPPED_CHAIN_KEYS) {
      throw new SkippedKeyLimitError(
        `Cannot skip ${skipCount} keys (max ${MAX_SKIPPED_CHAIN_KEYS})`,
      );
    }

    let tempCk = cloneBytes(this._chainKey);
    const tempSkipped = new Map();
    let targetMk = null;
    try {
      for (let cursor = this.nextIndex; cursor <= idx; cursor += 1) {
        const step = await msgRatchetStep(tempCk);
        zeroize(tempCk);
        tempCk = step.nextChainKey;
        if (cursor < idx) {
          tempSkipped.set(cursor, step.messageKey);
        } else {
          targetMk = step.messageKey;
        }
      }
      const plaintext = await aeadDecrypt(targetMk, nonce, ciphertext, aad);
      zeroize(this._chainKey);
      this._chainKey = cloneBytes(tempCk);
      this.nextIndex = idx + 1;
      for (const [sIdx, sKey] of tempSkipped.entries()) {
        this._skippedKeys.set(sIdx, sKey);
      }
      tempSkipped.clear();
      while (this._skippedKeys.size > MAX_SKIPPED_CHAIN_KEYS) {
        let oldest = Infinity;
        for (const k of this._skippedKeys.keys()) {
          if (k < oldest) oldest = k;
        }
        const evicted = this._skippedKeys.get(oldest);
        this._skippedKeys.delete(oldest);
        if (evicted) zeroize(evicted);
      }
      return plaintext;
    } finally {
      if (targetMk) zeroize(targetMk);
      zeroize(tempCk);
      for (const v of tempSkipped.values()) zeroize(v);
      tempSkipped.clear();
    }
  }

  exportState() {
    this._ensureAlive();
    const skipped = Object.create(null);
    const keys = [...this._skippedKeys.keys()].sort((a, b) => a - b);
    for (const k of keys) {
      skipped[String(k)] = encodeBase64(this._skippedKeys.get(k));
    }
    return {
      channel_id: this.channelId,
      epoch: this.epoch,
      sender_device_id: this.senderDeviceId,
      next_index: this.nextIndex,
      chain_key: encodeBase64(this._chainKey),
      skipped_keys: skipped,
    };
  }

  static importState(state) {
    if (!state || typeof state !== "object") {
      throw new RatchetError("Invalid SenderChainRatchet state object");
    }
    const rawSkipped = state.skipped_keys && typeof state.skipped_keys === "object"
      ? state.skipped_keys
      : {};
    const skipped = new Map();
    for (const [k, v] of Object.entries(rawSkipped)) {
      skipped.set(Number.parseInt(k, 10), decodeBase64(v, KEY_LEN, `skipped_keys[${k}]`));
    }
    return new SenderChainRatchet(
      decodeBase64(state.chain_key, KEY_LEN, "chain_key"),
      String(state.channel_id),
      Number(state.epoch),
      String(state.sender_device_id),
      { nextIndex: Number(state.next_index), skippedKeys: skipped },
    );
  }

  wipe() {
    zeroize(this._chainKey);
    for (const v of this._skippedKeys.values()) {
      zeroize(v);
    }
    this._skippedKeys.clear();
    this._wiped = true;
  }
}

export function decodeRatchetPlaintext(bytes) {
  return textDecoder.decode(bytes);
}

// ---------------------------------------------------------------------------
// SpqrDoubleRatchet (1:1 DM Hybrid X25519 + ML-KEM-768 Double Ratchet)
// ---------------------------------------------------------------------------

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function decodeBase64Any(b64, name) {
  if (typeof b64 !== "string" || !b64) {
    throw new RatchetError(`${name} must be a non-empty base64 string`);
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function isKemProviderAvailable() {
  return Boolean(activeRatchetPqProvider) || isPqAvailable();
}

async function spqrKemKeygen() {
  if (activeRatchetPqProvider) {
    const kp = await activeRatchetPqProvider.mlkemKeygen();
    return {
      publicKey: new Uint8Array(kp.publicKey ?? kp.pub),
      secretKey: new Uint8Array(kp.secretKey ?? kp.priv),
    };
  }
  if (isPqAvailable()) {
    const kp = await pqKemKeypair();
    return {
      publicKey: new Uint8Array(kp.publicKey),
      secretKey: new Uint8Array(kp.secretKey),
    };
  }
  throw new RatchetPqUnavailableError();
}

async function spqrKemEncapsulate(peerKemPub) {
  if (activeRatchetPqProvider) {
    const res = await activeRatchetPqProvider.mlkemEncapsulate(peerKemPub);
    return {
      ciphertext: new Uint8Array(res.ciphertext ?? res.ct),
      sharedSecret: new Uint8Array(res.sharedSecret ?? res.ss),
    };
  }
  if (isPqAvailable()) {
    const res = await pqKemEncapsulate(peerKemPub);
    return {
      ciphertext: new Uint8Array(res.ciphertext),
      sharedSecret: new Uint8Array(res.sharedSecret),
    };
  }
  throw new RatchetPqUnavailableError();
}

async function spqrKemDecapsulate(ciphertext, secretKey, publicKey = null) {
  if (activeRatchetPqProvider) {
    const ss = await activeRatchetPqProvider.mlkemDecapsulate(ciphertext, secretKey);
    return new Uint8Array(ss);
  }
  if (isPqAvailable()) {
    const ss = await pqKemDecapsulate(ciphertext, secretKey, publicKey);
    return new Uint8Array(ss);
  }
  throw new RatchetPqUnavailableError();
}

export async function buildSpqrAad(
  channelId,
  objUuid,
  authorId,
  epoch,
  senderDeviceId,
  chainIndex,
  dhPubB64,
  replyToId = null,
  {
    pn = 0,
    kemPubB64 = null,
    kemCiphertextB64 = null,
    pqAt = null,
  } = {},
) {
  const ch = normId(channelId, "channel_id");
  const obj = normId(objUuid, "obj_uuid");
  const auth = normId(authorId, "author_id");
  const ep = strictInt(epoch, "epoch", 1);
  const dev = normId(senderDeviceId, "sender_device_id");
  const idx = strictInt(chainIndex, "chain_index", 0);
  const dh = typeof dhPubB64 === "string" ? dhPubB64.trim() : "";
  if (!dh || dh.includes("|")) {
    throw new RatchetError("dh_pub_b64 must be a non-empty base64 string without '|'");
  }
  const pnVal = strictInt(pn ?? 0, "pn", 0);
  const pqAtStr =
    pqAt !== null && pqAt !== undefined ? String(strictInt(pqAt, "pq_at", 0)) : "";
  const normKemCtB64 =
    typeof kemCiphertextB64 === "string" && kemCiphertextB64.trim().length > 0
      ? kemCiphertextB64.trim()
      : "";
  const normKemPubB64 =
    typeof kemPubB64 === "string" && kemPubB64.trim().length > 0
      ? kemPubB64.trim()
      : "";
  const kemCtBytes = normKemCtB64
    ? decodeBase64Any(normKemCtB64, "kem_ciphertext_b64")
    : new Uint8Array(0);
  const kemPubBytes = normKemPubB64
    ? decodeBase64Any(normKemPubB64, "kem_pub_b64")
    : new Uint8Array(0);
  const extra = concatBytes(kemCtBytes, kemPubBytes);
  const digest = new Uint8Array(await getSubtle().digest("SHA-384", toArrayBuffer(extra)));
  const rep = replyToId ? normId(replyToId, "reply_to_id", true) : "";
  return concatBytes(
    utf8Encode(SPQR_AAD_PREFIX),
    utf8Encode(
      `${ch}|${obj}|${auth}|${ep}|${dev}|${idx}|${dh}|${pnVal}|${pqAtStr}|${bytesToHex(digest)}|${rep}`,
    ),
  );
}

export class SpqrDoubleRatchet {
  constructor({
    channelId,
    role = "initiator",
    rootKey,
    dhSendPriv,
    dhSendPub,
    dhRecvPub = null,
    sendChainKey = null,
    recvChainKey = null,
    kemSendPriv = null,
    kemSendPub = null,
    kemRecvPub = null,
    sendCount = 0,
    recvCount = 0,
    prevSendCount = 0,
    messagesSinceKem = 0,
    activeSendKemCtB64 = null,
    activeSendPqAt = null,
    recvPqAppliedAt = null,
    seenDhPubs = null,
    skippedKeys = null,
  } = {}) {
    this.channelId = normId(channelId, "channel_id");
    this.role = role === "responder" ? "responder" : "initiator";
    this._rootKey = cloneBytes(requireBytes(rootKey, KEY_LEN, "root_key"));
    this._dhSendPriv = cloneBytes(requireBytes(dhSendPriv, X25519_KEY_LEN, "dh_send_priv"));
    this._dhSendPub = cloneBytes(requireBytes(dhSendPub, X25519_KEY_LEN, "dh_send_pub"));
    this._dhRecvPub = dhRecvPub ? cloneBytes(requireBytes(dhRecvPub, X25519_KEY_LEN, "dh_recv_pub")) : null;
    this._sendChainKey = sendChainKey ? cloneBytes(requireBytes(sendChainKey, KEY_LEN, "send_chain_key")) : null;
    this._recvChainKey = recvChainKey ? cloneBytes(requireBytes(recvChainKey, KEY_LEN, "recv_chain_key")) : null;
    this._kemSendPriv = kemSendPriv instanceof Uint8Array ? cloneBytes(kemSendPriv) : null;
    this._kemSendPub = kemSendPub instanceof Uint8Array ? cloneBytes(kemSendPub) : null;
    this._kemRecvPub = kemRecvPub instanceof Uint8Array ? cloneBytes(kemRecvPub) : null;
    this.sendCount = strictInt(sendCount, "send_count", 0);
    this.recvCount = strictInt(recvCount, "recv_count", 0);
    this.prevSendCount = strictInt(prevSendCount, "prev_send_count", 0);
    this.messagesSinceKem = strictInt(messagesSinceKem, "messages_since_kem", 0);
    this._activeSendKemCtB64 = typeof activeSendKemCtB64 === "string" && activeSendKemCtB64 ? activeSendKemCtB64 : null;
    this._activeSendPqAt =
      Number.isInteger(activeSendPqAt) && activeSendPqAt >= 0 ? activeSendPqAt : null;
    this._recvPqAppliedAt =
      Number.isInteger(recvPqAppliedAt) && recvPqAppliedAt >= 0 ? recvPqAppliedAt : null;
    this._seenDhPubs = new Set(Array.isArray(seenDhPubs) ? seenDhPubs.map(String) : []);
    this._skippedKeys = new Map();
    this._wiped = false;

    if (skippedKeys) {
      const entries =
        skippedKeys instanceof Map
          ? [...skippedKeys.entries()]
          : Object.entries(skippedKeys);
      if (entries.length > MAX_SKIPPED_CHAIN_KEYS) {
        this.wipe();
        throw new SkippedKeyLimitError(
          `skippedKeys count ${entries.length} exceeds MAX_SKIPPED_CHAIN_KEYS (${MAX_SKIPPED_CHAIN_KEYS})`,
        );
      }
      for (const [k, v] of entries) {
        this._skippedKeys.set(String(k), cloneBytes(requireBytes(v, KEY_LEN, "skipped_message_key")));
      }
    }
  }

  static async initInitiator({
    channelId,
    sharedSecret,
    remoteDhPub,
    remoteKemPub = null,
    localDhKeypair = null,
    localKemKeypair = null,
  } = {}) {
    requireBytes(sharedSecret, KEY_LEN, "shared_secret");
    requireBytes(remoteDhPub, X25519_KEY_LEN, "remote_dh_pub");
    const dhKp = localDhKeypair ?? (await x25519Keygen());
    let kemKp = localKemKeypair ?? null;
    if (!kemKp && isKemProviderAvailable()) {
      kemKp = await spqrKemKeygen();
    }
    const dhOut = await x25519Dh(dhKp.privateKey, remoteDhPub);
    let step = null;
    try {
      step = await spqrDhRatchetStep(sharedSecret, dhOut);
      return new SpqrDoubleRatchet({
        channelId,
        role: "initiator",
        rootKey: step.nextRootKey,
        dhSendPriv: dhKp.privateKey,
        dhSendPub: dhKp.publicKey,
        dhRecvPub: remoteDhPub,
        sendChainKey: step.newChainKey,
        recvChainKey: null,
        kemSendPriv: kemKp?.secretKey ?? null,
        kemSendPub: kemKp?.publicKey ?? null,
        kemRecvPub: remoteKemPub ?? null,
      });
    } finally {
      zeroize(dhOut);
      if (step) {
        zeroize(step.nextRootKey);
        zeroize(step.newChainKey);
      }
      if (!localDhKeypair) zeroize(dhKp.privateKey);
      if (!localKemKeypair && kemKp?.secretKey) zeroize(kemKp.secretKey);
    }
  }

  static initResponder({
    channelId,
    sharedSecret,
    localDhPriv,
    localDhPub,
    localKemPriv = null,
    localKemPub = null,
  } = {}) {
    return new SpqrDoubleRatchet({
      channelId,
      role: "responder",
      rootKey: sharedSecret,
      dhSendPriv: localDhPriv,
      dhSendPub: localDhPub,
      dhRecvPub: null,
      sendChainKey: null,
      recvChainKey: null,
      kemSendPriv: localKemPriv,
      kemSendPub: localKemPub,
      kemRecvPub: null,
    });
  }

  _ensureAlive() {
    if (this._wiped) {
      throw new RatchetError("SpqrDoubleRatchet has been wiped");
    }
  }

  get canEncrypt() {
    return Boolean(!this._wiped && this._sendChainKey && this._dhRecvPub);
  }

  get skippedKeyCount() {
    return this._skippedKeys.size;
  }

  get localDhPub() {
    this._ensureAlive();
    return cloneBytes(this._dhSendPub);
  }

  get localKemPub() {
    this._ensureAlive();
    return this._kemSendPub ? cloneBytes(this._kemSendPub) : null;
  }

  _evictSkippedOverflow() {
    while (this._skippedKeys.size > MAX_SKIPPED_CHAIN_KEYS) {
      const oldestKey = this._skippedKeys.keys().next().value;
      if (oldestKey === undefined) break;
      const evicted = this._skippedKeys.get(oldestKey);
      this._skippedKeys.delete(oldestKey);
      if (evicted) zeroize(evicted);
    }
  }

  async encryptNext(
    objUuid,
    authorId,
    plaintext,
    {
      epoch = 1,
      senderDeviceId = "device",
      replyToId = null,
      nonce = null,
      forceKemStep = false,
    } = {},
  ) {
    this._ensureAlive();
    if (!this._sendChainKey || !this._dhRecvPub) {
      throw new RatchetError("SpqrDoubleRatchet sending chain is not initialized yet");
    }

    const idx = this.sendCount;
    const shouldKemStep = Boolean(
      (forceKemStep || this.messagesSinceKem >= SPQR_KEM_INTERVAL) &&
        this._kemRecvPub &&
        isKemProviderAvailable(),
    );

    let workingChainKey = cloneBytes(this._sendChainKey);
    let nextKemCtB64 = this._activeSendKemCtB64;
    let nextPqAt = this._activeSendPqAt;
    let nextMessagesSinceKem = this.messagesSinceKem;
    let pqResult = null;
    let kemSs = null;
    let chainStep = null;

    try {
      if (shouldKemStep) {
        const enc = await spqrKemEncapsulate(this._kemRecvPub);
        kemSs = enc.sharedSecret;
        pqResult = await spqrPqRatchetStep(workingChainKey, kemSs);
        zeroize(workingChainKey);
        workingChainKey = pqResult.newChainKey;
        zeroize(pqResult.nextRootKey);
        nextKemCtB64 = encodeBase64(enc.ciphertext);
        nextPqAt = idx;
        nextMessagesSinceKem = 0;
      }

      const dhPubB64 = encodeBase64(this._dhSendPub);
      const kemPubB64 = this._kemSendPub ? encodeBase64(this._kemSendPub) : null;
      const aad = await buildSpqrAad(
        this.channelId,
        objUuid,
        authorId,
        epoch,
        senderDeviceId,
        idx,
        dhPubB64,
        replyToId,
        {
          pn: this.prevSendCount,
          kemPubB64,
          kemCiphertextB64: nextKemCtB64,
          pqAt: nextPqAt,
        },
      );
      const iv = nonce
        ? cloneBytes(requireBytes(nonce, NONCE_LEN, "nonce"))
        : globalThis.crypto.getRandomValues(new Uint8Array(NONCE_LEN));

      chainStep = await spqrChainStep(workingChainKey);
      const ciphertext = await aeadEncrypt(chainStep.messageKey, iv, plaintext, aad);

      zeroize(this._sendChainKey);
      this._sendChainKey = chainStep.nextChainKey;
      chainStep.nextChainKey = null;
      this.sendCount = idx + 1;
      this.messagesSinceKem = shouldKemStep ? 1 : nextMessagesSinceKem + 1;
      this._activeSendKemCtB64 = nextKemCtB64;
      this._activeSendPqAt = nextPqAt;

      const ratchetHeader = {
        v: 1,
        dh_pub_b64: dhPubB64,
        pn: this.prevSendCount,
        kem_pub_b64: this._kemSendPub ? encodeBase64(this._kemSendPub) : null,
        kem_ciphertext_b64: nextKemCtB64,
        pq_at: nextPqAt,
      };
      return {
        channelId: this.channelId,
        chainIndex: idx,
        nonce: iv,
        ciphertext,
        aad,
        ratchetHeader,
      };
    } finally {
      zeroize(workingChainKey);
      if (kemSs) zeroize(kemSs);
      if (chainStep?.messageKey) zeroize(chainStep.messageKey);
      if (chainStep?.nextChainKey) zeroize(chainStep.nextChainKey);
    }
  }

  async decryptAt(
    chainIndex,
    objUuid,
    authorId,
    epoch,
    senderDeviceId,
    nonce,
    ciphertext,
    ratchetHeader,
    { replyToId = null } = {},
  ) {
    this._ensureAlive();
    const idx = strictInt(chainIndex, "chain_index", 0);
    requireBytes(nonce, NONCE_LEN, "nonce");
    if (!ratchetHeader || typeof ratchetHeader !== "object" || Array.isArray(ratchetHeader)) {
      throw new RatchetError("Invalid SPQR ratchet_header");
    }
    const dhPubB64 = typeof ratchetHeader.dh_pub_b64 === "string" ? ratchetHeader.dh_pub_b64.trim() : "";
    const remoteDhPub = decodeBase64(dhPubB64, X25519_KEY_LEN, "ratchet_header.dh_pub_b64");
    const remoteDhHex = bytesToHex(remoteDhPub);
    const pn = strictInt(ratchetHeader.pn ?? 0, "ratchet_header.pn", 0);
    const headerKemCtB64 =
      typeof ratchetHeader.kem_ciphertext_b64 === "string" && ratchetHeader.kem_ciphertext_b64.length > 0
        ? ratchetHeader.kem_ciphertext_b64.trim()
        : null;
    const headerKemPubB64 =
      typeof ratchetHeader.kem_pub_b64 === "string" && ratchetHeader.kem_pub_b64.length > 0
        ? ratchetHeader.kem_pub_b64.trim()
        : null;
    const headerPqAt =
      ratchetHeader.pq_at !== null && ratchetHeader.pq_at !== undefined
        ? strictInt(ratchetHeader.pq_at, "ratchet_header.pq_at", 0)
        : null;

    const aad = await buildSpqrAad(
      this.channelId,
      objUuid,
      authorId,
      epoch,
      senderDeviceId,
      idx,
      dhPubB64,
      replyToId,
      {
        pn,
        kemPubB64: headerKemPubB64,
        kemCiphertextB64: headerKemCtB64,
        pqAt: headerPqAt,
      },
    );

    // 1. Check skipped-key cache first (out-of-order delivery across current or previous chains).
    const skipMapKey = `${remoteDhHex}:${idx}`;
    const cachedMk = this._skippedKeys.get(skipMapKey);
    if (cachedMk) {
      const plaintext = await aeadDecrypt(cachedMk, nonce, ciphertext, aad);
      this._skippedKeys.delete(skipMapKey);
      zeroize(cachedMk);
      return plaintext;
    }

    const currentRecvHex = this._dhRecvPub ? bytesToHex(this._dhRecvPub) : null;
    const isNewDh = remoteDhHex !== currentRecvHex;

    if (isNewDh) {
      if (this._seenDhPubs.has(remoteDhHex)) {
        throw new ReplayOrExpiredKeyError(
          "Received message for an already-rotated SPQR ratchet key with no cached skipped key",
        );
      }

      // Stage old-chain skipped keys up to pn (do not mutate state until AEAD succeeds).
      const stagedOldSkipped = new Map();
      let oldTempCk = this._recvChainKey ? cloneBytes(this._recvChainKey) : null;
      let dhIn = null;
      let dhOut = null;
      let dhStep = null;
      let nextRootKey = null;
      let pqStep = null;
      let kemSs = null;
      let tempRecvCk = null;
      let newSendDh = null;
      let sendDhSecret = null;
      let sendDhStep = null;
      const stagedNewSkipped = new Map();
      let targetMk = null;
      let appliedPqAt = null;

      try {
        if (oldTempCk && currentRecvHex && pn > this.recvCount) {
          const oldSkip = pn - this.recvCount;
          if (oldSkip > MAX_SKIPPED_CHAIN_KEYS) {
            throw new SkippedKeyLimitError(
              `Cannot skip ${oldSkip} keys from previous chain (max ${MAX_SKIPPED_CHAIN_KEYS})`,
            );
          }
          for (let cursor = this.recvCount; cursor < pn; cursor += 1) {
            const st = await spqrChainStep(oldTempCk);
            zeroize(oldTempCk);
            oldTempCk = st.nextChainKey;
            stagedOldSkipped.set(`${currentRecvHex}:${cursor}`, st.messageKey);
          }
        }

        if (idx > MAX_SKIPPED_CHAIN_KEYS) {
          throw new SkippedKeyLimitError(
            `Cannot skip ${idx} keys in new chain (max ${MAX_SKIPPED_CHAIN_KEYS})`,
          );
        }

        dhIn = await x25519Dh(this._dhSendPriv, remoteDhPub);
        dhStep = await spqrDhRatchetStep(this._rootKey, dhIn);
        nextRootKey = dhStep.nextRootKey;
        tempRecvCk = dhStep.newChainKey;

        // If header carries a DH-turn PQ ciphertext (pq_at === null), mix into rootKey immediately.
        if (headerKemCtB64 && headerPqAt === null) {
          if (!this._kemSendPriv) {
            throw new RatchetError("Missing local KEM private key for SPQR PQ ratchet step");
          }
          const ctBytes = decodeBase64Any(headerKemCtB64, "ratchet_header.kem_ciphertext_b64");
          kemSs = await spqrKemDecapsulate(ctBytes, this._kemSendPriv, this._kemSendPub);
          pqStep = await spqrPqRatchetStep(nextRootKey, kemSs);
          zeroize(nextRootKey);
          zeroize(tempRecvCk);
          nextRootKey = pqStep.nextRootKey;
          tempRecvCk = pqStep.newChainKey;
          zeroize(kemSs);
          kemSs = null;
        }

        for (let cursor = 0; cursor <= idx; cursor += 1) {
          if (headerKemCtB64 && headerPqAt !== null && cursor === headerPqAt) {
            if (!this._kemSendPriv) {
              throw new RatchetError("Missing local KEM private key for SPQR mid-chain PQ step");
            }
            const ctBytes = decodeBase64Any(headerKemCtB64, "ratchet_header.kem_ciphertext_b64");
            kemSs = await spqrKemDecapsulate(ctBytes, this._kemSendPriv, this._kemSendPub);
            const midPq = await spqrPqRatchetStep(tempRecvCk, kemSs);
            zeroize(kemSs);
            kemSs = null;
            zeroize(tempRecvCk);
            zeroize(midPq.nextRootKey);
            tempRecvCk = midPq.newChainKey;
            appliedPqAt = cursor;
          }
          const st = await spqrChainStep(tempRecvCk);
          zeroize(tempRecvCk);
          tempRecvCk = st.nextChainKey;
          if (cursor < idx) {
            stagedNewSkipped.set(`${remoteDhHex}:${cursor}`, st.messageKey);
          } else {
            targetMk = st.messageKey;
          }
        }

        // Authenticate & decrypt BEFORE mutating ratchet state.
        const plaintext = await aeadDecrypt(targetMk, nonce, ciphertext, aad);

        // Rotate our sending DH pair for our next reply.
        newSendDh = await x25519Keygen();
        sendDhSecret = await x25519Dh(newSendDh.privateKey, remoteDhPub);
        sendDhStep = await spqrDhRatchetStep(nextRootKey, sendDhSecret);
        zeroize(nextRootKey);
        nextRootKey = null;

        // Commit new state atomically.
        if (currentRecvHex) {
          this._seenDhPubs.add(currentRecvHex);
        }
        zeroize(this._rootKey);
        this._rootKey = sendDhStep.nextRootKey;
        sendDhStep.nextRootKey = null;

        if (this._recvChainKey) zeroize(this._recvChainKey);
        this._recvChainKey = tempRecvCk;
        tempRecvCk = null;

        if (this._sendChainKey) zeroize(this._sendChainKey);
        this._sendChainKey = sendDhStep.newChainKey;
        sendDhStep.newChainKey = null;

        zeroize(this._dhSendPriv);
        this._dhSendPriv = newSendDh.privateKey;
        newSendDh.privateKey = null;
        this._dhSendPub = newSendDh.publicKey;
        this._dhRecvPub = cloneBytes(remoteDhPub);

        if (headerKemPubB64) {
          const peerKemPub = decodeBase64Any(headerKemPubB64, "ratchet_header.kem_pub_b64");
          if (this._kemRecvPub) zeroize(this._kemRecvPub);
          this._kemRecvPub = peerKemPub;
        }

        this.prevSendCount = this.sendCount;
        this.sendCount = 0;
        this.recvCount = idx + 1;
        this._activeSendKemCtB64 = null;
        this._activeSendPqAt = null;
        this._recvPqAppliedAt = appliedPqAt;

        for (const [k, v] of stagedOldSkipped.entries()) {
          this._skippedKeys.set(k, v);
        }
        stagedOldSkipped.clear();
        for (const [k, v] of stagedNewSkipped.entries()) {
          this._skippedKeys.set(k, v);
        }
        stagedNewSkipped.clear();
        this._evictSkippedOverflow();

        return plaintext;
      } finally {
        if (oldTempCk) zeroize(oldTempCk);
        if (dhIn) zeroize(dhIn);
        if (dhOut) zeroize(dhOut);
        if (kemSs) zeroize(kemSs);
        if (nextRootKey) zeroize(nextRootKey);
        if (tempRecvCk) zeroize(tempRecvCk);
        if (targetMk) zeroize(targetMk);
        if (sendDhSecret) zeroize(sendDhSecret);
        if (newSendDh?.privateKey) zeroize(newSendDh.privateKey);
        if (sendDhStep?.nextRootKey) zeroize(sendDhStep.nextRootKey);
        if (sendDhStep?.newChainKey) zeroize(sendDhStep.newChainKey);
        for (const v of stagedOldSkipped.values()) zeroize(v);
        for (const v of stagedNewSkipped.values()) zeroize(v);
        stagedOldSkipped.clear();
        stagedNewSkipped.clear();
      }
    }

    // 2. Same receiving DH key: step receiving chain forward.
    if (!this._recvChainKey) {
      throw new RatchetError("SpqrDoubleRatchet receiving chain is not initialized");
    }
    if (idx < this.recvCount) {
      throw new ReplayOrExpiredKeyError(
        `SPQR chain index ${idx} is behind recvCount ${this.recvCount} and not cached`,
      );
    }
    const skipCount = idx - this.recvCount;
    if (skipCount > MAX_SKIPPED_CHAIN_KEYS) {
      throw new SkippedKeyLimitError(
        `Cannot skip ${skipCount} keys (max ${MAX_SKIPPED_CHAIN_KEYS})`,
      );
    }

    let tempCk = cloneBytes(this._recvChainKey);
    const stagedSkipped = new Map();
    let targetMk = null;
    let kemSs = null;
    let appliedPqAt = this._recvPqAppliedAt;
    try {
      for (let cursor = this.recvCount; cursor <= idx; cursor += 1) {
        if (
          headerKemCtB64 &&
          headerPqAt !== null &&
          cursor === headerPqAt &&
          appliedPqAt !== cursor
        ) {
          if (!this._kemSendPriv) {
            throw new RatchetError("Missing local KEM private key for SPQR mid-chain PQ step");
          }
          const ctBytes = decodeBase64Any(headerKemCtB64, "ratchet_header.kem_ciphertext_b64");
          kemSs = await spqrKemDecapsulate(ctBytes, this._kemSendPriv, this._kemSendPub);
          const midPq = await spqrPqRatchetStep(tempCk, kemSs);
          zeroize(kemSs);
          kemSs = null;
          zeroize(tempCk);
          zeroize(midPq.nextRootKey);
          tempCk = midPq.newChainKey;
          appliedPqAt = cursor;
        }
        const st = await spqrChainStep(tempCk);
        zeroize(tempCk);
        tempCk = st.nextChainKey;
        if (cursor < idx) {
          stagedSkipped.set(`${remoteDhHex}:${cursor}`, st.messageKey);
        } else {
          targetMk = st.messageKey;
        }
      }

      const plaintext = await aeadDecrypt(targetMk, nonce, ciphertext, aad);

      zeroize(this._recvChainKey);
      this._recvChainKey = tempCk;
      tempCk = null;
      this.recvCount = idx + 1;
      this._recvPqAppliedAt = appliedPqAt;
      if (headerKemPubB64) {
        const peerKemPub = decodeBase64Any(headerKemPubB64, "ratchet_header.kem_pub_b64");
        if (this._kemRecvPub) zeroize(this._kemRecvPub);
        this._kemRecvPub = peerKemPub;
      }
      for (const [k, v] of stagedSkipped.entries()) {
        this._skippedKeys.set(k, v);
      }
      stagedSkipped.clear();
      this._evictSkippedOverflow();
      return plaintext;
    } finally {
      if (kemSs) zeroize(kemSs);
      if (targetMk) zeroize(targetMk);
      if (tempCk) zeroize(tempCk);
      for (const v of stagedSkipped.values()) zeroize(v);
      stagedSkipped.clear();
    }
  }

  exportState() {
    this._ensureAlive();
    const skipped = Object.create(null);
    for (const [k, v] of this._skippedKeys.entries()) {
      skipped[k] = encodeBase64(v);
    }
    return {
      v: 1,
      channel_id: this.channelId,
      role: this.role,
      root_key: encodeBase64(this._rootKey),
      dh_send_priv: encodeBase64(this._dhSendPriv),
      dh_send_pub: encodeBase64(this._dhSendPub),
      dh_recv_pub: this._dhRecvPub ? encodeBase64(this._dhRecvPub) : null,
      send_chain_key: this._sendChainKey ? encodeBase64(this._sendChainKey) : null,
      recv_chain_key: this._recvChainKey ? encodeBase64(this._recvChainKey) : null,
      kem_send_priv: this._kemSendPriv ? encodeBase64(this._kemSendPriv) : null,
      kem_send_pub: this._kemSendPub ? encodeBase64(this._kemSendPub) : null,
      kem_recv_pub: this._kemRecvPub ? encodeBase64(this._kemRecvPub) : null,
      send_count: this.sendCount,
      recv_count: this.recvCount,
      prev_send_count: this.prevSendCount,
      messages_since_kem: this.messagesSinceKem,
      active_send_kem_ct_b64: this._activeSendKemCtB64,
      active_send_pq_at: this._activeSendPqAt,
      recv_pq_applied_at: this._recvPqAppliedAt,
      seen_dh_pubs: [...this._seenDhPubs],
      skipped_keys: skipped,
    };
  }

  static importState(state) {
    if (!state || typeof state !== "object") {
      throw new RatchetError("Invalid SpqrDoubleRatchet state object");
    }
    const skipped = new Map();
    if (state.skipped_keys && typeof state.skipped_keys === "object") {
      for (const [k, v] of Object.entries(state.skipped_keys)) {
        skipped.set(k, decodeBase64(v, KEY_LEN, `skipped_keys[${k}]`));
      }
    }
    return new SpqrDoubleRatchet({
      channelId: String(state.channel_id),
      role: state.role === "responder" ? "responder" : "initiator",
      rootKey: decodeBase64(state.root_key, KEY_LEN, "root_key"),
      dhSendPriv: decodeBase64(state.dh_send_priv, X25519_KEY_LEN, "dh_send_priv"),
      dhSendPub: decodeBase64(state.dh_send_pub, X25519_KEY_LEN, "dh_send_pub"),
      dhRecvPub: state.dh_recv_pub
        ? decodeBase64(state.dh_recv_pub, X25519_KEY_LEN, "dh_recv_pub")
        : null,
      sendChainKey: state.send_chain_key
        ? decodeBase64(state.send_chain_key, KEY_LEN, "send_chain_key")
        : null,
      recvChainKey: state.recv_chain_key
        ? decodeBase64(state.recv_chain_key, KEY_LEN, "recv_chain_key")
        : null,
      kemSendPriv: state.kem_send_priv
        ? decodeBase64Any(state.kem_send_priv, "kem_send_priv")
        : null,
      kemSendPub: state.kem_send_pub
        ? decodeBase64Any(state.kem_send_pub, "kem_send_pub")
        : null,
      kemRecvPub: state.kem_recv_pub
        ? decodeBase64Any(state.kem_recv_pub, "kem_recv_pub")
        : null,
      sendCount: Number(state.send_count ?? 0),
      recvCount: Number(state.recv_count ?? 0),
      prevSendCount: Number(state.prev_send_count ?? 0),
      messagesSinceKem: Number(state.messages_since_kem ?? 0),
      activeSendKemCtB64: state.active_send_kem_ct_b64 ?? null,
      activeSendPqAt:
        Number.isInteger(state.active_send_pq_at) ? state.active_send_pq_at : null,
      recvPqAppliedAt:
        Number.isInteger(state.recv_pq_applied_at) ? state.recv_pq_applied_at : null,
      seenDhPubs: Array.isArray(state.seen_dh_pubs) ? state.seen_dh_pubs : [],
      skippedKeys: skipped,
    });
  }

  wipe() {
    zeroize(this._rootKey);
    zeroize(this._dhSendPriv);
    if (this._sendChainKey) zeroize(this._sendChainKey);
    if (this._recvChainKey) zeroize(this._recvChainKey);
    if (this._kemSendPriv) zeroize(this._kemSendPriv);
    this._sendChainKey = null;
    this._recvChainKey = null;
    this._kemSendPriv = null;
    for (const v of this._skippedKeys.values()) {
      zeroize(v);
    }
    this._skippedKeys.clear();
    this._wiped = true;
  }
}
