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
