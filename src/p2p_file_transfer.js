/**
 * Campfire E2EE WebRTC P2P Direct File Transfer (`campfire-p2p-file-v1`).
 *
 * Implements canonical domain separation, HKDF-SHA384 signaling key derivation,
 * fail-closed Hybrid PQ (`Ed25519 + ML-DSA-65`) signal verification BEFORE
 * AES-256-GCM decryption, `CFP2` framed 64 KiB chunking with SHA-384 verification,
 * zero-key cleanup via `zeroBytes()`, and native browser `RTCPeerConnection` +
 * `RTCDataChannel` transport with 256 KiB backpressure.
 *
 * SECURITY INVARIANTS:
 * - Zero external runtime dependencies.
 * - Zero third-party STUN/TURN defaults (`iceServers` defaults strictly to `[]`).
 * - Fail-closed: `sender_sig` MUST verify before decrypting any signaling frame.
 * - Keys are zeroed via `zeroBytes()` on completion, cancellation, or error.
 */

import {
  AES_IV_BYTES,
  AES_KEY_BYTES,
  aesGcmDecrypt,
  aesGcmEncrypt,
  getRandomBytes,
  hkdfSha384,
  pqSigSign,
  pqSigVerify,
  sha384Hex,
  utf8Encode,
  zeroBytes,
} from "./crypto.js";

export const P2P_SIG_DOMAIN = "campfire-p2p-sig-v1|";
export const P2P_SIGNAL_INFO_PREFIX = "campfire-p2p-signal-v1|";
export const P2P_SIGNAL_AAD_PREFIX = "campfire-p2p-signal-v1|";
export const P2P_CHUNK_MAGIC = new Uint8Array([0x43, 0x46, 0x50, 0x32]); // "CFP2"
export const P2P_CHUNK_AAD_PREFIX = "campfire-p2p-chunk-v1|";
export const P2P_CHUNK_HEADER_BYTES = 13; // 4B magic + 1B flags + 8B BE uint64
export const P2P_FLAG_DATA = 0;
export const P2P_FLAG_FINAL = 1;
export const P2P_DEFAULT_CHUNK_SIZE = 65536;
export const P2P_MAX_CHUNK_SIZE = 256 * 1024;
export const P2P_MAX_INCOMING_SIZE_BYTES = 512 * 1024 * 1024;
export const P2P_MIN_CIPHERTEXT_LEN = 16;
export const P2P_MAX_CIPHERTEXT_LEN = 32 * 1024;
export const P2P_MAX_BUFFERED_AMOUNT = 256 * 1024;
export const P2P_DATA_CHANNEL_LABEL = "campfire-p2p-file-v1";
export const FILE_AAD_PREFIX = "campfire-file-v1|";
export const PREVIEW_AAD_PREFIX = "campfire-file-preview-v1|";
export const HYBRID_SIG_LEN = 3373;

export const P2P_VALID_SIGNAL_TYPES = Object.freeze(
  new Set([
    "offer",
    "accept",
    "decline",
    "cancel",
    "sdp_offer",
    "sdp_answer",
    "ice_candidate",
  ]),
);

/**
 * Fail-closed check: returns `true` when DM metadata is missing, empty, or non-peered.
 */
export function isNonPeeredFederatedDm(dm) {
  if (!dm || typeof dm !== "object") return true;
  if (dm.is_peered_domain === false) return true;
  const tier = typeof dm.peer_trust_tier === "string" ? dm.peer_trust_tier.trim().toLowerCase() : "";
  if (tier === "constellation" || tier === "lease" || tier === "open") return true;
  if ((tier === "local" || tier === "peered") && dm.is_peered_domain !== false) return false;
  if (dm.is_peered_domain === true) return false;
  return true;
}

export function selectSafeIceConfig(iceServers, dm) {
  const clean = sanitizeIceServers(iceServers);
  if (!isNonPeeredFederatedDm(dm)) {
    return {
      mode: "direct",
      rtcConfig: { iceServers: clean, iceTransportPolicy: "all" },
      fallbackReason: null,
    };
  }
  const turnOnly = [];
  for (const entry of clean) {
    const raw = entry?.urls;
    const list =
      typeof raw === "string"
        ? [raw]
        : Array.isArray(raw)
          ? raw.filter((u) => typeof u === "string")
          : [];
    const filtered = list.filter((u) => /^turns?:/i.test(u.trim()));
    if (filtered.length > 0) {
      turnOnly.push({
        ...entry,
        urls: typeof raw === "string" ? filtered[0] : filtered,
      });
    }
  }
  if (turnOnly.length > 0) {
    return {
      mode: "relay_only",
      rtcConfig: { iceServers: turnOnly, iceTransportPolicy: "relay" },
      fallbackReason: null,
    };
  }
  return {
    mode: "blocked_no_turn",
    rtcConfig: null,
    fallbackReason: "non_peered_dm_requires_turn_relay",
  };
}

const AES_TAG_BYTES = 16;
const EMPTY_SALT = new Uint8Array(0);
const PIPE_BYTE = utf8Encode("|");
export const P2P_HEX_SHA384_RE = /^[0-9a-f]{96}$/;
const HEX_SHA384_LOWER_RE = P2P_HEX_SHA384_RE;
const FILENAME_STRIP_RE = /[\u0000-\u001f\u007f\u200e\u200f\u202a-\u202e\u2066-\u2069/\\]+/g;
const MAX_UINT64 = 0xffffffffffffffffn;

export function sanitizeFilename(raw, fallback = "download.bin") {
  const safeFallback =
    typeof fallback === "string" && fallback.trim() ? fallback.trim().slice(0, 255) : "download.bin";
  if (typeof raw !== "string") return safeFallback;
  let s = raw.replace(FILENAME_STRIP_RE, "");
  while (s.includes("..")) {
    s = s.replaceAll("..", "");
  }
  s = s.replace(/^[\s.]+/, "").trimEnd();
  if (s.length > 255) {
    s = s.slice(0, 255).replace(/^[\s.]+/, "").trimEnd();
  }
  return s || safeFallback;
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

function asUint8Array(value, label) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  throw new TypeError(`${label} must be a Uint8Array or ArrayBuffer.`);
}

function assertLowerNoPipe(value, fieldName) {
  const s = value === null || value === undefined ? "" : String(value).trim().toLowerCase();
  if (!s) {
    throw new Error(`${fieldName} must not be empty.`);
  }
  if (s.includes("|")) {
    throw new Error(`${fieldName} must not contain '|'.`);
  }
  return s;
}

function assertValidEpoch(epoch) {
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new RangeError(`epoch must be an integer >= 1, got ${epoch}.`);
  }
  return String(epoch);
}

function constantTimeStringEqual(a, b) {
  const sa = String(a ?? "");
  const sb = String(b ?? "");
  const len = Math.max(sa.length, sb.length);
  let diff = sa.length ^ sb.length;
  for (let i = 0; i < len; i += 1) {
    diff |= (i < sa.length ? sa.charCodeAt(i) : 0) ^ (i < sb.length ? sb.charCodeAt(i) : 0);
  }
  return diff === 0;
}

export async function deriveP2pSignalKey(cekBytes, dmId, epoch) {
  const cek = asUint8Array(cekBytes, "cekBytes");
  if (cek.byteLength !== AES_KEY_BYTES) {
    throw new RangeError(`CEK must be exactly ${AES_KEY_BYTES} bytes.`);
  }
  const dm = assertLowerNoPipe(dmId, "dmId");
  const ep = assertValidEpoch(epoch);
  return hkdfSha384(cek, EMPTY_SALT, `${P2P_SIGNAL_INFO_PREFIX}${dm}|${ep}`, AES_KEY_BYTES);
}

export function buildP2pSignalAad(dmId, transferId, senderUserId, epoch) {
  const dm = assertLowerNoPipe(dmId, "dmId");
  const tx = assertLowerNoPipe(transferId, "transferId");
  const sender = assertLowerNoPipe(senderUserId, "senderUserId");
  const ep = assertValidEpoch(epoch);
  return utf8Encode(`${P2P_SIGNAL_AAD_PREFIX}${dm}|${tx}|${sender}|${ep}`);
}

export function buildAttachmentAad(channelId, attachmentId, isPreview = false) {
  const ch = assertLowerNoPipe(channelId, "channelId");
  const att = assertLowerNoPipe(attachmentId, "attachmentId");
  const prefix = isPreview ? PREVIEW_AAD_PREFIX : FILE_AAD_PREFIX;
  return utf8Encode(`${prefix}${ch}|${att}`);
}

export async function encryptP2pSignal({
  cek,
  dmId,
  transferId,
  senderUserId,
  epoch,
  plaintext,
  senderIkSigPriv,
  nonce = null,
}) {
  const ptBytes = typeof plaintext === "string" ? utf8Encode(plaintext) : asUint8Array(plaintext, "plaintext");
  const maxPtLen = P2P_MAX_CIPHERTEXT_LEN - AES_TAG_BYTES;
  if (ptBytes.byteLength > maxPtLen) {
    throw new RangeError(`P2P signal plaintext exceeds maximum ${maxPtLen} bytes.`);
  }
  const iv = nonce !== null && nonce !== undefined ? asUint8Array(nonce, "nonce").slice() : getRandomBytes(AES_IV_BYTES);
  if (iv.byteLength !== AES_IV_BYTES) {
    throw new RangeError(`P2P signal nonce must be exactly ${AES_IV_BYTES} bytes.`);
  }

  const sigKey = await deriveP2pSignalKey(cek, dmId, epoch);
  const aad = buildP2pSignalAad(dmId, transferId, senderUserId, epoch);
  try {
    const { ciphertext } = await aesGcmEncrypt(sigKey, ptBytes, aad, iv);
    const sigInput = concatBytes(
      utf8Encode(P2P_SIG_DOMAIN),
      aad,
      PIPE_BYTE,
      iv,
      ciphertext,
    );
    const senderSig = await pqSigSign(sigInput, senderIkSigPriv);
    return {
      nonce: iv,
      ciphertext,
      senderSig: asUint8Array(senderSig, "senderSig"),
      aad,
    };
  } finally {
    zeroBytes(sigKey);
  }
}

export async function decryptP2pSignal({
  cek,
  dmId,
  transferId,
  senderUserId,
  epoch,
  nonce,
  ciphertext,
  senderSig,
  senderIkSigPub,
}) {
  const iv = asUint8Array(nonce, "nonce");
  const ct = asUint8Array(ciphertext, "ciphertext");
  const sig = asUint8Array(senderSig, "senderSig");
  const pub = asUint8Array(senderIkSigPub, "senderIkSigPub");

  if (iv.byteLength !== AES_IV_BYTES) {
    throw new Error(`P2P signal nonce must be exactly ${AES_IV_BYTES} bytes.`);
  }
  if (ct.byteLength < P2P_MIN_CIPHERTEXT_LEN || ct.byteLength > P2P_MAX_CIPHERTEXT_LEN) {
    throw new Error("P2P signal ciphertext length out of bounds.");
  }
  if (sig.byteLength !== HYBRID_SIG_LEN) {
    throw new Error(`P2P signal sender_sig must be exactly ${HYBRID_SIG_LEN} bytes.`);
  }

  const aad = buildP2pSignalAad(dmId, transferId, senderUserId, epoch);

  // Fail-closed: verify Hybrid PQ sender_sig BEFORE key derivation or AES-256-GCM decrypt.
  const sigInput = concatBytes(
    utf8Encode(P2P_SIG_DOMAIN),
    aad,
    PIPE_BYTE,
    iv,
    ct,
  );
  let validSig = false;
  try {
    validSig = await pqSigVerify(sigInput, sig, pub);
  } catch {
    validSig = false;
  }
  if (!validSig) {
    throw new Error("Invalid hybrid sender_sig over P2P signal.");
  }

  const sigKey = await deriveP2pSignalKey(cek, dmId, epoch);
  try {
    return await aesGcmDecrypt(sigKey, iv, ct, aad);
  } finally {
    zeroBytes(sigKey);
  }
}

export function buildP2pChunkAad(transferId, flags, chunkIndex) {
  if (flags !== P2P_FLAG_DATA && flags !== P2P_FLAG_FINAL) {
    throw new RangeError(`Invalid P2P chunk flags: ${flags}`);
  }
  let idx;
  if (typeof chunkIndex === "bigint") {
    idx = chunkIndex;
  } else if (Number.isInteger(chunkIndex) && chunkIndex >= 0) {
    idx = BigInt(chunkIndex);
  } else {
    throw new RangeError(`Invalid P2P chunk_index: ${chunkIndex}`);
  }
  if (idx < 0n || idx > MAX_UINT64) {
    throw new RangeError(`P2P chunk_index out of uint64 bounds: ${idx.toString()}`);
  }
  const tx = assertLowerNoPipe(transferId, "transferId");
  return utf8Encode(`${P2P_CHUNK_AAD_PREFIX}${tx}|${flags}|${idx.toString()}`);
}

export async function encryptP2pChunk({
  fileKey,
  transferId,
  chunkIndex,
  plaintextChunk,
  isFinal = false,
  nonce = null,
}) {
  const key = asUint8Array(fileKey, "fileKey");
  if (key.byteLength !== AES_KEY_BYTES) {
    throw new RangeError(`fileKey must be exactly ${AES_KEY_BYTES} bytes.`);
  }
  const pt = asUint8Array(plaintextChunk, "plaintextChunk");
  const iv = nonce !== null && nonce !== undefined ? asUint8Array(nonce, "nonce").slice() : getRandomBytes(AES_IV_BYTES);
  if (iv.byteLength !== AES_IV_BYTES) {
    throw new RangeError(`nonce must be exactly ${AES_IV_BYTES} bytes.`);
  }
  const flags = isFinal ? P2P_FLAG_FINAL : P2P_FLAG_DATA;
  const idx = typeof chunkIndex === "bigint" ? chunkIndex : BigInt(chunkIndex);
  const aad = buildP2pChunkAad(transferId, flags, idx);

  const header = new Uint8Array(P2P_CHUNK_HEADER_BYTES);
  header.set(P2P_CHUNK_MAGIC, 0);
  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  view.setUint8(4, flags);
  view.setBigUint64(5, idx, false);

  const { ciphertext } = await aesGcmEncrypt(key, pt, aad, iv);
  return concatBytes(header, iv, ciphertext);
}

export async function decryptP2pChunk({
  fileKey,
  transferId,
  frame,
  expectedIndex = undefined,
}) {
  const key = asUint8Array(fileKey, "fileKey");
  if (key.byteLength !== AES_KEY_BYTES) {
    throw new RangeError(`fileKey must be exactly ${AES_KEY_BYTES} bytes.`);
  }
  const buf = asUint8Array(frame, "frame");
  const minLen = P2P_CHUNK_HEADER_BYTES + AES_IV_BYTES + AES_TAG_BYTES;
  if (buf.byteLength < minLen) {
    throw new Error("CFP2 chunk frame truncated.");
  }
  for (let i = 0; i < 4; i += 1) {
    if (buf[i] !== P2P_CHUNK_MAGIC[i]) {
      throw new Error("Invalid CFP2 chunk magic.");
    }
  }
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const flags = view.getUint8(4);
  if (flags !== P2P_FLAG_DATA && flags !== P2P_FLAG_FINAL) {
    throw new Error(`Invalid CFP2 chunk flags: ${flags}`);
  }
  const chunkIndex = view.getBigUint64(5, false);
  if (expectedIndex !== undefined && expectedIndex !== null) {
    const exp = BigInt(expectedIndex);
    if (chunkIndex !== exp) {
      throw new Error(`Out-of-order CFP2 chunk_index: expected ${exp.toString()}, got ${chunkIndex.toString()}`);
    }
  }
  const ivEnd = P2P_CHUNK_HEADER_BYTES + AES_IV_BYTES;
  const nonce = buf.subarray(P2P_CHUNK_HEADER_BYTES, ivEnd);
  const ciphertext = buf.subarray(ivEnd);
  const aad = buildP2pChunkAad(transferId, flags, chunkIndex);
  const plaintext = await aesGcmDecrypt(key, nonce, ciphertext, aad);
  return { flags, chunkIndex, plaintext };
}

export class P2pFileTransferSender {
  constructor({
    transferId,
    fileKey,
    sizeBytes,
    chunkSize = P2P_DEFAULT_CHUNK_SIZE,
  }) {
    const key = asUint8Array(fileKey, "fileKey");
    if (key.byteLength !== AES_KEY_BYTES) {
      throw new RangeError(`fileKey must be exactly ${AES_KEY_BYTES} bytes.`);
    }
    if (!Number.isInteger(sizeBytes) || sizeBytes < 0) {
      throw new RangeError(`sizeBytes must be an integer >= 0, got ${sizeBytes}.`);
    }
    if (!Number.isInteger(chunkSize) || chunkSize < 1 || chunkSize > P2P_MAX_CHUNK_SIZE) {
      throw new RangeError(`chunkSize must be an integer between 1 and ${P2P_MAX_CHUNK_SIZE}, got ${chunkSize}.`);
    }
    this.transferId = assertLowerNoPipe(transferId, "transferId");
    this.sizeBytes = sizeBytes;
    this.chunkSize = chunkSize;
    this._key = key.slice();
    this.nextIndex = 0n;
    this.bytesSent = 0;
    this._chunks = [];
    this._done = false;
    this._cancelled = false;
    this.sha384Hex = null;
  }

  get isDone() {
    return this._done;
  }

  get isCancelled() {
    return this._cancelled;
  }

  getKeyBytesForTest() {
    return this._key;
  }

  async encryptNextChunk(plaintextChunk, { isFinal = undefined, nonce = null } = {}) {
    if (this._done || this._cancelled) {
      throw new Error("P2P file transfer sender is already finalized or cancelled.");
    }
    const chunk = asUint8Array(plaintextChunk, "plaintextChunk");
    const newTotal = this.bytesSent + chunk.byteLength;
    if (newTotal > this.sizeBytes) {
      this.cancel();
      throw new Error("P2P chunk exceeds declared size_bytes.");
    }
    const resolvedFinal = isFinal !== undefined ? Boolean(isFinal) : newTotal === this.sizeBytes;
    if (resolvedFinal && newTotal !== this.sizeBytes) {
      this.cancel();
      throw new Error("Final P2P chunk does not reach declared size_bytes.");
    }

    let frame;
    try {
      frame = await encryptP2pChunk({
        fileKey: this._key,
        transferId: this.transferId,
        chunkIndex: this.nextIndex,
        plaintextChunk: chunk,
        isFinal: resolvedFinal,
        nonce,
      });
    } catch (err) {
      this.cancel();
      throw err;
    }

    this._chunks.push(chunk.slice());
    this.bytesSent = newTotal;
    this.nextIndex += 1n;

    if (resolvedFinal) {
      const combined = concatBytes(...this._chunks);
      try {
        this.sha384Hex = await sha384Hex(combined);
      } finally {
        zeroBytes(combined);
        for (const part of this._chunks) zeroBytes(part);
        this._chunks = [];
        zeroBytes(this._key);
        this._done = true;
      }
    }
    return frame;
  }

  async encryptAllChunks(data) {
    const bytes = asUint8Array(data, "data");
    if (bytes.byteLength !== this.sizeBytes) {
      this.cancel();
      throw new Error(`Data length (${bytes.byteLength}) does not match size_bytes (${this.sizeBytes}).`);
    }
    if (this.sizeBytes === 0) {
      return [await this.encryptNextChunk(new Uint8Array(0), { isFinal: true })];
    }
    const frames = [];
    let offset = 0;
    while (offset < bytes.byteLength) {
      const end = Math.min(offset + this.chunkSize, bytes.byteLength);
      const chunk = bytes.subarray(offset, end);
      offset = end;
      frames.push(await this.encryptNextChunk(chunk, { isFinal: offset === bytes.byteLength }));
    }
    return frames;
  }

  cancel() {
    this._cancelled = true;
    this._done = true;
    for (const part of this._chunks) zeroBytes(part);
    this._chunks = [];
    zeroBytes(this._key);
  }
}

export class P2pFileTransferReceiver {
  constructor({
    transferId,
    fileKey,
    sizeBytes,
    expectedSha384,
    maxSizeBytes = P2P_MAX_INCOMING_SIZE_BYTES,
  }) {
    const key = asUint8Array(fileKey, "fileKey");
    if (key.byteLength !== AES_KEY_BYTES) {
      throw new RangeError(`fileKey must be exactly ${AES_KEY_BYTES} bytes.`);
    }
    if (!Number.isInteger(maxSizeBytes) || maxSizeBytes < 0) {
      throw new RangeError(`maxSizeBytes must be an integer >= 0, got ${maxSizeBytes}.`);
    }
    if (!Number.isInteger(sizeBytes) || sizeBytes < 0 || sizeBytes > maxSizeBytes) {
      throw new RangeError(`sizeBytes must be an integer between 0 and ${maxSizeBytes}, got ${sizeBytes}.`);
    }
    const shaLower = String(expectedSha384 ?? "").trim().toLowerCase();
    if (!HEX_SHA384_LOWER_RE.test(shaLower)) {
      throw new Error("expectedSha384 must be 96 lowercase hex characters.");
    }
    this.transferId = assertLowerNoPipe(transferId, "transferId");
    this.sizeBytes = sizeBytes;
    this.expectedSha384 = shaLower;
    this._key = key.slice();
    this.expectedIndex = 0n;
    this.bytesReceived = 0;
    this._chunks = [];
    this._done = false;
    this._failed = false;
  }

  get isDone() {
    return this._done;
  }

  get isFailed() {
    return this._failed;
  }

  getKeyBytesForTest() {
    return this._key;
  }

  async receiveChunk(frame) {
    if (this._done || this._failed) {
      throw new Error("P2P file transfer receiver is closed (frame rejected after final/cancel).");
    }
    try {
      const { flags, plaintext } = await decryptP2pChunk({
        fileKey: this._key,
        transferId: this.transferId,
        frame,
        expectedIndex: this.expectedIndex,
      });
      const newTotal = this.bytesReceived + plaintext.byteLength;
      if (newTotal > this.sizeBytes) {
        throw new Error("Cumulative P2P decrypted bytes exceed declared size_bytes.");
      }
      this._chunks.push(plaintext);
      this.bytesReceived = newTotal;
      this.expectedIndex += 1n;

      const isFinal = flags === P2P_FLAG_FINAL;
      if (isFinal) {
        if (this.bytesReceived !== this.sizeBytes) {
          throw new Error("Final P2P chunk byte count does not match declared size_bytes.");
        }
        const combined = concatBytes(...this._chunks);
        const actualSha = await sha384Hex(combined);
        if (!constantTimeStringEqual(actualSha, this.expectedSha384)) {
          zeroBytes(combined);
          throw new Error("P2P file transfer SHA-384 verification failed.");
        }
        this._done = true;
        zeroBytes(this._key);
        this._chunks = [];
        return { plaintext, isFinal: true, verifiedBytes: combined, sha384: actualSha };
      }
      return { plaintext, isFinal: false, verifiedBytes: null, sha384: null };
    } catch (err) {
      this.cancel();
      throw err;
    }
  }

  cancel() {
    this._failed = true;
    this._done = true;
    for (const part of this._chunks) zeroBytes(part);
    this._chunks = [];
    zeroBytes(this._key);
  }
}

export function sanitizeIceServers(rawList) {
  if (!Array.isArray(rawList)) return [];
  const out = [];
  for (const entry of rawList) {
    if (!entry || typeof entry !== "object") continue;
    const urls = Array.isArray(entry.urls)
      ? entry.urls.filter((u) => typeof u === "string" && u.trim() !== "")
      : typeof entry.urls === "string" && entry.urls.trim() !== ""
        ? [entry.urls.trim()]
        : [];
    if (!urls.length) continue;
    const clean = { urls };
    if (typeof entry.username === "string" && entry.username) clean.username = entry.username;
    if (typeof entry.credential === "string" && entry.credential) clean.credential = entry.credential;
    out.push(clean);
  }
  return out;
}

export class WebRtcP2pSession {
  constructor({
    role, // "sender" | "receiver"
    transferId,
    fileKey = null,
    sizeBytes = 0,
    expectedSha384 = null,
    chunkSize = P2P_DEFAULT_CHUNK_SIZE,
    maxSizeBytes = P2P_MAX_INCOMING_SIZE_BYTES,
    iceServers = [],
    iceTransportPolicy = null,
    maxBufferedAmount = P2P_MAX_BUFFERED_AMOUNT,
    RTCPeerConnectionImpl = null,
    onIceCandidate = () => {},
    onProgress = () => {},
    onComplete = () => {},
    onError = () => {},
    onState = () => {},
  } = {}) {
    this.role = role === "sender" ? "sender" : "receiver";
    this.transferId = assertLowerNoPipe(transferId, "transferId");
    this.chunkSize = chunkSize;
    this.maxBufferedAmount = Math.max(1024, Number(maxBufferedAmount) || P2P_MAX_BUFFERED_AMOUNT);
    // Strict zero-leak default: never inject third-party STUN servers.
    this.iceServers = sanitizeIceServers(iceServers);
    this.iceTransportPolicy = iceTransportPolicy === "relay" ? "relay" : null;
    this._PC = RTCPeerConnectionImpl ?? globalThis.RTCPeerConnection ?? null;
    this._onIceCandidate = onIceCandidate;
    this._onProgress = onProgress;
    this._onComplete = onComplete;
    this._onError = onError;
    this._onState = onState;

    this._pc = null;
    this._dc = null;
    this._sender = null;
    this._receiver = null;
    this._sendBuffer = null;
    this._closed = false;
    this._openPromise = null;
    this._openResolve = null;
    this._openReject = null;
    this._receiveQueue = Promise.resolve();

    if (fileKey && this.role === "sender") {
      this._sender = new P2pFileTransferSender({
        transferId: this.transferId,
        fileKey,
        sizeBytes,
        chunkSize,
      });
    } else if (fileKey && this.role === "receiver" && expectedSha384) {
      this._receiver = new P2pFileTransferReceiver({
        transferId: this.transferId,
        fileKey,
        sizeBytes,
        expectedSha384,
        maxSizeBytes,
      });
    }
  }

  _ensurePeerConnection() {
    if (this._pc) return this._pc;
    if (!this._PC) {
      throw new Error("WebRTC RTCPeerConnection is unavailable in this environment.");
    }
    const rtcConfig = { iceServers: this.iceServers };
    if (this.iceTransportPolicy === "relay") {
      rtcConfig.iceTransportPolicy = "relay";
    }
    const pc = new this._PC(rtcConfig);
    this._pc = pc;

    const handleIce = (event) => {
      if (this._closed || !event?.candidate) return;
      if (this.iceTransportPolicy === "relay") {
        const candStr = String(event.candidate.candidate || "").toLowerCase();
        if (!candStr.includes(" typ relay")) return;
      }
      this._onIceCandidate(event.candidate);
    };
    const handleState = () => {
      if (this._closed) return;
      const st = pc.connectionState || pc.iceConnectionState || "connecting";
      this._onState(st);
      if (st === "failed") {
        this._fail(new Error("WebRTC P2P connection failed."));
      }
    };
    const handleDataChannel = (event) => {
      if (this._closed || !event?.channel) return;
      this._attachDataChannel(event.channel);
    };

    if (typeof pc.addEventListener === "function") {
      pc.addEventListener("icecandidate", handleIce);
      pc.addEventListener("connectionstatechange", handleState);
      pc.addEventListener("datachannel", handleDataChannel);
    } else {
      pc.onicecandidate = handleIce;
      pc.onconnectionstatechange = handleState;
      pc.ondatachannel = handleDataChannel;
    }

    return pc;
  }

  _attachDataChannel(dc) {
    this._dc = dc;
    dc.binaryType = "arraybuffer";
    if ("bufferedAmountLowThreshold" in dc || typeof dc.bufferedAmount === "number") {
      dc.bufferedAmountLowThreshold = this.maxBufferedAmount;
    }

    const handleOpen = () => {
      this._onState("connected");
      if (this._openResolve) {
        const res = this._openResolve;
        this._openResolve = null;
        this._openReject = null;
        res();
      }
    };
    const handleClose = () => {
      if (this._openReject) {
        const rej = this._openReject;
        this._openResolve = null;
        this._openReject = null;
        rej(new Error("P2P data channel closed before opening."));
      }
      if (!this._closed) {
        this._onState("closed");
      }
    };
    const handleError = (event) => {
      const err = event?.error instanceof Error ? event.error : new Error("P2P data channel error.");
      this._fail(err);
    };
    const handleMessage = (event) => {
      if (this._closed || this.role !== "receiver" || !this._receiver) return;
      const data = event?.data;
      this._receiveQueue = this._receiveQueue.then(async () => {
        if (this._closed || !this._receiver) return;
        try {
          const frameBytes = asUint8Array(data, "frame");
          const res = await this._receiver.receiveChunk(frameBytes);
          this._onProgress({
            bytesTransferred: this._receiver.bytesReceived,
            totalBytes: this._receiver.sizeBytes,
          });
          if (res.isFinal) {
            const donePayload = {
              bytes: res.verifiedBytes,
              sha384: res.sha384,
              sizeBytes: this._receiver.sizeBytes,
            };
            this._onState("completed");
            this._onComplete(donePayload);
            this.close({ keepState: true });
          }
        } catch (err) {
          this._fail(err instanceof Error ? err : new Error(String(err)));
        }
      });
    };

    if (typeof dc.addEventListener === "function") {
      dc.addEventListener("open", handleOpen);
      dc.addEventListener("close", handleClose);
      dc.addEventListener("error", handleError);
      dc.addEventListener("message", handleMessage);
    } else {
      dc.onopen = handleOpen;
      dc.onclose = handleClose;
      dc.onerror = handleError;
      dc.onmessage = handleMessage;
    }

    if (dc.readyState === "open") {
      handleOpen();
    }
  }

  _waitForOpen() {
    if (this._dc && this._dc.readyState === "open") return Promise.resolve();
    if (!this._openPromise) {
      this._openPromise = new Promise((resolve, reject) => {
        this._openResolve = resolve;
        this._openReject = reject;
      });
    }
    return this._openPromise;
  }

  async _waitForBackpressure() {
    const dc = this._dc;
    if (!dc || this._closed) return;
    while (!this._closed && Number(dc.bufferedAmount ?? 0) > this.maxBufferedAmount) {
      await new Promise((resolve) => {
        let settled = false;
        let timer = null;
        let prevHandler = null;
        let wrappedHandler = null;
        const useEventTarget = typeof dc.addEventListener === "function";
        const finish = () => {
          if (settled) return;
          settled = true;
          if (timer !== null) {
            clearTimeout(timer);
            timer = null;
          }
          if (useEventTarget) {
            if (typeof dc.removeEventListener === "function") {
              dc.removeEventListener("bufferedamountlow", finish);
              dc.removeEventListener("close", finish);
            }
          } else if (dc.onbufferedamountlow === wrappedHandler) {
            dc.onbufferedamountlow = prevHandler;
          }
          resolve();
        };
        if (useEventTarget) {
          dc.addEventListener("bufferedamountlow", finish);
          dc.addEventListener("close", finish);
        } else {
          prevHandler = dc.onbufferedamountlow ?? null;
          wrappedHandler = (...args) => {
            finish();
            if (typeof prevHandler === "function") prevHandler.apply(dc, args);
          };
          dc.onbufferedamountlow = wrappedHandler;
        }
        // Safety fallback if a mock or browser doesn't emit bufferedamountlow immediately.
        timer = setTimeout(finish, 20);
      });
    }
  }

  async createOffer() {
    const pc = this._ensurePeerConnection();
    const dc = pc.createDataChannel(P2P_DATA_CHANNEL_LABEL, { ordered: true });
    this._attachDataChannel(dc);
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    return offer;
  }

  async handleOffer(sdpOffer) {
    const pc = this._ensurePeerConnection();
    await pc.setRemoteDescription(sdpOffer);
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    return answer;
  }

  async handleAnswer(sdpAnswer) {
    const pc = this._ensurePeerConnection();
    await pc.setRemoteDescription(sdpAnswer);
  }

  async addIceCandidate(candidate) {
    const pc = this._ensurePeerConnection();
    if (!candidate) return;
    await pc.addIceCandidate(candidate);
  }

  async sendData(data) {
    if (this.role !== "sender" || !this._sender) {
      throw new Error("sendData() is only valid on a sender session with an initialized fileKey.");
    }
    const bytes = asUint8Array(data, "data");
    if (bytes.byteLength !== this._sender.sizeBytes) {
      this._fail(new Error("Source data length does not match declared size_bytes."));
      return;
    }
    await this._waitForOpen();
    if (this._closed || !this._dc) return;

    this._onState("transferring");
    try {
      if (this._sender.sizeBytes === 0) {
        const frame = await this._sender.encryptNextChunk(new Uint8Array(0), { isFinal: true });
        await this._waitForBackpressure();
        if (this._closed) return;
        this._dc.send(frame);
        this._onProgress({
          bytesTransferred: this._sender.bytesSent,
          totalBytes: this._sender.sizeBytes,
        });
      } else {
        let offset = 0;
        while (offset < bytes.byteLength && !this._closed) {
          const end = Math.min(offset + this.chunkSize, bytes.byteLength);
          const chunk = bytes.subarray(offset, end);
          offset = end;
          const isFinal = offset === bytes.byteLength;
          const frame = await this._sender.encryptNextChunk(chunk, { isFinal });
          await this._waitForBackpressure();
          if (this._closed) return;
          this._dc.send(frame);
          this._onProgress({
            bytesTransferred: this._sender.bytesSent,
            totalBytes: this._sender.sizeBytes,
          });
        }
      }
      if (!this._closed && this._sender.isDone) {
        this._onState("completed");
        this._onComplete({
          sha384: this._sender.sha384Hex,
          sizeBytes: this._sender.sizeBytes,
        });
      }
    } catch (err) {
      this._fail(err instanceof Error ? err : new Error(String(err)));
    }
  }

  _fail(err) {
    if (this._closed) return;
    this.cancel();
    this._onState("error");
    this._onError(err);
  }

  cancel() {
    this._sender?.cancel();
    this._receiver?.cancel();
    this.close({ keepState: true });
  }

  close({ keepState = false } = {}) {
    if (this._closed) return;
    this._closed = true;
    this._sender?.cancel();
    this._receiver?.cancel();
    if (this._openReject) {
      const rej = this._openReject;
      this._openResolve = null;
      this._openReject = null;
      rej(new Error("P2P session closed."));
    }
    if (this._dc) {
      try {
        this._dc.close();
      } catch {
        // Ignore close errors.
      }
      this._dc = null;
    }
    if (this._pc) {
      try {
        this._pc.close();
      } catch {
        // Ignore close errors.
      }
      this._pc = null;
    }
    if (!keepState) {
      this._onState("closed");
    }
  }
}

export function formatByteSize(bytes) {
  const n = Math.max(0, Number(bytes) || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}
