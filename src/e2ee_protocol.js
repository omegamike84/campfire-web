/**
 * Campfire E2EE Protocol v1 (mlkem768-mldsa65-aes256gcm-v1).
 *
 * Implements canonical domain separation, AAD framing, key derivation,
 * vault/device-label wrapping, CEK envelope wrapping, and encrypted message
 * signing/verification matching `campfire-server/PROTOCOL.md` and
 * `pqc_v1_vectors.json` byte-for-byte.
 */

import {
  AES_IV_BYTES,
  AES_KEY_BYTES,
  aesGcmDecrypt,
  aesGcmEncrypt,
  fromBase64,
  getRandomBytes,
  hkdfSha384,
  pqArgon2id,
  pqKemDecapsulate,
  pqKemEncapsulate,
  pqSigSign,
  pqSigVerify,
  sha384Hex,
  toBase64,
  utf8Decode,
  utf8Encode,
  zeroBytes,
} from "./crypto.js";
import {
  CEK_MERKLE_BATCH_SIG_DOMAIN,
  CEK_MERKLE_LEAF_DOMAIN,
  verifyMerkleProof,
} from "./treekem.js";
import { buildSpqrAad } from "./ratchet.js";
import { sha384 } from "./crypto.js";

export const AUTH_SECRET_INFO = "campfire-auth-v1";
export const VAULT_KEY_INFO = "campfire-vault-v1";
export const RECOVERY_AUTH_INFO = "campfire-recovery-auth-v1";
export const RECOVERY_VAULT_INFO = "campfire-recovery-vault-v1";
export const VAULT_AAD_PASSWORD = "campfire-vault-wrap-v1|password";
export const VAULT_AAD_RECOVERY = "campfire-vault-wrap-v1|recovery";
export const DEVICE_LABEL_AAD_PREFIX = "campfire-device-label-v1|";
export const DEVICE_SELF_SIG_DOMAIN = "campfire-device-sig-v1|";
export const CEK_ENVELOPE_AAD_PREFIX = "campfire-cek-env-aad-v1|";
export const CEK_ENVELOPE_SIG_DOMAIN = "campfire-cek-env-sig-v1|";
export const OBJ_KEY_INFO_PREFIX = "campfire-obj-key-v1:";
export const MEK_INFO_PREFIX = "campfire-livekit-e2ee-v1|";
export const MSG_AAD_PREFIX = "campfire-msg-aad-v1|";
export const MSG_SIG_DOMAIN = "campfire-msg-sig-v1|";
export const MSG_EDIT_AAD_PREFIX = "campfire-msg-edit-aad-v1|";
export const MSG_EDIT_SIG_DOMAIN = "campfire-msg-edit-sig-v1|";
export const SPARK_NOTE_AAD_PREFIX = "campfire-spark-note-v1|";
export const SPARK_SIG_DOMAIN = "campfire-spark-sig-v1|";
export const TRACE_META_AAD_PREFIX = "campfire-trace-meta-v1|";
export const TRACE_BLOB_AAD_PREFIX = "campfire-trace-blob-v1|";
export const TRACE_SIG_DOMAIN = "campfire-trace-sig-v1|";
export const TRACE_META_MIN_BYTES = 16;
export const TRACE_META_MAX_BYTES = 4096;
export const TRACE_AUDIO_MAX_DURATION_MS = 15000;
export const ARCHIVED_ORIGIN_MAX_AUTHOR_LEN = 128;
export const ARCHIVED_ORIGIN_MAX_NAME_LEN = 128;
export const ARCHIVED_ORIGIN_MAX_TIMESTAMP_LEN = 64;
export const ARCHIVED_ORIGIN_MAX_ID_LEN = 128;

export const VALID_BRIDGE_NETWORKS = new Set(["matrix", "xmpp", "discord", "irc"]);
export const BRIDGED_AUTHOR_MAX_HANDLE_LEN = 128;
export const BRIDGED_AUTHOR_MAX_DISPLAY_NAME_LEN = 64;
export const BRIDGED_AUTHOR_MAX_MESSAGE_ID_LEN = 128;

const BRIDGE_NETWORK_LABELS = Object.freeze({
  matrix: "Matrix",
  xmpp: "XMPP",
  discord: "Discord",
  irc: "IRC",
});
const MATRIX_HANDLE_RE = /^@[^:\s]+:[^:\s]+$/;
const XMPP_HANDLE_RE = /^[^@\s]+@[^@\s/]+(?:\/[^\s]+)?$/;
const BRIDGE_CONTROL_RE = /[\u0000-\u001f\u007f]/g;

const ARCHIVED_ORIGIN_SOURCES = new Set(["discord", "matrix"]);
const ARCHIVED_ORIGIN_CONTROL_RE = /[\u0000-\u001f\u007f]/g;
const TRACE_ALLOWED_KINDS = new Set(["pin_note", "pin_image", "audio_postcard"]);
const TRACE_ALLOWED_IMAGE_MIMES = new Set(["image/png", "image/webp"]);
export const TRACE_SHA384_HEX_RE = /^[0-9a-f]{96}$/;

// Phase 16.5 — Bucketed Ciphertext Padding (cf_pad_v1) & Deniable 1:1 DMs
export const CF_PAD_MAGIC = new Uint8Array([0x43, 0x46, 0x50, 0x31]); // ASCII "CFP1"
export const CF_PAD_HEADER_LEN = 8;
export const CF_PAD_VERSION = 1;
export const MESSAGE_PAD_BUCKETS = Object.freeze([
  256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65520,
]);
export const MAX_MESSAGE_PAD_PLAINTEXT = 65520 - CF_PAD_HEADER_LEN; // 65512 B
export const ATTACHMENT_SMALL_BUCKETS = Object.freeze([4096, 16384, 65536]);
export const ATTACHMENT_BLOCK_SIZE = 65536;
export const PHASE165_CAPABILITY_DENIABLE_DM = "deniable_dm_v1";
export const PHASE165_CAPABILITY_CF_PAD = "cf_pad_v1";
export const PHASE165_CAPABILITY_DM_DELETE_ON_DELIVERY = "dm_delete_on_delivery";

export function detectPhase165Capabilities(info) {
  const caps = Array.isArray(info?.capabilities) ? info.capabilities : [];
  return {
    deniableDmV1: caps.includes(PHASE165_CAPABILITY_DENIABLE_DM),
    cfPadV1: caps.includes(PHASE165_CAPABILITY_CF_PAD),
    dmDeleteOnDelivery: caps.includes(PHASE165_CAPABILITY_DM_DELETE_ON_DELIVERY),
  };
}

export function hasCfPadMagic(data) {
  if (!(data instanceof Uint8Array) || data.byteLength < 4) return false;
  return (
    data[0] === CF_PAD_MAGIC[0] &&
    data[1] === CF_PAD_MAGIC[1] &&
    data[2] === CF_PAD_MAGIC[2] &&
    data[3] === CF_PAD_MAGIC[3]
  );
}

export function selectMessagePadBucket(payloadLen) {
  if (!Number.isInteger(payloadLen) || payloadLen < 0) {
    throw new RangeError(`payloadLen must be a non-negative integer, got ${payloadLen}`);
  }
  const needed = CF_PAD_HEADER_LEN + payloadLen;
  for (const bucket of MESSAGE_PAD_BUCKETS) {
    if (needed <= bucket) return bucket;
  }
  throw new RangeError(
    `Message payload (${payloadLen} B) exceeds cf_pad_v1 max plaintext (${MAX_MESSAGE_PAD_PLAINTEXT} B).`,
  );
}

export function padMessagePayload(raw) {
  const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
  const bucket = selectMessagePadBucket(bytes.byteLength);
  const out = new Uint8Array(bucket);
  out.set(CF_PAD_MAGIC, 0);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(4, bytes.byteLength, false);
  out.set(bytes, CF_PAD_HEADER_LEN);
  return out;
}

export function unpadMessagePayload(data) {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  if (!hasCfPadMagic(bytes)) return bytes;
  if (bytes.byteLength < CF_PAD_HEADER_LEN) {
    throw new Error("Truncated cf_pad_v1 message header.");
  }
  if (!MESSAGE_PAD_BUCKETS.includes(bytes.byteLength)) {
    throw new Error(`Invalid cf_pad_v1 message bucket size: ${bytes.byteLength}`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const payloadLen = view.getUint32(4, false);
  if (CF_PAD_HEADER_LEN + payloadLen > bytes.byteLength) {
    throw new Error(`cf_pad_v1 message payload_len (${payloadLen}) exceeds bucket (${bytes.byteLength}).`);
  }
  const expectedBucket = selectMessagePadBucket(payloadLen);
  if (bytes.byteLength !== expectedBucket) {
    throw new Error(`Non-minimal cf_pad_v1 message bucket: got ${bytes.byteLength}, expected ${expectedBucket}.`);
  }
  let padOr = 0;
  for (let i = CF_PAD_HEADER_LEN + payloadLen; i < bytes.byteLength; i += 1) {
    padOr |= bytes[i];
  }
  if (padOr !== 0) {
    throw new Error("Non-zero padding byte detected in cf_pad_v1 message.");
  }
  return bytes.subarray(CF_PAD_HEADER_LEN, CF_PAD_HEADER_LEN + payloadLen);
}

export function selectAttachmentPadBucket(payloadLen, maxPlaintextBytes = null) {
  if (!Number.isInteger(payloadLen) || payloadLen < 0) {
    throw new RangeError(`payloadLen must be a non-negative integer, got ${payloadLen}`);
  }
  const needed = CF_PAD_HEADER_LEN + payloadLen;
  if (maxPlaintextBytes !== null && maxPlaintextBytes !== undefined) {
    if (!Number.isInteger(maxPlaintextBytes) || maxPlaintextBytes < CF_PAD_HEADER_LEN) {
      throw new RangeError(`Invalid maxPlaintextBytes: ${maxPlaintextBytes}`);
    }
    if (needed > maxPlaintextBytes) {
      throw new RangeError(`Attachment payload (${payloadLen} B + 8 B header) exceeds maxPlaintextBytes (${maxPlaintextBytes}).`);
    }
  }
  let bucket = null;
  for (const small of ATTACHMENT_SMALL_BUCKETS) {
    if (needed <= small) {
      bucket = small;
      break;
    }
  }
  if (bucket === null) {
    bucket = Math.ceil(needed / ATTACHMENT_BLOCK_SIZE) * ATTACHMENT_BLOCK_SIZE;
  }
  if (maxPlaintextBytes !== null && maxPlaintextBytes !== undefined && bucket > maxPlaintextBytes) {
    bucket = maxPlaintextBytes;
  }
  return bucket;
}

export function padAttachmentPayload(raw, maxPlaintextBytes = null) {
  const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
  const bucket = selectAttachmentPadBucket(bytes.byteLength, maxPlaintextBytes);
  const out = new Uint8Array(bucket);
  out.set(CF_PAD_MAGIC, 0);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(4, bytes.byteLength, false);
  out.set(bytes, CF_PAD_HEADER_LEN);
  return out;
}

export function unpadAttachmentPayload(data, maxPlaintextBytes = null) {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  if (bytes.byteLength < CF_PAD_HEADER_LEN) {
    throw new Error("Truncated cf_pad_v1 attachment header.");
  }
  if (!hasCfPadMagic(bytes)) {
    throw new Error("Invalid cf_pad_v1 attachment magic.");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const payloadLen = view.getUint32(4, false);
  if (CF_PAD_HEADER_LEN + payloadLen > bytes.byteLength) {
    throw new Error(`cf_pad_v1 attachment payload_len (${payloadLen}) exceeds frame (${bytes.byteLength}).`);
  }
  const expectedBucket = selectAttachmentPadBucket(payloadLen, maxPlaintextBytes);
  if (bytes.byteLength !== expectedBucket) {
    throw new Error(`Non-minimal cf_pad_v1 attachment bucket: got ${bytes.byteLength}, expected ${expectedBucket}.`);
  }
  let padOr = 0;
  for (let i = CF_PAD_HEADER_LEN + payloadLen; i < bytes.byteLength; i += 1) {
    padOr |= bytes[i];
  }
  if (padOr !== 0) {
    throw new Error("Non-zero padding byte detected in cf_pad_v1 attachment.");
  }
  return bytes.subarray(CF_PAD_HEADER_LEN, CF_PAD_HEADER_LEN + payloadLen);
}

const AES_TAG_BYTES = 16;
const MAX_VAULT_BLOB_BYTES = 256 * 1024;
const FORBIDDEN_VAULT_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const VAULT_KEY_LENGTHS = Object.freeze({
  ik_sig_priv_b64: 4064,
  dk_kem_priv_b64: 2432,
  ik_sig_pub_b64: 1984,
  dk_kem_pub_b64: 1216,
});
const EMPTY_SALT = new Uint8Array(0);
const PIPE_BYTE = utf8Encode("|");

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

function assertNoPipe(value, fieldName, { allowEmpty = false } = {}) {
  const s = value === null || value === undefined ? "" : String(value);
  if (!allowEmpty && s.length === 0) {
    throw new Error(`${fieldName} must not be empty.`);
  }
  if (s.includes("|")) {
    throw new Error(`${fieldName} must not contain '|'.`);
  }
  return s;
}

function assertValidEpoch(epoch) {
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new RangeError("epoch must be an integer >= 1.");
  }
  return String(epoch);
}

function normalizeSecretInput(value) {
  if (value instanceof Uint8Array) {
    return value;
  }
  if (typeof value === "string") {
    return utf8Encode(value);
  }
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  throw new TypeError("Expected secret input as string or Uint8Array.");
}

function parseKdfParams(kdfParams = {}) {
  return {
    memoryKib: Number(kdfParams.memoryKib ?? kdfParams.memory_kib ?? 65536),
    timeCost: Number(kdfParams.timeCost ?? kdfParams.time_cost ?? 3),
    parallelism: Number(kdfParams.parallelism ?? 4),
    hashLen: Number(kdfParams.hashLen ?? kdfParams.hash_len ?? 32),
  };
}

export async function derivePasswordKeys(password, salt16, kdfParams = {}) {
  const ownedBytes = typeof password === "string";
  const pwBytes = normalizeSecretInput(password);
  try {
    const master = await pqArgon2id(pwBytes, salt16, parseKdfParams(kdfParams));
    const authSecret = await hkdfSha384(master, EMPTY_SALT, AUTH_SECRET_INFO, AES_KEY_BYTES);
    const vaultKey = await hkdfSha384(master, EMPTY_SALT, VAULT_KEY_INFO, AES_KEY_BYTES);
    return { master, authSecret, vaultKey };
  } finally {
    if (ownedBytes) zeroBytes(pwBytes);
  }
}

export async function deriveRecoveryKeys(recoveryKey, salt16, kdfParams = {}) {
  const ownedBytes = typeof recoveryKey === "string";
  const rkBytes = normalizeSecretInput(recoveryKey);
  try {
    const master = await pqArgon2id(rkBytes, salt16, parseKdfParams(kdfParams));
    const recoveryAuthSecret = await hkdfSha384(master, EMPTY_SALT, RECOVERY_AUTH_INFO, AES_KEY_BYTES);
    const recoveryVaultKey = await hkdfSha384(master, EMPTY_SALT, RECOVERY_VAULT_INFO, AES_KEY_BYTES);
    return { master, recoveryAuthSecret, recoveryVaultKey };
  } finally {
    if (ownedBytes) zeroBytes(rkBytes);
  }
}

export async function wrapVault(vaultObj, vaultKey, aad = VAULT_AAD_PASSWORD) {
  const pt = utf8Encode(JSON.stringify(vaultObj));
  try {
    const { iv, ciphertext } = await aesGcmEncrypt(vaultKey, pt, aad);
    return toBase64(concatBytes(iv, ciphertext));
  } finally {
    zeroBytes(pt);
  }
}

export async function unwrapVault(blobB64, vaultKey, aad = VAULT_AAD_PASSWORD) {
  const blob = fromBase64(blobB64);
  if (blob.byteLength < AES_IV_BYTES + AES_TAG_BYTES) {
    throw new Error("Vault ciphertext blob is too short.");
  }
  if (blob.byteLength > MAX_VAULT_BLOB_BYTES) {
    throw new Error("Vault ciphertext blob exceeds maximum allowed size.");
  }
  const iv = blob.subarray(0, AES_IV_BYTES);
  const ct = blob.subarray(AES_IV_BYTES);
  const pt = await aesGcmDecrypt(vaultKey, iv, ct, aad);
  try {
    const parsed = JSON.parse(utf8Decode(pt), (key, value) => {
      if (FORBIDDEN_VAULT_KEYS.has(key)) {
        throw new Error(`Vault JSON contains forbidden key "${key}".`);
      }
      return value;
    });
    const proto = parsed && typeof parsed === "object" ? Object.getPrototypeOf(parsed) : null;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || (proto !== Object.prototype && proto !== null)) {
      throw new Error("Unwrapped vault payload is not a plain JSON object.");
    }
    for (const [field, expectedLen] of Object.entries(VAULT_KEY_LENGTHS)) {
      if (parsed[field] !== undefined && parsed[field] !== null) {
        if (typeof parsed[field] !== "string") {
          throw new Error(`Vault field "${field}" must be a base64 string.`);
        }
        const decoded = fromBase64(parsed[field]);
        try {
          if (decoded.byteLength !== expectedLen) {
            throw new Error(`Vault field "${field}" must decode to ${expectedLen} bytes.`);
          }
        } finally {
          zeroBytes(decoded);
        }
      }
    }
    return parsed;
  } finally {
    zeroBytes(pt);
  }
}

export async function encryptDeviceLabel(label, deviceId, vaultKey) {
  const normId = assertNoPipe(String(deviceId).trim().toLowerCase(), "deviceId");
  const aad = `${DEVICE_LABEL_AAD_PREFIX}${normId}`;
  const pt = utf8Encode(String(label));
  try {
    const { iv, ciphertext } = await aesGcmEncrypt(vaultKey, pt, aad);
    return toBase64(concatBytes(iv, ciphertext));
  } finally {
    zeroBytes(pt);
  }
}

function buildDeviceSelfSigInput(deviceId, ikSigPub, dkKemPub) {
  const normId = assertNoPipe(String(deviceId).trim().toLowerCase(), "deviceId");
  return concatBytes(
    utf8Encode(DEVICE_SELF_SIG_DOMAIN),
    utf8Encode(normId),
    PIPE_BYTE,
    ikSigPub,
    PIPE_BYTE,
    dkKemPub,
  );
}

export async function signDeviceSelfSig(deviceId, ikSigPub, dkKemPub, ikSigPriv) {
  const signingInput = buildDeviceSelfSigInput(deviceId, ikSigPub, dkKemPub);
  return pqSigSign(signingInput, ikSigPriv);
}

export async function verifyDeviceSelfSig(deviceId, ikSigPub, dkKemPub, sig) {
  try {
    const signingInput = buildDeviceSelfSigInput(deviceId, ikSigPub, dkKemPub);
    return await pqSigVerify(signingInput, sig, ikSigPub);
  } catch {
    return false;
  }
}

export function buildCekEnvelopeAad(channelId, epoch, senderDeviceId, recipientDeviceId) {
  const ch = assertNoPipe(channelId, "channelId");
  const ep = assertValidEpoch(epoch);
  const sDev = assertNoPipe(senderDeviceId, "senderDeviceId");
  const rDev = assertNoPipe(recipientDeviceId, "recipientDeviceId");
  return utf8Encode(`${CEK_ENVELOPE_AAD_PREFIX}${ch}|${ep}|${sDev}|${rDev}`);
}

export async function wrapCekEnvelope({
  channelId,
  epoch,
  cek,
  senderDeviceId,
  senderIkSigPriv,
  recipientDeviceId,
  recipientDkKemPub,
  nonce = null,
}) {
  if (!(cek instanceof Uint8Array) || cek.byteLength !== AES_KEY_BYTES) {
    throw new RangeError(`CEK must be exactly ${AES_KEY_BYTES} bytes.`);
  }
  const aad = buildCekEnvelopeAad(channelId, epoch, senderDeviceId, recipientDeviceId);
  const { ciphertext: kemCt, sharedSecret } = await pqKemEncapsulate(recipientDkKemPub);
  try {
    const iv = nonce ?? getRandomBytes(AES_IV_BYTES);
    const { iv: usedIv, ciphertext } = await aesGcmEncrypt(sharedSecret, cek, aad, iv);
    const wrappedCek = concatBytes(usedIv, ciphertext);
    const sigInput = concatBytes(
      utf8Encode(CEK_ENVELOPE_SIG_DOMAIN),
      aad,
      PIPE_BYTE,
      kemCt,
      wrappedCek,
    );
    const senderSig = await pqSigSign(sigInput, senderIkSigPriv);
    return {
      recipient_device_id: String(recipientDeviceId),
      kem_ciphertext: toBase64(kemCt),
      wrapped_cek: toBase64(wrappedCek),
      sender_sig: toBase64(senderSig),
    };
  } finally {
    zeroBytes(sharedSecret);
  }
}

export async function unwrapCekEnvelope({
  envelope,
  recipientDeviceId,
  recipientDkKemPriv,
  senderIkSigPub,
  channelId = null,
  epoch = null,
  senderDeviceId = null,
  recipientDkKemPub = null,
}) {
  if (
    channelId !== null && channelId !== undefined &&
    envelope.channel_id !== null && envelope.channel_id !== undefined &&
    String(channelId) !== String(envelope.channel_id)
  ) {
    throw new Error("CEK envelope channel_id mismatch.");
  }
  if (
    epoch !== null && epoch !== undefined &&
    envelope.epoch !== null && envelope.epoch !== undefined &&
    Number(epoch) !== Number(envelope.epoch)
  ) {
    throw new Error("CEK envelope epoch mismatch.");
  }
  if (
    senderDeviceId !== null && senderDeviceId !== undefined &&
    envelope.sender_device_id !== null && envelope.sender_device_id !== undefined &&
    String(senderDeviceId) !== String(envelope.sender_device_id)
  ) {
    throw new Error("CEK envelope sender_device_id mismatch.");
  }
  if (
    recipientDeviceId !== null && recipientDeviceId !== undefined &&
    envelope.recipient_device_id !== null && envelope.recipient_device_id !== undefined &&
    String(recipientDeviceId) !== String(envelope.recipient_device_id)
  ) {
    throw new Error("CEK envelope recipient_device_id mismatch.");
  }

  const ch = channelId ?? envelope.channel_id;
  const ep = Number(epoch ?? envelope.epoch);
  const sDev = senderDeviceId ?? envelope.sender_device_id;
  const rDev = recipientDeviceId ?? envelope.recipient_device_id;

  const aad = buildCekEnvelopeAad(ch, ep, sDev, rDev);
  const kemCt = fromBase64(envelope.kem_ciphertext);
  const wrappedCek = fromBase64(envelope.wrapped_cek);
  const senderSig = fromBase64(envelope.sender_sig);

  if (wrappedCek.byteLength < AES_IV_BYTES + AES_TAG_BYTES) {
    throw new Error("Wrapped CEK blob is too short.");
  }

  // Fail-closed: verify sender hybrid signature (pairwise or Merkle-batch) BEFORE KEM decapsulation.
  if (envelope.merkle_root !== null && envelope.merkle_root !== undefined) {
    const rawProof = envelope.merkle_proof;
    const rawLeafCount = envelope.merkle_leaf_count;
    if (
      typeof envelope.merkle_root !== "string" ||
      !Array.isArray(rawProof) ||
      !Number.isInteger(rawLeafCount) ||
      rawLeafCount < 1
    ) {
      throw new Error("Malformed Merkle-batch CEK envelope metadata.");
    }
    const rootBytes = fromBase64(envelope.merkle_root);
    if (rootBytes.byteLength !== 48) {
      throw new Error("Invalid Merkle-batch root length.");
    }
    const leafBytes = new Uint8Array(4);
    new DataView(leafBytes.buffer).setUint32(0, rawLeafCount, false);
    const rootSigPayload = concatBytes(
      utf8Encode(CEK_MERKLE_BATCH_SIG_DOMAIN),
      utf8Encode(`${String(ch).trim().toLowerCase()}|${ep}|${String(sDev).trim().toLowerCase()}|`),
      rootBytes,
      PIPE_BYTE,
      leafBytes,
    );
    const validRootSig = await pqSigVerify(rootSigPayload, senderSig, senderIkSigPub);
    if (!validRootSig) {
      throw new Error("Merkle-batch CEK root signature verification failed.");
    }
    const leafHash = await sha384(
      concatBytes(
        utf8Encode(CEK_MERKLE_LEAF_DOMAIN),
        utf8Encode(`${String(ch).trim().toLowerCase()}|${ep}|${String(sDev).trim().toLowerCase()}|${String(rDev).trim().toLowerCase()}|`),
        kemCt,
        PIPE_BYTE,
        wrappedCek,
      ),
    );
    const proofOk = await verifyMerkleProof(leafHash, rawProof, rootBytes, {
      leafCount: rawLeafCount,
    });
    if (!proofOk) {
      throw new Error("Merkle-batch CEK inclusion proof verification failed.");
    }
  } else {
    const sigInput = concatBytes(
      utf8Encode(CEK_ENVELOPE_SIG_DOMAIN),
      aad,
      PIPE_BYTE,
      kemCt,
      wrappedCek,
    );
    const validSig = await pqSigVerify(sigInput, senderSig, senderIkSigPub);
    if (!validSig) {
      throw new Error("CEK envelope signature verification failed.");
    }
  }

  const sharedSecret = await pqKemDecapsulate(kemCt, recipientDkKemPriv, recipientDkKemPub);
  try {
    const iv = wrappedCek.subarray(0, AES_IV_BYTES);
    const ct = wrappedCek.subarray(AES_IV_BYTES);
    const cek = await aesGcmDecrypt(sharedSecret, iv, ct, aad);
    if (!(cek instanceof Uint8Array) || cek.byteLength !== AES_KEY_BYTES) {
      if (cek instanceof Uint8Array) {
        zeroBytes(cek);
      }
      throw new Error(`Unwrapped CEK must be exactly ${AES_KEY_BYTES} bytes.`);
    }
    return cek;
  } finally {
    zeroBytes(sharedSecret);
  }
}

export async function deriveObjectKey(cek, nonce12, messageId) {
  const id = assertNoPipe(messageId, "messageId");
  return hkdfSha384(cek, nonce12, `${OBJ_KEY_INFO_PREFIX}${id}`, AES_KEY_BYTES);
}

export async function deriveMek(cek, channelId, epoch) {
  const ch = assertNoPipe(channelId, "channelId");
  const ep = assertValidEpoch(epoch);
  return hkdfSha384(cek, EMPTY_SALT, `${MEK_INFO_PREFIX}${ch}|${ep}`, AES_KEY_BYTES);
}

export function buildMessageAad(channelId, messageId, authorId, epoch, replyToId = null) {
  const ch = assertNoPipe(channelId, "channelId");
  const mid = assertNoPipe(messageId, "messageId");
  const author = assertNoPipe(authorId, "authorId");
  const ep = assertValidEpoch(epoch);
  const reply = assertNoPipe(replyToId ?? "", "replyToId", { allowEmpty: true });
  return utf8Encode(`${MSG_AAD_PREFIX}${ch}|${mid}|${author}|${ep}|${reply}`);
}

export function buildMessageEditAad(channelId, messageId, authorId, epoch) {
  const ch = assertNoPipe(channelId, "channelId");
  const mid = assertNoPipe(messageId, "messageId");
  const author = assertNoPipe(authorId, "authorId");
  const ep = assertValidEpoch(epoch);
  return utf8Encode(`${MSG_EDIT_AAD_PREFIX}${ch}|${mid}|${author}|${ep}`);
}

export function buildSparkNoteAad(channelId, sparkId, userId, epoch) {
  const ch = assertNoPipe(String(channelId ?? "").trim().toLowerCase(), "channelId");
  const sid = assertNoPipe(String(sparkId ?? "").trim().toLowerCase(), "sparkId");
  const uid = assertNoPipe(String(userId ?? "").trim().toLowerCase(), "userId");
  const ep = assertValidEpoch(epoch);
  return utf8Encode(`${SPARK_NOTE_AAD_PREFIX}${ch}|${sid}|${uid}|${ep}`);
}

export async function encryptAndSignSparkNote({
  channelId,
  sparkId,
  userId,
  epoch,
  note,
  cek,
  ikSigPriv,
  nonce = null,
}) {
  if (!(cek instanceof Uint8Array) || cek.byteLength !== AES_KEY_BYTES) {
    throw new RangeError(`CEK must be exactly ${AES_KEY_BYTES} bytes.`);
  }
  if (!(ikSigPriv instanceof Uint8Array) || ikSigPriv.byteLength === 0) {
    throw new TypeError("ikSigPriv must be a non-empty Uint8Array.");
  }
  if (typeof note !== "string") {
    throw new TypeError("Spark note must be a string.");
  }
  const normChannelId = assertNoPipe(String(channelId ?? "").trim().toLowerCase(), "channelId");
  const normSparkId = assertNoPipe(String(sparkId ?? "").trim().toLowerCase(), "sparkId");
  const normUserId = assertNoPipe(String(userId ?? "").trim().toLowerCase(), "userId");
  assertValidEpoch(epoch);

  const usedNonce = nonce ?? getRandomBytes(AES_IV_BYTES);
  if (!(usedNonce instanceof Uint8Array) || usedNonce.byteLength !== AES_IV_BYTES) {
    throw new RangeError(`Spark note nonce must be exactly ${AES_IV_BYTES} bytes.`);
  }

  const aad = buildSparkNoteAad(normChannelId, normSparkId, normUserId, epoch);
  const kObj = await deriveObjectKey(cek, usedNonce, normSparkId);
  const pt = utf8Encode(JSON.stringify({ v: 1, note }));
  try {
    const { ciphertext } = await aesGcmEncrypt(kObj, pt, aad, usedNonce);
    const sigInput = concatBytes(
      utf8Encode(SPARK_SIG_DOMAIN),
      aad,
      PIPE_BYTE,
      usedNonce,
      ciphertext,
    );
    const senderSig = await pqSigSign(sigInput, ikSigPriv);
    return {
      spark_id: normSparkId,
      channel_id: normChannelId,
      user_id: normUserId,
      epoch,
      nonce: toBase64(usedNonce),
      ciphertext: toBase64(ciphertext),
      sender_sig: toBase64(senderSig),
    };
  } finally {
    zeroBytes(kObj);
    zeroBytes(pt);
  }
}

export async function verifyAndDecryptSparkNote({
  spark,
  channelId = null,
  sparkId = null,
  userId = null,
  epoch = null,
  cek,
  senderIkSigPub,
}) {
  if (!spark || typeof spark !== "object") {
    return { ok: false, verified: false, note: "", payload: null, error: "invalid_spark" };
  }
  if (!(cek instanceof Uint8Array) || cek.byteLength !== AES_KEY_BYTES) {
    return { ok: false, verified: false, note: "", payload: null, error: "missing_cek" };
  }
  if (!(senderIkSigPub instanceof Uint8Array) || senderIkSigPub.byteLength === 0) {
    return { ok: false, verified: false, note: "", payload: null, error: "missing_sender_key" };
  }

  const rawCh = spark.channel_id ?? channelId;
  const rawSid = spark.spark_id ?? spark.id ?? sparkId;
  const rawUid = spark.user_id ?? userId;
  const rawEp = spark.epoch ?? spark.note_epoch ?? epoch;

  const normExpectedCh = channelId !== null && channelId !== undefined ? String(channelId).trim().toLowerCase() : null;
  const normExpectedSid = sparkId !== null && sparkId !== undefined ? String(sparkId).trim().toLowerCase() : null;
  const normExpectedUid = userId !== null && userId !== undefined ? String(userId).trim().toLowerCase() : null;

  let normCh;
  let normSid;
  let normUid;
  let normEp;
  let nonce;
  let ciphertext;
  let senderSig;
  let aad;
  try {
    normCh = assertNoPipe(String(rawCh ?? "").trim().toLowerCase(), "channelId");
    normSid = assertNoPipe(String(rawSid ?? "").trim().toLowerCase(), "sparkId");
    normUid = assertNoPipe(String(rawUid ?? "").trim().toLowerCase(), "userId");
    normEp = Number(rawEp);
    assertValidEpoch(normEp);

    if (normExpectedCh !== null && normExpectedCh !== normCh) {
      return { ok: false, verified: false, note: "", payload: null, error: "channel_id_mismatch" };
    }
    if (normExpectedSid !== null && normExpectedSid !== normSid) {
      return { ok: false, verified: false, note: "", payload: null, error: "spark_id_mismatch" };
    }
    if (normExpectedUid !== null && normExpectedUid !== normUid) {
      return { ok: false, verified: false, note: "", payload: null, error: "user_id_mismatch" };
    }
    if (epoch !== null && epoch !== undefined && Number(epoch) !== normEp) {
      return { ok: false, verified: false, note: "", payload: null, error: "epoch_mismatch" };
    }

    const nonceB64 = spark.nonce ?? spark.note_nonce ?? spark.nonce_b64 ?? "";
    const ctB64 = spark.ciphertext ?? spark.note_ciphertext ?? spark.ciphertext_b64 ?? "";
    const sigB64 = spark.sender_sig ?? spark.note_sig ?? spark.sender_sig_b64 ?? "";
    nonce = fromBase64(nonceB64);
    ciphertext = fromBase64(ctB64);
    senderSig = fromBase64(sigB64);
    if (nonce.byteLength !== AES_IV_BYTES || ciphertext.byteLength < AES_TAG_BYTES) {
      return { ok: false, verified: false, note: "", payload: null, error: "invalid_ciphertext" };
    }
    if (senderSig.byteLength === 0) {
      return { ok: false, verified: false, note: "", payload: null, error: "missing_signature" };
    }
    aad = buildSparkNoteAad(normCh, normSid, normUid, normEp);
  } catch (err) {
    return {
      ok: false,
      verified: false,
      note: "",
      payload: null,
      error: err instanceof Error ? err.message : "malformed_spark",
    };
  }

  // Fail-closed: verify hybrid signature BEFORE deriving object key or decrypting.
  const sigInput = concatBytes(utf8Encode(SPARK_SIG_DOMAIN), aad, PIPE_BYTE, nonce, ciphertext);
  let verified = false;
  try {
    verified = await pqSigVerify(sigInput, senderSig, senderIkSigPub);
  } catch {
    verified = false;
  }
  if (!verified) {
    return { ok: false, verified: false, note: "", payload: null, error: "invalid_signature" };
  }

  const kObj = await deriveObjectKey(cek, nonce, normSid);
  let ptBytes = null;
  try {
    ptBytes = await aesGcmDecrypt(kObj, nonce, ciphertext, aad);
    const parsed = JSON.parse(utf8Decode(ptBytes));
    if (
      !parsed ||
      typeof parsed !== "object" ||
      Array.isArray(parsed) ||
      parsed.v !== 1 ||
      typeof parsed.note !== "string"
    ) {
      return {
        ok: false,
        verified: false,
        sigVerified: true,
        note: "",
        payload: null,
        error: "invalid_payload",
      };
    }
    return { ok: true, verified: true, note: parsed.note, payload: parsed };
  } catch {
    return {
      ok: false,
      verified: false,
      sigVerified: true,
      note: "",
      payload: null,
      error: "decryption_failed",
    };
  } finally {
    zeroBytes(kObj);
    if (ptBytes) zeroBytes(ptBytes);
  }
}

function constantTimeEqualStr(a, b) {
  const sa = String(a ?? "");
  const sb = String(b ?? "");
  const len = Math.max(sa.length, sb.length);
  let diff = sa.length ^ sb.length;
  for (let i = 0; i < len; i += 1) {
    const ca = i < sa.length ? sa.charCodeAt(i) : 0;
    const cb = i < sb.length ? sb.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0;
}

function toUint8Bytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new TypeError("Expected Uint8Array or ArrayBuffer.");
}

function parsePlainJsonObject(jsonText, label = "payload") {
  const parsed = JSON.parse(jsonText, (key, value) => {
    if (FORBIDDEN_VAULT_KEYS.has(key)) {
      throw new Error(`${label} contains forbidden key "${key}".`);
    }
    return value;
  });
  const proto = parsed && typeof parsed === "object" ? Object.getPrototypeOf(parsed) : null;
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || (proto !== Object.prototype && proto !== null)) {
    throw new Error(`${label} is not a plain JSON object.`);
  }
  return parsed;
}

export function buildTraceMetaAad(channelId, traceId, surfaceId, authorId, epoch) {
  const ch = assertNoPipe(String(channelId ?? "").trim().toLowerCase(), "channelId");
  const tid = assertNoPipe(String(traceId ?? "").trim().toLowerCase(), "traceId");
  const sid = assertNoPipe(String(surfaceId ?? "").trim(), "surfaceId");
  const aid = assertNoPipe(String(authorId ?? "").trim().toLowerCase(), "authorId");
  const ep = assertValidEpoch(epoch);
  return utf8Encode(`${TRACE_META_AAD_PREFIX}${ch}|${tid}|${sid}|${aid}|${ep}`);
}

export function buildTraceBlobAad(channelId, traceId, surfaceId) {
  const ch = assertNoPipe(String(channelId ?? "").trim().toLowerCase(), "channelId");
  const tid = assertNoPipe(String(traceId ?? "").trim().toLowerCase(), "traceId");
  const sid = assertNoPipe(String(surfaceId ?? "").trim(), "surfaceId");
  return utf8Encode(`${TRACE_BLOB_AAD_PREFIX}${ch}|${tid}|${sid}`);
}

function buildTraceSigInput(metaAad, metaNonce, metaCiphertext, expectedBlobBytes) {
  return concatBytes(
    utf8Encode(TRACE_SIG_DOMAIN),
    metaAad,
    PIPE_BYTE,
    metaNonce,
    metaCiphertext,
    PIPE_BYTE,
    utf8Encode(String(expectedBlobBytes)),
  );
}

function validateTraceMetaPayload(metaObj) {
  if (!metaObj || typeof metaObj !== "object" || Array.isArray(metaObj)) {
    return { ok: false, error: "invalid_meta" };
  }
  if (metaObj.v !== 1) {
    return { ok: false, error: "unsupported_trace_version" };
  }
  const kind = metaObj.kind;
  if (!TRACE_ALLOWED_KINDS.has(kind)) {
    return { ok: false, error: "invalid_trace_kind" };
  }
  if (kind === "pin_note") {
    if (typeof metaObj.title !== "string" || typeof metaObj.body !== "string") {
      return { ok: false, error: "invalid_pin_note_meta" };
    }
    return { ok: true, kind, meta: { v: 1, kind: "pin_note", title: metaObj.title, body: metaObj.body } };
  }
  if (typeof metaObj.caption !== "string") {
    return { ok: false, error: "invalid_caption" };
  }
  if (typeof metaObj.fek_b64 !== "string" || !metaObj.fek_b64) {
    return { ok: false, error: "missing_fek" };
  }
  if (typeof metaObj.blob_nonce_b64 !== "string" || !metaObj.blob_nonce_b64) {
    return { ok: false, error: "missing_blob_nonce" };
  }
  if (typeof metaObj.blob_sha384 !== "string" || !TRACE_SHA384_HEX_RE.test(metaObj.blob_sha384)) {
    return { ok: false, error: "invalid_blob_sha384" };
  }
  if (kind === "pin_image") {
    const mime = String(metaObj.mime ?? "").trim().toLowerCase();
    if (!TRACE_ALLOWED_IMAGE_MIMES.has(mime)) {
      return { ok: false, error: "invalid_image_mime" };
    }
    const width = Number(metaObj.width);
    const height = Number(metaObj.height);
    if (!Number.isInteger(width) || width < 1 || !Number.isInteger(height) || height < 1) {
      return { ok: false, error: "invalid_image_dimensions" };
    }
    return {
      ok: true,
      kind,
      meta: {
        v: 1,
        kind: "pin_image",
        caption: metaObj.caption,
        fek_b64: metaObj.fek_b64,
        blob_nonce_b64: metaObj.blob_nonce_b64,
        blob_sha384: metaObj.blob_sha384,
        mime,
        width,
        height,
      },
    };
  }
  // audio_postcard
  if (typeof metaObj.codec !== "string" || !metaObj.codec.trim()) {
    return { ok: false, error: "invalid_audio_codec" };
  }
  const durationMs = Number(metaObj.duration_ms);
  if (!Number.isInteger(durationMs) || durationMs < 1 || durationMs > TRACE_AUDIO_MAX_DURATION_MS) {
    return { ok: false, error: "audio_duration_exceeded" };
  }
  const sampleRate = Number(metaObj.sample_rate);
  if (!Number.isInteger(sampleRate) || sampleRate < 1) {
    return { ok: false, error: "invalid_sample_rate" };
  }
  return {
    ok: true,
    kind,
    meta: {
      v: 1,
      kind: "audio_postcard",
      caption: metaObj.caption,
      fek_b64: metaObj.fek_b64,
      blob_nonce_b64: metaObj.blob_nonce_b64,
      blob_sha384: metaObj.blob_sha384,
      codec: metaObj.codec.trim(),
      duration_ms: durationMs,
      sample_rate: sampleRate,
    },
  };
}

export async function encryptAndSignTrace({
  channelId,
  traceId,
  surfaceId = "default",
  authorId,
  senderDeviceId = "",
  epoch,
  ttlHours = 168,
  kind = null,
  meta = {},
  mediaBytes = null,
  cek,
  ikSigPriv,
  metaNonce = null,
  blobNonce = null,
  fek = null,
}) {
  if (!(cek instanceof Uint8Array) || cek.byteLength !== AES_KEY_BYTES) {
    throw new RangeError(`CEK must be exactly ${AES_KEY_BYTES} bytes.`);
  }
  if (!(ikSigPriv instanceof Uint8Array) || ikSigPriv.byteLength === 0) {
    throw new TypeError("ikSigPriv must be a non-empty Uint8Array.");
  }
  const normChannelId = assertNoPipe(String(channelId ?? "").trim().toLowerCase(), "channelId");
  const normTraceId = assertNoPipe(String(traceId ?? "").trim().toLowerCase(), "traceId");
  const normSurfaceId = assertNoPipe(String(surfaceId ?? "").trim(), "surfaceId");
  const normAuthorId = assertNoPipe(String(authorId ?? "").trim().toLowerCase(), "authorId");
  assertValidEpoch(epoch);

  const traceKind = String(kind ?? meta?.kind ?? "").trim();
  if (!TRACE_ALLOWED_KINDS.has(traceKind)) {
    throw new RangeError(`Unsupported trace kind: ${traceKind}`);
  }

  const usedMetaNonce = metaNonce ?? getRandomBytes(AES_IV_BYTES);
  if (!(usedMetaNonce instanceof Uint8Array) || usedMetaNonce.byteLength !== AES_IV_BYTES) {
    throw new RangeError(`metaNonce must be exactly ${AES_IV_BYTES} bytes.`);
  }

  let metaObj;
  let blobCiphertext = null;
  let blobSha384 = null;
  let expectedBlobBytes = 0;

  if (traceKind === "pin_note") {
    if (mediaBytes !== null && mediaBytes !== undefined && toUint8Bytes(mediaBytes).byteLength > 0) {
      throw new Error("pin_note traces must not include media bytes.");
    }
    if (typeof meta?.title !== "string" || typeof meta?.body !== "string") {
      throw new TypeError("pin_note requires string title and body.");
    }
    metaObj = {
      v: 1,
      kind: "pin_note",
      title: meta.title,
      body: meta.body,
    };
  } else {
    if (mediaBytes === null || mediaBytes === undefined) {
      throw new TypeError(`${traceKind} requires mediaBytes.`);
    }
    const rawMedia = toUint8Bytes(mediaBytes);
    if (rawMedia.byteLength === 0) {
      throw new RangeError(`${traceKind} mediaBytes must not be empty.`);
    }

    let usedFek;
    let ownsFek = false;
    if (fek !== null && fek !== undefined) {
      if (!(fek instanceof Uint8Array) || fek.byteLength !== AES_KEY_BYTES) {
        throw new RangeError(`FEK must be exactly ${AES_KEY_BYTES} bytes.`);
      }
      usedFek = fek;
    } else {
      usedFek = getRandomBytes(AES_KEY_BYTES);
      ownsFek = true;
    }

    const usedBlobNonce = blobNonce ?? getRandomBytes(AES_IV_BYTES);
    if (!(usedBlobNonce instanceof Uint8Array) || usedBlobNonce.byteLength !== AES_IV_BYTES) {
      if (ownsFek) zeroBytes(usedFek);
      throw new RangeError(`blobNonce must be exactly ${AES_IV_BYTES} bytes.`);
    }

    try {
      const blobAad = buildTraceBlobAad(normChannelId, normTraceId, normSurfaceId);
      const encBlob = await aesGcmEncrypt(usedFek, rawMedia, blobAad, usedBlobNonce);
      blobCiphertext = encBlob.ciphertext;
      blobSha384 = await sha384Hex(rawMedia);
      expectedBlobBytes = blobCiphertext.byteLength;

      if (traceKind === "pin_image") {
        const mime = String(meta?.mime ?? "image/png").trim().toLowerCase();
        if (!TRACE_ALLOWED_IMAGE_MIMES.has(mime)) {
          throw new RangeError(`Unsupported trace image mime: ${mime}`);
        }
        const width = Number(meta?.width);
        const height = Number(meta?.height);
        if (!Number.isInteger(width) || width < 1 || !Number.isInteger(height) || height < 1) {
          throw new RangeError("pin_image requires positive integer width and height.");
        }
        metaObj = {
          v: 1,
          kind: "pin_image",
          caption: String(meta?.caption ?? ""),
          fek_b64: toBase64(usedFek),
          blob_nonce_b64: toBase64(usedBlobNonce),
          blob_sha384: blobSha384,
          mime,
          width,
          height,
        };
      } else {
        const durationMs = Number(meta?.duration_ms);
        if (!Number.isInteger(durationMs) || durationMs < 1 || durationMs > TRACE_AUDIO_MAX_DURATION_MS) {
          throw new RangeError(`audio_postcard duration_ms must be between 1 and ${TRACE_AUDIO_MAX_DURATION_MS}.`);
        }
        const sampleRate = Number(meta?.sample_rate ?? 48000);
        if (!Number.isInteger(sampleRate) || sampleRate < 1) {
          throw new RangeError("audio_postcard sample_rate must be a positive integer.");
        }
        const codec = String(meta?.codec ?? "opus").trim();
        if (!codec) {
          throw new RangeError("audio_postcard codec must not be empty.");
        }
        metaObj = {
          v: 1,
          kind: "audio_postcard",
          caption: String(meta?.caption ?? ""),
          fek_b64: toBase64(usedFek),
          blob_nonce_b64: toBase64(usedBlobNonce),
          blob_sha384: blobSha384,
          codec,
          duration_ms: durationMs,
          sample_rate: sampleRate,
        };
      }
    } finally {
      if (ownsFek) zeroBytes(usedFek);
    }
  }

  const metaAad = buildTraceMetaAad(normChannelId, normTraceId, normSurfaceId, normAuthorId, epoch);
  const metaKey = await deriveObjectKey(cek, usedMetaNonce, normTraceId);
  const metaPt = utf8Encode(JSON.stringify(metaObj));
  try {
    const { ciphertext: metaCiphertext } = await aesGcmEncrypt(metaKey, metaPt, metaAad, usedMetaNonce);
    if (metaCiphertext.byteLength < TRACE_META_MIN_BYTES || metaCiphertext.byteLength > TRACE_META_MAX_BYTES) {
      throw new RangeError(
        `Encrypted trace metadata must be between ${TRACE_META_MIN_BYTES} and ${TRACE_META_MAX_BYTES} bytes.`,
      );
    }
    const sigInput = buildTraceSigInput(metaAad, usedMetaNonce, metaCiphertext, expectedBlobBytes);
    const senderSig = await pqSigSign(sigInput, ikSigPriv);
    const payload = {
      id: normTraceId,
      surface_id: normSurfaceId,
      trace_kind: traceKind,
      epoch,
      sender_device_id: senderDeviceId ? String(senderDeviceId) : "",
      ttl_hours: ttlHours,
      meta_nonce: toBase64(usedMetaNonce),
      meta_ciphertext: toBase64(metaCiphertext),
      sender_sig: toBase64(senderSig),
      expected_blob_bytes: expectedBlobBytes,
    };
    return {
      ...payload,
      payload,
      blob_ciphertext: blobCiphertext,
      blob_sha384: blobSha384,
    };
  } finally {
    zeroBytes(metaKey);
    zeroBytes(metaPt);
  }
}

export async function verifyAndDecryptTraceMeta({
  trace,
  channelId = null,
  traceId = null,
  surfaceId = null,
  authorId = null,
  epoch = null,
  cek,
  senderIkSigPub,
}) {
  if (!trace || typeof trace !== "object") {
    return { ok: false, verified: false, meta: null, error: "invalid_trace" };
  }
  if (!(cek instanceof Uint8Array) || cek.byteLength !== AES_KEY_BYTES) {
    return { ok: false, verified: false, meta: null, error: "missing_cek" };
  }
  if (!(senderIkSigPub instanceof Uint8Array) || senderIkSigPub.byteLength === 0) {
    return { ok: false, verified: false, meta: null, error: "missing_sender_key" };
  }

  const rawCh = trace.channel_id ?? channelId;
  const rawTid = trace.id ?? trace.trace_id ?? traceId;
  const rawSid = trace.surface_id ?? surfaceId;
  const rawAid = trace.author_id ?? authorId;
  const rawEp = trace.epoch ?? epoch;

  const expCh = channelId !== null && channelId !== undefined ? String(channelId).trim().toLowerCase() : null;
  const expTid = traceId !== null && traceId !== undefined ? String(traceId).trim().toLowerCase() : null;
  const expSid = surfaceId !== null && surfaceId !== undefined ? String(surfaceId).trim() : null;
  const expAid = authorId !== null && authorId !== undefined ? String(authorId).trim().toLowerCase() : null;

  let normCh;
  let normTid;
  let normSid;
  let normAid;
  let normEp;
  let metaNonce;
  let metaCiphertext;
  let senderSig;
  let expectedBlobBytes;
  let metaAad;

  try {
    normCh = assertNoPipe(String(rawCh ?? "").trim().toLowerCase(), "channelId");
    normTid = assertNoPipe(String(rawTid ?? "").trim().toLowerCase(), "traceId");
    normSid = assertNoPipe(String(rawSid ?? "").trim(), "surfaceId");
    normAid = assertNoPipe(String(rawAid ?? "").trim().toLowerCase(), "authorId");
    normEp = Number(rawEp);
    assertValidEpoch(normEp);

    if (expCh !== null && expCh !== normCh) {
      return { ok: false, verified: false, meta: null, error: "channel_id_mismatch" };
    }
    if (expTid !== null && expTid !== normTid) {
      return { ok: false, verified: false, meta: null, error: "trace_id_mismatch" };
    }
    if (expSid !== null && expSid !== normSid) {
      return { ok: false, verified: false, meta: null, error: "surface_id_mismatch" };
    }
    if (expAid !== null && expAid !== normAid) {
      return { ok: false, verified: false, meta: null, error: "author_id_mismatch" };
    }
    if (epoch !== null && epoch !== undefined && Number(epoch) !== normEp) {
      return { ok: false, verified: false, meta: null, error: "epoch_mismatch" };
    }

    expectedBlobBytes = Number(trace.expected_blob_bytes ?? 0);
    if (!Number.isSafeInteger(expectedBlobBytes) || expectedBlobBytes < 0) {
      return { ok: false, verified: false, meta: null, error: "invalid_expected_blob_bytes" };
    }

    metaNonce = fromBase64(trace.meta_nonce ?? "");
    metaCiphertext = fromBase64(trace.meta_ciphertext ?? "");
    senderSig = fromBase64(trace.sender_sig ?? "");

    if (metaNonce.byteLength !== AES_IV_BYTES) {
      return { ok: false, verified: false, meta: null, error: "invalid_meta_nonce" };
    }
    if (
      metaCiphertext.byteLength < TRACE_META_MIN_BYTES ||
      metaCiphertext.byteLength > TRACE_META_MAX_BYTES
    ) {
      return { ok: false, verified: false, meta: null, error: "invalid_meta_ciphertext_length" };
    }
    if (senderSig.byteLength === 0) {
      return { ok: false, verified: false, meta: null, error: "missing_signature" };
    }

    metaAad = buildTraceMetaAad(normCh, normTid, normSid, normAid, normEp);
  } catch (err) {
    return {
      ok: false,
      verified: false,
      meta: null,
      error: err instanceof Error ? err.message : "malformed_trace",
    };
  }

  // Fail-closed: verify hybrid signature BEFORE deriving meta key or decrypting.
  const sigInput = buildTraceSigInput(metaAad, metaNonce, metaCiphertext, expectedBlobBytes);
  let verified = false;
  try {
    verified = await pqSigVerify(sigInput, senderSig, senderIkSigPub);
  } catch {
    verified = false;
  }
  if (!verified) {
    return { ok: false, verified: false, meta: null, error: "invalid_signature" };
  }

  const metaKey = await deriveObjectKey(cek, metaNonce, normTid);
  let ptBytes = null;
  try {
    ptBytes = await aesGcmDecrypt(metaKey, metaNonce, metaCiphertext, metaAad);
    const parsed = parsePlainJsonObject(utf8Decode(ptBytes), "Trace metadata");
    const validated = validateTraceMetaPayload(parsed);
    if (!validated.ok) {
      return {
        ok: false,
        verified: false,
        sigVerified: true,
        meta: null,
        error: validated.error,
      };
    }
    if (trace.trace_kind && String(trace.trace_kind).trim() !== validated.kind) {
      return {
        ok: false,
        verified: false,
        sigVerified: true,
        meta: null,
        error: "trace_kind_mismatch",
      };
    }
    if (validated.kind === "pin_note" && expectedBlobBytes !== 0) {
      return {
        ok: false,
        verified: false,
        sigVerified: true,
        meta: null,
        error: "unexpected_blob_for_note",
      };
    }
    if (validated.kind !== "pin_note" && expectedBlobBytes < AES_TAG_BYTES) {
      return {
        ok: false,
        verified: false,
        sigVerified: true,
        meta: null,
        error: "missing_expected_blob_bytes",
      };
    }
    return {
      ok: true,
      verified: true,
      meta: validated.meta,
      traceKind: validated.kind,
      expectedBlobBytes,
      channelId: normCh,
      traceId: normTid,
      surfaceId: normSid,
      authorId: normAid,
      epoch: normEp,
    };
  } catch {
    return {
      ok: false,
      verified: false,
      sigVerified: true,
      meta: null,
      error: "decryption_failed",
    };
  } finally {
    zeroBytes(metaKey);
    if (ptBytes) zeroBytes(ptBytes);
  }
}

export async function decryptTraceBlob({
  meta,
  blobCiphertext,
  channelId,
  traceId,
  surfaceId,
  expectedBlobBytes = null,
}) {
  const validated = validateTraceMetaPayload(meta);
  if (!validated.ok) {
    return { ok: false, bytes: null, error: validated.error };
  }
  if (validated.kind === "pin_note") {
    return { ok: false, bytes: null, error: "note_has_no_blob" };
  }
  const cleanMeta = validated.meta;
  let bytes;
  try {
    bytes = toUint8Bytes(blobCiphertext);
  } catch {
    return { ok: false, bytes: null, error: "invalid_blob_bytes" };
  }
  if (bytes.byteLength < AES_TAG_BYTES) {
    return { ok: false, bytes: null, error: "blob_too_short" };
  }
  if (expectedBlobBytes !== null && expectedBlobBytes !== undefined) {
    const exp = Number(expectedBlobBytes);
    if (!Number.isSafeInteger(exp) || bytes.byteLength !== exp) {
      return { ok: false, bytes: null, error: "blob_size_mismatch" };
    }
  }

  let fek = null;
  let blobNonce = null;
  let blobAad = null;
  try {
    fek = fromBase64(cleanMeta.fek_b64);
    blobNonce = fromBase64(cleanMeta.blob_nonce_b64);
    if (fek.byteLength !== AES_KEY_BYTES) {
      return { ok: false, bytes: null, error: "invalid_fek_length" };
    }
    if (blobNonce.byteLength !== AES_IV_BYTES) {
      return { ok: false, bytes: null, error: "invalid_blob_nonce_length" };
    }
    blobAad = buildTraceBlobAad(channelId, traceId, surfaceId);
    const ptBytes = await aesGcmDecrypt(fek, blobNonce, bytes, blobAad);
    // Verify SHA-384 digest over decrypted plaintext BEFORE returning media bytes.
    const actualSha = await sha384Hex(ptBytes);
    if (!constantTimeEqualStr(actualSha, cleanMeta.blob_sha384)) {
      zeroBytes(ptBytes);
      return { ok: false, bytes: null, error: "blob_sha384_mismatch" };
    }
    return {
      ok: true,
      bytes: ptBytes,
      sha384: actualSha,
      mime: cleanMeta.kind === "pin_image" ? cleanMeta.mime : null,
      codec: cleanMeta.kind === "audio_postcard" ? cleanMeta.codec : null,
      duration_ms: cleanMeta.kind === "audio_postcard" ? cleanMeta.duration_ms : null,
    };
  } catch {
    return { ok: false, bytes: null, error: "blob_decryption_failed" };
  } finally {
    if (fek) zeroBytes(fek);
  }
}

function sanitizeArchivedField(value, maxLen) {
  if (typeof value !== "string") return "";
  const cleaned = value.replace(ARCHIVED_ORIGIN_CONTROL_RE, "").trim();
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen) : cleaned;
}

export function parseArchivedOrigin(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const source = typeof raw.source === "string" ? raw.source.trim().toLowerCase() : "";
  if (!ARCHIVED_ORIGIN_SOURCES.has(source)) {
    return null;
  }
  return {
    source,
    original_author: sanitizeArchivedField(raw.original_author, ARCHIVED_ORIGIN_MAX_AUTHOR_LEN),
    original_author_name: sanitizeArchivedField(raw.original_author_name, ARCHIVED_ORIGIN_MAX_NAME_LEN),
    original_timestamp: sanitizeArchivedField(raw.original_timestamp, ARCHIVED_ORIGIN_MAX_TIMESTAMP_LEN),
    original_message_id: sanitizeArchivedField(raw.original_message_id, ARCHIVED_ORIGIN_MAX_ID_LEN),
  };
}

export function resolveDisplayedArchivedOrigin(message, channel) {
  if (!channel || channel.is_archived !== true) {
    return null;
  }
  if (!message || typeof message !== "object") {
    return null;
  }
  const rawOrigin = message.archived_origin ?? message.payload?.archived_origin ?? null;
  return parseArchivedOrigin(rawOrigin);
}

function stripBridgeControlChars(value) {
  return value.replace(BRIDGE_CONTROL_RE, "").trim();
}

export function normalizeBridgeBadge(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const rawBotId = raw.bot_user_id ?? raw.botUserId ?? raw.id;
  if (typeof rawBotId !== "string" && typeof rawBotId !== "number") {
    return null;
  }
  const botUserId = stripBridgeControlChars(String(rawBotId));
  if (!botUserId) {
    return null;
  }
  const network = typeof raw.network === "string" ? stripBridgeControlChars(raw.network).toLowerCase() : "";
  if (!VALID_BRIDGE_NETWORKS.has(network)) {
    return null;
  }
  const defaultLabel = BRIDGE_NETWORK_LABELS[network];
  const rawLabel = typeof (raw.network_label ?? raw.networkLabel) === "string"
    ? stripBridgeControlChars(raw.network_label ?? raw.networkLabel)
    : "";
  const networkLabel = (rawLabel || defaultLabel).slice(0, 32);
  const rawUsername = typeof raw.username === "string" ? stripBridgeControlChars(raw.username) : "";
  const rawDisplay = typeof (raw.display_name ?? raw.displayName) === "string"
    ? stripBridgeControlChars(raw.display_name ?? raw.displayName)
    : "";
  const username = (rawUsername || rawDisplay || `${network}-bridge`).slice(0, 64);
  const displayName = (rawDisplay || rawUsername || `${networkLabel} Bridge`).slice(0, 64);
  return {
    bot_user_id: botUserId,
    username,
    display_name: displayName,
    network,
    network_label: networkLabel,
  };
}

export function parseBridgedAuthor(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const externalNetwork =
    typeof raw.external_network === "string"
      ? stripBridgeControlChars(raw.external_network).toLowerCase()
      : "";
  if (!VALID_BRIDGE_NETWORKS.has(externalNetwork)) {
    return null;
  }
  if (typeof raw.external_handle !== "string") {
    return null;
  }
  const externalHandle = stripBridgeControlChars(raw.external_handle);
  if (externalHandle.length < 1 || externalHandle.length > BRIDGED_AUTHOR_MAX_HANDLE_LEN) {
    return null;
  }
  if (typeof raw.display_name !== "string") {
    return null;
  }
  const displayName = stripBridgeControlChars(raw.display_name);
  if (displayName.length < 1 || displayName.length > BRIDGED_AUTHOR_MAX_DISPLAY_NAME_LEN) {
    return null;
  }
  let externalMessageId = "";
  if (raw.external_message_id !== undefined && raw.external_message_id !== null) {
    if (typeof raw.external_message_id !== "string") {
      return null;
    }
    externalMessageId = stripBridgeControlChars(raw.external_message_id);
    if (externalMessageId.length > BRIDGED_AUTHOR_MAX_MESSAGE_ID_LEN) {
      return null;
    }
  }
  return {
    external_network: externalNetwork,
    external_handle: externalHandle,
    display_name: displayName,
    external_message_id: externalMessageId,
  };
}

export function resolveDisplayedBridgedAuthor(
  message,
  activeBridges,
  { knownCampfireHandles = null, localHomeDomain = "" } = {},
) {
  if (!message || typeof message !== "object" || !Array.isArray(activeBridges) || activeBridges.length === 0) {
    return null;
  }
  const authorId =
    typeof message.author_id === "string" ? message.author_id.trim().toLowerCase() : "";
  if (!authorId) {
    return null;
  }
  let matchedBridge = null;
  for (const rawBridge of activeBridges) {
    const bridge = normalizeBridgeBadge(rawBridge);
    if (bridge && bridge.bot_user_id.trim().toLowerCase() === authorId) {
      matchedBridge = bridge;
      break;
    }
  }
  if (!matchedBridge) {
    return null;
  }

  const rawAuthor = message.bridged_author ?? message.payload?.bridged_author ?? null;
  const parsed = parseBridgedAuthor(rawAuthor);
  if (!parsed || parsed.external_network !== matchedBridge.network) {
    return null;
  }

  if (parsed.external_network === "matrix" && !MATRIX_HANDLE_RE.test(parsed.external_handle)) {
    return null;
  }
  if (parsed.external_network === "xmpp" && !XMPP_HANDLE_RE.test(parsed.external_handle)) {
    return null;
  }

  const candidateHandle = parsed.external_handle.replace(/^@+/, "").toLowerCase();
  const candidateName = parsed.display_name.replace(/^@+/, "").toLowerCase();
  const candidates = [candidateHandle, candidateName];
  if (parsed.external_network === "xmpp") {
    candidates.push(candidateHandle.split("/")[0]);
  }
  if (parsed.external_network === "matrix") {
    candidates.push(candidateHandle.replace(":", "@"));
  }

  if (knownCampfireHandles && typeof knownCampfireHandles[Symbol.iterator] === "function") {
    const knownSet = new Set();
    for (const entry of knownCampfireHandles) {
      if (typeof entry !== "string") continue;
      const norm = entry.trim().toLowerCase();
      if (norm) knownSet.add(norm);
    }
    if (knownSet.size > 0) {
      for (const c of candidates) {
        if (c && knownSet.has(c)) {
          return null;
        }
      }
    }
  }

  const normDomain =
    typeof localHomeDomain === "string"
      ? localHomeDomain.trim().toLowerCase().replace(/^@+/, "").replace(/\.+$/, "")
      : "";
  if (normDomain) {
    const atSuffix = `@${normDomain}`;
    const colonSuffix = `:${normDomain}`;
    for (const c of candidates) {
      if (c && (c.endsWith(atSuffix) || c.endsWith(colonSuffix))) {
        return null;
      }
    }
  }

  return parsed;
}

function serializeMessagePayload(payloadObj) {
  if (typeof payloadObj === "string") {
    return utf8Encode(JSON.stringify({ v: 1, kind: "text", body: payloadObj }));
  }
  if (payloadObj && typeof payloadObj === "object") {
    return utf8Encode(JSON.stringify(payloadObj));
  }
  throw new TypeError("payloadObj must be a string or object.");
}

export async function encryptChannelMessage({
  channelId,
  messageId,
  authorId,
  senderDeviceId,
  epoch,
  replyToId = null,
  payloadObj,
  cek,
  ikSigPriv,
  messageType = "default",
  attachmentIds = null,
  deniable = false,
  pad = true,
  dmRatchet = null,
}) {
  const rawPt = serializeMessagePayload(payloadObj);
  const pt = pad ? padMessagePayload(rawPt) : rawPt;
  if (dmRatchet && typeof dmRatchet.encryptNext === "function") {
    try {
      const rEnv = await dmRatchet.encryptNext(messageId, authorId, pt, {
        epoch,
        senderDeviceId,
        replyToId,
      });
      let senderSigB64 = null;
      if (!deniable) {
        const sigInput = concatBytes(
          utf8Encode(MSG_SIG_DOMAIN),
          rEnv.aad,
          PIPE_BYTE,
          rEnv.nonce,
          rEnv.ciphertext,
        );
        const senderSig = await pqSigSign(sigInput, ikSigPriv);
        senderSigB64 = toBase64(senderSig);
      }
      const req = {
        id: String(messageId),
        sender_device_id: String(senderDeviceId),
        epoch,
        reply_to_id: replyToId ?? null,
        message_type: messageType,
        nonce: toBase64(rEnv.nonce),
        ciphertext: toBase64(rEnv.ciphertext),
        sender_sig: senderSigB64,
        chain_index: rEnv.chainIndex,
        ratchet_header: rEnv.ratchetHeader,
      };
      if (Array.isArray(attachmentIds)) {
        req.attachment_ids = attachmentIds.map(String);
      }
      return req;
    } finally {
      zeroBytes(rawPt);
      if (pt !== rawPt) zeroBytes(pt);
    }
  }
  const nonce = getRandomBytes(AES_IV_BYTES);
  const aad = buildMessageAad(channelId, messageId, authorId, epoch, replyToId);
  const kObj = await deriveObjectKey(cek, nonce, messageId);
  try {
    const { ciphertext } = await aesGcmEncrypt(kObj, pt, aad, nonce);
    let senderSigB64 = null;
    if (!deniable) {
      const sigInput = concatBytes(
        utf8Encode(MSG_SIG_DOMAIN),
        aad,
        PIPE_BYTE,
        nonce,
        ciphertext,
      );
      const senderSig = await pqSigSign(sigInput, ikSigPriv);
      senderSigB64 = toBase64(senderSig);
    }
    const req = {
      id: String(messageId),
      sender_device_id: String(senderDeviceId),
      epoch,
      reply_to_id: replyToId ?? null,
      message_type: messageType,
      nonce: toBase64(nonce),
      ciphertext: toBase64(ciphertext),
      sender_sig: senderSigB64,
    };
    if (Array.isArray(attachmentIds)) {
      req.attachment_ids = attachmentIds.map(String);
    }
    return req;
  } finally {
    zeroBytes(kObj);
    zeroBytes(rawPt);
    if (pt !== rawPt) zeroBytes(pt);
  }
}

export async function encryptMessageEdit({
  channelId,
  messageId,
  authorId,
  senderDeviceId,
  epoch,
  payloadObj,
  cek,
  ikSigPriv,
  deniable = false,
  pad = true,
}) {
  const nonce = getRandomBytes(AES_IV_BYTES);
  const aad = buildMessageEditAad(channelId, messageId, authorId, epoch);
  const kObj = await deriveObjectKey(cek, nonce, messageId);
  const rawPt = serializeMessagePayload(payloadObj);
  const pt = pad ? padMessagePayload(rawPt) : rawPt;
  try {
    const { ciphertext } = await aesGcmEncrypt(kObj, pt, aad, nonce);
    let senderSigB64 = null;
    if (!deniable) {
      const sigInput = concatBytes(
        utf8Encode(MSG_EDIT_SIG_DOMAIN),
        aad,
        PIPE_BYTE,
        nonce,
        ciphertext,
      );
      const senderSig = await pqSigSign(sigInput, ikSigPriv);
      senderSigB64 = toBase64(senderSig);
    }
    return {
      sender_device_id: String(senderDeviceId),
      epoch,
      nonce: toBase64(nonce),
      ciphertext: toBase64(ciphertext),
      sender_sig: senderSigB64,
    };
  } finally {
    zeroBytes(kObj);
    zeroBytes(rawPt);
    if (pt !== rawPt) zeroBytes(pt);
  }
}

export async function decryptAndVerifyMessage({
  rawMessage,
  channelId,
  cek,
  senderIkSigPub,
  allowDeniable1to1 = false,
  dmRatchet = null,
}) {
  if (!rawMessage || typeof rawMessage !== "object") {
    return {
      ok: false,
      deleted: false,
      edited: false,
      verified: false,
      payload: null,
      text: "",
      kind: "error",
      error: "invalid_message",
    };
  }

  const edited = rawMessage.edited_at !== null && rawMessage.edited_at !== undefined;
  if (rawMessage.deleted_at !== null && rawMessage.deleted_at !== undefined) {
    return {
      ok: true,
      deleted: true,
      edited,
      verified: false,
      payload: null,
      text: "",
      kind: "deleted",
    };
  }

  const hasRatchetEnvelope =
    (rawMessage.chain_index !== null && rawMessage.chain_index !== undefined) ||
    (rawMessage.ratchet_header !== null && rawMessage.ratchet_header !== undefined);

  if (hasRatchetEnvelope) {
    if (!allowDeniable1to1 || !dmRatchet || typeof dmRatchet.decryptAt !== "function") {
      return {
        ok: false,
        deleted: false,
        edited,
        verified: false,
        payload: null,
        text: "",
        kind: "error",
        error: "unsupported_ratchet_envelope",
      };
    }
    const rawSig = rawMessage.sender_sig;
    let hasSig = false;
    if (rawSig === null || rawSig === undefined) {
      hasSig = false;
    } else if (typeof rawSig === "string" && rawSig.length > 0) {
      hasSig = true;
    } else {
      return {
        ok: false,
        deleted: false,
        edited,
        verified: false,
        payload: null,
        text: "",
        kind: "error",
        error: "malformed_signature",
      };
    }
    if (hasSig && !(senderIkSigPub instanceof Uint8Array)) {
      return {
        ok: false,
        deleted: false,
        edited,
        verified: false,
        payload: null,
        text: "",
        kind: "error",
        error: "missing_sender_key",
      };
    }
    const chainIdx = Number(rawMessage.chain_index);
    const ratchetHeader = rawMessage.ratchet_header;
    if (!Number.isInteger(chainIdx) || chainIdx < 0 || !ratchetHeader || typeof ratchetHeader !== "object") {
      return {
        ok: false,
        deleted: false,
        edited,
        verified: false,
        payload: null,
        text: "",
        kind: "error",
        error: "malformed_ratchet_envelope",
      };
    }
    let nonce;
    let ciphertext;
    let verified = false;
    try {
      nonce = fromBase64(rawMessage.nonce ?? "");
      ciphertext = fromBase64(rawMessage.ciphertext ?? "");
      if (nonce.byteLength !== AES_IV_BYTES || ciphertext.byteLength < AES_TAG_BYTES) {
        return {
          ok: false,
          deleted: false,
          edited,
          verified: false,
          payload: null,
          text: "",
          kind: "error",
          error: "invalid_ciphertext",
        };
      }
      if (hasSig) {
        const senderSig = fromBase64(rawSig);
        const dhPubB64 = typeof ratchetHeader.dh_pub_b64 === "string" ? ratchetHeader.dh_pub_b64.trim() : "";
        const chNorm = String(channelId ?? rawMessage.channel_id ?? "").trim().toLowerCase();
        const objNorm = String(rawMessage.id ?? "").trim().toLowerCase();
        const authNorm = String(rawMessage.author_id ?? "").trim().toLowerCase();
        const ep = Number(rawMessage.epoch ?? 1);
        const devNorm = String(rawMessage.sender_device_id ?? "").trim().toLowerCase();
        const repNorm = rawMessage.reply_to_id ? String(rawMessage.reply_to_id).trim().toLowerCase() : "";
        const spqrAad = await buildSpqrAad(
          chNorm,
          objNorm,
          authNorm,
          ep,
          devNorm,
          chainIdx,
          dhPubB64,
          repNorm || null,
          {
            pn: ratchetHeader.pn ?? 0,
            kemPubB64: ratchetHeader.kem_pub_b64 ?? null,
            kemCiphertextB64: ratchetHeader.kem_ciphertext_b64 ?? null,
            pqAt: ratchetHeader.pq_at ?? null,
          },
        );
        const sigDomain = edited ? MSG_EDIT_SIG_DOMAIN : MSG_SIG_DOMAIN;
        const sigInput = concatBytes(utf8Encode(sigDomain), spqrAad, PIPE_BYTE, nonce, ciphertext);
        try {
          verified = await pqSigVerify(sigInput, senderSig, senderIkSigPub);
        } catch {
          verified = false;
        }
        if (!verified) {
          return {
            ok: false,
            deleted: false,
            edited,
            verified: false,
            payload: null,
            text: "",
            kind: "error",
            error: "invalid_signature",
          };
        }
      }
    } catch (err) {
      return {
        ok: false,
        deleted: false,
        edited,
        verified: false,
        payload: null,
        text: "",
        kind: "error",
        error: err instanceof Error ? err.message : "malformed_envelope",
      };
    }

    let ptBytes = null;
    try {
      ptBytes = await dmRatchet.decryptAt(
        chainIdx,
        rawMessage.id,
        rawMessage.author_id,
        Number(rawMessage.epoch ?? 1),
        rawMessage.sender_device_id,
        nonce,
        ciphertext,
        ratchetHeader,
        { replyToId: rawMessage.reply_to_id ?? null },
      );
      const unpadded = unpadMessagePayload(ptBytes);
      const rawText = utf8Decode(unpadded);
      let payload = null;
      try {
        const parsed = JSON.parse(rawText);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          payload = parsed;
        }
      } catch {
        payload = null;
      }
      if (payload) {
        const kind = typeof payload.kind === "string" && payload.kind.length > 0 ? payload.kind : "text";
        const text =
          typeof payload.body === "string"
            ? payload.body
            : payload.body !== null && payload.body !== undefined
              ? String(payload.body)
              : rawText;
        return { ok: true, deleted: false, edited, verified, ratcheted: true, payload, text, kind };
      }
      return {
        ok: true,
        deleted: false,
        edited,
        verified,
        ratcheted: true,
        payload: { v: 1, kind: "text", body: rawText },
        text: rawText,
        kind: "text",
      };
    } catch {
      return {
        ok: false,
        deleted: false,
        edited,
        verified: false,
        sigVerified: verified,
        payload: null,
        text: "",
        kind: "error",
        error: "decryption_failed",
      };
    } finally {
      if (ptBytes) zeroBytes(ptBytes);
    }
  }

  if (!(cek instanceof Uint8Array) || cek.byteLength !== AES_KEY_BYTES) {
    return {
      ok: false,
      deleted: false,
      edited,
      verified: false,
      payload: null,
      text: "",
      kind: "error",
      error: "missing_cek",
    };
  }

  const rawSig = rawMessage.sender_sig;
  let hasSig = false;
  if (rawSig === null || rawSig === undefined) {
    hasSig = false;
  } else if (typeof rawSig === "string" && rawSig.length > 0) {
    hasSig = true;
  } else {
    return {
      ok: false,
      deleted: false,
      edited,
      verified: false,
      payload: null,
      text: "",
      kind: "error",
      error: "malformed_signature",
    };
  }
  const msgType = String(rawMessage.message_type ?? "default");
  const deniableAccepted =
    allowDeniable1to1 &&
    hasRatchetEnvelope &&
    dmRatchet != null &&
    !hasSig &&
    msgType === "default";

  if (hasSig && !(senderIkSigPub instanceof Uint8Array)) {
    return {
      ok: false,
      deleted: false,
      edited,
      verified: false,
      payload: null,
      text: "",
      kind: "error",
      error: "missing_sender_key",
    };
  }
  if (!hasSig && !deniableAccepted) {
    return {
      ok: false,
      deleted: false,
      edited,
      verified: false,
      payload: null,
      text: "",
      kind: "error",
      error: "missing_signature",
    };
  }

  let nonce;
  let ciphertext;
  let senderSig = new Uint8Array(0);
  let aad;
  try {
    nonce = fromBase64(rawMessage.nonce ?? "");
    ciphertext = fromBase64(rawMessage.ciphertext ?? "");
    if (hasSig) {
      senderSig = fromBase64(rawSig);
    }
    if (nonce.byteLength !== AES_IV_BYTES || ciphertext.byteLength < AES_TAG_BYTES) {
      return {
        ok: false,
        deleted: false,
        edited,
        verified: false,
        payload: null,
        text: "",
        kind: "error",
        error: "invalid_ciphertext",
      };
    }
    const ch = channelId ?? rawMessage.channel_id;
    const epoch = Number(rawMessage.epoch);
    aad = edited
      ? buildMessageEditAad(ch, rawMessage.id, rawMessage.author_id, epoch)
      : buildMessageAad(ch, rawMessage.id, rawMessage.author_id, epoch, rawMessage.reply_to_id ?? null);
  } catch (err) {
    return {
      ok: false,
      deleted: false,
      edited,
      verified: false,
      payload: null,
      text: "",
      kind: "error",
      error: err instanceof Error ? err.message : "malformed_envelope",
    };
  }

  // Fail-closed: whenever a signature is present, ALWAYS verify BEFORE AES-GCM decryption.
  let verified = false;
  if (hasSig) {
    const sigDomain = edited ? MSG_EDIT_SIG_DOMAIN : MSG_SIG_DOMAIN;
    const sigInput = concatBytes(utf8Encode(sigDomain), aad, PIPE_BYTE, nonce, ciphertext);
    try {
      verified = await pqSigVerify(sigInput, senderSig, senderIkSigPub);
    } catch {
      verified = false;
    }
    if (!verified) {
      return {
        ok: false,
        deleted: false,
        edited,
        verified: false,
        payload: null,
        text: "",
        kind: "error",
        error: "invalid_signature",
      };
    }
  }

  const kObj = await deriveObjectKey(cek, nonce, rawMessage.id);
  let ptBytes = null;
  try {
    ptBytes = await aesGcmDecrypt(kObj, nonce, ciphertext, aad);
    const unpadded = unpadMessagePayload(ptBytes);
    const rawText = utf8Decode(unpadded);
    let payload = null;
    try {
      const parsed = JSON.parse(rawText);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        payload = parsed;
      }
    } catch {
      payload = null;
    }

    if (payload) {
      const kind = typeof payload.kind === "string" && payload.kind.length > 0 ? payload.kind : "text";
      let text = "";
      if (typeof payload.body === "string") {
        text = payload.body;
      } else if (payload.body !== null && payload.body !== undefined) {
        text = String(payload.body);
      } else {
        text = rawText;
      }
      const hasRawOrigin = Object.prototype.hasOwnProperty.call(payload, "archived_origin");
      const archivedOrigin = hasRawOrigin ? parseArchivedOrigin(payload.archived_origin) : null;
      const hasRawBridged = Object.prototype.hasOwnProperty.call(payload, "bridged_author");
      const bridgedAuthor = hasRawBridged ? parseBridgedAuthor(payload.bridged_author) : null;
      let outPayload = payload;
      if (hasRawOrigin || hasRawBridged) {
        outPayload = { ...payload };
        if (hasRawOrigin) {
          if (archivedOrigin) {
            outPayload.archived_origin = archivedOrigin;
          } else {
            delete outPayload.archived_origin;
          }
        }
        if (hasRawBridged) {
          if (bridgedAuthor) {
            outPayload.bridged_author = bridgedAuthor;
          } else {
            delete outPayload.bridged_author;
          }
        }
      }
      const result = {
        ok: true,
        deleted: false,
        edited,
        verified,
        payload: outPayload,
        text,
        kind,
      };
      if (archivedOrigin) {
        result.archived_origin = archivedOrigin;
      }
      if (bridgedAuthor) {
        result.bridged_author = bridgedAuthor;
      }
      return result;
    }

    return {
      ok: true,
      deleted: false,
      edited,
      verified,
      payload: { v: 1, kind: "text", body: rawText },
      text: rawText,
      kind: "text",
    };
  } catch {
    return {
      ok: false,
      deleted: false,
      edited,
      verified: false,
      sigVerified: verified,
      payload: null,
      text: "",
      kind: "error",
      error: "decryption_failed",
    };
  } finally {
    zeroBytes(kObj);
    if (ptBytes) zeroBytes(ptBytes);
  }
}

export async function computeKeyFingerprintSha384(pubBytes) {
  return sha384Hex(pubBytes);
}

// ---------------------------------------------------------------------------
// Phase 15: Immortal Communities M-of-N Quorum & Hearth Keeper Log
// ---------------------------------------------------------------------------

export const COMMUNITY_ROOT_DOMAIN = "campfire-community-root-v1|";
export const COMMUNITY_MIGRATION_SIG_DOMAIN = "campfire-community-migration-v1|";
export const COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN = "campfire-community-quorum-update-v1|";
export const REPLICATION_LOG_SIG_DOMAIN = "campfire-replication-log-v1|";
export const REPLICATION_LOG_GENESIS_PREV_HASH = "0".repeat(96);
export const MIN_COMMUNITY_STEWARDS = 1;
export const MAX_COMMUNITY_STEWARDS = 16;
export const ALLOWED_REPLICATION_ENTRY_TYPES = new Set([
  "blob_manifest",
  "cek_envelope",
  "channel_state",
  "identity_key",
  "message_ciphertext",
  "message_tombstone",
  "poll_ciphertext",
  "trace_ciphertext",
]);

const HEX_SHA384_LOWER_RE = /^[0-9a-f]{96}$/;
const IMMORTAL_DOMAIN_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IMMORTAL_HYBRID_SIG_PUB_BYTES = 1984;
const IMMORTAL_HYBRID_SIG_BYTES = 3373;
const MIGRATION_CERT_PAYLOAD_KEYS = [
  "community_id",
  "issued_at",
  "monotonic_seq",
  "new_api_base_url",
  "new_domain",
  "new_server_sig_fp",
  "new_server_sig_pub",
  "old_domain",
  "reason",
  "threshold",
];

function isStrictSafeInt(value) {
  return typeof value === "number" && Number.isSafeInteger(value);
}

function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isLoopbackDomainHost(hostname) {
  const h = String(hostname ?? "").trim().toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1";
}

function decodeStrictBase64(b64, expectedLen) {
  if (typeof b64 !== "string" || b64.length === 0) return null;
  if (/\s/.test(b64)) return null;
  try {
    const bytes = fromBase64(b64);
    if (bytes.byteLength !== expectedLen) return null;
    if (toBase64(bytes) !== b64) return null;
    return bytes;
  } catch {
    return null;
  }
}

function canonicalizeJsonValue(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new RangeError("canonicalJsonUtf8 cannot serialize non-finite numbers.");
    }
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJsonValue(item)).join(",")}]`;
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = [];
    for (const key of keys) {
      const val = value[key];
      if (val === undefined) {
        throw new TypeError(`canonicalJsonUtf8 cannot serialize undefined property "${key}".`);
      }
      parts.push(`${JSON.stringify(key)}:${canonicalizeJsonValue(val)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new TypeError(`canonicalJsonUtf8 cannot serialize value of type ${typeof value}.`);
}

/**
 * Serialize a JSON value to canonical compact UTF-8 bytes with sorted keys,
 * separators (",", ":"), and unescaped UTF-8 characters.
 */
export function canonicalJsonUtf8(value) {
  return utf8Encode(canonicalizeJsonValue(value));
}

function validateSafeMigrationApiBaseUrl(rawUrl, expectedDomain) {
  if (typeof rawUrl !== "string" || !rawUrl || rawUrl !== rawUrl.trim()) {
    return { ok: false, reason: "invalid_new_api_base_url" };
  }
  if (rawUrl.includes("?") || rawUrl.includes("#")) {
    return { ok: false, reason: "unsafe_new_api_base_url" };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: "invalid_new_api_base_url" };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, reason: "unsafe_new_api_base_url" };
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    return { ok: false, reason: "unsafe_new_api_base_url" };
  }
  const host = String(parsed.hostname || "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
  if (
    parsed.protocol !== "https:" &&
    !(parsed.protocol === "http:" && isLoopbackDomainHost(host))
  ) {
    return { ok: false, reason: "insecure_new_api_base_url" };
  }
  if (!host || (host !== expectedDomain && !host.endsWith(`.${expectedDomain}`))) {
    return { ok: false, reason: "new_api_base_url_host_mismatch" };
  }
  return { ok: true, url: rawUrl.replace(/\/+$/, ""), origin: parsed.origin };
}

const MAX_MIGRATION_REASON_LEN = 256;
const STRICT_UTC_ISO_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|\+00:00)$/;

function validateIssuedAt(value) {
  if (isStrictSafeInt(value) && value > 0) return true;
  if (typeof value !== "string") return false;
  if (value.length === 0 || value !== value.trim()) return false;
  const match = STRICT_UTC_ISO_RE.exec(value);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return false;
  const d = new Date(ms);
  return (
    d.getUTCFullYear() === year &&
    d.getUTCMonth() + 1 === month &&
    d.getUTCDate() === day &&
    d.getUTCHours() === hour &&
    d.getUTCMinutes() === minute &&
    d.getUTCSeconds() === second
  );
}

/**
 * Compute immutable SHA-384 hex community_id over (threshold, sorted unique steward fps).
 */
export async function computeCommunityId(threshold, stewardFingerprints) {
  if (!isStrictSafeInt(threshold)) {
    throw new RangeError("threshold must be an integer.");
  }
  if (!Array.isArray(stewardFingerprints)) {
    throw new TypeError("stewardFingerprints must be an array of SHA-384 hex fingerprints.");
  }
  const count = stewardFingerprints.length;
  if (threshold < MIN_COMMUNITY_STEWARDS || threshold > count || count > MAX_COMMUNITY_STEWARDS) {
    throw new RangeError(
      `Require ${MIN_COMMUNITY_STEWARDS} <= threshold (${threshold}) <= len(stewards) (${count}) <= ${MAX_COMMUNITY_STEWARDS}.`,
    );
  }
  const normalized = stewardFingerprints.map((raw) => {
    if (typeof raw !== "string") {
      throw new TypeError("Steward fingerprint must be a string.");
    }
    const fp = raw.trim().toLowerCase();
    if (!HEX_SHA384_LOWER_RE.test(fp)) {
      throw new RangeError("Steward fingerprint must be 96 lowercase hex chars.");
    }
    return fp;
  });
  const unique = new Set(normalized);
  if (unique.size !== normalized.length) {
    throw new RangeError("Steward fingerprints must be unique.");
  }
  const sortedFps = [...normalized].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const payload = { steward_fingerprints: sortedFps, threshold };
  return sha384Hex(concatBytes(utf8Encode(COMMUNITY_ROOT_DOMAIN), canonicalJsonUtf8(payload)));
}

/**
 * Fail-closed verification of an M-of-N PQ-signed DomainMigrationCertificate.
 * Uses a single COMMUNITY_MIGRATION_SIG_DOMAIN prefix (never double-prefixed).
 */
export async function verifyDomainMigrationCert(
  cert,
  activeStewards,
  {
    requiredThreshold,
    expectedCommunityId = null,
    lastSeq = null,
    verifySigFn = pqSigVerify,
  } = {},
) {
  if (!isPlainObject(cert)) {
    return { ok: false, reason: "cert_must_be_object" };
  }
  if (typeof verifySigFn !== "function") {
    return { ok: false, reason: "missing_verify_fn" };
  }
  for (const key of MIGRATION_CERT_PAYLOAD_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(cert, key)) {
      return { ok: false, reason: "missing_cert_fields" };
    }
  }
  if (!Object.prototype.hasOwnProperty.call(cert, "quorum_sigs")) {
    return { ok: false, reason: "missing_quorum_sigs" };
  }

  if (
    !isStrictSafeInt(requiredThreshold) ||
    requiredThreshold < MIN_COMMUNITY_STEWARDS ||
    requiredThreshold > MAX_COMMUNITY_STEWARDS
  ) {
    return { ok: false, reason: "invalid_required_threshold" };
  }
  if (!Array.isArray(activeStewards) || activeStewards.length < requiredThreshold || activeStewards.length > MAX_COMMUNITY_STEWARDS) {
    return { ok: false, reason: "invalid_active_stewards" };
  }

  const cid = cert.community_id;
  if (typeof cid !== "string" || !HEX_SHA384_LOWER_RE.test(cid)) {
    return { ok: false, reason: "invalid_community_id" };
  }
  if (expectedCommunityId !== null && expectedCommunityId !== undefined) {
    const exp = String(expectedCommunityId).trim().toLowerCase();
    if (!HEX_SHA384_LOWER_RE.test(exp) || !constantTimeEqualStr(cid, exp)) {
      return { ok: false, reason: "community_id_mismatch" };
    }
  }

  const seq = cert.monotonic_seq;
  if (!isStrictSafeInt(seq) || seq < 1) {
    return { ok: false, reason: "invalid_monotonic_seq" };
  }
  if (lastSeq !== null && lastSeq !== undefined) {
    if (!isStrictSafeInt(lastSeq) || lastSeq < 0 || seq <= lastSeq) {
      return { ok: false, reason: "stale_monotonic_seq" };
    }
  }

  const threshold = cert.threshold;
  if (!isStrictSafeInt(threshold) || threshold !== requiredThreshold) {
    return { ok: false, reason: "threshold_mismatch" };
  }

  if (!validateIssuedAt(cert.issued_at)) {
    return { ok: false, reason: "invalid_issued_at" };
  }

  if (typeof cert.reason !== "string") {
    return { ok: false, reason: "invalid_reason" };
  }
  if (cert.reason.length > MAX_MIGRATION_REASON_LEN) {
    return { ok: false, reason: "reason_too_long" };
  }
  if (typeof cert.old_domain !== "string" || !IMMORTAL_DOMAIN_RE.test(cert.old_domain)) {
    return { ok: false, reason: "invalid_old_domain" };
  }
  if (typeof cert.new_domain !== "string" || !IMMORTAL_DOMAIN_RE.test(cert.new_domain)) {
    return { ok: false, reason: "invalid_new_domain" };
  }

  const urlCheck = validateSafeMigrationApiBaseUrl(cert.new_api_base_url, cert.new_domain);
  if (!urlCheck.ok) {
    return { ok: false, reason: urlCheck.reason };
  }

  const newServerPub = decodeStrictBase64(cert.new_server_sig_pub, IMMORTAL_HYBRID_SIG_PUB_BYTES);
  if (!newServerPub) {
    return { ok: false, reason: "invalid_new_server_sig_pub" };
  }
  const newServerFp = cert.new_server_sig_fp;
  if (typeof newServerFp !== "string" || !HEX_SHA384_LOWER_RE.test(newServerFp)) {
    return { ok: false, reason: "invalid_new_server_sig_fp" };
  }
  const computedServerFp = await sha384Hex(newServerPub);
  if (!constantTimeEqualStr(computedServerFp, newServerFp)) {
    return { ok: false, reason: "new_server_sig_fp_mismatch" };
  }

  // Validate active stewards: unique lowercase fps, matching pubkey fingerprints, and matching community_id.
  const stewardPubs = new Map();
  const stewardFps = [];
  for (const steward of activeStewards) {
    if (!isPlainObject(steward)) {
      return { ok: false, reason: "invalid_active_steward" };
    }
    const fp = steward.steward_sig_fp;
    if (typeof fp !== "string" || !HEX_SHA384_LOWER_RE.test(fp)) {
      return { ok: false, reason: "invalid_active_steward_fp" };
    }
    if (stewardPubs.has(fp)) {
      return { ok: false, reason: "duplicate_active_steward_fp" };
    }
    const pubB64 = steward.steward_sig_pub ?? steward.steward_sig_pub_b64;
    const pubBytes = decodeStrictBase64(pubB64, IMMORTAL_HYBRID_SIG_PUB_BYTES);
    if (!pubBytes) {
      return { ok: false, reason: "invalid_active_steward_pub" };
    }
    const actualFp = await sha384Hex(pubBytes);
    if (!constantTimeEqualStr(actualFp, fp)) {
      return { ok: false, reason: "active_steward_fp_mismatch" };
    }
    stewardPubs.set(fp, pubBytes);
    stewardFps.push(fp);
  }

  let derivedCommunityId;
  try {
    derivedCommunityId = await computeCommunityId(requiredThreshold, stewardFps);
  } catch {
    return { ok: false, reason: "invalid_active_stewards" };
  }
  if (!constantTimeEqualStr(derivedCommunityId, cid)) {
    return { ok: false, reason: "community_id_mismatch" };
  }

  if (!Array.isArray(cert.quorum_sigs)) {
    return { ok: false, reason: "quorum_sigs_must_be_list" };
  }
  if (cert.quorum_sigs.length > MAX_COMMUNITY_STEWARDS) {
    return { ok: false, reason: "too_many_quorum_sigs" };
  }

  const payload = {};
  for (const key of MIGRATION_CERT_PAYLOAD_KEYS) {
    payload[key] = cert[key];
  }
  let sigInput;
  try {
    sigInput = concatBytes(
      utf8Encode(COMMUNITY_MIGRATION_SIG_DOMAIN),
      canonicalJsonUtf8(payload),
    );
  } catch {
    return { ok: false, reason: "invalid_cert_payload" };
  }

  const seenSigners = new Set();
  for (const entry of cert.quorum_sigs) {
    if (!isPlainObject(entry)) {
      return { ok: false, reason: "quorum_sig_entry_must_be_object" };
    }
    const fpRaw = entry.steward_fp;
    if (typeof fpRaw !== "string") {
      return { ok: false, reason: "invalid_signer_fp" };
    }
    const fpNorm = fpRaw.trim().toLowerCase();
    if (!HEX_SHA384_LOWER_RE.test(fpNorm)) {
      return { ok: false, reason: "invalid_signer_fp" };
    }
    if (seenSigners.has(fpNorm)) {
      return { ok: false, reason: "duplicate_steward_sig" };
    }
    const stewardPub = stewardPubs.get(fpNorm);
    if (!stewardPub) {
      return { ok: false, reason: "unknown_steward_signer" };
    }
    const sigBytes = decodeStrictBase64(entry.signature, IMMORTAL_HYBRID_SIG_BYTES);
    if (!sigBytes) {
      return { ok: false, reason: "invalid_steward_signature_format" };
    }
    let valid = false;
    try {
      valid = Boolean(await verifySigFn(sigInput, sigBytes, stewardPub));
    } catch {
      valid = false;
    }
    if (!valid) {
      return { ok: false, reason: "invalid_steward_signature" };
    }
    seenSigners.add(fpNorm);
  }

  if (seenSigners.size < requiredThreshold) {
    return { ok: false, reason: "insufficient_quorum" };
  }

  return {
    ok: true,
    reason: "ok",
    communityId: cid,
    monotonicSeq: seq,
    oldDomain: cert.old_domain,
    newDomain: cert.new_domain,
    newApiBaseUrl: urlCheck.url,
    newOrigin: urlCheck.origin,
    newServerSigFp: newServerFp,
    verifiedSignerCount: seenSigners.size,
  };
}

/**
 * Compute SHA-384 hex digest chaining a replication log entry to prevEntryHash.
 */
export async function computeReplicationEntryHash(
  prevEntryHash,
  seq,
  entryType,
  entityId,
  payloadJson,
) {
  if (typeof prevEntryHash !== "string" || !HEX_SHA384_LOWER_RE.test(prevEntryHash)) {
    throw new RangeError("prevEntryHash must be 96 lowercase hex chars.");
  }
  if (!isStrictSafeInt(seq) || seq < 1) {
    throw new RangeError("seq must be a positive integer.");
  }
  if (!ALLOWED_REPLICATION_ENTRY_TYPES.has(entryType)) {
    throw new RangeError(`Unsupported replication entryType: ${String(entryType)}`);
  }
  if (typeof entityId !== "string" || !entityId || entityId.includes("|")) {
    throw new RangeError("entityId must be a non-empty string without '|'.");
  }
  const canonicalPayload = utf8Decode(canonicalJsonUtf8(payloadJson));
  const preimage = utf8Encode(`${prevEntryHash}|${seq}|${entryType}|${entityId}|${canonicalPayload}`);
  return sha384Hex(preimage);
}

/**
 * Fail-closed verification of a hash-chained, server-signed replication log entry.
 * Uses a single REPLICATION_LOG_SIG_DOMAIN prefix over the entry_hash ASCII bytes.
 */
export async function verifyReplicationLogEntry(
  entry,
  serverSigPub,
  {
    expectedPrevHash = null,
    expectedSeq = null,
    verifySigFn = pqSigVerify,
  } = {},
) {
  if (!isPlainObject(entry)) {
    return { ok: false, reason: "invalid_entry" };
  }
  if (typeof verifySigFn !== "function") {
    return { ok: false, reason: "missing_verify_fn" };
  }
  const pubBytes =
    serverSigPub instanceof Uint8Array
      ? serverSigPub.byteLength === IMMORTAL_HYBRID_SIG_PUB_BYTES
        ? serverSigPub
        : null
      : decodeStrictBase64(serverSigPub, IMMORTAL_HYBRID_SIG_PUB_BYTES);
  if (!pubBytes) {
    return { ok: false, reason: "invalid_server_sig_pub" };
  }
  if (!isStrictSafeInt(entry.seq) || entry.seq < 1) {
    return { ok: false, reason: "invalid_seq" };
  }
  if (expectedSeq !== null && expectedSeq !== undefined && entry.seq !== expectedSeq) {
    return { ok: false, reason: "seq_mismatch" };
  }
  if (typeof entry.prev_entry_hash !== "string" || !HEX_SHA384_LOWER_RE.test(entry.prev_entry_hash)) {
    return { ok: false, reason: "invalid_prev_entry_hash" };
  }
  if (expectedPrevHash !== null && expectedPrevHash !== undefined) {
    if (!constantTimeEqualStr(entry.prev_entry_hash, String(expectedPrevHash))) {
      return { ok: false, reason: "prev_entry_hash_mismatch" };
    }
  }
  if (typeof entry.entry_hash !== "string" || !HEX_SHA384_LOWER_RE.test(entry.entry_hash)) {
    return { ok: false, reason: "invalid_entry_hash" };
  }
  let computedHash;
  try {
    computedHash = await computeReplicationEntryHash(
      entry.prev_entry_hash,
      entry.seq,
      entry.entry_type,
      entry.entity_id,
      entry.payload_json,
    );
  } catch {
    return { ok: false, reason: "entry_hash_error" };
  }
  if (!constantTimeEqualStr(computedHash, entry.entry_hash)) {
    return { ok: false, reason: "entry_hash_mismatch" };
  }
  const sigBytes =
    entry.server_sig instanceof Uint8Array
      ? entry.server_sig.byteLength === IMMORTAL_HYBRID_SIG_BYTES
        ? entry.server_sig
        : null
      : decodeStrictBase64(entry.server_sig, IMMORTAL_HYBRID_SIG_BYTES);
  if (!sigBytes) {
    return { ok: false, reason: "invalid_server_sig" };
  }
  const sigInput = concatBytes(
    utf8Encode(REPLICATION_LOG_SIG_DOMAIN),
    utf8Encode(entry.entry_hash),
  );
  let valid = false;
  try {
    valid = Boolean(await verifySigFn(sigInput, sigBytes, pubBytes));
  } catch {
    valid = false;
  }
  if (!valid) {
    return { ok: false, reason: "invalid_server_signature" };
  }
  return { ok: true, reason: "ok", entryHash: computedHash };
}

// ---------------------------------------------------------------------------
// Phase 16: Post-Quantum Scaling (Merkle-Batch CEK & Hybrid PQ-TreeKEM v2)
// ---------------------------------------------------------------------------

export {
  applyTreeKemCommit,
  buildCekEnvelopeSigPayload,
  buildMerkleBatchSigPayload,
  buildMerkleProofs,
  buildTreekemCommitSigPayload,
  CEK_MERKLE_BATCH_SIG_DOMAIN,
  CEK_MERKLE_LEAF_DOMAIN,
  CEK_MERKLE_NODE_DOMAIN,
  computeMerkleLeafHash,
  computeMerkleNodeHash,
  computeMerkleRoot,
  deriveTreekemCekForMember,
  detectPhase16Capabilities,
  MAX_MERKLE_PROOF_DEPTH,
  maxMerkleProofDepth,
  PHASE16_CAPABILITY_MERKLE_BATCH,
  PHASE16_CAPABILITY_TREEKEM_V2,
  PQC_MERKLE_BATCH_PROFILE,
  PQC_SUITE_TREEKEM_V2,
  resolveCopathNode,
  SHA384_DIGEST_BYTES,
  SHA384_HEX_LEN,
  TREEKEM_CEK_INFO,
  TREEKEM_COMMIT_SIG_DOMAIN,
  TREEKEM_NODE_PRIV_AAD_PREFIX,
  TREEKEM_NODE_PRIV_INFO,
  TREEKEM_PATH_INFO,
  TREEKEM_WRAP_AAD_PREFIX,
  TREEKEM_WRAP_INFO,
  treekemCapacity,
  treekemDirectPath,
  treekemLeafNodeIndex,
  treekemLeft,
  treekemMaxNodeIndex,
  treekemParent,
  treekemRight,
  treekemSibling,
  verifyMerkleBatchSig,
  verifyMerkleProof,
  verifyTreekemCommitSig,
} from "./treekem.js";
