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
const TRACE_ALLOWED_IMAGE_MIMES = new Set(["image/png", "image/jpeg", "image/webp", "image/gif"]);
const TRACE_SHA384_HEX_RE = /^[0-9a-f]{96}$/;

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

  // Fail-closed: verify sender hybrid signature BEFORE KEM decapsulation or AES-GCM decrypt.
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
  const sid = assertNoPipe(String(surfaceId ?? "").trim().toLowerCase(), "surfaceId");
  const aid = assertNoPipe(String(authorId ?? "").trim().toLowerCase(), "authorId");
  const ep = assertValidEpoch(epoch);
  return utf8Encode(`${TRACE_META_AAD_PREFIX}${ch}|${tid}|${sid}|${aid}|${ep}`);
}

export function buildTraceBlobAad(channelId, traceId, surfaceId) {
  const ch = assertNoPipe(String(channelId ?? "").trim().toLowerCase(), "channelId");
  const tid = assertNoPipe(String(traceId ?? "").trim().toLowerCase(), "traceId");
  const sid = assertNoPipe(String(surfaceId ?? "").trim().toLowerCase(), "surfaceId");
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
  const normSurfaceId = assertNoPipe(String(surfaceId ?? "").trim().toLowerCase(), "surfaceId");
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
  const expSid = surfaceId !== null && surfaceId !== undefined ? String(surfaceId).trim().toLowerCase() : null;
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
    normSid = assertNoPipe(String(rawSid ?? "").trim().toLowerCase(), "surfaceId");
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
}) {
  const nonce = getRandomBytes(AES_IV_BYTES);
  const aad = buildMessageAad(channelId, messageId, authorId, epoch, replyToId);
  const kObj = await deriveObjectKey(cek, nonce, messageId);
  const pt = serializeMessagePayload(payloadObj);
  try {
    const { ciphertext } = await aesGcmEncrypt(kObj, pt, aad, nonce);
    const sigInput = concatBytes(
      utf8Encode(MSG_SIG_DOMAIN),
      aad,
      PIPE_BYTE,
      nonce,
      ciphertext,
    );
    const senderSig = await pqSigSign(sigInput, ikSigPriv);
    const req = {
      id: String(messageId),
      sender_device_id: String(senderDeviceId),
      epoch,
      reply_to_id: replyToId ?? null,
      message_type: messageType,
      nonce: toBase64(nonce),
      ciphertext: toBase64(ciphertext),
      sender_sig: toBase64(senderSig),
    };
    if (Array.isArray(attachmentIds)) {
      req.attachment_ids = attachmentIds.map(String);
    }
    return req;
  } finally {
    zeroBytes(kObj);
    zeroBytes(pt);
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
}) {
  const nonce = getRandomBytes(AES_IV_BYTES);
  const aad = buildMessageEditAad(channelId, messageId, authorId, epoch);
  const kObj = await deriveObjectKey(cek, nonce, messageId);
  const pt = serializeMessagePayload(payloadObj);
  try {
    const { ciphertext } = await aesGcmEncrypt(kObj, pt, aad, nonce);
    const sigInput = concatBytes(
      utf8Encode(MSG_EDIT_SIG_DOMAIN),
      aad,
      PIPE_BYTE,
      nonce,
      ciphertext,
    );
    const senderSig = await pqSigSign(sigInput, ikSigPriv);
    return {
      sender_device_id: String(senderDeviceId),
      epoch,
      nonce: toBase64(nonce),
      ciphertext: toBase64(ciphertext),
      sender_sig: toBase64(senderSig),
    };
  } finally {
    zeroBytes(kObj);
    zeroBytes(pt);
  }
}

export async function decryptAndVerifyMessage({ rawMessage, channelId, cek, senderIkSigPub }) {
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

  if (!(senderIkSigPub instanceof Uint8Array)) {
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

  let nonce;
  let ciphertext;
  let senderSig;
  let aad;
  try {
    nonce = fromBase64(rawMessage.nonce ?? "");
    ciphertext = fromBase64(rawMessage.ciphertext ?? "");
    senderSig = fromBase64(rawMessage.sender_sig ?? "");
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

  // Fail-closed: verify hybrid signature BEFORE AES-GCM decryption.
  const sigDomain = edited ? MSG_EDIT_SIG_DOMAIN : MSG_SIG_DOMAIN;
  const sigInput = concatBytes(utf8Encode(sigDomain), aad, PIPE_BYTE, nonce, ciphertext);
  let verified = false;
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

  const kObj = await deriveObjectKey(cek, nonce, rawMessage.id);
  let ptBytes = null;
  try {
    ptBytes = await aesGcmDecrypt(kObj, nonce, ciphertext, aad);
    const rawText = utf8Decode(ptBytes);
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
        verified: true,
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
      verified: true,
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
      sigVerified: true,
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
