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
      return { ok: true, deleted: false, edited, verified: true, payload, text, kind };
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
