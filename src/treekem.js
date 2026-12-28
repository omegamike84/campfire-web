/**
 * Campfire Phase 16 — Post-Quantum Scaling Primitives (Portable WebCrypto).
 *
 * Implements:
 * 1. Merkle-Batch CEK Envelope Signing (`pqc_merkle_batch_v1`)
 *    - Odd trailing node promoted as-is (NEVER duplicated).
 *    - Single domain prefix `CEK_MERKLE_BATCH_SIG_DOMAIN` (NEVER double-prefixed).
 *    - Strict proof step/depth validation and constant-time root comparison.
 *
 * 2. Hybrid PQ-TreeKEM (`O(log D)`) Profile (`mlkem768-mldsa65-aes256gcm-treekem-v2`)
 *    - Left-balanced complete binary tree array indexing.
 *    - Minimal non-blank uncontaminated copath resolution.
 *    - Single Hybrid Ed25519+ML-DSA-65 commit signature under `TREEKEM_COMMIT_SIG_DOMAIN`.
 *
 * Zero Node-only imports: runs identically in browser Web Workers, PWA runtime,
 * and Node 20+ test suites.
 */

import {
  AES_IV_BYTES,
  AES_KEY_BYTES,
  aesGcmDecrypt,
  fromBase64,
  hkdfSha384,
  pqKemDecapsulate,
  pqSigVerify,
  sha384,
  toHex,
  utf8Encode,
  zeroBytes,
} from "./crypto.js";

// ---------------------------------------------------------------------------
// Canonical Phase 16 Constants
// ---------------------------------------------------------------------------

export const PQC_MERKLE_BATCH_PROFILE = "pqc_merkle_batch_v1";
export const PQC_SUITE_TREEKEM_V2 = "mlkem768-mldsa65-aes256gcm-treekem-v2";

export const CEK_MERKLE_LEAF_DOMAIN = "campfire-cek-merkle-leaf-v1|";
export const CEK_MERKLE_NODE_DOMAIN = "campfire-cek-merkle-node-v1|";
export const CEK_MERKLE_BATCH_SIG_DOMAIN = "campfire-cek-merkle-batch-sig-v1|";

export const TREEKEM_PATH_INFO = "campfire-treekem-path-v2|";
export const TREEKEM_CEK_INFO = "campfire-treekem-cek-v2|";
export const TREEKEM_NODE_PRIV_INFO = "campfire-treekem-node-priv-key-v2|";
export const TREEKEM_NODE_PRIV_AAD_PREFIX = "campfire-treekem-node-priv-v2|";
export const TREEKEM_WRAP_INFO = "campfire-treekem-wrap-v2|";
export const TREEKEM_WRAP_AAD_PREFIX = "campfire-treekem-wrap-aad-v2|";
export const TREEKEM_COMMIT_SIG_DOMAIN = "campfire-treekem-commit-sig-v2|";

export const PHASE16_CAPABILITY_MERKLE_BATCH = "merkle_batch_v1";
export const PHASE16_CAPABILITY_TREEKEM_V2 = "treekem_v2";

export const SHA384_DIGEST_BYTES = 48;
export const SHA384_HEX_LEN = 96;
export const MAX_MERKLE_PROOF_DEPTH = 32;

const CEK_ENVELOPE_AAD_PREFIX_LOCAL = "campfire-cek-env-aad-v1|";
const AES_TAG_BYTES = 16;
const HYBRID_KEM_PUB_BYTES = 1216;
const HYBRID_KEM_PRIV_BYTES = 2432;
const HYBRID_KEM_SEED_PRIV_BYTES = 96;
const HYBRID_KEM_CT_BYTES = 1120;
const HYBRID_SIG_PUB_BYTES = 1984;
const HYBRID_SIG_BYTES = 3373;

const EMPTY_SALT = new Uint8Array(0);
const PIPE_BYTE = utf8Encode("|");
const HEX96_LOWER_RE = /^[0-9a-f]{96}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const PROOF_STEP_KEYS = new Set(["hash", "side"]);
const UPDATED_NODE_KEYS = new Set(["node_idx", "node_pub_b64", "encrypted_node_priv_b64"]);
const COPATH_CT_KEYS = new Set([
  "node_idx",
  "target_node_idx",
  "kem_ciphertext_b64",
  "wrapped_path_secret_b64",
]);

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

function isStrictInt(value) {
  return typeof value === "number" && Number.isSafeInteger(value);
}

function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasExactKeys(obj, expectedSet) {
  const keys = Object.keys(obj);
  if (keys.length !== expectedSet.size) return false;
  for (const key of keys) {
    if (!expectedSet.has(key)) return false;
  }
  return true;
}

function constantTimeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  const len = Math.max(a.byteLength, b.byteLength);
  let diff = a.byteLength ^ b.byteLength;
  for (let i = 0; i < len; i += 1) {
    const ba = i < a.byteLength ? a[i] : 0;
    const bb = i < b.byteLength ? b[i] : 0;
    diff |= ba ^ bb;
  }
  return diff === 0;
}

function hexToBytes(hexStr) {
  const out = new Uint8Array(hexStr.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hexStr.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function uuidToBytes16(value, fieldName) {
  if (value instanceof Uint8Array) {
    if (value.byteLength !== 16) {
      throw new RangeError(`${fieldName} must be 16 bytes, got ${value.byteLength}.`);
    }
    return value;
  }
  if (typeof value !== "string") {
    throw new TypeError(`${fieldName} must be a UUID string or 16-byte Uint8Array.`);
  }
  const trimmed = value.trim();
  if (!UUID_RE.test(trimmed)) {
    throw new Error(`${fieldName} must be a valid UUID string.`);
  }
  return hexToBytes(trimmed.replaceAll("-", "").toLowerCase());
}

function normalizeHash48Bytes(value) {
  if (value instanceof Uint8Array) {
    return value.byteLength === SHA384_DIGEST_BYTES ? value : null;
  }
  if (typeof value === "string" && HEX96_LOWER_RE.test(value)) {
    return hexToBytes(value);
  }
  return null;
}

function decodeBytesOrUint8(value) {
  if (value instanceof Uint8Array) return value;
  if (typeof value === "string" && value.length > 0 && !/\s/.test(value)) {
    return fromBase64(value);
  }
  throw new TypeError("Expected Uint8Array or non-empty base64 string.");
}

function assertNoPipe(value, fieldName) {
  const s = value === null || value === undefined ? "" : String(value);
  if (s.length === 0) {
    throw new Error(`${fieldName} must not be empty.`);
  }
  if (s.includes("|")) {
    throw new Error(`${fieldName} must not contain '|'.`);
  }
  return s;
}

function assertValidEpoch(epoch) {
  if (!isStrictInt(epoch) || epoch < 1) {
    throw new RangeError("epoch must be an integer >= 1.");
  }
  return epoch;
}

function bitLength(n) {
  if (n <= 0) return 0;
  return 32 - Math.clz32(n);
}

function uint64Be(value) {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(value), false);
  return buf;
}

function uint32Be(value) {
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, value >>> 0, false);
  return buf;
}

function canonicalizeJsonValue(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new RangeError("Cannot canonicalize non-finite number.");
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
        throw new TypeError(`Cannot canonicalize undefined property "${key}".`);
      }
      parts.push(`${JSON.stringify(key)}:${canonicalizeJsonValue(val)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new TypeError(`Cannot canonicalize value of type ${typeof value}.`);
}

function toNodeKeyMap(rawMapOrObj) {
  const out = new Map();
  if (!rawMapOrObj) return out;
  if (rawMapOrObj instanceof Map) {
    for (const [k, v] of rawMapOrObj.entries()) {
      const idx = Number(k);
      if (!isStrictInt(idx) || idx < 0) continue;
      if (v instanceof Uint8Array) {
        out.set(idx, v);
      } else if (typeof v === "string" && v.length > 0) {
        out.set(idx, fromBase64(v));
      }
    }
    return out;
  }
  if (isPlainObject(rawMapOrObj)) {
    for (const [k, v] of Object.entries(rawMapOrObj)) {
      const idx = Number(k);
      if (!isStrictInt(idx) || idx < 0) continue;
      if (v instanceof Uint8Array) {
        out.set(idx, v);
      } else if (typeof v === "string" && v.length > 0) {
        out.set(idx, fromBase64(v));
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Capability Detection
// ---------------------------------------------------------------------------

/**
 * Inspect a server `/api/v1/info` payload for Phase 16 scaling capabilities.
 * Fails closed to `false` when capabilities are missing or malformed.
 */
export function detectPhase16Capabilities(serverInfo) {
  const rawCaps = serverInfo?.capabilities;
  if (!Array.isArray(rawCaps)) {
    return { merkleBatchV1: false, treekemV2: false };
  }
  const capSet = new Set(
    rawCaps
      .filter((item) => typeof item === "string")
      .map((item) => item.trim().toLowerCase()),
  );
  return {
    merkleBatchV1: capSet.has(PHASE16_CAPABILITY_MERKLE_BATCH),
    treekemV2: capSet.has(PHASE16_CAPABILITY_TREEKEM_V2),
  };
}

// ---------------------------------------------------------------------------
// 1. Merkle-Batch CEK Envelope Signing (pqc_merkle_batch_v1)
// ---------------------------------------------------------------------------

/**
 * Build the canonical per-envelope payload hashed into a Merkle leaf:
 * `campfire-cek-env-aad-v1|<ch>|<ep>|<sender>|<recipient>|<kem_ct><wrapped_cek>`.
 */
export function buildCekEnvelopeSigPayload(
  channelId,
  epoch,
  senderDeviceId,
  recipientDeviceId,
  kemCiphertext,
  wrappedCek,
) {
  const ch = assertNoPipe(String(channelId ?? "").trim().toLowerCase(), "channelId");
  const ep = assertValidEpoch(epoch);
  const sDev = assertNoPipe(String(senderDeviceId ?? "").trim().toLowerCase(), "senderDeviceId");
  const rDev = assertNoPipe(String(recipientDeviceId ?? "").trim().toLowerCase(), "recipientDeviceId");
  const kemBytes = decodeBytesOrUint8(kemCiphertext);
  const wrappedBytes = decodeBytesOrUint8(wrappedCek);
  const aad = utf8Encode(`${CEK_ENVELOPE_AAD_PREFIX_LOCAL}${ch}|${ep}|${sDev}|${rDev}`);
  return concatBytes(aad, PIPE_BYTE, kemBytes, wrappedBytes);
}

export async function computeMerkleLeafHash(envelopeSigPayload) {
  if (!(envelopeSigPayload instanceof Uint8Array)) {
    throw new TypeError("envelopeSigPayload must be a Uint8Array.");
  }
  return sha384(concatBytes(utf8Encode(CEK_MERKLE_LEAF_DOMAIN), envelopeSigPayload));
}

export async function computeMerkleNodeHash(left, right) {
  if (!(left instanceof Uint8Array) || left.byteLength !== SHA384_DIGEST_BYTES) {
    throw new RangeError(`left must be exactly ${SHA384_DIGEST_BYTES} bytes.`);
  }
  if (!(right instanceof Uint8Array) || right.byteLength !== SHA384_DIGEST_BYTES) {
    throw new RangeError(`right must be exactly ${SHA384_DIGEST_BYTES} bytes.`);
  }
  return sha384(concatBytes(utf8Encode(CEK_MERKLE_NODE_DOMAIN), left, right));
}

export function maxMerkleProofDepth(leafCount) {
  if (!isStrictInt(leafCount) || leafCount < 1) {
    throw new RangeError("leafCount must be a positive integer.");
  }
  return leafCount === 1 ? 0 : bitLength(leafCount - 1);
}

async function buildMerkleLevels(leafHashes) {
  if (!Array.isArray(leafHashes) || leafHashes.length === 0) {
    throw new RangeError("leafHashes must be a non-empty array.");
  }
  const normalized = leafHashes.map((h) => {
    if (!(h instanceof Uint8Array) || h.byteLength !== SHA384_DIGEST_BYTES) {
      throw new RangeError(`Each leaf hash must be exactly ${SHA384_DIGEST_BYTES} bytes.`);
    }
    return h;
  });
  const levels = [normalized];
  while (levels[levels.length - 1].length > 1) {
    const cur = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < cur.length; i += 2) {
      if (i + 1 < cur.length) {
        next.push(await computeMerkleNodeHash(cur[i], cur[i + 1]));
      } else {
        // Odd trailing node promoted as-is (NEVER duplicated).
        next.push(cur[i]);
      }
    }
    levels.push(next);
  }
  return levels;
}

export async function computeMerkleRoot(leafHashes) {
  const levels = await buildMerkleLevels(leafHashes);
  return levels[levels.length - 1][0];
}

export async function buildMerkleProofs(leafHashes) {
  const levels = await buildMerkleLevels(leafHashes);
  const root = levels[levels.length - 1][0];
  const proofs = [];
  for (let leafIdx = 0; leafIdx < leafHashes.length; leafIdx += 1) {
    let idx = leafIdx;
    const steps = [];
    for (let lvl = 0; lvl < levels.length - 1; lvl += 1) {
      const level = levels[lvl];
      if (idx % 2 === 0) {
        if (idx + 1 < level.length) {
          steps.push({ hash: toHex(level[idx + 1]), side: "R" });
        }
      } else {
        steps.push({ hash: toHex(level[idx - 1]), side: "L" });
      }
      idx = Math.floor(idx / 2);
    }
    proofs.push(steps);
  }
  return { root, proofs };
}

/**
 * Verify a SHA-384 Merkle inclusion proof against `expectedRoot` using
 * constant-time root comparison.
 * Proof steps must strictly match `{"hash": "<96-char lowercase hex>", "side": "L"|"R"}`.
 */
export async function verifyMerkleProof(leafHash, proof, expectedRoot, options = {}) {
  const leafBytes = normalizeHash48Bytes(leafHash);
  const rootBytes = normalizeHash48Bytes(expectedRoot);
  if (!leafBytes || !rootBytes) return false;
  if (!Array.isArray(proof)) return false;
  if (proof.length > MAX_MERKLE_PROOF_DEPTH) return false;
  if (options && options.leafCount !== undefined) {
    if (!isStrictInt(options.leafCount) || options.leafCount < 1) return false;
    if (proof.length > maxMerkleProofDepth(options.leafCount)) return false;
  }

  let cur = leafBytes;
  for (const step of proof) {
    if (!isPlainObject(step) || !hasExactKeys(step, PROOF_STEP_KEYS)) return false;
    if (typeof step.hash !== "string" || !HEX96_LOWER_RE.test(step.hash)) return false;
    if (step.side !== "L" && step.side !== "R") return false;
    const sibling = hexToBytes(step.hash);
    cur =
      step.side === "L"
        ? await computeMerkleNodeHash(sibling, cur)
        : await computeMerkleNodeHash(cur, sibling);
  }
  return constantTimeEqualBytes(cur, rootBytes);
}

/**
 * Build the exact 92-byte Merkle-batch root signing payload:
 * `channel_id(16) || epoch_be(8) || sender_device_id(16) || merkle_root(48) || leaf_count_be(4)`.
 */
export function buildMerkleBatchSigPayload(
  channelId,
  epoch,
  senderDeviceId,
  merkleRoot,
  leafCount,
) {
  assertValidEpoch(epoch);
  if (!isStrictInt(leafCount) || leafCount < 1 || leafCount > 0xffffffff) {
    throw new RangeError("leafCount must be an integer in [1, 2^32 - 1].");
  }
  const rootBytes = normalizeHash48Bytes(merkleRoot);
  if (!rootBytes) {
    throw new RangeError(`merkleRoot must be ${SHA384_DIGEST_BYTES} bytes or 96-char lowercase hex.`);
  }
  const chBytes = uuidToBytes16(channelId, "channelId");
  const senderBytes = uuidToBytes16(senderDeviceId, "senderDeviceId");
  return concatBytes(chBytes, uint64Be(epoch), senderBytes, rootBytes, uint32Be(leafCount));
}

/**
 * Verify a Merkle-batch CEK envelope root signature using a single
 * `CEK_MERKLE_BATCH_SIG_DOMAIN` prefix (never double-prefixed).
 * Fails closed to `false` on any malformed field, invalid length, or error.
 */
export async function verifyMerkleBatchSig({
  channelId,
  epoch,
  senderDeviceId,
  merkleRoot,
  leafCount,
  signature,
  senderIkSigPub,
  verifySigFn = pqSigVerify,
} = {}) {
  if (typeof verifySigFn !== "function") return false;
  let sigBytes;
  let pubBytes;
  let payload;
  try {
    sigBytes = decodeBytesOrUint8(signature);
    pubBytes = decodeBytesOrUint8(senderIkSigPub);
    if (sigBytes.byteLength !== HYBRID_SIG_BYTES) return false;
    if (pubBytes.byteLength !== HYBRID_SIG_PUB_BYTES) return false;
    payload = buildMerkleBatchSigPayload(channelId, epoch, senderDeviceId, merkleRoot, leafCount);
  } catch {
    return false;
  }
  const sigInput = concatBytes(utf8Encode(CEK_MERKLE_BATCH_SIG_DOMAIN), payload);
  try {
    return Boolean(await verifySigFn(sigInput, sigBytes, pubBytes));
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// 2. Hybrid PQ-TreeKEM (O(log D)) Profile
// ---------------------------------------------------------------------------

export function treekemCapacity(leafCount) {
  if (!isStrictInt(leafCount) || leafCount < 1) {
    throw new RangeError("leafCount must be an integer >= 1.");
  }
  return leafCount <= 1 ? 1 : 1 << bitLength(leafCount - 1);
}

export function treekemMaxNodeIndex(leafCount) {
  return 2 * treekemCapacity(leafCount) - 2;
}

export function treekemLeafNodeIndex(leafIdx, leafCount) {
  if (!isStrictInt(leafIdx) || leafIdx < 0 || leafIdx >= leafCount) {
    throw new RangeError(`leafIdx must be in [0, ${leafCount - 1}].`);
  }
  return treekemCapacity(leafCount) - 1 + leafIdx;
}

export function treekemParent(nodeIdx) {
  if (!isStrictInt(nodeIdx) || nodeIdx <= 0) {
    throw new RangeError("Root node 0 has no parent.");
  }
  return Math.floor((nodeIdx - 1) / 2);
}

export function treekemLeft(nodeIdx) {
  return 2 * nodeIdx + 1;
}

export function treekemRight(nodeIdx) {
  return 2 * nodeIdx + 2;
}

export function treekemSibling(nodeIdx) {
  if (!isStrictInt(nodeIdx) || nodeIdx <= 0) {
    throw new RangeError("Root node 0 has no sibling.");
  }
  return nodeIdx % 2 === 1 ? nodeIdx + 1 : nodeIdx - 1;
}

export function treekemDirectPath(leafNodeIdx) {
  const path = [];
  let curr = leafNodeIdx;
  while (curr > 0) {
    curr = treekemParent(curr);
    path.push(curr);
  }
  return path;
}

export function resolveCopathNode(nodeIdx, leafCount, nodePubs, dirtyNodes) {
  const maxIdx = treekemMaxNodeIndex(leafCount);
  const capacity = treekemCapacity(leafCount);
  if (!isStrictInt(nodeIdx) || nodeIdx < 0 || nodeIdx > maxIdx) return [];

  const pubMap = nodePubs instanceof Map ? nodePubs : toNodeKeyMap(nodePubs);
  const dirtySet = dirtyNodes instanceof Set ? dirtyNodes : new Set(dirtyNodes ?? []);
  const out = [];
  const stack = [nodeIdx];
  while (stack.length > 0) {
    const curr = stack.pop();
    if (curr > maxIdx) continue;
    const isLeaf = curr >= capacity - 1;
    if (isLeaf) {
      const leafIdx = curr - (capacity - 1);
      if (leafIdx >= leafCount) continue;
      if (dirtySet.has(curr)) continue;
      if (pubMap.has(curr)) out.push(curr);
      continue;
    }
    if (!dirtySet.has(curr) && pubMap.has(curr)) {
      out.push(curr);
      continue;
    }
    stack.push(treekemRight(curr));
    stack.push(treekemLeft(curr));
  }
  return out;
}

/**
 * Build the canonical sorted JSON UTF-8 payload signed under
 * `TREEKEM_COMMIT_SIG_DOMAIN`. Accepts camelCase or snake_case field names.
 */
export function buildTreekemCommitSigPayload(params) {
  if (!params || typeof params !== "object") {
    throw new TypeError("params must be an object.");
  }
  const channelId = String(params.channelId ?? params.channel_id ?? "");
  const epoch = Number(params.epoch);
  const leafCount = Number(params.leafCount ?? params.leaf_count);
  const senderDeviceId = String(params.senderDeviceId ?? params.sender_device_id ?? "");
  const rawRemoved = params.removedLeafIndices ?? params.removed_leaf_indices ?? [];
  const rawUpdated = params.updatedNodes ?? params.updated_nodes ?? [];
  const rawCopath = params.copathCiphertexts ?? params.copath_ciphertexts ?? [];

  if (!Array.isArray(rawRemoved) || !Array.isArray(rawUpdated) || !Array.isArray(rawCopath)) {
    throw new TypeError("removed_leaf_indices, updated_nodes, and copath_ciphertexts must be arrays.");
  }

  const sortedUpdated = rawUpdated
    .map((n) => ({
      encrypted_node_priv_b64: String(n.encrypted_node_priv_b64),
      node_idx: Number(n.node_idx),
      node_pub_b64: String(n.node_pub_b64),
    }))
    .sort((a, b) => a.node_idx - b.node_idx);

  const sortedCopath = rawCopath
    .map((c) => ({
      kem_ciphertext_b64: String(c.kem_ciphertext_b64),
      node_idx: Number(c.node_idx),
      target_node_idx: Number(c.target_node_idx),
      wrapped_path_secret_b64: String(c.wrapped_path_secret_b64),
    }))
    .sort((a, b) => a.node_idx - b.node_idx || a.target_node_idx - b.target_node_idx);

  const sortedRemoved = Array.from(new Set(rawRemoved.map((i) => Number(i)))).sort((a, b) => a - b);

  const canonical = canonicalizeJsonValue({
    channel_id: channelId,
    copath_ciphertexts: sortedCopath,
    epoch,
    leaf_count: leafCount,
    removed_leaf_indices: sortedRemoved,
    sender_device_id: senderDeviceId,
    updated_nodes: sortedUpdated,
  });
  return utf8Encode(canonical);
}

function validateCommitStructure(commitPayload) {
  if (!isPlainObject(commitPayload)) return false;
  if (typeof commitPayload.channel_id !== "string" || !commitPayload.channel_id.trim()) {
    return false;
  }
  if (typeof commitPayload.sender_device_id !== "string" || !commitPayload.sender_device_id.trim()) {
    return false;
  }
  if (!isStrictInt(commitPayload.epoch) || commitPayload.epoch < 1) return false;
  if (!isStrictInt(commitPayload.leaf_count) || commitPayload.leaf_count < 1) return false;
  if (!Array.isArray(commitPayload.removed_leaf_indices)) return false;
  if (!Array.isArray(commitPayload.updated_nodes)) return false;
  if (!Array.isArray(commitPayload.copath_ciphertexts)) return false;
  if (typeof commitPayload.sender_sig_b64 !== "string") return false;

  const maxIdx = treekemMaxNodeIndex(commitPayload.leaf_count);
  const seenRemoved = new Set();
  for (const r of commitPayload.removed_leaf_indices) {
    if (!isStrictInt(r) || r < 0 || r >= commitPayload.leaf_count || seenRemoved.has(r)) {
      return false;
    }
    seenRemoved.add(r);
  }

  const seenUpdated = new Set();
  for (const item of commitPayload.updated_nodes) {
    if (!isPlainObject(item) || !hasExactKeys(item, UPDATED_NODE_KEYS)) return false;
    if (!isStrictInt(item.node_idx) || item.node_idx < 0 || item.node_idx > maxIdx) return false;
    if (seenUpdated.has(item.node_idx)) return false;
    seenUpdated.add(item.node_idx);
    if (typeof item.node_pub_b64 !== "string" || typeof item.encrypted_node_priv_b64 !== "string") {
      return false;
    }
  }

  const seenPairs = new Set();
  for (const ct of commitPayload.copath_ciphertexts) {
    if (!isPlainObject(ct) || !hasExactKeys(ct, COPATH_CT_KEYS)) return false;
    if (
      !isStrictInt(ct.node_idx) ||
      !isStrictInt(ct.target_node_idx) ||
      ct.node_idx < 0 ||
      ct.node_idx > maxIdx ||
      ct.target_node_idx < 0 ||
      ct.target_node_idx > maxIdx
    ) {
      return false;
    }
    const key = `${ct.node_idx}:${ct.target_node_idx}`;
    if (seenPairs.has(key)) return false;
    seenPairs.add(key);
    if (
      typeof ct.kem_ciphertext_b64 !== "string" ||
      typeof ct.wrapped_path_secret_b64 !== "string"
    ) {
      return false;
    }
  }
  return true;
}

/**
 * Verify a TreeKEM v2 commit signature using a single `TREEKEM_COMMIT_SIG_DOMAIN`
 * prefix (never double-prefixed). Fails closed to `false`.
 */
export async function verifyTreekemCommitSig(
  commitPayload,
  senderIkSigPub,
  { verifySigFn = pqSigVerify } = {},
) {
  if (typeof verifySigFn !== "function") return false;
  if (!validateCommitStructure(commitPayload)) return false;
  let pubBytes;
  let sigBytes;
  let sigPayload;
  try {
    pubBytes = decodeBytesOrUint8(senderIkSigPub);
    sigBytes = decodeBytesOrUint8(commitPayload.sender_sig_b64);
    if (pubBytes.byteLength !== HYBRID_SIG_PUB_BYTES) return false;
    if (sigBytes.byteLength !== HYBRID_SIG_BYTES) return false;
    sigPayload = buildTreekemCommitSigPayload(commitPayload);
  } catch {
    return false;
  }
  const sigInput = concatBytes(utf8Encode(TREEKEM_COMMIT_SIG_DOMAIN), sigPayload);
  try {
    return Boolean(await verifySigFn(sigInput, sigBytes, pubBytes));
  } catch {
    return false;
  }
}

async function derivePathSecret(prevSecret, channelId, epoch, nodeIdx) {
  const info = utf8Encode(`${TREEKEM_PATH_INFO}${channelId}|${epoch}|${nodeIdx}`);
  return hkdfSha384(prevSecret, EMPTY_SALT, info, AES_KEY_BYTES);
}

async function deriveNodePrivKey(pathSecret) {
  return hkdfSha384(pathSecret, EMPTY_SALT, TREEKEM_NODE_PRIV_INFO, AES_KEY_BYTES);
}

function buildNodePrivAad(channelId, epoch, nodeIdx) {
  return utf8Encode(`${TREEKEM_NODE_PRIV_AAD_PREFIX}${channelId}|${epoch}|${nodeIdx}`);
}

function buildWrapAad(channelId, epoch, nodeIdx, targetNodeIdx) {
  return utf8Encode(`${TREEKEM_WRAP_AAD_PREFIX}${channelId}|${epoch}|${nodeIdx}|${targetNodeIdx}`);
}

async function deriveTreekemCek(rootSecret, channelId, epoch) {
  const info = utf8Encode(`${TREEKEM_CEK_INFO}${channelId}|${epoch}`);
  return hkdfSha384(rootSecret, EMPTY_SALT, info, AES_KEY_BYTES);
}

/**
 * Derive the new epoch CEK and updated ancestor node private keys for a
 * TreeKEM member leaf from a verified TreeKEM v2 commit payload.
 *
 * Fail-closed: verifies the commit signature under `TREEKEM_COMMIT_SIG_DOMAIN`
 * BEFORE calling `kemDecapFn` or performing any AES-GCM decryption.
 * Zeroes intermediate secret material before returning.
 */
export async function deriveTreekemCekForMember({
  commitPayload,
  ownLeafIdx,
  nodePrivs,
  nodePubs = null,
  senderIkSigPub,
  channelId = null,
  currentEpoch = null,
  verifySigFn = pqSigVerify,
  kemDecapFn = pqKemDecapsulate,
  kemPubFromPrivFn = null,
} = {}) {
  if (typeof kemDecapFn !== "function") {
    throw new TypeError("kemDecapFn must be a function.");
  }
  if (kemPubFromPrivFn !== null && typeof kemPubFromPrivFn !== "function") {
    throw new TypeError("kemPubFromPrivFn must be a function when provided.");
  }
  const validSig = await verifyTreekemCommitSig(commitPayload, senderIkSigPub, { verifySigFn });
  if (!validSig) {
    throw new Error("TreeKEM commit signature verification failed.");
  }

  const chNorm = commitPayload.channel_id.trim().toLowerCase();
  if (channelId !== null && channelId !== undefined) {
    if (String(channelId).trim().toLowerCase() !== chNorm) {
      throw new Error("TreeKEM commit channel_id mismatch.");
    }
  }

  const epoch = commitPayload.epoch;
  if (currentEpoch !== null && currentEpoch !== undefined) {
    if (!isStrictInt(currentEpoch) || currentEpoch < 0) {
      throw new RangeError("currentEpoch must be a non-negative integer.");
    }
    if (epoch <= currentEpoch) {
      throw new Error(
        `TreeKEM commit epoch (${epoch}) must be strictly greater than currentEpoch (${currentEpoch}).`,
      );
    }
  }

  const leafCount = commitPayload.leaf_count;
  if (!isStrictInt(ownLeafIdx) || ownLeafIdx < 0 || ownLeafIdx >= leafCount) {
    throw new RangeError(`ownLeafIdx must be in [0, ${leafCount - 1}].`);
  }
  if (commitPayload.removed_leaf_indices.includes(ownLeafIdx)) {
    throw new Error(`Leaf ${ownLeafIdx} was removed in epoch ${epoch}.`);
  }

  const capacity = treekemCapacity(leafCount);
  const updatedNodeIdxSet = new Set(commitPayload.updated_nodes.map((item) => item.node_idx));
  for (const r of commitPayload.removed_leaf_indices) {
    const removedNodeIdx = capacity - 1 + r;
    if (updatedNodeIdxSet.has(removedNodeIdx)) {
      throw new Error(
        `Removed leaf ${r} (node ${removedNodeIdx}) must not be re-inserted in updated_nodes.`,
      );
    }
  }

  const privMap = toNodeKeyMap(nodePrivs);
  const pubMap = toNodeKeyMap(nodePubs);

  const updatedByIdx = new Map();
  const newNodePubs = new Map();
  for (const item of commitPayload.updated_nodes) {
    const pub = fromBase64(item.node_pub_b64);
    const encPriv = fromBase64(item.encrypted_node_priv_b64);
    if (pub.byteLength !== HYBRID_KEM_PUB_BYTES) {
      throw new Error(`Invalid node_pub length at node ${item.node_idx}.`);
    }
    if (encPriv.byteLength < AES_IV_BYTES + AES_TAG_BYTES) {
      throw new Error(`Invalid encrypted_node_priv length at node ${item.node_idx}.`);
    }
    updatedByIdx.set(item.node_idx, { pub, encPriv });
    newNodePubs.set(item.node_idx, pub);
  }

  const myNodeIdx = treekemLeafNodeIndex(ownLeafIdx, leafCount);
  const myPath = [myNodeIdx, ...treekemDirectPath(myNodeIdx)];
  const pathPos = new Map();
  for (let i = 0; i < myPath.length; i += 1) {
    pathPos.set(myPath[i], i);
  }

  let matched = null;
  let bestPos = myPath.length + 1;
  for (const ct of commitPayload.copath_ciphertexts) {
    const u = ct.node_idx;
    const target = ct.target_node_idx;
    const tPos = pathPos.get(target);
    const uPos = pathPos.get(u);
    if (
      privMap.has(target) &&
      tPos !== undefined &&
      uPos !== undefined &&
      tPos < uPos &&
      tPos < bestPos
    ) {
      bestPos = tPos;
      matched = { u, target, entry: ct };
    }
  }
  if (!matched) {
    throw new Error("No matching TreeKEM copath ciphertext found for member leaf.");
  }

  const { u, target, entry } = matched;
  const kemCt = fromBase64(entry.kem_ciphertext_b64);
  const wrappedSecret = fromBase64(entry.wrapped_path_secret_b64);
  if (kemCt.byteLength !== HYBRID_KEM_CT_BYTES) {
    throw new Error("Invalid TreeKEM copath kem_ciphertext length.");
  }
  if (wrappedSecret.byteLength < AES_IV_BYTES + AES_TAG_BYTES) {
    throw new Error("Invalid TreeKEM wrapped_path_secret length.");
  }

  const targetPriv = privMap.get(target);
  const targetPub = pubMap.get(target) ?? null;

  let kemSs = null;
  let wrapKey = null;
  let currSecret = null;
  try {
    kemSs = await kemDecapFn(kemCt, targetPriv, targetPub);
    wrapKey = await hkdfSha384(kemSs, EMPTY_SALT, TREEKEM_WRAP_INFO, AES_KEY_BYTES);
    const wNonce = wrappedSecret.subarray(0, AES_IV_BYTES);
    const wCt = wrappedSecret.subarray(AES_IV_BYTES);
    currSecret = await aesGcmDecrypt(wrapKey, wNonce, wCt, buildWrapAad(chNorm, epoch, u, target));
    if (!(currSecret instanceof Uint8Array) || currSecret.byteLength !== AES_KEY_BYTES) {
      throw new Error("Unexpected TreeKEM path_secret length.");
    }

    const newNodePrivs = new Map();
    let curr = u;
    try {
      while (true) {
        const upd = updatedByIdx.get(curr);
        if (upd) {
          const encKey = await deriveNodePrivKey(currSecret);
          try {
            const pNonce = upd.encPriv.subarray(0, AES_IV_BYTES);
            const pCt = upd.encPriv.subarray(AES_IV_BYTES);
            const nodePriv = await aesGcmDecrypt(
              encKey,
              pNonce,
              pCt,
              buildNodePrivAad(chNorm, epoch, curr),
            );
            if (
              nodePriv.byteLength !== HYBRID_KEM_PRIV_BYTES &&
              nodePriv.byteLength !== HYBRID_KEM_SEED_PRIV_BYTES
            ) {
              zeroBytes(nodePriv);
              throw new Error(`Invalid decrypted node_priv length at node ${curr}.`);
            }
            if (kemPubFromPrivFn) {
              const derivedPub = await kemPubFromPrivFn(nodePriv);
              if (
                !(derivedPub instanceof Uint8Array) ||
                derivedPub.byteLength !== HYBRID_KEM_PUB_BYTES ||
                !constantTimeEqualBytes(derivedPub, upd.pub)
              ) {
                zeroBytes(nodePriv);
                throw new Error(`Decrypted node_priv does not match node_pub at node ${curr}.`);
              }
            }
            newNodePrivs.set(curr, nodePriv);
          } finally {
            zeroBytes(encKey);
          }
        }
        if (curr === 0) break;
        const nextNode = treekemParent(curr);
        const nextSecret = await derivePathSecret(currSecret, chNorm, epoch, nextNode);
        zeroBytes(currSecret);
        currSecret = nextSecret;
        curr = nextNode;
      }

      const cek = await deriveTreekemCek(currSecret, chNorm, epoch);
      return {
        cek,
        newNodePrivs,
        newNodePubs,
        matchedNodeIdx: u,
        matchedTargetNodeIdx: target,
      };
    } catch (err) {
      for (const priv of newNodePrivs.values()) {
        zeroBytes(priv);
      }
      throw err;
    }
  } finally {
    if (kemSs) zeroBytes(kemSs);
    if (wrapKey) zeroBytes(wrapKey);
    if (currSecret) zeroBytes(currSecret);
  }
}

/**
 * Apply a verified TreeKEM v2 commit against a member's local leaf state.
 * Fails closed on invalid signature, channel mismatch, non-monotonic epoch,
 * or removed leaf before returning the derived epoch CEK and updated tree state.
 */
export async function applyTreeKemCommit({
  commitPayload,
  leafState,
  senderIkSigPub,
  channelId = null,
  verifySigFn = pqSigVerify,
  kemDecapFn = pqKemDecapsulate,
  kemPubFromPrivFn = null,
} = {}) {
  if (!leafState || typeof leafState !== "object") {
    throw new TypeError("leafState must be an object containing ownLeafIdx and nodePrivs.");
  }
  const ownLeafIdx = leafState.ownLeafIdx;
  const currentEpoch =
    Number.isSafeInteger(leafState.epoch) && leafState.epoch >= 0 ? leafState.epoch : null;
  const prevPrivs = toNodeKeyMap(leafState.nodePrivs);
  const prevPubs = toNodeKeyMap(leafState.nodePubs);

  const derived = await deriveTreekemCekForMember({
    commitPayload,
    ownLeafIdx,
    nodePrivs: prevPrivs,
    nodePubs: prevPubs,
    senderIkSigPub,
    channelId,
    currentEpoch,
    verifySigFn,
    kemDecapFn,
    kemPubFromPrivFn,
  });

  const removed = Array.isArray(commitPayload.removed_leaf_indices)
    ? commitPayload.removed_leaf_indices
    : [];
  const leafCount = commitPayload.leaf_count;
  const dirtyNodes = new Set();
  for (const r of removed) {
    let d = treekemLeafNodeIndex(r, leafCount);
    dirtyNodes.add(d);
    while (d > 0) {
      d = treekemParent(d);
      dirtyNodes.add(d);
    }
  }
  const updatedIdxSet = new Set(
    Array.isArray(commitPayload.updated_nodes)
      ? commitPayload.updated_nodes.map((item) => item.node_idx)
      : [],
  );

  const nextPrivs = new Map();
  for (const [k, v] of prevPrivs.entries()) {
    if (dirtyNodes.has(k) || updatedIdxSet.has(k)) {
      zeroBytes(v);
      continue;
    }
    nextPrivs.set(k, new Uint8Array(v));
  }
  for (const [k, v] of derived.newNodePrivs.entries()) {
    const old = nextPrivs.get(k);
    if (old) zeroBytes(old);
    nextPrivs.set(k, v);
  }

  const nextPubs = new Map();
  for (const [k, v] of prevPubs.entries()) {
    nextPubs.set(k, new Uint8Array(v));
  }
  for (const [k, v] of derived.newNodePubs.entries()) {
    nextPubs.set(k, v);
  }

  return {
    cek: derived.cek,
    nextLeafState: {
      ownLeafIdx,
      leafCount: commitPayload.leaf_count,
      epoch: commitPayload.epoch,
      nodePrivs: nextPrivs,
      nodePubs: nextPubs,
    },
    matchedNodeIdx: derived.matchedNodeIdx,
    matchedTargetNodeIdx: derived.matchedTargetNodeIdx,
  };
}
