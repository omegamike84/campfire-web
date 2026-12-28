/**
 * Campfire Phase 13 Zero-Trust WebAssembly Tabletop Cartridge Host.
 *
 * Implements the `.cfcart` archive reader/validator, static WASM 1.0 MVP
 * capability sandbox validator, pure-JS bytecode fuel-meter instrumentor,
 * canonical PQ tabletop domain/RNG helpers, and `WasmCartridgeHost` runtime
 * matching `campfire-sdk/cartridge-kit/include/campfire_cart.h`,
 * `campfire-sdk/python/src/campfire_sdk/cfcart.py`, and
 * `campfire-sdk/vectors/pqc_tabletop_v1_vectors.json` byte-for-byte.
 *
 * Apache-2.0 License. Zero external runtime dependencies.
 * Zero hardcoded color literals. Zero unsafe DOM sinks.
 */

import {
  PQC_SUITE_VERSION,
  fromBase64,
  hmacSha384,
  pqSigVerify,
  sha384,
  sha384Hex,
  toHex,
  utf8Decode,
  utf8Encode,
  verifyHmacSha384,
} from "./crypto.js";

// ---------------------------------------------------------------------------
// Canonical Constants (byte-for-byte match with pqc_tabletop_v1_vectors.json)
// ---------------------------------------------------------------------------

export { PQC_SUITE_VERSION };

export const CARTRIDGE_PACK_SIG_DOMAIN = "campfire-cartridge-pack-sig-v1|";
export const TABLE_STATE_AAD_PREFIX = "campfire-table-state-v1|";
export const TABLE_STATE_SIG_DOMAIN = "campfire-table-sig-v1|";
export const TABLE_SLICE_AAD_PREFIX = "campfire-table-slice-v1|";
export const TABLE_SLICE_SIG_DOMAIN = "campfire-table-slice-sig-v1|";
export const RNG_COMMIT_PREFIX = "campfire-table-rng-commit-v1|";
export const RNG_SEED_PREFIX = "campfire-table-rng-seed-v1|";

export const CFCART_MAX_ARCHIVE_BYTES = 2 * 1024 * 1024; // 2_097_152 B
export const CFCART_MAX_MANIFEST_BYTES = 16 * 1024; // 16_384 B
export const CFCART_MAX_SIGNATURE_BYTES = 16 * 1024; // 16_384 B
export const CFCART_MAX_WASM_BYTES = 2 * 1024 * 1024; // 2_097_152 B
export const CFCART_MAX_MEMORY_PAGES = 256; // 16 MiB (64 KiB / page)
export const CFCART_SCHEMA_VERSION = 1;

export const HYBRID_SIG_PUB_LEN = 1984;
export const HYBRID_SIG_LEN = 3373;

export const TABLE_MIN_SEAT_INDEX = 0;
export const TABLE_MAX_SEAT_INDEX = 7;
export const TABLE_RNG_SALT_LEN = 32;
export const TABLE_RNG_SEED_LEN = 32;
export const TABLE_RNG_COMMIT_LEN = 48;
export const TABLE_RNG_ROUND_SEED_LEN = 48;

export const DEFAULT_MAX_FUEL = 250_000;
export const MAX_DRAW_COMMANDS_PER_TICK = 2048;
export const MAX_SFX_PER_TICK = 8;
export const MIN_SFX_ID = 0;
export const MAX_SFX_ID = 5;
export const MAX_EMIT_STATE_BYTES = 16_384;
export const MAX_DRAW_TEXT_BYTES = 128;

export const FUEL_GLOBAL_EXPORT = "__cf_fuel";

export const CFCART_REQUIRED_FILES = Object.freeze([
  "manifest.json",
  "cartridge.wasm",
  "signature.json",
]);
export const CFCART_ALLOWED_CAPABILITIES = Object.freeze([
  "canvas2d",
  "input",
  "sfx",
  "commit_reveal_rng",
  "private_seat_slice",
]);
export const CFCART_ALLOWED_IMPORT_MODULE = "campfire";

const VAL_I32 = 0x7f;

// Exact 10 ABI imports matching campfire_cart.h
export const CAMPFIRE_ABI_IMPORTS = Object.freeze({
  clear: Object.freeze({ params: Object.freeze([VAL_I32]), results: Object.freeze([]) }),
  draw_rect: Object.freeze({
    params: Object.freeze([VAL_I32, VAL_I32, VAL_I32, VAL_I32, VAL_I32, VAL_I32]),
    results: Object.freeze([]),
  }),
  draw_circle: Object.freeze({
    params: Object.freeze([VAL_I32, VAL_I32, VAL_I32, VAL_I32, VAL_I32]),
    results: Object.freeze([]),
  }),
  draw_line: Object.freeze({
    params: Object.freeze([VAL_I32, VAL_I32, VAL_I32, VAL_I32, VAL_I32, VAL_I32]),
    results: Object.freeze([]),
  }),
  draw_text: Object.freeze({
    params: Object.freeze([VAL_I32, VAL_I32, VAL_I32, VAL_I32, VAL_I32, VAL_I32]),
    results: Object.freeze([]),
  }),
  draw_pixel: Object.freeze({
    params: Object.freeze([VAL_I32, VAL_I32, VAL_I32]),
    results: Object.freeze([]),
  }),
  play_sfx: Object.freeze({ params: Object.freeze([VAL_I32]), results: Object.freeze([]) }),
  emit_state: Object.freeze({ params: Object.freeze([VAL_I32, VAL_I32]), results: Object.freeze([]) }),
  get_private_slice: Object.freeze({
    params: Object.freeze([VAL_I32, VAL_I32, VAL_I32]),
    results: Object.freeze([VAL_I32]),
  }),
  get_rng_u32: Object.freeze({ params: Object.freeze([VAL_I32]), results: Object.freeze([VAL_I32]) }),
});

export const CFCART_ALLOWED_IMPORTS = Object.freeze(Object.keys(CAMPFIRE_ABI_IMPORTS));

export const CFCART_REQUIRED_EXPORTS = Object.freeze([
  "memory",
  "cf_io_buf",
  "cf_io_cap",
  "cf_init",
  "cf_on_input",
  "cf_on_state_sync",
  "cf_render",
]);

// 16 semantic palette slots (0..15) mapped strictly to CSS custom properties
export const PALETTE_TOKEN_NAMES = Object.freeze([
  "--cf-bg-base", // 0: BG
  "--cf-bg-surface", // 1: SURFACE_ALT
  "--cf-border", // 2: BORDER
  "--cf-text-primary", // 3: TEXT
  "--cf-text-muted", // 4: TEXT_MUTED
  "--cf-accent", // 5: ACCENT
  "--cf-success", // 6: SUCCESS
  "--cf-danger", // 7: DANGER
  "--cf-warning", // 8: HIGHLIGHT
  "--cf-danger", // 9: SUIT_RED
  "--cf-text-primary", // 10: SUIT_DARK
  "--cf-accent", // 11: TOKEN_BLUE
  "--cf-success", // 12: TOKEN_GREEN
  "--cf-warning", // 13: TOKEN_AMBER
  "--cf-accent-hover", // 14: TOKEN_VIOLET
  "--cf-bg-surface", // 15: CARD_FACE
]);

const WASM_MAGIC_HEADER = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

const SEC_CUSTOM = 0;
const SEC_TYPE = 1;
const SEC_IMPORT = 2;
const SEC_FUNCTION = 3;
const SEC_TABLE = 4;
const SEC_MEMORY = 5;
const SEC_GLOBAL = 6;
const SEC_EXPORT = 7;
const SEC_START = 8;
const SEC_ELEMENT = 9;
const SEC_CODE = 10;
const SEC_DATA = 11;
const SEC_DATACOUNT = 12;

const KIND_FUNC = 0x00;
const KIND_TABLE = 0x01;
const KIND_MEMORY = 0x02;
const KIND_GLOBAL = 0x03;

const CARTRIDGE_ID_RE = /^[a-z0-9_]{1,48}$/;
const HEX_SHA384_LOWER_RE = /^[0-9a-f]{96}$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;
const CONTROL_CHAR_GLOBAL_RE = /[\u0000-\u001f\u007f-\u009f]/g;
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/;
const STD_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

const strictUtf8Decoder = new TextDecoder("utf-8", { fatal: true });
const lossyUtf8Decoder = new TextDecoder("utf-8", { fatal: false });

export class CfcartError extends Error {
  constructor(message, code = "CFCART_ERROR") {
    super(message);
    this.name = "CfcartError";
    this.code = code;
  }
}

// ---------------------------------------------------------------------------
// Generic Byte / Validation Helpers
// ---------------------------------------------------------------------------

function toUint8Array(input, label = "bytes") {
  if (input instanceof Uint8Array) {
    return input;
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input);
  }
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new TypeError(`${label} must be a Uint8Array, ArrayBuffer, or ArrayBufferView.`);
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

export function hexToBytes(hex, label = "hex") {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new CfcartError(`${label} must be an even-length hexadecimal string.`, "INVALID_HEX");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function constantTimeEqualBytes(a, b) {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function constantTimeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function isStrictInt(value) {
  return typeof value === "number" && Number.isInteger(value);
}

function normTableField(value, fieldName, { lowercase = false } = {}) {
  let s;
  if (typeof value === "string") {
    s = value;
  } else if (value instanceof Uint8Array || ArrayBuffer.isView(value) || value instanceof ArrayBuffer) {
    try {
      s = strictUtf8Decoder.decode(toUint8Array(value, fieldName));
    } catch {
      throw new CfcartError(`${fieldName} must be valid UTF-8.`, "INVALID_FIELD");
    }
  } else {
    throw new CfcartError(`${fieldName} must be a string or bytes.`, "INVALID_FIELD");
  }
  if (!s || s.includes("|") || CONTROL_CHAR_RE.test(s)) {
    throw new CfcartError(`${fieldName} must be non-empty and must not contain '|' or control chars.`, "INVALID_FIELD");
  }
  return lowercase ? s.toLowerCase() : s;
}

function normTableSha384(value, fieldName) {
  if (typeof value !== "string") {
    throw new CfcartError(`${fieldName} must be a 96-character hex SHA-384 string.`, "INVALID_HASH");
  }
  const lowered = value.trim().toLowerCase();
  if (!HEX_SHA384_LOWER_RE.test(lowered)) {
    throw new CfcartError(`${fieldName} must be 96 hexadecimal characters.`, "INVALID_HASH");
  }
  return lowered;
}

function validateSeatIndex(seatIndex) {
  if (!isStrictInt(seatIndex) || seatIndex < TABLE_MIN_SEAT_INDEX || seatIndex > TABLE_MAX_SEAT_INDEX) {
    throw new CfcartError(
      `seat_index must be an integer in [${TABLE_MIN_SEAT_INDEX}, ${TABLE_MAX_SEAT_INDEX}], got ${String(seatIndex)}.`,
      "INVALID_SEAT",
    );
  }
  return seatIndex;
}

function normRoundId(roundId) {
  if (typeof roundId === "boolean") {
    throw new CfcartError("round_id must not be a boolean.", "INVALID_ROUND_ID");
  }
  if (typeof roundId === "number") {
    if (!Number.isInteger(roundId) || roundId < 0) {
      throw new CfcartError(`round_id must be a non-negative integer, got ${String(roundId)}.`, "INVALID_ROUND_ID");
    }
    return String(roundId);
  }
  return normTableField(roundId, "round_id");
}

// ---------------------------------------------------------------------------
// Canonical PQ Tabletop Domain & Commit-Reveal RNG Helpers
// ---------------------------------------------------------------------------

export function buildCartridgePackSigPayload(cartridgeId, version, wasmSha384, manifestSha384) {
  const cid = normTableField(cartridgeId, "cartridge_id");
  const ver = normTableField(version, "version");
  const wSha = normTableSha384(wasmSha384, "wasm_sha384");
  const mSha = normTableSha384(manifestSha384, "manifest_sha384");
  return utf8Encode(`${CARTRIDGE_PACK_SIG_DOMAIN}${cid}|${ver}|${wSha}|${mSha}`);
}

export function buildTableStateAad(channelId, tableId, cartridgeId, tableEpoch, seq, senderDeviceId) {
  if (!isStrictInt(tableEpoch) || tableEpoch < 1) {
    throw new CfcartError(`table_epoch must be an integer >= 1, got ${String(tableEpoch)}.`, "INVALID_EPOCH");
  }
  if (!isStrictInt(seq) || seq < 0) {
    throw new CfcartError(`seq must be an integer >= 0, got ${String(seq)}.`, "INVALID_SEQ");
  }
  const cid = normTableField(channelId, "channel_id", { lowercase: true });
  const tid = normTableField(tableId, "table_id", { lowercase: false });
  const cartId = normTableField(cartridgeId, "cartridge_id", { lowercase: false });
  const senderDev = normTableField(senderDeviceId, "sender_device_id", { lowercase: true });
  return utf8Encode(`${TABLE_STATE_AAD_PREFIX}${cid}|${tid}|${cartId}|${tableEpoch}|${seq}|${senderDev}`);
}

export function buildTableSliceAad(
  channelId,
  tableId,
  tableEpoch,
  seatIndex,
  senderDeviceId,
  recipientDeviceId,
) {
  if (!isStrictInt(tableEpoch) || tableEpoch < 1) {
    throw new CfcartError(`table_epoch must be an integer >= 1, got ${String(tableEpoch)}.`, "INVALID_EPOCH");
  }
  const seat = validateSeatIndex(seatIndex);
  const cid = normTableField(channelId, "channel_id", { lowercase: true });
  const tid = normTableField(tableId, "table_id", { lowercase: false });
  const senderDev = normTableField(senderDeviceId, "sender_device_id", { lowercase: true });
  const recipDev = normTableField(recipientDeviceId, "recipient_device_id", { lowercase: true });
  return utf8Encode(`${TABLE_SLICE_AAD_PREFIX}${cid}|${tid}|${tableEpoch}|${seat}|${senderDev}|${recipDev}`);
}

export async function computeRngCommit(channelId, tableId, roundId, seatIndex, salt32b, seed32b) {
  const cid = normTableField(channelId, "channel_id", { lowercase: true });
  const tid = normTableField(tableId, "table_id", { lowercase: false });
  const rid = normRoundId(roundId);
  const seat = validateSeatIndex(seatIndex);
  const salt = toUint8Array(salt32b, "salt_32b");
  const seed = toUint8Array(seed32b, "seed_32b");
  if (salt.byteLength !== TABLE_RNG_SALT_LEN) {
    throw new CfcartError(`salt_32b must be ${TABLE_RNG_SALT_LEN} bytes, got ${salt.byteLength}.`, "INVALID_RNG_SALT");
  }
  if (seed.byteLength !== TABLE_RNG_SEED_LEN) {
    throw new CfcartError(`seed_32b must be ${TABLE_RNG_SEED_LEN} bytes, got ${seed.byteLength}.`, "INVALID_RNG_SEED");
  }
  const msg = concatBytes(utf8Encode(`${RNG_COMMIT_PREFIX}${cid}|${tid}|${rid}|${seat}|`), seed);
  return hmacSha384(salt, msg);
}

export async function verifyRngCommit(
  channelId,
  tableId,
  roundId,
  seatIndex,
  salt32b,
  seed32b,
  expectedCommit,
) {
  let expected;
  try {
    expected = toUint8Array(expectedCommit, "expected_commit");
  } catch {
    return false;
  }
  if (expected.byteLength !== TABLE_RNG_COMMIT_LEN) {
    return false;
  }
  try {
    const cid = normTableField(channelId, "channel_id", { lowercase: true });
    const tid = normTableField(tableId, "table_id", { lowercase: false });
    const rid = normRoundId(roundId);
    const seat = validateSeatIndex(seatIndex);
    const salt = toUint8Array(salt32b, "salt_32b");
    const seed = toUint8Array(seed32b, "seed_32b");
    if (salt.byteLength !== TABLE_RNG_SALT_LEN || seed.byteLength !== TABLE_RNG_SEED_LEN) {
      return false;
    }
    const msg = concatBytes(utf8Encode(`${RNG_COMMIT_PREFIX}${cid}|${tid}|${rid}|${seat}|`), seed);
    const okWebCrypto = await verifyHmacSha384(salt, msg, expected);
    if (okWebCrypto) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export async function deriveRngRoundSeed(channelId, tableId, roundId, seatSeeds) {
  const cid = normTableField(channelId, "channel_id", { lowercase: true });
  const tid = normTableField(tableId, "table_id", { lowercase: false });
  const rid = normRoundId(roundId);

  let entries;
  if (seatSeeds instanceof Map) {
    entries = Array.from(seatSeeds.entries());
  } else if (Array.isArray(seatSeeds)) {
    entries = seatSeeds.map((item) => {
      if (Array.isArray(item) && item.length === 2) {
        return item;
      }
      if (item && typeof item === "object" && Object.hasOwn(item, "seat_index")) {
        const raw = item.seed_32b ?? item.seedBytes ?? item.seed ?? (
          typeof item.seed_32b_hex === "string" ? hexToBytes(item.seed_32b_hex, "seed_32b_hex") : null
        );
        return [item.seat_index, raw];
      }
      throw new CfcartError("Invalid seatSeeds entry.", "INVALID_RNG_SEED");
    });
  } else if (seatSeeds && typeof seatSeeds === "object") {
    entries = Object.entries(seatSeeds).map(([k, v]) => [Number(k), v]);
  } else {
    throw new CfcartError("seatSeeds must be a Map, Array, or Object.", "INVALID_RNG_SEED");
  }

  if (entries.length === 0) {
    throw new CfcartError("seatSeeds must contain at least one seat seed.", "INVALID_RNG_SEED");
  }

  const normalized = new Map();
  for (const [seatIdx, rawSeed] of entries) {
    const validatedSeat = validateSeatIndex(seatIdx);
    if (normalized.has(validatedSeat)) {
      throw new CfcartError(`Duplicate seat_index in seatSeeds: ${validatedSeat}.`, "INVALID_RNG_SEED");
    }
    const seedBytes = toUint8Array(rawSeed, `seed for seat ${validatedSeat}`);
    if (seedBytes.byteLength !== TABLE_RNG_SEED_LEN) {
      throw new CfcartError(
        `Seed for seat ${validatedSeat} must be ${TABLE_RNG_SEED_LEN} bytes, got ${seedBytes.byteLength}.`,
        "INVALID_RNG_SEED",
      );
    }
    normalized.set(validatedSeat, seedBytes);
  }

  const sortedSeats = Array.from(normalized.keys()).sort((a, b) => a - b);
  const parts = [];
  for (const seatIdx of sortedSeats) {
    parts.push(Uint8Array.of(seatIdx), normalized.get(seatIdx));
  }
  const key = utf8Encode(`${RNG_SEED_PREFIX}${cid}|${tid}|${rid}`);
  return hmacSha384(key, concatBytes(...parts));
}

export async function deriveRngU32(roundSeed, index) {
  const seed = toUint8Array(roundSeed, "round_seed");
  if (seed.byteLength !== TABLE_RNG_ROUND_SEED_LEN) {
    throw new CfcartError(
      `round_seed must be ${TABLE_RNG_ROUND_SEED_LEN} bytes, got ${seed.byteLength}.`,
      "INVALID_RNG_SEED",
    );
  }
  if (!isStrictInt(index) || index < 0 || index > 0xffffffff) {
    throw new CfcartError(`index must be an integer in [0, 2^32 - 1], got ${String(index)}.`, "INVALID_RNG_INDEX");
  }
  const input = new Uint8Array(TABLE_RNG_ROUND_SEED_LEN + 4);
  input.set(seed, 0);
  const dv = new DataView(input.buffer, input.byteOffset, input.byteLength);
  dv.setUint32(TABLE_RNG_ROUND_SEED_LEN, index >>> 0, false);
  const digest = await sha384(input);
  return new DataView(digest.buffer, digest.byteOffset, digest.byteLength).getUint32(0, false) >>> 0;
}

// ---------------------------------------------------------------------------
// Synchronous Pure-JS SHA-384 (for synchronous WASM get_rng_u32 ABI import)
// ---------------------------------------------------------------------------

const SHA384_K = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
];
const MASK64 = 0xffffffffffffffffn;
const rotr64 = (x, n) => ((x >> n) | (x << (64n - n))) & MASK64;

function sha384SyncFirstU32(bytes) {
  let h0 = 0xcbbb9d5dc1059ed8n;
  let h1 = 0x629a292a367cd507n;
  let h2 = 0x9159015a3070dd17n;
  let h3 = 0x152fecd8f70e5939n;
  let h4 = 0x67332667ffc00b31n;
  let h5 = 0x8eb44a8768581511n;
  let h6 = 0xdb0c2e0d64f98fa7n;
  let h7 = 0x47b5481dbefa4fa4n;

  const bitLen = BigInt(bytes.byteLength) * 8n;
  const rem = (bytes.byteLength + 17) % 128;
  const padLen = bytes.byteLength + 17 + (rem === 0 ? 0 : 128 - rem);
  const padded = new Uint8Array(padLen);
  padded.set(bytes, 0);
  padded[bytes.byteLength] = 0x80;
  const pdv = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  pdv.setBigUint64(padLen - 16, bitLen >> 64n, false);
  pdv.setBigUint64(padLen - 8, bitLen & MASK64, false);

  const w = new Array(80);
  for (let offset = 0; offset < padLen; offset += 128) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = pdv.getBigUint64(offset + i * 8, false);
    }
    for (let i = 16; i < 80; i += 1) {
      const s0 = rotr64(w[i - 15], 1n) ^ rotr64(w[i - 15], 8n) ^ (w[i - 15] >> 7n);
      const s1 = rotr64(w[i - 2], 19n) ^ rotr64(w[i - 2], 61n) ^ (w[i - 2] >> 6n);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK64;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 80; i += 1) {
      const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
      const ch = (e & f) ^ ((~e & MASK64) & g);
      const temp1 = (h + S1 + ch + SHA384_K[i] + w[i]) & MASK64;
      const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) & MASK64;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) & MASK64;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) & MASK64;
    }

    h0 = (h0 + a) & MASK64;
    h1 = (h1 + b) & MASK64;
    h2 = (h2 + c) & MASK64;
    h3 = (h3 + d) & MASK64;
    h4 = (h4 + e) & MASK64;
    h5 = (h5 + f) & MASK64;
    h6 = (h6 + g) & MASK64;
    h7 = (h7 + h) & MASK64;
  }

  return Number((h0 >> 32n) & 0xffffffffn) >>> 0;
}

export function deriveRngU32Sync(roundSeed, index) {
  const seed = toUint8Array(roundSeed, "round_seed");
  if (seed.byteLength !== TABLE_RNG_ROUND_SEED_LEN) {
    return 0;
  }
  const input = new Uint8Array(TABLE_RNG_ROUND_SEED_LEN + 4);
  input.set(seed, 0);
  new DataView(input.buffer).setUint32(TABLE_RNG_ROUND_SEED_LEN, index >>> 0, false);
  return sha384SyncFirstU32(input);
}

// ---------------------------------------------------------------------------
// Minimal CRC-32 (IEEE 802.3) for ZIP integrity verification
// ---------------------------------------------------------------------------

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let j = 0; j < 8; j += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

// ---------------------------------------------------------------------------
// Minimal `.cfcart` ZIP Reader & Validator
// ---------------------------------------------------------------------------

function validateZipEntryName(name) {
  if (
    !name
    || name.startsWith("/")
    || name.endsWith("/")
    || name.includes("\\")
    || name.split("/").includes("..")
    || CONTROL_CHAR_RE.test(name)
    || WINDOWS_DRIVE_RE.test(name)
  ) {
    throw new CfcartError(`Unsafe ZIP entry path ${JSON.stringify(name)}.`, "ZIP_UNSAFE_PATH");
  }
}

async function inflateRawBounded(compressedBytes, maxBytes, entryName) {
  if (typeof DecompressionStream !== "function") {
    throw new CfcartError(
      "DecompressionStream('deflate-raw') is required to read DEFLATE .cfcart entries.",
      "ZIP_DEFLATE_UNAVAILABLE",
    );
  }
  const stream = new DecompressionStream("deflate-raw");
  const writer = stream.writable.getWriter();
  const reader = stream.readable.getReader();

  const writePromise = (async () => {
    try {
      await writer.write(compressedBytes);
      await writer.close();
    } catch {
      // Errors surface via reader.
    }
  })();

  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // ignore
        }
        throw new CfcartError(
          `.cfcart entry ${JSON.stringify(entryName)} decompressed size exceeds limit (${maxBytes} B).`,
          "ZIP_BOMB",
        );
      }
      chunks.push(value);
    }
  } catch (err) {
    if (err instanceof CfcartError) throw err;
    throw new CfcartError(
      `Failed to decompress .cfcart entry ${JSON.stringify(entryName)}.`,
      "ZIP_CORRUPT_DEFLATE",
    );
  } finally {
    await writePromise;
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export async function parseCfcartZip(bytes) {
  const data = toUint8Array(bytes, "archive_bytes");
  const len = data.byteLength;
  if (len > CFCART_MAX_ARCHIVE_BYTES) {
    throw new CfcartError(
      `.cfcart archive size (${len} B) exceeds maximum ${CFCART_MAX_ARCHIVE_BYTES} B.`,
      "ZIP_OVERSIZED",
    );
  }
  if (len < 22) {
    throw new CfcartError("Not a valid ZIP/.cfcart archive (too short).", "ZIP_INVALID");
  }

  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);

  // Locate End of Central Directory (0x06054b50)
  const minEocdOffset = Math.max(0, len - 65557);
  let eocdOffset = -1;
  for (let pos = len - 22; pos >= minEocdOffset; pos -= 1) {
    if (dv.getUint32(pos, true) === 0x06054b50) {
      const commentLen = dv.getUint16(pos + 20, true);
      if (pos + 22 + commentLen === len) {
        eocdOffset = pos;
        break;
      }
    }
  }
  if (eocdOffset < 0) {
    throw new CfcartError("Not a valid ZIP/.cfcart archive (missing EOCD).", "ZIP_INVALID");
  }

  const diskNum = dv.getUint16(eocdOffset + 4, true);
  const cdDiskNum = dv.getUint16(eocdOffset + 6, true);
  const entriesOnDisk = dv.getUint16(eocdOffset + 8, true);
  const totalEntries = dv.getUint16(eocdOffset + 10, true);
  const cdSize = dv.getUint32(eocdOffset + 12, true);
  const cdOffset = dv.getUint32(eocdOffset + 16, true);

  if (diskNum !== 0 || cdDiskNum !== 0 || entriesOnDisk !== totalEntries) {
    throw new CfcartError("Multi-disk ZIP archives are not permitted.", "ZIP_INVALID");
  }
  if (cdSize === 0xffffffff || cdOffset === 0xffffffff || totalEntries === 0xffff) {
    throw new CfcartError("ZIP64 archives are not permitted.", "ZIP_INVALID");
  }
  if (totalEntries !== CFCART_REQUIRED_FILES.length) {
    throw new CfcartError(
      `.cfcart must contain strictly ${CFCART_REQUIRED_FILES.length} files, found ${totalEntries}.`,
      "ZIP_ENTRY_COUNT",
    );
  }
  if (cdOffset + cdSize > eocdOffset) {
    throw new CfcartError("Corrupt ZIP central directory bounds.", "ZIP_INVALID");
  }

  const limits = {
    "manifest.json": CFCART_MAX_MANIFEST_BYTES,
    "signature.json": CFCART_MAX_SIGNATURE_BYTES,
    "cartridge.wasm": CFCART_MAX_WASM_BYTES,
  };
  const requiredSet = new Set(CFCART_REQUIRED_FILES);
  const seen = new Set();
  const entries = {};

  let cdPos = cdOffset;
  const cdEnd = cdOffset + cdSize;
  for (let i = 0; i < totalEntries; i += 1) {
    if (cdPos + 46 > cdEnd || dv.getUint32(cdPos, true) !== 0x02014b50) {
      throw new CfcartError("Corrupt ZIP central directory header.", "ZIP_INVALID");
    }
    const gpFlag = dv.getUint16(cdPos + 8, true);
    const method = dv.getUint16(cdPos + 10, true);
    const expectedCrc = dv.getUint32(cdPos + 16, true);
    const compressedSize = dv.getUint32(cdPos + 20, true);
    const uncompressedSize = dv.getUint32(cdPos + 24, true);
    const nameLen = dv.getUint16(cdPos + 28, true);
    const extraLen = dv.getUint16(cdPos + 30, true);
    const commentLen = dv.getUint16(cdPos + 32, true);
    const externalAttr = dv.getUint32(cdPos + 38, true);
    const localHeaderOffset = dv.getUint32(cdPos + 42, true);

    const nextCdPos = cdPos + 46 + nameLen + extraLen + commentLen;
    if (nextCdPos > cdEnd) {
      throw new CfcartError("Truncated ZIP central directory entry.", "ZIP_INVALID");
    }

    const nameBytes = data.subarray(cdPos + 46, cdPos + 46 + nameLen);
    let filename;
    try {
      filename = strictUtf8Decoder.decode(nameBytes);
    } catch {
      throw new CfcartError("Invalid UTF-8 filename in ZIP archive.", "ZIP_UNSAFE_PATH");
    }
    cdPos = nextCdPos;

    validateZipEntryName(filename);

    const posixType = (externalAttr >>> 16) & 0xf000;
    if (posixType === 0xa000) {
      throw new CfcartError(`.cfcart must not contain symlinks: ${JSON.stringify(filename)}.`, "ZIP_SYMLINK");
    }
    if (posixType === 0x4000) {
      throw new CfcartError(`.cfcart must not contain directories: ${JSON.stringify(filename)}.`, "ZIP_DIR");
    }
    if ((gpFlag & 0x1) !== 0) {
      throw new CfcartError(`.cfcart entry ${JSON.stringify(filename)} must not be encrypted.`, "ZIP_ENCRYPTED");
    }
    if (method !== 0 && method !== 8) {
      throw new CfcartError(
        `.cfcart entry ${JSON.stringify(filename)} uses unsupported compression method ${method}.`,
        "ZIP_UNSUPPORTED_METHOD",
      );
    }
    if (seen.has(filename)) {
      throw new CfcartError(`Duplicate ZIP entry ${JSON.stringify(filename)}.`, "ZIP_DUPLICATE_ENTRY");
    }
    if (!requiredSet.has(filename)) {
      throw new CfcartError(`Unexpected entry ${JSON.stringify(filename)} in .cfcart.`, "ZIP_UNEXPECTED_ENTRY");
    }
    seen.add(filename);

    const limit = limits[filename];
    if (uncompressedSize > limit) {
      throw new CfcartError(
        `.cfcart entry ${JSON.stringify(filename)} declared size (${uncompressedSize} B) exceeds limit (${limit} B).`,
        "ZIP_BOMB",
      );
    }

    // Parse matching Local File Header (0x04034b50)
    if (localHeaderOffset + 30 > cdOffset || dv.getUint32(localHeaderOffset, true) !== 0x04034b50) {
      throw new CfcartError(`Corrupt local file header for ${JSON.stringify(filename)}.`, "ZIP_INVALID");
    }
    const localFlag = dv.getUint16(localHeaderOffset + 6, true);
    const localMethod = dv.getUint16(localHeaderOffset + 8, true);
    const localNameLen = dv.getUint16(localHeaderOffset + 26, true);
    const localExtraLen = dv.getUint16(localHeaderOffset + 28, true);
    if ((localFlag & 0x1) !== 0) {
      throw new CfcartError(`.cfcart entry ${JSON.stringify(filename)} local header encrypted.`, "ZIP_ENCRYPTED");
    }
    if (localMethod !== method) {
      throw new CfcartError(`Compression method mismatch for ${JSON.stringify(filename)}.`, "ZIP_INVALID");
    }
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    if (dataStart > cdOffset) {
      throw new CfcartError(`Truncated local header for ${JSON.stringify(filename)}.`, "ZIP_INVALID");
    }
    const localNameBytes = data.subarray(localHeaderOffset + 30, localHeaderOffset + 30 + localNameLen);
    let localFilename;
    try {
      localFilename = strictUtf8Decoder.decode(localNameBytes);
    } catch {
      throw new CfcartError("Invalid UTF-8 local filename in ZIP archive.", "ZIP_UNSAFE_PATH");
    }
    if (localFilename !== filename) {
      throw new CfcartError("Local/central directory filename mismatch.", "ZIP_INVALID");
    }
    if (compressedSize > cdOffset - dataStart) {
      throw new CfcartError(`Compressed payload out of bounds for ${JSON.stringify(filename)}.`, "ZIP_INVALID");
    }
    const compressedPayload = data.subarray(dataStart, dataStart + compressedSize);

    let raw;
    if (method === 0) {
      if (compressedSize !== uncompressedSize || compressedSize > limit) {
        throw new CfcartError(`Invalid STORE size for ${JSON.stringify(filename)}.`, "ZIP_BOMB");
      }
      raw = compressedPayload.slice();
    } else {
      raw = await inflateRawBounded(compressedPayload, limit, filename);
      if (raw.byteLength !== uncompressedSize && (gpFlag & 0x08) === 0) {
        throw new CfcartError(
          `Decompressed size mismatch for ${JSON.stringify(filename)}.`,
          "ZIP_INVALID",
        );
      }
    }

    if (crc32(raw) !== expectedCrc) {
      throw new CfcartError(`CRC-32 mismatch for ${JSON.stringify(filename)}.`, "ZIP_CRC_MISMATCH");
    }
    entries[filename] = raw;
  }

  for (const required of CFCART_REQUIRED_FILES) {
    if (!Object.hasOwn(entries, required)) {
      throw new CfcartError(`.cfcart missing required file ${JSON.stringify(required)}.`, "ZIP_MISSING_ENTRY");
    }
  }
  return entries;
}

// ---------------------------------------------------------------------------
// Manifest & Signature Validation
// ---------------------------------------------------------------------------

function validateManifestStr(obj, key, minLen, maxLen) {
  const val = obj[key];
  if (typeof val !== "string") {
    throw new CfcartError(`manifest.${key} must be a string.`, "MANIFEST_INVALID");
  }
  if (CONTROL_CHAR_RE.test(val) || val.includes("|")) {
    throw new CfcartError(`manifest.${key} must not contain '|' or control characters.`, "MANIFEST_INVALID");
  }
  if (val.length < minLen || val.length > maxLen) {
    throw new CfcartError(
      `manifest.${key} length must be in [${minLen}, ${maxLen}], got ${val.length}.`,
      "MANIFEST_INVALID",
    );
  }
  return val;
}

export async function validateManifest(manifestBytes, wasmBytes = null) {
  const bytes = toUint8Array(manifestBytes, "manifest.json");
  if (bytes.byteLength > CFCART_MAX_MANIFEST_BYTES) {
    throw new CfcartError(
      `manifest.json size (${bytes.byteLength} B) exceeds maximum ${CFCART_MAX_MANIFEST_BYTES} B.`,
      "MANIFEST_OVERSIZED",
    );
  }
  let parsed;
  try {
    parsed = JSON.parse(strictUtf8Decoder.decode(bytes));
  } catch {
    throw new CfcartError("manifest.json is not valid UTF-8 JSON.", "MANIFEST_INVALID");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new CfcartError("manifest.json root must be a JSON object.", "MANIFEST_INVALID");
  }
  if (!isStrictInt(parsed.schema_version) || parsed.schema_version !== CFCART_SCHEMA_VERSION) {
    throw new CfcartError(
      `manifest.schema_version must be ${CFCART_SCHEMA_VERSION}, got ${String(parsed.schema_version)}.`,
      "MANIFEST_INVALID",
    );
  }
  const cartridgeId = validateManifestStr(parsed, "cartridge_id", 1, 48);
  if (!CARTRIDGE_ID_RE.test(cartridgeId)) {
    throw new CfcartError("manifest.cartridge_id must match ^[a-z0-9_]{1,48}$.", "MANIFEST_INVALID");
  }
  const name = validateManifestStr(parsed, "name", 1, 64);
  const version = validateManifestStr(parsed, "version", 1, 32);
  const author = validateManifestStr(parsed, "author", 1, 64);

  const minSeats = parsed.min_seats;
  const maxSeats = parsed.max_seats;
  if (!isStrictInt(minSeats) || minSeats < 1 || minSeats > 8) {
    throw new CfcartError("manifest.min_seats must be an integer in [1, 8].", "MANIFEST_INVALID");
  }
  if (!isStrictInt(maxSeats) || maxSeats < 1 || maxSeats > 8 || maxSeats < minSeats) {
    throw new CfcartError("manifest.max_seats must be an integer in [min_seats, 8].", "MANIFEST_INVALID");
  }
  const canvasWidth = parsed.canvas_width;
  const canvasHeight = parsed.canvas_height;
  if (!isStrictInt(canvasWidth) || canvasWidth < 64 || canvasWidth > 512) {
    throw new CfcartError("manifest.canvas_width must be an integer in [64, 512].", "MANIFEST_INVALID");
  }
  if (!isStrictInt(canvasHeight) || canvasHeight < 64 || canvasHeight > 512) {
    throw new CfcartError("manifest.canvas_height must be an integer in [64, 512].", "MANIFEST_INVALID");
  }
  const wasmSha384 = parsed.wasm_sha384;
  if (typeof wasmSha384 !== "string" || !HEX_SHA384_LOWER_RE.test(wasmSha384)) {
    throw new CfcartError("manifest.wasm_sha384 must be 96 lowercase hex characters.", "MANIFEST_INVALID");
  }
  if (wasmBytes !== null && wasmBytes !== undefined) {
    const actualSha = await sha384Hex(toUint8Array(wasmBytes, "cartridge.wasm"));
    if (!constantTimeEqualHex(actualSha, wasmSha384)) {
      throw new CfcartError(
        "manifest.wasm_sha384 does not match cartridge.wasm SHA-384.",
        "MANIFEST_HASH_MISMATCH",
      );
    }
  }
  if (!Array.isArray(parsed.capabilities)) {
    throw new CfcartError("manifest.capabilities must be an array of strings.", "MANIFEST_INVALID");
  }
  const allowedCapSet = new Set(CFCART_ALLOWED_CAPABILITIES);
  const seenCaps = new Set();
  const capabilities = [];
  for (const cap of parsed.capabilities) {
    if (typeof cap !== "string" || !allowedCapSet.has(cap)) {
      throw new CfcartError(`Invalid capability ${JSON.stringify(cap)}.`, "MANIFEST_INVALID");
    }
    if (!seenCaps.has(cap)) {
      seenCaps.add(cap);
      capabilities.push(cap);
    }
  }
  return Object.freeze({
    schema_version: parsed.schema_version,
    cartridge_id: cartridgeId,
    name,
    version,
    author,
    min_seats: minSeats,
    max_seats: maxSeats,
    canvas_width: canvasWidth,
    canvas_height: canvasHeight,
    wasm_sha384: wasmSha384,
    capabilities: Object.freeze(capabilities),
  });
}

function strictStdBase64Decode(value, fieldName) {
  if (typeof value !== "string" || !value || value.length % 4 !== 0 || !STD_BASE64_RE.test(value)) {
    throw new CfcartError(`signature.${fieldName} must be a valid standard base64 string.`, "SIGNATURE_INVALID");
  }
  try {
    return fromBase64(value);
  } catch {
    throw new CfcartError(`signature.${fieldName} is not valid base64.`, "SIGNATURE_INVALID");
  }
}

export async function verifyCfcartBytes(bytes, opts = {}) {
  const archiveBytes = toUint8Array(bytes, "archive_bytes");
  const entries = await parseCfcartZip(archiveBytes);
  const manifestBytes = entries["manifest.json"];
  const wasmBytes = entries["cartridge.wasm"];
  const sigBytes = entries["signature.json"];

  const wasmReport = validateWasmBinary(wasmBytes);
  const manifest = await validateManifest(manifestBytes, wasmBytes);

  if (sigBytes.byteLength > CFCART_MAX_SIGNATURE_BYTES) {
    throw new CfcartError(
      `signature.json size (${sigBytes.byteLength} B) exceeds maximum ${CFCART_MAX_SIGNATURE_BYTES} B.`,
      "SIGNATURE_OVERSIZED",
    );
  }
  let parsedSig;
  try {
    parsedSig = JSON.parse(strictUtf8Decoder.decode(sigBytes));
  } catch {
    throw new CfcartError("signature.json is not valid UTF-8 JSON.", "SIGNATURE_INVALID");
  }
  if (!parsedSig || typeof parsedSig !== "object" || Array.isArray(parsedSig)) {
    throw new CfcartError("signature.json root must be a JSON object.", "SIGNATURE_INVALID");
  }
  if (parsedSig.suite !== PQC_SUITE_VERSION) {
    throw new CfcartError(
      `signature.suite must be ${JSON.stringify(PQC_SUITE_VERSION)}.`,
      "SIGNATURE_INVALID",
    );
  }

  const signerPub = strictStdBase64Decode(parsedSig.signer_pub_b64, "signer_pub_b64");
  if (signerPub.byteLength !== HYBRID_SIG_PUB_LEN) {
    throw new CfcartError(
      `signature.signer_pub_b64 must decode to ${HYBRID_SIG_PUB_LEN} bytes, got ${signerPub.byteLength}.`,
      "SIGNATURE_INVALID",
    );
  }

  const signerFp = parsedSig.signer_fp_sha384;
  if (typeof signerFp !== "string" || !HEX_SHA384_LOWER_RE.test(signerFp)) {
    throw new CfcartError(
      "signature.signer_fp_sha384 must be 96 lowercase hex characters.",
      "SIGNATURE_INVALID",
    );
  }
  const actualFp = await sha384Hex(signerPub);
  if (!constantTimeEqualHex(actualFp, signerFp)) {
    throw new CfcartError(
      "signature.signer_fp_sha384 does not match SHA-384(signer_pub).",
      "SIGNATURE_FP_MISMATCH",
    );
  }

  const pinned = opts.trustedSignerFpSha384 ?? opts.trustedFingerprints ?? null;
  if (pinned !== null) {
    const allowedList = typeof pinned === "string"
      ? [pinned]
      : Array.from(pinned);
    let matched = false;
    for (const candidate of allowedList) {
      if (typeof candidate === "string" && constantTimeEqualHex(actualFp, candidate.trim().toLowerCase())) {
        matched = true;
      }
    }
    if (!matched) {
      throw new CfcartError("Signer fingerprint is not in trusted allowlist.", "SIGNATURE_UNTRUSTED_SIGNER");
    }
  }

  const sigRaw = strictStdBase64Decode(parsedSig.sig_b64, "sig_b64");
  if (sigRaw.byteLength !== HYBRID_SIG_LEN) {
    throw new CfcartError(
      `signature.sig_b64 must decode to ${HYBRID_SIG_LEN} bytes, got ${sigRaw.byteLength}.`,
      "SIGNATURE_INVALID",
    );
  }

  const manifestSha384 = await sha384Hex(manifestBytes);
  const wasmSha384 = await sha384Hex(wasmBytes);
  const archiveSha384 = await sha384Hex(archiveBytes);
  const payload = buildCartridgePackSigPayload(
    manifest.cartridge_id,
    manifest.version,
    wasmSha384,
    manifestSha384,
  );

  let verifyFn = pqSigVerify;
  if (opts.verifySigFn !== undefined) {
    if (typeof opts.verifySigFn !== "function") {
      throw new CfcartError("verifySigFn option must be a function.", "INVALID_OPTION");
    }
    verifyFn = opts.verifySigFn;
  }
  const sigValid = await verifyFn(payload, sigRaw, signerPub);
  if (!sigValid) {
    throw new CfcartError("Invalid Hybrid Ed25519 + ML-DSA-65 cartridge signature.", "SIGNATURE_BAD");
  }

  return {
    manifest,
    signature: Object.freeze({
      suite: parsedSig.suite,
      signer_pub_b64: parsedSig.signer_pub_b64,
      signer_fp_sha384: signerFp,
      sig_b64: parsedSig.sig_b64,
    }),
    wasmReport,
    manifestBytes,
    wasmBytes,
    signatureBytes: sigBytes,
    manifestSha384,
    wasmSha384,
    archiveSha384,
  };
}

// ---------------------------------------------------------------------------
// LEB128 Helpers for WASM 1.0 MVP Parsing & Rewriting
// ---------------------------------------------------------------------------

function readU32Leb(data, pos, end) {
  let result = 0;
  let shift = 0;
  for (let i = 0; i < 5; i += 1) {
    if (pos >= end) {
      throw new CfcartError("Truncated LEB128 u32 in cartridge.wasm.", "WASM_INVALID");
    }
    const byte = data[pos];
    pos += 1;
    if (shift === 28 && (byte & 0xf0) !== 0) {
      throw new CfcartError("Overflowing LEB128 u32 in cartridge.wasm.", "WASM_INVALID");
    }
    result = (result | ((byte & 0x7f) << shift)) >>> 0;
    if ((byte & 0x80) === 0) {
      return [result, pos];
    }
    shift += 7;
  }
  throw new CfcartError("Overlong LEB128 u32 in cartridge.wasm.", "WASM_INVALID");
}

function skipLeb(data, pos, end, maxBytes) {
  for (let i = 0; i < maxBytes; i += 1) {
    if (pos >= end) {
      throw new CfcartError("Truncated LEB128 immediate in cartridge.wasm.", "WASM_INVALID");
    }
    const byte = data[pos];
    pos += 1;
    if ((byte & 0x80) === 0) {
      return pos;
    }
  }
  throw new CfcartError("Overlong LEB128 immediate in cartridge.wasm.", "WASM_INVALID");
}

function readWasmName(data, pos, end) {
  const [length, nextPos] = readU32Leb(data, pos, end);
  if (nextPos + length > end) {
    throw new CfcartError("Truncated UTF-8 name in cartridge.wasm.", "WASM_INVALID");
  }
  const raw = data.subarray(nextPos, nextPos + length);
  let name;
  try {
    name = strictUtf8Decoder.decode(raw);
  } catch {
    throw new CfcartError("Invalid UTF-8 name in cartridge.wasm.", "WASM_INVALID");
  }
  return [name, nextPos + length];
}

function encodeU32Leb(value) {
  let v = value >>> 0;
  const out = [];
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return Uint8Array.from(out);
}

function encodeS32Leb(value) {
  let v = value | 0;
  const out = [];
  while (true) {
    const b = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return Uint8Array.from(out);
}

function encodeWasmName(str) {
  const raw = utf8Encode(str);
  return concatBytes(encodeU32Leb(raw.byteLength), raw);
}

function encodeSection(secId, payload) {
  return concatBytes(Uint8Array.of(secId), encodeU32Leb(payload.byteLength), payload);
}

function funcTypesEqual(actual, expected) {
  if (!actual || !expected) return false;
  if (actual.params.length !== expected.params.length) return false;
  if (actual.results.length !== expected.results.length) return false;
  for (let i = 0; i < actual.params.length; i += 1) {
    if (actual.params[i] !== expected.params[i]) return false;
  }
  for (let i = 0; i < actual.results.length; i += 1) {
    if (actual.results[i] !== expected.results[i]) return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Static WASM 1.0 MVP Capability Sandbox Validator
// ---------------------------------------------------------------------------

function parseTypeSection(data, start, end) {
  let pos = start;
  let count;
  [count, pos] = readU32Leb(data, pos, end);
  const types = [];
  for (let i = 0; i < count; i += 1) {
    if (pos >= end || data[pos] !== 0x60) {
      throw new CfcartError("Invalid function type form in WASM type section.", "WASM_INVALID");
    }
    pos += 1;
    let paramCount;
    [paramCount, pos] = readU32Leb(data, pos, end);
    if (pos + paramCount > end) {
      throw new CfcartError("Truncated params in WASM type section.", "WASM_INVALID");
    }
    const params = Array.from(data.subarray(pos, pos + paramCount));
    pos += paramCount;
    let resultCount;
    [resultCount, pos] = readU32Leb(data, pos, end);
    if (pos + resultCount > end) {
      throw new CfcartError("Truncated results in WASM type section.", "WASM_INVALID");
    }
    const results = Array.from(data.subarray(pos, pos + resultCount));
    pos += resultCount;
    types.push({ params, results });
  }
  if (pos !== end) {
    throw new CfcartError("Trailing bytes in WASM type section.", "WASM_INVALID");
  }
  return types;
}

function parseImportSection(data, start, end, types) {
  let pos = start;
  let count;
  [count, pos] = readU32Leb(data, pos, end);
  const imports = [];
  for (let i = 0; i < count; i += 1) {
    let moduleName;
    let fieldName;
    [moduleName, pos] = readWasmName(data, pos, end);
    [fieldName, pos] = readWasmName(data, pos, end);
    if (pos >= end) {
      throw new CfcartError("Truncated import kind in cartridge.wasm.", "WASM_INVALID");
    }
    const kind = data[pos];
    pos += 1;
    if (moduleName !== CFCART_ALLOWED_IMPORT_MODULE) {
      throw new CfcartError(
        `Unauthorized WASM import module ${JSON.stringify(moduleName)}; only "campfire" is allowed.`,
        "WASM_FORBIDDEN_IMPORT",
      );
    }
    if (kind !== KIND_FUNC) {
      throw new CfcartError(
        `Unauthorized WASM import kind 0x${kind.toString(16)} for ${moduleName}.${fieldName}; only functions allowed.`,
        "WASM_FORBIDDEN_IMPORT",
      );
    }
    if (!Object.hasOwn(CAMPFIRE_ABI_IMPORTS, fieldName)) {
      throw new CfcartError(
        `Unauthorized WASM import ${moduleName}.${JSON.stringify(fieldName)}.`,
        "WASM_FORBIDDEN_IMPORT",
      );
    }
    let typeIdx;
    [typeIdx, pos] = readU32Leb(data, pos, end);
    const actualType = types[typeIdx];
    const expectedType = CAMPFIRE_ABI_IMPORTS[fieldName];
    if (!funcTypesEqual(actualType, expectedType)) {
      throw new CfcartError(
        `Mismatched ABI signature for import ${moduleName}.${fieldName}.`,
        "WASM_SIGNATURE_MISMATCH",
      );
    }
    imports.push([moduleName, fieldName]);
  }
  if (pos !== end) {
    throw new CfcartError("Trailing bytes in WASM import section.", "WASM_INVALID");
  }
  return imports;
}

function parseFunctionSection(data, start, end) {
  let pos = start;
  let count;
  [count, pos] = readU32Leb(data, pos, end);
  const funcTypeIndices = [];
  for (let i = 0; i < count; i += 1) {
    let typeIdx;
    [typeIdx, pos] = readU32Leb(data, pos, end);
    funcTypeIndices.push(typeIdx);
  }
  if (pos !== end) {
    throw new CfcartError("Trailing bytes in WASM function section.", "WASM_INVALID");
  }
  return funcTypeIndices;
}

function parseMemorySection(data, start, end) {
  let pos = start;
  let count;
  [count, pos] = readU32Leb(data, pos, end);
  if (count !== 1) {
    throw new CfcartError(`WASM must declare exactly 1 linear memory, found ${count}.`, "WASM_INVALID_MEMORY");
  }
  if (pos >= end) {
    throw new CfcartError("Truncated memory limits flags in cartridge.wasm.", "WASM_INVALID_MEMORY");
  }
  const flags = data[pos];
  pos += 1;
  if (flags !== 0x01) {
    throw new CfcartError(
      `WASM linear memory must declare an explicit maximum limit (flags == 0x01), got 0x${flags.toString(16)}.`,
      "WASM_MEMORY_NO_MAX",
    );
  }
  let minPages;
  let maxPages;
  [minPages, pos] = readU32Leb(data, pos, end);
  [maxPages, pos] = readU32Leb(data, pos, end);
  if (maxPages > CFCART_MAX_MEMORY_PAGES) {
    throw new CfcartError(
      `WASM linear memory max (${maxPages} pages) exceeds cap (${CFCART_MAX_MEMORY_PAGES} pages / 16 MiB).`,
      "WASM_MEMORY_TOO_LARGE",
    );
  }
  if (minPages > maxPages) {
    throw new CfcartError("WASM linear memory min exceeds max.", "WASM_INVALID_MEMORY");
  }
  if (pos !== end) {
    throw new CfcartError("Trailing bytes in WASM memory section.", "WASM_INVALID_MEMORY");
  }
  return { minPages, maxPages };
}

function parseGlobalTypes(data, start, end) {
  let pos = start;
  let count;
  [count, pos] = readU32Leb(data, pos, end);
  const globals = [];
  for (let i = 0; i < count; i += 1) {
    if (pos + 2 > end) {
      throw new CfcartError("Truncated global entry in WASM global section.", "WASM_INVALID");
    }
    const valType = data[pos];
    const mutability = data[pos + 1];
    pos += 2;
    if (mutability !== 0 && mutability !== 1) {
      throw new CfcartError("Invalid global mutability flag in cartridge.wasm.", "WASM_INVALID");
    }
    // Skip constant init expr until 0x0b (end)
    pos = walkInitExpr(data, pos, end);
    globals.push({ valType, mutability });
  }
  if (pos !== end) {
    throw new CfcartError("Trailing bytes in WASM global section.", "WASM_INVALID");
  }
  return globals;
}

function walkInitExpr(data, pos, end) {
  while (pos < end) {
    const op = data[pos];
    pos += 1;
    if (op === 0x0b) return pos;
    if (op === 0x23) {
      pos = skipLeb(data, pos, end, 5);
    } else if (op === 0x41) {
      pos = skipLeb(data, pos, end, 5);
    } else if (op === 0x42) {
      pos = skipLeb(data, pos, end, 10);
    } else if (op === 0x43) {
      pos += 4;
    } else if (op === 0x44) {
      pos += 8;
    } else {
      throw new CfcartError(`Unsupported init expression opcode 0x${op.toString(16)}.`, "WASM_INVALID");
    }
    if (pos > end) {
      throw new CfcartError("Truncated init expression in cartridge.wasm.", "WASM_INVALID");
    }
  }
  throw new CfcartError("Unterminated init expression in cartridge.wasm.", "WASM_INVALID");
}

function parseExportSection(data, start, end) {
  let pos = start;
  let count;
  [count, pos] = readU32Leb(data, pos, end);
  const exports = [];
  const seen = new Set();
  for (let i = 0; i < count; i += 1) {
    let name;
    [name, pos] = readWasmName(data, pos, end);
    if (pos >= end) {
      throw new CfcartError("Truncated export kind in cartridge.wasm.", "WASM_INVALID");
    }
    const kind = data[pos];
    pos += 1;
    let index;
    [index, pos] = readU32Leb(data, pos, end);
    if (seen.has(name)) {
      throw new CfcartError(`Duplicate WASM export name ${JSON.stringify(name)}.`, "WASM_INVALID");
    }
    seen.add(name);
    exports.push({ name, kind, index });
  }
  if (pos !== end) {
    throw new CfcartError("Trailing bytes in WASM export section.", "WASM_INVALID");
  }
  return exports;
}

export function validateWasmBinary(wasmBytes) {
  const data = toUint8Array(wasmBytes, "wasmBytes");
  const size = data.byteLength;
  if (size > CFCART_MAX_WASM_BYTES) {
    throw new CfcartError(
      `cartridge.wasm size (${size} B) exceeds maximum ${CFCART_MAX_WASM_BYTES} B.`,
      "WASM_OVERSIZED",
    );
  }
  if (size < 8) {
    throw new CfcartError("cartridge.wasm is shorter than 8-byte WASM header.", "WASM_INVALID_HEADER");
  }
  for (let i = 0; i < 8; i += 1) {
    if (data[i] !== WASM_MAGIC_HEADER[i]) {
      throw new CfcartError("cartridge.wasm must start with WASM 1.0 MVP magic header.", "WASM_INVALID_HEADER");
    }
  }

  let pos = 8;
  let lastOrder = 0;
  const seenSecs = new Set();
  let types = [];
  let imports = [];
  let funcTypeIndices = [];
  let memoryBounds = null;
  let globals = [];
  let exports = [];

  while (pos < size) {
    const secId = data[pos];
    pos += 1;
    if (secId > SEC_DATACOUNT) {
      throw new CfcartError(`Unknown WASM section id ${secId}.`, "WASM_UNKNOWN_SECTION");
    }
    let secSize;
    [secSize, pos] = readU32Leb(data, pos, size);
    const secEnd = pos + secSize;
    if (secEnd > size) {
      throw new CfcartError(`Truncated WASM section ${secId}.`, "WASM_INVALID");
    }

    if (secId === SEC_START) {
      throw new CfcartError("WASM start section (8) is forbidden.", "WASM_FORBIDDEN_START");
    }
    if (secId !== SEC_CUSTOM) {
      if (seenSecs.has(secId)) {
        throw new CfcartError(`Duplicate WASM section id ${secId}.`, "WASM_INVALID");
      }
      seenSecs.add(secId);
      const orderKey = secId === SEC_DATACOUNT ? 9.5 : secId;
      if (orderKey < lastOrder) {
        throw new CfcartError(`Out-of-order WASM section id ${secId}.`, "WASM_INVALID");
      }
      lastOrder = orderKey;
    }

    if (secId === SEC_TYPE) {
      types = parseTypeSection(data, pos, secEnd);
    } else if (secId === SEC_IMPORT) {
      imports = parseImportSection(data, pos, secEnd, types);
    } else if (secId === SEC_FUNCTION) {
      funcTypeIndices = parseFunctionSection(data, pos, secEnd);
    } else if (secId === SEC_MEMORY) {
      memoryBounds = parseMemorySection(data, pos, secEnd);
    } else if (secId === SEC_GLOBAL) {
      globals = parseGlobalTypes(data, pos, secEnd);
    } else if (secId === SEC_EXPORT) {
      exports = parseExportSection(data, pos, secEnd);
    }
    pos = secEnd;
  }

  if (memoryBounds === null) {
    throw new CfcartError("cartridge.wasm is missing required memory section.", "WASM_MISSING_MEMORY");
  }

  const exportMap = new Map();
  for (const exp of exports) {
    exportMap.set(exp.name, exp);
  }
  const missing = CFCART_REQUIRED_EXPORTS.filter((name) => !exportMap.has(name));
  if (missing.length > 0) {
    throw new CfcartError(
      `cartridge.wasm missing required exports: ${missing.join(", ")}.`,
      "WASM_MISSING_EXPORTS",
    );
  }

  if (exportMap.get("memory").kind !== KIND_MEMORY || exportMap.get("memory").index !== 0) {
    throw new CfcartError("WASM export 'memory' must refer to linear memory 0.", "WASM_INVALID_EXPORT");
  }

  const funcImportCount = imports.length;
  const lookupFuncType = (funcIdx) => {
    if (funcIdx < funcImportCount) {
      const impName = imports[funcIdx][1];
      return CAMPFIRE_ABI_IMPORTS[impName];
    }
    const typeIdx = funcTypeIndices[funcIdx - funcImportCount];
    return typeIdx !== undefined ? types[typeIdx] : null;
  };

  const requiredFuncSigs = {
    cf_init: { params: [VAL_I32, VAL_I32], results: [] },
    cf_on_input: { params: [VAL_I32, VAL_I32], results: [] },
    cf_on_state_sync: { params: [VAL_I32, VAL_I32], results: [] },
    cf_render: { params: [], results: [] },
  };
  for (const [fnName, expectedSig] of Object.entries(requiredFuncSigs)) {
    const exp = exportMap.get(fnName);
    if (exp.kind !== KIND_FUNC) {
      throw new CfcartError(`WASM export '${fnName}' must be a function.`, "WASM_INVALID_EXPORT");
    }
    const actualSig = lookupFuncType(exp.index);
    if (!funcTypesEqual(actualSig, expectedSig)) {
      throw new CfcartError(`WASM export '${fnName}' has mismatched signature.`, "WASM_SIGNATURE_MISMATCH");
    }
  }

  for (const ioName of ["cf_io_buf", "cf_io_cap"]) {
    const exp = exportMap.get(ioName);
    if (exp.kind === KIND_FUNC) {
      const actualSig = lookupFuncType(exp.index);
      if (!funcTypesEqual(actualSig, { params: [], results: [VAL_I32] })) {
        throw new CfcartError(`WASM export '${ioName}' must return i32.`, "WASM_SIGNATURE_MISMATCH");
      }
    } else if (exp.kind === KIND_GLOBAL) {
      const g = globals[exp.index];
      if (!g || g.valType !== VAL_I32) {
        throw new CfcartError(`WASM global export '${ioName}' must be i32.`, "WASM_SIGNATURE_MISMATCH");
      }
    } else {
      throw new CfcartError(
        `WASM export '${ioName}' must be a function or global export.`,
        "WASM_INVALID_EXPORT",
      );
    }
  }

  return Object.freeze({
    sizeBytes: size,
    imports: Object.freeze(imports.map(([m, n]) => Object.freeze([m, n]))),
    exports: Object.freeze(exports.map((e) => Object.freeze([e.name, e.kind]))),
    memoryMinPages: memoryBounds.minPages,
    memoryMaxPages: memoryBounds.maxPages,
    globalCount: globals.length,
    funcImportCount,
  });
}

// ---------------------------------------------------------------------------
// Pure-JS Bytecode Fuel-Meter Instrumentor (WASM 1.0 MVP + 0xfc bulk/sat)
// ---------------------------------------------------------------------------

function buildFuelGuardBytes(fuelGlobalIdx, decrement = 1) {
  const gIdxBytes = encodeU32Leb(fuelGlobalIdx);
  const decBytes = encodeS32Leb(decrement);
  return concatBytes(
    Uint8Array.of(0x23), gIdxBytes, // global.get __cf_fuel
    Uint8Array.of(0x41), decBytes, // i32.const <decrement>
    Uint8Array.of(0x6b), // i32.sub
    Uint8Array.of(0x24), gIdxBytes, // global.set __cf_fuel
    Uint8Array.of(0x23), gIdxBytes, // global.get __cf_fuel
    Uint8Array.of(0x41, 0x00), // i32.const 0
    Uint8Array.of(0x48), // i32.lt_s
    Uint8Array.of(0x04, 0x40), // if (void)
    Uint8Array.of(0x00), // unreachable
    Uint8Array.of(0x0b), // end
  );
}

function skipBlockType(data, pos, end) {
  if (pos >= end) {
    throw new CfcartError("Truncated blocktype in WASM code section.", "WASM_INVALID");
  }
  const b = data[pos];
  if (
    b === 0x40
    || b === 0x7f
    || b === 0x7e
    || b === 0x7d
    || b === 0x7c
    || b === 0x7b
    || b === 0x70
    || b === 0x6f
  ) {
    return pos + 1;
  }
  return skipLeb(data, pos, end, 5);
}

function instrumentFunctionBody(data, bodyStart, bodyEnd, fuelGuardBytes, originalGlobalCount) {
  let pos = bodyStart;
  let localGroupCount;
  [localGroupCount, pos] = readU32Leb(data, pos, bodyEnd);
  for (let i = 0; i < localGroupCount; i += 1) {
    [, pos] = readU32Leb(data, pos, bodyEnd);
    if (pos >= bodyEnd) {
      throw new CfcartError("Truncated local decl in WASM code section.", "WASM_INVALID");
    }
    pos += 1; // valtype
  }
  const headerSlice = data.subarray(bodyStart, pos);
  const chunks = [headerSlice, fuelGuardBytes];
  let spanStart = pos;

  while (pos < bodyEnd) {
    const op = data[pos];
    pos += 1;
    if (op === 0x02 || op === 0x04) {
      // block / if
      pos = skipBlockType(data, pos, bodyEnd);
    } else if (op === 0x03) {
      // loop — insert fuel guard right after blocktype
      pos = skipBlockType(data, pos, bodyEnd);
      chunks.push(data.subarray(spanStart, pos), fuelGuardBytes);
      spanStart = pos;
    } else if (op === 0x00 || op === 0x01 || op === 0x05 || op === 0x0b || op === 0x0f || op === 0x1a || op === 0x1b) {
      // 0 immediates
    } else if (op === 0x0c || op === 0x0d || op === 0x10) {
      // br, br_if, call
      pos = skipLeb(data, pos, bodyEnd, 5);
    } else if (op === 0x0e) {
      // br_table
      let tableLen;
      [tableLen, pos] = readU32Leb(data, pos, bodyEnd);
      for (let t = 0; t <= tableLen; t += 1) {
        pos = skipLeb(data, pos, bodyEnd, 5);
      }
    } else if (op === 0x11) {
      // call_indirect: typeidx, tableidx
      pos = skipLeb(data, pos, bodyEnd, 5);
      pos = skipLeb(data, pos, bodyEnd, 5);
    } else if (op >= 0x20 && op <= 0x22) {
      // local.get / local.set / local.tee
      pos = skipLeb(data, pos, bodyEnd, 5);
    } else if (op === 0x23 || op === 0x24) {
      // global.get / global.set — block access to reserved __cf_fuel global
      let gIdx;
      [gIdx, pos] = readU32Leb(data, pos, bodyEnd);
      if (gIdx >= originalGlobalCount) {
        throw new CfcartError("Forbidden access to reserved fuel global", "WASM_INVALID");
      }
    } else if (op >= 0x28 && op <= 0x3e) {
      // memory loads/stores: align, offset
      pos = skipLeb(data, pos, bodyEnd, 5);
      pos = skipLeb(data, pos, bodyEnd, 5);
    } else if (op === 0x3f || op === 0x40) {
      // memory.size / memory.grow
      pos = skipLeb(data, pos, bodyEnd, 5);
    } else if (op === 0x41) {
      // i32.const
      pos = skipLeb(data, pos, bodyEnd, 5);
    } else if (op === 0x42) {
      // i64.const
      pos = skipLeb(data, pos, bodyEnd, 10);
    } else if (op === 0x43) {
      // f32.const
      pos += 4;
    } else if (op === 0x44) {
      // f64.const
      pos += 8;
    } else if (op >= 0x45 && op <= 0xc4) {
      // numeric ops & sign-extension ops: 0 immediates
    } else if (op === 0xfc) {
      let sub;
      [sub, pos] = readU32Leb(data, pos, bodyEnd);
      if (sub <= 7) {
        // trunc_sat: 0 immediates (allowed)
      } else {
        throw new CfcartError(
          `Forbidden bulk memory / table 0xfc sub-opcode ${sub}.`,
          "WASM_UNSUPPORTED_OPCODE",
        );
      }
    } else {
      throw new CfcartError(`Unsupported WASM opcode 0x${op.toString(16)}.`, "WASM_UNSUPPORTED_OPCODE");
    }
    if (pos > bodyEnd) {
      throw new CfcartError("Truncated instruction immediate in WASM code section.", "WASM_INVALID");
    }
  }
  chunks.push(data.subarray(spanStart, bodyEnd));
  const instrumentedBody = concatBytes(...chunks);
  return concatBytes(encodeU32Leb(instrumentedBody.byteLength), instrumentedBody);
}

function appendGlobalToSection(existingPayload, maxFuel) {
  const newEntry = concatBytes(
    Uint8Array.of(VAL_I32, 0x01), // mutable i32
    Uint8Array.of(0x41), encodeS32Leb(maxFuel), // i32.const maxFuel
    Uint8Array.of(0x0b), // end
  );
  if (!existingPayload) {
    return {
      globalIdx: 0,
      payload: concatBytes(encodeU32Leb(1), newEntry),
    };
  }
  const [count, restStart] = readU32Leb(existingPayload, 0, existingPayload.byteLength);
  return {
    globalIdx: count,
    payload: concatBytes(encodeU32Leb(count + 1), existingPayload.subarray(restStart), newEntry),
  };
}

function appendExportToSection(existingPayload, exportName, kind, index) {
  const nameBytes = encodeWasmName(exportName);
  const newEntry = concatBytes(nameBytes, Uint8Array.of(kind), encodeU32Leb(index));
  if (!existingPayload) {
    return concatBytes(encodeU32Leb(1), newEntry);
  }
  const [count, restStart] = readU32Leb(existingPayload, 0, existingPayload.byteLength);
  return concatBytes(encodeU32Leb(count + 1), existingPayload.subarray(restStart), newEntry);
}

export function instrumentWasmFuel(wasmBytes, maxFuel = DEFAULT_MAX_FUEL) {
  if (!isStrictInt(maxFuel) || maxFuel < 1 || maxFuel > 100_000_000) {
    throw new CfcartError("maxFuel must be an integer in [1, 100_000_000].", "INVALID_FUEL");
  }
  const data = toUint8Array(wasmBytes, "wasmBytes");
  const report = validateWasmBinary(data);

  for (const [expName] of report.exports) {
    if (expName === FUEL_GLOBAL_EXPORT) {
      throw new CfcartError(`Cartridge must not export reserved name ${JSON.stringify(FUEL_GLOBAL_EXPORT)}.`, "WASM_INVALID_EXPORT");
    }
  }

  // Split into sections
  const sections = [];
  let pos = 8;
  while (pos < data.byteLength) {
    const secId = data[pos];
    pos += 1;
    let secSize;
    [secSize, pos] = readU32Leb(data, pos, data.byteLength);
    const payload = data.subarray(pos, pos + secSize);
    pos += secSize;
    sections.push({ secId, payload });
  }

  const globalSecEntry = sections.find((s) => s.secId === SEC_GLOBAL) ?? null;
  const { globalIdx: fuelGlobalIdx, payload: newGlobalPayload } = appendGlobalToSection(
    globalSecEntry?.payload ?? null,
    maxFuel,
  );
  const fuelGuardBytes = buildFuelGuardBytes(fuelGlobalIdx, 1);

  const exportSecEntry = sections.find((s) => s.secId === SEC_EXPORT) ?? null;
  const newExportPayload = appendExportToSection(
    exportSecEntry?.payload ?? null,
    FUEL_GLOBAL_EXPORT,
    KIND_GLOBAL,
    fuelGlobalIdx,
  );

  // Rewrite output sections in exact original order, inserting Global section before Export if absent
  const outParts = [WASM_MAGIC_HEADER];
  let globalInserted = false;
  let exportInserted = false;

  for (const sec of sections) {
    if (sec.secId !== SEC_CUSTOM && sec.secId > SEC_GLOBAL && !globalInserted) {
      outParts.push(encodeSection(SEC_GLOBAL, newGlobalPayload));
      globalInserted = true;
    }
    if (sec.secId !== SEC_CUSTOM && sec.secId > SEC_EXPORT && !exportInserted) {
      outParts.push(encodeSection(SEC_EXPORT, newExportPayload));
      exportInserted = true;
    }

    if (sec.secId === SEC_GLOBAL) {
      outParts.push(encodeSection(SEC_GLOBAL, newGlobalPayload));
      globalInserted = true;
    } else if (sec.secId === SEC_EXPORT) {
      outParts.push(encodeSection(SEC_EXPORT, newExportPayload));
      exportInserted = true;
    } else if (sec.secId === SEC_CODE) {
      const codePayload = sec.payload;
      let cPos = 0;
      let bodyCount;
      [bodyCount, cPos] = readU32Leb(codePayload, cPos, codePayload.byteLength);
      const bodyParts = [encodeU32Leb(bodyCount)];
      for (let i = 0; i < bodyCount; i += 1) {
        let bodySize;
        [bodySize, cPos] = readU32Leb(codePayload, cPos, codePayload.byteLength);
        const bodyEnd = cPos + bodySize;
        if (bodyEnd > codePayload.byteLength) {
          throw new CfcartError("Truncated function body in WASM code section.", "WASM_INVALID");
        }
        bodyParts.push(
          instrumentFunctionBody(codePayload, cPos, bodyEnd, fuelGuardBytes, report.globalCount),
        );
        cPos = bodyEnd;
      }
      if (cPos !== codePayload.byteLength) {
        throw new CfcartError("Trailing bytes in WASM code section.", "WASM_INVALID");
      }
      outParts.push(encodeSection(SEC_CODE, concatBytes(...bodyParts)));
    } else {
      outParts.push(encodeSection(sec.secId, sec.payload));
    }
  }

  if (!globalInserted) {
    outParts.push(encodeSection(SEC_GLOBAL, newGlobalPayload));
  }
  if (!exportInserted) {
    outParts.push(encodeSection(SEC_EXPORT, newExportPayload));
  }

  return concatBytes(...outParts);
}

// ---------------------------------------------------------------------------
// Palette Helper (strictly CSS custom properties, ZERO hardcoded hex!)
// ---------------------------------------------------------------------------

function parseCssColorRgb(rawValue) {
  const s = String(rawValue ?? "").trim();
  if (/^#[0-9a-fA-F]{6}$/.test(s)) {
    return [
      parseInt(s.slice(1, 3), 16),
      parseInt(s.slice(3, 5), 16),
      parseInt(s.slice(5, 7), 16),
    ];
  }
  const m = s.match(/^rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})/i);
  if (m) {
    return [
      Math.max(0, Math.min(255, Number(m[1]))),
      Math.max(0, Math.min(255, Number(m[2]))),
      Math.max(0, Math.min(255, Number(m[3]))),
    ];
  }
  return null;
}

function rgbToHexString(rgb) {
  const byte = (v) => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, "0");
  return `#${byte(rgb[0])}${byte(rgb[1])}${byte(rgb[2])}`;
}

function srgbToLinear(c) {
  const n = c / 255;
  return n <= 0.04045 ? n / 12.92 : ((n + 0.055) / 1.055) ** 2.4;
}

function rgbRelativeLuminance(rgb) {
  return 0.2126 * srgbToLinear(rgb[0]) + 0.7152 * srgbToLinear(rgb[1]) + 0.0722 * srgbToLinear(rgb[2]);
}

function rgbContrastRatio(fgRgb, bgRgb) {
  const l1 = rgbRelativeLuminance(fgRgb);
  const l2 = rgbRelativeLuminance(bgRgb);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

function rgbToHsv(rgb) {
  const rn = rgb[0] / 255;
  const gn = rgb[1] / 255;
  const bn = rgb[2] / 255;
  const max = Math.max(rn, gn, bn);
  const min = Math.min(rn, gn, bn);
  const d = max - min;
  let h = 0;
  if (d !== 0) {
    if (max === rn) h = ((gn - bn) / d + (gn < bn ? 6 : 0)) / 6;
    else if (max === gn) h = ((bn - rn) / d + 2) / 6;
    else h = ((rn - gn) / d + 4) / 6;
  }
  return [h, max === 0 ? 0 : d / max, max];
}

function hsvToRgb(h, s, v) {
  const h6 = (((h % 1) + 1) % 1) * 6;
  const i = Math.floor(h6);
  const f = h6 - i;
  const p = v * (1 - s);
  const q = v * (1 - f * s);
  const t = v * (1 - (1 - f) * s);
  const table = [
    [v, t, p],
    [q, v, p],
    [p, v, t],
    [p, q, v],
    [t, p, v],
    [v, p, q],
  ];
  return table[i].map((c) => Math.round(c * 255));
}

function darkenRgbForContrast(fgRgb, bgRgb, minRatio = 4.8) {
  if (rgbContrastRatio(fgRgb, bgRgb) >= minRatio) {
    return fgRgb;
  }
  const [h, s, v] = rgbToHsv(fgRgb);
  for (let nv = v * 0.92; nv >= 0.06; nv -= 0.02) {
    const cand = hsvToRgb(h, Math.min(0.92, Math.max(s, 0.72)), nv);
    if (rgbContrastRatio(cand, bgRgb) >= minRatio) {
      return cand;
    }
  }
  return fgRgb.map((c) => Math.round(c * 0.35));
}

export function resolveThemePalette(rootElement = globalThis.document?.documentElement) {
  const computed = rootElement && typeof globalThis.getComputedStyle === "function"
    ? globalThis.getComputedStyle(rootElement)
    : null;
  if (!computed) {
    return PALETTE_TOKEN_NAMES.map((cssVar) => `var(${cssVar})`);
  }

  const readVar = (name) => {
    const val = computed.getPropertyValue(name).trim();
    return val || `var(${name})`;
  };
  const palette = PALETTE_TOKEN_NAMES.map(readVar);

  const bgSurfRgb = parseCssColorRgb(readVar("--cf-bg-surface"));
  const textPriRgb = parseCssColorRgb(readVar("--cf-text-primary"));
  const codeBgRgb = parseCssColorRgb(readVar("--cf-code-bg"));
  const dangerRgb = parseCssColorRgb(readVar("--cf-danger"));
  const accentRgb = parseCssColorRgb(readVar("--cf-accent"));
  const warningRgb = parseCssColorRgb(readVar("--cf-warning"));

  // Slot 8 (HIGHLIGHT): strictly --cf-warning for legible contrast on dark & light BG(0).
  palette[8] = readVar("--cf-warning");

  // Slot 15 (CARD_FACE): high-luminance surface derived strictly from --cf-* tokens.
  let cardFaceRgb = null;
  if (bgSurfRgb && textPriRgb) {
    if (rgbRelativeLuminance(bgSurfRgb) >= 0.5) {
      cardFaceRgb = bgSurfRgb;
    } else {
      const [, tpS, tpV] = rgbToHsv(textPriRgb);
      cardFaceRgb = hsvToRgb(0.1, Math.min(tpS, 0.08), Math.max(tpV, 0.94));
    }
    palette[15] = rgbToHexString(cardFaceRgb);
  }

  // Slot 10 (SUIT_DARK): pick the darker of --cf-code-bg / --cf-text-primary for high contrast on CARD_FACE(15).
  if (codeBgRgb && textPriRgb) {
    const suitDarkRgb = rgbRelativeLuminance(codeBgRgb) < rgbRelativeLuminance(textPriRgb)
      ? codeBgRgb
      : textPriRgb;
    palette[10] = rgbToHexString(suitDarkRgb);
  }

  // Slot 9 (SUIT_RED): keep red hue from --cf-danger darkened to >= 5.0:1 on CARD_FACE(15).
  if (dangerRgb && cardFaceRgb) {
    palette[9] = rgbToHexString(darkenRgbForContrast(dangerRgb, cardFaceRgb, 5.0));
  }

  // Slot 7 (DANGER): red from --cf-danger (high contrast on BG(0) / SURFACE_ALT(1)).
  if (dangerRgb) {
    palette[7] = rgbToHexString(dangerRgb);
  }

  // Slot 11 (TOKEN_BLUE) & Slot 14 (TOKEN_VIOLET): distinct hues rotated from --cf-accent
  // and darkened so CARD_FACE(15) glyph labels stay >= 4.6:1 legible.
  if (accentRgb) {
    const [ah, as] = rgbToHsv(accentRgb);
    let blueRgb = hsvToRgb((ah + 0.52) % 1, Math.min(0.85, Math.max(as, 0.65)), 0.75);
    let violetRgb = hsvToRgb((ah + 0.72) % 1, Math.min(0.8, Math.max(as, 0.6)), 0.72);
    if (cardFaceRgb) {
      blueRgb = darkenRgbForContrast(blueRgb, cardFaceRgb, 4.6);
      violetRgb = darkenRgbForContrast(violetRgb, cardFaceRgb, 4.6);
    }
    palette[11] = rgbToHexString(blueRgb);
    palette[14] = rgbToHexString(violetRgb);
  }

  if (warningRgb) {
    palette[8] = rgbToHexString(warningRgb);
    palette[13] = rgbToHexString(warningRgb);
  }

  return palette;
}

// ---------------------------------------------------------------------------
// Sandboxed Host Runtime (`WasmCartridgeHost`)
// ---------------------------------------------------------------------------

function clampSlot(slot) {
  const s = slot | 0;
  return s >= 0 && s < PALETTE_TOKEN_NAMES.length ? s : 0;
}

export class WasmCartridgeHost {
  constructor(opts = {}) {
    this.maxFuel = isStrictInt(opts.maxFuel) && opts.maxFuel > 0 ? opts.maxFuel : DEFAULT_MAX_FUEL;
    this.maxDrawCommands = isStrictInt(opts.maxDrawCommands) && opts.maxDrawCommands > 0
      ? opts.maxDrawCommands
      : MAX_DRAW_COMMANDS_PER_TICK;
    this.maxSfx = isStrictInt(opts.maxSfx) && opts.maxSfx > 0 ? opts.maxSfx : MAX_SFX_PER_TICK;
    this.maxEmitStateBytes = isStrictInt(opts.maxEmitStateBytes) && opts.maxEmitStateBytes > 0
      ? opts.maxEmitStateBytes
      : MAX_EMIT_STATE_BYTES;
    this.maxDrawTextBytes = isStrictInt(opts.maxDrawTextBytes) && opts.maxDrawTextBytes > 0
      ? opts.maxDrawTextBytes
      : MAX_DRAW_TEXT_BYTES;
    this.canvasWidth = isStrictInt(opts.canvasWidth) && opts.canvasWidth > 0 ? opts.canvasWidth : 256;
    this.canvasHeight = isStrictInt(opts.canvasHeight) && opts.canvasHeight > 0 ? opts.canvasHeight : 256;

    this.loaded = false;
    this.report = null;
    this.instance = null;
    this.memory = null;
    this.exports = null;
    this.fuelGlobal = null;
    this.ioBufPtr = 0;
    this.ioBufCap = 0;

    this.seatCount = 1;
    this.localSeat = -1;
    this.rngSeed = null;
    this.privateSlice = new Uint8Array(0);

    this.drawCommands = [];
    this.sfxQueue = [];
    this.emittedState = null;
    this.lastError = null;
  }

  _memView() {
    return new Uint8Array(this.memory.buffer);
  }

  _readBoundedBytes(ptr, len, maxCap) {
    if (!this.memory) return null;
    const p = ptr >>> 0;
    const l = len | 0;
    if (l <= 0 || l > maxCap) return null;
    const view = this._memView();
    if (p > view.byteLength || l > view.byteLength - p) return null;
    return view.slice(p, p + l);
  }

  _pushDraw(cmd) {
    if (this.drawCommands.length >= this.maxDrawCommands) {
      return;
    }
    this.drawCommands.push(cmd);
  }

  _buildImports() {
    const host = this;
    return {
      campfire: {
        clear(colorSlot) {
          host._pushDraw({ op: "clear", colorSlot: clampSlot(colorSlot) });
        },
        draw_rect(x, y, w, h, colorSlot, filled) {
          host._pushDraw({
            op: "draw_rect",
            x: x | 0,
            y: y | 0,
            w: w | 0,
            h: h | 0,
            colorSlot: clampSlot(colorSlot),
            filled: (filled | 0) !== 0,
          });
        },
        draw_circle(cx, cy, r, colorSlot, filled) {
          host._pushDraw({
            op: "draw_circle",
            cx: cx | 0,
            cy: cy | 0,
            r: Math.max(0, r | 0),
            colorSlot: clampSlot(colorSlot),
            filled: (filled | 0) !== 0,
          });
        },
        draw_line(x0, y0, x1, y1, colorSlot, thickness) {
          host._pushDraw({
            op: "draw_line",
            x0: x0 | 0,
            y0: y0 | 0,
            x1: x1 | 0,
            y1: y1 | 0,
            colorSlot: clampSlot(colorSlot),
            thickness: Math.max(1, Math.min(16, thickness | 0)),
          });
        },
        draw_text(x, y, ptr, len, colorSlot, size) {
          if (host.drawCommands.length >= host.maxDrawCommands) return;
          const rawLen = len | 0;
          if (rawLen <= 0) return;
          const cappedLen = Math.min(rawLen, host.maxDrawTextBytes);
          const view = host._memView();
          const p = ptr >>> 0;
          if (p > view.byteLength || cappedLen > view.byteLength - p) return;
          const rawText = lossyUtf8Decoder.decode(view.subarray(p, p + cappedLen));
          const cleanText = rawText.replace(CONTROL_CHAR_GLOBAL_RE, "");
          if (!cleanText) return;
          host._pushDraw({
            op: "draw_text",
            x: x | 0,
            y: y | 0,
            text: cleanText,
            colorSlot: clampSlot(colorSlot),
            size: Math.max(6, Math.min(64, size | 0)),
          });
        },
        draw_pixel(x, y, colorSlot) {
          host._pushDraw({
            op: "draw_pixel",
            x: x | 0,
            y: y | 0,
            colorSlot: clampSlot(colorSlot),
          });
        },
        play_sfx(sfxId) {
          const id = sfxId | 0;
          if (id < MIN_SFX_ID || id > MAX_SFX_ID) return;
          if (host.sfxQueue.length >= host.maxSfx) return;
          host.sfxQueue.push(id);
        },
        emit_state(ptr, len) {
          const bytes = host._readBoundedBytes(ptr, len, host.maxEmitStateBytes);
          if (!bytes) return;
          host.emittedState = bytes;
        },
        get_private_slice(seatIndex, dstPtr, maxLen) {
          // Strict cross-seat isolation: only the local seat's private slice is readable.
          if ((seatIndex | 0) !== host.localSeat) {
            return 0;
          }
          if (!host.privateSlice || host.privateSlice.byteLength === 0) {
            return 0;
          }
          const max = maxLen | 0;
          if (max <= 0) {
            return 0;
          }
          const view = host._memView();
          const p = dstPtr >>> 0;
          if (p >= view.byteLength) {
            return 0;
          }
          const copyLen = Math.min(host.privateSlice.byteLength, max, view.byteLength - p);
          view.set(host.privateSlice.subarray(0, copyLen), p);
          return copyLen | 0;
        },
        get_rng_u32(index) {
          if (!host.rngSeed) {
            return 0;
          }
          return deriveRngU32Sync(host.rngSeed, index >>> 0) | 0;
        },
      },
    };
  }

  async load(wasmBytes) {
    // Zero and clear any prior cartridge state to prevent cross-cartridge leakage.
    if (this.privateSlice instanceof Uint8Array && this.privateSlice.byteLength > 0) {
      this.privateSlice.fill(0);
    }
    this.privateSlice = new Uint8Array(0);
    if (this.rngSeed instanceof Uint8Array && this.rngSeed.byteLength > 0) {
      this.rngSeed.fill(0);
    }
    this.rngSeed = null;
    this.localSeat = -1;
    this.seatCount = 1;
    this.drawCommands = [];
    this.sfxQueue = [];
    this.emittedState = null;
    this.ioBufPtr = 0;
    this.ioBufCap = 0;
    this.lastError = null;
    this.loaded = false;

    const raw = toUint8Array(wasmBytes, "wasmBytes");
    const report = validateWasmBinary(raw);
    const instrumented = instrumentWasmFuel(raw, this.maxFuel);

    const { instance } = await WebAssembly.instantiate(instrumented, this._buildImports());
    const exports = instance.exports;
    const fuelGlobal = exports[FUEL_GLOBAL_EXPORT];
    if (!(fuelGlobal instanceof WebAssembly.Global)) {
      throw new CfcartError("Instrumented module missing __cf_fuel global.", "WASM_INVALID");
    }

    this.instance = instance;
    this.exports = exports;
    this.memory = exports.memory;
    this.fuelGlobal = fuelGlobal;
    this.report = report;
    this.loaded = true;

    const readIoVal = (sym) => {
      const val = exports[sym];
      if (typeof val === "function") return val() >>> 0;
      if (val instanceof WebAssembly.Global) return val.value >>> 0;
      return 0;
    };
    let bufPtr = 0;
    let bufCap = 0;
    const ioTick = this._runTick(() => {
      bufPtr = readIoVal("cf_io_buf");
      bufCap = readIoVal("cf_io_cap");
    });
    if (!ioTick.ok) {
      this.loaded = false;
      this.instance = null;
      this.exports = null;
      this.memory = null;
      this.fuelGlobal = null;
      this.report = null;
      throw new CfcartError(
        `Failed to query cf_io_buf/cf_io_cap: ${ioTick.error}`,
        "WASM_IO_INIT_FAILED",
      );
    }
    this.ioBufPtr = bufPtr;
    this.ioBufCap = bufCap;
    this.lastError = null;
    return report;
  }

  setRngSeed(bytes) {
    if (this.rngSeed instanceof Uint8Array && this.rngSeed.byteLength > 0) {
      this.rngSeed.fill(0);
    }
    if (bytes === null || bytes === undefined) {
      this.rngSeed = null;
      return;
    }
    const seed = toUint8Array(bytes, "rng_seed");
    if (seed.byteLength !== TABLE_RNG_ROUND_SEED_LEN) {
      throw new CfcartError(
        `RNG round seed must be ${TABLE_RNG_ROUND_SEED_LEN} bytes, got ${seed.byteLength}.`,
        "INVALID_RNG_SEED",
      );
    }
    this.rngSeed = seed.slice();
  }

  setPrivateSlice(bytes) {
    if (this.privateSlice instanceof Uint8Array && this.privateSlice.byteLength > 0) {
      this.privateSlice.fill(0);
    }
    if (bytes === null || bytes === undefined) {
      this.privateSlice = new Uint8Array(0);
      return;
    }
    const slice = toUint8Array(bytes, "private_slice");
    if (slice.byteLength > this.maxEmitStateBytes) {
      throw new CfcartError(
        `Private slice size (${slice.byteLength} B) exceeds maximum ${this.maxEmitStateBytes} B.`,
        "SLICE_OVERSIZED",
      );
    }
    this.privateSlice = slice.slice();
  }

  _requireLoaded() {
    if (!this.loaded || !this.exports || !this.fuelGlobal) {
      throw new CfcartError("WasmCartridgeHost has not loaded a cartridge.", "HOST_NOT_LOADED");
    }
  }

  _writeToIoBuf(bytes) {
    const view = this._memView();
    if (bytes.byteLength > this.ioBufCap) {
      throw new CfcartError(
        `Payload (${bytes.byteLength} B) exceeds cartridge cf_io_cap (${this.ioBufCap} B).`,
        "IO_BUF_OVERFLOW",
      );
    }
    if (this.ioBufPtr > view.byteLength || bytes.byteLength > view.byteLength - this.ioBufPtr) {
      throw new CfcartError("Cartridge cf_io_buf is out of linear memory bounds.", "IO_BUF_OOB");
    }
    view.set(bytes, this.ioBufPtr);
    return bytes.byteLength;
  }

  _runTick(fn, { clearDraw = false } = {}) {
    this._requireLoaded();
    this.fuelGlobal.value = this.maxFuel;
    this.sfxQueue = [];
    this.emittedState = null;
    this.lastError = null;
    if (clearDraw) {
      this.drawCommands = [];
    }
    try {
      fn();
      const remaining = this.fuelGlobal.value | 0;
      const fuelUsed = Math.max(0, this.maxFuel - remaining);
      return {
        ok: true,
        error: null,
        fuelUsed,
        drawCommands: this.drawCommands,
        sfxQueue: this.sfxQueue,
        emittedState: this.emittedState,
      };
    } catch (err) {
      const remaining = this.fuelGlobal.value | 0;
      const fuelUsed = Math.max(0, this.maxFuel - Math.max(-1, remaining));
      const errorCode = remaining < 0 ? "fuel_exhausted" : "wasm_trap";
      this.lastError = errorCode;
      return {
        ok: false,
        error: errorCode,
        message: err instanceof Error ? err.message : String(err),
        fuelUsed,
        drawCommands: this.drawCommands,
        sfxQueue: this.sfxQueue,
        emittedState: this.emittedState,
      };
    }
  }

  init(seatCount, localSeat) {
    if (!isStrictInt(seatCount) || seatCount < 1 || seatCount > 8) {
      throw new CfcartError("seatCount must be an integer in [1, 8].", "INVALID_SEAT");
    }
    if (!isStrictInt(localSeat) || localSeat < 0 || localSeat >= seatCount) {
      throw new CfcartError("localSeat must be an integer in [0, seatCount - 1].", "INVALID_SEAT");
    }
    this.seatCount = seatCount;
    this.localSeat = localSeat;
    return this._runTick(() => {
      this.exports.cf_init(seatCount | 0, localSeat | 0);
    });
  }

  onInput(inputBytesOrJson) {
    this._requireLoaded();
    let payload;
    if (inputBytesOrJson instanceof Uint8Array || ArrayBuffer.isView(inputBytesOrJson) || inputBytesOrJson instanceof ArrayBuffer) {
      payload = toUint8Array(inputBytesOrJson, "input");
    } else if (typeof inputBytesOrJson === "string") {
      payload = utf8Encode(inputBytesOrJson);
    } else {
      payload = utf8Encode(JSON.stringify(inputBytesOrJson ?? {}));
    }
    const len = this._writeToIoBuf(payload);
    return this._runTick(() => {
      this.exports.cf_on_input(this.ioBufPtr | 0, len | 0);
    });
  }

  onStateSync(stateBytes) {
    this._requireLoaded();
    const payload = stateBytes instanceof Uint8Array || ArrayBuffer.isView(stateBytes) || stateBytes instanceof ArrayBuffer
      ? toUint8Array(stateBytes, "stateBytes")
      : typeof stateBytes === "string"
        ? utf8Encode(stateBytes)
        : utf8Encode(JSON.stringify(stateBytes ?? {}));
    const len = this._writeToIoBuf(payload);
    return this._runTick(() => {
      this.exports.cf_on_state_sync(this.ioBufPtr | 0, len | 0);
    });
  }

  render() {
    return this._runTick(() => {
      this.exports.cf_render();
    }, { clearDraw: true });
  }

  renderToCanvas2d(ctx, paletteColors, width = this.canvasWidth, height = this.canvasHeight) {
    if (!ctx) return;
    const palette = Array.isArray(paletteColors) && paletteColors.length >= PALETTE_TOKEN_NAMES.length
      ? paletteColors
      : resolveThemePalette();
    const pick = (slot) => palette[clampSlot(slot)] ?? palette[0];
    const scaleX = width / this.canvasWidth;
    const scaleY = height / this.canvasHeight;
    const uniformScale = Math.min(scaleX, scaleY);

    ctx.save();
    for (const cmd of this.drawCommands) {
      const color = pick(cmd.colorSlot);
      if (cmd.op === "clear") {
        ctx.fillStyle = color;
        ctx.fillRect(0, 0, width, height);
      } else if (cmd.op === "draw_rect") {
        const x = cmd.x * scaleX;
        const y = cmd.y * scaleY;
        const w = cmd.w * scaleX;
        const h = cmd.h * scaleY;
        if (cmd.filled) {
          ctx.fillStyle = color;
          ctx.fillRect(x, y, w, h);
        } else {
          ctx.strokeStyle = color;
          ctx.lineWidth = Math.max(1, uniformScale);
          ctx.strokeRect(x, y, w, h);
        }
      } else if (cmd.op === "draw_circle") {
        ctx.beginPath();
        ctx.arc(cmd.cx * scaleX, cmd.cy * scaleY, Math.max(0.5, cmd.r * uniformScale), 0, Math.PI * 2);
        if (cmd.filled) {
          ctx.fillStyle = color;
          ctx.fill();
        } else {
          ctx.strokeStyle = color;
          ctx.lineWidth = Math.max(1, uniformScale);
          ctx.stroke();
        }
      } else if (cmd.op === "draw_line") {
        ctx.beginPath();
        ctx.strokeStyle = color;
        ctx.lineWidth = Math.max(1, cmd.thickness * uniformScale);
        ctx.moveTo(cmd.x0 * scaleX, cmd.y0 * scaleY);
        ctx.lineTo(cmd.x1 * scaleX, cmd.y1 * scaleY);
        ctx.stroke();
      } else if (cmd.op === "draw_text") {
        ctx.fillStyle = color;
        const pxSize = Math.max(6, Math.round(cmd.size * uniformScale));
        ctx.font = `${pxSize}px system-ui, -apple-system, sans-serif`;
        ctx.textBaseline = "top";
        ctx.fillText(cmd.text, cmd.x * scaleX, cmd.y * scaleY);
      } else if (cmd.op === "draw_pixel") {
        ctx.fillStyle = color;
        ctx.fillRect(cmd.x * scaleX, cmd.y * scaleY, Math.max(1, scaleX), Math.max(1, scaleY));
      }
    }
    ctx.restore();
  }
}
