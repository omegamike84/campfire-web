/**
 * Post-quantum WebAssembly loader and Web Worker RPC client for Campfire Web.
 *
 * Wraps `public/assets/campfire_pq.wasm` (liboqs ML-KEM-768 / ML-DSA-65 +
 * Monocypher X25519 / Ed25519 / Argon2id) with strict SHA-384 SRI verification,
 * fail-closed hybrid checks, and explicit memory wiping via `cf_wipe_and_free`.
 */

import {
  PQC_SUITE_VERSION,
  hkdfSha384,
  sha384,
  toBase64,
  utf8Encode,
  zeroBytes,
} from "./crypto.js";

export const WASM_ASSET_PATH = "/assets/campfire_pq.wasm";
export const WASM_INTEGRITY_SHA384 = "sha384-loBCQ3IIebPHKV4CwlVK/iAGo/7LHk0FVVqHG1BVlXWgchFJtlAh376zBaiEIuM9";
export const KEM_HKDF_SALT = "campfire-hybrid-kem-v1";

const X25519_KEY_BYTES = 32;
const X25519_SS_BYTES = 32;
const MLKEM768_PUB_BYTES = 1184;
const MLKEM768_PRIV_BYTES = 2400;
const MLKEM768_CT_BYTES = 1088;
const MLKEM768_SS_BYTES = 32;
const MLKEM768_DK_PKE_BYTES = 1152;

const HYBRID_KEM_PUB_BYTES = X25519_KEY_BYTES + MLKEM768_PUB_BYTES; // 1216
const HYBRID_KEM_PRIV_BYTES = X25519_KEY_BYTES + MLKEM768_PRIV_BYTES; // 2432
const HYBRID_KEM_CT_BYTES = X25519_KEY_BYTES + MLKEM768_CT_BYTES; // 1120

const ED25519_SEED_BYTES = 32;
const ED25519_PUB_BYTES = 32;
const ED25519_SIG_BYTES = 64;
const MLDSA65_PUB_BYTES = 1952;
const MLDSA65_PRIV_BYTES = 4032;
const MLDSA65_SIG_BYTES = 3309;

const HYBRID_SIG_PUB_BYTES = ED25519_PUB_BYTES + MLDSA65_PUB_BYTES; // 1984
const HYBRID_SIG_PRIV_BYTES = ED25519_SEED_BYTES + MLDSA65_PRIV_BYTES; // 4064
const HYBRID_SIG_BYTES = ED25519_SIG_BYTES + MLDSA65_SIG_BYTES; // 3373

const ARGON2_SALT_BYTES = 16;
const ARGON2_HASH_BYTES = 32;
const ARGON2_MIN_MEMORY_KIB = 65536;
const ARGON2_MAX_MEMORY_KIB = 245760;
const ARGON2_MIN_TIME_COST = 3;
const ARGON2_MAX_TIME_COST = 20;
const ARGON2_MIN_PARALLELISM = 1;
const ARGON2_MAX_PARALLELISM = 16;

const RANDOM_CHUNK_MAX_BYTES = 65536;
const DEFAULT_WORKER_TIMEOUT_MS = 120000;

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
  throw new TypeError(`Expected ${label} to be a Uint8Array, ArrayBuffer, or ArrayBufferView.`);
}

function assertExactBytes(input, expectedLen, label) {
  const view = toUint8Array(input, label);
  if (view.byteLength !== expectedLen) {
    throw new RangeError(`Expected ${label} of ${expectedLen} bytes.`);
  }
  return view;
}

function validateArgon2Params(
  saltBytes,
  {
    memoryKib = ARGON2_MIN_MEMORY_KIB,
    timeCost = ARGON2_MIN_TIME_COST,
    parallelism = 4,
    hashLen = ARGON2_HASH_BYTES,
  } = {},
) {
  if (saltBytes.byteLength !== ARGON2_SALT_BYTES) {
    throw new RangeError(`Argon2id salt must be exactly ${ARGON2_SALT_BYTES} bytes.`);
  }
  if (hashLen !== ARGON2_HASH_BYTES) {
    throw new RangeError(`Argon2id hashLen must be exactly ${ARGON2_HASH_BYTES} bytes.`);
  }
  if (!Number.isInteger(memoryKib) || memoryKib < ARGON2_MIN_MEMORY_KIB || memoryKib > ARGON2_MAX_MEMORY_KIB) {
    throw new RangeError(`Argon2id memoryKib must be an integer in [${ARGON2_MIN_MEMORY_KIB}, ${ARGON2_MAX_MEMORY_KIB}].`);
  }
  if (!Number.isInteger(timeCost) || timeCost < ARGON2_MIN_TIME_COST || timeCost > ARGON2_MAX_TIME_COST) {
    throw new RangeError(`Argon2id timeCost must be an integer in [${ARGON2_MIN_TIME_COST}, ${ARGON2_MAX_TIME_COST}].`);
  }
  if (!Number.isInteger(parallelism) || parallelism < ARGON2_MIN_PARALLELISM || parallelism > ARGON2_MAX_PARALLELISM) {
    throw new RangeError(`Argon2id parallelism must be an integer in [${ARGON2_MIN_PARALLELISM}, ${ARGON2_MAX_PARALLELISM}].`);
  }
  return { memoryKib, timeCost, parallelism, hashLen };
}

function isAllZero(bytes) {
  let acc = 0;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    acc |= bytes[i];
  }
  return acc === 0;
}

function constantTimeEqualStrings(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  const len = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < len; i += 1) {
    const ca = i < a.length ? a.charCodeAt(i) : 0;
    const cb = i < b.length ? b.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0;
}

function fillRandomBytes(memory, ptr, len) {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== "function") {
    throw new Error("CSPRNG crypto.getRandomValues is unavailable.");
  }
  const base = ptr >>> 0;
  const total = len >>> 0;
  let offset = 0;
  while (offset < total) {
    const chunk = Math.min(RANDOM_CHUNK_MAX_BYTES, total - offset);
    cryptoObj.getRandomValues(new Uint8Array(memory.buffer, base + offset, chunk));
    offset += chunk;
  }
}

function concatTwo(a, b) {
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

/**
 * Verify SHA-384 Subresource Integrity of WASM binary bytes (fail-closed).
 */
export async function verifyWasmSri(wasmBytes, expectedSha384 = WASM_INTEGRITY_SHA384) {
  const bytes = toUint8Array(wasmBytes, "wasmBytes");
  if (typeof expectedSha384 !== "string" || !expectedSha384.startsWith("sha384-")) {
    throw new Error("WASM SRI mismatch");
  }
  const digest = await sha384(bytes);
  const actual = `sha384-${toBase64(digest)}`;
  if (!constantTimeEqualStrings(actual, expectedSha384)) {
    throw new Error("WASM SRI mismatch");
  }
  return true;
}

/**
 * Instantiate the compiled Campfire PQ WASM binary directly in the current realm.
 * Always verifies SHA-384 SRI unless caller explicitly passes `expectedSha384: null`.
 */
export async function instantiateCampfirePqWasm(
  wasmBytes,
  { expectedSha384 = WASM_INTEGRITY_SHA384 } = {},
) {
  const bytes = toUint8Array(wasmBytes, "wasmBytes");
  if (expectedSha384 !== null) {
    await verifyWasmSri(bytes, expectedSha384);
  }

  let memory = null;
  const imports = {
    env: {
      cf_randombytes(ptr, len) {
        if (!memory) {
          throw new Error("WASM memory not initialized before cf_randombytes.");
        }
        fillRandomBytes(memory, ptr, len);
      },
      emscripten_notify_memory_growth() {},
    },
    wasi_snapshot_preview1: {
      proc_exit(code) {
        throw new Error(`WASM proc_exit(${code})`);
      },
      random_get(bufPtr, bufLen) {
        if (!memory) {
          return 1;
        }
        fillRandomBytes(memory, bufPtr, bufLen);
        return 0;
      },
      fd_close() {
        return 0;
      },
      fd_write(_fd, iovsPtr, iovsLen, nwrittenPtr) {
        if (!memory) {
          return 1;
        }
        const view = new DataView(memory.buffer);
        let written = 0;
        const base = iovsPtr >>> 0;
        const count = iovsLen >>> 0;
        for (let i = 0; i < count; i += 1) {
          written += view.getUint32(base + i * 8 + 4, true);
        }
        view.setUint32(nwrittenPtr >>> 0, written, true);
        return 0;
      },
      fd_seek(_fd, _offset, _whence, newOffsetPtr) {
        if (!memory) {
          return 1;
        }
        const view = new DataView(memory.buffer);
        view.setBigUint64(newOffsetPtr >>> 0, 0n, true);
        return 0;
      },
    },
  };

  const { instance } = await WebAssembly.instantiate(bytes, imports);
  const exports = instance.exports;
  memory = exports.memory;
  if (!memory) {
    throw new Error("WASM module missing exported memory.");
  }

  if (typeof exports._initialize === "function") {
    exports._initialize();
  }
  const initRc = exports.cf_init();
  if (initRc !== 0) {
    throw new Error(`WASM cf_init failed with status ${initRc}.`);
  }

  function alloc(size) {
    if (size === 0) {
      return 0;
    }
    const ptr = exports.cf_alloc(size) >>> 0;
    if (ptr === 0) {
      throw new Error(`WASM cf_alloc(${size}) failed.`);
    }
    return ptr;
  }

  function allocZeroed(size) {
    const allocSize = Math.max(1, size);
    const ptr = alloc(allocSize);
    new Uint8Array(memory.buffer, ptr, allocSize).fill(0);
    return { ptr, allocSize };
  }

  function writeBytes(src) {
    const allocSize = Math.max(1, src.byteLength);
    const ptr = alloc(allocSize);
    // Re-read memory.buffer after cf_alloc in case linear memory grew.
    const dst = new Uint8Array(memory.buffer, ptr, allocSize);
    dst.fill(0);
    if (src.byteLength > 0) {
      dst.set(src);
    }
    return { ptr, allocSize };
  }

  function readBytes(ptr, len) {
    if (len === 0) {
      return new Uint8Array(0);
    }
    // Always re-read memory.buffer after C calls and copy out.
    return new Uint8Array(memory.buffer, ptr >>> 0, len >>> 0).slice();
  }

  function wipeAndFree(ptr, size) {
    if (ptr) {
      exports.cf_wipe_and_free(ptr, size);
    }
  }

  const kemSaltBytes = utf8Encode(KEM_HKDF_SALT);

  async function kemKeypair() {
    const xPriv = new Uint8Array(X25519_KEY_BYTES);
    globalThis.crypto.getRandomValues(xPriv);

    let xPrivBuf = null;
    let xPubBuf = null;
    let mlPubBuf = null;
    let mlPrivBuf = null;
    try {
      xPrivBuf = writeBytes(xPriv);
      xPubBuf = allocZeroed(X25519_KEY_BYTES);
      const xRc = exports.cf_x25519_pubkey(xPubBuf.ptr, xPrivBuf.ptr);
      if (xRc !== 0) {
        throw new Error(`cf_x25519_pubkey failed with status ${xRc}.`);
      }
      const xPub = readBytes(xPubBuf.ptr, X25519_KEY_BYTES);
      if (isAllZero(xPub)) {
        throw new Error("Derived X25519 public key is all zero.");
      }

      mlPubBuf = allocZeroed(MLKEM768_PUB_BYTES);
      mlPrivBuf = allocZeroed(MLKEM768_PRIV_BYTES);
      const mlRc = exports.cf_mlkem768_keypair(mlPubBuf.ptr, mlPrivBuf.ptr);
      if (mlRc !== 0) {
        throw new Error(`cf_mlkem768_keypair failed with status ${mlRc}.`);
      }
      const mlPub = readBytes(mlPubBuf.ptr, MLKEM768_PUB_BYTES);
      const mlPriv = readBytes(mlPrivBuf.ptr, MLKEM768_PRIV_BYTES);

      const publicKey = concatTwo(xPub, mlPub);
      const secretKey = concatTwo(xPriv, mlPriv);
      zeroBytes(mlPriv);
      return { publicKey, secretKey };
    } finally {
      zeroBytes(xPriv);
      if (xPrivBuf) wipeAndFree(xPrivBuf.ptr, xPrivBuf.allocSize);
      if (xPubBuf) wipeAndFree(xPubBuf.ptr, xPubBuf.allocSize);
      if (mlPubBuf) wipeAndFree(mlPubBuf.ptr, mlPubBuf.allocSize);
      if (mlPrivBuf) wipeAndFree(mlPrivBuf.ptr, mlPrivBuf.allocSize);
    }
  }

  async function kemEncapsulate(recipientPubInput) {
    const recipientPub = toUint8Array(recipientPubInput, "recipientPub");
    if (recipientPub.byteLength !== HYBRID_KEM_PUB_BYTES) {
      throw new RangeError(`Expected hybrid KEM public key of ${HYBRID_KEM_PUB_BYTES} bytes.`);
    }
    const recipXPub = recipientPub.subarray(0, X25519_KEY_BYTES);
    const recipMlPub = recipientPub.subarray(X25519_KEY_BYTES);

    const ephemPriv = new Uint8Array(X25519_KEY_BYTES);
    globalThis.crypto.getRandomValues(ephemPriv);

    let ephemPrivBuf = null;
    let ephemPubBuf = null;
    let recipXPubBuf = null;
    let xSsBuf = null;
    let recipMlPubBuf = null;
    let mlCtBuf = null;
    let mlSsBuf = null;
    let xSs = null;
    let mlSs = null;
    let ikm = null;
    let info = null;
    try {
      ephemPrivBuf = writeBytes(ephemPriv);
      ephemPubBuf = allocZeroed(X25519_KEY_BYTES);
      const pubRc = exports.cf_x25519_pubkey(ephemPubBuf.ptr, ephemPrivBuf.ptr);
      if (pubRc !== 0) {
        throw new Error(`cf_x25519_pubkey failed with status ${pubRc}.`);
      }
      const ephemPub = readBytes(ephemPubBuf.ptr, X25519_KEY_BYTES);
      if (isAllZero(ephemPub)) {
        throw new Error("Ephemeral X25519 public key is all zero.");
      }

      recipXPubBuf = writeBytes(recipXPub);
      xSsBuf = allocZeroed(X25519_SS_BYTES);
      const dhRc = exports.cf_x25519_dh(xSsBuf.ptr, ephemPrivBuf.ptr, recipXPubBuf.ptr);
      if (dhRc !== 0) {
        throw new Error(`cf_x25519_dh failed with status ${dhRc}.`);
      }
      xSs = readBytes(xSsBuf.ptr, X25519_SS_BYTES);
      if (isAllZero(xSs)) {
        throw new Error("X25519 shared secret is all zero (RFC 7748 rejection).");
      }

      recipMlPubBuf = writeBytes(recipMlPub);
      mlCtBuf = allocZeroed(MLKEM768_CT_BYTES);
      mlSsBuf = allocZeroed(MLKEM768_SS_BYTES);
      const mlRc = exports.cf_mlkem768_encaps(mlCtBuf.ptr, mlSsBuf.ptr, recipMlPubBuf.ptr);
      if (mlRc !== 0) {
        throw new Error(`cf_mlkem768_encaps failed with status ${mlRc}.`);
      }
      const mlCt = readBytes(mlCtBuf.ptr, MLKEM768_CT_BYTES);
      mlSs = readBytes(mlSsBuf.ptr, MLKEM768_SS_BYTES);

      const ciphertext = concatTwo(ephemPub, mlCt);
      ikm = concatTwo(xSs, mlSs);
      info = concatTwo(ciphertext, recipientPub);
      const sharedSecret = await hkdfSha384(ikm, kemSaltBytes, info, 32);
      return { ciphertext, sharedSecret };
    } finally {
      zeroBytes(ephemPriv);
      if (xSs) zeroBytes(xSs);
      if (mlSs) zeroBytes(mlSs);
      if (ikm) zeroBytes(ikm);
      if (info) zeroBytes(info);
      if (ephemPrivBuf) wipeAndFree(ephemPrivBuf.ptr, ephemPrivBuf.allocSize);
      if (ephemPubBuf) wipeAndFree(ephemPubBuf.ptr, ephemPubBuf.allocSize);
      if (recipXPubBuf) wipeAndFree(recipXPubBuf.ptr, recipXPubBuf.allocSize);
      if (xSsBuf) wipeAndFree(xSsBuf.ptr, xSsBuf.allocSize);
      if (recipMlPubBuf) wipeAndFree(recipMlPubBuf.ptr, recipMlPubBuf.allocSize);
      if (mlCtBuf) wipeAndFree(mlCtBuf.ptr, mlCtBuf.allocSize);
      if (mlSsBuf) wipeAndFree(mlSsBuf.ptr, mlSsBuf.allocSize);
    }
  }

  async function kemDecapsulate(ciphertextInput, secretKeyInput, recipientPubInput = null) {
    const ciphertext = toUint8Array(ciphertextInput, "ciphertext");
    const secretKey = toUint8Array(secretKeyInput, "secretKey");
    if (ciphertext.byteLength !== HYBRID_KEM_CT_BYTES) {
      throw new RangeError(`Expected hybrid KEM ciphertext of ${HYBRID_KEM_CT_BYTES} bytes.`);
    }
    if (secretKey.byteLength !== HYBRID_KEM_PRIV_BYTES) {
      throw new RangeError(`Expected hybrid KEM secret key of ${HYBRID_KEM_PRIV_BYTES} bytes.`);
    }

    const ephemPub = ciphertext.subarray(0, X25519_KEY_BYTES);
    const mlCt = ciphertext.subarray(X25519_KEY_BYTES);
    const xPriv = secretKey.subarray(0, X25519_KEY_BYTES);
    const mlPriv = secretKey.subarray(X25519_KEY_BYTES);

    let xPrivBuf = null;
    let xPubBuf = null;
    let ephemPubBuf = null;
    let xSsBuf = null;
    let mlCtBuf = null;
    let mlPrivBuf = null;
    let mlSsBuf = null;
    let xSs = null;
    let mlSs = null;
    let ikm = null;
    let info = null;
    try {
      xPrivBuf = writeBytes(xPriv);

      let recipientPub;
      if (recipientPubInput !== null && recipientPubInput !== undefined) {
        recipientPub = toUint8Array(recipientPubInput, "recipientPub");
        if (recipientPub.byteLength !== HYBRID_KEM_PUB_BYTES) {
          throw new RangeError(`Expected hybrid KEM public key of ${HYBRID_KEM_PUB_BYTES} bytes.`);
        }
      } else {
        xPubBuf = allocZeroed(X25519_KEY_BYTES);
        const pubRc = exports.cf_x25519_pubkey(xPubBuf.ptr, xPrivBuf.ptr);
        if (pubRc !== 0) {
          throw new Error(`cf_x25519_pubkey failed with status ${pubRc}.`);
        }
        const derivedXPub = readBytes(xPubBuf.ptr, X25519_KEY_BYTES);
        const mlPubOffset = X25519_KEY_BYTES + MLKEM768_DK_PKE_BYTES;
        const mlPub = secretKey.subarray(mlPubOffset, mlPubOffset + MLKEM768_PUB_BYTES);
        recipientPub = concatTwo(derivedXPub, mlPub);
      }

      ephemPubBuf = writeBytes(ephemPub);
      xSsBuf = allocZeroed(X25519_SS_BYTES);
      const dhRc = exports.cf_x25519_dh(xSsBuf.ptr, xPrivBuf.ptr, ephemPubBuf.ptr);
      if (dhRc !== 0) {
        throw new Error(`cf_x25519_dh failed with status ${dhRc}.`);
      }
      xSs = readBytes(xSsBuf.ptr, X25519_SS_BYTES);
      if (isAllZero(xSs)) {
        throw new Error("X25519 shared secret is all zero (RFC 7748 rejection).");
      }

      mlCtBuf = writeBytes(mlCt);
      mlPrivBuf = writeBytes(mlPriv);
      mlSsBuf = allocZeroed(MLKEM768_SS_BYTES);
      const mlRc = exports.cf_mlkem768_decaps(mlSsBuf.ptr, mlCtBuf.ptr, mlPrivBuf.ptr);
      if (mlRc !== 0) {
        throw new Error(`cf_mlkem768_decaps failed with status ${mlRc}.`);
      }
      mlSs = readBytes(mlSsBuf.ptr, MLKEM768_SS_BYTES);

      ikm = concatTwo(xSs, mlSs);
      info = concatTwo(ciphertext, recipientPub);
      return await hkdfSha384(ikm, kemSaltBytes, info, 32);
    } finally {
      if (xSs) zeroBytes(xSs);
      if (mlSs) zeroBytes(mlSs);
      if (ikm) zeroBytes(ikm);
      if (info) zeroBytes(info);
      if (xPrivBuf) wipeAndFree(xPrivBuf.ptr, xPrivBuf.allocSize);
      if (xPubBuf) wipeAndFree(xPubBuf.ptr, xPubBuf.allocSize);
      if (ephemPubBuf) wipeAndFree(ephemPubBuf.ptr, ephemPubBuf.allocSize);
      if (xSsBuf) wipeAndFree(xSsBuf.ptr, xSsBuf.allocSize);
      if (mlCtBuf) wipeAndFree(mlCtBuf.ptr, mlCtBuf.allocSize);
      if (mlPrivBuf) wipeAndFree(mlPrivBuf.ptr, mlPrivBuf.allocSize);
      if (mlSsBuf) wipeAndFree(mlSsBuf.ptr, mlSsBuf.allocSize);
    }
  }

  async function sigKeypair() {
    const edSeed = new Uint8Array(ED25519_SEED_BYTES);
    globalThis.crypto.getRandomValues(edSeed);

    let edSeedBuf = null;
    let edPubBuf = null;
    let mlPubBuf = null;
    let mlPrivBuf = null;
    try {
      edSeedBuf = writeBytes(edSeed);
      edPubBuf = allocZeroed(ED25519_PUB_BYTES);
      const edRc = exports.cf_ed25519_pubkey(edPubBuf.ptr, edSeedBuf.ptr);
      if (edRc !== 0) {
        throw new Error(`cf_ed25519_pubkey failed with status ${edRc}.`);
      }
      const edPub = readBytes(edPubBuf.ptr, ED25519_PUB_BYTES);

      mlPubBuf = allocZeroed(MLDSA65_PUB_BYTES);
      mlPrivBuf = allocZeroed(MLDSA65_PRIV_BYTES);
      const mlRc = exports.cf_mldsa65_keypair(mlPubBuf.ptr, mlPrivBuf.ptr);
      if (mlRc !== 0) {
        throw new Error(`cf_mldsa65_keypair failed with status ${mlRc}.`);
      }
      const mlPub = readBytes(mlPubBuf.ptr, MLDSA65_PUB_BYTES);
      const mlPriv = readBytes(mlPrivBuf.ptr, MLDSA65_PRIV_BYTES);

      const publicKey = concatTwo(edPub, mlPub);
      const secretKey = concatTwo(edSeed, mlPriv);
      zeroBytes(mlPriv);
      return { publicKey, secretKey };
    } finally {
      zeroBytes(edSeed);
      if (edSeedBuf) wipeAndFree(edSeedBuf.ptr, edSeedBuf.allocSize);
      if (edPubBuf) wipeAndFree(edPubBuf.ptr, edPubBuf.allocSize);
      if (mlPubBuf) wipeAndFree(mlPubBuf.ptr, mlPubBuf.allocSize);
      if (mlPrivBuf) wipeAndFree(mlPrivBuf.ptr, mlPrivBuf.allocSize);
    }
  }

  async function sigSign(messageInput, secretKeyInput) {
    const message = typeof messageInput === "string"
      ? utf8Encode(messageInput)
      : toUint8Array(messageInput, "message");
    const secretKey = toUint8Array(secretKeyInput, "secretKey");
    if (secretKey.byteLength !== HYBRID_SIG_PRIV_BYTES) {
      throw new RangeError(`Expected hybrid signing secret key of ${HYBRID_SIG_PRIV_BYTES} bytes.`);
    }

    const edSeed = secretKey.subarray(0, ED25519_SEED_BYTES);
    const mlPriv = secretKey.subarray(ED25519_SEED_BYTES);

    let msgBuf = null;
    let edSeedBuf = null;
    let edSigBuf = null;
    let mlPrivBuf = null;
    let mlSigBuf = null;
    let mlSigLenBuf = null;
    try {
      msgBuf = writeBytes(message);
      edSeedBuf = writeBytes(edSeed);
      edSigBuf = allocZeroed(ED25519_SIG_BYTES);
      const edRc = exports.cf_ed25519_sign(
        edSigBuf.ptr,
        msgBuf.ptr,
        message.byteLength,
        edSeedBuf.ptr,
      );
      if (edRc !== 0) {
        throw new Error(`cf_ed25519_sign failed with status ${edRc}.`);
      }
      const edSig = readBytes(edSigBuf.ptr, ED25519_SIG_BYTES);

      mlPrivBuf = writeBytes(mlPriv);
      mlSigBuf = allocZeroed(MLDSA65_SIG_BYTES);
      mlSigLenBuf = allocZeroed(4);
      const mlRc = exports.cf_mldsa65_sign(
        mlSigBuf.ptr,
        mlSigLenBuf.ptr,
        msgBuf.ptr,
        message.byteLength,
        mlPrivBuf.ptr,
      );
      if (mlRc !== 0) {
        throw new Error(`cf_mldsa65_sign failed with status ${mlRc}.`);
      }
      const actualLen = new DataView(memory.buffer).getUint32(mlSigLenBuf.ptr, true);
      if (actualLen !== MLDSA65_SIG_BYTES) {
        throw new Error(`Unexpected ML-DSA-65 signature length: ${actualLen}.`);
      }
      const mlSig = readBytes(mlSigBuf.ptr, MLDSA65_SIG_BYTES);
      return concatTwo(edSig, mlSig);
    } finally {
      if (msgBuf) wipeAndFree(msgBuf.ptr, msgBuf.allocSize);
      if (edSeedBuf) wipeAndFree(edSeedBuf.ptr, edSeedBuf.allocSize);
      if (edSigBuf) wipeAndFree(edSigBuf.ptr, edSigBuf.allocSize);
      if (mlPrivBuf) wipeAndFree(mlPrivBuf.ptr, mlPrivBuf.allocSize);
      if (mlSigBuf) wipeAndFree(mlSigBuf.ptr, mlSigBuf.allocSize);
      if (mlSigLenBuf) wipeAndFree(mlSigLenBuf.ptr, mlSigLenBuf.allocSize);
    }
  }

  async function sigVerify(messageInput, signatureInput, publicKeyInput) {
    let message;
    let signature;
    let publicKey;
    try {
      message = typeof messageInput === "string"
        ? utf8Encode(messageInput)
        : toUint8Array(messageInput, "message");
      signature = toUint8Array(signatureInput, "signature");
      publicKey = toUint8Array(publicKeyInput, "publicKey");
    } catch {
      return false;
    }
    if (signature.byteLength !== HYBRID_SIG_BYTES || publicKey.byteLength !== HYBRID_SIG_PUB_BYTES) {
      return false;
    }

    const edSig = signature.subarray(0, ED25519_SIG_BYTES);
    const mlSig = signature.subarray(ED25519_SIG_BYTES);
    const edPub = publicKey.subarray(0, ED25519_PUB_BYTES);
    const mlPub = publicKey.subarray(ED25519_PUB_BYTES);

    let msgBuf = null;
    let edSigBuf = null;
    let edPubBuf = null;
    let mlSigBuf = null;
    let mlPubBuf = null;
    try {
      msgBuf = writeBytes(message);
      edSigBuf = writeBytes(edSig);
      edPubBuf = writeBytes(edPub);
      const edRc = exports.cf_ed25519_verify(
        msgBuf.ptr,
        message.byteLength,
        edSigBuf.ptr,
        edPubBuf.ptr,
      );
      if (edRc !== 0) {
        return false;
      }

      mlSigBuf = writeBytes(mlSig);
      mlPubBuf = writeBytes(mlPub);
      const mlRc = exports.cf_mldsa65_verify(
        msgBuf.ptr,
        message.byteLength,
        mlSigBuf.ptr,
        mlSig.byteLength,
        mlPubBuf.ptr,
      );
      return mlRc === 0;
    } finally {
      if (msgBuf) wipeAndFree(msgBuf.ptr, msgBuf.allocSize);
      if (edSigBuf) wipeAndFree(edSigBuf.ptr, edSigBuf.allocSize);
      if (edPubBuf) wipeAndFree(edPubBuf.ptr, edPubBuf.allocSize);
      if (mlSigBuf) wipeAndFree(mlSigBuf.ptr, mlSigBuf.allocSize);
      if (mlPubBuf) wipeAndFree(mlPubBuf.ptr, mlPubBuf.allocSize);
    }
  }

  async function argon2id(passwordInput, saltInput, params = {}) {
    const passwordBytes = typeof passwordInput === "string"
      ? utf8Encode(passwordInput)
      : toUint8Array(passwordInput, "passwordBytes");
    const saltBytes = toUint8Array(saltInput, "saltBytes");
    const { memoryKib, timeCost, parallelism, hashLen } = validateArgon2Params(saltBytes, params);

    let pwBuf = null;
    let saltBuf = null;
    let outBuf = null;
    try {
      pwBuf = writeBytes(passwordBytes);
      saltBuf = writeBytes(saltBytes);
      outBuf = allocZeroed(hashLen);
      const rc = exports.cf_argon2id(
        pwBuf.ptr,
        passwordBytes.byteLength,
        saltBuf.ptr,
        saltBytes.byteLength,
        memoryKib,
        timeCost,
        parallelism,
        outBuf.ptr,
        hashLen,
      );
      if (rc !== 0) {
        throw new Error(`cf_argon2id failed with status ${rc}.`);
      }
      return readBytes(outBuf.ptr, hashLen);
    } finally {
      if (pwBuf) wipeAndFree(pwBuf.ptr, pwBuf.allocSize);
      if (saltBuf) wipeAndFree(saltBuf.ptr, saltBuf.allocSize);
      if (outBuf) wipeAndFree(outBuf.ptr, outBuf.allocSize);
    }
  }

  return {
    suite: PQC_SUITE_VERSION,
    mlKem: "ML-KEM-768",
    mlDsa: "ML-DSA-65",
    kemKeypair,
    kemEncapsulate,
    kemDecapsulate,
    sigKeypair,
    sigSign,
    sigVerify,
    argon2id,
  };
}

/**
 * Convenience alias around `instantiateCampfirePqWasm`.
 */
export async function createDirectWasmPqProvider(wasmBytes, opts = {}) {
  return instantiateCampfirePqWasm(wasmBytes, opts);
}

/**
 * Spawn a dedicated module Web Worker hosting the Campfire PQ WASM binary.
 * Offloads Argon2id and ML-KEM/ML-DSA work off the UI main thread.
 */
export async function createWorkerPqProvider({
  workerUrl = "/src/pq_worker.js",
  wasmUrl = WASM_ASSET_PATH,
  expectedSha384 = WASM_INTEGRITY_SHA384,
  timeoutMs = DEFAULT_WORKER_TIMEOUT_MS,
} = {}) {
  if (typeof Worker !== "function") {
    throw new Error("Web Workers are unavailable in this runtime.");
  }

  const worker = new Worker(workerUrl, { type: "module" });
  let nextId = 1;
  let closed = false;
  const pending = new Map();

  function failAll(err) {
    for (const entry of pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(err);
    }
    pending.clear();
  }

  function handleMessage(event) {
    const data = event?.data;
    if (!data || typeof data !== "object") {
      return;
    }
    const entry = pending.get(data.id);
    if (!entry) {
      return;
    }
    pending.delete(data.id);
    clearTimeout(entry.timer);
    if (data.ok) {
      entry.resolve(data.result);
    } else {
      entry.reject(new Error(data.error || "PQ worker operation failed."));
    }
  }

  function handleError(event) {
    if (closed) {
      return;
    }
    closed = true;
    try {
      worker.terminate();
    } catch {
      // Ignore termination errors after fatal worker failure.
    }
    const message = event?.message || "PQ worker encountered a fatal error.";
    failAll(new Error(message));
  }

  worker.addEventListener("message", handleMessage);
  worker.addEventListener("error", handleError);
  worker.addEventListener("messageerror", () => handleError({ message: "PQ worker message deserialization failed." }));

  function call(op, payload = {}, transfer = []) {
    if (closed) {
      return Promise.reject(new Error("PQ worker is terminated."));
    }
    const id = nextId;
    nextId += 1;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (pending.has(id)) {
          pending.delete(id);
          reject(new Error(`PQ worker operation "${op}" timed out after ${timeoutMs}ms.`));
        }
      }, timeoutMs);
      pending.set(id, { resolve, reject, timer });
      try {
        worker.postMessage({ id, op, ...payload }, transfer);
      } catch (err) {
        clearTimeout(timer);
        pending.delete(id);
        reject(err);
      }
    });
  }

  function copyBytesForPost(input, label) {
    const view = toUint8Array(input, label);
    return view.slice();
  }

  function terminate() {
    if (closed) {
      return;
    }
    closed = true;
    failAll(new Error("PQ worker terminated."));
    worker.terminate();
  }

  try {
    await call("init", { wasmUrl, expectedSha384 });
  } catch (err) {
    terminate();
    throw err;
  }

  return {
    suite: PQC_SUITE_VERSION,
    mlKem: "ML-KEM-768",
    mlDsa: "ML-DSA-65",
    async kemKeypair() {
      return call("kemKeypair");
    },
    async kemEncapsulate(recipientPub) {
      const pubView = assertExactBytes(recipientPub, HYBRID_KEM_PUB_BYTES, "recipientPub");
      const pubCopy = pubView.slice();
      try {
        return await call("kemEncapsulate", { recipientPub: pubCopy }, [pubCopy.buffer]);
      } finally {
        zeroBytes(pubCopy);
      }
    },
    async kemDecapsulate(ciphertext, secretKey, recipientPub = null) {
      const ctView = assertExactBytes(ciphertext, HYBRID_KEM_CT_BYTES, "ciphertext");
      const skView = assertExactBytes(secretKey, HYBRID_KEM_PRIV_BYTES, "secretKey");
      const pubView = recipientPub !== null && recipientPub !== undefined
        ? assertExactBytes(recipientPub, HYBRID_KEM_PUB_BYTES, "recipientPub")
        : null;
      const ctCopy = ctView.slice();
      const skCopy = skView.slice();
      const transfer = [ctCopy.buffer, skCopy.buffer];
      const payload = { ciphertext: ctCopy, secretKey: skCopy };
      let pubCopy = null;
      if (pubView !== null) {
        pubCopy = pubView.slice();
        payload.recipientPub = pubCopy;
        transfer.push(pubCopy.buffer);
      }
      try {
        return await call("kemDecapsulate", payload, transfer);
      } finally {
        zeroBytes(skCopy);
        if (pubCopy) zeroBytes(pubCopy);
      }
    },
    async sigKeypair() {
      return call("sigKeypair");
    },
    async sigSign(message, secretKey) {
      const skView = assertExactBytes(secretKey, HYBRID_SIG_PRIV_BYTES, "secretKey");
      const msgBytes = typeof message === "string" ? utf8Encode(message) : copyBytesForPost(message, "message");
      const skCopy = skView.slice();
      try {
        return await call("sigSign", { message: msgBytes, secretKey: skCopy }, [msgBytes.buffer, skCopy.buffer]);
      } finally {
        zeroBytes(skCopy);
      }
    },
    async sigVerify(message, signature, publicKey) {
      const sigView = assertExactBytes(signature, HYBRID_SIG_BYTES, "signature");
      const pubView = assertExactBytes(publicKey, HYBRID_SIG_PUB_BYTES, "publicKey");
      const msgBytes = typeof message === "string" ? utf8Encode(message) : copyBytesForPost(message, "message");
      const sigCopy = sigView.slice();
      const pubCopy = pubView.slice();
      return call(
        "sigVerify",
        { message: msgBytes, signature: sigCopy, publicKey: pubCopy },
        [msgBytes.buffer, sigCopy.buffer, pubCopy.buffer],
      );
    },
    async argon2id(passwordBytes, saltBytes, params = {}) {
      const saltView = toUint8Array(saltBytes, "saltBytes");
      const normalizedParams = validateArgon2Params(saltView, params);
      const pwCopy = typeof passwordBytes === "string"
        ? utf8Encode(passwordBytes)
        : copyBytesForPost(passwordBytes, "passwordBytes");
      const saltCopy = saltView.slice();
      try {
        return await call(
          "argon2id",
          { passwordBytes: pwCopy, saltBytes: saltCopy, params: normalizedParams },
          [pwCopy.buffer, saltCopy.buffer],
        );
      } finally {
        zeroBytes(pwCopy);
        zeroBytes(saltCopy);
      }
    },
    terminate,
  };
}
