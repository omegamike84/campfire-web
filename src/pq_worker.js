/**
 * Dedicated module Web Worker executing Campfire's post-quantum WASM provider.
 *
 * SECURITY INVARIANT:
 * Rejects every RPC before verified SRI initialization completes (fail-closed).
 */

import {
  WASM_ASSET_PATH,
  WASM_INTEGRITY_SHA384,
  instantiateCampfirePqWasm,
} from "./pq_wasm_loader.js";
import { zeroBytes } from "./crypto.js";

let provider = null;
let initPromise = null;
let argon2Queue = Promise.resolve();

function runArgon2Serialized(fn) {
  const run = argon2Queue.then(fn, fn);
  argon2Queue = run.then(() => undefined, () => undefined);
  return run;
}

function collectTransferables(result) {
  const seen = new Set();
  const transfer = [];
  function addView(val) {
    if (val instanceof Uint8Array && val.buffer instanceof ArrayBuffer && !seen.has(val.buffer)) {
      if (val.byteOffset === 0 && val.byteLength === val.buffer.byteLength) {
        seen.add(val.buffer);
        transfer.push(val.buffer);
      }
    }
  }
  if (result instanceof Uint8Array) {
    addView(result);
  } else if (result && typeof result === "object") {
    for (const val of Object.values(result)) {
      addView(val);
    }
  }
  return transfer;
}

function respondOk(id, result) {
  const transfer = collectTransferables(result);
  try {
    self.postMessage({ id, ok: true, result }, transfer);
  } catch (err) {
    try {
      self.postMessage({ id, ok: true, result });
    } catch (fallbackErr) {
      respondErr(id, fallbackErr instanceof Error ? fallbackErr : err);
    }
  }
}

function respondErr(id, error) {
  const message = error instanceof Error ? error.message : String(error || "Unknown PQ worker error.");
  self.postMessage({ id, ok: false, error: message });
}

async function handleInit(msg) {
  if (provider) {
    return { ready: true };
  }
  if (initPromise) {
    await initPromise;
    return { ready: true };
  }
  if (msg.expectedSha384 !== undefined && msg.expectedSha384 !== WASM_INTEGRITY_SHA384) {
    throw new Error("PQ worker rejected unpinned or mismatched WASM SRI.");
  }
  const expectedSha384 = WASM_INTEGRITY_SHA384;

  const rawWasmUrl = typeof msg.wasmUrl === "string" ? msg.wasmUrl : WASM_ASSET_PATH;
  const resolvedWasmUrl = new URL(rawWasmUrl, self.location.origin);
  if (resolvedWasmUrl.origin !== self.location.origin) {
    throw new Error("PQ worker rejected cross-origin WASM URL.");
  }

  const fetchOpts = {
    credentials: "same-origin",
    integrity: expectedSha384,
  };

  initPromise = (async () => {
    const resp = await fetch(resolvedWasmUrl.href, fetchOpts);
    if (!resp.ok) {
      throw new Error(`Failed to fetch PQ WASM asset (${resp.status}).`);
    }
    const wasmBytes = new Uint8Array(await resp.arrayBuffer());
    provider = await instantiateCampfirePqWasm(wasmBytes, { expectedSha384 });
  })();

  try {
    await initPromise;
    return { ready: true };
  } catch (err) {
    initPromise = null;
    provider = null;
    throw err;
  }
}

async function handleRpc(msg) {
  const { op } = msg;
  if (op === "init") {
    return handleInit(msg);
  }
  if (!provider) {
    throw new Error("PQ worker not initialized (fail-closed).");
  }
  switch (op) {
    case "kemKeypair":
      return provider.kemKeypair();
    case "kemEncapsulate":
      return provider.kemEncapsulate(msg.recipientPub);
    case "kemDecapsulate":
      try {
        return await provider.kemDecapsulate(msg.ciphertext, msg.secretKey, msg.recipientPub ?? null);
      } finally {
        if (msg.secretKey instanceof Uint8Array) {
          zeroBytes(msg.secretKey);
        }
      }
    case "sigKeypair":
      return provider.sigKeypair();
    case "sigSign":
      try {
        return await provider.sigSign(msg.message, msg.secretKey);
      } finally {
        if (msg.secretKey instanceof Uint8Array) {
          zeroBytes(msg.secretKey);
        }
      }
    case "sigVerify":
      return provider.sigVerify(msg.message, msg.signature, msg.publicKey);
    case "argon2id":
      return runArgon2Serialized(async () => {
        try {
          return await provider.argon2id(msg.passwordBytes, msg.saltBytes, msg.params ?? {});
        } finally {
          if (msg.passwordBytes instanceof Uint8Array) {
            zeroBytes(msg.passwordBytes);
          }
          if (msg.saltBytes instanceof Uint8Array) {
            zeroBytes(msg.saltBytes);
          }
        }
      });
    default:
      throw new Error(`Unknown PQ worker operation: ${String(op)}`);
  }
}

self.addEventListener("message", (event) => {
  const msg = event?.data;
  if (!msg || typeof msg !== "object" || !("id" in msg)) {
    return;
  }
  handleRpc(msg).then(
    (result) => respondOk(msg.id, result),
    (err) => respondErr(msg.id, err),
  );
});
