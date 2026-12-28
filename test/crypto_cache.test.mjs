import test from "node:test";
import assert from "node:assert/strict";

import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  computeSafetyFingerprint,
  generateAesKeyBytes,
  getPqStatus,
  hkdfSha384,
  hmacSha384,
  isPqAvailable,
  pqKemKeypair,
  pqSigSign,
  PQC_SUITE_VERSION,
  PqProviderUnavailableError,
  registerPqProvider,
  sha384Hex,
  utf8Decode,
  utf8Encode,
  verifyHmacSha384,
  zeroBytes,
} from "../src/crypto.js";
import { createMemoryStoreAdapter, EncryptedCache } from "../src/cache.js";

test("AES-256-GCM round-trip and AAD / ciphertext tamper rejection", async () => {
  const key = await generateAesKeyBytes();
  const aad = utf8Encode("channel:abc:epoch:3");
  const plaintext = "zero-knowledge secret message";

  const { iv, ciphertext } = await aesGcmEncrypt(key, plaintext, aad);
  const decrypted = await aesGcmDecrypt(key, iv, ciphertext, aad);
  assert.equal(utf8Decode(decrypted), plaintext);

  // Tampered AAD must fail authentication.
  await assert.rejects(() => aesGcmDecrypt(key, iv, ciphertext, utf8Encode("channel:abc:epoch:4")));

  // Tampered ciphertext byte must fail authentication.
  const tampered = new Uint8Array(ciphertext);
  tampered[0] ^= 0xff;
  await assert.rejects(() => aesGcmDecrypt(key, iv, tampered, aad));
});

test("HKDF-SHA384, HMAC-SHA384, and safety fingerprint are deterministic and symmetric", async () => {
  const derived = await hkdfSha384("ikm-seed", "salt-v1", "campfire:test", 32);
  assert.equal(derived.byteLength, 32);

  const tag = await hmacSha384(derived, "payload");
  assert.equal(tag.byteLength, 48);
  assert.equal(await verifyHmacSha384(derived, "payload", tag), true);
  assert.equal(await verifyHmacSha384(derived, "tampered", tag), false);

  const digest = await sha384Hex("campfire");
  assert.equal(digest.length, 96);

  const fpAB = await computeSafetyFingerprint(utf8Encode("pubA"), utf8Encode("pubB"));
  const fpBA = await computeSafetyFingerprint(utf8Encode("pubB"), utf8Encode("pubA"));
  assert.equal(fpAB, fpBA);
});

test("PQ provider fails closed when absent and rejects classical-only downgrade", async () => {
  assert.equal(PQC_SUITE_VERSION, "mlkem768-mldsa65-aes256gcm-v1");

  registerPqProvider(null);
  assert.equal(isPqAvailable(), false);
  assert.equal(getPqStatus().available, false);

  await assert.rejects(() => pqKemKeypair(), PqProviderUnavailableError);
  await assert.rejects(() => pqSigSign(utf8Encode("msg"), new Uint8Array(32)), PqProviderUnavailableError);

  const baseMethods = {
    kemKeypair: async () => ({ publicKey: new Uint8Array(1184), secretKey: new Uint8Array(2400) }),
    kemEncapsulate: async () => ({ ciphertext: new Uint8Array(1088), sharedSecret: new Uint8Array(32) }),
    kemDecapsulate: async () => new Uint8Array(32),
    sigKeypair: async () => ({ publicKey: new Uint8Array(1952), secretKey: new Uint8Array(4032) }),
    sigSign: async () => new Uint8Array(3309),
    sigVerify: async () => true,
  };

  assert.throws(() =>
    registerPqProvider({
      suite: "classical-only",
      ...baseMethods,
    }),
  );

  // Reject partial/mismatched suite, mlKem, or mlDsa declarations.
  assert.throws(() =>
    registerPqProvider({
      suite: "hybrid-pq-v1",
      mlKem: "ML-KEM-768",
      mlDsa: "ML-DSA-65",
      ...baseMethods,
    }),
  );
  assert.throws(() =>
    registerPqProvider({
      suite: PQC_SUITE_VERSION,
      mlKem: "X25519",
      mlDsa: "ML-DSA-65",
      ...baseMethods,
    }),
  );
  assert.throws(() =>
    registerPqProvider({
      suite: PQC_SUITE_VERSION,
      mlKem: "ML-KEM-768",
      mlDsa: "Ed25519",
      ...baseMethods,
    }),
  );
  assert.throws(() =>
    registerPqProvider({
      suite: PQC_SUITE_VERSION,
      ...baseMethods,
    }),
  );
  assert.equal(isPqAvailable(), false);

  // Valid stub provider implementing ML-KEM-768 + ML-DSA-65 succeeds.
  registerPqProvider({
    suite: "mlkem768-mldsa65-aes256gcm-v1",
    mlKem: "ML-KEM-768",
    mlDsa: "ML-DSA-65",
    ...baseMethods,
  });
  assert.equal(isPqAvailable(), true);
  const kp = await pqKemKeypair();
  assert.equal(kp.publicKey.byteLength, 1184);
  registerPqProvider(null);
});

test("EncryptedCache stores zero plaintext and wipes completely on logout", async () => {
  const key = await generateAesKeyBytes();
  const adapter = createMemoryStoreAdapter();
  const cache = new EncryptedCache({ keyBytes: key, adapter });

  const secretText = "TOP_SECRET_PLAINTEXT_TOKEN_XYZ999";
  await cache.setJson("msg:ch-1:1", { body: secretText, query: "private search" });

  // Raw persisted blob must contain strictly { iv, ciphertext, ts, size } and zero plaintext strings.
  const raw = adapter._dumpRaw();
  const stored = raw["msg:ch-1:1"];
  assert.deepEqual(Object.keys(stored).sort(), ["ciphertext", "iv", "size", "ts"]);
  assert.equal(typeof stored.ts, "number");
  assert.equal(typeof stored.size, "number");
  const serialized = JSON.stringify(raw);
  assert.equal(serialized.includes(secretText), false);
  assert.equal(serialized.includes("private search"), false);

  // Authenticated decrypt returns exact original object.
  const roundTrip = await cache.getJson("msg:ch-1:1");
  assert.deepEqual(roundTrip, { body: secretText, query: "private search" });

  // Logout wipe empties store and blocks future operations.
  await cache.wipe();
  assert.deepEqual(await adapter.keys(), []);
  await assert.rejects(() => cache.getJson("msg:ch-1:1"));
});

test("zeroBytes zeroes live views and safely ignores detached/transferred ArrayBuffers", () => {
  const live = new Uint8Array([1, 2, 3, 4]);
  zeroBytes(live);
  assert.deepEqual(Array.from(live), [0, 0, 0, 0]);

  const transferred = new Uint8Array([9, 8, 7, 6]);
  const cloned = structuredClone(transferred, { transfer: [transferred.buffer] });
  assert.equal(transferred.buffer.detached, true);
  assert.doesNotThrow(() => zeroBytes(transferred));
  zeroBytes(cloned);
  assert.deepEqual(Array.from(cloned), [0, 0, 0, 0]);

  const dvBuf = new ArrayBuffer(4);
  const dv = new DataView(dvBuf);
  dv.setUint32(0, 0xdeadbeef);
  structuredClone(dvBuf, { transfer: [dvBuf] });
  assert.doesNotThrow(() => zeroBytes(dv));
});
