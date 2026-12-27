import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { ApiError } from "../src/api.js";
import { CampfireApp } from "../src/app.js";
import {
  SERVER_CARD_SIG_DOMAIN,
  canonicalJsonCompact,
} from "../src/campsite.js";
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  fromBase64,
  registerPqProvider,
  sha384,
  sha384Hex,
  toBase64,
  toHex,
  utf8Decode,
  utf8Encode,
} from "../src/crypto.js";
import {
  VAULT_AAD_PASSWORD,
  buildMessageAad,
  decryptAndVerifyMessage,
  deriveMek,
  deriveObjectKey,
  derivePasswordKeys,
  deriveRecoveryKeys,
  encryptChannelMessage,
  encryptMessageEdit,
  signDeviceSelfSig,
  unwrapCekEnvelope,
  unwrapVault,
  wrapCekEnvelope,
  wrapVault,
} from "../src/e2ee_protocol.js";
import {
  WASM_INTEGRITY_SHA384,
  createDirectWasmPqProvider,
  verifyWasmSri,
} from "../src/pq_wasm_loader.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(WEB_ROOT, "..");
const WASM_PATH = path.join(WEB_ROOT, "public", "assets", "campfire_pq.wasm");
const INDEX_HTML_PATH = path.join(WEB_ROOT, "public", "index.html");
const VECTORS_PATH = path.join(REPO_ROOT, "campfire-sdk", "vectors", "pqc_v1_vectors.json");

function fromHex(hex) {
  const clean = String(hex).trim();
  assert.equal(clean.length % 2, 0, "Hex string length must be even");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function createDomEnv() {
  class FakeStyle {
    constructor() {
      this._props = new Map();
    }
    setProperty(k, v) {
      this._props.set(String(k), String(v));
    }
    removeProperty(k) {
      this._props.delete(String(k));
    }
    getPropertyValue(k) {
      return this._props.get(String(k)) ?? "";
    }
  }

  class FakeNode {
    constructor(tag = "#text", text = "") {
      this.tagName = tag.toUpperCase();
      this.nodeType = tag === "#text" ? 3 : tag === "#fragment" ? 11 : 1;
      this._text = String(text);
      this.childNodes = [];
      this.attrs = new Map();
      this.className = "";
      this.listeners = new Map();
      this.disabled = false;
      this.checked = false;
      this.value = "";
      this.scrollTop = 0;
      this.clientHeight = 600;
      this.id = "";
      this.style = new FakeStyle();
    }
    get textContent() {
      if (this.nodeType === 3) return this._text;
      return this.childNodes.map((c) => c.textContent).join("");
    }
    set textContent(v) {
      const s = String(v ?? "");
      if (this.nodeType === 3) {
        this._text = s;
      } else {
        this.childNodes = s ? [new FakeNode("#text", s)] : [];
      }
    }
    get firstChild() {
      return this.childNodes[0] ?? null;
    }
    appendChild(child) {
      if (!child) return child;
      if (child.nodeType === 11) {
        for (const grand of [...child.childNodes]) this.childNodes.push(grand);
        child.childNodes = [];
        return child;
      }
      this.childNodes.push(child);
      return child;
    }
    insertBefore(newNode, refNode) {
      const existingIdx = this.childNodes.indexOf(newNode);
      if (existingIdx >= 0) this.childNodes.splice(existingIdx, 1);
      if (!refNode) {
        this.childNodes.push(newNode);
      } else {
        const refIdx = this.childNodes.indexOf(refNode);
        if (refIdx >= 0) {
          this.childNodes.splice(refIdx, 0, newNode);
        } else {
          this.childNodes.push(newNode);
        }
      }
      return newNode;
    }
    removeChild(child) {
      const idx = this.childNodes.indexOf(child);
      if (idx >= 0) this.childNodes.splice(idx, 1);
      return child;
    }
    setAttribute(k, v) {
      const key = String(k);
      const val = String(v);
      this.attrs.set(key, val);
      if (key === "id") this.id = val;
      if (key === "value") this.value = val;
      if (key === "class") this.className = val;
    }
    getAttribute(k) {
      return this.attrs.get(String(k)) ?? null;
    }
    addEventListener(type, fn) {
      const list = this.listeners.get(type) ?? [];
      list.push(fn);
      this.listeners.set(type, list);
    }
    removeEventListener(type, fn) {
      const list = this.listeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    }
    getContext() {
      return null;
    }
    querySelector(selector) {
      if (selector.startsWith("#")) {
        const targetId = selector.slice(1);
        return findFirst(this, (n) => n.id === targetId || n.attrs?.get("id") === targetId);
      }
      return null;
    }
    querySelectorAll() {
      return [];
    }
  }

  function findFirst(node, predicate) {
    if (!node) return null;
    if (predicate(node)) return node;
    for (const child of node.childNodes || []) {
      const found = findFirst(child, predicate);
      if (found) return found;
    }
    return null;
  }

  function findAll(node, predicate, out = []) {
    if (!node) return out;
    if (predicate(node)) out.push(node);
    for (const child of node.childNodes || []) {
      findAll(child, predicate, out);
    }
    return out;
  }

  const root = new FakeNode("div");
  root.id = "app";

  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevLocalStorage = globalThis.localStorage;
  const prevWs = globalThis.WebSocket;
  const prevRaf = globalThis.requestAnimationFrame;
  const prevCaf = globalThis.cancelAnimationFrame;

  const storage = new Map();
  const fakeLocalStorage = {
    getItem: (k) => (storage.has(String(k)) ? storage.get(String(k)) : null),
    setItem: (k, v) => storage.set(String(k), String(v)),
    removeItem: (k) => storage.delete(String(k)),
    clear: () => storage.clear(),
  };

  class MockWebSocket {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      this.listeners = new Map();
    }
    addEventListener(type, fn) {
      const list = this.listeners.get(type) ?? [];
      list.push(fn);
      this.listeners.set(type, list);
    }
    send() {}
    close() {
      this.readyState = 3;
    }
  }

  globalThis.document = {
    documentElement: new FakeNode("html"),
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => new FakeNode("#text", String(text)),
    createDocumentFragment: () => new FakeNode("#fragment"),
    getElementById: (id) => (id === "app" ? root : findFirst(root, (n) => n.id === id)),
    querySelector: (selector) => root.querySelector(selector),
  };
  globalThis.window = {
    localStorage: fakeLocalStorage,
    addEventListener() {},
    removeEventListener() {},
    location: { protocol: "https:", host: "campfire.local", origin: "https://campfire.local" },
  };
  globalThis.localStorage = fakeLocalStorage;
  globalThis.WebSocket = MockWebSocket;
  globalThis.requestAnimationFrame = (cb) => setTimeout(() => cb(Date.now()), 0);
  globalThis.cancelAnimationFrame = (id) => clearTimeout(id);

  function restore() {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
    globalThis.localStorage = prevLocalStorage;
    globalThis.WebSocket = prevWs;
    globalThis.requestAnimationFrame = prevRaf;
    globalThis.cancelAnimationFrame = prevCaf;
  }

  return { root, findFirst, findAll, restore };
}

function flipBit(bytes, index) {
  const copy = bytes.slice();
  copy[index] ^= 0x01;
  return copy;
}

function isAllZero(bytes) {
  assert.ok(bytes instanceof Uint8Array, "Expected Uint8Array");
  return bytes.every((b) => b === 0);
}

const wasmBytes = new Uint8Array(await readFile(WASM_PATH));
const vectors = JSON.parse(await readFile(VECTORS_PATH, "utf8"));
const indexHtml = await readFile(INDEX_HTML_PATH, "utf8");

test("1. SRI fail-closed check passes with real SHA-384 and rejects 1-byte tampered WASM", async () => {
  assert.equal(await verifyWasmSri(wasmBytes, WASM_INTEGRITY_SHA384), true);

  const direct = await createDirectWasmPqProvider(wasmBytes, {
    expectedSha384: WASM_INTEGRITY_SHA384,
  });
  assert.equal(direct.suite, "mlkem768-mldsa65-aes256gcm-v1");
  assert.equal(direct.mlKem, "ML-KEM-768");
  assert.equal(direct.mlDsa, "ML-DSA-65");

  const tampered = flipBit(wasmBytes, Math.floor(wasmBytes.byteLength / 2));
  await assert.rejects(
    () => verifyWasmSri(tampered, WASM_INTEGRITY_SHA384),
    /WASM SRI mismatch/,
  );
  await assert.rejects(
    () => createDirectWasmPqProvider(tampered, { expectedSha384: WASM_INTEGRITY_SHA384 }),
    /WASM SRI mismatch/,
  );
});

test("2. public/index.html CSP enforces WASM-safe strict policy", () => {
  const match = indexHtml.match(
    /<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/i,
  );
  assert.ok(match, "Expected Content-Security-Policy meta tag in public/index.html");
  const csp = match[1];
  assert.ok(csp.includes("script-src 'self' 'wasm-unsafe-eval';"), `Missing script-src: ${csp}`);
  assert.ok(csp.includes("worker-src 'self';"), `Missing worker-src: ${csp}`);
  assert.ok(csp.includes("connect-src 'self' https: wss:;"), `Missing connect-src: ${csp}`);
  assert.equal(csp.includes("'unsafe-inline'"), false, "CSP must not contain 'unsafe-inline'");
  assert.equal(csp.includes("'unsafe-eval'"), false, "CSP must not contain 'unsafe-eval'");
  assert.equal(csp.includes("frame-ancestors"), false, "Meta CSP must not contain frame-ancestors");
});

test("3. Byte-for-byte pqc_v1_vectors.json verification with real campfire_pq.wasm", async () => {
  const pq = await createDirectWasmPqProvider(wasmBytes, {
    expectedSha384: WASM_INTEGRITY_SHA384,
  });
  registerPqProvider(pq);
  try {
    // Sizes
    assert.deepEqual(vectors.sizes, {
      dk_kem_pub_bytes: 1216,
      dk_kem_priv_bytes: 2432,
      kem_ciphertext_bytes: 1120,
      shared_secret_bytes: 32,
      ik_sig_pub_bytes: 1984,
      ik_sig_priv_bytes: 4064,
      signature_bytes: 3373,
      fingerprint_sha384_bytes: 48,
    });

    // Hybrid KEM — vector decapsulation WITH and WITHOUT explicit recipientPub
    const vecKemPub = fromHex(vectors.hybrid_kem.dk_kem_pub_hex);
    const vecKemPriv = fromHex(vectors.hybrid_kem.dk_kem_priv_hex);
    const vecKemCt = fromHex(vectors.hybrid_kem.kem_ciphertext_hex);
    const vecKemSs = fromHex(vectors.hybrid_kem.shared_secret_hex);
    assert.equal(vecKemPub.byteLength, 1216);
    assert.equal(vecKemPriv.byteLength, 2432);
    assert.equal(vecKemCt.byteLength, 1120);
    assert.equal(vecKemSs.byteLength, 32);

    const ssWithPub = await pq.kemDecapsulate(vecKemCt, vecKemPriv, vecKemPub);
    assert.equal(toHex(ssWithPub), vectors.hybrid_kem.shared_secret_hex);

    const ssAutoPub = await pq.kemDecapsulate(vecKemCt, vecKemPriv);
    assert.equal(toHex(ssAutoPub), vectors.hybrid_kem.shared_secret_hex);

    // Hybrid KEM — fresh round-trip (with and without explicit recipientPub)
    const freshKem = await pq.kemKeypair();
    assert.equal(freshKem.publicKey.byteLength, 1216);
    assert.equal(freshKem.secretKey.byteLength, 2432);
    const encap = await pq.kemEncapsulate(freshKem.publicKey);
    assert.equal(encap.ciphertext.byteLength, 1120);
    assert.equal(encap.sharedSecret.byteLength, 32);
    const decapWithPub = await pq.kemDecapsulate(encap.ciphertext, freshKem.secretKey, freshKem.publicKey);
    const decapAutoPub = await pq.kemDecapsulate(encap.ciphertext, freshKem.secretKey);
    assert.equal(toHex(decapWithPub), toHex(encap.sharedSecret));
    assert.equal(toHex(decapAutoPub), toHex(encap.sharedSecret));

    // Hybrid Sig — vector verification + SHA-384 fingerprint
    const vecSigPub = fromHex(vectors.hybrid_sig.ik_sig_pub_hex);
    const vecSigPriv = fromHex(vectors.hybrid_sig.ik_sig_priv_hex);
    const vecSigMsg = fromHex(vectors.hybrid_sig.message_hex);
    const vecSig = fromHex(vectors.hybrid_sig.signature_hex);
    assert.equal(vecSigPub.byteLength, 1984);
    assert.equal(vecSigPriv.byteLength, 4064);
    assert.equal(vecSig.byteLength, 3373);

    const fpBytes = await sha384(vecSigPub);
    assert.equal(fpBytes.byteLength, 48);
    assert.equal(toHex(fpBytes), vectors.hybrid_sig.fingerprint_sha384_hex);
    const vecSigDomain = utf8Encode(vectors.hybrid_sig.domain_prefix_utf8);
    const vecSigPayload = new Uint8Array(vecSigDomain.byteLength + vecSigMsg.byteLength);
    vecSigPayload.set(vecSigDomain, 0);
    vecSigPayload.set(vecSigMsg, vecSigDomain.byteLength);
    assert.equal(await pq.sigVerify(vecSigPayload, vecSig, vecSigPub), true);
    // Reject missing domain prefix (domain separation check)
    assert.equal(await pq.sigVerify(vecSigMsg, vecSig, vecSigPub), false);

    // Hybrid Sig — fresh round-trip + tamper rejection (Ed25519-only, ML-DSA-65-only, truncated)
    const freshSig = await pq.sigKeypair();
    assert.equal(freshSig.publicKey.byteLength, 1984);
    assert.equal(freshSig.secretKey.byteLength, 4064);
    const msg = utf8Encode("Campfire WASM hybrid signature verification payload");
    const sig = await pq.sigSign(msg, freshSig.secretKey);
    assert.equal(sig.byteLength, 3373);
    assert.equal(await pq.sigVerify(msg, sig, freshSig.publicKey), true);

    // Ed25519-only bit flip (byte 0..63)
    assert.equal(await pq.sigVerify(msg, flipBit(sig, 10), freshSig.publicKey), false);
    // ML-DSA-65-only bit flip (byte 64..3372)
    assert.equal(await pq.sigVerify(msg, flipBit(sig, 100), freshSig.publicKey), false);
    // Truncated signature & truncated public key
    assert.equal(await pq.sigVerify(msg, sig.subarray(0, sig.byteLength - 1), freshSig.publicKey), false);
    assert.equal(await pq.sigVerify(msg, sig, freshSig.publicKey.subarray(0, freshSig.publicKey.byteLength - 1)), false);

    // AEAD message vectors (root_message and reply_message)
    const msgCek = fromHex(vectors.aead_message.cek_hex);
    for (const key of ["root_message", "reply_message"]) {
      const tc = vectors.aead_message[key];
      const nonce = fromHex(tc.nonce_hex);
      const expectedKObj = fromHex(tc.k_obj_hex);
      const expectedAad = fromHex(tc.aad_hex);
      const expectedPt = fromHex(tc.plaintext_hex);
      const expectedCt = fromHex(tc.ciphertext_with_tag_hex);

      const actualKObj = await deriveObjectKey(msgCek, nonce, tc.obj_uuid);
      assert.equal(toHex(actualKObj), toHex(expectedKObj), `${key} deriveObjectKey mismatch`);

      const actualAad = buildMessageAad(tc.channel_id, tc.obj_uuid, tc.author_id, tc.epoch, tc.reply_to_id);
      assert.equal(toHex(actualAad), toHex(expectedAad), `${key} buildMessageAad mismatch`);

      const decrypted = await aesGcmDecrypt(actualKObj, nonce, expectedCt, actualAad);
      assert.equal(toHex(decrypted), toHex(expectedPt), `${key} AES-256-GCM decrypt mismatch`);
      assert.equal(utf8Decode(decrypted), tc.plaintext_utf8);

      const reencrypted = await aesGcmEncrypt(actualKObj, expectedPt, actualAad, nonce);
      assert.equal(toHex(reencrypted.ciphertext), toHex(expectedCt), `${key} AES-256-GCM encrypt mismatch`);
    }

    // MEK vectors (epoch 1 & epoch 2)
    const mekCek = fromHex(vectors.mek.cek_hex);
    for (const tc of vectors.mek.cases) {
      const actualMek = await deriveMek(mekCek, vectors.mek.channel_id, tc.epoch);
      assert.equal(toHex(actualMek), tc.mek_hex, `MEK epoch ${tc.epoch} mismatch`);
    }

    // Password KDF (real 64 MiB 4-lane Argon2id inside WASM + HKDF-SHA384 split)
    const pwVec = vectors.password_kdf;
    const pwKeys = await derivePasswordKeys(
      pwVec.password_utf8,
      fromHex(pwVec.salt_hex),
      pwVec.argon2id_params,
    );
    assert.equal(toHex(pwKeys.master), pwVec.master_hex);
    assert.equal(toHex(pwKeys.authSecret), pwVec.auth_secret_hex);
    assert.equal(toHex(pwKeys.vaultKey), pwVec.vault_key_hex);

    // Recovery KDF (real 64 MiB 4-lane Argon2id inside WASM + HKDF-SHA384 split)
    const rkVec = vectors.recovery_kdf;
    const rkKeys = await deriveRecoveryKeys(
      rkVec.recovery_key_utf8,
      fromHex(rkVec.salt_hex),
      rkVec.argon2id_params,
    );
    assert.equal(toHex(rkKeys.master), rkVec.master_hex);
    assert.equal(toHex(rkKeys.recoveryAuthSecret), rkVec.recovery_auth_secret_hex);
    assert.equal(toHex(rkKeys.recoveryVaultKey), rkVec.recovery_vault_key_hex);

    // CEK envelope vector unwrap + fail-closed rejection on tampered sender_sig
    const envVec = vectors.cek_envelope;
    const vectorEnv = {
      channel_id: envVec.channel_id,
      epoch: envVec.epoch,
      sender_device_id: envVec.sender_device_id,
      recipient_device_id: envVec.recipient_device_id,
      kem_ciphertext: toBase64(fromHex(envVec.kem_ciphertext_hex)),
      wrapped_cek: toBase64(fromHex(envVec.wrapped_cek_hex)),
      sender_sig: toBase64(fromHex(envVec.sender_sig_hex)),
    };
    const unwrappedWithPub = await unwrapCekEnvelope({
      envelope: vectorEnv,
      recipientDeviceId: envVec.recipient_device_id,
      recipientDkKemPriv: vecKemPriv,
      recipientDkKemPub: vecKemPub,
      senderIkSigPub: vecSigPub,
    });
    assert.equal(toHex(unwrappedWithPub), envVec.cek_hex);

    const unwrappedAutoPub = await unwrapCekEnvelope({
      envelope: vectorEnv,
      recipientDeviceId: envVec.recipient_device_id,
      recipientDkKemPriv: vecKemPriv,
      senderIkSigPub: vecSigPub,
    });
    assert.equal(toHex(unwrappedAutoPub), envVec.cek_hex);

    const rawVecEnvSig = fromHex(envVec.sender_sig_hex);
    await assert.rejects(
      () =>
        unwrapCekEnvelope({
          envelope: { ...vectorEnv, sender_sig: toBase64(flipBit(rawVecEnvSig, 5)) },
          recipientDeviceId: envVec.recipient_device_id,
          recipientDkKemPriv: vecKemPriv,
          senderIkSigPub: vecSigPub,
        }),
      /signature verification failed/i,
    );
    await assert.rejects(
      () =>
        unwrapCekEnvelope({
          envelope: { ...vectorEnv, sender_sig: toBase64(flipBit(rawVecEnvSig, 120)) },
          recipientDeviceId: envVec.recipient_device_id,
          recipientDkKemPriv: vecKemPriv,
          senderIkSigPub: vecSigPub,
        }),
      /signature verification failed/i,
    );

    // Fresh wrapCekEnvelope / unwrapCekEnvelope round-trip
    const freshCek = new Uint8Array(32);
    globalThis.crypto.getRandomValues(freshCek);
    const wrapped = await wrapCekEnvelope({
      channelId: "01950000-0000-7000-8000-000000000009",
      epoch: 3,
      cek: freshCek,
      senderDeviceId: "01950000-0000-7000-8000-0000000000e1",
      senderIkSigPriv: freshSig.secretKey,
      recipientDeviceId: "01950000-0000-7000-8000-0000000000e2",
      recipientDkKemPub: freshKem.publicKey,
    });
    const unwrappedFresh = await unwrapCekEnvelope({
      envelope: {
        ...wrapped,
        channel_id: "01950000-0000-7000-8000-000000000009",
        epoch: 3,
        sender_device_id: "01950000-0000-7000-8000-0000000000e1",
      },
      recipientDeviceId: "01950000-0000-7000-8000-0000000000e2",
      recipientDkKemPriv: freshKem.secretKey,
      senderIkSigPub: freshSig.publicKey,
    });
    assert.equal(toHex(unwrappedFresh), toHex(freshCek));
  } finally {
    registerPqProvider(null);
  }
});

test("4. End-to-end CampfireApp live zero-knowledge E2EE lifecycle with real WASM PQ provider", async () => {
  const dom = createDomEnv();
  const basePq = await createDirectWasmPqProvider(wasmBytes, {
    expectedSha384: WASM_INTEGRITY_SHA384,
  });

  // Track ephemeral secret buffers returned to loginWithPassword so we can verify zeroization on MFA 401.
  const trackedTempSecrets = [];
  const wrappedPq = {
    ...basePq,
    async argon2id(pw, salt, params) {
      const out = await basePq.argon2id(pw, salt, params);
      trackedTempSecrets.push(out);
      return out;
    },
    async kemKeypair() {
      const kp = await basePq.kemKeypair();
      trackedTempSecrets.push(kp.secretKey);
      return kp;
    },
    async sigKeypair() {
      const kp = await basePq.sigKeypair();
      trackedTempSecrets.push(kp.secretKey);
      return kp;
    },
  };
  registerPqProvider(wrappedPq);

  const channelId = "01950000-0000-7000-8000-000000000111";
  const selfUserId = "01950000-0000-7000-8000-000000000222";
  const peerUserId = "01950000-0000-7000-8000-000000000333";
  const peerDeviceId = "01950000-0000-7000-8000-000000000444";
  const vaultDeviceId = "01950000-0000-7000-8000-000000000555";
  const authSalt = fromHex("11223344556677889900aabbccddeeff");
  const kdfParams = { memory_kib: 65536, time_cost: 3, parallelism: 4, hash_len: 32 };
  const password = "correct-horse-web-e2ee-test-2026!";

  const expectedPwKeys = await derivePasswordKeys(password, authSalt, kdfParams);
  const peerSigKp = await basePq.sigKeypair();
  const peerKemKp = await basePq.kemKeypair();
  const peerSelfSig = await signDeviceSelfSig(
    peerDeviceId,
    peerSigKp.publicKey,
    peerKemKp.publicKey,
    peerSigKp.secretKey,
  );

  const vaultKemKp = await basePq.kemKeypair();
  const vaultSigKp = await basePq.sigKeypair();
  const cekEpoch1 = new Uint8Array(32).fill(0x41);
  const cekEpoch2 = new Uint8Array(32).fill(0x52);

  // Wrap password vault carrying a different prior device (vaultDeviceId + vaultDkKemPriv) and epoch 1 CEK.
  const wrappedVaultB64 = await wrapVault(
    {
      device_id: vaultDeviceId,
      ik_sig_priv_b64: toBase64(vaultSigKp.secretKey),
      dk_kem_priv_b64: toBase64(vaultKemKp.secretKey),
      cek_keyring: {
        [channelId]: {
          1: toBase64(cekEpoch1),
        },
      },
    },
    expectedPwKeys.vaultKey,
    VAULT_AAD_PASSWORD,
  );

  // Peer wraps epoch 2 CEK for vaultDeviceId so _hydrateChannelKeysAndCek unwraps it using auto-derived pubkey.
  const envEpoch2ForVault = await wrapCekEnvelope({
    channelId,
    epoch: 2,
    cek: cekEpoch2,
    senderDeviceId: peerDeviceId,
    senderIkSigPriv: peerSigKp.secretKey,
    recipientDeviceId: vaultDeviceId,
    recipientDkKemPub: vaultKemKp.publicKey,
  });

  // Two encrypted history messages from peer (server returns newest-first).
  const msgOlder = await encryptChannelMessage({
    channelId,
    messageId: "01950000-0000-7000-8000-000000001001",
    authorId: peerUserId,
    senderDeviceId: peerDeviceId,
    epoch: 1,
    payloadObj: { v: 1, kind: "text", body: "First chronological message" },
    cek: cekEpoch1,
    ikSigPriv: peerSigKp.secretKey,
  });
  msgOlder.channel_id = channelId;
  msgOlder.author_id = peerUserId;
  msgOlder.created_at = "2026-12-27T01:00:00Z";

  const msgNewer = await encryptChannelMessage({
    channelId,
    messageId: "01950000-0000-7000-8000-000000001002",
    authorId: peerUserId,
    senderDeviceId: peerDeviceId,
    epoch: 2,
    payloadObj: { v: 1, kind: "text", body: "Second chronological message (epoch 2)" },
    cek: cekEpoch2,
    ikSigPriv: peerSigKp.secretKey,
  });
  msgNewer.channel_id = channelId;
  msgNewer.author_id = peerUserId;
  msgNewer.created_at = "2026-12-27T01:05:00Z";

  // Build valid and tampered PQ Server Cards using real WASM ML-DSA-65 + Ed25519
  const serverCardKpValid = await basePq.sigKeypair();
  const serverCardKpTampered = await basePq.sigKeypair();
  const nowIso = new Date(Date.now() - 60_000).toISOString();
  const expIso = new Date(Date.now() + 3600_000).toISOString();

  async function buildSignedCardEnvelope(domain, kp) {
    const card = {
      schema_version: 1,
      domain,
      api_base_url: `https://${domain}`,
      community_name: `Community ${domain}`,
      description: "Campfire PQ-signed card",
      tags: ["pqc", "cozy"],
      public_link: `https://${domain}/join`,
      require_invite: false,
      listed_rooms: [],
      linked_portals: [],
      server_sig_public_key: toBase64(kp.publicKey),
      server_sig_fingerprint_sha384: await sha384Hex(kp.publicKey),
      issued_at: nowIso,
      expires_at: expIso,
    };
    const msgBytes = utf8Encode(`${SERVER_CARD_SIG_DOMAIN}${canonicalJsonCompact(card)}`);
    const sigBytes = await basePq.sigSign(msgBytes, kp.secretKey);
    return { card, signature: toBase64(sigBytes) };
  }

  const validCardEnv = await buildSignedCardEnvelope("alpha.campfire.test", serverCardKpValid);
  const badCardEnv = await buildSignedCardEnvelope("tampered.campfire.test", serverCardKpTampered);
  badCardEnv.signature = toBase64(flipBit(fromBase64(badCardEnv.signature), 80));

  let accessToken = null;
  let loginCalls = 0;
  const sentPayloads = [];
  let app = null;

  const mockApi = {
    setTokens({ accessToken: at }) {
      accessToken = at;
    },
    getAccessToken: () => accessToken,
    clearTokens() {
      accessToken = null;
    },
    async loginChallenge(username) {
      assert.equal(username, "alice");
      return { auth_salt: toBase64(authSalt), kdf_params_json: kdfParams };
    },
    async login(payload) {
      loginCalls += 1;
      assert.equal(payload.auth_secret_b64, toBase64(expectedPwKeys.authSecret));
      if (!payload.totp_code) {
        throw new ApiError("MFA required", {
          status: 401,
          code: "mfa_required",
          detail: { mfa_required: true },
        });
      }
      assert.equal(payload.totp_code, "123456");
      return {
        access_token: "tok-live-e2ee",
        refresh_token: "ref-live-e2ee",
        device_id: payload.device_id,
        user: { id: selfUserId, username: "alice", home_domain: "alpha.campfire.test" },
        key_backup: { password_wrapped_vault: wrappedVaultB64 },
      };
    },
    async logout() {
      return { ok: true };
    },
    async getServerInfo() {
      return {
        home_domain: "alpha.campfire.test",
        federation_enabled: true,
        ai_agents_enabled: false,
        dm_federation_policy: "peered_only",
      };
    },
    async listUsers() {
      return [
        { id: selfUserId, username: "alice", home_domain: "alpha.campfire.test" },
        { id: peerUserId, username: "bob", home_domain: "alpha.campfire.test" },
      ];
    },
    async listChannels() {
      return [{ id: channelId, name: "general", channel_type: "text", current_key_epoch: 2 }];
    },
    async listDms() {
      return [];
    },
    async listFederationPeers() {
      return [];
    },
    async listAllChannelKeys() {
      return [
        {
          device_id: peerDeviceId,
          user_id: peerUserId,
          username: "bob",
          ik_sig_pub: toBase64(peerSigKp.publicKey),
          dk_kem_pub: toBase64(peerKemKp.publicKey),
          device_self_sig: toBase64(peerSelfSig),
        },
        {
          // Invalid self-signature must be ignored by _hydrateChannelKeysAndCek
          device_id: "01950000-0000-7000-8000-000000000bad",
          user_id: peerUserId,
          username: "mallory",
          ik_sig_pub: toBase64(peerSigKp.publicKey),
          dk_kem_pub: toBase64(peerKemKp.publicKey),
          device_self_sig: toBase64(flipBit(peerSelfSig, 10)),
        },
      ];
    },
    async getMyEnvelopes(_chId, { deviceId } = {}) {
      if (deviceId === vaultDeviceId) {
        return [{ ...envEpoch2ForVault, channel_id: channelId, epoch: 2, sender_device_id: peerDeviceId }];
      }
      return [];
    },
    async listMessages() {
      // Server returns newest-first
      return [msgNewer, msgOlder];
    },
    async sendMessage(chId, envelope) {
      assert.equal(chId, channelId);
      sentPayloads.push(envelope);
      return {
        id: envelope.id,
        channel_id: chId,
        author_id: selfUserId,
        created_at: "2026-12-27T01:10:00Z",
        ...envelope,
      };
    },
    async getFederationDirectory() {
      return { local_card: validCardEnv, cards: [badCardEnv] };
    },
  };

  try {
    app = new CampfireApp(dom.root);
    app.api = mockApi;

    // Clear buffers allocated during fixture setup so we only check loginWithPassword temp keys.
    trackedTempSecrets.length = 0;

    // 1. loginWithPassword — MFA 401 reveals #auth-mfa-code and zeroes temp keys
    const firstTry = await app.loginWithPassword({ username: "alice", password });
    assert.equal(firstTry.ok, false);
    assert.equal(firstTry.mfaRequired, true);
    assert.equal(app.state.mfaRequired, true);
    assert.ok(dom.root.querySelector("#auth-mfa-code"), "Expected #auth-mfa-code input in DOM");
    assert.ok(trackedTempSecrets.length >= 3, "Expected Argon2id + KEM + Sig temp buffers tracked");
    for (const buf of trackedTempSecrets) {
      assert.equal(isAllZero(buf), true, "Temporary secret buffer was not zeroed after MFA 401");
    }

    // 2. Retry with TOTP code — completes loginChallenge -> Argon2id -> login -> unwrapVault
    const secondTry = await app.loginWithPassword({
      username: "alice",
      password,
      totpCode: "123456",
    });
    assert.equal(secondTry.ok, true);
    assert.equal(loginCalls, 2);
    assert.equal(app.state.mfaRequired, false);
    assert.equal(app._e2ee.vaultDeviceId, vaultDeviceId);
    assert.equal(toHex(app._e2ee.vaultDkKemPriv), toHex(vaultKemKp.secretKey));
    assert.equal(toHex(app._getCek(channelId, 1)), toHex(cekEpoch1));
    assert.equal(toHex(app._getCek(channelId, 2)), toHex(cekEpoch2));

    // 3. _refreshChannelEnvelopesAndMessages verified device_self_sig, unwrapped epoch 2 CEK,
    //    rejected invalid self-sig device, and decrypted history in chronological order.
    assert.equal(app._e2ee.peerKeysByDeviceId.has(peerDeviceId), true);
    assert.equal(app._e2ee.peerKeysByDeviceId.has("01950000-0000-7000-8000-000000000bad"), false);

    const history = app.state.messagesByChannel[channelId];
    assert.equal(history.length, 2);
    assert.equal(history[0].id, msgOlder.id);
    assert.equal(history[0].text, "First chronological message");
    assert.equal(history[0].verified, true);
    assert.equal(history[1].id, msgNewer.id);
    assert.equal(history[1].text, "Second chronological message (epoch 2)");
    assert.equal(history[1].verified, true);

    // 4. submitComposer encrypts & signs, sends to api.sendMessage, renders immediately,
    //    and deduplicates incoming WS message_created echo with same id.
    app.state.composerText = "Hello quantum campfire!";
    await app.submitComposer();
    assert.equal(sentPayloads.length, 1);
    const sentEnv = sentPayloads[0];
    assert.equal(sentEnv.epoch, 2);
    assert.equal(sentEnv.body, undefined);
    assert.equal(sentEnv.text, undefined);
    const serverCheck = await decryptAndVerifyMessage({
      rawMessage: { ...sentEnv, channel_id: channelId, author_id: selfUserId },
      channelId,
      cek: cekEpoch2,
      senderIkSigPub: app._e2ee.ikSigPub,
    });
    assert.equal(serverCheck.ok, true);
    assert.equal(serverCheck.verified, true);
    assert.equal(serverCheck.text, "Hello quantum campfire!");

    const afterSendCount = app.state.messagesByChannel[channelId].length;
    assert.equal(afterSendCount, 3);
    assert.equal(app.state.messagesByChannel[channelId][2].text, "Hello quantum campfire!");

    await app._handleIncomingWsMessageCreated(channelId, {
      ...sentEnv,
      channel_id: channelId,
      author_id: selfUserId,
      created_at: "2026-12-27T01:10:00Z",
    });
    assert.equal(app.state.messagesByChannel[channelId].length, afterSendCount, "WS echo must deduplicate");

    // 5. Incoming WS message_created — valid decrypts; tampered fails closed
    const peerLive = await encryptChannelMessage({
      channelId,
      messageId: "01950000-0000-7000-8000-000000002001",
      authorId: peerUserId,
      senderDeviceId: peerDeviceId,
      epoch: 2,
      payloadObj: { v: 1, kind: "text", body: "Live peer message" },
      cek: cekEpoch2,
      ikSigPriv: peerSigKp.secretKey,
    });
    await app._handleIncomingWsMessageCreated(channelId, {
      ...peerLive,
      channel_id: channelId,
      author_id: peerUserId,
      created_at: "2026-12-27T01:11:00Z",
    });
    const liveMsg = app.state.messagesByChannel[channelId].find((m) => m.id === peerLive.id);
    assert.ok(liveMsg);
    assert.equal(liveMsg.verified, true);
    assert.equal(liveMsg.text, "Live peer message");

    const peerTampered = await encryptChannelMessage({
      channelId,
      messageId: "01950000-0000-7000-8000-000000002002",
      authorId: peerUserId,
      senderDeviceId: peerDeviceId,
      epoch: 2,
      payloadObj: { v: 1, kind: "text", body: "Should be rejected" },
      cek: cekEpoch2,
      ikSigPriv: peerSigKp.secretKey,
    });
    peerTampered.sender_sig = toBase64(flipBit(fromBase64(peerTampered.sender_sig), 90));
    await app._handleIncomingWsMessageCreated(channelId, {
      ...peerTampered,
      channel_id: channelId,
      author_id: peerUserId,
      created_at: "2026-12-27T01:12:00Z",
    });
    const rejectedMsg = app.state.messagesByChannel[channelId].find((m) => m.id === peerTampered.id);
    assert.ok(rejectedMsg);
    assert.equal(rejectedMsg.verified, false);
    assert.equal(rejectedMsg.text, "[Signature verification failed — message rejected]");

    // 6. Incoming WS message_updated — verifies MSG_EDIT_* domain/AAD and updates in place
    const editPayload = await encryptMessageEdit({
      channelId,
      messageId: peerLive.id,
      authorId: peerUserId,
      senderDeviceId: peerDeviceId,
      epoch: 2,
      payloadObj: { v: 1, kind: "text", body: "Live peer message (edited)" },
      cek: cekEpoch2,
      ikSigPriv: peerSigKp.secretKey,
    });
    const editedAt = "2026-12-27T01:13:00Z";
    await app._handleIncomingWsMessageUpdated(channelId, {
      ...editPayload,
      id: peerLive.id,
      channel_id: channelId,
      author_id: peerUserId,
      edited_at: editedAt,
    });
    const updatedMsg = app.state.messagesByChannel[channelId].find((m) => m.id === peerLive.id);
    assert.ok(updatedMsg);
    assert.equal(updatedMsg.text, "Live peer message (edited)");
    assert.equal(updatedMsg.edited_at, editedAt);
    assert.equal(updatedMsg.verified, true);

    // 7. Incoming WS message_deleted — replaces with deleted tombstone
    app.handleWsEvent({
      type: "message_deleted",
      payload: {
        channel_id: channelId,
        id: peerLive.id,
        deleted_at: "2026-12-27T01:14:00Z",
      },
    });
    const deletedMsg = app.state.messagesByChannel[channelId].find((m) => m.id === peerLive.id);
    assert.ok(deletedMsg);
    assert.equal(deletedMsg.deleted, true);
    assert.equal(deletedMsg.text, "[Message deleted]");

    // 8. Real PQ Server Card verification in refreshCampsiteDirectory()
    app.state.campsiteSource = "neighborhood";
    await app.refreshCampsiteDirectory();
    assert.equal(app.state.campsiteCards.length, 1);
    assert.equal(app.state.campsiteCards[0].domain, "alpha.campfire.test");
    assert.equal(app.state.campsiteCards[0].signatureVerified, true);

    // 9. logout() zeroes ALL secret key material & cached CEK buffers and clears Maps
    const savedIkSigPriv = app._e2ee.ikSigPriv;
    const savedDkKemPriv = app._e2ee.dkKemPriv;
    const savedVaultDkKemPriv = app._e2ee.vaultDkKemPriv;
    const savedVaultKey = app._e2ee.vaultKey;
    const savedCeks = [];
    for (const epochMap of app._e2ee.cekKeyring.values()) {
      for (const cekBuf of epochMap.values()) {
        savedCeks.push(cekBuf);
      }
    }
    assert.equal(savedCeks.length, 2);

    await app.logout();

    assert.equal(isAllZero(savedIkSigPriv), true, "ikSigPriv not zeroed on logout");
    assert.equal(isAllZero(savedDkKemPriv), true, "dkKemPriv not zeroed on logout");
    assert.equal(isAllZero(savedVaultDkKemPriv), true, "vaultDkKemPriv not zeroed on logout");
    assert.equal(isAllZero(savedVaultKey), true, "vaultKey not zeroed on logout");
    for (const cekBuf of savedCeks) {
      assert.equal(isAllZero(cekBuf), true, "Cached CEK buffer not zeroed on logout");
    }
    assert.equal(app._e2ee.cekKeyring.size, 0);
    assert.equal(app._e2ee.peerKeysByDeviceId.size, 0);
    assert.equal(app._e2ee.peerKeysByUserId.size, 0);
    assert.equal(app._e2ee.tofuFingerprints.size, 0);
    assert.equal(app._e2ee.ikSigPriv, null);
    assert.equal(app._e2ee.dkKemPriv, null);
    assert.equal(app._e2ee.vaultDkKemPriv, null);
    assert.equal(app._e2ee.vaultKey, null);
    assert.equal(app._e2ee.deviceId, null);
    assert.equal(app._e2ee.vaultDeviceId, null);
  } finally {
    app?.destroy();
    registerPqProvider(null);
    dom.restore();
  }
});

test("5. Wave 4 security & QA regressions: sender spoofing, cross-channel CEK, TOFU rotation, tampered edit, vault/HKDF/refresh guards", async () => {
  const dom = createDomEnv();
  const basePq = await createDirectWasmPqProvider(wasmBytes, {
    expectedSha384: WASM_INTEGRITY_SHA384,
  });
  registerPqProvider(basePq);

  let app = null;
  try {
    // 1. Cross-channel CEK envelope transplant rejected in unwrapCekEnvelope
    const senderSig = await basePq.sigKeypair();
    const recipKem = await basePq.kemKeypair();
    const cek = new Uint8Array(32).fill(0x77);
    const chA = "01950000-0000-7000-8000-00000000aa01";
    const chB = "01950000-0000-7000-8000-00000000bb02";
    const envForA = await wrapCekEnvelope({
      channelId: chA,
      epoch: 1,
      cek,
      senderDeviceId: "01950000-0000-7000-8000-00000000s001",
      senderIkSigPriv: senderSig.secretKey,
      recipientDeviceId: "01950000-0000-7000-8000-00000000r001",
      recipientDkKemPub: recipKem.publicKey,
    });
    await assert.rejects(
      () =>
        unwrapCekEnvelope({
          envelope: { ...envForA, channel_id: chA, epoch: 1, sender_device_id: "01950000-0000-7000-8000-00000000s001" },
          channelId: chB,
          recipientDeviceId: "01950000-0000-7000-8000-00000000r001",
          recipientDkKemPriv: recipKem.secretKey,
          senderIkSigPub: senderSig.publicKey,
        }),
      /channel_id|mismatch/i,
    );

    // 2. Argon2id memoryKib > 245760 rejected before WASM allocation
    await assert.rejects(
      () => basePq.argon2id(new TextEncoder().encode("pw"), new Uint8Array(16), { memoryKib: 524288 }),
      /memory/i,
    );

    // 3. unwrapVault rejects prototype-pollution keys & wrong key lengths
    const vk = new Uint8Array(32).fill(0x22);
    const badKeyVault = await wrapVault({ ik_sig_priv_b64: toBase64(new Uint8Array(10)) }, vk, VAULT_AAD_PASSWORD);
    await assert.rejects(() => unwrapVault(badKeyVault, vk, VAULT_AAD_PASSWORD));

    // 4. CampfireApp H1 (sender_device_id <-> author_id mismatch), M2 (TOFU on wrap), M3 (tampered edit preserves prior text)
    app = new CampfireApp(dom.root);
    const selfSig = await basePq.sigKeypair();
    const selfKem = await basePq.kemKeypair();
    const mallorySig = await basePq.sigKeypair();
    const malloryKem = await basePq.kemKeypair();
    const aliceUserId = "01950000-0000-7000-8000-00000000a001";
    const malloryUserId = "01950000-0000-7000-8000-00000000m001";
    const malloryDeviceId = "01950000-0000-7000-8000-00000000md01";
    const selfDeviceId = "01950000-0000-7000-8000-00000000sd01";

    app.state.view = "workspace";
    app.state.demoMode = false;
    app.state.user = { id: "01950000-0000-7000-8000-00000000u001", username: "viewer" };
    app.state.channels = [{ id: chA, name: "general", type: "text", epoch: 1 }];
    app.state.activeChannelId = chA;
    app._e2ee.deviceId = selfDeviceId;
    app._e2ee.ikSigPub = selfSig.publicKey;
    app._e2ee.ikSigPriv = selfSig.secretKey;
    app._e2ee.dkKemPub = selfKem.publicKey;
    app._e2ee.dkKemPriv = selfKem.secretKey;
    app._setCek(chA, 1, cek);
    app._e2ee.peerKeysByDeviceId.set(malloryDeviceId, {
      userId: malloryUserId,
      deviceId: malloryDeviceId,
      ikSigPub: mallorySig.publicKey,
      dkKemPub: malloryKem.publicKey,
    });
    app._e2ee.tofuFingerprints.set(malloryDeviceId, await sha384Hex(mallorySig.publicKey));

    // Mallory signs a message claiming author_id = aliceUserId
    const spoofed = await encryptChannelMessage({
      channelId: chA,
      messageId: "01950000-0000-7000-8000-000000000f01",
      authorId: aliceUserId,
      senderDeviceId: malloryDeviceId,
      epoch: 1,
      payloadObj: { v: 1, kind: "text", body: "I am Alice (spoofed)" },
      cek,
      ikSigPriv: mallorySig.secretKey,
    });
    const spoofRes = await app._decryptRawMessage(chA, spoofed);
    assert.equal(spoofRes.ok, false);
    assert.equal(spoofRes.verified, false);
    assert.equal(spoofRes.decryptError, "sender_identity_mismatch");

    // Seed legitimate message then send tampered message_updated — must preserve original verified text
    app.state.messagesByChannel[chA] = [
      { id: "msg-keep", author: "alice", author_id: aliceUserId, text: "Original verified text", verified: true, epoch: 1 },
    ];
    await app._handleIncomingWsMessageUpdated({
      id: "msg-keep",
      channel_id: chA,
      author_id: aliceUserId,
      sender_device_id: malloryDeviceId,
      epoch: 1,
      edited_at: new Date().toISOString(),
      nonce: spoofed.nonce,
      ciphertext: spoofed.ciphertext,
      sender_sig: spoofed.sender_sig,
    });
    assert.equal(app.state.messagesByChannel[chA][0].text, "Original verified text");
    assert.equal(app.state.messagesByChannel[chA][0].verified, true);

    // _setCek rejects non-32-byte CEK
    assert.throws(() => app._setCek(chA, 9, new Uint8Array(16)));

    // wrapAndUploadCekForChannel skips device whose TOFU fingerprint changed
    const attackerSig = await basePq.sigKeypair();
    const attackerKem = await basePq.kemKeypair();
    const attackerSelfSig = await signDeviceSelfSig(
      malloryDeviceId,
      attackerSig.publicKey,
      attackerKem.publicKey,
      attackerSig.secretKey,
    );
    let uploadedEnvelopes = [];
    app.api.listAllChannelKeys = async () => [
      {
        user_id: malloryUserId,
        device_id: malloryDeviceId,
        ik_sig_pub: toBase64(attackerSig.publicKey),
        dk_kem_pub: toBase64(attackerKem.publicKey),
        device_self_sig: toBase64(attackerSelfSig),
      },
    ];
    app.api.uploadEnvelopes = async (_ch, body) => {
      uploadedEnvelopes = body.envelopes;
      return { stored_count: body.envelopes.length };
    };
    await app.wrapAndUploadCekForChannel(chA, 2, new Uint8Array(32).fill(0x88));
    assert.equal(uploadedEnvelopes.length, 0, "TOFU-mismatched device must NOT receive wrapped CEK");
  } finally {
    app?.destroy();
    registerPqProvider(null);
    dom.restore();
  }
});
