import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { CampfireApiClient } from "../src/api.js";
import {
  CampfireApp,
  formatEmberTierLabel,
  normalizeEmberTier,
  normalizeTrace,
} from "../src/app.js";
import {
  fromBase64,
  generateAesKeyBytes,
  hmacSha384,
  PQC_SUITE_VERSION,
  registerPqProvider,
  sha384Hex,
  toBase64,
  utf8Decode,
  utf8Encode,
  verifyHmacSha384,
} from "../src/crypto.js";
import {
  buildTraceBlobAad,
  buildTraceMetaAad,
  decryptTraceBlob,
  encryptAndSignTrace,
  TRACE_AUDIO_MAX_DURATION_MS,
  TRACE_BLOB_AAD_PREFIX,
  TRACE_META_AAD_PREFIX,
  TRACE_SIG_DOMAIN,
  verifyAndDecryptTraceMeta,
} from "../src/e2ee_protocol.js";
import { KNOWN_WS_EVENTS, PHASE10_WAVE3_WS_EVENTS } from "../src/ws.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");

function makeTestPqProvider(tracker = null) {
  return {
    suite: PQC_SUITE_VERSION,
    mlKem: "ML-KEM-768",
    mlDsa: "ML-DSA-65",
    kemKeypair: async () => ({
      publicKey: new Uint8Array(1216).fill(1),
      secretKey: new Uint8Array(2432).fill(2),
    }),
    kemEncapsulate: async () => ({
      ciphertext: new Uint8Array(1088).fill(3),
      sharedSecret: new Uint8Array(32).fill(4),
    }),
    kemDecapsulate: async () => new Uint8Array(32).fill(4),
    sigKeypair: async () => {
      const secret = await generateAesKeyBytes();
      return { publicKey: new Uint8Array(secret), secretKey: new Uint8Array(secret) };
    },
    sigSign: async (message, secretKey) => {
      if (tracker) tracker.signed.push(new Uint8Array(message));
      return hmacSha384(secretKey, message);
    },
    sigVerify: async (message, signature, publicKey) => {
      if (tracker) tracker.verified.push(new Uint8Array(message));
      if (signature.byteLength !== 48) return false;
      return verifyHmacSha384(publicKey, message, signature);
    },
  };
}

function createMinimalDomEnv() {
  class FakeNode {
    constructor(tag = "#text", text = "") {
      this.tagName = tag.toUpperCase();
      this.nodeType = tag === "#text" ? 3 : tag === "#fragment" ? 11 : 1;
      this.textContent = text;
      this.childNodes = [];
      this.attrs = new Map();
      this.className = "";
      this.listeners = new Map();
      this.disabled = false;
      this.checked = false;
      this.value = "";
      this.style = { setProperty() {} };
    }
    get firstChild() {
      return this.childNodes[0] ?? null;
    }
    appendChild(child) {
      if (child.nodeType === 11) {
        for (const c of [...child.childNodes]) this.childNodes.push(c);
        child.childNodes = [];
      } else {
        this.childNodes.push(child);
      }
      return child;
    }
    removeChild(child) {
      const idx = this.childNodes.indexOf(child);
      if (idx >= 0) this.childNodes.splice(idx, 1);
      return child;
    }
    setAttribute(k, v) {
      const s = String(v);
      this.attrs.set(k, s);
      if (k === "value") this.value = s;
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    removeAttribute(k) {
      this.attrs.delete(k);
    }
    contains() {
      return false;
    }
  }

  function collectText(node) {
    if (!node) return "";
    if (node.nodeType === 3) return node.textContent;
    return node.childNodes.map(collectText).join(" ");
  }

  function findAll(node, pred, out = []) {
    if (!node) return out;
    if (pred(node)) out.push(node);
    for (const c of node.childNodes) findAll(c, pred, out);
    return out;
  }

  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevLoc = globalThis.location;
  const prevUrl = globalThis.URL;

  const root = new FakeNode("div");
  const fakeDoc = {
    body: new FakeNode("body"),
    documentElement: new FakeNode("html"),
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => new FakeNode("#text", String(text)),
    createDocumentFragment: () => new FakeNode("#fragment"),
    getElementById: () => root,
    addEventListener: () => {},
    removeEventListener: () => {},
  };

  const createdUrls = [];
  const revokedUrls = [];
  const FakeURL = class extends prevUrl {
    static createObjectURL(blob) {
      const u = `blob:campfire-test/${createdUrls.length + 1}?type=${encodeURIComponent(blob?.type || "")}`;
      createdUrls.push(u);
      return u;
    }
    static revokeObjectURL(u) {
      revokedUrls.push(u);
    }
  };

  globalThis.document = fakeDoc;
  globalThis.window = {
    location: { protocol: "https:", host: "campfire.example", href: "https://campfire.example/" },
    matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {} }),
    addEventListener() {},
    removeEventListener() {},
  };
  globalThis.location = globalThis.window.location;
  globalThis.URL = FakeURL;

  return {
    root,
    createdUrls,
    revokedUrls,
    collectText: () => collectText(root),
    findButtons: (label) =>
      findAll(root, (n) => n.tagName === "BUTTON" && collectText(n).trim() === label),
    findAll: (pred) => findAll(root, pred),
    restore: () => {
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
      globalThis.location = prevLoc;
      globalThis.URL = prevUrl;
    },
  };
}

function flipFirstByte(b64) {
  const bytes = fromBase64(b64);
  bytes[0] ^= 0xff;
  return toBase64(bytes);
}

test("trace constants and AAD builders enforce canonical lowercase format and reject invalid inputs", () => {
  assert.equal(TRACE_META_AAD_PREFIX, "campfire-trace-meta-v1|");
  assert.equal(TRACE_BLOB_AAD_PREFIX, "campfire-trace-blob-v1|");
  assert.equal(TRACE_SIG_DOMAIN, "campfire-trace-sig-v1|");
  assert.equal(TRACE_AUDIO_MAX_DURATION_MS, 15000);

  const metaAad = buildTraceMetaAad("CH-1", "TR-1", "WALL-A", "USER-1", 3);
  assert.equal(utf8Decode(metaAad), "campfire-trace-meta-v1|ch-1|tr-1|wall-a|user-1|3");

  const blobAad = buildTraceBlobAad("CH-1", "TR-1", "WALL-A");
  assert.equal(utf8Decode(blobAad), "campfire-trace-blob-v1|ch-1|tr-1|wall-a");

  assert.throws(() => buildTraceMetaAad("", "tr-1", "wall", "u-1", 1));
  assert.throws(() => buildTraceMetaAad("ch|bad", "tr-1", "wall", "u-1", 1));
  assert.throws(() => buildTraceMetaAad("ch-1", "tr-1", "wall|bad", "u-1", 1));
  assert.throws(() => buildTraceMetaAad("ch-1", "tr-1", "wall", "u-1", 0));
  assert.throws(() => buildTraceMetaAad("ch-1", "tr-1", "wall", "u-1", 1.5));
  assert.throws(() => buildTraceBlobAad("ch-1", "", "wall"));
  assert.throws(() => buildTraceBlobAad("ch-1", "tr|bad", "wall"));
});

test("pin_note encrypt/sign/verify/decrypt parity and fail-closed tamper rejection", async () => {
  const tracker = { signed: [], verified: [] };
  const provider = makeTestPqProvider(tracker);
  registerPqProvider(provider);
  try {
    const cek = await generateAesKeyBytes();
    const otherCek = await generateAesKeyBytes();
    const kp = await provider.sigKeypair();
    const otherKp = await provider.sigKeypair();

    const trace = await encryptAndSignTrace({
      channelId: "CH-HEARTH",
      traceId: "TR-NOTE-1",
      surfaceId: "CORKBOARD",
      authorId: "USER-ALICE",
      senderDeviceId: "dev-alice-1",
      epoch: 4,
      ttlHours: 72,
      kind: "pin_note",
      meta: { title: "Wood pile", body: "Fresh cedar stacked by the west bench." },
      cek,
      ikSigPriv: kp.secretKey,
    });

    assert.equal(trace.id, "tr-note-1");
    assert.equal(trace.surface_id, "corkboard");
    assert.equal(trace.trace_kind, "pin_note");
    assert.equal(trace.expected_blob_bytes, 0);
    assert.equal(trace.blob_ciphertext, null);

    // Ensure signing input matches normative concatenation verbatim.
    const metaAad = buildTraceMetaAad("ch-hearth", "tr-note-1", "corkboard", "user-alice", 4);
    const nonce = fromBase64(trace.meta_nonce);
    const ct = fromBase64(trace.meta_ciphertext);
    const expectedPrefix = utf8Encode(TRACE_SIG_DOMAIN);
    const actualSigInput = tracker.signed[0];
    assert.ok(actualSigInput.byteLength === expectedPrefix.byteLength + metaAad.byteLength + 1 + nonce.byteLength + ct.byteLength + 1 + 1);
    assert.equal(utf8Decode(actualSigInput.subarray(0, expectedPrefix.byteLength)), TRACE_SIG_DOMAIN);
    assert.equal(utf8Decode(actualSigInput.subarray(actualSigInput.byteLength - 2)), "|0");

    // Valid decrypt.
    const ok = await verifyAndDecryptTraceMeta({
      trace: { ...trace.payload, channel_id: "CH-HEARTH", author_id: "USER-ALICE" },
      channelId: "ch-hearth",
      authorId: "user-alice",
      cek,
      senderIkSigPub: kp.publicKey,
    });
    assert.equal(ok.ok, true);
    assert.equal(ok.verified, true);
    assert.deepEqual(ok.meta, {
      v: 1,
      kind: "pin_note",
      title: "Wood pile",
      body: "Fresh cedar stacked by the west bench.",
    });

    // Wrong signature key fails before decrypt.
    const badKey = await verifyAndDecryptTraceMeta({
      trace: { ...trace.payload, channel_id: "ch-hearth", author_id: "user-alice" },
      cek,
      senderIkSigPub: otherKp.publicKey,
    });
    assert.equal(badKey.ok, false);
    assert.equal(badKey.error, "invalid_signature");

    // Tampered ciphertext rejected.
    const badCt = await verifyAndDecryptTraceMeta({
      trace: {
        ...trace.payload,
        channel_id: "ch-hearth",
        author_id: "user-alice",
        meta_ciphertext: flipFirstByte(trace.meta_ciphertext),
      },
      cek,
      senderIkSigPub: kp.publicKey,
    });
    assert.equal(badCt.ok, false);
    assert.equal(badCt.error, "invalid_signature");

    // Tampered expected_blob_bytes rejected by signature!
    const badSize = await verifyAndDecryptTraceMeta({
      trace: {
        ...trace.payload,
        channel_id: "ch-hearth",
        author_id: "user-alice",
        expected_blob_bytes: 128,
      },
      cek,
      senderIkSigPub: kp.publicKey,
    });
    assert.equal(badSize.ok, false);
    assert.equal(badSize.error, "invalid_signature");

    // Wrong AAD bindings rejected.
    for (const override of [
      { channelId: "ch-other" },
      { traceId: "tr-other" },
      { surfaceId: "other-wall" },
      { authorId: "user-eve" },
      { epoch: 5 },
    ]) {
      const r = await verifyAndDecryptTraceMeta({
        trace: { ...trace.payload, channel_id: "ch-hearth", author_id: "user-alice" },
        ...override,
        cek,
        senderIkSigPub: kp.publicKey,
      });
      assert.equal(r.ok, false);
    }

    // Wrong CEK fails decryption even when signature is valid.
    const wrongCek = await verifyAndDecryptTraceMeta({
      trace: { ...trace.payload, channel_id: "ch-hearth", author_id: "user-alice" },
      cek: otherCek,
      senderIkSigPub: kp.publicKey,
    });
    assert.equal(wrongCek.ok, false);
    assert.equal(wrongCek.error, "decryption_failed");

    // pin_note with non-zero expected_blob_bytes signed validly is still rejected by schema invariant.
    const bogusNoteSigInput = new Uint8Array(actualSigInput.byteLength + 1);
    bogusNoteSigInput.set(actualSigInput.subarray(0, actualSigInput.byteLength - 1), 0);
    bogusNoteSigInput.set(utf8Encode("16"), actualSigInput.byteLength - 1);
    const bogusSig = await provider.sigSign(bogusNoteSigInput, kp.secretKey);
    const bogusNote = await verifyAndDecryptTraceMeta({
      trace: {
        ...trace.payload,
        channel_id: "ch-hearth",
        author_id: "user-alice",
        expected_blob_bytes: 16,
        sender_sig: toBase64(bogusSig),
      },
      cek,
      senderIkSigPub: kp.publicKey,
    });
    assert.equal(bogusNote.ok, false);
    assert.equal(bogusNote.error, "unexpected_blob_for_note");
  } finally {
    registerPqProvider(null);
  }
});

test("pin_image round-trip verifies SHA-384 and blob AAD before returning media bytes", async () => {
  const provider = makeTestPqProvider();
  registerPqProvider(provider);
  try {
    const cek = await generateAesKeyBytes();
    const kp = await provider.sigKeypair();
    const rawPng = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4, 5, 6]);

    const enc = await encryptAndSignTrace({
      channelId: "ch-hearth",
      traceId: "tr-img-1",
      surfaceId: "mantle",
      authorId: "user-alice",
      senderDeviceId: "dev-alice-1",
      epoch: 2,
      kind: "pin_image",
      meta: { caption: "Sunset over the ridge", mime: "image/png", width: 640, height: 480 },
      mediaBytes: rawPng,
      cek,
      ikSigPriv: kp.secretKey,
    });

    assert.equal(enc.trace_kind, "pin_image");
    assert.ok(enc.blob_ciphertext instanceof Uint8Array);
    assert.equal(enc.expected_blob_bytes, enc.blob_ciphertext.byteLength);
    assert.equal(enc.blob_sha384, await sha384Hex(rawPng));

    const metaRes = await verifyAndDecryptTraceMeta({
      trace: { ...enc.payload, channel_id: "ch-hearth", author_id: "user-alice" },
      cek,
      senderIkSigPub: kp.publicKey,
    });
    assert.equal(metaRes.ok, true);
    assert.equal(metaRes.meta.kind, "pin_image");
    assert.equal(metaRes.meta.mime, "image/png");
    assert.equal(metaRes.meta.width, 640);
    assert.equal(metaRes.meta.height, 480);

    // Valid blob decrypt.
    const blobRes = await decryptTraceBlob({
      meta: metaRes.meta,
      blobCiphertext: enc.blob_ciphertext,
      channelId: "ch-hearth",
      traceId: "tr-img-1",
      surfaceId: "mantle",
      expectedBlobBytes: enc.expected_blob_bytes,
    });
    assert.equal(blobRes.ok, true);
    assert.deepEqual(blobRes.bytes, rawPng);
    assert.equal(blobRes.mime, "image/png");

    // Flip a byte in encrypted blob -> rejected by AES-GCM tag verification.
    const tampered = new Uint8Array(enc.blob_ciphertext);
    tampered[0] ^= 0x01;
    const shaFail = await decryptTraceBlob({
      meta: metaRes.meta,
      blobCiphertext: tampered,
      channelId: "ch-hearth",
      traceId: "tr-img-1",
      surfaceId: "mantle",
      expectedBlobBytes: enc.expected_blob_bytes,
    });
    assert.equal(shaFail.ok, false);
    assert.equal(shaFail.error, "blob_decryption_failed");

    // Wrong plaintext SHA-384 in metadata -> rejected before returning bytes.
    const badShaMeta = { ...metaRes.meta, blob_sha384: await sha384Hex(new Uint8Array([9, 9, 9])) };
    const badShaRes = await decryptTraceBlob({
      meta: badShaMeta,
      blobCiphertext: enc.blob_ciphertext,
      channelId: "ch-hearth",
      traceId: "tr-img-1",
      surfaceId: "mantle",
      expectedBlobBytes: enc.expected_blob_bytes,
    });
    assert.equal(badShaRes.ok, false);
    assert.equal(badShaRes.error, "blob_sha384_mismatch");

    // Mismatched expectedBlobBytes rejected.
    const sizeFail = await decryptTraceBlob({
      meta: metaRes.meta,
      blobCiphertext: enc.blob_ciphertext,
      channelId: "ch-hearth",
      traceId: "tr-img-1",
      surfaceId: "mantle",
      expectedBlobBytes: enc.expected_blob_bytes + 1,
    });
    assert.equal(sizeFail.ok, false);
    assert.equal(sizeFail.error, "blob_size_mismatch");

    // Mismatched blob AAD rejected.
    const aadFail = await decryptTraceBlob({
      meta: metaRes.meta,
      blobCiphertext: enc.blob_ciphertext,
      channelId: "ch-hearth",
      traceId: "tr-img-1",
      surfaceId: "wrong-surface",
      expectedBlobBytes: enc.expected_blob_bytes,
    });
    assert.equal(aadFail.ok, false);
    assert.equal(aadFail.error, "blob_decryption_failed");
  } finally {
    registerPqProvider(null);
  }
});

test("audio_postcard round-trip succeeds at <= 15000ms and strictly rejects > 15000ms", async () => {
  const provider = makeTestPqProvider();
  registerPqProvider(provider);
  try {
    const cek = await generateAesKeyBytes();
    const kp = await provider.sigKeypair();
    const rawAudio = new Uint8Array(128).fill(0x2a);

    // Exactly 15000ms succeeds.
    const enc = await encryptAndSignTrace({
      channelId: "ch-hearth",
      traceId: "tr-aud-1",
      surfaceId: "default",
      authorId: "user-bob",
      senderDeviceId: "dev-bob-1",
      epoch: 1,
      kind: "audio_postcard",
      meta: { caption: "Crackling fire", codec: "opus", duration_ms: 15000, sample_rate: 48000 },
      mediaBytes: rawAudio,
      cek,
      ikSigPriv: kp.secretKey,
    });

    const metaRes = await verifyAndDecryptTraceMeta({
      trace: { ...enc.payload, channel_id: "ch-hearth", author_id: "user-bob" },
      cek,
      senderIkSigPub: kp.publicKey,
    });
    assert.equal(metaRes.ok, true);
    assert.equal(metaRes.meta.duration_ms, 15000);

    const blobRes = await decryptTraceBlob({
      meta: metaRes.meta,
      blobCiphertext: enc.blob_ciphertext,
      channelId: "ch-hearth",
      traceId: "tr-aud-1",
      surfaceId: "default",
    });
    assert.equal(blobRes.ok, true);
    assert.deepEqual(blobRes.bytes, rawAudio);
    assert.equal(blobRes.codec, "opus");

    // > 15000ms rejected on encrypt.
    await assert.rejects(() =>
      encryptAndSignTrace({
        channelId: "ch-hearth",
        traceId: "tr-aud-long",
        surfaceId: "default",
        authorId: "user-bob",
        epoch: 1,
        kind: "audio_postcard",
        meta: { caption: "Too long", codec: "opus", duration_ms: 15001, sample_rate: 48000 },
        mediaBytes: rawAudio,
        cek,
        ikSigPriv: kp.secretKey,
      }),
    );

    // > 15000ms rejected on decryptTraceBlob even if metadata object was forged.
    const overLimitRes = await decryptTraceBlob({
      meta: { ...metaRes.meta, duration_ms: 15001 },
      blobCiphertext: enc.blob_ciphertext,
      channelId: "ch-hearth",
      traceId: "tr-aud-1",
      surfaceId: "default",
    });
    assert.equal(overLimitRes.ok, false);
    assert.equal(overLimitRes.error, "audio_duration_exceeded");
  } finally {
    registerPqProvider(null);
  }
});

test("CampfireApiClient uses exact REST paths, methods, headers, and payloads for traces", async () => {
  const calls = [];
  const fakeBytes = new Uint8Array([1, 2, 3, 4]);
  const api = new CampfireApiClient({
    fetchImpl: async (url, init) => {
      calls.push({ url, method: init.method, headers: init.headers, body: init.body });
      if (init.method === "DELETE") return new Response(null, { status: 204 });
      if (url.endsWith("/blob") && init.method === "GET") {
        return new Response(fakeBytes, {
          status: 200,
          headers: { "Content-Type": "application/octet-stream" },
        });
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: init.method === "POST" ? 201 : 200,
        headers: { "Content-Type": "application/json" },
      });
    },
  });
  api.setTokens({ accessToken: "tok-123" });

  await api.getChannelTraces("ch/hearth");
  await api.createChannelTrace("ch/hearth", { id: "tr-1", trace_kind: "pin_note" });
  await api.uploadTraceBlob("ch/hearth", "tr/1", fakeBytes);
  const downloaded = await api.downloadTraceBlob("ch/hearth", "tr/1");
  await api.deleteChannelTrace("ch/hearth", "tr/1");

  assert.equal(calls.length, 5);
  assert.equal(calls[0].method, "GET");
  assert.equal(calls[0].url, "/api/v1/channels/ch%2Fhearth/traces");
  assert.equal(calls[1].method, "POST");
  assert.equal(calls[1].url, "/api/v1/channels/ch%2Fhearth/traces");
  assert.deepEqual(JSON.parse(calls[1].body), { id: "tr-1", trace_kind: "pin_note" });
  assert.equal(calls[2].method, "PUT");
  assert.equal(calls[2].url, "/api/v1/channels/ch%2Fhearth/traces/tr%2F1/blob");
  assert.equal(calls[2].headers["Content-Type"], "application/octet-stream");
  assert.equal(calls[2].body, fakeBytes);
  assert.equal(calls[3].method, "GET");
  assert.equal(calls[3].url, "/api/v1/channels/ch%2Fhearth/traces/tr%2F1/blob");
  assert.deepEqual(new Uint8Array(downloaded), fakeBytes);
  assert.equal(calls[4].method, "DELETE");
  assert.equal(calls[4].url, "/api/v1/channels/ch%2Fhearth/traces/tr%2F1");
});

test("WS events, ember warmth badges, Traces modal, Blob URL revocation, and mod delete", async () => {
  for (const ev of ["trace_created", "trace_deleted", "ember_warmth_updated"]) {
    assert.ok(PHASE10_WAVE3_WS_EVENTS.includes(ev));
    assert.ok(KNOWN_WS_EVENTS.has(ev));
  }

  assert.equal(normalizeEmberTier("  WARM "), "warm");
  assert.equal(normalizeEmberTier("bad!tier"), "");
  assert.equal(formatEmberTierLabel("blazing"), "Blazing");
  assert.equal(normalizeTrace(null), null);

  const dom = createMinimalDomEnv();
  const provider = makeTestPqProvider();
  registerPqProvider(provider);
  try {
    const cek = await generateAesKeyBytes();
    const kp = await provider.sigKeypair();
    const imageEnc = await encryptAndSignTrace({
      channelId: "ch-hearth",
      traceId: "tr-img-ws",
      surfaceId: "default",
      authorId: "user-other",
      senderDeviceId: "dev-other",
      epoch: 2,
      kind: "pin_image",
      meta: { caption: "Campfire photo", mime: "image/png", width: 200, height: 150 },
      mediaBytes: new Uint8Array([9, 8, 7, 6]),
      cek,
      ikSigPriv: kp.secretKey,
    });
    const postedTraces = [];
    let deletedCount = 0;

    const api = new CampfireApiClient({
      fetchImpl: async (url, init) => {
        if (url === "/api/v1/channels/ch-hearth/traces" && init.method === "GET") {
          return new Response(
            JSON.stringify({
              channel_id: "ch-hearth",
              ember_warmth: 0.72,
              ember_tier: "warm",
              traces: [{ ...imageEnc.payload, channel_id: "ch-hearth", author_id: "user-other", author_username: "bob" }],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (url === "/api/v1/channels/ch-hearth/traces" && init.method === "POST") {
          const body = JSON.parse(init.body);
          postedTraces.push(body);
          return new Response(JSON.stringify({ ...body, channel_id: "ch-hearth", author_id: "user-self" }), {
            status: 201,
            headers: { "Content-Type": "application/json" },
          });
        }
        if (url === "/api/v1/channels/ch-hearth/traces/tr-img-ws/blob" && init.method === "GET") {
          return new Response(imageEnc.blob_ciphertext, {
            status: 200,
            headers: { "Content-Type": "application/octet-stream" },
          });
        }
        if (url.startsWith("/api/v1/channels/ch-hearth/traces/") && init.method === "DELETE") {
          deletedCount += 1;
          return new Response(null, { status: 204 });
        }
        return new Response(JSON.stringify({}), { status: 200, headers: { "Content-Type": "application/json" } });
      },
    });
    api.setTokens({ accessToken: "tok" });

    const app = new CampfireApp(dom.root);
    app.api = api;
    app.state.view = "workspace";
    app.state.demoMode = false;
    app.state.user = { id: "user-self", username: "alice", role: "member" };
    app.state.channels = [{ id: "ch-hearth", name: "hearth", kind: "campfire", epoch: 2, unread: 0 }];
    app.state.activeChannelId = "ch-hearth";
    app._e2ee.peerKeysByDeviceId.set("dev-other", { ikSigPub: kp.publicKey });

    // WS ember_warmth_updated updates badge in sidebar & header.
    app.handleWsEvent({
      type: "ember_warmth_updated",
      payload: { channel_id: "ch-hearth", ember_warmth: 0.9, ember_tier: "bright" },
    });
    assert.ok(dom.collectText().includes("Bright"));

    // Fail-closed postTraceNote without CEK/signing key.
    assert.equal(await app.postTraceNote({ channelId: "ch-hearth", title: "Secret", body: "Hidden" }), false);
    assert.equal(postedTraces.length, 0);

    // Provide CEK & signing key.
    app._setCek("ch-hearth", 2, cek);
    app._e2ee.ikSigPriv = kp.secretKey;
    app._e2ee.ikSigPub = kp.publicKey;
    app._e2ee.deviceId = "dev-self";

    await app.refreshChannelTraces("ch-hearth");
    assert.equal(app.state.emberByChannel["ch-hearth"].ember_tier, "warm");
    assert.equal(app.state.tracesByChannel["ch-hearth"].length, 1);
    assert.equal(app.state.tracesByChannel["ch-hearth"][0].verified, true);

    // Non-author regular user does NOT see Delete button on bob's trace.
    app.state.modal = "traces";
    app.state.tracesModalChannelId = "ch-hearth";
    app.render();
    assert.equal(dom.findButtons("Delete").length, 0);

    // Load encrypted image -> creates Blob URL; closing modal revokes it!
    const blobUrl = await app.loadTraceMedia("ch-hearth", app.state.tracesByChannel["ch-hearth"][0]);
    assert.ok(typeof blobUrl === "string" && blobUrl.startsWith("blob:campfire-test/"));
    assert.equal(dom.createdUrls.length, 1);
    app.closeTracesModal();
    assert.equal(dom.revokedUrls.length, 1);
    assert.equal(dom.revokedUrls[0], blobUrl);

    // Moderator DOES see Delete button and can delete bob's trace.
    app.state.user.role = "moderator";
    app.state.modal = "traces";
    app.state.tracesModalChannelId = "ch-hearth";
    app.render();
    assert.equal(dom.findButtons("Delete").length, 1);
    assert.equal(await app.deleteTrace("ch-hearth", "tr-img-ws"), true);
    assert.equal(deletedCount, 1);
    assert.equal(app.state.tracesByChannel["ch-hearth"].length, 0);

    // Post encrypted note sends zero plaintext.
    const ok = await app.postTraceNote({
      channelId: "ch-hearth",
      title: "Trail directions",
      body: "Follow the lanterns past the bridge",
      ttlHours: 24,
    });
    assert.equal(ok, true);
    assert.equal(postedTraces.length, 1);
    assert.equal(JSON.stringify(postedTraces[0]).includes("lanterns"), false);
    assert.ok(postedTraces[0].meta_ciphertext);
    assert.ok(postedTraces[0].sender_sig);

    // WS trace_created + trace_deleted.
    app.handleWsEvent({
      type: "trace_created",
      payload: { channel_id: "ch-hearth", id: "tr-ws-2", author_id: "user-other", trace_kind: "pin_note", epoch: 2 },
    });
    assert.ok(app.state.tracesByChannel["ch-hearth"].some((t) => t.id === "tr-ws-2"));
    app.handleWsEvent({
      type: "trace_deleted",
      payload: { channel_id: "ch-hearth", trace_id: "tr-ws-2" },
    });
    assert.equal(app.state.tracesByChannel["ch-hearth"].some((t) => t.id === "tr-ws-2"), false);

    app.destroy();
  } finally {
    registerPqProvider(null);
    dom.restore();
  }
});

test("modified source files keep zero unsafe DOM sinks and zero hardcoded #RRGGBB hex colors", async () => {
  const hexRe = /#[0-9a-fA-F]{3,8}\b/g;
  const unsafeRe = /\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/;

  for (const rel of ["src/e2ee_protocol.js", "src/api.js", "src/ws.js", "src/app.js"]) {
    const content = await readFile(path.join(WEB_ROOT, rel), "utf8");
    assert.equal(unsafeRe.test(content), false, `${rel} contains unsafe DOM sink`);
    assert.deepEqual(content.match(hexRe) ?? [], [], `${rel} contains hardcoded hex color`);
  }
  const styles = await readFile(path.join(WEB_ROOT, "src/styles.css"), "utf8");
  assert.deepEqual(styles.match(hexRe) ?? [], [], "styles.css contains hardcoded hex color");
});
