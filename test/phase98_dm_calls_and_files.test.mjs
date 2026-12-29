import test from "node:test";
import assert from "node:assert/strict";
import { readFile, stat } from "node:fs/promises";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { CampfireApiClient } from "../src/api.js";
import {
  CampfireApp,
  P2P_IP_DISCLOSURE_NOTICE,
  RENDER_REGIONS,
  normalizeAttachmentSummary,
  validateFederatedCallHostUrl,
} from "../src/app.js";
import {
  aesGcmEncrypt,
  fromBase64,
  pqSigKeypair,
  pqSigSign,
  pqSigVerify,
  registerPqProvider,
  sha384Hex,
  toBase64,
  toHex,
  utf8Decode,
  utf8Encode,
} from "../src/crypto.js";
import { deriveMek, encryptChannelMessage } from "../src/e2ee_protocol.js";
import { LiveKitAdapter } from "../src/livekit_adapter.js";
import {
  P2P_CHUNK_MAGIC,
  P2P_DATA_CHANNEL_LABEL,
  P2P_DEFAULT_CHUNK_SIZE,
  P2P_FLAG_DATA,
  P2P_FLAG_FINAL,
  P2P_MAX_BUFFERED_AMOUNT,
  P2P_MAX_CHUNK_SIZE,
  P2P_MAX_INCOMING_SIZE_BYTES,
  P2P_SIG_DOMAIN,
  P2pFileTransferReceiver,
  P2pFileTransferSender,
  WebRtcP2pSession,
  buildAttachmentAad,
  buildP2pChunkAad,
  buildP2pSignalAad,
  decryptP2pChunk,
  decryptP2pSignal,
  deriveP2pSignalKey,
  encryptP2pChunk,
  encryptP2pSignal,
  sanitizeFilename,
} from "../src/p2p_file_transfer.js";
import { createDirectWasmPqProvider } from "../src/pq_wasm_loader.js";
import { KNOWN_WS_EVENTS, PHASE98_WS_EVENTS } from "../src/ws.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(WEB_ROOT, "..");
const WASM_PATH = path.join(WEB_ROOT, "public", "assets", "campfire_pq.wasm");
const LOCAL_VECTORS_PATH = path.join(__dirname, "vectors", "p2p_file_v1_vectors.json");
const SDK_VECTORS_PATH = path.join(REPO_ROOT, "campfire-sdk", "vectors", "p2p_file_v1_vectors.json");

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
    constructor(nodeType, tagName = "") {
      this.nodeType = nodeType;
      this.tagName = tagName;
      this.parentNode = null;
      this.childNodes = [];
      this.attributes = new Map();
      this.listeners = new Map();
      this.style = new FakeStyle();
      this._className = "";
      this._textContent = "";
      this.value = "";
      this.disabled = false;
      this.checked = false;
      this.selected = false;
      this.scrollTop = 0;
      this.clientHeight = 600;
      this.scrollHeight = 600;
    }
    get className() {
      return this._className;
    }
    set className(v) {
      this._className = String(v ?? "");
    }
    get textContent() {
      if (this.nodeType === 3) return this._textContent;
      return this.childNodes.map((c) => c.textContent).join("");
    }
    set textContent(v) {
      this._textContent = String(v ?? "");
      if (this.nodeType !== 3) this.childNodes = [];
    }
    get firstChild() {
      return this.childNodes[0] ?? null;
    }
    appendChild(child) {
      if (!child) return child;
      if (child.parentNode) child.parentNode.removeChild(child);
      child.parentNode = this;
      this.childNodes.push(child);
      return child;
    }
    insertBefore(child, ref) {
      if (!ref) return this.appendChild(child);
      if (child.parentNode) child.parentNode.removeChild(child);
      const idx = this.childNodes.indexOf(ref);
      if (idx < 0) return this.appendChild(child);
      child.parentNode = this;
      this.childNodes.splice(idx, 0, child);
      return child;
    }
    removeChild(child) {
      const idx = this.childNodes.indexOf(child);
      if (idx >= 0) {
        this.childNodes.splice(idx, 1);
        child.parentNode = null;
      }
      return child;
    }
    setAttribute(k, v) {
      this.attributes.set(k, String(v));
      if (k === "value") this.value = String(v);
    }
    getAttribute(k) {
      return this.attributes.get(k) ?? null;
    }
    removeAttribute(k) {
      this.attributes.delete(k);
    }
    addEventListener(type, fn) {
      const list = this.listeners.get(type) ?? [];
      list.push(fn);
      this.listeners.set(type, list);
    }
    removeEventListener(type, fn) {
      const list = this.listeners.get(type) ?? [];
      this.listeners.set(type, list.filter((f) => f !== fn));
    }
    click() {
      for (const fn of this.listeners.get("click") ?? []) {
        fn({ preventDefault() {}, stopPropagation() {}, target: this });
      }
    }
    getBoundingClientRect() {
      return { top: 0, bottom: 32, height: 32, width: 320, left: 0, right: 320 };
    }
  }

  const docElement = new FakeNode(1, "HTML");
  const root = new FakeNode(1, "DIV");
  const doc = {
    documentElement: docElement,
    createElement: (tag) => new FakeNode(1, String(tag).toUpperCase()),
    createTextNode: (text) => {
      const n = new FakeNode(3, "#text");
      n._textContent = String(text ?? "");
      return n;
    },
    createDocumentFragment: () => new FakeNode(11, "#fragment"),
    getElementById: () => null,
    activeElement: null,
  };
  return { doc, root };
}

function collectNodes(node, pred, out = []) {
  if (!node) return out;
  if (pred(node)) out.push(node);
  for (const child of node.childNodes ?? []) {
    collectNodes(child, pred, out);
  }
  return out;
}

class FakeEventTarget {
  constructor() {
    this._listeners = new Map();
  }
  addEventListener(type, fn) {
    const list = this._listeners.get(type) ?? [];
    list.push(fn);
    this._listeners.set(type, list);
  }
  removeEventListener(type, fn) {
    const list = this._listeners.get(type) ?? [];
    this._listeners.set(type, list.filter((f) => f !== fn));
  }
  dispatch(type, event = {}) {
    for (const fn of [...(this._listeners.get(type) ?? [])]) {
      fn(event);
    }
  }
}

function createMockRtcPair() {
  let pcA;
  let pcB;

  class MockDataChannel extends FakeEventTarget {
    constructor(label, options = {}) {
      super();
      this.label = label;
      this.ordered = Boolean(options.ordered);
      this.binaryType = "arraybuffer";
      this.readyState = "connecting";
      this.bufferedAmount = 0;
      this.bufferedAmountLowThreshold = 0;
      this._peer = null;
      this.closed = false;
    }
    send(data) {
      if (this.closed || !this._peer) throw new Error("DataChannel not open");
      const copy = data instanceof Uint8Array ? data.slice() : new Uint8Array(data).slice();
      // Exercise backpressure threshold on large sends.
      this.bufferedAmount = this.bufferedAmountLowThreshold + 1024;
      queueMicrotask(() => {
        if (!this._peer || this._peer.closed) return;
        this._peer.dispatch("message", { data: copy.buffer });
        this.bufferedAmount = 0;
        this.dispatch("bufferedamountlow", {});
      });
    }
    close() {
      if (this.closed) return;
      this.closed = true;
      this.readyState = "closed";
      this.dispatch("close", {});
    }
  }

  class MockPeerConnection extends FakeEventTarget {
    constructor(config = {}) {
      super();
      this.config = config;
      this.connectionState = "new";
      this.localDescription = null;
      this.remoteDescription = null;
      this._dc = null;
      this.closed = false;
      this._isA = false;
      if (!pcA) {
        pcA = this;
        this._isA = true;
      } else {
        pcB = this;
      }
    }
    createDataChannel(label, options) {
      const dc = new MockDataChannel(label, options);
      this._dc = dc;
      return dc;
    }
    async createOffer() {
      return { type: "offer", sdp: "v=0-mock-offer" };
    }
    async createAnswer() {
      return { type: "answer", sdp: "v=0-mock-answer" };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    async setRemoteDescription(desc) {
      this.remoteDescription = desc;
      if (desc?.type === "offer" && pcA?._dc && !this._dc) {
        const remoteDc = new MockDataChannel(pcA._dc.label, { ordered: pcA._dc.ordered });
        remoteDc._peer = pcA._dc;
        pcA._dc._peer = remoteDc;
        this._dc = remoteDc;
        this.dispatch("datachannel", { channel: remoteDc });
      }
      if (desc?.type === "answer" && pcA?._dc && pcB?._dc) {
        queueMicrotask(() => {
          pcA._dc.readyState = "open";
          pcB._dc.readyState = "open";
          pcA.connectionState = "connected";
          pcB.connectionState = "connected";
          pcA._dc.dispatch("open", {});
          pcB._dc.dispatch("open", {});
        });
      }
    }
    async addIceCandidate() {}
    close() {
      this.closed = true;
      this.connectionState = "closed";
      this._dc?.close();
    }
  }

  return {
    MockPeerConnection,
    getInstances: () => ({ pcA, pcB }),
  };
}

let pqProvider = null;

test.before(async () => {
  const wasmBytes = await readFile(WASM_PATH);
  pqProvider = await createDirectWasmPqProvider(wasmBytes);
  registerPqProvider(pqProvider);
});

test.after(() => {
  registerPqProvider(null);
});

test("test/vectors/p2p_file_v1_vectors.json matches campfire-sdk byte-for-byte", async () => {
  const localRaw = await readFile(LOCAL_VECTORS_PATH);
  if (existsSync(SDK_VECTORS_PATH)) {
    const sdkRaw = await readFile(SDK_VECTORS_PATH);
    assert.deepEqual(localRaw, sdkRaw, "Vector JSON must match campfire-sdk byte-for-byte");
  }
});

test("p2p_file_v1_vectors.json full cross-language parity with real WASM PQ provider", async () => {
  const vec = JSON.parse(await readFile(LOCAL_VECTORS_PATH, "utf8"));
  assert.equal(vec.protocol, "campfire-p2p-file-v1");

  // Constants parity
  assert.equal(P2P_SIG_DOMAIN, vec.constants.p2p_sig_domain_utf8);
  assert.equal(utf8Decode(P2P_CHUNK_MAGIC), vec.constants.p2p_chunk_magic_utf8);
  assert.equal(P2P_FLAG_DATA, vec.constants.p2p_flag_data);
  assert.equal(P2P_FLAG_FINAL, vec.constants.p2p_flag_final);
  assert.equal(P2P_DEFAULT_CHUNK_SIZE, vec.constants.p2p_default_chunk_size);

  // Signal key derivation + AAD parity (including uppercase UUID normalization)
  const sigVec = vec.signal;
  const cek = fromHex(sigVec.cek_hex);
  const derivedKey = await deriveP2pSignalKey(cek, sigVec.dm_id.toUpperCase(), sigVec.epoch);
  assert.equal(toHex(derivedKey), sigVec.signal_key_hex);

  const aad = buildP2pSignalAad(
    sigVec.dm_id.toUpperCase(),
    sigVec.transfer_id.toUpperCase(),
    sigVec.sender_user_id.toUpperCase(),
    sigVec.epoch,
  );
  assert.equal(toHex(aad), sigVec.aad_hex);
  assert.equal(utf8Decode(aad), sigVec.aad_utf8);

  // Signal encrypt/decrypt + real Hybrid PQ Ed25519+ML-DSA-65 signature verify
  const pt = fromHex(sigVec.plaintext_hex);
  const nonce = fromHex(sigVec.nonce_hex);
  const senderPriv = fromHex(sigVec.sender_ik_sig_priv_hex);
  const senderPub = fromHex(sigVec.sender_ik_sig_pub_hex);
  const vectorSig = fromHex(sigVec.sender_sig_hex);

  const enc = await encryptP2pSignal({
    cek,
    dmId: sigVec.dm_id,
    transferId: sigVec.transfer_id,
    senderUserId: sigVec.sender_user_id,
    epoch: sigVec.epoch,
    plaintext: pt,
    senderIkSigPriv: senderPriv,
    nonce,
  });
  assert.equal(toHex(enc.ciphertext), sigVec.ciphertext_with_tag_hex);
  assert.equal(enc.senderSig.byteLength, 3373);

  const sigInput = new Uint8Array(P2P_SIG_DOMAIN.length + aad.byteLength + 1 + nonce.byteLength + enc.ciphertext.byteLength);
  let off = 0;
  sigInput.set(utf8Encode(P2P_SIG_DOMAIN), off); off += P2P_SIG_DOMAIN.length;
  sigInput.set(aad, off); off += aad.byteLength;
  sigInput.set([0x7c], off); off += 1;
  sigInput.set(nonce, off); off += nonce.byteLength;
  sigInput.set(enc.ciphertext, off);
  assert.equal(await pqSigVerify(sigInput, vectorSig, senderPub), true);
  assert.equal(await pqSigVerify(sigInput, enc.senderSig, senderPub), true);

  const dec = await decryptP2pSignal({
    cek,
    dmId: sigVec.dm_id,
    transferId: sigVec.transfer_id,
    senderUserId: sigVec.sender_user_id,
    epoch: sigVec.epoch,
    nonce,
    ciphertext: fromHex(sigVec.ciphertext_with_tag_hex),
    senderSig: vectorSig,
    senderIkSigPub: senderPub,
  });
  assert.equal(toHex(dec), sigVec.plaintext_hex);

  // 2-chunk CFP2 DATA + FINAL transfer + SHA-384 parity
  const ctVec = vec.chunk_transfer;
  const fileKey = fromHex(ctVec.file_key_hex);
  const sender = new P2pFileTransferSender({
    transferId: ctVec.transfer_id,
    fileKey,
    sizeBytes: ctVec.size_bytes,
    chunkSize: ctVec.chunk_size,
  });
  const receiver = new P2pFileTransferReceiver({
    transferId: ctVec.transfer_id,
    fileKey,
    sizeBytes: ctVec.size_bytes,
    expectedSha384: ctVec.expected_sha384_hex,
  });

  const combinedOut = [];
  for (const ch of ctVec.chunks) {
    const chAad = buildP2pChunkAad(ctVec.transfer_id, ch.flags, ch.chunk_index);
    assert.equal(toHex(chAad), ch.aad_hex);
    assert.equal(utf8Decode(chAad), ch.aad_utf8);

    const frame = await sender.encryptNextChunk(fromHex(ch.plaintext_hex), {
      isFinal: ch.flags === P2P_FLAG_FINAL,
      nonce: fromHex(ch.nonce_hex),
    });
    assert.equal(toHex(frame), ch.frame_hex);

    const rec = await receiver.receiveChunk(frame);
    assert.equal(toHex(rec.plaintext), ch.plaintext_hex);
    combinedOut.push(...rec.plaintext);
    if (ch.flags === P2P_FLAG_FINAL) {
      assert.equal(rec.isFinal, true);
      assert.equal(rec.sha384, ctVec.expected_sha384_hex);
    }
  }
  assert.equal(sender.sha384Hex, ctVec.expected_sha384_hex);
  assert.equal(await sha384Hex(new Uint8Array(combinedOut)), ctVec.expected_sha384_hex);
  assert.ok(sender.getKeyBytesForTest().every((b) => b === 0), "Sender key must be zeroed on complete");
  assert.ok(receiver.getKeyBytesForTest().every((b) => b === 0), "Receiver key must be zeroed on complete");

  // Attachment AAD parity
  const attVec = vec.attachment;
  const attAad = buildAttachmentAad(attVec.channel_id, attVec.attachment_id, attVec.is_preview);
  assert.equal(toHex(attAad), attVec.aad_hex);
  assert.equal(utf8Decode(attAad), attVec.aad_utf8);
});

test("fail-closed checks reject tampered sig, wrong magic, reordered index, post-FINAL, overflow, bad SHA-384 and zero keys", async () => {
  const kp = await pqSigKeypair();
  const cek = new Uint8Array(32).fill(0x21);
  const dmId = "01950000-0000-7000-8000-000000000d99";
  const txId = "01950000-0000-7000-8000-00000000f999";
  const userId = "01950000-0000-7000-8000-00000000a999";

  const enc = await encryptP2pSignal({
    cek,
    dmId,
    transferId: txId,
    senderUserId: userId,
    epoch: 2,
    plaintext: utf8Encode('{"ok":true}'),
    senderIkSigPriv: kp.secretKey,
  });

  // Tampered sender_sig rejected BEFORE AES-GCM decrypt (even with wrong CEK!)
  const badSig = enc.senderSig.slice();
  badSig[10] ^= 0xff;
  await assert.rejects(
    () =>
      decryptP2pSignal({
        cek: new Uint8Array(32).fill(0x99),
        dmId,
        transferId: txId,
        senderUserId: userId,
        epoch: 2,
        nonce: enc.nonce,
        ciphertext: enc.ciphertext,
        senderSig: badSig,
        senderIkSigPub: kp.publicKey,
      }),
    /sender_sig/i,
  );

  // Wrong magic -> rejected + key zeroed
  const fileKey = new Uint8Array(32).fill(0x42);
  const chunk0 = await encryptP2pChunk({
    fileKey,
    transferId: txId,
    chunkIndex: 0,
    plaintextChunk: utf8Encode("hello"),
    isFinal: false,
  });
  const chunk1 = await encryptP2pChunk({
    fileKey,
    transferId: txId,
    chunkIndex: 1,
    plaintextChunk: utf8Encode("world"),
    isFinal: true,
  });
  const sha = await sha384Hex(utf8Encode("helloworld"));

  {
    const badMagic = chunk0.slice();
    badMagic[0] = 0x58;
    const rx = new P2pFileTransferReceiver({ transferId: txId, fileKey, sizeBytes: 10, expectedSha384: sha });
    await assert.rejects(() => rx.receiveChunk(badMagic), /magic/i);
    assert.ok(rx.getKeyBytesForTest().every((b) => b === 0));
  }

  // Reordered chunk_index -> rejected + key zeroed
  {
    const rx = new P2pFileTransferReceiver({ transferId: txId, fileKey, sizeBytes: 10, expectedSha384: sha });
    await assert.rejects(() => rx.receiveChunk(chunk1), /out-of-order/i);
    assert.ok(rx.getKeyBytesForTest().every((b) => b === 0));
  }

  // Frame after FINAL -> rejected + key zeroed
  {
    const rx = new P2pFileTransferReceiver({ transferId: txId, fileKey, sizeBytes: 10, expectedSha384: sha });
    await rx.receiveChunk(chunk0);
    await rx.receiveChunk(chunk1);
    await assert.rejects(() => rx.receiveChunk(chunk1), /closed|final/i);
    assert.ok(rx.getKeyBytesForTest().every((b) => b === 0));
  }

  // Size overflow -> rejected + key zeroed
  {
    const rx = new P2pFileTransferReceiver({ transferId: txId, fileKey, sizeBytes: 8, expectedSha384: sha });
    await rx.receiveChunk(chunk0);
    await assert.rejects(() => rx.receiveChunk(chunk1), /exceed/i);
    assert.ok(rx.getKeyBytesForTest().every((b) => b === 0));
  }

  // Bad SHA-384 -> rejected + key zeroed
  {
    const rx = new P2pFileTransferReceiver({
      transferId: txId,
      fileKey,
      sizeBytes: 10,
      expectedSha384: "0".repeat(96),
    });
    await rx.receiveChunk(chunk0);
    await assert.rejects(() => rx.receiveChunk(chunk1), /sha-384/i);
    assert.ok(rx.getKeyBytesForTest().every((b) => b === 0));
  }

  // Direct decryptP2pChunk rejects bad flags
  {
    const badFlags = chunk0.slice();
    badFlags[4] = 9;
    await assert.rejects(() => decryptP2pChunk({ fileKey, transferId: txId, frame: badFlags }), /flags/i);
  }
});

test("WebRtcP2pSession completes multi-chunk transfer over mock RTCPeerConnection with backpressure and zero STUN leaks", async () => {
  const payload = new Uint8Array(150 * 1024); // > 2 x 64 KiB chunks
  for (let i = 0; i < payload.length; i += 1) payload[i] = i & 0xff;
  const expectedSha = await sha384Hex(payload);
  const fileKey = new Uint8Array(32).fill(0x5a);
  const txId = "01950000-0000-7000-8000-00000000e100";
  const { MockPeerConnection, getInstances } = createMockRtcPair();

  let receiverDone;
  const rxPromise = new Promise((resolve, reject) => {
    receiverDone = { resolve, reject };
  });
  let senderDone;
  const txPromise = new Promise((resolve, reject) => {
    senderDone = { resolve, reject };
  });

  const sender = new WebRtcP2pSession({
    role: "sender",
    transferId: txId,
    fileKey,
    sizeBytes: payload.byteLength,
    RTCPeerConnectionImpl: MockPeerConnection,
    onComplete: (r) => senderDone.resolve(r),
    onError: (e) => senderDone.reject(e),
  });
  const receiver = new WebRtcP2pSession({
    role: "receiver",
    transferId: txId,
    fileKey,
    sizeBytes: payload.byteLength,
    expectedSha384: expectedSha,
    RTCPeerConnectionImpl: MockPeerConnection,
    onComplete: (r) => receiverDone.resolve(r),
    onError: (e) => receiverDone.reject(e),
  });

  const offer = await sender.createOffer();
  const answer = await receiver.handleOffer(offer);
  await sender.handleAnswer(answer);

  const { pcA, pcB } = getInstances();
  assert.deepEqual(pcA.config.iceServers, [], "Sender must not leak third-party STUN servers");
  assert.deepEqual(pcB.config.iceServers, [], "Receiver must not leak third-party STUN servers");
  assert.equal(pcA._dc.label, P2P_DATA_CHANNEL_LABEL);
  assert.equal(pcA._dc.ordered, true);
  assert.equal(pcA._dc.binaryType, "arraybuffer");
  assert.equal(pcA._dc.bufferedAmountLowThreshold, P2P_MAX_BUFFERED_AMOUNT);

  await sender.sendData(payload);
  const [txRes, rxRes] = await Promise.all([txPromise, rxPromise]);
  assert.equal(txRes.sha384, expectedSha);
  assert.equal(rxRes.sha384, expectedSha);
  assert.equal(rxRes.bytes.byteLength, payload.byteLength);
  assert.deepEqual(rxRes.bytes, payload);
});

test("api.js Phase 9.8 routes, payloads, cross-origin token isolation & ws.js PHASE98_WS_EVENTS", async () => {
  assert.deepEqual(
    [...PHASE98_WS_EVENTS],
    ["dm_call_ring", "dm_call_accept", "dm_call_decline", "dm_call_end", "dm_call_timeout", "dm_p2p_signal"],
  );
  for (const evt of PHASE98_WS_EVENTS) {
    assert.equal(KNOWN_WS_EVENTS.has(evt), true, `Missing ${evt} in KNOWN_WS_EVENTS`);
  }

  const calls = [];
  const api = new CampfireApiClient({
    baseUrl: "https://home.example",
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  });
  api.setTokens({ accessToken: "HOME_SECRET_JWT" });

  await api.getDmCall("dm-1");
  await api.ringDmCall("dm-1", "video");
  await api.acceptDmCall("dm-1", "call-1");
  await api.declineDmCall("dm-1", "call-1", "busy");
  await api.endDmCall("dm-1", "call-1");
  await api.getIceServers();
  await api.sendP2pSignal("dm-1", { transfer_id: "tx-1" });
  await api.downloadAttachment("att-1");
  await api.downloadAttachmentPreview("att-1");

  assert.equal(calls[0].url, "https://home.example/api/v1/dms/dm-1/call");
  assert.equal(calls[1].url, "https://home.example/api/v1/dms/dm-1/call/ring");
  assert.deepEqual(JSON.parse(calls[1].init.body), { call_type: "video" });
  assert.equal(calls[2].url, "https://home.example/api/v1/dms/dm-1/call/accept");
  assert.deepEqual(JSON.parse(calls[2].init.body), { call_id: "call-1" });
  assert.equal(calls[3].url, "https://home.example/api/v1/dms/dm-1/call/decline");
  assert.deepEqual(JSON.parse(calls[3].init.body), { call_id: "call-1", reason: "busy" });
  assert.equal(calls[4].url, "https://home.example/api/v1/dms/dm-1/call/end");
  assert.deepEqual(JSON.parse(calls[4].init.body), { call_id: "call-1" });
  assert.equal(calls[5].url, "https://home.example/api/v1/p2p/ice-servers");
  assert.equal(calls[6].url, "https://home.example/api/v1/dms/dm-1/p2p-signal");
  assert.equal(calls[7].url, "https://home.example/api/v1/attachments/att-1");
  assert.equal(calls[8].url, "https://home.example/api/v1/attachments/att-1/preview");

  // Strict cross-origin token isolation on joinChannelAtHost
  await api.joinChannelAtHost("https://peer.example", "dm-fed", "SCOPED_GUEST_JWT", {});
  const fedCall = calls[9];
  assert.equal(fedCall.url, "https://peer.example/api/v1/channels/dm-fed/join");
  assert.equal(fedCall.init.credentials, "omit");
  assert.equal(fedCall.init.headers.Authorization, "Bearer SCOPED_GUEST_JWT");
  assert.equal(fedCall.init.headers.Authorization.includes("HOME_SECRET_JWT"), false);

  assert.throws(
    () => api.joinChannelAtHost("https://peer.example", "dm-fed", ""),
    /guest access token/i,
  );
  assert.throws(
    () => api.joinChannelAtHost("http://peer.example", "dm-fed", "SCOPED_GUEST_JWT"),
    /https/i,
  );
});

test("CampfireApp DM calling (local + federated + muted), P2P UI/wipe, and federated attachments", async () => {
  const origDoc = globalThis.document;
  const origLS = globalThis.localStorage;
  const origRevoke = URL.revokeObjectURL;
  const origCreate = URL.createObjectURL;
  const revokedUrls = [];
  URL.createObjectURL = () => `blob:campfire-test-${Math.random().toString(36).slice(2, 8)}`;
  URL.revokeObjectURL = (u) => revokedUrls.push(u);

  const lsMap = new Map();
  globalThis.localStorage = {
    getItem: (k) => lsMap.get(k) ?? null,
    setItem: (k, v) => lsMap.set(k, String(v)),
    removeItem: (k) => lsMap.delete(k),
  };

  const { doc, root } = createDomEnv();
  globalThis.document = doc;

  try {
    const app = new CampfireApp(root);
    const cek = new Uint8Array(32).fill(0x33);
    const aliceKp = await pqSigKeypair();
    const bobKp = await pqSigKeypair();
    const dmId = "01950000-0000-7000-8000-000000000d10";
    const dmChanId = "01950000-0000-7000-8000-000000000d10";
    const callId = "01950000-0000-7000-8000-00000000c001";
    const bobId = "01950000-0000-7000-8000-00000000b002";
    const bobDevId = "01950000-0000-7000-8000-00000000bd02";

    app.state.view = "workspace";
    app.state.demoMode = false;
    app.state.user = { id: "01950000-0000-7000-8000-00000000a001", username: "alice", handle: "alice@home.example" };
    app.state.dms = [
      {
        id: dmId,
        channelId: dmChanId,
        is_group: false,
        peer: "bob",
        handle: "bob@peer.example",
        muted: false,
        participants: [{ id: bobId, username: "bob", handle: "bob@peer.example" }],
        peer_trust_tier: "peered",
        is_peered_domain: true,
        epoch: 1,
      },
    ];
    app.state.channels = [];
    app.state.activeChannelId = dmChanId;
    app._e2ee.deviceId = "01950000-0000-7000-8000-00000000ad01";
    app._e2ee.ikSigPub = aliceKp.publicKey;
    app._e2ee.ikSigPriv = aliceKp.secretKey;
    app._setCek(dmChanId, 1, cek);
    app._e2ee.peerKeysByDeviceId.set(bobDevId, { userId: bobId, ikSigPub: bobKp.publicKey });

    // Mock LiveKit with SFrame E2EE enabled
    let lastMek = null;
    class FakeKeyProvider {
      async setKey(k) {
        lastMek = k.slice();
      }
    }
    app.livekit = new LiveKitAdapter({
      onState: (st) => {
        app.state.call = st;
        app.render(RENDER_REGIONS.CALL_BAR | RENDER_REGIONS.HEADER);
      },
      livekitGlobal: {
        ExternalE2EEKeyProvider: FakeKeyProvider,
        Room: class {
          constructor() {
            this.isE2EEEnabled = false;
            this.localParticipant = {
              identity: "alice",
              setMicrophoneEnabled: async () => {},
              setCameraEnabled: async () => {},
            };
          }
          async setE2EEEnabled(v) {
            this.isE2EEEnabled = v;
            return true;
          }
          async connect() {}
          async disconnect() {}
        },
      },
    });

    const apiCalls = [];
    app.api = {
      getAccessToken: () => "HOME_JWT",
      getRefreshToken: () => null,
      clearTokens: () => {},
      logout: async () => {},
      endDmCall: async (d, c) => apiCalls.push({ fn: "endDmCall", d, c }),
      acceptDmCall: async (d, c) => {
        apiCalls.push({ fn: "acceptDmCall", d, c });
        return {
          call: {
            call_id: c,
            dm_id: d,
            initiator_id: bobId,
            initiator_handle: "bob@peer.example",
            call_type: "video",
            status: "active",
            is_federated: true,
          },
          federated_join: {
            host_domain: "peer.example",
            host_api_base_url: "https://peer.example",
            passport: "cfp1.mock",
            dm_id: d,
          },
        };
      },
      exchangeGuestPassport: async (passport, baseUrl) => {
        apiCalls.push({ fn: "exchangeGuestPassport", passport, baseUrl });
        return { access_token: "REMOTE_GUEST_JWT" };
      },
      joinChannelAtHost: async (baseUrl, chId, token) => {
        apiCalls.push({ fn: "joinChannelAtHost", baseUrl, chId, token });
        return { livekit_url: "wss://peer.example/livekit", token: "LK_TOK", room_name: "dm-room" };
      },
      getIceServers: async () => ({ ice_servers: [] }),
      sendP2pSignal: async (d, payload) => {
        apiCalls.push({ fn: "sendP2pSignal", d, signal_type: payload.signal_type });
        return { ok: true, relayed: "federated" };
      },
      downloadAttachment: async (attId) => {
        apiCalls.push({ fn: "downloadAttachment", attId });
        return new ArrayBuffer(12);
      },
    };

    app.render(RENDER_REGIONS.ALL);
    const headerButtons = collectNodes(root, (n) => n.tagName === "BUTTON").map((n) => n.textContent);
    assert.ok(headerButtons.includes("Voice Call"), "DM header must show Voice Call");
    assert.ok(headerButtons.includes("Video Call"), "DM header must show Video Call");
    assert.ok(headerButtons.includes("Send File Direct"), "DM header must show Send File Direct");

    // Muted DM suppresses ringing banner
    app.state.dms[0].muted = true;
    app.handleWsEvent({
      type: "dm_call_ring",
      payload: {
        call_id: callId,
        dm_id: dmId,
        initiator_id: bobId,
        initiator_handle: "bob@peer.example",
        call_type: "video",
        is_federated: true,
      },
    });
    assert.equal(app.state.incomingDmCall, null, "Muted DM must suppress incoming call banner");

    // Unmuted DM displays banner with Accept (Audio), Accept (Video), Decline
    app.state.dms[0].muted = false;
    app.handleWsEvent({
      type: "dm_call_ring",
      payload: {
        call_id: callId,
        dm_id: dmId,
        initiator_id: bobId,
        initiator_handle: "bob@peer.example",
        call_type: "video",
        is_federated: true,
      },
    });
    assert.ok(app.state.incomingDmCall);
    const bannerBtns = collectNodes(app._shell.bannersHost, (n) => n.tagName === "BUTTON").map((n) => n.textContent);
    assert.ok(bannerBtns.includes("Accept (Audio)"));
    assert.ok(bannerBtns.includes("Accept (Video)"));
    assert.ok(bannerBtns.includes("Decline"));

    // Accept federated call -> exchangeGuestPassport -> joinChannelAtHost -> LiveKit MEK
    await app.acceptDmCall(app.state.incomingDmCall, "video");
    const expectedMek = await deriveMek(cek, dmChanId, 1);
    assert.deepEqual(lastMek, expectedMek);
    assert.ok(apiCalls.some((c) => c.fn === "exchangeGuestPassport" && c.baseUrl === "https://peer.example"));
    assert.ok(apiCalls.some((c) => c.fn === "joinChannelAtHost" && c.token === "REMOTE_GUEST_JWT"));
    assert.equal(app.state.call.connected, true);

    // Incoming P2P file offer card shows IP disclosure notice
    const txId = "01950000-0000-7000-8000-00000000f555";
    const fileKey = new Uint8Array(32).fill(0x77);
    const offerPt = utf8Encode(
      JSON.stringify({
        transfer_id: txId,
        filename: "campfire-notes.txt",
        size_bytes: 2048,
        sha384: "a".repeat(96),
        file_key_b64: toBase64(fileKey),
        mime: "text/plain",
        chunk_size: 65536,
      }),
    );
    const encOffer = await encryptP2pSignal({
      cek,
      dmId,
      transferId: txId,
      senderUserId: bobId,
      epoch: 1,
      plaintext: offerPt,
      senderIkSigPriv: bobKp.secretKey,
    });
    await app._handleIncomingP2pSignal({
      dm_id: dmId,
      transfer_id: txId,
      sender_user_id: bobId,
      sender_device_id: bobDevId,
      signal_type: "offer",
      epoch: 1,
      nonce: toBase64(encOffer.nonce),
      ciphertext: toBase64(encOffer.ciphertext),
      sender_sig: toBase64(encOffer.senderSig),
    });
    assert.equal(app.state.p2pTransfers.length, 1);
    const callBarText = app._shell.workspace.callBarHost.textContent;
    assert.ok(callBarText.includes("campfire-notes.txt"));
    assert.ok(callBarText.includes("2.0 KiB"));
    assert.ok(callBarText.includes(P2P_IP_DISCLOSURE_NOTICE));

    const p2pKeyRef = app._p2pSessions.get(txId).fileKey;
    assert.ok(p2pKeyRef.some((b) => b !== 0));

    // Federated DM attachment summary preserved through _decryptRawMessage
    const rawMsg = await encryptChannelMessage({
      channelId: dmChanId,
      messageId: "01950000-0000-7000-8000-000000000099",
      authorId: bobId,
      senderDeviceId: bobDevId,
      epoch: 1,
      payloadObj: { v: 1, kind: "text", body: "see attached" },
      cek,
      ikSigPriv: bobKp.secretKey,
    });
    const decrypted = await app._decryptRawMessage(dmChanId, {
      ...rawMsg,
      author_id: bobId,
      created_at: "2026-12-27T12:00:00Z",
      attachments: [
        {
          attachment_id: "att-fed-1",
          ciphertext_byte_size: 4096,
          has_preview: true,
          origin_domain: "peer.example",
        },
      ],
    });
    assert.equal(decrypted.ok, true);
    assert.deepEqual(decrypted.attachments, [
      normalizeAttachmentSummary({
        attachment_id: "att-fed-1",
        ciphertext_byte_size: 4096,
        has_preview: true,
        origin_domain: "peer.example",
      }),
    ]);
    await app.downloadDmAttachment(dmChanId, decrypted.attachments[0]);
    assert.ok(apiCalls.some((c) => c.fn === "downloadAttachment" && c.attId === "att-fed-1"));

    // Timeout event clears call state
    app.handleWsEvent({
      type: "dm_call_timeout",
      payload: { call_id: callId, dm_id: dmId, ended: true },
    });
    assert.equal(app.state.activeDmCall, null);

    // logout() cancels P2P transfer, zeroes keys, clears call state
    await app.logout();
    assert.ok(p2pKeyRef.every((b) => b === 0), "P2P fileKey must be zeroed on logout");
    assert.equal(app._p2pSessions.size, 0);
    assert.equal(app.state.p2pTransfers.length, 0);
    assert.equal(app.state.activeDmCall, null);
    assert.equal(app.state.incomingDmCall, null);
    app.destroy();
  } finally {
    globalThis.document = origDoc;
    globalThis.localStorage = origLS;
    URL.revokeObjectURL = origRevoke;
    URL.createObjectURL = origCreate;
  }
});

test("security invariants: zero hardcoded hex colors, zero unsafe DOM sinks, zero inline style attributes, build asset registered", async () => {
  const hexRe = /#[0-9a-fA-F]{3,8}\b/g;
  const filesToCheck = ["src/p2p_file_transfer.js", "src/api.js", "src/ws.js", "src/styles.css", "src/app.js"];
  for (const rel of filesToCheck) {
    const content = await readFile(path.join(WEB_ROOT, rel), "utf8");
    assert.deepEqual(content.match(hexRe) ?? [], [], `Hardcoded hex color found in ${rel}`);
    for (const sink of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"]) {
      assert.equal(content.includes(sink), false, `Unsafe DOM sink ${sink} found in ${rel}`);
    }
  }
  const appJs = await readFile(path.join(WEB_ROOT, "src/app.js"), "utf8");
  assert.equal(/style\s*:/.test(appJs), false, "Inline style attribute violates CSP style-src 'self'");

  const buildMjs = await readFile(path.join(WEB_ROOT, "scripts/build.mjs"), "utf8");
  assert.equal(buildMjs.includes('"p2p_file_transfer.js"'), true);
});

test("Wave 4: validateFederatedCallHostUrl enforces https/loopback, no userinfo/query/fragment, and exact host_domain match", async () => {
  assert.equal(
    validateFederatedCallHostUrl("https://PEER.EXAMPLE:8443/", "peer.example"),
    "https://PEER.EXAMPLE:8443".toLowerCase(),
  );
  assert.equal(
    validateFederatedCallHostUrl("http://127.0.0.1:8000/", "127.0.0.1"),
    "http://127.0.0.1:8000",
  );
  assert.equal(
    validateFederatedCallHostUrl("http://localhost:8000", "LOCALHOST"),
    "http://localhost:8000",
  );

  const badCases = [
    ["https://evil.example", "peer.example"],
    ["https://peer.example.evil.example", "peer.example"],
    ["http://peer.example", "peer.example"],
    ["https://user:pass@peer.example", "peer.example"],
    ["https://@peer.example", "peer.example"],
    ["https://peer.example?x=1", "peer.example"],
    ["https://peer.example?", "peer.example"],
    ["https://peer.example#frag", "peer.example"],
    ["https://peer.example#", "peer.example"],
    ["https://peer.example", ""],
    ["https://peer.example", "peer.example@evil.example"],
    ["https://peer.example", "peer.example/path"],
    ["ftp://peer.example", "peer.example"],
  ];
  for (const [url, domain] of badCases) {
    assert.throws(() => validateFederatedCallHostUrl(url, domain), `Should reject (${url}, ${domain})`);
  }

  // Verify acceptDmCall refuses to call exchangeGuestPassport on host_domain mismatch.
  const origDoc = globalThis.document;
  const { doc, root } = createDomEnv();
  globalThis.document = doc;
  try {
    const app = new CampfireApp(root);
    const dmId = "01950000-0000-7000-8000-000000000d55";
    const callId = "01950000-0000-7000-8000-00000000c055";
    app._setCek(dmId, 1, new Uint8Array(32).fill(0x44));
    let exchanged = false;
    app.api = {
      acceptDmCall: async () => ({
        call: { call_id: callId, dm_id: dmId, call_type: "audio", status: "active", is_federated: true },
        federated_join: {
          host_domain: "peer.example",
          host_api_base_url: "https://evil.example",
          passport: "cfp1.mock",
          dm_id: dmId,
        },
      }),
      exchangeGuestPassport: async () => {
        exchanged = true;
        return { access_token: "SHOULD_NOT_HAPPEN" };
      },
      joinChannelAtHost: async () => {
        throw new Error("Should not call joinChannelAtHost");
      },
    };
    await app.acceptDmCall({ dm_id: dmId, call_id: callId, call_type: "audio" }, "audio");
    assert.equal(exchanged, false, "Must never call exchangeGuestPassport when host_api_base_url mismatches host_domain");
    app.destroy();
  } finally {
    globalThis.document = origDoc;
  }
});

test("Wave 4: LiveKitAdapter.join() cleans up prior room, listeners, and internally created worker", async () => {
  const rooms = [];
  const createdWorkers = [];
  let failEnable = false;

  class FakeKeyProvider {
    async setKey() {}
  }
  class FakeRoom {
    constructor() {
      this.isE2EEEnabled = false;
      this.disconnected = 0;
      this.onCalls = new Map();
      this.offCalls = new Map();
      this.localParticipant = {
        identity: "alice",
        setMicrophoneEnabled: async () => {},
        setCameraEnabled: async () => {},
      };
      rooms.push(this);
    }
    on(evt, fn) {
      this.onCalls.set(evt, [...(this.onCalls.get(evt) ?? []), fn]);
    }
    off(evt, fn) {
      this.offCalls.set(evt, [...(this.offCalls.get(evt) ?? []), fn]);
    }
    async setE2EEEnabled(v) {
      if (failEnable) throw new Error("boom");
      this.isE2EEEnabled = v;
      return true;
    }
    async connect() {}
    async disconnect() {
      this.disconnected += 1;
    }
  }

  const adapter = new LiveKitAdapter({
    livekitGlobal: {
      ExternalE2EEKeyProvider: FakeKeyProvider,
      createE2EEWorker: () => {
        const w = { terminated: 0, terminate() { this.terminated += 1; } };
        createdWorkers.push(w);
        return w;
      },
      Room: FakeRoom,
    },
  });

  const mek = new Uint8Array(32).fill(0x11);
  const r1 = await adapter.join({ channelId: "c1", livekitUrl: "wss://x", token: "t1", roomName: "r1", sframeKeyBytes: mek });
  assert.equal(r1.ok, true);
  assert.equal(createdWorkers.length, 1);

  // Second join must tear down first room, detach listeners, and terminate first internal worker.
  const r2 = await adapter.join({ channelId: "c2", livekitUrl: "wss://x", token: "t2", roomName: "r2", sframeKeyBytes: mek });
  assert.equal(r2.ok, true);
  assert.equal(rooms[0].disconnected, 1);
  assert.equal(rooms[0].offCalls.get("participantConnected")?.length, 1);
  assert.equal(rooms[0].offCalls.get("participantDisconnected")?.length, 1);
  assert.equal(createdWorkers[0].terminated, 1);

  // Failed join must also clean up its own room listeners & internal worker.
  failEnable = true;
  const r3 = await adapter.join({ channelId: "c3", livekitUrl: "wss://x", token: "t3", roomName: "r3", sframeKeyBytes: mek });
  assert.equal(r3.ok, false);
  assert.equal(rooms[1].disconnected, 1);
  assert.equal(createdWorkers[1].terminated, 1);
  assert.equal(rooms[2].offCalls.get("participantConnected")?.length, 1);
  assert.equal(rooms[2].offCalls.get("participantDisconnected")?.length, 1);
  assert.equal(createdWorkers[2].terminated, 1);

  // Externally supplied worker must NOT be terminated on leave().
  failEnable = false;
  const externalWorker = { terminated: 0, terminate() { this.terminated += 1; } };
  const r4 = await adapter.join({
    channelId: "c4",
    livekitUrl: "wss://x",
    token: "t4",
    roomName: "r4",
    sframeKeyBytes: mek,
    worker: externalWorker,
  });
  assert.equal(r4.ok, true);
  await adapter.leave();
  assert.equal(externalWorker.terminated, 0);
  assert.equal(rooms[3].disconnected, 1);
  assert.equal(rooms[3].offCalls.get("participantConnected")?.length, 1);
  assert.equal(rooms[3].offCalls.get("participantDisconnected")?.length, 1);
});

test("Wave 4: sanitizeFilename, P2P offer hardening, octet-stream Blob, device pinning, deferred revoke, handleAnswer catch", async () => {
  assert.equal(sanitizeFilename("../../etc/passwd"), "etcpasswd");
  assert.equal(sanitizeFilename("C:\\evil\\..\\\\payload.exe"), "C:evilpayload.exe");
  assert.equal(sanitizeFilename("....//foo.txt"), "foo.txt");
  assert.equal(sanitizeFilename("report\u202Efdp.exe\u200E\u200F\u2066\u2069\u202A"), "reportfdp.exe");
  assert.equal(sanitizeFilename("  \r\n\t\x00..hidden.env"), "hidden.env");
  assert.equal(sanitizeFilename("   ...  "), "download.bin");
  assert.equal(sanitizeFilename(""), "download.bin");
  assert.equal(sanitizeFilename(null), "download.bin");
  assert.equal(sanitizeFilename("a".repeat(300)).length, 255);

  // Receiver enforces default 512 MiB cap and custom cap.
  const fileKey = new Uint8Array(32).fill(0x55);
  const validSha = "a".repeat(96);
  assert.throws(
    () =>
      new P2pFileTransferReceiver({
        transferId: "01950000-0000-7000-8000-00000000f700",
        fileKey,
        sizeBytes: P2P_MAX_INCOMING_SIZE_BYTES + 1,
        expectedSha384: validSha,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      new P2pFileTransferReceiver({
        transferId: "01950000-0000-7000-8000-00000000f701",
        fileKey,
        sizeBytes: 101,
        expectedSha384: validSha,
        maxSizeBytes: 100,
      }),
    RangeError,
  );

  // App-level offer validation, Blob MIME forcing, duplicate offer, device pinning, deferred revoke, handleAnswer catch.
  const origDoc = globalThis.document;
  const origLS = globalThis.localStorage;
  const origBlob = globalThis.Blob;
  const origCreate = URL.createObjectURL;
  const origRevoke = URL.revokeObjectURL;
  const origSetTimeout = globalThis.setTimeout;
  const createdBlobs = [];
  const revokedUrls = [];
  const scheduledTimers = [];

  globalThis.Blob = class SpyBlob extends origBlob {
    constructor(parts, opts) {
      super(parts, opts);
      createdBlobs.push({ type: opts?.type, size: this.size });
    }
  };
  URL.createObjectURL = () => `blob:campfire-w4-${createdBlobs.length}`;
  URL.revokeObjectURL = (u) => revokedUrls.push(u);
  globalThis.setTimeout = (fn, ms, ...args) => {
    if (ms === 1000) {
      const handle = { fn, ms, args, unref() {} };
      scheduledTimers.push(handle);
      return handle;
    }
    return origSetTimeout(fn, ms, ...args);
  };

  const lsMap = new Map();
  globalThis.localStorage = {
    getItem: (k) => lsMap.get(k) ?? null,
    setItem: (k, v) => lsMap.set(k, String(v)),
    removeItem: (k) => lsMap.delete(k),
  };
  const { doc, root } = createDomEnv();
  globalThis.document = doc;

  try {
    const app = new CampfireApp(root);
    const cek = new Uint8Array(32).fill(0x66);
    const aliceKp = await pqSigKeypair();
    const bobKp = await pqSigKeypair();
    const bobKp2 = await pqSigKeypair();
    const dmId = "01950000-0000-7000-8000-000000000d88";
    const bobId = "01950000-0000-7000-8000-00000000b088";
    const bobDev1 = "01950000-0000-7000-8000-00000000bd88";
    const bobDev2 = "01950000-0000-7000-8000-00000000bd89";

    app.state.view = "workspace";
    app.state.user = { id: "01950000-0000-7000-8000-00000000a088", username: "alice" };
    app.state.dms = [
      { id: dmId, channelId: dmId, is_group: false, peer: "bob", participants: [{ id: bobId, username: "bob" }], peer_trust_tier: "local", is_peered_domain: true, epoch: 1 },
    ];
    app.state.activeChannelId = dmId;
    app._e2ee.deviceId = "01950000-0000-7000-8000-00000000ad88";
    app._e2ee.ikSigPub = aliceKp.publicKey;
    app._e2ee.ikSigPriv = aliceKp.secretKey;
    app._setCek(dmId, 1, cek);
    app._e2ee.peerKeysByDeviceId.set(bobDev1, { userId: bobId, ikSigPub: bobKp.publicKey });
    app._e2ee.peerKeysByDeviceId.set(bobDev2, { userId: bobId, ikSigPub: bobKp2.publicKey });
    app.api = {
      getAccessToken: () => "TOK",
      getIceServers: async () => ({ ice_servers: [] }),
      sendP2pSignal: async () => ({ ok: true }),
      downloadAttachment: async () => new ArrayBuffer(8),
    };

    const sendSigned = async ({ txId, devId, kp, signalType, obj }) => {
      const enc = await encryptP2pSignal({
        cek,
        dmId,
        transferId: txId,
        senderUserId: bobId,
        epoch: 1,
        plaintext: utf8Encode(JSON.stringify(obj)),
        senderIkSigPriv: kp.secretKey,
      });
      await app._handleIncomingP2pSignal({
        dm_id: dmId,
        transfer_id: txId,
        sender_user_id: bobId,
        sender_device_id: devId,
        signal_type: signalType,
        epoch: 1,
        nonce: toBase64(enc.nonce),
        ciphertext: toBase64(enc.ciphertext),
        sender_sig: toBase64(enc.senderSig),
      });
    };

    // Invalid offers rejected
    const badOffers = [
      { filename: "a.bin", size_bytes: P2P_MAX_INCOMING_SIZE_BYTES + 1, sha384: validSha, file_key_b64: toBase64(fileKey), chunk_size: 65536 },
      { filename: "a.bin", size_bytes: 10, sha384: "A".repeat(96), file_key_b64: toBase64(fileKey), chunk_size: 65536 },
      { filename: "a.bin", size_bytes: 10, sha384: "bad", file_key_b64: toBase64(fileKey), chunk_size: 65536 },
      { filename: "a.bin", size_bytes: 10, sha384: validSha, file_key_b64: toBase64(fileKey), chunk_size: 0 },
      { filename: "a.bin", size_bytes: 10, sha384: validSha, file_key_b64: toBase64(fileKey), chunk_size: P2P_MAX_CHUNK_SIZE + 1 },
      { filename: "a.bin", size_bytes: 10, sha384: validSha, file_key_b64: toBase64(fileKey), chunk_size: 12.5 },
    ];
    for (let i = 0; i < badOffers.length; i += 1) {
      const badTx = `01950000-0000-7000-8000-00000000b00${i}`;
      await sendSigned({ txId: badTx, devId: bobDev1, kp: bobKp, signalType: "offer", obj: badOffers[i] });
      assert.equal(app._p2pSessions.has(badTx), false, `Bad offer ${i} must be rejected`);
    }

    // Valid offer with dangerous filename & text/html MIME
    const { MockPeerConnection } = createMockRtcPair();
    app._rtcPeerConnectionImpl = MockPeerConnection;
    const payload = utf8Encode("<h1>not html</h1>");
    const payloadSha = await sha384Hex(payload);
    const txId = "01950000-0000-7000-8000-00000000f888";
    await sendSigned({
      txId,
      devId: bobDev1,
      kp: bobKp,
      signalType: "offer",
      obj: {
        filename: "../../\u202Eevil.html",
        size_bytes: payload.byteLength,
        sha384: payloadSha,
        file_key_b64: toBase64(fileKey),
        mime: "text/html",
        chunk_size: 65536,
      },
    });
    const txState = app.state.p2pTransfers.find((t) => t.transferId === txId);
    assert.equal(txState.filename, "evil.html");

    // Duplicate offer rejected cleanly without clobbering existing session
    const origCtx = app._p2pSessions.get(txId);
    await sendSigned({
      txId,
      devId: bobDev2,
      kp: bobKp2,
      signalType: "offer",
      obj: {
        filename: "hijack.exe",
        size_bytes: 1,
        sha384: validSha,
        file_key_b64: toBase64(new Uint8Array(32).fill(0x99)),
        chunk_size: 65536,
      },
    });
    assert.equal(app._p2pSessions.get(txId), origCtx);
    assert.equal(app.state.p2pTransfers.find((t) => t.transferId === txId).filename, "evil.html");

    // Follow-up frame from same user but different device_id rejected
    await sendSigned({ txId, devId: bobDev2, kp: bobKp2, signalType: "cancel", obj: { transfer_id: txId } });
    assert.equal(app._p2pSessions.has(txId), true, "Cancel from mismatched device_id must be ignored");

    // Complete a real mock P2P transfer with mime="text/html" and verify Blob type is forced to application/octet-stream
    const sender = new WebRtcP2pSession({
      role: "sender",
      transferId: txId,
      fileKey,
      sizeBytes: payload.byteLength,
      RTCPeerConnectionImpl: MockPeerConnection,
    });
    const sdpOffer = await sender.createOffer();
    let capturedAnswer = null;
    app.api.sendP2pSignal = async (_d, body) => {
      if (body.signal_type === "sdp_answer") {
        const pt = await decryptP2pSignal({
          cek,
          dmId,
          transferId: txId,
          senderUserId: app.state.user.id,
          epoch: 1,
          nonce: fromBase64(body.nonce),
          ciphertext: fromBase64(body.ciphertext),
          senderSig: fromBase64(body.sender_sig),
          senderIkSigPub: aliceKp.publicKey,
        });
        capturedAnswer = JSON.parse(utf8Decode(pt)).sdp;
      }
      return { ok: true };
    };
    await sendSigned({ txId, devId: bobDev1, kp: bobKp, signalType: "sdp_offer", obj: { sdp: sdpOffer } });
    await sender.handleAnswer(capturedAnswer);
    await sender.sendData(payload);
    // Allow async receive queue to settle.
    await new Promise((r) => origSetTimeout(r, 20));
    const completedTx = app.state.p2pTransfers.find((t) => t.transferId === txId);
    assert.equal(completedTx.status, "completed");
    assert.equal(createdBlobs.at(-1).type, "application/octet-stream");

    // Verify rendered download link & aria-label use sanitized filename
    app.render(RENDER_REGIONS.CALL_BAR);
    const dlLink = collectNodes(app._shell.workspace.callBarHost, (n) => n.tagName === "A")[0];
    assert.equal(dlLink.getAttribute("download"), "evil.html");
    const prog = collectNodes(app._shell.workspace.callBarHost, (n) => n.tagName === "PROGRESS")[0];
    assert.equal(prog.getAttribute("aria-label"), "evil.html transfer progress");

    // handleAnswer() throwing is caught cleanly and sets error status
    const txFail = "01950000-0000-7000-8000-00000000f991";
    app._p2pSessions.set(txFail, {
      transferId: txFail,
      dmId,
      channelId: dmId,
      epoch: 1,
      peerUserId: bobId,
      peerDeviceId: bobDev1,
      fileKey: new Uint8Array(32).fill(0x22),
      sourceBytes: new Uint8Array(4),
      session: {
        role: "sender",
        handleAnswer: async () => { throw new Error("bad sdp"); },
        cancel() {},
      },
    });
    app.state.p2pTransfers.push({ transferId: txFail, dmId, direction: "outgoing", filename: "x.bin", sizeBytes: 4, status: "connecting", progress: 0 });
    await sendSigned({ txId: txFail, devId: bobDev1, kp: bobKp, signalType: "sdp_answer", obj: { sdp: { type: "answer", sdp: "bad" } } });
    assert.equal(app.state.p2pTransfers.find((t) => t.transferId === txFail).status, "error");

    // Deferred URL.revokeObjectURL on decrypted downloadDmAttachment
    const deferKey = new Uint8Array(32).fill(0x5a);
    const deferNonce = new Uint8Array(12).fill(0x07);
    const deferRaw = utf8Encode("decrypted hello");
    const deferAad = utf8Encode(`campfire-att-v1|${String(dmId).trim().toLowerCase()}|att-defer-1|file`);
    const deferCt = await aesGcmEncrypt(deferKey, deferRaw, deferAad, deferNonce);
    const origDlAtt = app.api.downloadAttachment;
    app.api.downloadAttachment = async () => deferCt.ciphertext;
    const revBefore = revokedUrls.length;
    const schedBefore = scheduledTimers.length;
    const gotDec = await app.downloadDmAttachment(dmId, {
      attachment_id: "att-defer-1",
      filename: "hello.txt",
      file_key_b64: toBase64(deferKey),
      nonce_b64: toBase64(deferNonce),
      sha384: await sha384Hex(deferRaw),
      pad_v: 0,
    });
    app.api.downloadAttachment = origDlAtt;
    assert.deepEqual(gotDec, deferRaw);
    assert.equal(revokedUrls.length, revBefore, "URL.revokeObjectURL must NOT be called synchronously after a.click()");
    assert.equal(scheduledTimers.length, schedBefore + 1);
    scheduledTimers.at(-1).fn();
    assert.equal(revokedUrls.length, revBefore + 1, "Deferred timer must revoke the blob URL");

    app.destroy();
  } finally {
    globalThis.document = origDoc;
    globalThis.localStorage = origLS;
    globalThis.Blob = origBlob;
    URL.createObjectURL = origCreate;
    URL.revokeObjectURL = origRevoke;
    globalThis.setTimeout = origSetTimeout;
  }
});

test("Wave 4: 0-byte send emits onProgress and _waitForBackpressure clears timers and restores onbufferedamountlow", async () => {
  // 0-byte send emits onProgress
  const { MockPeerConnection } = createMockRtcPair();
  const empty = new Uint8Array(0);
  const emptySha = await sha384Hex(empty);
  const fileKey = new Uint8Array(32).fill(0x7e);
  const txId = "01950000-0000-7000-8000-00000000e000";
  const progressEvents = [];
  const sender = new WebRtcP2pSession({
    role: "sender",
    transferId: txId,
    fileKey,
    sizeBytes: 0,
    RTCPeerConnectionImpl: MockPeerConnection,
    onProgress: (e) => progressEvents.push(e),
  });
  const receiver = new WebRtcP2pSession({
    role: "receiver",
    transferId: txId,
    fileKey,
    sizeBytes: 0,
    expectedSha384: emptySha,
    RTCPeerConnectionImpl: MockPeerConnection,
  });
  await sender.handleAnswer(await receiver.handleOffer(await sender.createOffer()));
  await sender.sendData(empty);
  assert.deepEqual(progressEvents, [{ bytesTransferred: 0, totalBytes: 0 }]);

  // _waitForBackpressure clears fallback timer and removes listeners (EventTarget path)
  const origSetTimeout = globalThis.setTimeout;
  const origClearTimeout = globalThis.clearTimeout;
  let clearedCount = 0;
  let scheduledCount = 0;
  globalThis.setTimeout = (fn, ms) => {
    scheduledCount += 1;
    return origSetTimeout(fn, ms);
  };
  globalThis.clearTimeout = (id) => {
    clearedCount += 1;
    return origClearTimeout(id);
  };
  try {
    const bpSession = new WebRtcP2pSession({ role: "sender", transferId: txId, maxBufferedAmount: 1024 });
    const fakeDc = new FakeEventTarget();
    fakeDc.bufferedAmount = 4096;
    bpSession._dc = fakeDc;
    const wait1 = bpSession._waitForBackpressure();
    queueMicrotask(() => {
      fakeDc.bufferedAmount = 0;
      fakeDc.dispatch("bufferedamountlow", {});
    });
    await wait1;
    assert.equal(scheduledCount, 1);
    assert.equal(clearedCount, 1);
    assert.equal((fakeDc._listeners.get("bufferedamountlow") ?? []).length, 0);
    assert.equal((fakeDc._listeners.get("close") ?? []).length, 0);

    // Legacy onbufferedamountlow path restores original handler with zero chaining across multiple waits.
    let origCalled = 0;
    const origHandler = () => { origCalled += 1; };
    const legacyDc = { bufferedAmount: 4096, onbufferedamountlow: origHandler };
    bpSession._dc = legacyDc;
    for (let i = 0; i < 3; i += 1) {
      legacyDc.bufferedAmount = 4096;
      const p = bpSession._waitForBackpressure();
      queueMicrotask(() => {
        legacyDc.bufferedAmount = 0;
        legacyDc.onbufferedamountlow();
      });
      await p;
      assert.equal(legacyDc.onbufferedamountlow, origHandler, "Must restore original onbufferedamountlow after settle");
    }
    assert.equal(origCalled, 3);
    assert.equal(scheduledCount, 4);
    assert.equal(clearedCount, 4);
  } finally {
    globalThis.setTimeout = origSetTimeout;
    globalThis.clearTimeout = origClearTimeout;
  }
});
