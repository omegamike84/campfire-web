import test from "node:test";
import assert from "node:assert/strict";
import { readFile, stat } from "node:fs/promises";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { CampfireApiClient } from "../src/api.js";
import { CampfireApp, P2P_IP_DISCLOSURE_NOTICE, RENDER_REGIONS, normalizeAttachmentSummary } from "../src/app.js";
import {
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
