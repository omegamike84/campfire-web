import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { CampfireApp } from "../src/app.js";
import {
  createMemoryStoreAdapter,
  DM_RATCHETS_CACHE_KEY,
  TOFU_PINS_CACHE_KEY,
} from "../src/cache.js";
import {
  formatFingerprint,
  fromBase64,
  generateAesKeyBytes,
  registerPqProvider,
  sha384Hex,
  toBase64,
  toHex,
  utf8Decode,
  utf8Encode,
} from "../src/crypto.js";
import {
  decryptAndVerifyMessage,
  encryptChannelMessage,
  signDeviceSelfSig,
} from "../src/e2ee_protocol.js";
import { createDirectWasmPqProvider, WASM_INTEGRITY_SHA384 } from "../src/pq_wasm_loader.js";
import {
  ReplayOrExpiredKeyError,
  SPQR_KEM_INTERVAL,
  SpqrDoubleRatchet,
  x25519Keygen,
} from "../src/ratchet.js";
import { applyTreeKemCommit } from "../src/treekem.js";
import { KNOWN_WS_EVENTS, PHASE16_WS_EVENTS } from "../src/ws.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const WASM_PATH = path.join(WEB_ROOT, "public", "assets", "campfire_pq.wasm");
const SCALE_VECTORS_PATH = path.resolve(
  WEB_ROOT,
  "../campfire-sdk/vectors/pqc_scale_v2_vectors.json",
);

const wasmBytes = new Uint8Array(await readFile(WASM_PATH));
const pq = await createDirectWasmPqProvider(wasmBytes, {
  expectedSha384: WASM_INTEGRITY_SHA384,
});
const scaleVectors = JSON.parse(await readFile(SCALE_VECTORS_PATH, "utf8"));

function installFakeDom() {
  class FakeNode {
    constructor(tag, text = "") {
      this.tagName = String(tag).toUpperCase();
      this.nodeType = tag === "#text" ? 3 : tag === "#fragment" ? 11 : 1;
      this.textContent = text;
      this.className = "";
      this.childNodes = [];
      this.attrs = new Map();
      this.listeners = new Map();
      this.value = "";
      this.dataset = {};
      this.style = { setProperty() {} };
      this.scrollTop = 0;
      this.classList = {
        add() {},
        remove() {},
        toggle() {},
        contains() {
          return false;
        },
      };
    }
    get firstChild() {
      return this.childNodes[0] ?? null;
    }
    appendChild(child) {
      if (child && child.nodeType === 11) {
        for (const c of [...child.childNodes]) this.childNodes.push(c);
        child.childNodes = [];
      } else if (child) {
        this.childNodes.push(child);
      }
      return child;
    }
    removeChild(child) {
      const idx = this.childNodes.indexOf(child);
      if (idx >= 0) this.childNodes.splice(idx, 1);
      return child;
    }
    replaceChildren(...children) {
      this.childNodes = [];
      for (const c of children) this.appendChild(c);
    }
    setAttribute(k, v) {
      this.attrs.set(k, String(v));
      if (k === "value") this.value = String(v);
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    removeAttribute(k) {
      this.attrs.delete(k);
    }
    addEventListener(type, fn) {
      const list = this.listeners.get(type) ?? [];
      list.push(fn);
      this.listeners.set(type, list);
    }
    removeEventListener(type, fn) {
      const list = this.listeners.get(type) ?? [];
      this.listeners.set(
        type,
        list.filter((f) => f !== fn),
      );
    }
    focus() {}
    blur() {}
    querySelector() {
      return null;
    }
    querySelectorAll() {
      return [];
    }
    getBoundingClientRect() {
      return { top: 0, left: 0, width: 800, height: 600 };
    }
  }

  function collectText(node) {
    if (!node) return "";
    if (node.nodeType === 3) return node.textContent;
    return (node.childNodes ?? []).map(collectText).join(" ");
  }

  const prevDocument = globalThis.document;
  const prevWindow = globalThis.window;
  const prevLocalStorage = globalThis.localStorage;
  const prevMatchMedia = globalThis.matchMedia;

  const store = new Map();
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
    clear: () => store.clear(),
  };
  globalThis.document = {
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => new FakeNode("#text", String(text)),
    createDocumentFragment: () => new FakeNode("#fragment"),
    getElementById: () => null,
    activeElement: null,
    documentElement: new FakeNode("html"),
    body: new FakeNode("body"),
    addEventListener() {},
    removeEventListener() {},
  };
  globalThis.window = {
    addEventListener() {},
    removeEventListener() {},
    innerWidth: 1280,
    innerHeight: 800,
    location: { origin: "https://hearth.example", hostname: "hearth.example", protocol: "https:" },
  };
  globalThis.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });

  return {
    root: new FakeNode("div"),
    collectText,
    restore() {
      globalThis.document = prevDocument;
      globalThis.window = prevWindow;
      globalThis.localStorage = prevLocalStorage;
      globalThis.matchMedia = prevMatchMedia;
    },
  };
}

function makeFp(byteHex) {
  return byteHex.repeat(48);
}

test("1. EncryptedCache persists TOFU pins across reload with zero plaintext on disk", async () => {
  const dom = installFakeDom();
  const adapter = createMemoryStoreAdapter();
  const keyBytes = await generateAesKeyBytes();
  const peerDevId = "01950000-0000-7000-8000-00000000peer";
  const peerFp = makeFp("ab");
  const serverFp = makeFp("cd");

  const app1 = new CampfireApp(dom.root);
  const app2 = new CampfireApp(dom.root);
  const app3 = new CampfireApp(dom.root);
  try {
    await app1.initEncryptedCache({ adapter, keyBytes });
    assert.equal(app1._setTofuPin(peerDevId, peerFp), true);
    assert.equal(app1.verifyOrPinServerKey("hearth.example", serverFp).ok, true);
    await app1._persistTofuPins();

    // Verify strictly encrypted blob on disk — zero plaintext fingerprints or IDs.
    const rawDump = adapter._dumpRaw();
    assert.ok(rawDump[TOFU_PINS_CACHE_KEY]);
    const rawJson = JSON.stringify(rawDump);
    assert.equal(rawJson.includes(peerFp), false);
    assert.equal(rawJson.includes(serverFp), false);
    assert.equal(rawJson.includes(peerDevId), false);
    assert.equal(rawJson.includes("hearth.example"), false);

    // Reload with the same key restores pins BEFORE first key fetch.
    await app2.initEncryptedCache({ adapter, keyBytes });
    assert.equal(app2._e2ee.tofuFingerprints.get(peerDevId), peerFp);
    assert.equal(app2._e2ee.tofuFingerprints.get("server:hearth.example"), serverFp);

    // Wrong key purges unreadable pin blob and fails closed (empty pin map).
    const wrongKeyBytes = await generateAesKeyBytes();
    await app3.initEncryptedCache({ adapter, keyBytes: wrongKeyBytes });
    assert.equal(app3._e2ee.tofuFingerprints.size, 0);
    assert.equal(adapter._dumpRaw()[TOFU_PINS_CACHE_KEY], undefined);
  } finally {
    app1.destroy();
    app2.destroy();
    app3.destroy();
    dom.restore();
  }
});

test("2. Two-step pin recovery UI keeps fail-closed until both clicks confirm and uses plain language", async () => {
  const dom = installFakeDom();
  const adapter = createMemoryStoreAdapter();
  const keyBytes = await generateAesKeyBytes();
  registerPqProvider(pq);

  const peerDevId = "01950000-0000-7000-8000-0000000000b1";
  const oldFp = makeFp("11");
  const newSigKp = await pq.sigKeypair();
  const newKemKp = await pq.kemKeypair();
  const newSelfSig = await signDeviceSelfSig(
    peerDevId,
    newSigKp.publicKey,
    newKemKp.publicKey,
    newSigKp.secretKey,
  );
  const newFp = await sha384Hex(newSigKp.publicKey);
  const oldCode = formatFingerprint(oldFp, 4, 24);
  const newCode = formatFingerprint(newFp, 4, 24);

  const app = new CampfireApp(dom.root);
  const reloadedApp = new CampfireApp(dom.root);
  try {
    await app.initEncryptedCache({ adapter, keyBytes });
    app._e2ee.deviceId = "01950000-0000-7000-8000-0000000000a1";
    const ownKem = await pq.kemKeypair();
    const ownSig = await pq.sigKeypair();
    app._e2ee.ikSigPub = ownSig.publicKey;
    app._e2ee.ikSigPriv = ownSig.secretKey;
    app._e2ee.dkKemPub = ownKem.publicKey;
    app._e2ee.dkKemPriv = ownKem.secretKey;
    app._setTofuPin(peerDevId, oldFp);
    await app._persistTofuPins();

    app.api.listAllChannelKeys = async () => [
      {
        user_id: "peer-user-1",
        username: "alice",
        device_id: peerDevId,
        ik_sig_pub: toBase64(newSigKp.publicKey),
        dk_kem_pub: toBase64(newKemKp.publicKey),
        device_self_sig: toBase64(newSelfSig),
      },
    ];
    app.api.getMyEnvelopes = async () => [];

    await app._hydrateChannelKeysAndCek("01950000-0000-7000-8000-000000000ch1", { force: true });

    // Must remain fail-closed immediately after mismatch.
    assert.equal(app._e2ee.tofuFingerprints.get(peerDevId), oldFp);
    assert.equal(app.state.pinMismatches.length, 1);
    assert.equal(app.state.pinMismatches[0].step, 0);

    // Calling step 2 before step 1 MUST fail closed.
    const skippedRes = await app.confirmPinRecovery(peerDevId);
    assert.equal(skippedRes.ok, false);
    assert.equal(skippedRes.error, "confirmation_required");
    assert.equal(app._e2ee.tofuFingerprints.get(peerDevId), oldFp);

    // Check rendered banner copy: exact step 1 label, both 24x4 uppercase codes, zero jargon.
    const bannerStep0 = dom.collectText(app._shell.bannersHost);
    assert.ok(bannerStep0.includes("Forget Old Pin & Trust New Key"));
    assert.ok(bannerStep0.includes(oldCode));
    assert.ok(bannerStep0.includes(newCode));
    for (const jargon of [/\bTOFU\b/i, /\bepoch\b/i, /\bCEK\b/i, /ik_sig_pub/i]) {
      assert.equal(jargon.test(bannerStep0), false, `Forbidden jargon found: ${jargon}`);
    }

    // Step 1 arms confirmation but MUST NOT replace pin yet.
    assert.equal(app.beginPinRecovery(peerDevId), true);
    assert.equal(app._e2ee.tofuFingerprints.get(peerDevId), oldFp);
    const bannerStep1 = dom.collectText(app._shell.bannersHost);
    assert.ok(bannerStep1.includes("Confirm: Replace Saved Key"));
    for (const jargon of [/\bTOFU\b/i, /\bepoch\b/i, /\bCEK\b/i, /ik_sig_pub/i]) {
      assert.equal(jargon.test(bannerStep1), false, `Forbidden jargon found: ${jargon}`);
    }

    // Cancel returns to step 0 without replacing pin.
    app.cancelPinRecovery(peerDevId);
    assert.equal(app.state.pinMismatches[0].step, 0);
    assert.equal(app._e2ee.tofuFingerprints.get(peerDevId), oldFp);

    // Complete both clicks -> pin replaced & persisted across reload.
    app.beginPinRecovery(peerDevId);
    const confirmRes = await app.confirmPinRecovery(peerDevId);
    assert.equal(confirmRes.ok, true);
    assert.equal(app._e2ee.tofuFingerprints.get(peerDevId), newFp);
    assert.equal(app.state.pinMismatches.length, 0);

    await reloadedApp.initEncryptedCache({ adapter, keyBytes });
    assert.equal(reloadedApp._e2ee.tofuFingerprints.get(peerDevId), newFp);

    // Server key mismatch also triggers the same fail-closed two-step flow.
    const serverRes1 = app.verifyOrPinServerKey("camp.example", oldFp);
    assert.equal(serverRes1.ok, true);
    const serverRes2 = app.verifyOrPinServerKey("camp.example", newFp);
    assert.equal(serverRes2.ok, false);
    assert.equal(serverRes2.mismatch, true);
    assert.equal(app._e2ee.tofuFingerprints.get("server:camp.example"), oldFp);
    assert.equal(app.state.pinMismatches.length, 1);
    app.beginPinRecovery("server:camp.example");
    assert.equal((await app.confirmPinRecovery("server:camp.example")).ok, true);
    assert.equal(app._e2ee.tofuFingerprints.get("server:camp.example"), newFp);
  } finally {
    app.destroy();
    reloadedApp.destroy();
    registerPqProvider(null);
    dom.restore();
  }
});

test("3. Live WS treekem_commit verifies pinned sender sig, applies via applyTreeKemCommit, and falls back cleanly", async () => {
  assert.ok(PHASE16_WS_EVENTS.includes("treekem_commit"));
  assert.ok(KNOWN_WS_EVENTS.has("treekem_commit"));

  const dom = installFakeDom();
  registerPqProvider(pq);
  const tk = scaleVectors.treekem_v2;
  const commit = tk.commit_payload;
  const senderPub = fromBase64(tk.sender_ik_sig_pub_b64);
  const senderFp = await sha384Hex(senderPub);
  const cap = 8;

  function buildLeafState(leafIdx) {
    const nodePrivs = new Map();
    const nodePubs = new Map();
    let idx = cap - 1 + leafIdx;
    while (true) {
      const privB64 = tk.initial_node_privs_b64[String(idx)];
      if (privB64) nodePrivs.set(idx, fromBase64(privB64));
      if (idx === 0) break;
      idx = Math.floor((idx - 1) / 2);
    }
    for (const [k, v] of Object.entries(tk.initial_node_pubs_b64)) {
      nodePubs.set(Number(k), fromBase64(v));
    }
    return { ownLeafIdx: leafIdx, leafCount: commit.leaf_count, epoch: commit.epoch - 1, nodePrivs, nodePubs };
  }

  // Direct applyTreeKemCommit helper sanity check
  const direct = await applyTreeKemCommit({
    commitPayload: commit,
    leafState: buildLeafState(1),
    senderIkSigPub: senderPub,
    channelId: tk.channel_id,
    verifySigFn: (m, s, p) => pq.sigVerify(m, s, p),
    kemDecapFn: (ct, sk, pub) => pq.kemDecapsulate(ct, sk, pub),
  });
  assert.equal(toHex(direct.cek), tk.expected_cek_hex);
  assert.equal(direct.nextLeafState.epoch, commit.epoch);

  const app = new CampfireApp(dom.root);
  try {
    app._e2ee.peerKeysByDeviceId.set(commit.sender_device_id, {
      userId: "sender-user",
      username: "leader",
      deviceId: commit.sender_device_id,
      ikSigPub: senderPub,
    });
    app._e2ee.tofuFingerprints.set(commit.sender_device_id, senderFp);

    // 3a. Tampered signature fails closed without installing CEK or calling fallback.
    let listCalls = 0;
    app.api.listChannelTreekemCommits = async () => {
      listCalls += 1;
      return { commits: [] };
    };
    const badRes = await app.handleTreekemCommit({ ...commit, epoch: commit.epoch + 1 });
    assert.equal(badRes.ok, false);
    assert.equal(badRes.reason, "invalid_signature");
    assert.equal(listCalls, 0);
    assert.equal(app._getCek(tk.channel_id, commit.epoch + 1), null);

    // 3b. Pinned key mismatch fails closed and records recovery item.
    app._e2ee.tofuFingerprints.set(commit.sender_device_id, makeFp("ee"));
    const mismatchRes = await app.handleTreekemCommit(commit);
    assert.equal(mismatchRes.ok, false);
    assert.equal(mismatchRes.reason, "pinned_key_mismatch");
    assert.equal(app.state.pinMismatches.length, 1);

    // Restore valid pin and test WS dispatch with local leaf state.
    app._e2ee.tofuFingerprints.set(commit.sender_device_id, senderFp);
    app.state.pinMismatches = [];
    app._e2ee.treekemLeafStates.set(tk.channel_id, buildLeafState(2));

    const okRes = await app.handleTreekemCommit(commit);
    assert.equal(okRes.ok, true);
    assert.equal(okRes.mode, "treekem_applied");
    const installed = app._e2ee.channelCeks.get(tk.channel_id)?.get(commit.epoch);
    assert.ok(installed instanceof Uint8Array);
    assert.equal(toHex(installed), tk.expected_cek_hex);
    assert.equal(app._e2ee.treekemLeafStates.get(tk.channel_id).epoch, commit.epoch);

    // 3c. Without local leaf state, falls back cleanly to listChannelTreekemCommits + envelope sync.
    app._e2ee.treekemLeafStates.delete(tk.channel_id);
    app._e2ee.cekKeyring.clear();
    let hydrated = false;
    app._refreshChannelEnvelopesAndMessages = async () => {
      hydrated = true;
    };
    const fbRes = await app.handleTreekemCommit(commit);
    assert.equal(fbRes.ok, true);
    assert.equal(fbRes.mode, "fallback_sync");
    assert.equal(listCalls, 1);
    assert.equal(hydrated, true);
  } finally {
    app.destroy();
    registerPqProvider(null);
    dom.restore();
  }
});

test("4. SpqrDoubleRatchet multi-turn, out-of-order, PQ KEM step, persistence, and strict deniable_dm_v1 binding", async () => {
  const dom = installFakeDom();
  const adapter = createMemoryStoreAdapter();
  const keyBytes = await generateAesKeyBytes();
  registerPqProvider(pq);

  const chId = "01950000-0000-7000-8000-000000000dm1";
  const aliceId = "01950000-0000-7000-8000-0000000000u1";
  const bobId = "01950000-0000-7000-8000-0000000000u2";
  const aliceDev = "01950000-0000-7000-8000-0000000000d1";
  const bobDev = "01950000-0000-7000-8000-0000000000d2";

  const sharedSecret = new Uint8Array(32).fill(0x5a);
  const bobDh = await x25519Keygen();
  const bobKem = await pq.kemKeypair();
  const aliceSig = await pq.sigKeypair();
  const bobSig = await pq.sigKeypair();

  const aliceRatchet = await SpqrDoubleRatchet.initInitiator({
    channelId: chId,
    sharedSecret,
    remoteDhPub: bobDh.publicKey,
    remoteKemPub: bobKem.publicKey,
  });
  const bobRatchet = SpqrDoubleRatchet.initResponder({
    channelId: chId,
    sharedSecret,
    localDhPriv: bobDh.privateKey,
    localDhPub: bobDh.publicKey,
    localKemPriv: bobKem.secretKey,
    localKemPub: bobKem.publicKey,
  });

  const aliceApp = new CampfireApp(dom.root);
  const bobApp = new CampfireApp(dom.root);
  const aliceReloaded = new CampfireApp(dom.root);

  try {
    await aliceApp.initEncryptedCache({ adapter, keyBytes });
    aliceApp.state.demoMode = false;
    aliceApp.state.user = { id: aliceId, username: "alice" };
    aliceApp.state.dms = [{ id: chId, channelId: chId, is_group: false, participants: [{ id: aliceId }, { id: bobId }] }];
    aliceApp.state.activeChannelId = chId;
    aliceApp.state.deniableDmV1Enabled = true;
    aliceApp._e2ee.deviceId = aliceDev;
    aliceApp._e2ee.ikSigPub = aliceSig.publicKey;
    aliceApp._e2ee.ikSigPriv = aliceSig.secretKey;
    aliceApp._setCek(chId, 1, new Uint8Array(32).fill(0x77));

    const sentEnvelopes = [];
    aliceApp.api.sendMessage = async (_ch, env) => {
      sentEnvelopes.push(env);
      return { id: env.id, created_at: new Date().toISOString() };
    };
    aliceApp.api.editMessage = async (_ch, _msgId, payload) => {
      sentEnvelopes.push({ edited: true, ...payload });
      return { edited_at: new Date().toISOString() };
    };

    // 4a. Non-ratcheted 1:1 DM with deniableDmV1Enabled=true MUST stay signed with full hybrid sender_sig!
    aliceApp.state.composerText = "signed non-ratcheted dm";
    await aliceApp.submitComposer();
    assert.equal(sentEnvelopes.length, 1);
    assert.equal(typeof sentEnvelopes[0].sender_sig, "string");
    assert.ok(sentEnvelopes[0].sender_sig.length > 100);
    assert.equal(sentEnvelopes[0].ratchet_header, undefined);

    // Edit of non-ratcheted 1:1 DM MUST also stay signed.
    await aliceApp.editLiveMessage(chId, sentEnvelopes[0].id, "edited signed dm");
    assert.equal(sentEnvelopes.length, 2);
    assert.equal(typeof sentEnvelopes[1].sender_sig, "string");
    assert.ok(sentEnvelopes[1].sender_sig.length > 100);

    // 4b. Activate SPQR ratchet -> persisted in EncryptedCache (zero plaintext) & deniable=true allowed!
    await aliceApp.setDmRatchet(chId, aliceRatchet);
    const rawCache = JSON.stringify(adapter._dumpRaw());
    assert.ok(adapter._dumpRaw()[DM_RATCHETS_CACHE_KEY]);
    assert.equal(rawCache.includes(chId), false);

    // Send 18 messages across the SPQR_KEM_INTERVAL (16) boundary!
    const ratchetedEnvs = [];
    for (let i = 0; i < SPQR_KEM_INTERVAL + 2; i += 1) {
      aliceApp.state.composerText = `spqr-msg-${i}`;
      await aliceApp.submitComposer();
      const env = sentEnvelopes[sentEnvelopes.length - 1];
      assert.equal(env.sender_sig, null, `expected deniable sender_sig=null for ratcheted msg ${i}`);
      assert.equal(env.chain_index, i);
      assert.ok(env.ratchet_header && env.ratchet_header.dh_pub_b64);
      ratchetedEnvs.push(env);
    }
    // Message at SPQR_KEM_INTERVAL MUST trigger mid-chain PQ KEM ratchet step.
    assert.ok(ratchetedEnvs[SPQR_KEM_INTERVAL].ratchet_header.kem_ciphertext_b64);
    assert.equal(ratchetedEnvs[SPQR_KEM_INTERVAL].ratchet_header.pq_at, SPQR_KEM_INTERVAL);

    // Without dmRatchet, decryptAndVerifyMessage MUST fail closed with unsupported_ratchet_envelope.
    const rejectedNoRatchet = await decryptAndVerifyMessage({
      rawMessage: { ...ratchetedEnvs[0], channel_id: chId, author_id: aliceId },
      channelId: chId,
      cek: new Uint8Array(32).fill(0x77),
      senderIkSigPub: aliceSig.publicKey,
      allowDeniable1to1: true,
      dmRatchet: null,
    });
    assert.equal(rejectedNoRatchet.ok, false);
    assert.equal(rejectedNoRatchet.error, "unsupported_ratchet_envelope");

    // Set up Bob's app with responder ratchet and decrypt out-of-order first (msg 1 before msg 0)!
    bobApp.state.dms = [{ id: chId, channelId: chId, is_group: false, participants: [{ id: aliceId }, { id: bobId }] }];
    bobApp._e2ee.deviceId = bobDev;
    bobApp._e2ee.ikSigPub = bobSig.publicKey;
    bobApp._e2ee.ikSigPriv = bobSig.secretKey;
    bobApp._e2ee.peerKeysByDeviceId.set(aliceDev, {
      userId: aliceId,
      username: "alice",
      deviceId: aliceDev,
      ikSigPub: aliceSig.publicKey,
    });
    await bobApp.setDmRatchet(chId, bobRatchet);

    const dec1 = await bobApp._decryptRawMessage(chId, {
      ...ratchetedEnvs[1],
      channel_id: chId,
      author_id: aliceId,
    });
    assert.equal(dec1.ok, true);
    assert.equal(dec1.text, "spqr-msg-1");
    assert.equal(dec1.verified, false);

    const dec0 = await bobApp._decryptRawMessage(chId, {
      ...ratchetedEnvs[0],
      channel_id: chId,
      author_id: aliceId,
    });
    assert.equal(dec0.ok, true);
    assert.equal(dec0.text, "spqr-msg-0");

    // Replay of msg 0 MUST fail closed.
    const replay0 = await bobApp._decryptRawMessage(chId, {
      ...ratchetedEnvs[0],
      channel_id: chId,
      author_id: aliceId,
    });
    assert.equal(replay0.ok, false);

    // Decrypt messages 2..17 (including PQ KEM step at 16).
    for (let i = 2; i < ratchetedEnvs.length; i += 1) {
      const dec = await bobApp._decryptRawMessage(chId, {
        ...ratchetedEnvs[i],
        channel_id: chId,
        author_id: aliceId,
      });
      assert.equal(dec.ok, true, `failed decrypting msg ${i}: ${dec.decryptError}`);
      assert.equal(dec.text, `spqr-msg-${i}`);
    }

    // Bob replies back to Alice -> triggers DH ratchet turn!
    const bobReply = await encryptChannelMessage({
      channelId: chId,
      messageId: "01950000-0000-7000-8000-00000000r001",
      authorId: bobId,
      senderDeviceId: bobDev,
      epoch: 1,
      payloadObj: { v: 1, kind: "text", body: "reply-from-bob" },
      cek: null,
      ikSigPriv: bobSig.secretKey,
      deniable: false,
      pad: true,
      dmRatchet: bobRatchet,
    });
    assert.equal(typeof bobReply.sender_sig, "string");

    // Restore Alice's ratchet from EncryptedCache across reload and decrypt Bob's signed reply!
    await aliceReloaded.initEncryptedCache({ adapter, keyBytes });
    assert.equal(aliceReloaded._hasActiveDmRatchet(chId), true);
    aliceReloaded.state.dms = [{ id: chId, channelId: chId, is_group: false, participants: [{ id: aliceId }, { id: bobId }] }];
    aliceReloaded._e2ee.peerKeysByDeviceId.set(bobDev, {
      userId: bobId,
      username: "bob",
      deviceId: bobDev,
      ikSigPub: bobSig.publicKey,
    });
    const decReply = await aliceReloaded._decryptRawMessage(chId, {
      ...bobReply,
      channel_id: chId,
      author_id: bobId,
    });
    assert.equal(decReply.ok, true);
    assert.equal(decReply.verified, true);
    assert.equal(decReply.text, "reply-from-bob");

    // Direct replay rejection error class check
    await assert.rejects(
      () =>
        bobRatchet.decryptAt(
          0,
          ratchetedEnvs[0].id,
          aliceId,
          1,
          aliceDev,
          fromBase64(ratchetedEnvs[0].nonce),
          fromBase64(ratchetedEnvs[0].ciphertext),
          ratchetedEnvs[0].ratchet_header,
        ),
      ReplayOrExpiredKeyError,
    );

    // Sanity check deniable=false with deniableDmV1Enabled=false stays signed even with active ratchet!
    aliceReloaded.state.demoMode = false;
    aliceReloaded.state.user = { id: aliceId, username: "alice" };
    aliceReloaded.state.activeChannelId = chId;
    aliceReloaded.state.deniableDmV1Enabled = false;
    aliceReloaded._e2ee.deviceId = aliceDev;
    aliceReloaded._e2ee.ikSigPub = aliceSig.publicKey;
    aliceReloaded._e2ee.ikSigPriv = aliceSig.secretKey;
    aliceReloaded.api.sendMessage = async (_ch, env) => {
      sentEnvelopes.push(env);
      return { id: env.id, created_at: new Date().toISOString() };
    };
    aliceReloaded.state.composerText = "signed ratcheted dm";
    await aliceReloaded.submitComposer();
    const lastEnv = sentEnvelopes[sentEnvelopes.length - 1];
    assert.equal(typeof lastEnv.sender_sig, "string");
    assert.ok(lastEnv.ratchet_header);
    assert.ok(utf8Decode(utf8Encode("ok")) === "ok");
  } finally {
    aliceApp.destroy();
    bobApp.destroy();
    aliceReloaded.destroy();
    registerPqProvider(null);
    dom.restore();
  }
});
