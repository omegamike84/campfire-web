import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { CampfireApiClient } from "../src/api.js";
import { CampfireApp, RENDER_REGIONS } from "../src/app.js";
import { createMemoryStoreAdapter, EncryptedCache } from "../src/cache.js";
import {
  buildMsgRatchetAad,
  buildPrekeySigningInput,
  buildPrekeySigPayload,
  buildSenderChainInfo,
  decodeRatchetPlaintext,
  derivePqxdhSk,
  deriveSenderChainKey0,
  DISAPPEARING_TTL_OPTIONS,
  formatDisappearingTtlLabel,
  MAX_DISAPPEARING_TTL_SECONDS,
  MAX_SKIPPED_CHAIN_KEYS,
  MIN_DISAPPEARING_TTL_SECONDS,
  MSG_RATCHET_AAD_PREFIX,
  MSG_RATCHET_STEP_INFO,
  msgRatchetStep,
  normalizeDisappearingTtl,
  PQXDH_SALT,
  PREKEY_SIG_DOMAIN,
  RatchetPqUnavailableError,
  ReplayOrExpiredKeyError,
  requireRatchetPqProvider,
  SENDER_CHAIN_INIT_PREFIX,
  SenderChainRatchet,
  setRatchetPqProvider,
  SkippedKeyLimitError,
  SPQR_CHAIN_STEP_INFO,
  SPQR_DH_RATCHET_INFO,
  SPQR_KEM_INTERVAL,
  SPQR_PQ_RATCHET_INFO,
  spqrChainStep,
  spqrDhRatchetStep,
  spqrPqRatchetStep,
  x25519Dh,
} from "../src/ratchet.js";
import { APP_SHELL_ASSETS } from "../src/sw.js";
import { VirtualMessageList } from "../src/virtual_list.js";
import { KNOWN_WS_EVENTS, PHASE145_WS_EVENTS } from "../src/ws.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const VECTORS_PATH = path.resolve(WEB_ROOT, "../campfire-sdk/vectors/pqc_ratchet_v1_vectors.json");

function hexToBytes(hex) {
  const clean = String(hex).trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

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
      this.attrs.set(k, String(v));
      if (k === "value") this.value = String(v);
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    getContext() {
      return null;
    }
  }
  const origDoc = globalThis.document;
  globalThis.document = {
    createElement(tag) {
      return new FakeNode(tag);
    },
    createTextNode(text) {
      return new FakeNode("#text", String(text));
    },
    createDocumentFragment() {
      return new FakeNode("#fragment");
    },
    getElementById() {
      return null;
    },
    addEventListener() {},
  };
  return {
    root: new FakeNode("div"),
    restore() {
      globalThis.document = origDoc;
    },
  };
}

function collectText(node) {
  if (!node) return "";
  if (node.nodeType === 3) return node.textContent || "";
  return (node.childNodes || []).map(collectText).join(" ");
}

function findByClass(node, cls, out = []) {
  if (!node) return out;
  const classes = String(node.className || "").split(/\s+/);
  if (classes.includes(cls)) out.push(node);
  for (const child of node.childNodes || []) findByClass(child, cls, out);
  return out;
}

function createJsonResponse(data, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    async json() {
      return data;
    },
    async text() {
      return JSON.stringify(data);
    },
  };
}

test("pqc_ratchet_v1_vectors.json: byte-for-byte verification of EVERY section", async () => {
  const vec = JSON.parse(await readFile(VECTORS_PATH, "utf8"));
  const c = vec.constants;

  // Constants
  assert.equal(SENDER_CHAIN_INIT_PREFIX, c.sender_chain_init_prefix_utf8);
  assert.equal(MSG_RATCHET_STEP_INFO, c.msg_ratchet_step_info_utf8);
  assert.equal(MSG_RATCHET_AAD_PREFIX, c.msg_ratchet_aad_prefix_utf8);
  assert.equal(MAX_SKIPPED_CHAIN_KEYS, c.max_skipped_chain_keys);
  assert.equal(PREKEY_SIG_DOMAIN, c.prekey_sig_domain_utf8);
  assert.equal(PQXDH_SALT, c.pqxdh_salt_utf8);
  assert.equal(SPQR_DH_RATCHET_INFO, c.spqr_dh_ratchet_info_utf8);
  assert.equal(SPQR_PQ_RATCHET_INFO, c.spqr_pq_ratchet_info_utf8);
  assert.equal(SPQR_CHAIN_STEP_INFO, c.spqr_chain_step_info_utf8);
  assert.equal(SPQR_KEM_INTERVAL, c.spqr_kem_interval);

  // sender_chain_init
  const sci = vec.sender_chain_init;
  const infoBytes = buildSenderChainInfo(sci.channel_id, sci.epoch, sci.sender_device_id);
  assert.equal(bytesToHex(infoBytes), sci.expected_info_hex);
  const ck0 = await deriveSenderChainKey0(
    hexToBytes(sci.cek_hex),
    sci.channel_id,
    sci.epoch,
    sci.sender_device_id,
  );
  assert.equal(bytesToHex(ck0), sci.expected_chain_key_0_hex);

  // msg_ratchet_steps
  let rollingCk = ck0;
  for (const stepVec of vec.msg_ratchet_steps) {
    assert.equal(bytesToHex(rollingCk), stepVec.input_chain_key_hex);
    const { nextChainKey, messageKey } = await msgRatchetStep(rollingCk);
    assert.equal(bytesToHex(nextChainKey), stepVec.next_chain_key_hex);
    assert.equal(bytesToHex(messageKey), stepVec.message_key_hex);
    rollingCk = nextChainKey;
  }

  // msg_ratchet_aad (with and without reply_to_id)
  const aadVec = vec.msg_ratchet_aad;
  const aadWithReply = buildMsgRatchetAad(
    aadVec.channel_id,
    aadVec.obj_uuid,
    aadVec.author_id,
    aadVec.epoch,
    aadVec.sender_device_id,
    aadVec.chain_index,
    aadVec.reply_to_id,
  );
  assert.equal(new TextDecoder().decode(aadWithReply), aadVec.expected_utf8);
  assert.equal(bytesToHex(aadWithReply), aadVec.expected_hex);

  const aadNoReply = buildMsgRatchetAad(
    aadVec.channel_id,
    aadVec.obj_uuid,
    aadVec.author_id,
    aadVec.epoch,
    aadVec.sender_device_id,
    aadVec.chain_index,
    null,
  );
  assert.equal(new TextDecoder().decode(aadNoReply), aadVec.expected_no_reply_utf8);
  assert.equal(bytesToHex(aadNoReply), aadVec.expected_no_reply_hex);

  // prekey_sig_payload
  const pkv = vec.prekey_sig_payload;
  const payload = buildPrekeySigPayload(
    pkv.device_id,
    pkv.signed_prekey_id,
    hexToBytes(pkv.spk_x25519_pub_hex),
    hexToBytes(pkv.spk_mlkem_pub_hex),
  );
  assert.equal(bytesToHex(payload), pkv.expected_payload_hex);
  const signingInput = buildPrekeySigningInput(
    pkv.device_id,
    pkv.signed_prekey_id,
    hexToBytes(pkv.spk_x25519_pub_hex),
    hexToBytes(pkv.spk_mlkem_pub_hex),
  );
  assert.equal(bytesToHex(signingInput), pkv.expected_signing_input_hex);

  // pqxdh_sk (verify X25519 DHs + SK with and without OPK)
  const pqv = vec.pqxdh_sk;
  const dhEkSpk = await x25519Dh(
    hexToBytes(pqv.init_ek_x25519_priv_hex),
    hexToBytes(pqv.resp_spk_x25519_pub_hex),
  );
  const dhIkSpk = await x25519Dh(
    hexToBytes(pqv.init_ik_x25519_priv_hex),
    hexToBytes(pqv.resp_spk_x25519_pub_hex),
  );
  const dhEkOpk = await x25519Dh(
    hexToBytes(pqv.init_ek_x25519_priv_hex),
    hexToBytes(pqv.resp_opk_x25519_pub_hex),
  );
  assert.equal(bytesToHex(dhEkSpk), pqv.dh_ek_spk_hex);
  assert.equal(bytesToHex(dhIkSpk), pqv.dh_ik_spk_hex);
  assert.equal(bytesToHex(dhEkOpk), pqv.dh_ek_opk_hex);

  const skNoOpk = await derivePqxdhSk({
    dhEkSpk,
    dhIkSpk,
    kemSsSpk: hexToBytes(pqv.kem_ss_spk_hex),
    dmId: pqv.dm_id,
    initDeviceId: pqv.init_device_id,
    respDeviceId: pqv.resp_device_id,
  });
  assert.equal(bytesToHex(skNoOpk), pqv.expected_sk_without_opk_hex);

  const skWithOpk = await derivePqxdhSk({
    dhEkSpk,
    dhIkSpk,
    kemSsSpk: hexToBytes(pqv.kem_ss_spk_hex),
    dmId: pqv.dm_id,
    initDeviceId: pqv.init_device_id,
    respDeviceId: pqv.resp_device_id,
    dhEkOpk,
    kemSsOpk: hexToBytes(pqv.kem_ss_opk_hex),
  });
  assert.equal(bytesToHex(skWithOpk), pqv.expected_sk_with_opk_hex);

  // spqr_dh_ratchet_step
  const sdh = vec.spqr_dh_ratchet_step;
  const spqrDh = await x25519Dh(
    hexToBytes(sdh.local_x25519_priv_hex),
    hexToBytes(sdh.remote_x25519_pub_hex),
  );
  assert.equal(bytesToHex(spqrDh), sdh.x25519_dh_hex);
  const dhStepOut = await spqrDhRatchetStep(hexToBytes(sdh.root_key_hex), spqrDh);
  assert.equal(bytesToHex(dhStepOut.nextRootKey), sdh.expected_next_root_key_hex);
  assert.equal(bytesToHex(dhStepOut.newChainKey), sdh.expected_new_chain_key_hex);

  // spqr_pq_ratchet_step
  const spq = vec.spqr_pq_ratchet_step;
  const pqStepOut = await spqrPqRatchetStep(
    hexToBytes(spq.root_key_hex),
    hexToBytes(spq.kem_ss_hex),
  );
  assert.equal(bytesToHex(pqStepOut.nextRootKey), spq.expected_next_root_key_hex);
  assert.equal(bytesToHex(pqStepOut.newChainKey), spq.expected_new_chain_key_hex);

  // spqr_chain_step
  const sc = vec.spqr_chain_step;
  const chainStepOut = await spqrChainStep(hexToBytes(sc.chain_key_hex));
  assert.equal(bytesToHex(chainStepOut.nextChainKey), sc.expected_next_chain_key_hex);
  assert.equal(bytesToHex(chainStepOut.messageKey), sc.expected_message_key_hex);
});

test("SenderChainRatchet: forward secrecy, state round-trip, and wipe zeroization", async () => {
  const cek = new Uint8Array(32).fill(42);
  const chId = "11111111-2222-4333-8444-555555555555";
  const devId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
  const authorId = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff";

  const sender = await SenderChainRatchet.fromCek(cek, chId, 1, devId);
  const msgs = [];
  for (let i = 0; i < 5; i += 1) {
    const objId = `00000000-0000-4000-8000-00000000000${i}`;
    const env = await sender.encryptNext(objId, authorId, new TextEncoder().encode(`msg-${i}`));
    msgs.push({ objId, env });
  }

  // Forward-secrecy proof: ChainKey_5 cannot decrypt messages 0..4
  const ck5 = sender.chainKeySnapshot();
  const lateReceiver = SenderChainRatchet.fromChainKey(ck5, chId, 1, devId, 5);
  for (const m of msgs) {
    await assert.rejects(
      () => lateReceiver.decryptAt(m.env.chainIndex, m.objId, authorId, m.env.nonce, m.env.ciphertext),
      ReplayOrExpiredKeyError,
    );
  }

  // Also proving a fresh chain starting at ChainKey_5 indexed as 0 cannot decrypt msg 0
  const wrongReceiver = SenderChainRatchet.fromChainKey(ck5, chId, 1, devId, 0);
  await assert.rejects(
    () =>
      wrongReceiver.decryptAt(
        msgs[0].env.chainIndex,
        msgs[0].objId,
        authorId,
        msgs[0].env.nonce,
        msgs[0].env.ciphertext,
      ),
    /AEAD authentication failed/,
  );

  // State export/import round-trip preserves exact decryption ability
  const saved = sender.exportState();
  const restored = SenderChainRatchet.importState(saved);
  const msg5 = await restored.encryptNext(
    "00000000-0000-4000-8000-000000000005",
    authorId,
    new TextEncoder().encode("after-restore"),
  );
  const receiver5 = SenderChainRatchet.fromChainKey(ck5, chId, 1, devId, 5);
  const pt5 = await receiver5.decryptAt(
    msg5.chainIndex,
    "00000000-0000-4000-8000-000000000005",
    authorId,
    msg5.nonce,
    msg5.ciphertext,
  );
  assert.equal(decodeRatchetPlaintext(pt5), "after-restore");

  // Wipe zeroes internal key material and refuses subsequent operations
  const refBeforeWipe = sender._chainKey;
  sender.wipe();
  assert.equal(refBeforeWipe.every((b) => b === 0), true);
  assert.throws(() => sender.chainKeySnapshot(), /wiped/);
});

test("SenderChainRatchet: out-of-order delivery within 256 skipped keys and rejection beyond 256", async () => {
  const cek = new Uint8Array(32).fill(9);
  const chId = "22222222-3333-4444-8555-666666666666";
  const devId = "dddddddd-eeee-4fff-8000-111111111111";
  const authorId = "eeeeeeee-ffff-4000-8111-222222222222";

  const sender = await SenderChainRatchet.fromCek(cek, chId, 2, devId);
  const receiver = await SenderChainRatchet.fromCek(cek, chId, 2, devId);

  const encrypted = [];
  for (let i = 0; i <= MAX_SKIPPED_CHAIN_KEYS + 1; i += 1) {
    const objId = `10000000-0000-4000-8000-${String(i).padStart(12, "0")}`;
    const env = await sender.encryptNext(objId, authorId, new TextEncoder().encode(`payload-${i}`));
    encrypted.push({ objId, env });
  }

  // Attempting to jump 257 keys ahead MUST fail closed with SkippedKeyLimitError
  const tooFar = encrypted[MAX_SKIPPED_CHAIN_KEYS + 1];
  await assert.rejects(
    () =>
      receiver.decryptAt(
        tooFar.env.chainIndex,
        tooFar.objId,
        authorId,
        tooFar.env.nonce,
        tooFar.env.ciphertext,
      ),
    SkippedKeyLimitError,
  );
  assert.equal(receiver.nextIndex, 0);
  assert.equal(receiver.skippedKeyCount, 0);

  // Jumping exactly MAX_SKIPPED_CHAIN_KEYS (256) succeeds and caches 0..255
  const edge = encrypted[MAX_SKIPPED_CHAIN_KEYS];
  const edgePt = await receiver.decryptAt(
    edge.env.chainIndex,
    edge.objId,
    authorId,
    edge.env.nonce,
    edge.env.ciphertext,
  );
  assert.equal(decodeRatchetPlaintext(edgePt), `payload-${MAX_SKIPPED_CHAIN_KEYS}`);
  assert.equal(receiver.skippedKeyCount, MAX_SKIPPED_CHAIN_KEYS);

  // Decrypting skipped keys out-of-order drains the cache
  for (let i = MAX_SKIPPED_CHAIN_KEYS - 1; i >= 0; i -= 1) {
    const item = encrypted[i];
    const pt = await receiver.decryptAt(
      item.env.chainIndex,
      item.objId,
      authorId,
      item.env.nonce,
      item.env.ciphertext,
    );
    assert.equal(decodeRatchetPlaintext(pt), `payload-${i}`);
  }
  assert.equal(receiver.skippedKeyCount, 0);

  // Replay of already-consumed skipped key fails closed
  await assert.rejects(
    () =>
      receiver.decryptAt(
        encrypted[0].env.chainIndex,
        encrypted[0].objId,
        authorId,
        encrypted[0].env.nonce,
        encrypted[0].env.ciphertext,
      ),
    ReplayOrExpiredKeyError,
  );
});

test("pluggable PQ provider fails closed when unset", () => {
  setRatchetPqProvider(null);
  assert.throws(() => requireRatchetPqProvider(), RatchetPqUnavailableError);
});

test("DISAPPEARING_TTL_OPTIONS and TTL validation bounds", () => {
  assert.deepEqual(
    DISAPPEARING_TTL_OPTIONS.map((o) => o.label),
    ["Off", "5m", "1h", "24h", "7d", "30d"],
  );
  assert.equal(normalizeDisappearingTtl(null), null);
  assert.equal(normalizeDisappearingTtl(""), null);
  assert.equal(normalizeDisappearingTtl(MIN_DISAPPEARING_TTL_SECONDS), 300);
  assert.equal(normalizeDisappearingTtl(MAX_DISAPPEARING_TTL_SECONDS), 2592000);
  assert.equal(formatDisappearingTtlLabel(null), "Off");
  assert.equal(formatDisappearingTtlLabel(300), "5m");
  assert.equal(formatDisappearingTtlLabel(86400), "24h");
  assert.throws(() => normalizeDisappearingTtl(299), RangeError);
  assert.throws(() => normalizeDisappearingTtl(2592001), RangeError);
  assert.throws(() => normalizeDisappearingTtl(300.5), RangeError);
});

test("REST helpers for all 5 Phase 14.5 endpoints + WS event registration", async () => {
  assert.deepEqual([...PHASE145_WS_EVENTS], ["retention_updated", "messages_expired"]);
  assert.equal(KNOWN_WS_EVENTS.has("retention_updated"), true);
  assert.equal(KNOWN_WS_EVENTS.has("messages_expired"), true);

  const calls = [];
  const api = new CampfireApiClient({
    fetchImpl: async (url, init) => {
      calls.push({
        url,
        method: init.method,
        body: init.body ? JSON.parse(init.body) : undefined,
      });
      return createJsonResponse({ ok: true });
    },
  });
  api.setTokens({ accessToken: "tok" });

  await api.uploadPrekeys({ signed_prekey_id: 1, one_time_prekeys: [] });
  await api.getMyPrekeyCount();
  await api.claimUserPrekeys("user/abc");
  await api.setChannelRetention("ch-1", 300);
  await api.setDmRetention("dm-1", null);

  assert.deepEqual(calls, [
    {
      url: "/api/v1/keys/prekeys",
      method: "POST",
      body: { signed_prekey_id: 1, one_time_prekeys: [] },
    },
    {
      url: "/api/v1/keys/prekeys/me/count",
      method: "GET",
      body: undefined,
    },
    {
      url: "/api/v1/keys/prekeys/user%2Fabc",
      method: "GET",
      body: undefined,
    },
    {
      url: "/api/v1/channels/ch-1/retention",
      method: "PUT",
      body: { disappearing_ttl_seconds: 300 },
    },
    {
      url: "/api/v1/dms/dm-1/retention",
      method: "PUT",
      body: { disappearing_ttl_seconds: null },
    },
  ]);

  assert.throws(() => api.setChannelRetention("ch-1", 299), /300/);
  assert.throws(() => api.setDmRetention("dm-1", 2592001), /2592000/);
});

test("app.js handles retention_updated, header UI controls, and messages_expired cache shredding", async () => {
  const dom = installFakeDom();
  try {
    const adapter = createMemoryStoreAdapter();
    const cache = new EncryptedCache({ keyBytes: new Uint8Array(32).fill(7), adapter });
    const app = new CampfireApp(dom.root);
    app.cache = cache;

    const chId = "ch-ret-1";
    app.state.channels = [{ id: chId, name: "hearth", kind: "text", epoch: 1 }];
    app.state.activeChannelId = chId;
    app.state.messagesByChannel = {
      [chId]: [
        { id: "m-exp-1", text: "secret ephemeral 1" },
        { id: "m-keep-1", text: "permanent message" },
        { id: "m-exp-2", text: "secret ephemeral 2" },
      ],
    };

    // Populate encrypted local cache and search index
    await cache.setJson(`msg:${chId}:m-exp-1`, { id: "m-exp-1", text: "secret ephemeral 1" });
    await cache.setJson(`msg:${chId}:m-keep-1`, { id: "m-keep-1", text: "permanent message" });
    await cache.setJson(`msg:${chId}:latest`, { id: "m-exp-2", text: "secret ephemeral 2" });
    await cache.setJson(`messages:${chId}`, [
      { id: "m-exp-1", text: "secret ephemeral 1" },
      { id: "m-keep-1", text: "permanent message" },
    ]);
    await cache.setJson(`search:${chId}`, [
      { id: "m-exp-1", text: "secret ephemeral 1" },
      { id: "m-exp-2", text: "secret ephemeral 2" },
      { id: "m-keep-1", text: "permanent message" },
    ]);

    assert.equal(Object.getPrototypeOf(app.state.retentionTtlByChannel), null);

    // Handle retention_updated -> updates state and header badge/selector + Re-Key button
    app.handleWsEvent({
      type: "retention_updated",
      payload: { channel_id: chId, disappearing_ttl_seconds: 300 },
    });
    assert.equal(app.getChannelRetentionTtl(chId), 300);
    assert.equal(app.state.channels[0].disappearing_ttl_seconds, 300);

    const header = app._buildHeaderContent();
    const headerText = collectText(header);
    assert.equal(headerText.includes("Timer"), true);
    assert.equal(headerText.includes("TTL: 5m"), false);
    assert.equal(headerText.includes("TTL: Off"), false);
    assert.equal(headerText.includes("Re-Key Session"), true);
    const selects = findByClass(header, "retention-select");
    assert.equal(selects.length, 1);
    assert.equal(selects[0].value, "300");
    assert.equal(
      selects[0].getAttribute("title"),
      "New messages expire after the timer. Existing history stays. Recipients can still screenshot or save before expiry.",
    );
    assert.equal(findByClass(header, "rekey-btn").length, 1);

    // Wire a spy virtualList and stale replyToId to confirm eviction + clearing + notice
    const evictCalls = [];
    app._shell.virtualList = {
      evictKeys(cId, ids) {
        evictCalls.push({ cId, ids });
        return ids.length;
      },
      update() {},
      destroy() {},
      clearChannel() {},
      resetAll() {},
    };
    app.state.replyToId = "m-exp-1";

    // Handle messages_expired -> purges live message list, evicts virtual list cache, clears replyToId, shows notice, shreds cache
    app.handleWsEvent({
      type: "messages_expired",
      payload: { channel_id: chId, message_ids: ["m-exp-1", "m-exp-2"] },
    });
    await new Promise((r) => setTimeout(r, 20));

    assert.deepEqual(
      app.state.messagesByChannel[chId].map((m) => m.id),
      ["m-keep-1"],
    );
    assert.equal(app.state.replyToId, null);
    assert.deepEqual(evictCalls, [{ cId: chId, ids: ["m-exp-1", "m-exp-2"] }]);
    assert.equal(app.state.notice?.text, "2 messages expired.");
    assert.equal(await cache.getJson(`msg:${chId}:m-exp-1`), null);
    assert.equal(await cache.getJson(`msg:${chId}:latest`), null);
    assert.deepEqual(await cache.getJson(`msg:${chId}:m-keep-1`), {
      id: "m-keep-1",
      text: "permanent message",
    });
    assert.deepEqual(await cache.getJson(`messages:${chId}`), [
      { id: "m-keep-1", text: "permanent message" },
    ]);
    assert.deepEqual(await cache.getJson(`search:${chId}`), [
      { id: "m-keep-1", text: "permanent message" },
    ]);
  } finally {
    dom.restore();
  }
});

test("rekeyActiveSession sends rotation_reason: manual, uploads CEK envelopes before persisting, disables button in-flight, and handles 403/409", async () => {
  const dom = installFakeDom();
  try {
    const app = new CampfireApp(dom.root);
    const chId = "ch-rekey-1";
    app.state.demoMode = false;
    app.state.guestMode = false;
    app.state.channels = [{ id: chId, name: "vault", kind: "text", epoch: 3 }];
    app.state.activeChannelId = chId;
    app._e2ee.deviceId = "dev-rekey-1";
    app._e2ee.ikSigPriv = new Uint8Array(64).fill(5);

    const epochPayloads = [];
    const callOrder = [];
    let midFlightHeaderBtn = null;
    app.api = {
      async createChannelEpoch(id, payload) {
        callOrder.push("createChannelEpoch");
        epochPayloads.push({ id, payload });
        // Capture in-flight header button state
        const hdr = app._buildHeaderContent();
        midFlightHeaderBtn = findByClass(hdr, "rekey-btn")[0] ?? null;
        return { epoch: payload.epoch };
      },
    };
    app.wrapAndUploadCekForChannel = async (id, epoch, cek) => {
      callOrder.push("wrapAndUploadCekForChannel");
      assert.equal(id, chId);
      assert.equal(epoch, 4);
      assert.equal(cek instanceof Uint8Array, true);
      assert.equal(cek.byteLength, 32);
      // CEK MUST NOT be persisted locally before upload completes
      assert.equal(app._getCek(chId, 4), null);
      return { totalWrapped: 1, totalStored: 1 };
    };

    const res = await app.rekeyActiveSession(chId);
    assert.deepEqual(res, { ok: true, epoch: 4 });
    assert.deepEqual(callOrder, ["createChannelEpoch", "wrapAndUploadCekForChannel"]);
    assert.deepEqual(epochPayloads, [
      {
        id: chId,
        payload: {
          epoch: 4,
          sender_device_id: "dev-rekey-1",
          rotation_reason: "manual",
        },
      },
    ]);
    assert.equal(Object.hasOwn(epochPayloads[0].payload, "pqc_suite_version"), false);
    assert.equal(Boolean(midFlightHeaderBtn?.disabled), true);
    assert.equal(collectText(midFlightHeaderBtn).includes("Re-Keying..."), true);
    assert.equal(app._getCek(chId, 4)?.byteLength, 32);
    assert.equal(app.state.channels[0].epoch, 4);
    assert.equal(app.state.rekeyInFlight, false);

    // If envelope upload fails, CEK MUST NOT be persisted locally and epoch must NOT advance
    app.wrapAndUploadCekForChannel = async () => {
      const err = new Error("upload failed");
      err.status = 500;
      throw err;
    };
    const failRes = await app.rekeyActiveSession(chId);
    assert.equal(failRes, null);
    assert.equal(app._getCek(chId, 5), null);
    assert.equal(app.state.channels[0].epoch, 4);
    assert.equal(app.state.rekeyInFlight, false);

    // 403 handling
    app.api.createChannelEpoch = async () => {
      const err = new Error("Forbidden");
      err.status = 403;
      throw err;
    };
    const res403 = await app.rekeyActiveSession(chId);
    assert.equal(res403, null);
    assert.equal(app.state.notice?.kind, "warning");
    assert.equal(app.state.notice?.text.includes("staff"), true);
    assert.equal(app.state.rekeyInFlight, false);

    // 409 handling
    app.api.createChannelEpoch = async () => {
      const err = new Error("Conflict");
      err.status = 409;
      throw err;
    };
    const res409 = await app.rekeyActiveSession(chId);
    assert.equal(res409, null);
    assert.equal(app.state.notice?.kind, "warning");
    assert.equal(app.state.notice?.text.includes("already rotated"), true);
    assert.equal(app.state.rekeyInFlight, false);
  } finally {
    dom.restore();
  }
});

test("setRetentionTtl rolls back header select and shows staff-only copy on 403", async () => {
  const dom = installFakeDom();
  try {
    const app = new CampfireApp(dom.root);
    const chId = "ch-ttl-403";
    app.state.demoMode = false;
    app.state.guestMode = false;
    app.state.channels = [{ id: chId, name: "general", kind: "text", epoch: 1 }];
    app.state.activeChannelId = chId;
    app.state.retentionTtlByChannel[chId] = 3600;

    const renderedRegions = [];
    const origRender = app.render.bind(app);
    app.render = (region) => {
      renderedRegions.push(region);
      return origRender(region);
    };

    app.api = {
      async setChannelRetention() {
        const err = new Error("Forbidden");
        err.status = 403;
        throw err;
      },
      async setDmRetention() {
        const err = new Error("Forbidden");
        err.status = 403;
        throw err;
      },
    };

    const res = await app.setRetentionTtl(chId, 300, { isDm: false });
    assert.equal(res, null);
    assert.equal(app.getChannelRetentionTtl(chId), 3600);
    assert.equal(app.state.notice?.kind, "warning");
    assert.equal(app.state.notice?.text, "Only server staff can change disappearing message settings.");
    assert.equal(renderedRegions.some((r) => (r & RENDER_REGIONS.HEADER) !== 0), true);

    const header = app._buildHeaderContent();
    const select = findByClass(header, "retention-select")[0];
    assert.equal(select.value, "3600");

    // DM 403 copy
    const dmRes = await app.setRetentionTtl(chId, 300, { isDm: true });
    assert.equal(dmRes, null);
    assert.equal(app.state.notice?.text, "Only DM participants can change disappearing message settings.");
  } finally {
    dom.restore();
  }
});

test("VirtualMessageList.evictKeys purges expired DOM nodes and falls back scroll anchor on top-row expiry", () => {
  const dom = installFakeDom();
  try {
    const container = dom.root;
    container.scrollTop = 0;
    container.clientHeight = 200;
    const vl = new VirtualMessageList(container, globalThis.document);
    const chId = "ch-vl-exp";

    const items = [];
    for (let i = 0; i < 10; i += 1) {
      items.push({ id: `m-${i}`, text: `msg-${i}` });
    }
    const renderRow = (m) => {
      const node = globalThis.document.createElement("div");
      node.className = "message-row";
      node.setAttribute("data-id", m.id);
      return node;
    };

    vl.update({
      channelId: chId,
      items,
      getKey: (m) => m.id,
      getSig: (m) => m.text,
      renderRow,
    });
    // Initially pinned to bottom (m-1..m-9 cached); scroll to top so m-0 is also cached.
    assert.equal(vl.getStats().cachedNodes, 9);
    container.scrollTop = 0;
    vl.onScroll();
    assert.equal(vl.getStats().cachedNodes, 10);

    // Scroll down to row 2 (offset 136) and unpin from bottom
    container.scrollTop = 136;
    vl.onScroll();
    assert.equal(vl.getStats().pinnedToBottom, false);

    // Evict rows 0, 1, 2 (including top visible anchor row m-2)
    const evicted = vl.evictKeys(chId, ["m-0", "m-1", "m-2"]);
    assert.equal(evicted, 3);
    const chEntry = vl._channels.get(chId);
    assert.equal(chEntry.nodeCache.has("m-0"), false);
    assert.equal(chEntry.nodeCache.has("m-1"), false);
    assert.equal(chEntry.nodeCache.has("m-2"), false);
    assert.equal(chEntry.nodeCache.has("m-3"), true);
    assert.equal(vl._windowEl.childNodes.some((n) => n.getAttribute("data-id") === "m-2"), false);

    // Updating with surviving items falls back scroll anchor to m-3 (now at index 0, scrollTop 0)
    const surviving = items.slice(3);
    vl.update({
      channelId: chId,
      items: surviving,
      getKey: (m) => m.id,
      getSig: (m) => m.text,
      renderRow,
    });
    assert.equal(vl.getStats().cachedNodes, 7);
    assert.equal(container.scrollTop, 0);
  } finally {
    dom.restore();
  }
});

test("static invariants: zero unsafe DOM sinks, zero hardcoded hex, zero Node imports in ratchet.js, and asset wiring", async () => {
  const srcDir = path.join(WEB_ROOT, "src");
  const files = (await readdir(srcDir)).filter((f) => f.endsWith(".js"));
  const sinkRe = /\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/;
  const badSinks = [];
  for (const file of files) {
    const content = await readFile(path.join(srcDir, file), "utf8");
    const m = sinkRe.exec(content);
    if (m) badSinks.push(`${file}: ${m[1]}`);
  }
  assert.deepEqual(badSinks, [], `Found unsafe DOM sinks: ${badSinks.join(", ")}`);

  const css = await readFile(path.join(srcDir, "styles.css"), "utf8");
  const cssHex = css.match(/#[0-9a-fA-F]{3,8}\b/g) ?? [];
  assert.deepEqual(cssHex, [], `Found hardcoded hex colors in styles.css: ${cssHex.join(", ")}`);

  const ratchetJs = await readFile(path.join(srcDir, "ratchet.js"), "utf8");
  const ratchetHex = ratchetJs.match(/#[0-9a-fA-F]{3,8}\b|0x[0-9a-fA-F]+/g) ?? [];
  assert.deepEqual(ratchetHex, [], `Found hardcoded hex in ratchet.js: ${ratchetHex.join(", ")}`);
  assert.equal(/from\s+["']node:/.test(ratchetJs), false, "ratchet.js must have zero Node imports");
  assert.equal(/\brequire\s*\(/.test(ratchetJs), false, "ratchet.js must not call require()");

  const buildScript = await readFile(path.join(WEB_ROOT, "scripts/build.mjs"), "utf8");
  assert.equal(buildScript.includes('"ratchet.js"'), true);
  assert.equal(APP_SHELL_ASSETS.includes("/src/ratchet.js"), true);
});
