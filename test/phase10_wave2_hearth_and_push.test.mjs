import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { CampfireApiClient } from "../src/api.js";
import {
  CampfireApp,
  normalizeHearthStatus,
  subscribeWebPushWithVapid,
  unsubscribeWebPush,
  urlBase64ToUint8Array,
  validateUnifiedPushEndpoint,
  ZERO_METADATA_PUSH_COPY,
} from "../src/app.js";
import {
  fromBase64,
  generateAesKeyBytes,
  hmacSha384,
  PQC_SUITE_VERSION,
  registerPqProvider,
  toBase64,
  utf8Decode,
  verifyHmacSha384,
} from "../src/crypto.js";
import {
  buildSparkNoteAad,
  encryptAndSignSparkNote,
  SPARK_NOTE_AAD_PREFIX,
  SPARK_SIG_DOMAIN,
  verifyAndDecryptSparkNote,
} from "../src/e2ee_protocol.js";
import {
  parsePushWakeupEvent,
  ZERO_METADATA_WAKEUP_BODY,
  ZERO_METADATA_WAKEUP_TAG,
  ZERO_METADATA_WAKEUP_TITLE,
  ZERO_METADATA_WAKEUP_URL,
} from "../src/sw.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");

function makeTestPqProvider() {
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
    sigSign: async (message, secretKey) => hmacSha384(secretKey, message),
    sigVerify: async (message, signature, publicKey) => {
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
  }

  function collectText(node) {
    if (!node) return "";
    if (node.nodeType === 3) return node.textContent;
    return node.childNodes.map(collectText).join(" ");
  }

  const prevDocument = globalThis.document;
  const prevLocalStorage = globalThis.localStorage;
  const prevWindow = globalThis.window;
  const prevNavigator = globalThis.navigator;
  const store = new Map();
  const swListeners = new Map();

  const root = new FakeNode("div");
  const documentElement = new FakeNode("html");
  documentElement.style = {
    props: new Map(),
    setProperty(k, v) {
      this.props.set(k, v);
    },
    getPropertyValue(k) {
      return this.props.get(k) ?? "";
    },
  };

  globalThis.document = {
    documentElement,
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => new FakeNode("#text", String(text)),
    createDocumentFragment: () => new FakeNode("#fragment"),
  };
  globalThis.localStorage = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  globalThis.window = {
    addEventListener: () => {},
    removeEventListener: () => {},
    location: { protocol: "https:", host: "campfire.test" },
  };
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      serviceWorker: {
        register: async () => ({}),
        addEventListener: (type, fn) => {
          if (!swListeners.has(type)) swListeners.set(type, []);
          swListeners.get(type).push(fn);
        },
        removeEventListener: (type, fn) => {
          const list = swListeners.get(type) ?? [];
          swListeners.set(
            type,
            list.filter((f) => f !== fn),
          );
        },
        emit: (type, event) => {
          for (const fn of swListeners.get(type) ?? []) fn(event);
        },
      },
    },
  });

  return {
    root,
    collectText: () => collectText(root),
    emitSwMessage: (data) => globalThis.navigator.serviceWorker.emit("message", { data }),
    swListenerCount: (type) => (globalThis.navigator.serviceWorker.emit ? (swListeners.get(type) ?? []).length : 0),
    restore() {
      globalThis.document = prevDocument;
      globalThis.localStorage = prevLocalStorage;
      globalThis.window = prevWindow;
      Object.defineProperty(globalThis, "navigator", {
        configurable: true,
        value: prevNavigator,
      });
    },
  };
}

test("buildSparkNoteAad enforces canonical lowercase format, rejects pipes, and requires epoch >= 1", () => {
  assert.equal(SPARK_NOTE_AAD_PREFIX, "campfire-spark-note-v1|");
  assert.equal(SPARK_SIG_DOMAIN, "campfire-spark-sig-v1|");

  const aad = buildSparkNoteAad(
    "11111111-1111-1111-1111-111111111111".toUpperCase(),
    "22222222-2222-2222-2222-222222222222".toUpperCase(),
    "33333333-3333-3333-3333-333333333333".toUpperCase(),
    3,
  );
  assert.equal(
    utf8Decode(aad),
    "campfire-spark-note-v1|11111111-1111-1111-1111-111111111111|22222222-2222-2222-2222-222222222222|33333333-3333-3333-3333-333333333333|3",
  );

  assert.throws(() => buildSparkNoteAad("ch|1", "sp-1", "u-1", 1), /\|/);
  assert.throws(() => buildSparkNoteAad("ch-1", "sp|1", "u-1", 1), /\|/);
  assert.throws(() => buildSparkNoteAad("ch-1", "sp-1", "u|1", 1), /\|/);
  assert.throws(() => buildSparkNoteAad("", "sp-1", "u-1", 1));
  assert.throws(() => buildSparkNoteAad("ch-1", "sp-1", "u-1", 0), RangeError);
  assert.throws(() => buildSparkNoteAad("ch-1", "sp-1", "u-1", -2), RangeError);
  assert.throws(() => buildSparkNoteAad("ch-1", "sp-1", "u-1", 1.5), RangeError);
});

test("encryptAndSignSparkNote / verifyAndDecryptSparkNote round-trip and tamper rejection", async () => {
  const provider = makeTestPqProvider();
  registerPqProvider(provider);
  try {
    const cek = await generateAesKeyBytes();
    const otherCek = await generateAesKeyBytes();
    const senderKp = await provider.sigKeypair();
    const otherKp = await provider.sigKeypair();

    const channelId = "AAAA1111-1111-1111-1111-111111111111";
    const sparkId = "BBBB2222-2222-2222-2222-222222222222";
    const userId = "CCCC3333-3333-3333-3333-333333333333";
    const noteText = "Down to hang around the hearth in ~20m";

    const envelope = await encryptAndSignSparkNote({
      channelId,
      sparkId,
      userId,
      epoch: 4,
      note: noteText,
      cek,
      ikSigPriv: senderKp.secretKey,
    });

    // Lowercased canonical IDs in output.
    assert.equal(envelope.channel_id, channelId.toLowerCase());
    assert.equal(envelope.spark_id, sparkId.toLowerCase());
    assert.equal(envelope.user_id, userId.toLowerCase());
    assert.equal(envelope.epoch, 4);
    assert.equal(envelope.ciphertext.includes(noteText), false);

    // Valid round-trip (including case-insensitive expected IDs).
    const ok = await verifyAndDecryptSparkNote({
      spark: envelope,
      channelId,
      sparkId,
      userId,
      epoch: 4,
      cek,
      senderIkSigPub: senderKp.publicKey,
    });
    assert.equal(ok.ok, true);
    assert.equal(ok.verified, true);
    assert.equal(ok.note, noteText);
    assert.deepEqual(ok.payload, { v: 1, note: noteText });

    // Tampered signature byte must fail before decrypt.
    const badSigBytes = fromBase64(envelope.sender_sig);
    badSigBytes[0] ^= 0x01;
    const badSigRes = await verifyAndDecryptSparkNote({
      spark: { ...envelope, sender_sig: toBase64(badSigBytes) },
      cek,
      senderIkSigPub: senderKp.publicKey,
    });
    assert.equal(badSigRes.ok, false);
    assert.equal(badSigRes.verified, false);
    assert.equal(badSigRes.error, "invalid_signature");

    // Wrong sender public key must fail signature verification.
    const wrongSenderRes = await verifyAndDecryptSparkNote({
      spark: envelope,
      cek,
      senderIkSigPub: otherKp.publicKey,
    });
    assert.equal(wrongSenderRes.ok, false);
    assert.equal(wrongSenderRes.error, "invalid_signature");

    // Tampered GCM tag / ciphertext byte must fail closed.
    const badCtBytes = fromBase64(envelope.ciphertext);
    badCtBytes[badCtBytes.length - 1] ^= 0x80;
    const badCtRes = await verifyAndDecryptSparkNote({
      spark: { ...envelope, ciphertext: toBase64(badCtBytes) },
      cek,
      senderIkSigPub: senderKp.publicKey,
    });
    assert.equal(badCtRes.ok, false);
    assert.equal(badCtRes.verified, false);
    assert.equal(badCtRes.error, "invalid_signature");

    // Re-signed with valid signature over tampered GCM tag must fail AES-GCM auth.
    const aad = buildSparkNoteAad(channelId, sparkId, userId, 4);
    const nonce = fromBase64(envelope.nonce);
    const reSignedTagInput = new Uint8Array(
      SPARK_SIG_DOMAIN.length + aad.length + 1 + nonce.length + badCtBytes.length,
    );
    let offset = 0;
    reSignedTagInput.set(new TextEncoder().encode(SPARK_SIG_DOMAIN), offset);
    offset += SPARK_SIG_DOMAIN.length;
    reSignedTagInput.set(aad, offset);
    offset += aad.length;
    reSignedTagInput.set([0x7c], offset);
    offset += 1;
    reSignedTagInput.set(nonce, offset);
    offset += nonce.length;
    reSignedTagInput.set(badCtBytes, offset);
    const forgedSig = await provider.sigSign(reSignedTagInput, senderKp.secretKey);
    const badTagRes = await verifyAndDecryptSparkNote({
      spark: { ...envelope, ciphertext: toBase64(badCtBytes), sender_sig: toBase64(forgedSig) },
      cek,
      senderIkSigPub: senderKp.publicKey,
    });
    assert.equal(badTagRes.ok, false);
    assert.equal(badTagRes.error, "decryption_failed");

    // AAD mismatch (epoch, channel_id, spark_id, user_id) must fail closed.
    assert.equal(
      (await verifyAndDecryptSparkNote({ spark: envelope, epoch: 5, cek, senderIkSigPub: senderKp.publicKey }))
        .error,
      "epoch_mismatch",
    );
    assert.equal(
      (
        await verifyAndDecryptSparkNote({
          spark: envelope,
          channelId: "99999999-9999-9999-9999-999999999999",
          cek,
          senderIkSigPub: senderKp.publicKey,
        })
      ).error,
      "channel_id_mismatch",
    );
    assert.equal(
      (
        await verifyAndDecryptSparkNote({
          spark: { ...envelope, epoch: 5 },
          cek,
          senderIkSigPub: senderKp.publicKey,
        })
      ).error,
      "invalid_signature",
    );

    // Wrong CEK must fail decryption even when signature matches.
    const wrongCekRes = await verifyAndDecryptSparkNote({
      spark: envelope,
      cek: otherCek,
      senderIkSigPub: senderKp.publicKey,
    });
    assert.equal(wrongCekRes.ok, false);
    assert.equal(wrongCekRes.error, "decryption_failed");
  } finally {
    registerPqProvider(null);
  }
});

test("sw.js parsePushWakeupEvent guarantees strictly zero-metadata notifications", () => {
  const expected = {
    title: ZERO_METADATA_WAKEUP_TITLE,
    body: ZERO_METADATA_WAKEUP_BODY,
    tag: ZERO_METADATA_WAKEUP_TAG,
    url: ZERO_METADATA_WAKEUP_URL,
  };
  assert.deepEqual(expected, {
    title: "Campfire",
    body: "Activity at the hearth — open to decrypt.",
    tag: "campfire-wakeup",
    url: "/",
  });

  const hostileInputs = [
    undefined,
    null,
    "",
    "Alice sent: meet me in #secret-ops",
    JSON.stringify({ title: "Spoofed", body: "Click https://evil.example", url: "https://evil.example" }),
    '<img src=x onerror="alert(1)">',
    "\u0000\u0007malformed-binary",
    "x".repeat(5000),
  ];

  for (const input of hostileInputs) {
    const out = parsePushWakeupEvent(input);
    assert.deepEqual(out, expected);
    // Ensure a fresh object is returned every time.
    out.title = "MUTATED";
    assert.equal(parsePushWakeupEvent(input).title, "Campfire");
  }
});

test("sw.js push & notificationclick listeners notify clients and suppress metadata", async () => {
  const listeners = new Map();
  const posted = [];
  const notifications = [];
  const focused = [];
  const opened = [];
  let clientsState = [{ focused: false, url: "https://campfire.example/", postMessage: (m) => posted.push(m), focus: async () => focused.push("tab1") }];

  const prevSelf = globalThis.self;
  globalThis.self = {
    location: { origin: "https://campfire.example" },
    addEventListener: (type, fn) => listeners.set(type, fn),
    registration: {
      showNotification: async (title, options) => notifications.push({ title, options }),
    },
    clients: {
      matchAll: async () => clientsState,
      openWindow: async (url) => opened.push(url),
    },
  };
  try {
    await import(`../src/sw.js?push-test=${Date.now()}`);
    const pushHandler = listeners.get("push");
    const clickHandler = listeners.get("notificationclick");
    assert.equal(typeof pushHandler, "function");
    assert.equal(typeof clickHandler, "function");

    // Unfocused client -> postMessage + zero-metadata notification.
    let pending = null;
    pushHandler({
      data: { text: () => JSON.stringify({ title: "LEAK", body: "Secret msg from Bob" }) },
      waitUntil: (p) => {
        pending = p;
      },
    });
    await pending;
    assert.equal(posted.length, 1);
    assert.equal(posted[0].type, "campfire_push_wakeup");
    assert.equal(typeof posted[0].ts, "number");
    assert.equal(notifications.length, 1);
    assert.equal(notifications[0].title, "Campfire");
    assert.equal(notifications[0].options.body, "Activity at the hearth — open to decrypt.");
    assert.equal(notifications[0].options.tag, "campfire-wakeup");
    assert.deepEqual(notifications[0].options.data, { url: "/" });

    // Focused client -> postMessage only, NO duplicate OS notification.
    clientsState = [{ focused: true, url: "https://campfire.example/", postMessage: (m) => posted.push(m), focus: async () => focused.push("tab1") }];
    pushHandler({
      data: { text: () => "ignored" },
      waitUntil: (p) => {
        pending = p;
      },
    });
    await pending;
    assert.equal(posted.length, 2);
    assert.equal(notifications.length, 1);

    // notificationclick focuses existing open tab.
    let closed = false;
    clickHandler({
      notification: { close: () => { closed = true; } },
      waitUntil: (p) => {
        pending = p;
      },
    });
    await pending;
    assert.equal(closed, true);
    assert.deepEqual(focused, ["tab1"]);
    assert.equal(opened.length, 0);

    // notificationclick opens "/" when no tab is open.
    clientsState = [];
    clickHandler({
      notification: { close: () => {} },
      waitUntil: (p) => {
        pending = p;
      },
    });
    await pending;
    assert.deepEqual(opened, ["/"]);
  } finally {
    globalThis.self = prevSelf;
  }
});

test("CampfireApiClient implements all Phase 10 Wave 2 hearth and push endpoints", async () => {
  const calls = [];
  const api = new CampfireApiClient({
    baseUrl: "https://campfire.test",
    fetchImpl: async (url, init) => {
      calls.push({ url, method: init.method, body: init.body ? JSON.parse(init.body) : undefined });
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });
  api.setTokens({ accessToken: "tok" });

  await api.getHearthStatus();
  await api.lightSpark({ spark_id: "s-1", channel_id: "c-1", ttl_minutes: 20 });
  await api.extinguishSpark();
  await api.getVapidPublicKey();
  await api.getNotificationPreferences();
  await api.updateNotificationPreferences({ enabled: true, campfire_lit_threshold: 3 });
  await api.listPushSubscriptions();
  await api.registerPushSubscription({ kind: "webpush", endpoint: "https://push.example/1" });
  await api.deletePushSubscription("sub/1");

  assert.deepEqual(calls, [
    { url: "https://campfire.test/api/v1/hearth/status", method: "GET", body: undefined },
    {
      url: "https://campfire.test/api/v1/sparks",
      method: "POST",
      body: { spark_id: "s-1", channel_id: "c-1", ttl_minutes: 20 },
    },
    { url: "https://campfire.test/api/v1/sparks/me", method: "DELETE", body: undefined },
    { url: "https://campfire.test/api/v1/push/vapid-public-key", method: "GET", body: undefined },
    { url: "https://campfire.test/api/v1/push/preferences", method: "GET", body: undefined },
    {
      url: "https://campfire.test/api/v1/push/preferences",
      method: "PUT",
      body: { enabled: true, campfire_lit_threshold: 3 },
    },
    { url: "https://campfire.test/api/v1/push/subscriptions", method: "GET", body: undefined },
    {
      url: "https://campfire.test/api/v1/push/subscriptions",
      method: "POST",
      body: { kind: "webpush", endpoint: "https://push.example/1" },
    },
    { url: "https://campfire.test/api/v1/push/subscriptions/sub%2F1", method: "DELETE", body: undefined },
  ]);
});

test("WebPush VAPID subscribe/unsubscribe and UnifiedPush URL validation", async () => {
  const keyBytes = new Uint8Array([1, 2, 3, 4, 5, 6]);
  const vapidB64Url = toBase64(keyBytes).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  assert.deepEqual(urlBase64ToUint8Array(vapidB64Url), keyBytes);

  assert.equal(validateUnifiedPushEndpoint("https://ntfy.sh/campfire-abc"), "https://ntfy.sh/campfire-abc");
  assert.throws(() => validateUnifiedPushEndpoint("http://insecure.example/topic"), /https:/i);
  assert.throws(() => validateUnifiedPushEndpoint("javascript:alert(1)"), /https:/i);
  assert.throws(() => validateUnifiedPushEndpoint("https://user:pass@ntfy.sh/topic"), /https:|credentials/i);
  assert.throws(() => validateUnifiedPushEndpoint("https://ntfy.sh/topic#frag"), /fragments/i);

  const registered = [];
  const deleted = [];
  let subscribedOptions = null;
  let unsubscribedCalled = false;

  const mockApi = {
    getVapidPublicKey: async () => ({ public_key_b64url: vapidB64Url }),
    registerPushSubscription: async (payload) => {
      registered.push(payload);
      return { id: "sub-123", ...payload };
    },
    deletePushSubscription: async (id) => {
      deleted.push(id);
    },
  };

  const mockSub = {
    toJSON: () => ({
      endpoint: "https://push.example/sub/abc",
      keys: { p256dh: "p256-key", auth: "auth-key" },
    }),
    unsubscribe: async () => {
      unsubscribedCalled = true;
      return true;
    },
  };

  const mockReg = {
    pushManager: {
      subscribe: async (opts) => {
        subscribedOptions = opts;
        return mockSub;
      },
      getSubscription: async () => mockSub,
    },
  };

  const subResult = await subscribeWebPushWithVapid({ api: mockApi, registration: mockReg });
  assert.equal(subResult.vapidPublicKey, vapidB64Url);
  assert.equal(subscribedOptions.userVisibleOnly, true);
  assert.deepEqual(subscribedOptions.applicationServerKey, keyBytes);
  assert.deepEqual(registered, [
    {
      kind: "webpush",
      endpoint_url: "https://push.example/sub/abc",
      p256dh_b64: "p256-key",
      auth_b64: "auth-key",
    },
  ]);

  const unsubResult = await unsubscribeWebPush({
    api: mockApi,
    registration: mockReg,
    subscriptionId: "sub-123",
  });
  assert.equal(unsubResult.browserUnsubscribed, true);
  assert.equal(unsubResult.serverDeleted, true);
  assert.equal(unsubscribedCalled, true);
  assert.deepEqual(deleted, ["sub-123"]);
});

test("CampfireApp handles hearth WS events, SW push wakeup refresh, encrypted sparks, and notification prefs", async () => {
  const dom = createMinimalDomEnv();
  const provider = makeTestPqProvider();
  registerPqProvider(provider);
  try {
    const app = new CampfireApp(dom.root);
    app.state.view = "workspace";
    app.state.user = { id: "user-self", username: "alice" };
    app.state.channels = [{ id: "ch-hearth", name: "hearth", kind: "campfire", epoch: 2, unread: 0 }];
    app.state.activeChannelId = "ch-hearth";
    app.api.setTokens({ accessToken: "tok" });

    let hearthCalls = 0;
    let readStateCalls = 0;
    const savedPrefs = [];
    const sparkPosts = [];
    let extinguishCalled = 0;

    app.api.getHearthStatus = async () => {
      hearthCalls += 1;
      return {
        campfire_lit: true,
        threshold: 2,
        lit_channels: [{ channel_id: "ch-hearth", count: 3 }],
        active_sparks: [
          {
            spark_id: "sp-remote",
            channel_id: "ch-hearth",
            user_id: "user-bob",
            username: "bob",
            ttl_minutes: 30,
          },
        ],
      };
    };
    app.api.listReadStates = async () => {
      readStateCalls += 1;
      return [{ channel_id: "ch-hearth", unread_count: 4 }];
    };
    app.api.updateNotificationPreferences = async (payload) => {
      savedPrefs.push(payload);
      return payload;
    };
    app.api.lightSpark = async (payload) => {
      sparkPosts.push(payload);
      return { ...payload, user_id: "user-self", expires_at: "2026-12-27T20:30:00Z" };
    };
    app.api.extinguishSpark = async () => {
      extinguishCalled += 1;
    };

    // SW push wakeup message triggers hearth + read-state refresh.
    dom.emitSwMessage({ type: "campfire_push_wakeup", ts: Date.now() });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(hearthCalls, 1);
    assert.equal(readStateCalls, 1);
    assert.equal(app.state.hearthStatus.campfireLit, true);
    assert.equal(app.state.channels[0].unread, 4);
    assert.ok(dom.collectText().includes("Campfire Lit"));

    // WS spark_lit, campfire_lit, spark_extinguished events.
    app.handleWsEvent({
      type: "spark_lit",
      payload: {
        spark_id: "sp-carol",
        channel_id: "ch-hearth",
        user_id: "user-carol",
        username: "carol",
        ttl_minutes: 15,
      },
    });
    assert.equal(app.state.hearthStatus.activeSparks.some((s) => s.spark_id === "sp-carol"), true);

    app.handleWsEvent({
      type: "campfire_lit",
      payload: { channel_id: "ch-hearth", count: 4, lit: true },
    });
    assert.equal(app.state.hearthStatus.campfireLit, true);
    assert.equal(app.state.hearthStatus.litChannels[0].count, 4);

    app.handleWsEvent({
      type: "spark_extinguished",
      payload: { spark_id: "sp-carol", user_id: "user-carol" },
    });
    assert.equal(app.state.hearthStatus.activeSparks.some((s) => s.spark_id === "sp-carol"), false);

    // Light a Spark with note fails closed when CEK / signing key are missing.
    const failed = await app.lightSpark({
      channelId: "ch-hearth",
      noteText: "secret note",
      ttlMinutes: 20,
    });
    assert.equal(failed, false);
    assert.equal(sparkPosts.length, 0);

    // With CEK + PQ signing key, note is encrypted & signed (zero plaintext sent to server).
    const cek = await generateAesKeyBytes();
    const kp = await provider.sigKeypair();
    app._setCek("ch-hearth", 2, cek);
    app._e2ee.ikSigPriv = kp.secretKey;
    app._e2ee.ikSigPub = kp.publicKey;
    const secretNote = "Playing guitar by the fire in 15m";
    const litOk = await app.lightSpark({
      channelId: "ch-hearth",
      noteText: secretNote,
      ttlMinutes: 15,
    });
    assert.equal(litOk, true);
    assert.equal(sparkPosts.length, 1);
    assert.equal(JSON.stringify(sparkPosts[0]).includes(secretNote), false);
    assert.ok(sparkPosts[0].note_ciphertext);
    assert.ok(sparkPosts[0].note_nonce);
    assert.ok(sparkPosts[0].sender_sig);
    assert.ok(sparkPosts[0].id);
    assert.ok(app.state.hearthStatus.mySparkId);

    const dec = await verifyAndDecryptSparkNote({
      spark: { ...sparkPosts[0], user_id: "user-self" },
      channelId: "ch-hearth",
      userId: "user-self",
      epoch: 2,
      cek,
      senderIkSigPub: kp.publicKey,
    });
    assert.equal(dec.ok, true);
    assert.equal(dec.note, secretNote);

    // Extinguish clears my spark.
    assert.equal(await app.extinguishSpark(), true);
    assert.equal(extinguishCalled, 1);
    assert.equal(app.state.hearthStatus.mySparkId, null);

    // Notification preferences save & clamp threshold.
    assert.equal(
      await app.saveNotificationPreferences({
        enabled: true,
        campfire_lit_threshold: 99,
        quiet_hours_enabled: true,
        quiet_hours_start: "23:00",
        quiet_hours_end: "07:30",
      }),
      true,
    );
    assert.equal(savedPrefs.length, 1);
    assert.equal(savedPrefs[0].campfire_lit_threshold, 16);
    assert.equal(savedPrefs[0].quiet_hours_start_min, 1380);
    assert.equal(savedPrefs[0].quiet_hours_end_min, 450);
    assert.equal(savedPrefs[0].push_enabled, true);
    assert.equal(app.state.notificationPrefs.enabled, true);

    // Settings modal surfaces zero-metadata privacy copy.
    app.state.modal = "profile";
    app.render();
    assert.ok(dom.collectText().includes(ZERO_METADATA_PUSH_COPY));

    // normalizeHearthStatus handles empty/malformed inputs safely.
    assert.equal(normalizeHearthStatus(null).campfireLit, false);
    assert.deepEqual(normalizeHearthStatus(undefined).activeSparks, []);

    app.destroy();
  } finally {
    registerPqProvider(null);
    dom.restore();
  }
});

test("modified source files keep zero unsafe DOM sinks and zero hardcoded #RRGGBB hex colors", async () => {
  const hexRe = /#[0-9a-fA-F]{3,8}\b/g;
  const unsafeRe = /\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/;

  for (const rel of ["src/sw.js", "src/e2ee_protocol.js", "src/api.js", "src/app.js"]) {
    const content = await readFile(path.join(WEB_ROOT, rel), "utf8");
    assert.equal(unsafeRe.test(content), false, `${rel} contains unsafe DOM sink`);
    assert.deepEqual(content.match(hexRe) ?? [], [], `${rel} contains hardcoded hex color`);
  }
  const styles = await readFile(path.join(WEB_ROOT, "src/styles.css"), "utf8");
  assert.deepEqual(styles.match(hexRe) ?? [], [], "styles.css contains hardcoded hex color");
});
