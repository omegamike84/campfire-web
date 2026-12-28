import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  CampfireApp,
  DEFAULT_NOTIFICATION_PREFS,
  normalizeHearthStatus,
  normalizeSpark,
  normalizeTrace,
} from "../src/app.js";
import {
  generateAesKeyBytes,
  hmacSha384,
  PQC_SUITE_VERSION,
  registerPqProvider,
  utf8Decode,
  utf8Encode,
  verifyHmacSha384,
} from "../src/crypto.js";
import {
  buildTraceBlobAad,
  buildTraceMetaAad,
  decryptTraceBlob,
  encryptAndSignTrace,
  verifyAndDecryptTraceMeta,
} from "../src/e2ee_protocol.js";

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
      this.title = "";
      this.focusCount = 0;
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
      if (k === "title") this.title = s;
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    removeAttribute(k) {
      this.attrs.delete(k);
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    removeEventListener(type, fn) {
      const list = this.listeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    }
    dispatch(type, event = {}) {
      const list = [...(this.listeners.get(type) ?? [])];
      for (const fn of list) fn(event);
    }
    focus() {
      this.focusCount += 1;
      fakeDoc.activeElement = this;
    }
    contains() {
      return false;
    }
    getBoundingClientRect() {
      return { top: 0, left: 0, width: 100, height: 100 };
    }
  }

  const windowListeners = new Map();
  const fakeWindow = {
    innerWidth: 1280,
    innerHeight: 800,
    addEventListener(type, fn) {
      if (!windowListeners.has(type)) windowListeners.set(type, []);
      windowListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = windowListeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    dispatchEvent(type, event = {}) {
      const list = [...(windowListeners.get(type) ?? [])];
      for (const fn of list) fn(event);
    },
    listenerCount(type) {
      return (windowListeners.get(type) ?? []).length;
    },
  };

  const fakeDoc = {
    activeElement: null,
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => new FakeNode("#text", String(text)),
    createDocumentFragment: () => new FakeNode("#fragment"),
    getElementById: () => null,
    documentElement: new FakeNode("html"),
  };

  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  globalThis.document = fakeDoc;
  globalThis.window = fakeWindow;

  const root = new FakeNode("div");
  return {
    root,
    fakeDoc,
    fakeWindow,
    FakeNode,
    restore() {
      if (prevDoc === undefined) delete globalThis.document;
      else globalThis.document = prevDoc;
      if (prevWin === undefined) delete globalThis.window;
      else globalThis.window = prevWin;
    },
  };
}

function findAll(node, pred, out = []) {
  if (!node) return out;
  if (pred(node)) out.push(node);
  for (const child of node.childNodes ?? []) {
    findAll(child, pred, out);
  }
  return out;
}

function collectText(node) {
  if (!node) return "";
  if (node.nodeType === 3) return node.textContent || "";
  return (node.childNodes ?? []).map(collectText).join("");
}

test("QA #1: Hearth Trace AAD preserves mixed-case surface_id (Trace_noticeboard_01)", async () => {
  const prevProvider = makeTestPqProvider();
  registerPqProvider(prevProvider);
  try {
    const metaAad = buildTraceMetaAad("CH-1", "TR-1", "  Trace_noticeboard_01  ", "USER-1", 3);
    assert.equal(
      utf8Decode(metaAad),
      "campfire-trace-meta-v1|ch-1|tr-1|Trace_noticeboard_01|user-1|3",
    );

    const blobAad = buildTraceBlobAad("CH-1", "TR-1", "  Trace_noticeboard_01  ");
    assert.equal(
      utf8Decode(blobAad),
      "campfire-trace-blob-v1|ch-1|tr-1|Trace_noticeboard_01",
    );

    const cek = await generateAesKeyBytes();
    const kp = await prevProvider.sigKeypair();
    const fakePng = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);

    const enc = await encryptAndSignTrace({
      channelId: "CH-BOARD",
      traceId: "TR-MIXED-1",
      surfaceId: "Trace_noticeboard_01",
      authorId: "USER-ALICE",
      senderDeviceId: "dev-1",
      epoch: 2,
      kind: "pin_image",
      mediaBytes: fakePng,
      meta: { caption: "Board pin", mime: "image/png", width: 64, height: 64 },
      cek,
      ikSigPriv: kp.secretKey,
    });

    assert.equal(enc.surface_id, "Trace_noticeboard_01");
    assert.equal(normalizeTrace(enc.payload, "CH-BOARD").surface_id, "Trace_noticeboard_01");

    const okMeta = await verifyAndDecryptTraceMeta({
      trace: { ...enc.payload, channel_id: "CH-BOARD", author_id: "USER-ALICE" },
      surfaceId: "Trace_noticeboard_01",
      cek,
      senderIkSigPub: kp.publicKey,
    });
    assert.equal(okMeta.ok, true);
    assert.equal(okMeta.surfaceId, "Trace_noticeboard_01");

    const wrongCaseMeta = await verifyAndDecryptTraceMeta({
      trace: { ...enc.payload, channel_id: "CH-BOARD", author_id: "USER-ALICE" },
      surfaceId: "trace_noticeboard_01",
      cek,
      senderIkSigPub: kp.publicKey,
    });
    assert.equal(wrongCaseMeta.ok, false);
    assert.equal(wrongCaseMeta.error, "surface_id_mismatch");

    const okBlob = await decryptTraceBlob({
      meta: okMeta.meta,
      blobCiphertext: enc.blob_ciphertext,
      channelId: "ch-board",
      traceId: "tr-mixed-1",
      surfaceId: "Trace_noticeboard_01",
      expectedBlobBytes: enc.expected_blob_bytes,
    });
    assert.equal(okBlob.ok, true);
    assert.deepEqual(okBlob.bytes, fakePng);

    const wrongCaseBlob = await decryptTraceBlob({
      meta: okMeta.meta,
      blobCiphertext: enc.blob_ciphertext,
      channelId: "ch-board",
      traceId: "tr-mixed-1",
      surfaceId: "trace_noticeboard_01",
      expectedBlobBytes: enc.expected_blob_bytes,
    });
    assert.equal(wrongCaseBlob.ok, false);
  } finally {
    registerPqProvider(null);
  }
});

test("QA #8: TRACE_ALLOWED_IMAGE_MIMES restricts trace images to image/png and image/webp", async () => {
  const provider = makeTestPqProvider();
  registerPqProvider(provider);
  try {
    const cek = await generateAesKeyBytes();
    const kp = await provider.sigKeypair();
    const raw = utf8Encode("imgbytes");

    for (const allowed of ["image/png", "image/webp"]) {
      const enc = await encryptAndSignTrace({
        channelId: "ch-1",
        traceId: `tr-${allowed.split("/")[1]}`,
        surfaceId: "Trace_noticeboard_01",
        authorId: "user-1",
        epoch: 1,
        kind: "pin_image",
        mediaBytes: raw,
        meta: { caption: "ok", mime: allowed, width: 16, height: 16 },
        cek,
        ikSigPriv: kp.secretKey,
      });
      assert.equal(enc.trace_kind, "pin_image");
    }

    for (const rejected of ["image/jpeg", "image/gif", "image/svg+xml"]) {
      await assert.rejects(
        () =>
          encryptAndSignTrace({
            channelId: "ch-1",
            traceId: "tr-bad",
            surfaceId: "Trace_noticeboard_01",
            authorId: "user-1",
            epoch: 1,
            kind: "pin_image",
            mediaBytes: raw,
            meta: { caption: "nope", mime: rejected, width: 16, height: 16 },
            cek,
            ikSigPriv: kp.secretKey,
          }),
        /Unsupported trace image mime/i,
      );
    }
  } finally {
    registerPqProvider(null);
  }
});

test("QA #6: server REST/WS field names (occupant_count, blob_uploaded, eta_minutes)", async () => {
  const status = normalizeHearthStatus({
    campfire_lit: true,
    lit_channels: [{ channel_id: "CH-FIRE", occupant_count: 5, count: 1 }],
    active_sparks: [{ spark_id: "sp-1", channel_id: "ch-fire", user_id: "u-1", eta_minutes: 0 }],
  });
  assert.equal(status.litChannels[0].count, 5);
  assert.equal(status.activeSparks[0].eta_minutes, 0);
  assert.equal(status.activeSparks[0].ttl_minutes, 0);

  const fallbackSpark = normalizeSpark({
    spark_id: "sp-2",
    channel_id: "ch-fire",
    user_id: "u-2",
    ttl_minutes: 30,
  });
  assert.equal(fallbackSpark.eta_minutes, 30);
  assert.equal(fallbackSpark.ttl_minutes, 30);

  const pendingTrace = normalizeTrace({
    id: "tr-pending",
    channel_id: "ch-1",
    surface_id: "Trace_noticeboard_01",
    trace_kind: "pin_image",
    expected_blob_bytes: 2048,
    blob_uploaded: false,
  });
  assert.equal(pendingTrace.has_blob, false);
  assert.equal(pendingTrace.surface_id, "Trace_noticeboard_01");

  const uploadedTrace = normalizeTrace({
    id: "tr-uploaded",
    channel_id: "ch-1",
    surface_id: "Trace_noticeboard_01",
    trace_kind: "pin_image",
    expected_blob_bytes: 0,
    blob_uploaded: true,
  });
  assert.equal(uploadedTrace.has_blob, true);

  const env = createMinimalDomEnv();
  try {
    let downloadCalls = 0;
    const app = new CampfireApp(env.root);
    app.api.downloadTraceBlob = async () => {
      downloadCalls += 1;
      throw new Error("should not be called");
    };
    app.state.view = "workspace";
    app.state.channels = [{ id: "ch-fire", name: "fire", kind: "campfire", epoch: 1 }];
    app.state.activeChannelId = "ch-fire";
    app.handleWsEvent({
      type: "campfire_lit",
      payload: { channel_id: "ch-fire", occupant_count: 4, lit: true },
    });
    assert.equal(app.state.hearthStatus.litChannels[0].count, 4);

    app.state.tracesByChannel = {
      "ch-fire": [
        {
          ...pendingTrace,
          channel_id: "ch-fire",
          verified: true,
          meta: { v: 1, kind: "pin_image", caption: "pic", width: 10, height: 10 },
        },
      ],
    };
    const res = await app.loadTraceMedia("ch-fire", app.state.tracesByChannel["ch-fire"][0]);
    assert.equal(res, null);
    assert.equal(downloadCalls, 0);
    app.destroy();
  } finally {
    env.restore();
  }
});

test("QA #9: trace_created async decrypt respects sessionEpoch guard", async () => {
  const env = createMinimalDomEnv();
  try {
    const app = new CampfireApp(env.root);
    app.state.demoMode = false;
    app.state.view = "workspace";

    let resolveDecrypt;
    app._decryptTraceIfPossible = () =>
      new Promise((resolve) => {
        resolveDecrypt = resolve;
      });

    app.handleWsEvent({
      type: "trace_created",
      payload: {
        id: "tr-epoch-1",
        channel_id: "ch-1",
        surface_id: "Trace_noticeboard_01",
        trace_kind: "pin_note",
        epoch: 1,
        meta_nonce: "AAAAAAAAAAAAAAAA",
        meta_ciphertext: "AAAAAAAAAAAAAAAAAAAAAAAA",
        sender_sig: "AAAA",
      },
    });

    // Simulate logout / session epoch bump before async decrypt completes.
    app._bumpSessionEpoch();
    resolveDecrypt({
      id: "tr-epoch-1",
      channel_id: "ch-1",
      verified: true,
      meta: { v: 1, kind: "pin_note", title: "Stale", body: "Should not land" },
    });
    await new Promise((r) => setTimeout(r, 0));

    assert.equal(app.state.tracesByChannel["ch-1"][0].verified, false);
    assert.equal(app.state.tracesByChannel["ch-1"][0].meta, null);
    app.destroy();
  } finally {
    env.restore();
  }
});

test("UX #3, #4, #5, #6, #8, #9: tooltip, push opt-in prompt, UTC quiet hours & DM toggles, honest traces copy, Escape dismiss, archived banner", async () => {
  const env = createMinimalDomEnv();
  try {
    // UX #5 defaults
    assert.equal(DEFAULT_NOTIFICATION_PREFS.quiet_hours_start, "22:00");
    assert.equal(DEFAULT_NOTIFICATION_PREFS.quiet_hours_end, "07:00");
    assert.equal(DEFAULT_NOTIFICATION_PREFS.notify_dm_messages, true);
    assert.equal(DEFAULT_NOTIFICATION_PREFS.notify_dm_calls, true);

    const savedPayloads = [];
    const app = new CampfireApp(env.root);
    app.state.demoMode = false;
    app.state.view = "workspace";
    app.api.updateNotificationPreferences = async (payload) => {
      savedPayloads.push(payload);
      return payload;
    };
    app.api.registerPushSubscription = async (payload) => ({
      id: "sub-up-1",
      kind: payload.kind,
      endpoint_url: payload.endpoint_url,
    });
    app.state.channels = [
      {
        id: "ch-arch",
        name: "old-hearth",
        kind: "text",
        is_archived: true,
        active_bridges: [
          {
            bot_user_id: "bot-matrix-1",
            username: "matrix-bridge",
            display_name: "Matrix Bridge",
            network: "matrix",
            network_label: "Matrix",
          },
        ],
      },
    ];
    app.state.activeChannelId = "ch-arch";
    app.state.messagesByChannel = {
      "ch-arch": [
        {
          id: "m-1",
          author: "Matrix Bridge",
          author_id: "bot-matrix-1",
          text: "hello from matrix",
          time: "12:00",
          bridged_author: {
            external_network: "matrix",
            external_handle: "@alice:matrix.org",
            display_name: "Alice",
          },
        },
      ],
    };
    app.render();

    // UX #3: bridged pill tooltip includes "Leaves PQ E2EE boundary"
    const bridgedPills = findAll(env.root, (n) =>
      String(n.className).includes("bridged-author-matrix"),
    );
    assert.ok(bridgedPills.length >= 1);
    assert.match(bridgedPills[0].title, /Leaves PQ E2EE boundary/);

    // UX #9: in-feed archived read-only banner
    const archivedBanners = findAll(env.root, (n) =>
      String(n.className).includes("archived-readonly-banner"),
    );
    assert.equal(archivedBanners.length, 1);
    assert.match(collectText(archivedBanners[0]), /\[Archived\]/);
    assert.match(collectText(archivedBanners[0]), /Read-only/i);

    // UX #4: UnifiedPush registration warns when push_enabled is false
    app.state.notificationPrefs = { ...DEFAULT_NOTIFICATION_PREFS, enabled: false };
    const upOk = await app.addUnifiedPushEndpoint("https://ntfy.example/cf-topic");
    assert.equal(upOk, true);
    assert.match(app.state.notice.text, /Wakeups remain paused/i);

    // UX #5: Profile modal renders (UTC) labels, DM toggles, and inline push paused notice
    const triggerBtn = new env.FakeNode("button");
    triggerBtn.focus();
    app.state.modal = "profile";
    app.render();
    const modalText = collectText(env.root);
    assert.match(modalText, /Enable quiet hours \(UTC\)/);
    assert.match(modalText, /Start \(UTC\)/);
    assert.match(modalText, /End \(UTC\)/);
    assert.match(modalText, /DM message alerts/);
    assert.match(modalText, /DM call alerts/);
    assert.match(modalText, /wakeups remain paused until "Enable push wakeups"/i);

    const saveBtn = findAll(
      env.root,
      (n) => n.tagName === "BUTTON" && collectText(n) === "Save Preferences",
    )[0];
    assert.ok(saveBtn);
    saveBtn.dispatch("click");
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(savedPayloads.length, 1);
    assert.equal(savedPayloads[0].quiet_hours_start_min, 1320);
    assert.equal(savedPayloads[0].quiet_hours_end_min, 420);
    assert.equal(savedPayloads[0].notify_dm_messages, true);
    assert.equal(savedPayloads[0].notify_dm_calls, true);

    // UX #8: Escape closes active modal and restores focus
    env.fakeWindow.dispatchEvent("keydown", { key: "Escape", preventDefault() {} });
    assert.equal(app.state.modal, null);
    assert.equal(triggerBtn.focusCount, 2);

    // UX #6 + UX #8: Honest Traces modal copy & revoking object URLs on Escape
    let revoked = 0;
    const origRevoke = app._revokeAllTraceObjectUrls.bind(app);
    app._revokeAllTraceObjectUrls = () => {
      revoked += 1;
      origRevoke();
    };
    app.state.modal = "traces";
    app.state.tracesModalChannelId = "ch-arch";
    app.render();
    const tracesModalText = collectText(env.root);
    assert.match(
      tracesModalText,
      /Pin encrypted text notes, or view EXIF-stripped image pins & 15s audio postcards \(media creation available on desktop\)\./,
    );
    env.fakeWindow.dispatchEvent("keydown", { key: "Escape", preventDefault() {} });
    assert.equal(app.state.modal, null);
    assert.equal(revoked, 1);

    // Cleanup removes keydown listener on destroy()
    assert.equal(env.fakeWindow.listenerCount("keydown"), 1);
    app.destroy();
    assert.equal(env.fakeWindow.listenerCount("keydown"), 0);
  } finally {
    env.restore();
  }
});

test("Source hygiene: zero unsafe DOM sinks and zero hardcoded hex colors", async () => {
  for (const rel of ["src/app.js", "src/e2ee_protocol.js"]) {
    const src = await readFile(path.join(WEB_ROOT, rel), "utf8");
    assert.equal(
      /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/.test(src),
      false,
      `${rel} must not contain unsafe DOM sinks`,
    );
  }
  const css = await readFile(path.join(WEB_ROOT, "src/styles.css"), "utf8");
  const stripped = css.replace(/\/\*[\s\S]*?\*\//g, "");
  assert.equal(/#[0-9a-fA-F]{3,8}\b/.test(stripped), false, "src/styles.css must contain zero hex colors");
});
