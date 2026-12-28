import test from "node:test";
import assert from "node:assert/strict";

import { CampfireApiClient } from "../src/api.js";
import {
  CampfireApp,
  autoGrowTextarea,
  detectAllowedImageMime,
  isSafeAttachmentImage,
  readAttachmentImageDimensions,
  wrapComposerSelection,
} from "../src/app.js";
import {
  aesGcmDecrypt,
  fromBase64,
  generateAesKeyBytes,
  hmacSha384,
  PQC_SUITE_VERSION,
  registerPqProvider,
  sha384Hex,
  utf8Encode,
  verifyHmacSha384,
} from "../src/crypto.js";
import { unpadAttachmentPayload } from "../src/e2ee_protocol.js";
import {
  applyThemeToDocument,
  loadThemeState,
  PRESET_ORDER,
  PRESETS,
  resolveEffectivePreset,
  saveThemeState,
  SYSTEM_PRESET,
} from "../src/themes.js";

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

function createFakeDom() {
  const windowListeners = new Map();
  let mediaMatches = false;
  let mediaChangeListeners = [];
  let mediaRemovedCount = 0;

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
      this.selectionStart = 0;
      this.selectionEnd = 0;
      this.scrollHeight = 40;
      this.styleProps = new Map();
      this.style = {
        height: "",
        setProperty: (k, v) => this.styleProps.set(k, String(v)),
        getPropertyValue: (k) => this.styleProps.get(k) ?? "",
      };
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
    removeAttribute(k) {
      this.attrs.delete(k);
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    dispatch(type, event = {}) {
      const list = this.listeners.get(type) ?? [];
      for (const fn of list) fn({ target: this, currentTarget: this, preventDefault() {}, ...event });
    }
    contains() {
      return false;
    }
    getBoundingClientRect() {
      return { top: 0, left: 0, width: 100, height: 100 };
    }
  }

  const documentElement = new FakeNode("html");
  const fakeDoc = {
    documentElement,
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => new FakeNode("#text", String(text)),
    createDocumentFragment: () => new FakeNode("#fragment"),
    getElementById: () => null,
    addEventListener() {},
  };

  const fakeWindow = {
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
    dispatchKeyDown(event) {
      for (const fn of windowListeners.get("keydown") ?? []) {
        fn({ preventDefault() {}, ...event });
      }
    },
    matchMedia(query) {
      assert.equal(query, "(prefers-color-scheme: light)");
      return {
        get matches() {
          return mediaMatches;
        },
        addEventListener(type, fn) {
          if (type === "change") mediaChangeListeners.push(fn);
        },
        removeEventListener(type, fn) {
          if (type === "change") {
            const idx = mediaChangeListeners.indexOf(fn);
            if (idx >= 0) {
              mediaChangeListeners.splice(idx, 1);
              mediaRemovedCount += 1;
            }
          }
        },
      };
    },
  };

  return {
    FakeNode,
    fakeDoc,
    fakeWindow,
    documentElement,
    setMediaLight(val) {
      mediaMatches = Boolean(val);
      for (const fn of [...mediaChangeListeners]) fn({ matches: mediaMatches });
    },
    getMediaRemovedCount() {
      return mediaRemovedCount;
    },
  };
}

function collectNodes(node, predicate, out = []) {
  if (!node) return out;
  if (predicate(node)) out.push(node);
  for (const child of node.childNodes ?? []) collectNodes(child, predicate, out);
  return out;
}

function nodeText(node) {
  if (!node) return "";
  if (node.nodeType === 3) return node.textContent || "";
  return (node.childNodes ?? []).map(nodeText).join("");
}

function makePngHeader(width, height) {
  const buf = new Uint8Array(24);
  buf.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  const dv = new DataView(buf.buffer);
  dv.setUint32(8, 13, false);
  buf.set([0x49, 0x48, 0x44, 0x52], 12);
  dv.setUint32(16, width, false);
  dv.setUint32(20, height, false);
  return buf;
}

test("api.uploadAttachment and api.uploadAttachmentPreview match server contract", async () => {
  const calls = [];
  const api = new CampfireApiClient({
    baseUrl: "https://chat.example",
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return new Response(
        JSON.stringify({
          attachment_id: "att-server-1",
          channel_id: "ch/1",
          ciphertext_byte_size: init.body.byteLength,
          has_preview: url.endsWith("/preview"),
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    },
  });
  api.setTokens({ accessToken: "tok-123" });

  const mainCt = new Uint8Array([1, 2, 3, 4]);
  const res1 = await api.uploadAttachment("ch/1", mainCt, "att-client-1");
  assert.equal(res1.attachment_id, "att-server-1");
  assert.equal(calls[0].url, "https://chat.example/api/v1/channels/ch%2F1/attachments");
  assert.equal(calls[0].init.method, "POST");
  assert.equal(calls[0].init.headers["Content-Type"], "application/octet-stream");
  assert.equal(calls[0].init.headers["x-attachment-id"], "att-client-1");
  assert.equal(calls[0].init.headers.Authorization, "Bearer tok-123");
  assert.deepEqual(new Uint8Array(calls[0].init.body), mainCt);

  const prevCt = new Uint8Array([9, 8, 7]);
  const res2 = await api.uploadAttachmentPreview("att/server", prevCt);
  assert.equal(res2.has_preview, true);
  assert.equal(calls[1].url, "https://chat.example/api/v1/attachments/att%2Fserver/preview");
  assert.equal(calls[1].init.method, "POST");
  assert.equal(calls[1].init.headers["Content-Type"], "application/octet-stream");
  assert.equal(calls[1].init.headers.Authorization, "Bearer tok-123");
  assert.deepEqual(new Uint8Array(calls[1].init.body), prevCt);
});

test("themes: pager_dark, pager_light, and system live resolution + cleanup", () => {
  assert.equal(PRESET_ORDER.indexOf("pager_dark"), 7);
  assert.equal(PRESET_ORDER.indexOf("pager_light"), 8);
  assert.ok(PRESETS.pager_dark);
  assert.ok(PRESETS.pager_light);

  assert.equal(resolveEffectivePreset(SYSTEM_PRESET, () => ({ matches: false })), "pager_dark");
  assert.equal(resolveEffectivePreset(SYSTEM_PRESET, () => ({ matches: true })), "pager_light");

  const dom = createFakeDom();
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  globalThis.document = dom.fakeDoc;
  globalThis.window = dom.fakeWindow;
  try {
    applyThemeToDocument(SYSTEM_PRESET, { root: dom.documentElement });
    assert.equal(dom.documentElement.getAttribute("data-theme"), "pager_dark");
    assert.equal(dom.documentElement.getAttribute("data-theme-mode"), "system");
    assert.equal(dom.documentElement.style.getPropertyValue("--cf-bg-base"), PRESETS.pager_dark.bg_base);

    const store = new Map();
    const storage = {
      getItem: (k) => store.get(k) ?? null,
      setItem: (k, v) => store.set(k, String(v)),
    };
    saveThemeState({ preset: SYSTEM_PRESET, uiScale: 1.0, customThemes: {} }, storage);
    assert.equal(loadThemeState(storage).preset, SYSTEM_PRESET);

    const root = dom.fakeDoc.createElement("div");
    const app = new CampfireApp(root);
    app.setThemePreset(SYSTEM_PRESET);
    assert.equal(dom.documentElement.getAttribute("data-theme"), "pager_dark");

    dom.setMediaLight(true);
    assert.equal(dom.documentElement.getAttribute("data-theme"), "pager_light");
    assert.equal(dom.documentElement.style.getPropertyValue("--cf-bg-base"), PRESETS.pager_light.bg_base);

    dom.setMediaLight(false);
    assert.equal(dom.documentElement.getAttribute("data-theme"), "pager_dark");

    app.destroy();
    assert.equal(dom.getMediaRemovedCount(), 1);
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  }
});

test("composer textarea: Enter sends, Shift+Enter newline, IME ignored, Ctrl+B/I/U wrap, archived disables", async () => {
  const dom = createFakeDom();
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  globalThis.document = dom.fakeDoc;
  globalThis.window = dom.fakeWindow;
  try {
    const root = dom.fakeDoc.createElement("div");
    const app = new CampfireApp(root);
    app.state.demoMode = true;
    app.state.view = "workspace";
    app.state.channels = [
      { id: "ch-live", name: "live", kind: "text", is_archived: false, active_bridges: [] },
      { id: "ch-arch", name: "arch", kind: "text", is_archived: true, active_bridges: [] },
    ];
    app.state.activeChannelId = "ch-live";
    app.state.messagesByChannel = { "ch-live": [], "ch-arch": [] };
    app.render();

    const composer = app._shell.workspace.composerInput;
    assert.equal(composer.tagName, "TEXTAREA");
    assert.equal(composer.getAttribute("rows"), "1");
    assert.equal(composer.className, "composer-input");

    // autoGrow caps at 160px
    composer.scrollHeight = 420;
    autoGrowTextarea(composer, 160);
    assert.equal(composer.style.height, "160px");

    // wrapComposerSelection helper
    composer.value = "hello world";
    composer.selectionStart = 6;
    composer.selectionEnd = 11;
    const wrapped = wrapComposerSelection(composer, "**", "**");
    assert.equal(wrapped.value, "hello **world**");

    // Ctrl+B / Ctrl+I / Ctrl+U shortcuts via keydown
    composer.value = "word";
    composer.selectionStart = 0;
    composer.selectionEnd = 4;
    composer.dispatch("keydown", { key: "b", ctrlKey: true });
    assert.equal(app.state.composerText, "**word**");

    composer.value = "em";
    composer.selectionStart = 0;
    composer.selectionEnd = 2;
    composer.dispatch("keydown", { key: "i", metaKey: true });
    assert.equal(app.state.composerText, "*em*");

    composer.value = "ul";
    composer.selectionStart = 0;
    composer.selectionEnd = 2;
    composer.dispatch("keydown", { key: "u", ctrlKey: true });
    assert.equal(app.state.composerText, "__ul__");

    // Shift+Enter does NOT send
    let sendCount = 0;
    app.submitComposer = async () => {
      sendCount += 1;
    };
    composer.dispatch("keydown", { key: "Enter", shiftKey: true });
    assert.equal(sendCount, 0);

    // IME composing Enter does NOT send
    composer.dispatch("keydown", { key: "Enter", shiftKey: false, isComposing: true });
    assert.equal(sendCount, 0);

    // Plain Enter sends
    composer.dispatch("keydown", { key: "Enter", shiftKey: false, isComposing: false });
    assert.equal(sendCount, 1);

    // Archived channel disables composer + attach controls
    app.state.activeChannelId = "ch-arch";
    app.render();
    assert.equal(app._shell.workspace.composerInput.disabled, true);
    assert.equal(app._shell.workspace.composerAttachBtn.disabled, true);
    assert.equal(app._shell.workspace.composerFileInput.disabled, true);
    assert.equal(app._shell.workspace.composerSendBtn.disabled, true);
    app.destroy();
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  }
});

test("encrypted attachment upload pipeline: cf_pad_v1, SHA-384 raw, resolved ID, over-cap & bomb guards", async () => {
  const dom = createFakeDom();
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  globalThis.document = dom.fakeDoc;
  globalThis.window = dom.fakeWindow;
  registerPqProvider(makeTestPqProvider());

  try {
    const root = dom.fakeDoc.createElement("div");
    const app = new CampfireApp(root);
    app.state.view = "workspace";
    app.state.demoMode = false;
    app.state.user = { id: "u-self", username: "alice" };
    app.state.channels = [{ id: "ch-1", name: "general", kind: "text", is_archived: false, active_bridges: [] }];
    app.state.activeChannelId = "ch-1";
    app.state.maxUploadBytes = 1024;
    app.state.messagesByChannel = { "ch-1": [] };

    const cek = await generateAesKeyBytes();
    const sigKey = await generateAesKeyBytes();
    app._e2ee.deviceId = "dev-1";
    app._e2ee.ikSigPriv = sigKey;
    app._e2ee.cekKeyring.set("ch-1:1", cek);
    app._getLatestCek = () => ({ epoch: 1, cek });

    let uploadedArgs = null;
    let sentEnvelope = null;
    app.api.uploadAttachment = async (channelId, ctBytes, attId) => {
      uploadedArgs = { channelId, ctBytes: new Uint8Array(ctBytes), attId };
      return { attachment_id: "att-resolved-server-uuid" };
    };
    app.api.uploadAttachmentPreview = async () => {
      throw new Error("should not run for non-image");
    };
    app.api.sendMessage = async (_chId, envelope) => {
      sentEnvelope = envelope;
      return { id: "msg-att-1", created_at: new Date().toISOString() };
    };

    // Over-cap rejected cleanly with zero HTTP calls
    const bigFile = {
      name: "huge.bin",
      type: "application/octet-stream",
      size: 2048,
      arrayBuffer: async () => new Uint8Array(2048).buffer,
    };
    const bigRes = await app.uploadAndSendAttachment(bigFile);
    assert.equal(bigRes, null);
    assert.equal(uploadedArgs, null);
    assert.equal(app.state.notice?.kind, "warning");
    assert.match(app.state.notice?.text || "", /too large/i);

    // Valid binary file round-trips cf_pad_v1, SHA-384 over raw, AAD, resolvedAttachmentId
    const rawPayload = utf8Encode("secret campfire document");
    const expectedSha = await sha384Hex(rawPayload);
    const file = {
      name: "notes.txt",
      type: "text/plain",
      size: rawPayload.byteLength,
      arrayBuffer: async () => rawPayload.slice().buffer,
    };
    const meta = await app.uploadAndSendAttachment(file, "check this");
    assert.ok(meta);
    assert.equal(meta.attachment_id, "att-resolved-server-uuid");
    assert.equal(meta.pad_v, 1);
    assert.equal(meta.sha384_hex, expectedSha);
    assert.equal(meta.preview_attachment_id, null);
    assert.deepEqual(sentEnvelope.attachment_ids, ["att-resolved-server-uuid"]);

    const fileKey = fromBase64(meta.file_key_b64);
    const nonce = fromBase64(meta.nonce_b64);
    const aad = utf8Encode(`campfire-att-v1|ch-1|${uploadedArgs.attId.toLowerCase()}|file`);
    const decryptedPadded = await aesGcmDecrypt(fileKey, nonce, uploadedArgs.ctBytes, aad);
    const unpadded = unpadAttachmentPayload(decryptedPadded);
    assert.deepEqual(unpadded, rawPayload);

    // Dimension bomb header check (> 4096px)
    const bombPng = makePngHeader(5000, 100);
    assert.equal(detectAllowedImageMime(bombPng), "image/png");
    assert.deepEqual(readAttachmentImageDimensions(bombPng), { width: 5000, height: 100 });
    assert.equal(isSafeAttachmentImage(bombPng), false);

    const safePng = makePngHeader(120, 80);
    assert.equal(isSafeAttachmentImage(safePng), true);

    uploadedArgs = null;
    const bombFile = {
      name: "bomb.png",
      type: "image/png",
      size: bombPng.byteLength,
      arrayBuffer: async () => bombPng.slice().buffer,
    };
    const bombRes = await app.uploadAndSendAttachment(bombFile);
    assert.equal(bombRes, null);
    assert.equal(uploadedArgs, null);
    assert.equal(app.state.notice?.kind, "danger");
    assert.match(app.state.notice?.text || "", /dimensions/i);

    app.destroy();
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  }
});

test("unified trust badges and accessible lightbox overlay", () => {
  const dom = createFakeDom();
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  globalThis.document = dom.fakeDoc;
  globalThis.window = dom.fakeWindow;
  try {
    const root = dom.fakeDoc.createElement("div");
    const app = new CampfireApp(root);
    app.state.demoMode = true;
    app.state.view = "workspace";
    app.state.user = { id: "u-self", username: "alice" };
    app.state.dms = [
      {
        id: "dm-1",
        channelId: "ch-dm-1",
        is_group: false,
        peer: "bob",
        participants: [{ id: "u-bob", username: "bob" }],
      },
    ];
    app.state.friends = [
      { id: "u-bob", username: "bob", status: "accepted", presence: "online", isBot: false },
    ];
    app.state.activeChannelId = "ch-dm-1";
    app.render();

    const ch = { id: "ch-dm-1", name: "bob", kind: "dm", is_archived: false, active_bridges: [] };
    // Normal verified message stays visually quiet (no lock pill, no warning badge)
    const quietRow = app._buildMessageRow(
      { id: "m1", author: "bob", time: "12:00", text: "hi", verified: true, ok: true },
      ch,
    );
    assert.equal(
      collectNodes(quietRow, (n) => String(n.className).includes("trust-warning")).length,
      0,
    );
    assert.equal(
      collectNodes(quietRow, (n) => String(n.className).includes("trust-verified")).length,
      0,
    );

    // Verification / decrypt failure shows unmistakable warning badge
    const badRow = app._buildMessageRow(
      {
        id: "m2",
        author: "bob",
        time: "12:01",
        text: "[Signature verification failed — message rejected]",
        verified: false,
        ok: false,
        decryptError: "invalid_signature",
      },
      ch,
    );
    const warnings = collectNodes(badRow, (n) => String(n.className).includes("trust-warning"));
    assert.equal(warnings.length, 1);
    assert.match(nodeText(warnings[0]), /Unverified/);

    // Marking peer verified adds ✓ Verified badge to DM header and right rail
    assert.equal(
      collectNodes(app._shell.workspace.headerHost, (n) => String(n.className).includes("trust-verified")).length,
      0,
    );
    app.togglePeerVerified("u-bob");
    const hdrBadges = collectNodes(
      app._shell.workspace.headerHost,
      (n) => String(n.className).includes("trust-verified"),
    );
    assert.equal(hdrBadges.length, 1);
    assert.equal(nodeText(hdrBadges[0]), "✓ Verified");

    const railBadges = collectNodes(
      app._shell.workspace.railListHost,
      (n) => String(n.className).includes("trust-verified"),
    );
    assert.equal(railBadges.length, 1);

    // Lightbox opens and closes via Escape and backdrop click
    app.openLightbox({ src: "data:image/png;base64,AAAA", alt: "photo", filename: "photo.png" });
    const dialogs = collectNodes(app._shell.modalHost, (n) => n.className === "lightbox-backdrop");
    assert.equal(dialogs.length, 1);

    dom.fakeWindow.dispatchKeyDown({ key: "Escape" });
    assert.equal(app.state.lightbox, null);
    assert.equal(collectNodes(app._shell.modalHost, (n) => n.className === "lightbox-backdrop").length, 0);

    app.openLightbox({ src: "data:image/png;base64,AAAA", alt: "photo", filename: "photo.png" });
    const backdrop = collectNodes(app._shell.modalHost, (n) => n.className === "lightbox-backdrop")[0];
    backdrop.dispatch("click");
    assert.equal(app.state.lightbox, null);

    // Lightbox allowlists blob: and data:image/(png|jpeg|webp);base64, and sanitizes aria-label
    app.openLightbox({ src: "javascript:alert(1)", alt: "evil", filename: "evil.png" });
    assert.equal(app.state.lightbox, null);
    app.openLightbox({ src: "https://evil.example/x.png", alt: "evil", filename: "evil.png" });
    assert.equal(app.state.lightbox, null);
    app.openLightbox({ src: "data:image/svg+xml;base64,PHN2Zz4=", alt: "svg", filename: "x.svg" });
    assert.equal(app.state.lightbox, null);
    app.openLightbox({
      src: "blob:https://campfire.example/1234-5678",
      alt: "safe\u202ebidi",
      filename: "pic\u0000\u202e\u2066.png",
    });
    assert.ok(app.state.lightbox);
    const lbDialog = collectNodes(app._shell.modalHost, (n) => n.className === "lightbox-dialog")[0];
    assert.equal(lbDialog.getAttribute("aria-label"), "pic.png");
    app.closeLightbox();

    // Direct state assignment with unsafe src also fails closed in _renderLightbox
    app.state.lightbox = { src: "javascript:alert(2)", alt: "x", filename: "x.png" };
    assert.equal(app._renderLightbox(), null);
    app.state.lightbox = null;

    // Composer textarea and Send button provide keyboard shortcut hint title
    assert.equal(
      app._shell.workspace.composerInput.getAttribute("title"),
      "Enter to send · Shift+Enter for new line",
    );
    assert.equal(
      app._shell.workspace.composerSendBtn.getAttribute("title"),
      "Enter to send · Shift+Enter for new line",
    );

    app.destroy();
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  }
});

test("pin mismatch clears verifiedPeerIds immediately and stays cleared on recovery", async () => {
  const dom = createFakeDom();
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  globalThis.document = dom.fakeDoc;
  globalThis.window = dom.fakeWindow;
  try {
    const root = dom.fakeDoc.createElement("div");
    const app = new CampfireApp(root);
    app.state.demoMode = true;
    app.state.view = "workspace";
    app.state.user = { id: "u-self", username: "alice" };
    app.state.dms = [
      {
        id: "dm-1",
        channelId: "ch-dm-1",
        is_group: false,
        peer: "bob",
        participants: [{ id: "u-bob", username: "bob" }],
      },
    ];
    app.state.friends = [
      { id: "u-bob", username: "bob", status: "accepted", presence: "online", isBot: false },
    ];
    app.state.activeChannelId = "ch-dm-1";
    app.render();

    const oldFp = "a".repeat(96);
    const newFp = "b".repeat(96);
    app._e2ee.tofuFingerprints.set("dev-bob-1", oldFp);
    app.togglePeerVerified("u-bob");
    assert.equal(app._isPeerVerified("u-bob"), true);
    assert.equal(
      collectNodes(app._shell.workspace.headerHost, (n) => String(n.className).includes("trust-verified")).length,
      1,
    );

    const entry = app._recordPinMismatch({
      pinKey: "dev-bob-1",
      kind: "peer",
      userId: "u-bob",
      label: "bob",
      oldFingerprint: oldFp,
      newFingerprint: newFp,
    });
    assert.equal(entry.userId, "u-bob");
    assert.equal(app._isPeerVerified("u-bob"), false);
    assert.equal(app.state.verifiedPeerIds.has("u-bob"), false);
    assert.equal(
      collectNodes(app._shell.workspace.headerHost, (n) => String(n.className).includes("trust-verified")).length,
      0,
    );
    assert.equal(
      collectNodes(app._shell.workspace.railListHost, (n) => String(n.className).includes("trust-verified")).length,
      0,
    );

    // Even if verified again before confirming recovery, confirmPinRecovery clears it
    app.state.verifiedPeerIds.add("u-bob");
    app.beginPinRecovery("dev-bob-1");
    const res = await app.confirmPinRecovery("dev-bob-1");
    assert.equal(res.ok, true);
    assert.equal(app._e2ee.tofuFingerprints.get("dev-bob-1"), newFp);
    assert.equal(app._isPeerVerified("u-bob"), false);
    assert.equal(app.state.verifiedPeerIds.has("u-bob"), false);

    app.destroy();
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  }
});

test("preview negative cache prevents retry storm and uses consistent fallback cache key", async () => {
  const dom = createFakeDom();
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  globalThis.document = dom.fakeDoc;
  globalThis.window = dom.fakeWindow;
  try {
    const root = dom.fakeDoc.createElement("div");
    const app = new CampfireApp(root);
    app.state.demoMode = true;
    app.state.view = "workspace";
    app.state.user = { id: "u-self", username: "alice" };
    let fetchCalls = 0;
    app.api = {
      downloadAttachmentPreview: async () => {
        fetchCalls += 1;
        throw new Error("404 not found");
      },
    };

    const ch = { id: "ch-1", name: "general", kind: "text", is_archived: false, active_bridges: [] };
    const msg = {
      id: "m-prev",
      author: "bob",
      time: "12:00",
      text: "",
      verified: true,
      ok: true,
      attachments: [
        {
          // Intentionally omit attachment_id to exercise preview_attachment_id fallback key
          preview_attachment_id: "prev-404",
          file_key_b64: Buffer.alloc(32, 7).toString("base64"),
          preview_nonce_b64: Buffer.alloc(12, 9).toString("base64"),
          filename: "broken.png",
        },
      ],
    };

    // First render triggers exactly one fetch
    app._buildMessageRow(msg, ch);
    await Promise.resolve();
    await Promise.resolve();
    assert.equal(fetchCalls, 1);
    assert.equal(app._previewFailedIds.has("prev-404"), true);

    // Subsequent renders must NOT retry the failed preview
    app._buildMessageRow(msg, ch);
    app._buildMessageRow(msg, ch);
    await app.loadAttachmentPreview("ch-1", msg.attachments[0]);
    assert.equal(fetchCalls, 1);

    // Cached URL under fallback preview_attachment_id is read back consistently
    app._previewFailedIds.delete("prev-404");
    app._previewUrlCache.set("prev-404", "data:image/png;base64,AAAA");
    const rowWithCached = app._buildMessageRow(msg, ch);
    const imgs = collectNodes(rowWithCached, (n) => n.className === "attachment-preview-img");
    assert.equal(imgs.length, 1);
    assert.equal(imgs[0].getAttribute("src"), "data:image/png;base64,AAAA");

    // Negative cache is bounded (evicts oldest beyond 256)
    for (let i = 0; i < 300; i += 1) {
      app._markPreviewFailed(`fail-${i}`);
    }
    assert.equal(app._previewFailedIds.size, 256);
    assert.equal(app._previewFailedIds.has("fail-0"), false);
    assert.equal(app._previewFailedIds.has("fail-299"), true);

    app.destroy();
    assert.equal(app._previewFailedIds.size, 0);
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  }
});
