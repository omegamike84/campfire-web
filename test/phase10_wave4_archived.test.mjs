import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { CampfireApp } from "../src/app.js";
import {
  generateAesKeyBytes,
  hmacSha384,
  PQC_SUITE_VERSION,
  registerPqProvider,
  verifyHmacSha384,
} from "../src/crypto.js";
import {
  ARCHIVED_ORIGIN_MAX_AUTHOR_LEN,
  ARCHIVED_ORIGIN_MAX_ID_LEN,
  ARCHIVED_ORIGIN_MAX_NAME_LEN,
  ARCHIVED_ORIGIN_MAX_TIMESTAMP_LEN,
  decryptAndVerifyMessage,
  encryptChannelMessage,
  parseArchivedOrigin,
  resolveDisplayedArchivedOrigin,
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
    removeAttribute(k) {
      this.attrs.delete(k);
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    contains() {
      return false;
    }
    getBoundingClientRect() {
      return { top: 0, left: 0, width: 100, height: 100 };
    }
  }
  const fakeDoc = {
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => new FakeNode("#text", String(text)),
    createDocumentFragment: () => new FakeNode("#fragment"),
    getElementById: () => null,
    addEventListener() {},
  };
  return { FakeNode, fakeDoc };
}

function collectNodes(node, predicate, out = []) {
  if (!node) return out;
  if (predicate(node)) out.push(node);
  if (Array.isArray(node.childNodes)) {
    for (const c of node.childNodes) collectNodes(c, predicate, out);
  }
  return out;
}

function nodeText(node) {
  if (!node) return "";
  if (node.nodeType === 3) return node.textContent || "";
  return (node.childNodes || []).map(nodeText).join("");
}

test("parseArchivedOrigin validates discord and matrix origins and sanitizes fields", () => {
  const discord = parseArchivedOrigin({
    source: "  discord  ",
    original_author: "  alice#1234\u0000\n  ",
    original_author_name: "  Alice  ",
    original_timestamp: "  2024-06-15T18:42:10Z  ",
    original_message_id: "  1234567890123456789  ",
    extra_evil: "ignored",
  });
  assert.deepEqual(discord, {
    source: "discord",
    original_author: "alice#1234",
    original_author_name: "Alice",
    original_timestamp: "2024-06-15T18:42:10Z",
    original_message_id: "1234567890123456789",
  });
  assert.equal("extra_evil" in discord, false);

  const matrix = parseArchivedOrigin({
    source: "Matrix",
    original_author: "@bob:matrix.org",
    original_author_name: "Bob",
    original_timestamp: "2024-07-01T10:00:00Z",
    original_message_id: "$event123",
  });
  assert.equal(matrix.source, "matrix");
  assert.equal(matrix.original_author, "@bob:matrix.org");
  assert.equal(matrix.original_author_name, "Bob");
});

test("parseArchivedOrigin rejects unknown sources and non-objects and caps oversized fields", () => {
  assert.equal(parseArchivedOrigin(null), null);
  assert.equal(parseArchivedOrigin(undefined), null);
  assert.equal(parseArchivedOrigin("discord"), null);
  assert.equal(parseArchivedOrigin(42), null);
  assert.equal(parseArchivedOrigin([]), null);
  assert.equal(parseArchivedOrigin(true), null);
  assert.equal(parseArchivedOrigin({ source: "slack" }), null);
  assert.equal(parseArchivedOrigin({ source: "telegram" }), null);
  assert.equal(parseArchivedOrigin({ source: "" }), null);
  assert.equal(parseArchivedOrigin({ source: 123 }), null);
  assert.equal(parseArchivedOrigin({}), null);

  const oversized = parseArchivedOrigin({
    source: "discord",
    original_author: "a".repeat(500),
    original_author_name: "n".repeat(500),
    original_timestamp: "2".repeat(500),
    original_message_id: "9".repeat(500),
  });
  assert.equal(oversized.original_author.length, ARCHIVED_ORIGIN_MAX_AUTHOR_LEN);
  assert.equal(oversized.original_author_name.length, ARCHIVED_ORIGIN_MAX_NAME_LEN);
  assert.equal(oversized.original_timestamp.length, ARCHIVED_ORIGIN_MAX_TIMESTAMP_LEN);
  assert.equal(oversized.original_message_id.length, ARCHIVED_ORIGIN_MAX_ID_LEN);

  const nonStrings = parseArchivedOrigin({
    source: "matrix",
    original_author: 12345,
    original_author_name: { bad: true },
    original_timestamp: ["x"],
    original_message_id: null,
  });
  assert.deepEqual(nonStrings, {
    source: "matrix",
    original_author: "",
    original_author_name: "",
    original_timestamp: "",
    original_message_id: "",
  });
});

test("resolveDisplayedArchivedOrigin enforces anti-spoofing is_archived === true guard", () => {
  const origin = {
    source: "discord",
    original_author: "alice#1234",
    original_author_name: "Alice",
    original_timestamp: "2024-06-15T18:42:10Z",
    original_message_id: "1234567890123456789",
  };
  const msg = { id: "m1", text: "hi", archived_origin: origin };
  const nestedMsg = { id: "m2", text: "hi", payload: { v: 1, kind: "text", body: "hi", archived_origin: origin } };

  assert.deepEqual(resolveDisplayedArchivedOrigin(msg, { is_archived: true }), origin);
  assert.deepEqual(resolveDisplayedArchivedOrigin(nestedMsg, { is_archived: true }), origin);

  assert.equal(resolveDisplayedArchivedOrigin(msg, { is_archived: false }), null);
  assert.equal(resolveDisplayedArchivedOrigin(msg, {}), null);
  assert.equal(resolveDisplayedArchivedOrigin(msg, null), null);
  assert.equal(resolveDisplayedArchivedOrigin(msg, undefined), null);
  assert.equal(resolveDisplayedArchivedOrigin(msg, { is_archived: "true" }), null);
  assert.equal(resolveDisplayedArchivedOrigin(msg, { is_archived: 1 }), null);
  assert.equal(
    resolveDisplayedArchivedOrigin({ archived_origin: { source: "irc" } }, { is_archived: true }),
    null,
  );
  assert.equal(resolveDisplayedArchivedOrigin(null, { is_archived: true }), null);
});

test("decryptAndVerifyMessage preserves valid archived_origin and strips invalid origin", async () => {
  const provider = makeTestPqProvider();
  registerPqProvider(provider);
  try {
    const cek = await generateAesKeyBytes();
    const sigKp = await provider.sigKeypair();

    const validOrigin = {
      source: "discord",
      original_author: "alice#1234",
      original_author_name: "Alice",
      original_timestamp: "2024-06-15T18:42:10Z",
      original_message_id: "1234567890123456789",
    };
    const envValid = await encryptChannelMessage({
      channelId: "ch-arch-1",
      messageId: "msg-arch-1",
      authorId: "importer-1",
      senderDeviceId: "dev-1",
      epoch: 1,
      payloadObj: {
        v: 1,
        kind: "text",
        body: "Original message body...",
        archived_origin: validOrigin,
        attachments: [],
      },
      cek,
      ikSigPriv: sigKp.secretKey,
    });
    const decValid = await decryptAndVerifyMessage({
      rawMessage: { ...envValid, channel_id: "ch-arch-1", author_id: "importer-1" },
      channelId: "ch-arch-1",
      cek,
      senderIkSigPub: sigKp.publicKey,
    });
    assert.equal(decValid.ok, true);
    assert.equal(decValid.verified, true);
    assert.equal(decValid.text, "Original message body...");
    assert.deepEqual(decValid.archived_origin, validOrigin);
    assert.deepEqual(decValid.payload.archived_origin, validOrigin);

    const envInvalid = await encryptChannelMessage({
      channelId: "ch-arch-1",
      messageId: "msg-arch-2",
      authorId: "importer-1",
      senderDeviceId: "dev-1",
      epoch: 1,
      payloadObj: {
        v: 1,
        kind: "text",
        body: "Spoof attempt",
        archived_origin: { source: "evil_spoof", original_author: "admin" },
      },
      cek,
      ikSigPriv: sigKp.secretKey,
    });
    const decInvalid = await decryptAndVerifyMessage({
      rawMessage: { ...envInvalid, channel_id: "ch-arch-1", author_id: "importer-1" },
      channelId: "ch-arch-1",
      cek,
      senderIkSigPub: sigKp.publicKey,
    });
    assert.equal(decInvalid.ok, true);
    assert.equal(decInvalid.archived_origin, undefined);
    assert.equal("archived_origin" in decInvalid.payload, false);
  } finally {
    registerPqProvider(null);
  }
});

test("UI enforces archived badge, disabled composer, send guard, anti-spoofing attribution, and live channel_updated", async () => {
  const { fakeDoc } = createMinimalDomEnv();
  const prevDoc = globalThis.document;
  globalThis.document = fakeDoc;
  try {
    const root = fakeDoc.createElement("div");
    let sendCalled = 0;
    const fakeApi = {
      getAccessToken: () => "tok",
      sendMessage: async () => {
        sendCalled += 1;
        return { id: "sent-1" };
      },
    };
    const app = new CampfireApp(root);
    app.api = fakeApi;
    app.state.view = "workspace";
    app.state.demoMode = true;
    app.state.user = { id: "u1", username: "tester" };
    app.state.channels = [
      {
        id: "ch-live",
        name: "live-room",
        kind: "text",
        hasBots: false,
        botCount: 0,
        botNames: [],
        aiAgents: [],
        is_archived: false,
        unread: 0,
        epoch: 1,
      },
      {
        id: "ch-old",
        name: "old-discord",
        kind: "text",
        hasBots: false,
        botCount: 0,
        botNames: [],
        aiAgents: [],
        is_archived: true,
        unread: 0,
        epoch: 1,
      },
    ];
    app.state.activeChannelId = "ch-live";

    const spoofedMsg = {
      id: "m-spoof",
      author: "mallory",
      text: "fake import",
      time: "12:00",
      isBot: false,
      verified: true,
      archived_origin: {
        source: "discord",
        original_author: "alice#1234",
        original_author_name: "Alice",
        original_timestamp: "2024-06-15T18:42:10Z",
        original_message_id: "1234567890123456789",
      },
    };
    const matrixMsg = {
      id: "m-matrix",
      author: "importer",
      text: "from matrix",
      time: "12:05",
      isBot: false,
      verified: true,
      archived_origin: {
        source: "matrix",
        original_author: "@carol:matrix.org",
        original_author_name: "Carol",
        original_timestamp: "2024-07-02T09:10:00Z",
        original_message_id: "$ev99",
      },
    };
    app.state.messagesByChannel = {
      "ch-live": [spoofedMsg],
      "ch-old": [spoofedMsg, matrixMsg],
    };

    app.render();

    // Sidebar shows [Archived] only on ch-old
    const sidebarArchived = collectNodes(
      app._shell.workspace.sidebarScrollEl,
      (n) => n.className === "badge archived",
    );
    assert.equal(sidebarArchived.length, 1);
    assert.equal(nodeText(sidebarArchived[0]), "[Archived]");

    // Live channel header has NO [Archived] badge; composer enabled
    assert.equal(
      collectNodes(app._shell.workspace.headerHost, (n) => n.className === "badge archived").length,
      0,
    );
    assert.equal(app._shell.workspace.composerInput.disabled, false);
    assert.equal(app._shell.workspace.composerSendBtn.disabled, false);

    // Live channel message row IGNORES archived_origin completely
    const liveRow = app._buildMessageRow(spoofedMsg, app.state.channels[0]);
    assert.equal(
      collectNodes(liveRow, (n) => String(n.className).includes("archived-origin")).length,
      0,
    );

    // Archived channel message rows display Discord and Matrix pills with timestamp tooltip
    const archivedDiscordRow = app._buildMessageRow(spoofedMsg, app.state.channels[1]);
    const discordPills = collectNodes(
      archivedDiscordRow,
      (n) => String(n.className).includes("archived-origin-discord"),
    );
    assert.equal(discordPills.length, 1);
    assert.match(nodeText(discordPills[0]), /\[Archived · Discord\] Alice/);
    assert.match(discordPills[0].getAttribute("title"), /alice#1234/);
    assert.match(discordPills[0].getAttribute("title"), /2024-06-15T18:42:10Z/);

    const archivedMatrixRow = app._buildMessageRow(matrixMsg, app.state.channels[1]);
    const matrixPills = collectNodes(
      archivedMatrixRow,
      (n) => String(n.className).includes("archived-origin-matrix"),
    );
    assert.equal(matrixPills.length, 1);
    assert.match(nodeText(matrixPills[0]), /\[Archived · Matrix\] Carol/);
    assert.match(matrixPills[0].getAttribute("title"), /@carol:matrix\.org/);
    assert.match(matrixPills[0].getAttribute("title"), /2024-07-02T09:10:00Z/);

    // _messageRowSig changes when is_archived toggles
    const liveSig = app._messageRowSig(spoofedMsg, app.state.channels[0]);
    const archSig = app._messageRowSig(spoofedMsg, app.state.channels[1]);
    assert.notEqual(liveSig, archSig);

    // Switch to archived channel -> header badge + disabled composer + placeholder
    app.state.activeChannelId = "ch-old";
    app.render();
    const headerArchived = collectNodes(
      app._shell.workspace.headerHost,
      (n) => n.className === "badge archived",
    );
    assert.equal(headerArchived.length, 1);
    assert.equal(nodeText(headerArchived[0]), "[Archived]");
    assert.equal(app._shell.workspace.composerInput.disabled, true);
    assert.equal(app._shell.workspace.composerSendBtn.disabled, true);
    assert.equal(
      app._shell.workspace.composerInput.getAttribute("placeholder"),
      "Archived channel (read-only)",
    );

    // submitComposer guards and emits notice
    app.state.composerText = "should not send";
    await app.submitComposer();
    assert.equal(sendCalled, 0);
    assert.equal(app.state.messagesByChannel["ch-old"].length, 2);
    assert.equal(app.state.notice?.kind, "warning");
    assert.match(app.state.notice?.text || "", /archived/i);

    // Live channel_updated WS event flips ch-live to archived
    app.state.activeChannelId = "ch-live";
    app.render();
    assert.equal(app._shell.workspace.composerInput.disabled, false);
    app.handleWsEvent({
      type: "channel_updated",
      payload: { id: "ch-live", is_archived: true },
    });
    assert.equal(app.state.channels[0].is_archived, true);
    assert.equal(app._shell.workspace.composerInput.disabled, true);
    assert.equal(app._shell.workspace.composerSendBtn.disabled, true);
    assert.equal(
      collectNodes(app._shell.workspace.headerHost, (n) => n.className === "badge archived").length,
      1,
    );
    assert.equal(
      collectNodes(app._shell.workspace.sidebarScrollEl, (n) => n.className === "badge archived").length,
      2,
    );
  } finally {
    globalThis.document = prevDoc;
  }
});

test("source hygiene: zero raw HTML sinks in JS and zero hardcoded hex colors in CSS", async () => {
  const [e2eeSrc, appSrc, cssSrc] = await Promise.all([
    readFile(path.join(WEB_ROOT, "src/e2ee_protocol.js"), "utf8"),
    readFile(path.join(WEB_ROOT, "src/app.js"), "utf8"),
    readFile(path.join(WEB_ROOT, "src/styles.css"), "utf8"),
  ]);
  for (const [name, src] of [
    ["src/e2ee_protocol.js", e2eeSrc],
    ["src/app.js", appSrc],
  ]) {
    assert.equal(/\.innerHTML\s*=/.test(src), false, `${name} must not assign innerHTML`);
    assert.equal(/\.outerHTML\s*=/.test(src), false, `${name} must not assign outerHTML`);
    assert.equal(/document\.write\s*\(/.test(src), false, `${name} must not call document.write`);
  }
  assert.equal(/#[0-9a-fA-F]{3,8}\b/.test(cssSrc), false, "src/styles.css must contain zero hex colors");
});
