import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  CampfireApp,
  formatBridgeBoundaryBannerText,
  formatBridgeHeaderBadgeText,
  formatBridgeNetworkLabels,
  normalizeChannelBridges,
} from "../src/app.js";
import {
  generateAesKeyBytes,
  hmacSha384,
  PQC_SUITE_VERSION,
  registerPqProvider,
  verifyHmacSha384,
} from "../src/crypto.js";
import {
  BRIDGED_AUTHOR_MAX_DISPLAY_NAME_LEN,
  BRIDGED_AUTHOR_MAX_HANDLE_LEN,
  BRIDGED_AUTHOR_MAX_MESSAGE_ID_LEN,
  decryptAndVerifyMessage,
  encryptChannelMessage,
  normalizeBridgeBadge,
  parseBridgedAuthor,
  resolveDisplayedBridgedAuthor,
  VALID_BRIDGE_NETWORKS,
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

test("VALID_BRIDGE_NETWORKS, normalizeBridgeBadge, and parseBridgedAuthor enforce strict schema", () => {
  assert.deepEqual([...VALID_BRIDGE_NETWORKS].sort(), ["discord", "irc", "matrix", "xmpp"]);

  const badge = normalizeBridgeBadge({
    bot_user_id: "  bot-matrix-1\u0000 ",
    username: "matrix_bot",
    display_name: "Matrix Bridge Bot",
    network: " MATRIX ",
    network_label: "Matrix",
  });
  assert.deepEqual(badge, {
    bot_user_id: "bot-matrix-1",
    username: "matrix_bot",
    display_name: "Matrix Bridge Bot",
    network: "matrix",
    network_label: "Matrix",
  });

  const defaulted = normalizeBridgeBadge({ bot_user_id: "bot-x", network: "xmpp" });
  assert.equal(defaulted.network_label, "XMPP");
  assert.equal(defaulted.username, "xmpp-bridge");
  assert.equal(defaulted.display_name, "XMPP Bridge");

  assert.equal(normalizeBridgeBadge(null), null);
  assert.equal(normalizeBridgeBadge({ network: "matrix" }), null);
  assert.equal(normalizeBridgeBadge({ bot_user_id: "b1", network: "slack" }), null);
  assert.equal(normalizeBridgeBadge({ bot_user_id: "   ", network: "irc" }), null);

  const parsed = parseBridgedAuthor({
    external_network: "  Matrix ",
    external_handle: "  @alice:matrix.org\u0000\n ",
    display_name: "  Alice (Matrix)\t ",
    external_message_id: "  $event123\u0007 ",
    extra: "ignored",
  });
  assert.deepEqual(parsed, {
    external_network: "matrix",
    external_handle: "@alice:matrix.org",
    display_name: "Alice (Matrix)",
    external_message_id: "$event123",
  });
  assert.equal("extra" in parsed, false);

  const noMsgId = parseBridgedAuthor({
    external_network: "irc",
    external_handle: "alice!~a@irc.libera.chat",
    display_name: "alice",
  });
  assert.equal(noMsgId.external_message_id, "");

  // Boundary lengths accepted
  assert.ok(
    parseBridgedAuthor({
      external_network: "discord",
      external_handle: "h".repeat(BRIDGED_AUTHOR_MAX_HANDLE_LEN),
      display_name: "n".repeat(BRIDGED_AUTHOR_MAX_DISPLAY_NAME_LEN),
      external_message_id: "m".repeat(BRIDGED_AUTHOR_MAX_MESSAGE_ID_LEN),
    }),
  );

  // Boundary lengths & invalid values rejected
  assert.equal(parseBridgedAuthor(null), null);
  assert.equal(parseBridgedAuthor([]), null);
  assert.equal(parseBridgedAuthor({ external_network: "telegram", external_handle: "a", display_name: "A" }), null);
  assert.equal(parseBridgedAuthor({ external_network: "irc", external_handle: "\u0000  ", display_name: "A" }), null);
  assert.equal(
    parseBridgedAuthor({
      external_network: "discord",
      external_handle: "h".repeat(BRIDGED_AUTHOR_MAX_HANDLE_LEN + 1),
      display_name: "A",
    }),
    null,
  );
  assert.equal(
    parseBridgedAuthor({
      external_network: "discord",
      external_handle: "alice",
      display_name: "n".repeat(BRIDGED_AUTHOR_MAX_DISPLAY_NAME_LEN + 1),
    }),
    null,
  );
  assert.equal(
    parseBridgedAuthor({
      external_network: "discord",
      external_handle: "alice",
      display_name: "   \n\t ",
    }),
    null,
  );
  assert.equal(
    parseBridgedAuthor({
      external_network: "discord",
      external_handle: "alice",
      display_name: "Alice",
      external_message_id: "m".repeat(BRIDGED_AUTHOR_MAX_MESSAGE_ID_LEN + 1),
    }),
    null,
  );
  assert.equal(
    parseBridgedAuthor({
      external_network: "discord",
      external_handle: "alice",
      display_name: "Alice",
      external_message_id: 12345,
    }),
    null,
  );
});

test("resolveDisplayedBridgedAuthor enforces full anti-spoofing matrix", () => {
  const activeBridges = [
    {
      bot_user_id: "bot-matrix",
      username: "matrix_bridge",
      display_name: "Matrix Bridge",
      network: "matrix",
      network_label: "Matrix",
    },
    {
      bot_user_id: "bot-xmpp",
      username: "xmpp_bridge",
      display_name: "XMPP Bridge",
      network: "xmpp",
      network_label: "XMPP",
    },
    {
      bot_user_id: "bot-discord",
      username: "discord_bridge",
      display_name: "Discord Bridge",
      network: "discord",
      network_label: "Discord",
    },
    {
      bot_user_id: "bot-irc",
      username: "irc_bridge",
      display_name: "IRC Bridge",
      network: "irc",
      network_label: "IRC",
    },
  ];
  const opts = {
    knownCampfireHandles: new Set([
      "carol@peer.example",
      "dave@matrix.org:8448",
      "eve@xmpp.example",
      "frank@campfire.org",
    ]),
    localHomeDomain: "campfire.local",
  };

  // Valid for all 4 networks (including case-insensitive bot_user_id and nested payload)
  const validMatrix = resolveDisplayedBridgedAuthor(
    {
      author_id: "BOT-MATRIX",
      bridged_author: {
        external_network: "matrix",
        external_handle: "@alice:matrix.org",
        display_name: "Alice (Matrix)",
        external_message_id: "$ev1",
      },
    },
    activeBridges,
    opts,
  );
  assert.equal(validMatrix.external_network, "matrix");
  assert.equal(validMatrix.external_handle, "@alice:matrix.org");

  const validXmpp = resolveDisplayedBridgedAuthor(
    {
      author_id: "bot-xmpp",
      payload: {
        bridged_author: {
          external_network: "xmpp",
          external_handle: "bob@jabber.org/phone",
          display_name: "Bob",
          external_message_id: "stanza-1",
        },
      },
    },
    activeBridges,
    opts,
  );
  assert.equal(validXmpp.external_network, "xmpp");
  assert.equal(validXmpp.external_handle, "bob@jabber.org/phone");

  assert.ok(
    resolveDisplayedBridgedAuthor(
      {
        author_id: "bot-discord",
        bridged_author: {
          external_network: "discord",
          external_handle: "zoe#0042",
          display_name: "Zoe",
        },
      },
      activeBridges,
      opts,
    ),
  );
  assert.ok(
    resolveDisplayedBridgedAuthor(
      {
        author_id: "bot-irc",
        bridged_author: {
          external_network: "irc",
          external_handle: "nick!user@irc.libera.chat",
          display_name: "nick",
        },
      },
      activeBridges,
      opts,
    ),
  );

  // Rule 1: Human rejected, non-bridge bot rejected, empty bridges rejected
  const matrixAuthor = {
    external_network: "matrix",
    external_handle: "@alice:matrix.org",
    display_name: "Alice",
  };
  assert.equal(resolveDisplayedBridgedAuthor({ author_id: "human-1", bridged_author: matrixAuthor }, activeBridges, opts), null);
  assert.equal(resolveDisplayedBridgedAuthor({ author_id: "other-bot", bridged_author: matrixAuthor }, activeBridges, opts), null);
  assert.equal(resolveDisplayedBridgedAuthor({ author_id: "", bridged_author: matrixAuthor }, activeBridges, opts), null);
  assert.equal(resolveDisplayedBridgedAuthor({ author_id: "bot-matrix", bridged_author: matrixAuthor }, [], opts), null);

  // Rule 2: Mismatched network rejected
  assert.equal(
    resolveDisplayedBridgedAuthor(
      {
        author_id: "bot-matrix",
        bridged_author: {
          external_network: "xmpp",
          external_handle: "alice@jabber.org",
          display_name: "Alice",
        },
      },
      activeBridges,
      opts,
    ),
    null,
  );

  // Rule 3: Malformed Matrix and XMPP handles rejected
  for (const badMatrix of ["alice:matrix.org", "@alice", "@:matrix.org", "@alice:", "@a b:matrix.org"]) {
    assert.equal(
      resolveDisplayedBridgedAuthor(
        {
          author_id: "bot-matrix",
          bridged_author: { external_network: "matrix", external_handle: badMatrix, display_name: "Alice" },
        },
        activeBridges,
        opts,
      ),
      null,
      `expected bad matrix handle rejected: ${badMatrix}`,
    );
  }
  for (const badXmpp of ["alice", "@example.org", "alice@", "alice@example.org/", "a b@example.org", "a@b@c"]) {
    assert.equal(
      resolveDisplayedBridgedAuthor(
        {
          author_id: "bot-xmpp",
          bridged_author: { external_network: "xmpp", external_handle: badXmpp, display_name: "Alice" },
        },
        activeBridges,
        opts,
      ),
      null,
      `expected bad xmpp handle rejected: ${badXmpp}`,
    );
  }

  // Rule 4a: Spoofed local @domain / :domain rejected (handle, bareJid, equivHandle, display_name)
  assert.equal(
    resolveDisplayedBridgedAuthor(
      {
        author_id: "bot-matrix",
        bridged_author: { external_network: "matrix", external_handle: "@admin:CAMPFIRE.LOCAL", display_name: "Admin" },
      },
      activeBridges,
      opts,
    ),
    null,
  );
  assert.equal(
    resolveDisplayedBridgedAuthor(
      {
        author_id: "bot-xmpp",
        bridged_author: { external_network: "xmpp", external_handle: "admin@campfire.local/laptop", display_name: "Admin" },
      },
      activeBridges,
      opts,
    ),
    null,
  );
  assert.equal(
    resolveDisplayedBridgedAuthor(
      {
        author_id: "bot-discord",
        bridged_author: { external_network: "discord", external_handle: "not_local", display_name: "@alice@campfire.local" },
      },
      activeBridges,
      opts,
    ),
    null,
  );
  assert.equal(
    resolveDisplayedBridgedAuthor(
      {
        author_id: "bot-irc",
        bridged_author: { external_network: "irc", external_handle: "not_local", display_name: "alice:campfire.local" },
      },
      activeBridges,
      opts,
    ),
    null,
  );

  // Rule 4b: Spoofed known federated handle rejected (Set and Array)
  assert.equal(
    resolveDisplayedBridgedAuthor(
      {
        author_id: "bot-matrix",
        bridged_author: { external_network: "matrix", external_handle: "@carol:peer.example", display_name: "Carol" },
      },
      activeBridges,
      opts,
    ),
    null,
  );
  // First ":" only replaced for Matrix handles with port
  assert.equal(
    resolveDisplayedBridgedAuthor(
      {
        author_id: "bot-matrix",
        bridged_author: { external_network: "matrix", external_handle: "@dave:matrix.org:8448", display_name: "Dave" },
      },
      activeBridges,
      opts,
    ),
    null,
  );
  // XMPP bareJid matched against known federated handle
  assert.equal(
    resolveDisplayedBridgedAuthor(
      {
        author_id: "bot-xmpp",
        bridged_author: { external_network: "xmpp", external_handle: "EVE@xmpp.example/desk", display_name: "Eve" },
      },
      activeBridges,
      { knownCampfireHandles: ["eve@xmpp.example"], localHomeDomain: "" },
    ),
    null,
  );
  // display_name spoofing a known federated handle
  assert.equal(
    resolveDisplayedBridgedAuthor(
      {
        author_id: "bot-discord",
        bridged_author: { external_network: "discord", external_handle: "real_disc", display_name: "@frank@campfire.org" },
      },
      activeBridges,
      opts,
    ),
    null,
  );
});

test("decryptAndVerifyMessage preserves valid bridged_author and strips invalid bridged_author", async () => {
  const provider = makeTestPqProvider();
  registerPqProvider(provider);
  try {
    const cek = await generateAesKeyBytes();
    const sigKp = await provider.sigKeypair();

    const envValid = await encryptChannelMessage({
      channelId: "ch-bridge-1",
      messageId: "msg-br-1",
      authorId: "bot-matrix",
      senderDeviceId: "dev-b1",
      epoch: 1,
      payloadObj: {
        v: 1,
        kind: "text",
        body: "Hello from Matrix!",
        bridged_author: {
          external_network: "matrix",
          external_handle: "  @alice:matrix.org\u0000 ",
          display_name: " Alice (Matrix)\n ",
          external_message_id: "$event123",
        },
        attachments: [],
      },
      cek,
      ikSigPriv: sigKp.secretKey,
    });
    const decValid = await decryptAndVerifyMessage({
      rawMessage: { ...envValid, channel_id: "ch-bridge-1", author_id: "bot-matrix" },
      channelId: "ch-bridge-1",
      cek,
      senderIkSigPub: sigKp.publicKey,
    });
    assert.equal(decValid.ok, true);
    assert.equal(decValid.verified, true);
    assert.equal(decValid.text, "Hello from Matrix!");
    assert.deepEqual(decValid.bridged_author, {
      external_network: "matrix",
      external_handle: "@alice:matrix.org",
      display_name: "Alice (Matrix)",
      external_message_id: "$event123",
    });
    assert.deepEqual(decValid.payload.bridged_author, decValid.bridged_author);

    const envInvalid = await encryptChannelMessage({
      channelId: "ch-bridge-1",
      messageId: "msg-br-2",
      authorId: "bot-matrix",
      senderDeviceId: "dev-b1",
      epoch: 1,
      payloadObj: {
        v: 1,
        kind: "text",
        body: "Bad bridge metadata",
        bridged_author: {
          external_network: "slack",
          external_handle: "@mallory",
          display_name: "Mallory",
        },
      },
      cek,
      ikSigPriv: sigKp.secretKey,
    });
    const decInvalid = await decryptAndVerifyMessage({
      rawMessage: { ...envInvalid, channel_id: "ch-bridge-1", author_id: "bot-matrix" },
      channelId: "ch-bridge-1",
      cek,
      senderIkSigPub: sigKp.publicKey,
    });
    assert.equal(decInvalid.ok, true);
    assert.equal(decInvalid.bridged_author, undefined);
    assert.equal("bridged_author" in decInvalid.payload, false);
  } finally {
    registerPqProvider(null);
  }
});

test("bridge UI renders boundary banner, header badge, [Bridged · Matrix] rows, anti-spoofing, and live channel_updated", () => {
  const { fakeDoc } = createMinimalDomEnv();
  const prevDoc = globalThis.document;
  globalThis.document = fakeDoc;
  try {
    const matrixBridge = {
      bot_user_id: "bot-matrix",
      username: "matrix_bridge",
      display_name: "Matrix Bridge Bot",
      network: "matrix",
      network_label: "Matrix",
    };
    const matrixBridgeDup = {
      bot_user_id: "bot-matrix-2",
      username: "matrix_bridge_2",
      display_name: "Matrix Bridge 2",
      network: "matrix",
      network_label: "Matrix",
    };
    const xmppBridge = {
      bot_user_id: "bot-xmpp",
      username: "xmpp_bridge",
      display_name: "XMPP Bridge Bot",
      network: "xmpp",
      network_label: "XMPP",
    };

    assert.equal(formatBridgeNetworkLabels([matrixBridge, matrixBridgeDup, xmppBridge]), "Matrix/XMPP");
    assert.equal(
      formatBridgeBoundaryBannerText([matrixBridge, matrixBridgeDup, xmppBridge]),
      "[Bridge Active · Matrix/XMPP — leaves PQ E2EE boundary]",
    );
    assert.equal(
      formatBridgeHeaderBadgeText([matrixBridge, matrixBridgeDup, xmppBridge]),
      "[Bridge · Matrix/XMPP]",
    );
    assert.equal(normalizeChannelBridges([{ bot_user_id: "bad", network: "slack" }]).length, 0);

    const root = fakeDoc.createElement("div");
    const app = new CampfireApp(root);
    app.state.view = "workspace";
    app.state.demoMode = true;
    app.state.homeDomain = "campfire.local";
    app.state.user = { id: "u1", username: "tester", handle: "tester@campfire.local" };
    app.state.friends = [
      { id: "u-fed", username: "carol", home_domain: "peer.example", handle: "carol@peer.example" },
    ];
    app.state.channels = [
      {
        id: "ch-main",
        name: "general",
        kind: "text",
        hasBots: false,
        botCount: 0,
        botNames: [],
        aiAgents: [],
        active_bridges: [],
        is_archived: false,
        unread: 0,
        epoch: 1,
      },
    ];
    app.state.activeChannelId = "ch-main";

    const validMsg = {
      id: "m-valid",
      author_id: "bot-matrix",
      author: "matrix_bridge",
      text: "Hello from Matrix!",
      time: "12:00",
      isBot: true,
      verified: true,
      bridged_author: {
        external_network: "matrix",
        external_handle: "@alice:matrix.org",
        display_name: "Alice (Matrix)",
        external_message_id: "$event123",
      },
    };
    const humanMsg = { ...validMsg, id: "m-human", author_id: "u1", author: "tester", isBot: false };
    const otherBotMsg = { ...validMsg, id: "m-bot2", author_id: "bot-other", author: "other_bot" };
    const mismatchMsg = {
      ...validMsg,
      id: "m-mismatch",
      author_id: "bot-xmpp",
      author: "xmpp_bridge",
    };
    const spoofLocalMsg = {
      ...validMsg,
      id: "m-local",
      bridged_author: {
        external_network: "matrix",
        external_handle: "@tester:campfire.local",
        display_name: "Tester",
      },
    };
    const spoofFedMsg = {
      ...validMsg,
      id: "m-fed",
      bridged_author: {
        external_network: "matrix",
        external_handle: "@carol:peer.example",
        display_name: "Carol",
      },
    };

    app.state.messagesByChannel = { "ch-main": [validMsg, humanMsg, otherBotMsg, mismatchMsg, spoofLocalMsg, spoofFedMsg] };
    app.render();

    // Initially no bridges -> no banner, no header badge
    assert.equal(
      collectNodes(app._shell.workspace.bridgeBannerHost, (n) => n.className === "bridge-boundary-banner").length,
      0,
    );
    assert.equal(
      collectNodes(app._shell.workspace.headerHost, (n) => n.className === "badge bridge").length,
      0,
    );
    const sigNoBridge = app._messageRowSig(validMsg, app.state.channels[0]);

    // Live channel_updated adds Matrix + duplicate Matrix + XMPP bridges
    app.handleWsEvent({
      type: "channel_updated",
      payload: {
        id: "ch-main",
        active_bridges: [matrixBridge, matrixBridgeDup, xmppBridge],
      },
    });

    const banners = collectNodes(
      app._shell.workspace.bridgeBannerHost,
      (n) => n.className === "bridge-boundary-banner",
    );
    assert.equal(banners.length, 1);
    assert.equal(nodeText(banners[0]), "[Bridge Active · Matrix/XMPP — leaves PQ E2EE boundary]");

    const headerBadges = collectNodes(
      app._shell.workspace.headerHost,
      (n) => n.className === "badge bridge",
    );
    assert.equal(headerBadges.length, 1);
    assert.equal(nodeText(headerBadges[0]), "[Bridge · Matrix/XMPP]");

    const ch = app.state.channels[0];
    const sigWithBridge = app._messageRowSig(validMsg, ch);
    assert.notEqual(sigNoBridge, sigWithBridge);

    // Valid bridged row renders [Bridged · Matrix], sanitized name/handle, and bot tooltip
    const validRow = app._buildMessageRow(validMsg, ch);
    const bridgedPills = collectNodes(validRow, (n) => String(n.className).includes("badge bridged-author"));
    assert.equal(bridgedPills.length, 1);
    assert.equal(nodeText(bridgedPills[0]), "[Bridged · Matrix]");
    assert.match(bridgedPills[0].getAttribute("title"), /Matrix Bridge Bot/);
    assert.match(nodeText(validRow), /Alice \(Matrix\)/);
    assert.match(nodeText(validRow), /@alice:matrix\.org/);

    // Invalid / spoofed rows render NO bridged pill
    for (const bad of [humanMsg, otherBotMsg, mismatchMsg, spoofLocalMsg, spoofFedMsg]) {
      const row = app._buildMessageRow(bad, ch);
      assert.equal(
        collectNodes(row, (n) => String(n.className).includes("bridged-author")).length,
        0,
        `expected no bridged pill for ${bad.id}`,
      );
    }

    // Live channel_updated clearing active_bridges hides banner and header badge
    app.handleWsEvent({
      type: "channel_updated",
      payload: { id: "ch-main", active_bridges: [] },
    });
    assert.equal(
      collectNodes(app._shell.workspace.bridgeBannerHost, (n) => n.className === "bridge-boundary-banner").length,
      0,
    );
    assert.equal(
      collectNodes(app._shell.workspace.headerHost, (n) => n.className === "badge bridge").length,
      0,
    );

    // channel_updated omitting active_bridges preserves existing list
    app.handleWsEvent({
      type: "channel_updated",
      payload: { id: "ch-main", active_bridges: [matrixBridge] },
    });
    app.handleWsEvent({
      type: "channel_updated",
      payload: { id: "ch-main", is_archived: true },
    });
    assert.equal(app.state.channels[0].active_bridges.length, 1);
    assert.equal(
      collectNodes(app._shell.workspace.bridgeBannerHost, (n) => n.className === "bridge-boundary-banner").length,
      1,
    );

    // Guest mode also sees the PQ E2EE boundary banner and header badge
    app.state.guestMode = true;
    app.render();
    assert.equal(
      collectNodes(app._shell.workspace.bridgeBannerHost, (n) => n.className === "bridge-boundary-banner").length,
      1,
    );
    assert.equal(
      collectNodes(app._shell.workspace.headerHost, (n) => n.className === "badge bridge").length,
      1,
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
