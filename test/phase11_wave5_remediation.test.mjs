import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  CampfireApp,
  WEB_BOOTH_LIMITATION_NOTE,
} from "../src/app.js";
import {
  KNOWN_WS_EVENTS,
  PHASE11_WAVE2_WS_EVENTS,
} from "../src/ws.js";
import {
  PQC_SUITE_VERSION,
  registerPqProvider,
} from "../src/crypto.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");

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
    activeElement: null,
    documentElement: new FakeNode("html"),
    body: new FakeNode("body"),
  };
  return { FakeNode, fakeDoc };
}

function collectNodes(root, predicate, out = []) {
  if (!root) return out;
  if (predicate(root)) out.push(root);
  for (const child of root.childNodes || []) {
    collectNodes(child, predicate, out);
  }
  return out;
}

function hasClass(node, cls) {
  return String(node?.className || "")
    .split(/\s+/)
    .includes(cls);
}

function getAllText(node) {
  if (!node) return "";
  if (node.nodeType === 3) return String(node.textContent || "");
  return (node.childNodes || []).map(getAllText).join("");
}

function withFakeDom(fn) {
  const prevDocument = globalThis.document;
  const prevWindow = globalThis.window;
  const { fakeDoc } = createMinimalDomEnv();
  globalThis.document = fakeDoc;
  globalThis.window = {
    addEventListener() {},
    removeEventListener() {},
    location: { protocol: "https:", host: "campfire.example" },
  };
  return (async () => {
    try {
      return await fn(fakeDoc);
    } finally {
      globalThis.document = prevDocument;
      globalThis.window = prevWindow;
    }
  })();
}

function makeStubPqProvider() {
  return {
    suite: PQC_SUITE_VERSION,
    mlKem: "ML-KEM-768",
    mlDsa: "ML-DSA-65",
    kemKeypair: async () => ({ publicKey: new Uint8Array(1184), secretKey: new Uint8Array(2400) }),
    kemEncapsulate: async () => ({ ciphertext: new Uint8Array(1088), sharedSecret: new Uint8Array(32) }),
    kemDecapsulate: async () => new Uint8Array(32),
    sigKeypair: async () => ({ publicKey: new Uint8Array(1952), secretKey: new Uint8Array(4032) }),
    sigSign: async () => new Uint8Array(3309),
    sigVerify: async () => true,
  };
}

test("QA #2: KNOWN_WS_EVENTS includes room_snapshot while keeping PHASE11_WAVE2_WS_EVENTS intact", () => {
  assert.equal(KNOWN_WS_EVENTS.has("room_snapshot"), true);
  assert.deepEqual(PHASE11_WAVE2_WS_EVENTS, ["booth_state_changed", "posture_updated"]);
  assert.equal(KNOWN_WS_EVENTS.has("booth_state_changed"), true);
  assert.equal(KNOWN_WS_EVENTS.has("posture_updated"), true);
});

test("QA #2: joinActiveCall hydrates room_snapshot from api.joinRoom on campfire joins", async () => {
  await withFakeDom(async (fakeDoc) => {
    registerPqProvider(makeStubPqProvider());
    try {
      const root = fakeDoc.createElement("div");
      const app = new CampfireApp(root);
      app.state.view = "workspace";
      app.state.demoMode = false;
      app.state.user = { id: "user-me", username: "me" };
      app.state.channels = [
        { id: "ch-fire", name: "hearth", kind: "campfire", epoch: 2, unread: 0 },
      ];
      app.state.activeChannelId = "ch-fire";

      const joinRoomCalls = [];
      const lkCalls = [];
      app.api = {
        getAccessToken: () => "jwt-token",
        joinRoom: async (channelId) => {
          joinRoomCalls.push(channelId);
          return {
            livekit_url: "wss://lk.campfire.example",
            token: "lk-jwt",
            room_name: "room-ch-fire",
            room_snapshot: {
              channel_id: "ch-fire",
              booths: [
                {
                  booth_id: "cedar_booth",
                  epoch: 4,
                  occupant_ids: ["user-alice"],
                  key_leader_user_id: "user-alice",
                },
              ],
              occupants: [
                { user_id: "user-alice", posture: "heads_down", booth_id: "cedar_booth" },
                { user_id: "user-me", posture: "listening", booth_id: "" },
              ],
            },
          };
        },
      };
      app.livekit = {
        join: async (opts) => {
          lkCalls.push(opts);
          return { ok: true };
        },
        leave: async () => {},
      };

      await app.joinActiveCall("audio");
      assert.deepEqual(joinRoomCalls, ["ch-fire"]);
      assert.equal(lkCalls.length, 1);
      assert.equal(lkCalls[0].livekitUrl, "wss://lk.campfire.example");
      assert.equal(lkCalls[0].token, "lk-jwt");
      assert.equal(lkCalls[0].roomName, "room-ch-fire");
      assert.equal(app.state.occupantPosturesByChannel["ch-fire"]["user-me"], "listening");
      assert.equal(app.state.occupantPosturesByChannel["ch-fire"]["user-alice"], "heads_down");
      assert.equal(Object.getPrototypeOf(app.state.boothsByChannel["ch-fire"]), null);
      assert.deepEqual(app.state.boothsByChannel["ch-fire"]["cedar_booth"].occupant_ids, [
        "user-alice",
      ]);
    } finally {
      registerPqProvider(null);
    }
  });
});

test("UX #1 & UX #12: booth badges carry honest Web limitation tooltip/aria-label and keyboard focusability", async () => {
  await withFakeDom(async (fakeDoc) => {
    const root = fakeDoc.createElement("div");
    const app = new CampfireApp(root);
    app.state.view = "workspace";
    app.state.demoMode = true;
    app.state.user = { id: "user-me", username: "me" };
    app.state.channels = [
      { id: "ch-fire", name: "hearth", kind: "campfire", epoch: 1, unread: 0 },
    ];
    app.state.activeChannelId = "ch-fire";
    app.state.friends = [
      { id: "user-alice", username: "alice", status: "accepted", presence: "online", isBot: false },
    ];

    // Single active booth
    app.applyRoomSnapshot("ch-fire", {
      channel_id: "ch-fire",
      booths: [
        { booth_id: "pine_booth", epoch: 2, occupant_ids: ["user-alice"] },
      ],
      occupants: [{ user_id: "user-alice", posture: "open", booth_id: "pine_booth" }],
    });

    const headerSingle = app._buildHeaderContent();
    const headerBadgesSingle = collectNodes(
      headerSingle,
      (n) => hasClass(n, "badge") && hasClass(n, "booth"),
    );
    assert.equal(headerBadgesSingle.length, 1);
    assert.equal(getAllText(headerBadgesSingle[0]), "[PQ E2EE Booth]");
    assert.equal(headerBadgesSingle[0].getAttribute("tabindex"), "0");
    assert.equal(headerBadgesSingle[0].getAttribute("role"), "note");
    const singleTitle = headerBadgesSingle[0].getAttribute("title") || "";
    const singleAria = headerBadgesSingle[0].getAttribute("aria-label") || "";
    assert.equal(singleTitle, singleAria);
    assert.ok(singleTitle.includes("MEK_booth"));
    assert.ok(singleTitle.includes("spatial audio"));
    assert.ok(singleTitle.includes(WEB_BOOTH_LIMITATION_NOTE));

    // Right rail badge
    const railItems = app._buildRightRailListItems().filter(Boolean);
    const railRoot = fakeDoc.createElement("div");
    for (const item of railItems) railRoot.appendChild(item);
    const railBadges = collectNodes(railRoot, (n) => hasClass(n, "badge") && hasClass(n, "booth"));
    assert.equal(railBadges.length, 1);
    assert.equal(railBadges[0].getAttribute("tabindex"), "0");
    assert.equal(railBadges[0].getAttribute("role"), "note");
    assert.ok((railBadges[0].getAttribute("title") || "").includes("MEK_booth"));
    assert.ok((railBadges[0].getAttribute("aria-label") || "").includes("spatial audio"));

    // Multiple active booths
    app.applyRoomSnapshot("ch-fire", {
      channel_id: "ch-fire",
      booths: [
        { booth_id: "pine_booth", epoch: 2, occupant_ids: ["user-alice"] },
        { booth_id: "oak_booth", epoch: 3, occupant_ids: ["user-bob"] },
      ],
      occupants: [],
    });
    const headerMulti = app._buildHeaderContent();
    const headerBadgesMulti = collectNodes(
      headerMulti,
      (n) => hasClass(n, "badge") && hasClass(n, "booth"),
    );
    assert.equal(headerBadgesMulti.length, 1);
    const multiTitle = headerBadgesMulti[0].getAttribute("title") || "";
    assert.ok(multiTitle.includes("2 active PQ E2EE booths"));
    assert.ok(multiTitle.includes("MEK_booth"));
    assert.equal(headerBadgesMulti[0].getAttribute("aria-label"), multiTitle);
  });
});

test("Security #11: booth and posture maps use null-prototype objects and ignore inherited keys", async () => {
  await withFakeDom(async (fakeDoc) => {
    const root = fakeDoc.createElement("div");
    const app = new CampfireApp(root);

    assert.equal(Object.getPrototypeOf(app.state.boothsByChannel), null);
    assert.equal(Object.getPrototypeOf(app.state.occupantPosturesByChannel), null);

    // Inherited property names must not be resolved as channels/users
    assert.equal(app._getOccupantPosture("toString", "valueOf"), "open");
    assert.deepEqual(app._getActiveBooths("constructor"), []);

    const beforePolluted = ({}).polluted;
    app.handleWsEvent({
      type: "booth_state_changed",
      payload: {
        channel_id: "__proto__",
        booth_id: "constructor",
        booth_epoch: 1,
        occupant_ids: ["user-a"],
      },
    });
    app.handleWsEvent({
      type: "posture_updated",
      payload: {
        channel_id: "ch-sec",
        user_id: "__proto__",
        posture: "heads_down",
      },
    });
    app.applyRoomSnapshot("ch-snap", {
      channel_id: "ch-snap",
      booths: [{ booth_id: "__proto__", epoch: 1, occupant_ids: ["u1"] }],
      occupants: [{ user_id: "constructor", posture: "listening", booth_id: "toString" }],
    });

    assert.equal(({}).polluted, beforePolluted);
    assert.equal(Object.getPrototypeOf(app.state.boothsByChannel), null);
    assert.equal(Object.getPrototypeOf(app.state.boothsByChannel["__proto__"]), null);
    assert.equal(Object.getPrototypeOf(app.state.occupantPosturesByChannel), null);
    assert.equal(Object.getPrototypeOf(app.state.occupantPosturesByChannel["ch-sec"]), null);
    assert.equal(Object.getPrototypeOf(app.state.boothsByChannel["ch-snap"]), null);
    assert.equal(Object.getPrototypeOf(app.state.occupantPosturesByChannel["ch-snap"]), null);
  });
});

test("QA #14: WS error frame for set_posture rolls back optimistic update and displays notice", async () => {
  await withFakeDom(async (fakeDoc) => {
    const root = fakeDoc.createElement("div");
    const app = new CampfireApp(root);
    app.state.user = { id: "user-me", username: "me" };
    app.state.demoMode = false;
    app.ws = { sendPosture: () => true, disconnect() {} };

    // 1. Roll back when previous posture was implicit default (undefined -> deleted -> "open")
    assert.equal(await app.setRoomPosture("ch-fire", "heads_down"), true);
    assert.equal(app.state.occupantPosturesByChannel["ch-fire"]["user-me"], "heads_down");

    // Unrelated subscribe_channel forbidden error MUST NOT roll back pending posture
    app.handleWsEvent({
      type: "error",
      code: "forbidden",
      detail: "Cannot subscribe to channel",
    });
    assert.equal(app.state.occupantPosturesByChannel["ch-fire"]["user-me"], "heads_down");

    // Server rejects set_posture with not_in_room -> rolls back cleanly + warning notice
    app.handleWsEvent({
      type: "error",
      code: "not_in_room",
      detail: "You must join this channel before setting posture",
    });
    assert.equal(Object.hasOwn(app.state.occupantPosturesByChannel["ch-fire"], "user-me"), false);
    assert.equal(app._getOccupantPosture("ch-fire", "user-me"), "open");
    assert.equal(app.state.notice?.kind, "warning");
    assert.ok(app.state.notice?.text.includes("join this channel"));

    // 2. Roll back to previous explicit posture ("listening") on bot forbidden error
    app.handleWsEvent({
      type: "posture_updated",
      payload: { channel_id: "ch-fire", user_id: "user-me", posture: "listening" },
    });
    app.state.notice = null;
    assert.equal(await app.setRoomPosture("ch-fire", "heads_down"), true);
    assert.equal(app.state.occupantPosturesByChannel["ch-fire"]["user-me"], "heads_down");

    app.handleWsEvent({
      type: "error",
      code: "forbidden",
      detail: "Bots cannot set room postures",
    });
    assert.equal(app.state.occupantPosturesByChannel["ch-fire"]["user-me"], "listening");
    assert.equal(app.state.notice?.kind, "warning");
    assert.ok(app.state.notice?.text.includes("Bots cannot set room postures"));

    // 3. Confirmed posture_updated clears pending rollback so later error does not revert it
    app.state.notice = null;
    assert.equal(await app.setRoomPosture("ch-fire", "open"), true);
    app.handleWsEvent({
      type: "posture_updated",
      payload: { channel_id: "ch-fire", user_id: "user-me", posture: "open" },
    });
    app.handleWsEvent({
      type: "error",
      code: "not_in_room",
      detail: "stale error",
    });
    assert.equal(app.state.occupantPosturesByChannel["ch-fire"]["user-me"], "open");
    assert.equal(app.state.notice, null);
  });
});

test("static hygiene: focus-visible CSS, posture-selector wrap, zero unsafe DOM sinks, zero hex colors", async () => {
  const unsafeRe = /\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/;
  for (const rel of ["src/app.js", "src/ws.js", "src/api.js"]) {
    const src = await readFile(path.join(WEB_ROOT, rel), "utf8");
    assert.equal(unsafeRe.test(src), false, `${rel} must not contain unsafe DOM sinks`);
  }

  const css = await readFile(path.join(WEB_ROOT, "src/styles.css"), "utf8");
  const hexColorRe = /#[0-9a-fA-F]{3,8}\b/;
  assert.equal(hexColorRe.test(css), false, "src/styles.css must contain ZERO hardcoded hex colors");

  assert.match(css, /\.posture-selector\s*\{[^}]*flex-wrap:\s*wrap;/s);
  assert.match(
    css,
    /\.posture-btn:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--cf-accent\);[^}]*outline-offset:\s*1px;/s,
  );
  assert.match(
    css,
    /\.badge\.booth:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--cf-accent\);[^}]*outline-offset:\s*1px;/s,
  );
});
