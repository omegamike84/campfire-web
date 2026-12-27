import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { CampfireApiClient, ApiError } from "../src/api.js";
import {
  CampfireApp,
  VALID_POSTURES,
  normalizePosture,
  formatPostureLabel,
  normalizeBoothSummary,
} from "../src/app.js";
import {
  CampfireWsClient,
  KNOWN_WS_EVENTS,
  PHASE11_WAVE2_WS_EVENTS,
} from "../src/ws.js";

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

function getAllText(node) {
  if (!node) return "";
  if (node.nodeType === 3) return String(node.textContent || "");
  return (node.childNodes || []).map(getAllText).join("");
}

function hasClass(node, cls) {
  return String(node?.className || "")
    .split(/\s+/)
    .includes(cls);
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
  const run = async () => {
    try {
      return await fn(fakeDoc);
    } finally {
      globalThis.document = prevDocument;
      globalThis.window = prevWindow;
    }
  };
  return run();
}

test("ws.js allowlists booth_state_changed and posture_updated and sends valid set_posture frames", () => {
  assert.deepEqual(PHASE11_WAVE2_WS_EVENTS, ["booth_state_changed", "posture_updated"]);
  assert.equal(KNOWN_WS_EVENTS.has("booth_state_changed"), true);
  assert.equal(KNOWN_WS_EVENTS.has("posture_updated"), true);

  const sent = [];
  const fakeSocket = {
    readyState: 1,
    send(raw) {
      sent.push(JSON.parse(raw));
    },
    close() {},
  };

  const client = new CampfireWsClient({ getToken: () => "tok" });
  // Not authenticated yet -> fails closed
  assert.equal(client.sendPosture("ch-1", "listening"), false);
  assert.equal(sent.length, 0);

  client._ws = fakeSocket;
  client._authenticated = true;

  assert.equal(client.sendPosture("", "listening"), false);
  assert.equal(client.sendPosture("ch-1", "invisible"), false);
  assert.equal(sent.length, 0);

  assert.equal(client.sendPosture("11111111-1111-4111-8111-111111111111", "  HEADS_DOWN "), true);
  assert.deepEqual(sent[0], {
    type: "set_posture",
    channel_id: "11111111-1111-4111-8111-111111111111",
    posture: "heads_down",
  });

  assert.equal(client.sendPosture("11111111-1111-4111-8111-111111111111", "open"), true);
  assert.deepEqual(sent[1], {
    type: "set_posture",
    channel_id: "11111111-1111-4111-8111-111111111111",
    posture: "open",
  });

  assert.equal(client.sendPosture("11111111-1111-4111-8111-111111111111", "listening"), true);
  assert.deepEqual(sent[2], {
    type: "set_posture",
    channel_id: "11111111-1111-4111-8111-111111111111",
    posture: "listening",
  });
});

test("api.js setRoomPosture sends PUT /api/v1/channels/{channelId}/posture and validates posture", async () => {
  const calls = [];
  const api = new CampfireApiClient({
    baseUrl: "https://campfire.example",
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return new Response(
        JSON.stringify({ channel_id: "ch/1", user_id: "u-1", posture: "listening" }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    },
  });
  api.setTokens({ accessToken: "jwt-123" });

  const res = await api.setRoomPosture("ch/1", "LISTENING");
  assert.equal(res.posture, "listening");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "https://campfire.example/api/v1/channels/ch%2F1/posture");
  assert.equal(calls[0].init.method, "PUT");
  assert.deepEqual(JSON.parse(calls[0].init.body), { posture: "listening" });
  assert.equal(calls[0].init.headers.Authorization, "Bearer jwt-123");

  assert.throws(
    () => api.setRoomPosture("ch-1", "away"),
    (err) => err instanceof ApiError && err.code === "invalid_posture",
  );
  assert.equal(calls.length, 1);
});

test("pure helpers VALID_POSTURES, normalizePosture, formatPostureLabel, normalizeBoothSummary", () => {
  assert.deepEqual(VALID_POSTURES, ["open", "listening", "heads_down"]);
  assert.equal(Object.isFrozen(VALID_POSTURES), true);

  assert.equal(normalizePosture("open"), "open");
  assert.equal(normalizePosture("  LISTENING "), "listening");
  assert.equal(normalizePosture("heads_down"), "heads_down");
  assert.equal(normalizePosture("bogus"), "open");
  assert.equal(normalizePosture(null), "open");
  assert.equal(normalizePosture(42), "open");

  assert.equal(formatPostureLabel("open"), "Open to Chat");
  assert.equal(formatPostureLabel("listening"), "Listening by the Fire");
  assert.equal(formatPostureLabel("heads_down"), "Heads-Down / Coding");
  assert.equal(formatPostureLabel("unknown"), "Open to Chat");

  assert.equal(normalizeBoothSummary(null), null);
  assert.equal(normalizeBoothSummary({}), null);
  assert.equal(normalizeBoothSummary({ booth_id: "   \u0000\n " }), null);

  const fromEvent = normalizeBoothSummary({
    booth_id: "booth_alpha\u0000",
    booth_epoch: 3,
    occupant_ids: ["USER-B", "user-a", "USER-B", ""],
    key_leader_user_id: "",
  });
  assert.deepEqual(fromEvent, {
    booth_id: "booth_alpha",
    epoch: 3,
    occupant_ids: ["user-a", "user-b"],
    key_leader_user_id: "user-a",
  });

  const fromSnapshot = normalizeBoothSummary({
    boothId: "booth_beta",
    epoch: 5,
    occupantIds: ["u2", "u1"],
    keyLeaderUserId: "U2",
  });
  assert.deepEqual(fromSnapshot, {
    booth_id: "booth_beta",
    epoch: 5,
    occupant_ids: ["u1", "u2"],
    key_leader_user_id: "u2",
  });

  const emptyBooth = normalizeBoothSummary({
    booth_id: "booth_empty",
    epoch: -2,
    occupant_ids: [],
  });
  assert.deepEqual(emptyBooth, {
    booth_id: "booth_empty",
    epoch: 0,
    occupant_ids: [],
    key_leader_user_id: null,
  });
});

test("CampfireApp handles room_snapshot, booth_state_changed, posture_updated and renders header/right-rail parity", async () => {
  await withFakeDom(async (fakeDoc) => {
    const root = fakeDoc.createElement("div");
    const app = new CampfireApp(root);
    app.state.view = "workspace";
    app.state.demoMode = true;
    app.state.user = { id: "user-me", username: "me" };
    app.state.channels = [
      { id: "ch-fire", name: "hearth", kind: "campfire", epoch: 2, unread: 0 },
      { id: "ch-text", name: "general", kind: "text", epoch: 1, unread: 0 },
    ];
    app.state.activeChannelId = "ch-fire";
    app.state.friends = [
      { id: "user-alice", username: "alice", status: "accepted", presence: "online", isBot: false },
      { id: "user-bob", username: "bob", status: "accepted", presence: "online", isBot: false },
    ];
    app.state.channelMembersByChannel = {
      "ch-fire": [
        { id: "user-guest", username: "vis", display_name: "vis", home_domain: "peer.example" },
      ],
    };

    // 1. Apply room_snapshot with one booth + occupant postures
    app.handleWsEvent({
      type: "room_snapshot",
      payload: {
        channel_id: "ch-fire",
        booths: [
          {
            booth_id: "pine_booth",
            epoch: 2,
            occupant_ids: ["USER-ALICE"],
            key_leader_user_id: "USER-ALICE",
          },
        ],
        occupants: [
          { user_id: "USER-ME", posture: "listening", booth_id: "" },
          { user_id: "USER-ALICE", posture: "heads_down", booth_id: "pine_booth" },
          { user_id: "USER-BOB", posture: "open", booth_id: "" },
          { user_id: "USER-GUEST", posture: "listening", booth_id: "oak_booth" },
        ],
      },
    });

    assert.equal(app.state.occupantPosturesByChannel["ch-fire"]["user-me"], "listening");
    assert.equal(app.state.occupantPosturesByChannel["ch-fire"]["user-alice"], "heads_down");
    assert.equal(app.state.occupantPosturesByChannel["ch-fire"]["user-bob"], "open");
    assert.deepEqual(app.state.boothsByChannel["ch-fire"]["pine_booth"].occupant_ids, [
      "user-alice",
    ]);
    assert.deepEqual(app.state.boothsByChannel["ch-fire"]["oak_booth"].occupant_ids, [
      "user-guest",
    ]);

    // Header rendering on campfire channel
    const header = app._buildHeaderContent();
    const headerBoothBadges = collectNodes(header, (n) => hasClass(n, "badge") && hasClass(n, "booth"));
    assert.equal(headerBoothBadges.length, 1);
    assert.equal(getAllText(headerBoothBadges[0]), "[PQ E2EE Booth]");

    const postureSelector = collectNodes(header, (n) => hasClass(n, "posture-selector"));
    assert.equal(postureSelector.length, 1);
    const postureBtns = collectNodes(postureSelector[0], (n) => hasClass(n, "posture-btn"));
    assert.equal(postureBtns.length, 3);
    assert.deepEqual(postureBtns.map(getAllText), ["Open to Chat", "Listening", "Heads-Down"]);
    assert.equal(postureBtns[0].getAttribute("aria-pressed"), "false");
    assert.equal(postureBtns[1].getAttribute("aria-pressed"), "true");
    assert.equal(postureBtns[2].getAttribute("aria-pressed"), "false");

    // Clicking "Heads-Down" button triggers WS sendPosture & updates state
    const wsSent = [];
    app.ws = {
      sendPosture(channelId, posture) {
        wsSent.push({ channelId, posture });
        return true;
      },
      disconnect() {},
    };
    const clickHandlers = postureBtns[2].listeners.get("click") || [];
    assert.equal(clickHandlers.length, 1);
    clickHandlers[0]();
    assert.deepEqual(wsSent, [{ channelId: "ch-fire", posture: "heads_down" }]);
    assert.equal(app.state.occupantPosturesByChannel["ch-fire"]["user-me"], "heads_down");

    // Right rail rendering: booth badges & posture pills (Listening / Heads-Down, NOT Open)
    const railItems = app._buildRightRailListItems().filter(Boolean);
    const railRoot = fakeDoc.createElement("div");
    for (const item of railItems) railRoot.appendChild(item);

    const railBoothBadges = collectNodes(railRoot, (n) => hasClass(n, "badge") && hasClass(n, "booth"));
    assert.equal(railBoothBadges.length, 2); // alice + guest
    const listeningPills = collectNodes(
      railRoot,
      (n) => hasClass(n, "badge") && hasClass(n, "posture-listening"),
    );
    assert.equal(listeningPills.length, 1);
    assert.equal(getAllText(listeningPills[0]), "Listening");
    const headsDownPills = collectNodes(
      railRoot,
      (n) => hasClass(n, "badge") && hasClass(n, "posture-heads_down"),
    );
    assert.equal(headsDownPills.length, 1);
    assert.equal(getAllText(headsDownPills[0]), "Heads-Down");
    const openPills = collectNodes(railRoot, (n) => hasClass(n, "badge") && hasClass(n, "posture-open"));
    assert.equal(openPills.length, 0);

    // 2. Live posture_updated event updates bob -> listening
    app.handleWsEvent({
      type: "posture_updated",
      ts: "2026-12-27T00:00:00Z",
      payload: {
        channel_id: "CH-FIRE",
        user_id: "USER-BOB",
        posture: "listening",
      },
    });
    assert.equal(app.state.occupantPosturesByChannel["ch-fire"]["user-bob"], "listening");

    // 3. Live booth_state_changed removes occupants -> booths cleared -> header badge disappears
    app.handleWsEvent({
      type: "booth_state_changed",
      payload: {
        channel_id: "ch-fire",
        booth_id: "pine_booth",
        booth_epoch: 3,
        occupant_ids: [],
        key_leader_user_id: null,
        action: "leave",
        actor_user_id: "user-alice",
      },
    });
    app.handleWsEvent({
      type: "booth_state_changed",
      payload: {
        channel_id: "ch-fire",
        booth_id: "oak_booth",
        booth_epoch: 1,
        occupant_ids: [],
        key_leader_user_id: null,
        action: "leave",
        actor_user_id: "user-guest",
      },
    });
    const headerAfterLeave = app._buildHeaderContent();
    assert.equal(
      collectNodes(headerAfterLeave, (n) => hasClass(n, "badge") && hasClass(n, "booth")).length,
      0,
    );

    // 4. Text channel does NOT render posture selector
    app.state.activeChannelId = "ch-text";
    const textHeader = app._buildHeaderContent();
    assert.equal(collectNodes(textHeader, (n) => hasClass(n, "posture-selector")).length, 0);
  });
});

test("setRoomPosture falls back to REST when WS is unavailable and reverts optimistic update on error", async () => {
  await withFakeDom(async (fakeDoc) => {
    const root = fakeDoc.createElement("div");
    const app = new CampfireApp(root);
    app.state.user = { id: "user-me", username: "me" };
    app.state.demoMode = false;
    app.state.occupantPosturesByChannel = { "ch-1": { "user-me": "open" } };
    app.ws = { sendPosture: () => false, disconnect() {} };

    const restCalls = [];
    app.api = {
      getAccessToken: () => "jwt-token",
      setRoomPosture: async (channelId, posture) => {
        restCalls.push({ channelId, posture });
        return { channel_id: channelId, user_id: "user-me", posture };
      },
    };

    const ok = await app.setRoomPosture("ch-1", "listening");
    assert.equal(ok, true);
    assert.deepEqual(restCalls, [{ channelId: "ch-1", posture: "listening" }]);
    assert.equal(app.state.occupantPosturesByChannel["ch-1"]["user-me"], "listening");

    app.api.setRoomPosture = async () => {
      throw new ApiError("You must join this channel first", { status: 403 });
    };
    const failed = await app.setRoomPosture("ch-1", "heads_down");
    assert.equal(failed, false);
    assert.equal(app.state.occupantPosturesByChannel["ch-1"]["user-me"], "listening");
    assert.equal(app.state.notice?.kind, "warning");
  });
});

test("booth_state_changed sanitizes untrusted booth_id and static files have zero unsafe DOM sinks or hex colors", async () => {
  const sanitized = normalizeBoothSummary({
    booth_id: "<img src=x onerror=alert(1)>\u0000\n",
    booth_epoch: 1,
    occupant_ids: ["u1"],
  });
  assert.equal(sanitized.booth_id.includes("\u0000"), false);
  assert.equal(sanitized.booth_id.includes("\n"), false);

  const unsafeRe = /\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/;
  for (const rel of ["src/app.js", "src/ws.js", "src/api.js"]) {
    const src = await readFile(path.join(WEB_ROOT, rel), "utf8");
    assert.equal(unsafeRe.test(src), false, `${rel} must not contain unsafe DOM sinks`);
  }

  const css = await readFile(path.join(WEB_ROOT, "src/styles.css"), "utf8");
  const hexColorRe = /#[0-9a-fA-F]{3,8}\b/;
  assert.equal(hexColorRe.test(css), false, "src/styles.css must contain ZERO hardcoded hex colors");

  assert.match(css, /\.posture-selector\s*\{/);
  assert.match(css, /\.posture-btn\s*\{/);
  assert.match(css, /\.badge\.posture-open\s*\{/);
  assert.match(css, /\.badge\.posture-listening\s*\{/);
  assert.match(css, /\.badge\.posture-heads_down\s*\{/);
  assert.match(css, /\.badge\.booth\s*\{/);
});
