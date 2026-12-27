import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { CampfireApiClient, ApiError } from "../src/api.js";
import {
  CampfireApp,
  VALID_BARD_LISTEN_MODES,
  normalizeBardListenMode,
  normalizeBardQueueItem,
  normalizeBardState,
  normalizeCowatchState,
  normalizeActivity,
  formatDurationMs,
  formatActivityBadgeText,
} from "../src/app.js";
import {
  CampfireWsClient,
  KNOWN_WS_EVENTS,
  PHASE12_WS_EVENTS,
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

test("ws.js exports PHASE12_WS_EVENTS in KNOWN_WS_EVENTS and sends/clears activity frames safely", () => {
  assert.deepEqual(PHASE12_WS_EVENTS, [
    "bard_state_updated",
    "cowatch_state_updated",
    "activity_updated",
  ]);
  assert.equal(Object.isFrozen(PHASE12_WS_EVENTS), true);
  for (const evt of PHASE12_WS_EVENTS) {
    assert.equal(KNOWN_WS_EVENTS.has(evt), true, `${evt} must be in KNOWN_WS_EVENTS`);
  }

  const sent = [];
  const fakeSocket = {
    readyState: 1,
    send(raw) {
      sent.push(JSON.parse(raw));
    },
    close() {},
  };

  const client = new CampfireWsClient({ getToken: () => "tok" });
  // Unauthenticated -> fail closed
  assert.equal(
    client.sendActivity({ title: "Cyberpunk 2077", app_id: 1091500, started_at: null }),
    false,
  );
  assert.equal(client.clearActivity(), false);
  assert.equal(sent.length, 0);

  client._ws = fakeSocket;
  client._authenticated = true;

  // Invalid visibility / activity shapes fail closed
  assert.equal(
    client.sendActivity({ title: "Hades", app_id: 1145360, started_at: null }, "public"),
    false,
  );
  assert.equal(client.sendActivity({ title: "   \u0000\n", app_id: 1, started_at: null }), false);
  assert.equal(client.sendActivity({ title: "Hades", app_id: 0, started_at: null }), false);
  assert.equal(client.sendActivity({ title: "Hades", app_id: 2147483648, started_at: null }), false);
  assert.equal(client.sendActivity({ title: "Hades", app_id: true, started_at: null }), false);
  assert.equal(client.sendActivity({ title: "Hades", app_id: 1.5, started_at: null }), false);
  assert.equal(client.sendActivity("not-an-object"), false);
  assert.equal(sent.length, 0);

  // Valid set_activity with C0 and C1 control characters stripped
  assert.equal(
    client.sendActivity(
      {
        title: "  Stardew\u0000\u0085 Valley\u009b\n",
        app_id: 413150,
        started_at: "2026-12-27T22:00:00Z",
      },
      "friends_only",
    ),
    true,
  );
  assert.deepEqual(sent[0], {
    type: "set_activity",
    activity: {
      title: "Stardew Valley",
      app_id: 413150,
      started_at: "2026-12-27T22:00:00Z",
    },
    visibility: "friends_only",
  });

  // all_communities visibility + max int32 app_id boundary accepted
  assert.equal(
    client.sendActivity({ title: "Hades II", app_id: 2147483647, started_at: null }, "all_communities"),
    true,
  );
  assert.deepEqual(sent[1], {
    type: "set_activity",
    activity: { title: "Hades II", app_id: 2147483647, started_at: null },
    visibility: "all_communities",
  });

  // clearActivity sends null payload
  assert.equal(client.clearActivity(), true);
  assert.deepEqual(sent[2], {
    type: "set_activity",
    activity: null,
    visibility: "friends_only",
  });

  assert.equal(client.clearActivity("all_communities"), true);
  assert.deepEqual(sent[3], {
    type: "set_activity",
    activity: null,
    visibility: "all_communities",
  });
});

test("api.js implements all 6 Phase 12 media-sync, bard, and cowatch endpoints verbatim", async () => {
  const calls = [];
  const api = new CampfireApiClient({
    baseUrl: "https://campfire.example",
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
  });
  api.setTokens({ accessToken: "jwt-p12" });

  await api.getMediaSync("ch/1");
  await api.bardEnqueue("ch/1", {
    source_kind: "jukebox",
    jukebox_track_id: "track-1",
    title_ciphertext: "ct:abc",
    duration_ms: 185000,
  });
  await api.bardRemove("ch/1", "item/99");
  await api.bardTransport("ch/1", {
    action: "seek",
    position_ms: 42000,
    queue_index: 1,
  });
  await api.cowatchTransport("ch/1", {
    action: "play",
    surface_id: "Screen_main",
    position_ms: 12000,
    playback_rate: 1.25,
    requested_bitrate_kbps: 2500,
  });
  await api.cowatchHandoff("ch/1", {
    action: "offer",
    target_user_id: "user-bob",
  });

  assert.equal(calls.length, 6);

  assert.equal(calls[0].url, "https://campfire.example/api/v1/channels/ch%2F1/media-sync");
  assert.equal(calls[0].init.method, "GET");
  assert.equal(calls[0].init.headers.Authorization, "Bearer jwt-p12");

  assert.equal(calls[1].url, "https://campfire.example/api/v1/channels/ch%2F1/bard/queue");
  assert.equal(calls[1].init.method, "POST");
  assert.deepEqual(JSON.parse(calls[1].init.body), {
    source_kind: "jukebox",
    jukebox_track_id: "track-1",
    title_ciphertext: "ct:abc",
    duration_ms: 185000,
  });

  assert.equal(calls[2].url, "https://campfire.example/api/v1/channels/ch%2F1/bard/queue/item%2F99");
  assert.equal(calls[2].init.method, "DELETE");

  assert.equal(calls[3].url, "https://campfire.example/api/v1/channels/ch%2F1/bard/transport");
  assert.equal(calls[3].init.method, "PUT");
  assert.deepEqual(JSON.parse(calls[3].init.body), {
    action: "seek",
    position_ms: 42000,
    queue_index: 1,
  });

  assert.equal(calls[4].url, "https://campfire.example/api/v1/channels/ch%2F1/cowatch/transport");
  assert.equal(calls[4].init.method, "PUT");
  assert.deepEqual(JSON.parse(calls[4].init.body), {
    action: "play",
    surface_id: "Screen_main",
    position_ms: 12000,
    playback_rate: 1.25,
    requested_bitrate_kbps: 2500,
  });

  assert.equal(calls[5].url, "https://campfire.example/api/v1/channels/ch%2F1/cowatch/handoff");
  assert.equal(calls[5].init.method, "POST");
  assert.deepEqual(JSON.parse(calls[5].init.body), {
    action: "offer",
    target_user_id: "user-bob",
  });
});

test("pure Phase 12 helpers normalize state and format durations and activity badges safely", () => {
  assert.deepEqual(VALID_BARD_LISTEN_MODES, ["room_aux", "solo_jukebox"]);
  assert.equal(Object.isFrozen(VALID_BARD_LISTEN_MODES), true);
  assert.equal(normalizeBardListenMode("SOLO_JUKEBOX"), "solo_jukebox");
  assert.equal(normalizeBardListenMode("invalid"), "room_aux");

  assert.equal(normalizeBardQueueItem(null), null);
  assert.equal(normalizeBardQueueItem({ item_id: "\u0000  " }), null);
  assert.deepEqual(
    normalizeBardQueueItem({
      item_id: "q-1",
      source_kind: "local_stream",
      jukebox_track_id: null,
      title_ciphertext: "enc:v1:xyz",
      duration_ms: 95000,
      queued_by_user_id: "USER-A",
      queued_at_ms: 12345,
    }),
    {
      item_id: "q-1",
      source_kind: "local_stream",
      jukebox_track_id: null,
      title_ciphertext: "enc:v1:xyz",
      duration_ms: 95000,
      queued_by_user_id: "user-a",
      queued_at_ms: 12345,
    },
  );

  const bard = normalizeBardState({
    enabled: true,
    controller_user_id: "USER-A",
    queue: [{ item_id: "q1", source_kind: "jukebox", duration_ms: 120000 }],
    current_index: 99,
    playing: true,
    position_ms: 30000,
    updated_at_ms: 55,
  });
  assert.equal(bard.current_index, 0);
  assert.equal(bard.controller_user_id, "user-a");

  const cw = normalizeCowatchState({
    active: true,
    presenter_user_id: "USER-ALICE",
    surface_id: "Screen_main\u0000",
    playing: false,
    position_ms: 65000,
    playback_rate: 99,
    pending_handoff_to_user_id: "USER-ME",
  });
  assert.equal(cw.presenter_user_id, "user-alice");
  assert.equal(cw.surface_id, "Screen_main");
  assert.equal(cw.playback_rate, 1);
  assert.equal(cw.pending_handoff_to_user_id, "user-me");

  assert.equal(normalizeActivity(null), null);
  assert.equal(normalizeActivity({ title: "\u0000\n  ", app_id: 10 }), null);
  assert.equal(
    formatActivityBadgeText({
      title: "Balatro\u0000<script>alert(1)</script>",
      app_id: 2379780,
      started_at: "2026-12-27T00:00:00Z",
    }),
    "Playing Balatro<script>alert(1)</script>",
  );

  assert.equal(formatDurationMs(0), "0:00");
  assert.equal(formatDurationMs(65000), "1:05");
  assert.equal(formatDurationMs(3723000), "1:02:03");
});

test("CampfireApp uses null-prototype maps, hydrates snapshots/WS, and renders Bard/Co-Watch/Activity UI", async () => {
  await withFakeDom(async (fakeDoc) => {
    const root = fakeDoc.createElement("div");
    const app = new CampfireApp(root);
    app.state.view = "workspace";
    app.state.demoMode = false;
    app.state.user = { id: "user-me", username: "me" };
    app.state.channels = [{ id: "ch-fire", name: "hearth", kind: "campfire", epoch: 1, unread: 0 }];
    app.state.activeChannelId = "ch-fire";
    app.state.friends = [
      { id: "user-alice", username: "alice", status: "accepted", presence: "online", isBot: false },
      { id: "user-bob", username: "bob", status: "accepted", presence: "online", isBot: false },
    ];
    app.state.channelMembersByChannel = {
      "ch-fire": [
        { id: "user-guest", username: "guest", display_name: "guest", home_domain: "peer.example" },
      ],
    };

    // Null-prototype safety check
    assert.equal(Object.getPrototypeOf(app.state.bardStateByChannel), null);
    assert.equal(Object.getPrototypeOf(app.state.cowatchStateByChannel), null);
    assert.equal(Object.getPrototypeOf(app.state.activitiesByUser), null);
    assert.equal(app._getBardState("toString"), null);
    assert.equal(app._getCowatchState("constructor"), null);
    assert.equal(app._getUserActivity("__proto__"), null);

    // Hydrate from room_snapshot
    app.handleWsEvent({
      type: "room_snapshot",
      payload: {
        channel_id: "ch-fire",
        booths: [],
        occupants: [
          {
            user_id: "USER-ALICE",
            posture: "open",
            activity: { title: "Valheim", app_id: 892970, started_at: "2026-12-27T20:00:00Z" },
          },
          {
            user_id: "USER-GUEST",
            posture: "open",
            activity: { title: "<img src=x onerror=alert(1)>\u0000", app_id: 42, started_at: null },
          },
        ],
        bard: {
          enabled: true,
          controller_user_id: "user-alice",
          queue: [
            {
              item_id: "item-1",
              source_kind: "jukebox",
              jukebox_track_id: "trk-1",
              title_ciphertext: "enc:opaque",
              duration_ms: 180000,
              queued_by_user_id: "user-alice",
              queued_at_ms: 1,
            },
          ],
          current_index: 0,
          playing: true,
          position_ms: 45000,
          updated_at_ms: 2,
        },
        cowatch: {
          active: true,
          presenter_user_id: "user-alice",
          surface_id: "Screen_main",
          playing: true,
          position_ms: 120000,
          playback_rate: 1.0,
          max_bitrate_kbps: 2500,
          updated_at_ms: 3,
          pending_handoff_to_user_id: "user-me",
        },
      },
    });

    // Check Bard strip + Room Aux / Solo Jukebox toggle
    const strip = app._buildMediaSyncStrip();
    assert.ok(strip, "media sync strip should render");
    const stripText = getAllText(strip);
    assert.match(stripText, /Bard Mode/);
    assert.match(stripText, /Track 1\/1 · Jukebox/);
    assert.match(stripText, /0:45 \/ 3:00/);
    assert.equal(stripText.includes("enc:opaque"), false, "must not expose raw title_ciphertext");
    assert.match(stripText, /Co-Watch: Playing/);
    assert.match(stripText, /Presenter: alice/);
    assert.match(stripText, /2500 kbps/);
    assert.match(stripText, /Pass the Remote/);

    const roomAuxBtn = collectNodes(strip, (n) => hasClass(n, "bard-mode-room_aux"))[0];
    const soloBtn = collectNodes(strip, (n) => hasClass(n, "bard-mode-solo_jukebox"))[0];
    assert.equal(roomAuxBtn.getAttribute("aria-pressed"), "true");
    assert.equal(soloBtn.getAttribute("aria-pressed"), "false");
    assert.ok(roomAuxBtn.getAttribute("title"), "Room Aux button must have a tooltip title");
    assert.ok(soloBtn.getAttribute("title"), "Solo Jukebox button must have a tooltip title");

    // Toggle to Solo Jukebox
    soloBtn.listeners.get("click")[0]();
    assert.equal(app.state.bardListenMode, "solo_jukebox");
    const soloStrip = app._buildMediaSyncStrip();
    assert.match(getAllText(soloStrip), /Solo Jukebox \(Room Aux muted\)/);

    // Toggle back to Room Aux
    const roomAuxBtn2 = collectNodes(soloStrip, (n) => hasClass(n, "bard-mode-room_aux"))[0];
    roomAuxBtn2.listeners.get("click")[0]();
    assert.equal(app.state.bardListenMode, "room_aux");

    // Pass the Remote Accept button calls cowatchHandoff API
    const handoffCalls = [];
    app.api = {
      cowatchHandoff: async (chId, body) => {
        handoffCalls.push({ chId, body });
        return {
          channel_id: chId,
          cowatch: {
            active: true,
            presenter_user_id: "user-me",
            surface_id: "Screen_main",
            playing: true,
            position_ms: 120000,
            playback_rate: 1.0,
            max_bitrate_kbps: 2500,
            updated_at_ms: 4,
            pending_handoff_to_user_id: null,
          },
        };
      },
      getMediaSync: async () => ({
        channel_id: "ch-fire",
        bard: { enabled: false, queue: [], current_index: 0, playing: false, position_ms: 0 },
        cowatch: { active: false, playing: false, position_ms: 0 },
      }),
    };

    const acceptBtn = collectNodes(strip, (n) => hasClass(n, "cowatch-handoff-accept"))[0];
    acceptBtn.listeners.get("click")[0]();
    await new Promise((r) => setImmediate(r));
    assert.deepEqual(handoffCalls, [
      { chId: "ch-fire", body: { action: "accept", target_user_id: null } },
    ]);
    assert.equal(app._getCowatchState("ch-fire").presenter_user_id, "user-me");
    assert.equal(app._getCowatchState("ch-fire").pending_handoff_to_user_id, null);

    // Handoff banner disappears after accept
    const stripAfterAccept = app._buildMediaSyncStrip();
    assert.equal(collectNodes(stripAfterAccept, (n) => hasClass(n, "cowatch-handoff-banner")).length, 0);

    // Decline path + error notice handling
    app.handleWsEvent({
      type: "cowatch_state_updated",
      payload: {
        channel_id: "ch-fire",
        actor_user_id: "user-bob",
        cowatch: {
          active: true,
          presenter_user_id: "user-bob",
          surface_id: "Screen_2",
          playing: false,
          position_ms: 10000,
          playback_rate: 1.0,
          pending_handoff_to_user_id: "user-me",
        },
      },
    });
    const pausedStrip = app._buildMediaSyncStrip();
    assert.match(getAllText(pausedStrip), /Co-Watch: Paused/);
    assert.match(getAllText(pausedStrip), /Presenter: bob/);
    const declineBtn = collectNodes(pausedStrip, (n) => hasClass(n, "cowatch-handoff-decline"))[0];
    app.api.cowatchHandoff = async (chId, body) => {
      handoffCalls.push({ chId, body });
      throw new ApiError("Handoff expired", { status: 409 });
    };
    declineBtn.listeners.get("click")[0]();
    await new Promise((r) => setImmediate(r));
    assert.deepEqual(handoffCalls[1], {
      chId: "ch-fire",
      body: { action: "decline", target_user_id: null },
    });
    assert.equal(app.state.notice?.kind, "warning");

    // Presenter sees "Waiting for <name>..." + Cancel button when pending handoff exists
    app.handleWsEvent({
      type: "cowatch_state_updated",
      payload: {
        channel_id: "ch-fire",
        actor_user_id: "user-me",
        cowatch: {
          active: true,
          presenter_user_id: "user-me",
          surface_id: "Screen_main",
          playing: true,
          position_ms: 150000,
          playback_rate: 1.25,
          max_bitrate_kbps: 1800,
          pending_handoff_to_user_id: "user-bob",
        },
      },
    });
    const presenterPendingStrip = app._buildMediaSyncStrip();
    const pendingText = getAllText(presenterPendingStrip);
    assert.match(pendingText, /1\.25x/);
    assert.match(pendingText, /1800 kbps/);
    assert.match(pendingText, /Waiting for bob\.\.\./);
    const cancelBtn = collectNodes(presenterPendingStrip, (n) => hasClass(n, "cowatch-handoff-cancel"))[0];
    assert.ok(cancelBtn, "Cancel button must render for presenter with pending handoff");
    assert.equal(getAllText(cancelBtn), "Cancel");
    app.api.cowatchHandoff = async (chId, body) => {
      handoffCalls.push({ chId, body });
      return {
        channel_id: chId,
        cowatch: {
          active: true,
          presenter_user_id: "user-me",
          surface_id: "Screen_main",
          playing: true,
          position_ms: 150000,
          playback_rate: 1.25,
          max_bitrate_kbps: 1800,
          pending_handoff_to_user_id: null,
        },
      };
    };
    cancelBtn.listeners.get("click")[0]();
    await new Promise((r) => setImmediate(r));
    assert.deepEqual(handoffCalls[2], {
      chId: "ch-fire",
      body: { action: "cancel", target_user_id: null },
    });
    assert.equal(app._getCowatchState("ch-fire").pending_handoff_to_user_id, null);
    assert.equal(
      collectNodes(app._buildMediaSyncStrip(), (n) => hasClass(n, "cowatch-handoff-banner")).length,
      0,
    );

    // Live bard_state_updated disables bard
    app.handleWsEvent({
      type: "bard_state_updated",
      payload: {
        channel_id: "ch-fire",
        actor_user_id: "user-alice",
        bard: { enabled: false, queue: [], current_index: 0, playing: false, position_ms: 0 },
      },
    });
    assert.equal(collectNodes(app._buildMediaSyncStrip(), (n) => hasClass(n, "bard-ticker-bar")).length, 0);

    // Right rail renders sanitized Playing <Game> badges for friends and room occupants
    const railItems = app._buildRightRailListItems().filter(Boolean);
    const railRoot = fakeDoc.createElement("div");
    for (const item of railItems) railRoot.appendChild(item);
    const activityBadges = collectNodes(railRoot, (n) => hasClass(n, "badge") && hasClass(n, "activity"));
    assert.equal(activityBadges.length, 2);
    assert.equal(getAllText(activityBadges[0]), "Playing Valheim");
    // XSS payload is rendered strictly as text node with control chars stripped
    assert.equal(getAllText(activityBadges[1]), "Playing <img src=x onerror=alert(1)>");
    assert.equal(activityBadges[1].childNodes.every((c) => c.nodeType === 3), true);

    // Live activity_updated clears alice and sets bob
    app.handleWsEvent({
      type: "activity_updated",
      payload: { user_id: "user-alice", activity: null },
    });
    app.handleWsEvent({
      type: "activity_updated",
      payload: {
        user_id: "user-bob",
        activity: { title: "Terraria", app_id: 105600, started_at: null },
      },
    });
    assert.equal(app._getUserActivity("user-alice"), null);
    assert.equal(app._getUserActivity("user-bob")?.title, "Terraria");

    // loadChannelMediaSync hydrates via REST
    await app.loadChannelMediaSync("ch-fire");
    assert.equal(app._buildMediaSyncStrip(), null);
  });
});

test("Phase 12 static invariants: zero unsafe DOM sinks and zero hardcoded hex colors", async () => {
  const unsafeRe = /\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/;
  for (const rel of ["src/app.js", "src/ws.js", "src/api.js"]) {
    const src = await readFile(path.join(WEB_ROOT, rel), "utf8");
    assert.equal(unsafeRe.test(src), false, `${rel} must not contain unsafe DOM sinks`);
  }

  const css = await readFile(path.join(WEB_ROOT, "src/styles.css"), "utf8");
  const hexColorRe = /#[0-9a-fA-F]{3,8}\b/;
  assert.equal(hexColorRe.test(css), false, "src/styles.css must contain ZERO hardcoded hex colors");

  for (const selector of [
    ".media-sync-strip",
    ".bard-ticker-bar",
    ".bard-mode-toggle",
    ".bard-mode-btn",
    ".cowatch-strip",
    ".cowatch-handoff-banner",
    ".badge.bard",
    ".badge.cowatch-playing",
    ".badge.cowatch-paused",
    ".badge.activity",
  ]) {
    assert.equal(css.includes(selector), true, `styles.css must define ${selector}`);
  }
});
