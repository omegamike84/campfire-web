import test from "node:test";
import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { CampfireApiClient } from "../src/api.js";
import { CampfireApp } from "../src/app.js";
import {
  applyToyEvent,
  buildAddTurnEvent,
  buildAdvanceTurnEvent,
  buildClearTurnEvent,
  buildTimerEvent,
  computeTimerRemainingMs,
  createInitialToysState,
  DICE_HISTORY_CAP,
  formatTimerMs,
  MAX_DICE_COUNT,
  MAX_DICE_SIDES,
  rollDice,
  TIMER_MAX_MS,
  TIMER_MIN_MS,
  TURN_TRACKER_CAP,
  validateToyEvent,
} from "../src/toys.js";
import { CampfireWsClient, PHASE6_WS_EVENTS } from "../src/ws.js";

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
    }
    get firstChild() {
      return this.childNodes[0] ?? null;
    }
    appendChild(child) {
      if (!child) return child;
      if (child.nodeType === 11) {
        for (const grand of child.childNodes) this.childNodes.push(grand);
        child.childNodes = [];
        return child;
      }
      this.childNodes.push(child);
      return child;
    }
    removeChild(child) {
      const idx = this.childNodes.indexOf(child);
      if (idx >= 0) this.childNodes.splice(idx, 1);
      return child;
    }
    setAttribute(k, v) {
      this.attrs.set(k, String(v));
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    addEventListener(type, fn) {
      const list = this.listeners.get(type) ?? [];
      list.push(fn);
      this.listeners.set(type, list);
    }
    style = {
      setProperty() {},
      removeProperty() {},
    };
  }

  const root = new FakeNode("div");
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;

  globalThis.document = {
    documentElement: new FakeNode("html"),
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => new FakeNode("#text", String(text)),
    createDocumentFragment: () => new FakeNode("#fragment"),
    getElementById: () => root,
  };
  globalThis.window = {
    localStorage: {
      getItem: () => null,
      setItem: () => {},
      removeItem: () => {},
    },
  };

  const findText = (node) => {
    if (node.nodeType === 3) return node.textContent;
    return (node.childNodes || []).map(findText).join("");
  };

  const restore = () => {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  };

  return { root, findText, restore };
}

test("toys.js validates toy_event strictly and rejects invalid toy_id and out-of-bounds payloads", () => {
  // Invalid toy_id values
  for (const badToy of ["", "evil_plugin", "whiteboard", "__proto__", "constructor", null, 123]) {
    const res = validateToyEvent({ v: 1, kind: "toy_event", toy: badToy });
    assert.equal(res.ok, false, `Should reject toy_id=${String(badToy)}`);
  }

  // Missing or wrong kind / version / non-object
  assert.equal(validateToyEvent(null).ok, false);
  assert.equal(validateToyEvent([]).ok, false);
  assert.equal(validateToyEvent({ v: 1, kind: "text", toy: "dice_tray", results: [1] }).ok, false);
  assert.equal(validateToyEvent({ v: 2, kind: "toy_event", toy: "dice_tray", results: [1] }).ok, false);

  // Dice bounds: reject >100 dice, 0 dice, >1000 sides, <2 sides, result out of range, bad total
  const tooManyDice = Array(MAX_DICE_COUNT + 1).fill(1);
  assert.equal(
    validateToyEvent({ v: 1, kind: "toy_event", toy: "dice_tray", count: 101, sides: 6, results: tooManyDice }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({ v: 1, kind: "toy_event", toy: "dice_tray", results: [] }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({ v: 1, kind: "toy_event", toy: "dice_tray", sides: MAX_DICE_SIDES + 1, results: [1] }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({ v: 1, kind: "toy_event", toy: "dice_tray", sides: 1, results: [1] }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({ v: 1, kind: "toy_event", toy: "dice_tray", sides: 6, results: [7] }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: "dice_tray",
      sides: 6,
      results: [2, 3],
      modifier: 1,
      total: 99,
    }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: "dice_tray",
      notation: "2d6+3",
      results: [4, 6],
      modifier: 3,
      total: 13,
    }).ok,
    true,
  );

  // Turn tracker bounds: reject >32 turns, duplicate IDs, bad action
  const tooManyTurns = Array.from({ length: TURN_TRACKER_CAP + 1 }, (_, i) => ({
    id: `t-${i}`,
    label: `P${i}`,
    score: i,
  }));
  assert.equal(
    validateToyEvent({ v: 1, kind: "toy_event", toy: "turn_tracker", action: "set", order: tooManyTurns }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: "turn_tracker",
      action: "set",
      order: [
        { id: "dup", label: "A", score: 10 },
        { id: "dup", label: "B", score: 5 },
      ],
    }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({ v: 1, kind: "toy_event", toy: "turn_tracker", action: "exec" }).ok,
    false,
  );

  // Timer bounds: reject <10s, >180m, remaining > duration, invalid ends_at
  assert.equal(
    validateToyEvent({ v: 1, kind: "toy_event", toy: "timer", action: "start", duration_ms: TIMER_MIN_MS - 1 }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({ v: 1, kind: "toy_event", toy: "timer", action: "start", duration_ms: TIMER_MAX_MS + 1 }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: "timer",
      action: "start",
      duration_ms: 60_000,
      remaining_ms: 60_001,
    }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: "timer",
      action: "start",
      duration_ms: 60_000,
      ends_at: "not-a-timestamp",
    }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: "timer",
      action: "start",
      duration_ms: 60_000,
      ends_at_ms: 1_760_000_000_000,
    }).ok,
    true,
  );
});

test("dice_tray uses CSPRNG bounds and caps history at 50", () => {
  assert.throws(() => rollDice({ count: 0, sides: 6 }), RangeError);
  assert.throws(() => rollDice({ count: 101, sides: 6 }), RangeError);
  assert.throws(() => rollDice({ count: 1, sides: 1 }), RangeError);
  assert.throws(() => rollDice({ count: 1, sides: 1001 }), RangeError);

  let state = createInitialToysState();
  for (let i = 0; i < DICE_HISTORY_CAP + 12; i += 1) {
    const ev = rollDice({ count: 2, sides: 20, modifier: 3, rollId: `roll-${i}`, nowMs: 1000 + i });
    assert.equal(ev.results.length, 2);
    assert.equal(ev.notation, "2d20+3");
    for (const r of ev.results) {
      assert.equal(r >= 1 && r <= 20, true);
    }
    const next = applyToyEvent(state, ev, 1000 + i);
    assert.equal(next.ok, true);
    state = next.state;
  }
  assert.equal(state.diceHistory.length, DICE_HISTORY_CAP);
  assert.equal(state.diceHistory[0].roll_id, "roll-12");
  assert.equal(state.diceHistory[DICE_HISTORY_CAP - 1].roll_id, `roll-${DICE_HISTORY_CAP + 11}`);
});

test("turn_tracker sorts desc, advances/wraps rounds, respects cap 32, and clears", () => {
  let state = createInitialToysState();
  state = applyToyEvent(state, buildAddTurnEvent(state.turnTracker, { id: "a", label: "Alice", score: 12 })).state;
  state = applyToyEvent(state, buildAddTurnEvent(state.turnTracker, { id: "b", label: "Bob", score: 19 })).state;
  state = applyToyEvent(state, buildAddTurnEvent(state.turnTracker, { id: "c", label: "Cara", score: 7 })).state;

  assert.deepEqual(
    state.turnTracker.entries.map((e) => e.label),
    ["Bob", "Alice", "Cara"],
  );
  assert.equal(state.turnTracker.activeIndex, 0);
  assert.equal(state.turnTracker.round, 1);

  state = applyToyEvent(state, buildAdvanceTurnEvent(state.turnTracker)).state;
  assert.equal(state.turnTracker.activeIndex, 1);
  assert.equal(state.turnTracker.round, 1);

  state = applyToyEvent(state, buildAdvanceTurnEvent(state.turnTracker)).state;
  state = applyToyEvent(state, buildAdvanceTurnEvent(state.turnTracker)).state;
  assert.equal(state.turnTracker.activeIndex, 0);
  assert.equal(state.turnTracker.round, 2);

  state = applyToyEvent(state, buildClearTurnEvent(state.turnTracker)).state;
  assert.equal(state.turnTracker.entries.length, 0);
  assert.equal(state.turnTracker.round, 1);

  // Fill to cap and ensure 33rd throws
  let fullTracker = createInitialToysState().turnTracker;
  for (let i = 0; i < TURN_TRACKER_CAP; i += 1) {
    fullTracker = applyToyEvent(
      { ...createInitialToysState(), turnTracker: fullTracker },
      buildAddTurnEvent(fullTracker, { id: `e-${i}`, label: `E${i}`, score: i }),
    ).state.turnTracker;
  }
  assert.equal(fullTracker.entries.length, TURN_TRACKER_CAP);
  assert.throws(() => buildAddTurnEvent(fullTracker, { id: "over", label: "Overflow", score: 1 }), RangeError);
});

test("timer enforces 10s..180m and supports start/pause/resume/reset using UTC ends_at_ms", () => {
  assert.throws(() => buildTimerEvent({ action: "start", durationMs: 9_999 }), RangeError);
  assert.throws(() => buildTimerEvent({ action: "start", durationMs: TIMER_MAX_MS + 1 }), RangeError);

  const t0 = 1_760_000_000_000;
  let state = createInitialToysState();
  const startEv = buildTimerEvent({ action: "start", durationMs: 120_000, nowMs: t0 });
  assert.equal(startEv.ends_at_ms, t0 + 120_000);
  state = applyToyEvent(state, startEv, t0).state;
  assert.equal(state.timer.status, "running");
  assert.equal(computeTimerRemainingMs(state.timer, t0 + 30_000), 90_000);
  assert.equal(formatTimerMs(90_000), "01:30");
  assert.equal(formatTimerMs(3_661_000), "1:01:01");

  const pauseEv = buildTimerEvent({ action: "pause", durationMs: 120_000, remainingMs: 90_000, nowMs: t0 + 30_000 });
  state = applyToyEvent(state, pauseEv, t0 + 30_000).state;
  assert.equal(state.timer.status, "paused");
  assert.equal(state.timer.endsAtMs, null);
  assert.equal(state.timer.remainingMs, 90_000);

  const resumeEv = buildTimerEvent({ action: "resume", durationMs: 120_000, remainingMs: 90_000, nowMs: t0 + 50_000 });
  state = applyToyEvent(state, resumeEv, t0 + 50_000).state;
  assert.equal(state.timer.status, "running");
  assert.equal(state.timer.endsAtMs, t0 + 140_000);

  const resetEv = buildTimerEvent({ action: "reset", durationMs: 120_000 });
  state = applyToyEvent(state, resetEv, t0 + 60_000).state;
  assert.equal(state.timer.status, "idle");
  assert.equal(state.timer.remainingMs, 120_000);
  assert.equal(state.timer.endsAtMs, null);
});

test("api.js sends exact routes and payloads for Group DMs, custom rooms, and jukebox tracks", async () => {
  const calls = [];
  const api = new CampfireApiClient({
    baseUrl: "https://campfire.example",
    fetchImpl: async (url, init) => {
      calls.push({ url, method: init.method, body: init.body ? JSON.parse(init.body) : null });
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  });
  api.setTokens({ accessToken: "tok" });

  await api.createGroupDm(["u-1", "u-2"], { name_ciphertext_b64: "Y3Q=", name_nonce_b64: "bm9uY2U=" });
  await api.createGroupDm(["u-1", "u-2"]);
  await api.addGroupDmMember("dm/1", "u-3");
  await api.removeGroupDmMember("dm/1", "u/3");
  await api.updateGroupDmName("dm/1", "bmV3", "bnM=");
  await api.listCustomRooms();
  await api.listJukeboxTracks("ch-1");
  await api.listJukeboxTracks();

  assert.deepEqual(calls, [
    {
      url: "https://campfire.example/api/v1/dms/group",
      method: "POST",
      body: { member_user_ids: ["u-1", "u-2"], name_ciphertext_b64: "Y3Q=", name_nonce_b64: "bm9uY2U=" },
    },
    {
      url: "https://campfire.example/api/v1/dms/group",
      method: "POST",
      body: { member_user_ids: ["u-1", "u-2"] },
    },
    {
      url: "https://campfire.example/api/v1/dms/dm%2F1/members",
      method: "POST",
      body: { user_id: "u-3" },
    },
    {
      url: "https://campfire.example/api/v1/dms/dm%2F1/members/u%2F3",
      method: "DELETE",
      body: null,
    },
    {
      url: "https://campfire.example/api/v1/dms/dm%2F1",
      method: "PATCH",
      body: { name_ciphertext_b64: "bmV3", name_nonce_b64: "bnM=" },
    },
    {
      url: "https://campfire.example/api/v1/custom-rooms",
      method: "GET",
      body: null,
    },
    {
      url: "https://campfire.example/api/v1/jukebox/tracks?channel_id=ch-1",
      method: "GET",
      body: null,
    },
    {
      url: "https://campfire.example/api/v1/jukebox/tracks",
      method: "GET",
      body: null,
    },
  ]);
});

test("ws.js forwards dm_members_updated, dm_removed, jukebox_updated, and custom_room_updated cleanly", () => {
  const received = [];
  let messageHandler = null;
  class MockWs {
    constructor() {
      this.readyState = 1;
    }
    addEventListener(type, fn) {
      if (type === "message") messageHandler = fn;
    }
    send() {}
    close() {}
  }
  const client = new CampfireWsClient({
    url: "wss://campfire.example/api/v1/ws",
    getToken: () => "jwt",
    onEvent: (frame) => received.push(frame),
    WebSocketImpl: MockWs,
  });
  client.connect();

  for (const eventType of PHASE6_WS_EVENTS) {
    messageHandler({ data: JSON.stringify({ type: eventType, payload: { id: "x", eventType } }) });
  }
  client.disconnect();

  assert.deepEqual(
    received.map((f) => f.type),
    ["dm_members_updated", "dm_removed", "jukebox_updated", "custom_room_updated"],
  );
});

test("app.js renders [Toy] badge, handles group DM WS updates, and wipes toys/group state on logout()", async () => {
  const env = createMinimalDomEnv();
  try {
    const app = new CampfireApp(env.root);
    await app.enterWorkspace({ user: { id: "u-self", username: "self", handle: "self@local" }, demoMode: true });

    // Trigger WS dm_members_updated for a new group DM
    app.handleWsEvent({
      type: "dm_members_updated",
      payload: {
        dm_id: "dm-g1",
        channel_id: "dm-g1",
        is_group: true,
        owner_id: "u-self",
        participants: [
          { id: "u-self", username: "self", presence: "online" },
          { id: "u-maya", username: "maya", presence: "online" },
          { id: "u-dev", username: "devon", presence: "away" },
        ],
      },
    });
    assert.equal(app.state.dms.some((d) => d.id === "dm-g1" && d.is_group && d.memberCount === 3), true);

    // Apply a toy event and verify [Toy] badge is rendered
    app.state.activeChannelId = "dm-g1";
    app.state.toysOpen = true;
    app.state.customRooms = [{ scene_id: "cozy_cabin" }];
    app.state.jukeboxTracksByChannel = { "dm-g1": [{ id: "tr-1" }] };
    app.state.groupDraftMemberIds = ["u-maya", "u-dev"];
    app.applyChannelToyEvent("dm-g1", rollDice({ count: 2, sides: 6, modifier: 1 }), { appendMessage: true });
    assert.equal(env.findText(env.root).includes("[Toy]"), true);

    // Trigger dm_removed
    app.handleWsEvent({ type: "dm_removed", payload: { dm_id: "dm-g1", channel_id: "dm-g1" } });
    assert.equal(app.state.dms.some((d) => d.id === "dm-g1"), false);
    assert.equal(app.state.toysByChannel["dm-g1"], undefined);

    // Populate again and verify full wipe on logout()
    app.applyChannelToyEvent("ch-campfire", rollDice({ count: 1, sides: 20 }), { appendMessage: true });
    app.state.dms = [{ id: "dm-g2", channelId: "dm-g2", is_group: true, peer: "Crew", participants: [] }];
    app.state.customRooms = [{ scene_id: "night_dock" }];
    app.state.jukeboxTracksByChannel = { "ch-campfire": [{ id: "tr-2" }] };
    app.state.groupDraftMemberIds = ["u-maya", "u-dev"];
    app.state.toysOpen = true;

    await app.logout();

    assert.deepEqual(app.state.dms, []);
    assert.deepEqual(app.state.toysByChannel, {});
    assert.equal(app.state.toysOpen, false);
    assert.equal(app.state.activeToyTab, "dice_tray");
    assert.deepEqual(app.state.groupDraftMemberIds, []);
    assert.deepEqual(app.state.customRooms, []);
    assert.deepEqual(app.state.jukeboxTracksByChannel, {});
  } finally {
    env.restore();
  }
});

test("zero hardcoded #RRGGBB hex colors outside src/themes.js and zero unsafe DOM/code sinks", async () => {
  const srcDir = path.join(WEB_ROOT, "src");
  const entries = await readdir(srcDir);
  const hexRe = /#[0-9a-fA-F]{6}\b/;

  for (const name of entries) {
    if (name === "themes.js") continue;
    if (!name.endsWith(".js") && !name.endsWith(".css")) continue;
    const content = await readFile(path.join(srcDir, name), "utf8");
    assert.equal(hexRe.test(content), false, `Found hardcoded hex color in src/${name}`);
  }

  for (const name of ["toys.js", "app.js"]) {
    const content = await readFile(path.join(srcDir, name), "utf8");
    assert.equal(content.includes("innerHTML"), false, `innerHTML forbidden in src/${name}`);
    assert.equal(content.includes("outerHTML"), false, `outerHTML forbidden in src/${name}`);
    assert.equal(content.includes("insertAdjacentHTML"), false, `insertAdjacentHTML forbidden in src/${name}`);
    assert.equal(content.includes("document.write"), false, `document.write forbidden in src/${name}`);
    assert.equal(/\beval\s*\(/.test(content), false, `eval forbidden in src/${name}`);
    assert.equal(/\bnew\s+Function\b/.test(content), false, `new Function forbidden in src/${name}`);
  }
});
