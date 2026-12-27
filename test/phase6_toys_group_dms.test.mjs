import test from "node:test";
import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { CampfireApiClient } from "../src/api.js";
import { CampfireApp } from "../src/app.js";
import {
  ALLOWED_TOY_IDS,
  applyToyEvent,
  buildAddTurnEvent,
  buildAdvanceTurnEvent,
  buildClearTurnEvent,
  buildTimerEvent,
  computeTimerRemainingMs,
  createDiceRollEvent,
  createInitialToysState,
  createTimerEvent,
  createTurnEvent,
  DICE_HISTORY_CAP,
  formatTimerMs,
  MAX_DICE_COUNT,
  MAX_DICE_MODIFIER,
  MAX_DICE_SIDES,
  MAX_TURN_SCORE,
  MIN_DICE_MODIFIER,
  MIN_TURN_SCORE,
  rollDice,
  TIMER_MAX_MS,
  TIMER_MIN_MS,
  TURN_TRACKER_CAP,
  validateToyEvent,
  WHITEBOARD_COLOR_SLOTS,
  WHITEBOARD_MAX_POINTS,
  WHITEBOARD_MAX_STROKES,
  WHITEBOARD_MAX_WIDTH,
  WHITEBOARD_MIN_WIDTH,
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

test("toys.js validates canonical nested and flat fallback toy_event payloads strictly", () => {
  assert.deepEqual(ALLOWED_TOY_IDS, ["dice_tray", "turn_tracker", "whiteboard", "timer"]);

  // Invalid toy_id values (both nested and flat)
  for (const badToy of ["", "evil_plugin", "__proto__", "constructor", null, 123]) {
    assert.equal(validateToyEvent({ v: 1, kind: "toy_event", toy: badToy }).ok, false);
    assert.equal(
      validateToyEvent({ v: 1, kind: "toy_event", toy: { toy_id: badToy, action: "clear", data: {} } }).ok,
      false,
    );
  }

  // Missing or wrong kind / version / non-object
  assert.equal(validateToyEvent(null).ok, false);
  assert.equal(validateToyEvent([]).ok, false);
  assert.equal(validateToyEvent({ v: 1, kind: "text", toy: "dice_tray", results: [1] }).ok, false);
  assert.equal(validateToyEvent({ v: 2, kind: "toy_event", toy: "dice_tray", results: [1] }).ok, false);

  // Nested canonical dice_tray (Godot/SDK format)
  const nestedDice = validateToyEvent({
    v: 1,
    kind: "toy_event",
    body: "Rolled 2d6+3 = 13",
    toy: {
      toy_id: "dice_tray",
      action: "roll",
      data: { roll_id: "r-1", notation: "2d6+3", count: 2, sides: 6, results: [4, 6], modifier: 3, total: 13 },
    },
  });
  assert.equal(nestedDice.ok, true);
  assert.equal(nestedDice.event.kind, "toy_event");
  assert.equal(nestedDice.event.body, "Rolled 2d6+3 = 13");
  assert.equal(nestedDice.event.toy.toy_id, "dice_tray");
  assert.equal(nestedDice.event.toy.action, "roll");
  assert.equal(nestedDice.event.toy.data.total, 13);

  // Flat fallback dice_tray decodes to canonical nested format
  const flatDice = validateToyEvent({
    v: 1,
    kind: "toy_event",
    toy: "dice_tray",
    notation: "2d6+3",
    results: [4, 6],
    modifier: 3,
    total: 13,
  });
  assert.equal(flatDice.ok, true);
  assert.equal(flatDice.event.toy.toy_id, "dice_tray");
  assert.equal(flatDice.event.toy.action, "roll");
  assert.equal(flatDice.event.toy.data.total, 13);

  // Dice clear action
  assert.equal(
    validateToyEvent({ v: 1, kind: "toy_event", toy: { toy_id: "dice_tray", action: "clear", data: {} } }).ok,
    true,
  );
  assert.equal(
    validateToyEvent({ v: 1, kind: "toy_event", toy: { toy_id: "dice_tray", action: "hack", data: {} } }).ok,
    false,
  );

  // Dice bounds: reject >100 dice, 0 dice, >1000 sides, <2 sides, result out of range, modifier outside -999..999, bad total
  const tooManyDice = Array(MAX_DICE_COUNT + 1).fill(1);
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: { toy_id: "dice_tray", action: "roll", data: { count: 101, sides: 6, results: tooManyDice } },
    }).ok,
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
      toy: { toy_id: "dice_tray", action: "roll", data: { sides: 6, results: [2], modifier: MAX_DICE_MODIFIER + 1 } },
    }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: { toy_id: "dice_tray", action: "roll", data: { sides: 6, results: [2], modifier: MIN_DICE_MODIFIER - 1 } },
    }).ok,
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

  // Turn tracker bounds: reject >32 turns, duplicate IDs, bad action, score outside -99..999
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
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: { toy_id: "turn_tracker", action: "add", data: { entry_id: "x", name: "Low", initiative: MIN_TURN_SCORE - 1 } },
    }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: { toy_id: "turn_tracker", action: "add", data: { entry_id: "x", name: "High", initiative: MAX_TURN_SCORE + 1 } },
    }).ok,
    false,
  );

  // Timer bounds: reject <10s, >180m, remaining > duration, removed "resume" action, invalid ends_at
  assert.equal(
    validateToyEvent({ v: 1, kind: "toy_event", toy: "timer", action: "start", duration_ms: TIMER_MIN_MS - 1 }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({ v: 1, kind: "toy_event", toy: "timer", action: "start", duration_ms: TIMER_MAX_MS + 1 }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({ v: 1, kind: "toy_event", toy: "timer", action: "resume", duration_ms: 60_000 }).ok,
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
  // Defensive ISO ends_at accepted and normalized to ends_at_ms
  const isoTimer = validateToyEvent({
    v: 1,
    kind: "toy_event",
    toy: {
      toy_id: "timer",
      action: "start",
      data: { duration_ms: 60_000, remaining_ms: 60_000, ends_at: "2026-01-01T00:01:00.000Z" },
    },
  });
  assert.equal(isoTimer.ok, true);
  assert.equal(isoTimer.event.toy.data.ends_at_ms, Date.parse("2026-01-01T00:01:00.000Z"));

  // Flat fallback timer with ends_at_ms
  const flatTimer = validateToyEvent({
    v: 1,
    kind: "toy_event",
    toy: "timer",
    action: "start",
    duration_ms: 60_000,
    ends_at_ms: 1_760_000_000_000,
  });
  assert.equal(flatTimer.ok, true);
  assert.equal(flatTimer.event.toy.data.ends_at_ms, 1_760_000_000_000);
});

test("dice_tray emits canonical nested events, uses CSPRNG bounds, enforces -999..999 modifier, and caps history at 50", () => {
  assert.throws(() => rollDice({ count: 0, sides: 6 }), RangeError);
  assert.throws(() => rollDice({ count: 101, sides: 6 }), RangeError);
  assert.throws(() => rollDice({ count: 1, sides: 1 }), RangeError);
  assert.throws(() => rollDice({ count: 1, sides: 1001 }), RangeError);
  assert.throws(() => rollDice({ count: 1, sides: 6, modifier: 1000 }), RangeError);
  assert.throws(() => rollDice({ count: 1, sides: 6, modifier: -1000 }), RangeError);
  assert.equal(createDiceRollEvent, rollDice);

  let state = createInitialToysState();
  for (let i = 0; i < DICE_HISTORY_CAP + 12; i += 1) {
    const ev = rollDice({ count: 2, sides: 20, modifier: 3, rollId: `roll-${i}`, nowMs: 1000 + i });
    assert.equal(ev.v, 1);
    assert.equal(ev.kind, "toy_event");
    assert.equal(typeof ev.body, "string");
    assert.equal(ev.toy.toy_id, "dice_tray");
    assert.equal(ev.toy.action, "roll");
    assert.equal(ev.toy.data.results.length, 2);
    assert.equal(ev.toy.data.notation, "2d20+3");
    for (const r of ev.toy.data.results) {
      assert.equal(r >= 1 && r <= 20, true);
    }
    const next = applyToyEvent(state, ev, 1000 + i);
    assert.equal(next.ok, true);
    state = next.state;
  }
  assert.equal(state.diceHistory.length, DICE_HISTORY_CAP);
  assert.equal(state.diceHistory[0].toy.data.roll_id, "roll-12");
  assert.equal(state.diceHistory[DICE_HISTORY_CAP - 1].toy.data.roll_id, `roll-${DICE_HISTORY_CAP + 11}`);

  // Clear action empties dice history
  const cleared = applyToyEvent(state, {
    v: 1,
    kind: "toy_event",
    toy: { toy_id: "dice_tray", action: "clear", data: {} },
  });
  assert.equal(cleared.ok, true);
  assert.equal(cleared.state.diceHistory.length, 0);
});

test("turn_tracker supports add/remove/sort_desc/next/start/advance/reset/clear, Godot aliases, and cap 32", () => {
  let state = createInitialToysState();

  // Canonical nested builders emit { v, kind, body, toy: { toy_id, action, data } }
  const addA = buildAddTurnEvent(state.turnTracker, { id: "a", label: "Alice", score: 12 });
  assert.equal(addA.toy.toy_id, "turn_tracker");
  assert.equal(typeof addA.body, "string");
  state = applyToyEvent(state, addA).state;

  // Godot-style nested `add` with aliases entry_id / name / initiative
  state = applyToyEvent(state, {
    v: 1,
    kind: "toy_event",
    toy: {
      toy_id: "turn_tracker",
      action: "add",
      data: { entry_id: "b", name: "Bob", initiative: 19 },
    },
  }).state;
  state = applyToyEvent(state, {
    v: 1,
    kind: "toy_event",
    toy: {
      toy_id: "turn_tracker",
      action: "add",
      data: { entry_id: "c", name: "Cara", initiative: 7 },
    },
  }).state;

  assert.deepEqual(
    state.turnTracker.entries.map((e) => e.label),
    ["Bob", "Alice", "Cara"],
  );
  assert.equal(state.turnTracker.activeIndex, 0);
  assert.equal(state.turnTracker.round, 1);

  // sort_desc resets activeIndex to 0 and keeps descending order
  state = applyToyEvent(state, createTurnEvent({ action: "sort_desc" })).state;
  assert.deepEqual(
    state.turnTracker.entries.map((e) => e.id),
    ["b", "a", "c"],
  );

  // next / advance wrap rounds
  state = applyToyEvent(state, buildAdvanceTurnEvent(state.turnTracker)).state;
  assert.equal(state.turnTracker.activeIndex, 1);
  assert.equal(state.turnTracker.round, 1);

  state = applyToyEvent(state, createTurnEvent({ action: "advance" })).state;
  assert.equal(state.turnTracker.activeIndex, 2);
  state = applyToyEvent(state, createTurnEvent({ action: "next" })).state;
  assert.equal(state.turnTracker.activeIndex, 0);
  assert.equal(state.turnTracker.round, 2);

  // start sets explicit order/round/activeIndex
  state = applyToyEvent(
    state,
    createTurnEvent({
      action: "start",
      order: [
        { id: "x", label: "Xena", score: 22 },
        { id: "y", label: "Yuri", score: -5 },
      ],
      activeIndex: 1,
      round: 3,
    }),
  ).state;
  assert.equal(state.turnTracker.entries.length, 2);
  assert.equal(state.turnTracker.activeIndex, 1);
  assert.equal(state.turnTracker.round, 3);

  // remove deletes target entry and clamps activeIndex
  state = applyToyEvent(state, {
    v: 1,
    kind: "toy_event",
    toy: { toy_id: "turn_tracker", action: "remove", data: { entry_id: "y" } },
  }).state;
  assert.deepEqual(state.turnTracker.entries.map((e) => e.id), ["x"]);
  assert.equal(state.turnTracker.activeIndex, 0);

  // reset clears entries and resets round
  state = applyToyEvent(state, createTurnEvent({ action: "reset" })).state;
  assert.equal(state.turnTracker.entries.length, 0);
  assert.equal(state.turnTracker.round, 1);

  // clear builder
  state = applyToyEvent(state, buildAddTurnEvent(state.turnTracker, { id: "z", label: "Zed", score: 10 })).state;
  state = applyToyEvent(state, buildClearTurnEvent(state.turnTracker)).state;
  assert.equal(state.turnTracker.entries.length, 0);

  // Fill to cap and ensure 33rd throws / rejects
  let fullTracker = createInitialToysState().turnTracker;
  for (let i = 0; i < TURN_TRACKER_CAP; i += 1) {
    fullTracker = applyToyEvent(
      { ...createInitialToysState(), turnTracker: fullTracker },
      buildAddTurnEvent(fullTracker, { id: `e-${i}`, label: `E${i}`, score: i }),
    ).state.turnTracker;
  }
  assert.equal(fullTracker.entries.length, TURN_TRACKER_CAP);
  assert.throws(() => buildAddTurnEvent(fullTracker, { id: "over", label: "Overflow", score: 1 }), RangeError);
  assert.equal(
    applyToyEvent(
      { ...createInitialToysState(), turnTracker: fullTracker },
      { v: 1, kind: "toy_event", toy: { toy_id: "turn_tracker", action: "add", data: { entry_id: "over", name: "Overflow", initiative: 1 } } },
    ).ok,
    false,
  );
});

test("whiteboard validates bounds (stroke|undo|clear, [0..1] coords, <=128 pts, <=200 strokes, width 1..10, color_slot allowlist)", () => {
  for (const slot of WHITEBOARD_COLOR_SLOTS) {
    const res = validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: {
        toy_id: "whiteboard",
        action: "stroke",
        data: { stroke_id: `s-${slot}`, color_slot: slot, width: WHITEBOARD_MIN_WIDTH, points: [[0, 0], [1, 1]] },
      },
    });
    assert.equal(res.ok, true, `Should accept color_slot=${slot}`);
  }

  // Reject invalid color_slot (including hex colors), action, width, point count, and out-of-range/non-finite coords
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: { toy_id: "whiteboard", action: "stroke", data: { color_slot: "crimson", width: 2, points: [[0, 0], [0.5, 0.5]] } },
    }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: { toy_id: "whiteboard", action: "stroke", data: { color_slot: "#" + "ff0000", width: 2, points: [[0, 0], [0.5, 0.5]] } },
    }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: { toy_id: "whiteboard", action: "erase", data: { stroke_id: "s-1" } },
    }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: { toy_id: "whiteboard", action: "stroke", data: { width: WHITEBOARD_MAX_WIDTH + 1, points: [[0, 0], [1, 1]] } },
    }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: { toy_id: "whiteboard", action: "stroke", data: { width: 0, points: [[0, 0], [1, 1]] } },
    }).ok,
    false,
  );
  const tooManyPts = Array.from({ length: WHITEBOARD_MAX_POINTS + 1 }, (_, i) => [i / (WHITEBOARD_MAX_POINTS + 1), 0.5]);
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: { toy_id: "whiteboard", action: "stroke", data: { width: 3, points: tooManyPts } },
    }).ok,
    false,
  );
  assert.equal(
    validateToyEvent({
      v: 1,
      kind: "toy_event",
      toy: { toy_id: "whiteboard", action: "stroke", data: { width: 3, points: [[0.5, 0.5]] } },
    }).ok,
    false,
  );
  for (const badPt of [[-0.01, 0.5], [1.01, 0.5], [0.5, Number.NaN], [Number.POSITIVE_INFINITY, 0.2], [0.5]]) {
    assert.equal(
      validateToyEvent({
        v: 1,
        kind: "toy_event",
        toy: { toy_id: "whiteboard", action: "stroke", data: { width: 2, points: [[0, 0], badPt] } },
      }).ok,
      false,
    );
  }

  // Reducer caps at 200 strokes, supports undo (pop & by stroke_id), and clear
  let state = createInitialToysState();
  for (let i = 0; i < WHITEBOARD_MAX_STROKES + 5; i += 1) {
    const res = applyToyEvent(state, {
      v: 1,
      kind: "toy_event",
      toy: {
        toy_id: "whiteboard",
        action: "stroke",
        data: { stroke_id: `st-${i}`, color_slot: "accent", width: 2, points: [[0.1, 0.1], [0.9, 0.9]] },
      },
    });
    assert.equal(res.ok, true);
    state = res.state;
  }
  assert.equal(state.whiteboard.strokes.length, WHITEBOARD_MAX_STROKES);
  assert.equal(state.whiteboard.strokes[0].stroke_id, "st-5");

  // Undo last
  state = applyToyEvent(state, {
    v: 1,
    kind: "toy_event",
    toy: { toy_id: "whiteboard", action: "undo", data: {} },
  }).state;
  assert.equal(state.whiteboard.strokes.length, WHITEBOARD_MAX_STROKES - 1);

  // Undo specific stroke_id
  state = applyToyEvent(state, {
    v: 1,
    kind: "toy_event",
    toy: { toy_id: "whiteboard", action: "undo", data: { stroke_id: "st-5" } },
  }).state;
  assert.equal(state.whiteboard.strokes.some((s) => s.stroke_id === "st-5"), false);

  // Clear
  state = applyToyEvent(state, {
    v: 1,
    kind: "toy_event",
    toy: { toy_id: "whiteboard", action: "clear", data: {} },
  }).state;
  assert.equal(state.whiteboard.strokes.length, 0);
});

test("timer enforces 10s..180m and supports canonical start/pause/reset using UTC ends_at_ms", () => {
  assert.equal(createTimerEvent, buildTimerEvent);
  assert.throws(() => buildTimerEvent({ action: "start", durationMs: 9_999 }), RangeError);
  assert.throws(() => buildTimerEvent({ action: "start", durationMs: TIMER_MAX_MS + 1 }), RangeError);
  assert.throws(() => buildTimerEvent({ action: "resume", durationMs: 60_000 }), Error);

  const t0 = 1_760_000_000_000;
  let state = createInitialToysState();
  const startEv = buildTimerEvent({ action: "start", durationMs: 120_000, nowMs: t0 });
  assert.equal(startEv.toy.toy_id, "timer");
  assert.equal(startEv.toy.action, "start");
  assert.equal(startEv.toy.data.ends_at_ms, t0 + 120_000);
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

  // Resume is expressed via canonical action: "start" with remainingMs
  const resumeEv = buildTimerEvent({ action: "start", durationMs: 120_000, remainingMs: 90_000, nowMs: t0 + 50_000 });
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
