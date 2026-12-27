/**
 * Pure declarative Room Toys validators, CSPRNG dice roller, and state reducers.
 *
 * Canonical PROTOCOL.md v0.8 nested envelope:
 *   { v: 1, kind: "toy_event", body: "<summary>", toy: { toy_id, action, data } }
 *
 * SECURITY INVARIANT:
 * - Zero untrusted code execution (no eval, Function, or dynamic handlers).
 * - Strictly allowlists toy IDs: dice_tray, turn_tracker, whiteboard, timer.
 * - Strictly bounds all numeric inputs, array lengths, coordinates, and text fields.
 * - Dice rolls use CSPRNG crypto.getRandomValues with unbiased rejection sampling.
 * - Parses both canonical nested and legacy flat fallback payloads on decode;
 *   all builders emit the canonical nested format.
 */

export const ALLOWED_TOY_IDS = Object.freeze(["dice_tray", "turn_tracker", "whiteboard", "timer"]);
const ALLOWED_TOY_SET = new Set(ALLOWED_TOY_IDS);

export const MIN_DICE_COUNT = 1;
export const MAX_DICE_COUNT = 100;
export const MIN_DICE_SIDES = 2;
export const MAX_DICE_SIDES = 1000;
export const MIN_DICE_MODIFIER = -999;
export const MAX_DICE_MODIFIER = 999;
export const DICE_HISTORY_CAP = 50;

export const TURN_TRACKER_CAP = 32;
export const MIN_TURN_SCORE = -99;
export const MAX_TURN_SCORE = 999;
export const MAX_TURN_ROUND = 10_000;

export const WHITEBOARD_COLOR_SLOTS = Object.freeze([
  "accent",
  "text_primary",
  "success",
  "warning",
  "danger",
]);
const WHITEBOARD_COLOR_SLOT_SET = new Set(WHITEBOARD_COLOR_SLOTS);
export const WHITEBOARD_MAX_POINTS = 128;
export const WHITEBOARD_MAX_STROKES = 200;
export const WHITEBOARD_MIN_WIDTH = 1;
export const WHITEBOARD_MAX_WIDTH = 10;

export const MAX_TOY_LABEL_LEN = 64;
export const MAX_TOY_ID_LEN = 64;
export const MAX_TOY_NOTATION_LEN = 32;
export const MAX_TOY_BODY_LEN = 256;

export const TIMER_MIN_MS = 10_000; // 10 seconds
export const TIMER_MAX_MS = 180 * 60 * 1000; // 180 minutes (10,800,000 ms)
export const TIMER_DEFAULT_MS = 5 * 60 * 1000; // 5 minutes

const DICE_ACTIONS = new Set(["roll", "clear"]);
const TURN_ACTIONS = new Set([
  "add",
  "remove",
  "sort_desc",
  "next",
  "set",
  "start",
  "advance",
  "reset",
  "clear",
]);
const WHITEBOARD_ACTIONS = new Set(["stroke", "undo", "clear"]);
const TIMER_ACTIONS = new Set(["start", "pause", "reset"]);

const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/g;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const FLAT_ENVELOPE_KEYS = new Set(["v", "kind", "body", "toy", "toy_id", "action"]);

function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasForbiddenOwnKey(obj) {
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_KEYS.has(key)) return true;
  }
  return false;
}

function cleanText(value, maxLen) {
  if (typeof value !== "string") return "";
  return value.replace(CONTROL_CHARS_RE, "").trim().slice(0, maxLen);
}

function hasControlChars(value) {
  return typeof value === "string" && /[\u0000-\u001f\u007f]/.test(value);
}

function defaultGetRandomValues(typedArray) {
  if (!globalThis.crypto || typeof globalThis.crypto.getRandomValues !== "function") {
    throw new Error("CSPRNG crypto.getRandomValues is unavailable");
  }
  return globalThis.crypto.getRandomValues(typedArray);
}

function generateToyUuid() {
  if (globalThis.crypto && typeof globalThis.crypto.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  defaultGetRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function rollSingleDie(sides, getRandomValues = defaultGetRandomValues) {
  const maxValid = Math.floor(0x1_0000_0000 / sides) * sides;
  const buf = new Uint32Array(1);
  let value;
  do {
    getRandomValues(buf);
    value = buf[0];
  } while (value >= maxValid);
  return (value % sides) + 1;
}

function wrapCanonicalEvent(toyId, action, data, summaryBody) {
  return {
    v: 1,
    kind: "toy_event",
    body: cleanText(summaryBody, MAX_TOY_BODY_LEN),
    toy: {
      toy_id: toyId,
      action,
      data,
    },
  };
}

function formatDiceSummary(notation, results, total) {
  const rolls = results.slice(0, 12).join(", ");
  const ellipsis = results.length > 12 ? ", …" : "";
  return `Dice ${notation}: [${rolls}${ellipsis}] = ${total}`;
}

function formatTurnSummary(action, data) {
  if (action === "clear" || action === "reset") return "Turn Tracker cleared";
  if (action === "add") return `Turn Tracker: added ${data.label} (${data.score})`;
  if (action === "remove") return "Turn Tracker: removed entry";
  if (action === "sort_desc") return "Turn Tracker: sorted descending";
  if (action === "next" || action === "advance") {
    return data.round !== undefined ? `Turn Tracker: next turn (round ${data.round})` : "Turn Tracker: next turn";
  }
  const count = Array.isArray(data.order) ? data.order.length : 0;
  return `Turn Tracker (${count} entries, round ${data.round ?? 1})`;
}

function formatWhiteboardSummary(action, data) {
  if (action === "clear") return "Whiteboard cleared";
  if (action === "undo") return "Whiteboard: undo last stroke";
  const count = Array.isArray(data.points) ? data.points.length : 0;
  return `Whiteboard: stroke (${count} pts)`;
}

function formatTimerSummary(action, data) {
  if (action === "reset") return `Timer reset (${formatTimerMs(data.duration_ms)})`;
  return `Timer ${action}: ${formatTimerMs(data.remaining_ms)}`;
}

/**
 * Format a dice notation string such as "2d6+3", "1d20", or "3d8-1".
 */
export function formatDiceNotation(count, sides, modifier = 0) {
  if (modifier > 0) return `${count}d${sides}+${modifier}`;
  if (modifier < 0) return `${count}d${sides}${modifier}`;
  return `${count}d${sides}`;
}

/**
 * Build a fresh initial state object for a channel's Room Toys mini-panel.
 */
export function createInitialToysState() {
  return {
    diceHistory: [],
    turnTracker: {
      trackerId: null,
      entries: [],
      activeIndex: 0,
      round: 1,
    },
    whiteboard: {
      boardId: null,
      strokes: [],
    },
    timer: {
      timerId: null,
      durationMs: TIMER_DEFAULT_MS,
      remainingMs: TIMER_DEFAULT_MS,
      status: "idle", // "idle" | "running" | "paused" | "done"
      endsAtMs: null,
    },
  };
}

/**
 * Roll dice using CSPRNG crypto.getRandomValues (unbiased rejection sampling).
 * Returns a canonical nested ``toy_event`` payload.
 */
export function rollDice({
  count = 1,
  sides = 6,
  modifier = 0,
  rollId = null,
  nowMs = Date.now(),
  getRandomValues = null,
} = {}) {
  if (!Number.isInteger(count) || count < MIN_DICE_COUNT || count > MAX_DICE_COUNT) {
    throw new RangeError(`Dice count must be an integer between ${MIN_DICE_COUNT} and ${MAX_DICE_COUNT}`);
  }
  if (!Number.isInteger(sides) || sides < MIN_DICE_SIDES || sides > MAX_DICE_SIDES) {
    throw new RangeError(`Dice sides must be an integer between ${MIN_DICE_SIDES} and ${MAX_DICE_SIDES}`);
  }
  if (!Number.isInteger(modifier) || modifier < MIN_DICE_MODIFIER || modifier > MAX_DICE_MODIFIER) {
    throw new RangeError(`Dice modifier must be an integer between ${MIN_DICE_MODIFIER} and ${MAX_DICE_MODIFIER}`);
  }
  const rng = getRandomValues ?? defaultGetRandomValues;
  const results = new Array(count);
  let sum = 0;
  for (let i = 0; i < count; i += 1) {
    const rolled = rollSingleDie(sides, rng);
    results[i] = rolled;
    sum += rolled;
  }
  const total = sum + modifier;
  const notation = formatDiceNotation(count, sides, modifier);
  const data = {
    roll_id: rollId ? cleanText(String(rollId), MAX_TOY_ID_LEN) : generateToyUuid(),
    notation,
    count,
    sides,
    results,
    modifier,
    total,
    ts_ms: Number.isFinite(nowMs) ? Math.floor(nowMs) : Date.now(),
  };
  return wrapCanonicalEvent("dice_tray", "roll", data, formatDiceSummary(notation, results, total));
}

export const createDiceRollEvent = rollDice;

function validateDiceTrayEvent(action, data, bodyText) {
  if (!DICE_ACTIONS.has(action)) {
    return { ok: false, error: "dice_tray action must be roll or clear" };
  }
  if (action === "clear") {
    const summary = bodyText || "Dice Tray cleared";
    return { ok: true, event: wrapCanonicalEvent("dice_tray", "clear", {}, summary) };
  }

  const results = data.results;
  if (!Array.isArray(results) || results.length < MIN_DICE_COUNT || results.length > MAX_DICE_COUNT) {
    return { ok: false, error: `dice_tray results must contain ${MIN_DICE_COUNT}..${MAX_DICE_COUNT} values` };
  }

  let count = results.length;
  if (data.count !== undefined) {
    if (!Number.isInteger(data.count) || data.count < MIN_DICE_COUNT || data.count > MAX_DICE_COUNT) {
      return { ok: false, error: `dice_tray count must be an integer in ${MIN_DICE_COUNT}..${MAX_DICE_COUNT}` };
    }
    if (data.count !== results.length) {
      return { ok: false, error: "dice_tray count does not match results length" };
    }
    count = data.count;
  }

  let sides = null;
  if (data.sides !== undefined) {
    if (!Number.isInteger(data.sides) || data.sides < MIN_DICE_SIDES || data.sides > MAX_DICE_SIDES) {
      return { ok: false, error: `dice_tray sides must be an integer in ${MIN_DICE_SIDES}..${MAX_DICE_SIDES}` };
    }
    sides = data.sides;
  }

  const maxAllowedFace = sides ?? MAX_DICE_SIDES;
  const normalizedResults = [];
  let sum = 0;
  for (const val of results) {
    if (!Number.isInteger(val) || val < 1 || val > maxAllowedFace) {
      return { ok: false, error: `dice_tray result out of range (1..${maxAllowedFace})` };
    }
    normalizedResults.push(val);
    sum += val;
  }

  const modifier = data.modifier === undefined ? 0 : data.modifier;
  if (!Number.isInteger(modifier) || modifier < MIN_DICE_MODIFIER || modifier > MAX_DICE_MODIFIER) {
    return {
      ok: false,
      error: `dice_tray modifier must be an integer in ${MIN_DICE_MODIFIER}..${MAX_DICE_MODIFIER}`,
    };
  }

  const computedTotal = sum + modifier;
  if (data.total !== undefined && data.total !== computedTotal) {
    return { ok: false, error: "dice_tray total does not match sum(results) + modifier" };
  }

  let notation = sides !== null ? formatDiceNotation(count, sides, modifier) : `${count}d?`;
  if (data.notation !== undefined) {
    if (
      typeof data.notation !== "string" ||
      hasControlChars(data.notation) ||
      data.notation.length > MAX_TOY_NOTATION_LEN
    ) {
      return { ok: false, error: "dice_tray notation is invalid" };
    }
    notation = data.notation.trim();
  }

  const rollId = data.roll_id !== undefined ? cleanText(String(data.roll_id), MAX_TOY_ID_LEN) : generateToyUuid();
  if (!rollId) {
    return { ok: false, error: "dice_tray roll_id is invalid" };
  }

  const tsMs =
    data.ts_ms !== undefined && Number.isFinite(data.ts_ms) && data.ts_ms >= 0
      ? Math.floor(data.ts_ms)
      : Date.now();

  const normalizedData = {
    roll_id: rollId,
    notation,
    count,
    ...(sides !== null ? { sides } : {}),
    results: normalizedResults,
    modifier,
    total: computedTotal,
    ts_ms: tsMs,
  };
  const summary = bodyText || formatDiceSummary(notation, normalizedResults, computedTotal);
  return { ok: true, event: wrapCanonicalEvent("dice_tray", "roll", normalizedData, summary) };
}

function normalizeTurnEntry(entry) {
  if (!isPlainObject(entry)) {
    return { ok: false, error: "turn_tracker entry must be a plain object" };
  }
  const rawId = entry.id ?? entry.entry_id;
  const id = typeof rawId === "string" || typeof rawId === "number" ? cleanText(String(rawId), MAX_TOY_ID_LEN) : "";
  if (!id || FORBIDDEN_KEYS.has(id)) {
    return { ok: false, error: "turn_tracker entry id is invalid" };
  }
  const rawLabel = entry.label ?? entry.name;
  const label = cleanText(rawLabel, MAX_TOY_LABEL_LEN);
  if (!label) {
    return { ok: false, error: "turn_tracker entry label is required" };
  }
  const rawScore = entry.score ?? entry.initiative;
  if (
    typeof rawScore !== "number" ||
    !Number.isFinite(rawScore) ||
    rawScore < MIN_TURN_SCORE ||
    rawScore > MAX_TURN_SCORE
  ) {
    return {
      ok: false,
      error: `turn_tracker entry score must be a finite number in ${MIN_TURN_SCORE}..${MAX_TURN_SCORE}`,
    };
  }
  return { ok: true, entry: { id, label, score: rawScore } };
}

function validateTurnTrackerEvent(action, data, bodyText) {
  if (!TURN_ACTIONS.has(action)) {
    return {
      ok: false,
      error: "turn_tracker action must be add, remove, sort_desc, next, set, start, advance, reset, or clear",
    };
  }

  const trackerId =
    data.tracker_id !== undefined ? cleanText(String(data.tracker_id), MAX_TOY_ID_LEN) : "default";
  if (!trackerId) {
    return { ok: false, error: "turn_tracker tracker_id is invalid" };
  }

  if (action === "add") {
    const candidate = isPlainObject(data.entry) ? data.entry : data;
    const rawId = candidate.id ?? candidate.entry_id;
    const withId =
      rawId === undefined
        ? { ...candidate, id: generateToyUuid().slice(0, 8) }
        : candidate;
    const parsed = normalizeTurnEntry(withId);
    if (!parsed.ok) return parsed;
    const normalizedData = { tracker_id: trackerId, ...parsed.entry };
    const summary = bodyText || formatTurnSummary("add", normalizedData);
    return { ok: true, event: wrapCanonicalEvent("turn_tracker", "add", normalizedData, summary) };
  }

  if (action === "remove") {
    const rawId = data.id ?? data.entry_id;
    const id = typeof rawId === "string" || typeof rawId === "number" ? cleanText(String(rawId), MAX_TOY_ID_LEN) : "";
    if (!id || FORBIDDEN_KEYS.has(id)) {
      return { ok: false, error: "turn_tracker remove requires a valid entry id" };
    }
    const normalizedData = { tracker_id: trackerId, id };
    const summary = bodyText || formatTurnSummary("remove", normalizedData);
    return { ok: true, event: wrapCanonicalEvent("turn_tracker", "remove", normalizedData, summary) };
  }

  if (action === "sort_desc") {
    const normalizedData = { tracker_id: trackerId };
    const summary = bodyText || formatTurnSummary("sort_desc", normalizedData);
    return { ok: true, event: wrapCanonicalEvent("turn_tracker", "sort_desc", normalizedData, summary) };
  }

  if (action === "reset" || action === "clear") {
    const normalizedData = { tracker_id: trackerId, order: [], active_index: 0, round: 1 };
    const summary = bodyText || formatTurnSummary(action, normalizedData);
    return { ok: true, event: wrapCanonicalEvent("turn_tracker", action, normalizedData, summary) };
  }

  // "set" | "start" | "next" | "advance"
  const rawOrder = data.order ?? data.entries;
  let normalizedOrder = undefined;
  if (rawOrder !== undefined) {
    if (!Array.isArray(rawOrder) || rawOrder.length > TURN_TRACKER_CAP) {
      return { ok: false, error: `turn_tracker order must be an array of at most ${TURN_TRACKER_CAP} entries` };
    }
    const seenIds = new Set();
    normalizedOrder = [];
    for (const rawEntry of rawOrder) {
      const parsed = normalizeTurnEntry(rawEntry);
      if (!parsed.ok) return parsed;
      if (seenIds.has(parsed.entry.id)) {
        return { ok: false, error: "turn_tracker duplicate entry id" };
      }
      seenIds.add(parsed.entry.id);
      normalizedOrder.push(parsed.entry);
    }
  }

  const hasActiveIndex = data.active_index !== undefined;
  let activeIndex = 0;
  if (hasActiveIndex) {
    if (!Number.isInteger(data.active_index) || data.active_index < 0 || data.active_index >= TURN_TRACKER_CAP) {
      return { ok: false, error: "turn_tracker active_index out of bounds" };
    }
    if (normalizedOrder && normalizedOrder.length > 0 && data.active_index >= normalizedOrder.length) {
      return { ok: false, error: "turn_tracker active_index exceeds order length" };
    }
    activeIndex = data.active_index;
  }

  const hasRound = data.round !== undefined;
  let round = 1;
  if (hasRound) {
    if (!Number.isInteger(data.round) || data.round < 1 || data.round > MAX_TURN_ROUND) {
      return { ok: false, error: "turn_tracker round out of bounds" };
    }
    round = data.round;
  }

  const isStep = action === "next" || action === "advance";
  const normalizedData = {
    tracker_id: trackerId,
    ...(normalizedOrder !== undefined ? { order: normalizedOrder } : {}),
    ...(!isStep || hasActiveIndex ? { active_index: activeIndex } : {}),
    ...(!isStep || hasRound ? { round } : {}),
  };
  const summary = bodyText || formatTurnSummary(action, normalizedData);
  return { ok: true, event: wrapCanonicalEvent("turn_tracker", action, normalizedData, summary) };
}

function validateWhiteboardEvent(action, data, bodyText) {
  if (!WHITEBOARD_ACTIONS.has(action)) {
    return { ok: false, error: "whiteboard action must be stroke, undo, or clear" };
  }

  const boardId =
    data.board_id !== undefined ? cleanText(String(data.board_id), MAX_TOY_ID_LEN) : "default";
  if (!boardId) {
    return { ok: false, error: "whiteboard board_id is invalid" };
  }

  if (action === "clear") {
    const normalizedData = { board_id: boardId };
    const summary = bodyText || formatWhiteboardSummary("clear", normalizedData);
    return { ok: true, event: wrapCanonicalEvent("whiteboard", "clear", normalizedData, summary) };
  }

  if (action === "undo") {
    const hasStrokeId = data.stroke_id !== undefined && data.stroke_id !== null;
    let strokeId = undefined;
    if (hasStrokeId) {
      strokeId = cleanText(String(data.stroke_id), MAX_TOY_ID_LEN);
      if (!strokeId) {
        return { ok: false, error: "whiteboard stroke_id is invalid" };
      }
    }
    const normalizedData = {
      board_id: boardId,
      ...(strokeId !== undefined ? { stroke_id: strokeId } : {}),
    };
    const summary = bodyText || formatWhiteboardSummary("undo", normalizedData);
    return { ok: true, event: wrapCanonicalEvent("whiteboard", "undo", normalizedData, summary) };
  }

  // "stroke"
  const strokeId =
    data.stroke_id !== undefined ? cleanText(String(data.stroke_id), MAX_TOY_ID_LEN) : generateToyUuid();
  if (!strokeId) {
    return { ok: false, error: "whiteboard stroke_id is invalid" };
  }

  const colorSlot = data.color_slot === undefined ? "accent" : data.color_slot;
  if (typeof colorSlot !== "string" || !WHITEBOARD_COLOR_SLOT_SET.has(colorSlot)) {
    return {
      ok: false,
      error: `whiteboard color_slot must be one of ${WHITEBOARD_COLOR_SLOTS.join(", ")}`,
    };
  }

  const width = data.width === undefined ? 3 : data.width;
  if (
    typeof width !== "number" ||
    !Number.isFinite(width) ||
    width < WHITEBOARD_MIN_WIDTH ||
    width > WHITEBOARD_MAX_WIDTH
  ) {
    return {
      ok: false,
      error: `whiteboard width must be a finite number in ${WHITEBOARD_MIN_WIDTH}..${WHITEBOARD_MAX_WIDTH}`,
    };
  }

  const rawPoints = data.points;
  if (!Array.isArray(rawPoints) || rawPoints.length < 2 || rawPoints.length > WHITEBOARD_MAX_POINTS) {
    return {
      ok: false,
      error: `whiteboard points must be an array of 2..${WHITEBOARD_MAX_POINTS} [x, y] pairs`,
    };
  }
  const normalizedPoints = [];
  for (const pt of rawPoints) {
    if (!Array.isArray(pt) || pt.length !== 2) {
      return { ok: false, error: "whiteboard point must be an [x, y] pair" };
    }
    const [x, y] = pt;
    if (
      typeof x !== "number" ||
      typeof y !== "number" ||
      !Number.isFinite(x) ||
      !Number.isFinite(y) ||
      x < 0 ||
      x > 1 ||
      y < 0 ||
      y > 1
    ) {
      return { ok: false, error: "whiteboard point coordinates must be finite numbers in [0..1]" };
    }
    normalizedPoints.push([x, y]);
  }

  const normalizedData = {
    board_id: boardId,
    stroke_id: strokeId,
    color_slot: colorSlot,
    width,
    points: normalizedPoints,
  };
  const summary = bodyText || formatWhiteboardSummary("stroke", normalizedData);
  return { ok: true, event: wrapCanonicalEvent("whiteboard", "stroke", normalizedData, summary) };
}

function parseUtcEndsAtMs(data) {
  if (data.ends_at_ms !== undefined && data.ends_at_ms !== null) {
    if (data.ends_at_ms === 0) {
      return { ok: true, value: null };
    }
    if (!Number.isInteger(data.ends_at_ms) || data.ends_at_ms < 0) {
      return { ok: false, error: "timer ends_at_ms must be a non-negative UTC epoch integer or null" };
    }
    return { ok: true, value: data.ends_at_ms };
  }
  if (data.ends_at !== undefined && data.ends_at !== null) {
    if (typeof data.ends_at !== "string") {
      return { ok: false, error: "timer ends_at must be an ISO-8601 UTC string or null" };
    }
    const parsed = Date.parse(data.ends_at);
    if (!Number.isFinite(parsed) || parsed <= 0) {
      return { ok: false, error: "timer ends_at is not a valid ISO-8601 timestamp" };
    }
    return { ok: true, value: Math.floor(parsed) };
  }
  return { ok: true, value: null };
}

function validateTimerEvent(action, data, bodyText) {
  if (!TIMER_ACTIONS.has(action)) {
    return { ok: false, error: "timer action must be start, pause, or reset" };
  }

  const durationMs = data.duration_ms;
  if (!Number.isInteger(durationMs) || durationMs < TIMER_MIN_MS || durationMs > TIMER_MAX_MS) {
    return {
      ok: false,
      error: `timer duration_ms must be an integer in ${TIMER_MIN_MS}..${TIMER_MAX_MS} (10s..180m)`,
    };
  }

  const remainingMs = data.remaining_ms === undefined ? durationMs : data.remaining_ms;
  if (!Number.isInteger(remainingMs) || remainingMs < 0 || remainingMs > durationMs) {
    return { ok: false, error: "timer remaining_ms must be an integer between 0 and duration_ms" };
  }

  const endsAtParsed = parseUtcEndsAtMs(data);
  if (!endsAtParsed.ok) return endsAtParsed;

  const timerId = data.timer_id !== undefined ? cleanText(String(data.timer_id), MAX_TOY_ID_LEN) : "default";
  if (!timerId) {
    return { ok: false, error: "timer timer_id is invalid" };
  }

  const normalizedData = {
    timer_id: timerId,
    duration_ms: durationMs,
    remaining_ms: remainingMs,
    ends_at_ms: endsAtParsed.value,
  };
  const summary = bodyText || formatTimerSummary(action, normalizedData);
  return { ok: true, event: wrapCanonicalEvent("timer", action, normalizedData, summary) };
}

function extractToyEnvelope(raw) {
  if (isPlainObject(raw.toy)) {
    if (hasForbiddenOwnKey(raw.toy)) {
      return { ok: false, error: "toy_event contains forbidden key" };
    }
    const toyId = raw.toy.toy_id;
    const action = raw.toy.action;
    const data = raw.toy.data === undefined ? {} : raw.toy.data;
    if (typeof action !== "string" || FORBIDDEN_KEYS.has(action)) {
      return { ok: false, error: "toy_event toy.action must be a valid string" };
    }
    if (!isPlainObject(data) || hasForbiddenOwnKey(data)) {
      return { ok: false, error: "toy_event toy.data must be a safe plain object" };
    }
    return { ok: true, toyId, action, data };
  }

  if (typeof raw.toy === "string" || (raw.toy === undefined && typeof raw.toy_id === "string")) {
    const toyId = typeof raw.toy === "string" ? raw.toy : raw.toy_id;
    const defaultAction = toyId === "dice_tray" ? "roll" : "";
    const action = raw.action === undefined ? defaultAction : raw.action;
    if (typeof action !== "string" || FORBIDDEN_KEYS.has(action)) {
      return { ok: false, error: "toy_event action must be a valid string" };
    }
    const data = {};
    for (const [key, value] of Object.entries(raw)) {
      if (FORBIDDEN_KEYS.has(key)) {
        return { ok: false, error: "toy_event contains forbidden key" };
      }
      if (!FLAT_ENVELOPE_KEYS.has(key)) {
        data[key] = value;
      }
    }
    return { ok: true, toyId, action, data };
  }

  return { ok: false, error: "toy_event must provide a toy object or toy_id string" };
}

/**
 * Strictly validate an untrusted decrypted ``toy_event`` payload.
 * Accepts both canonical nested ``{ toy: { toy_id, action, data } }`` and flat
 * fallback ``{ toy: "<toy_id>", ... }`` formats. Always returns a canonical
 * nested event on success. Never throws.
 */
export function validateToyEvent(raw) {
  if (!isPlainObject(raw)) {
    return { ok: false, error: "toy_event must be a plain object" };
  }
  if (hasForbiddenOwnKey(raw)) {
    return { ok: false, error: "toy_event contains forbidden key" };
  }
  if (raw.kind !== "toy_event") {
    return { ok: false, error: "toy_event kind must be 'toy_event'" };
  }
  if (raw.v !== undefined && raw.v !== 1) {
    return { ok: false, error: "Unsupported toy_event version" };
  }

  const extracted = extractToyEnvelope(raw);
  if (!extracted.ok) return extracted;

  const { toyId, action, data } = extracted;
  if (typeof toyId !== "string" || FORBIDDEN_KEYS.has(toyId) || !ALLOWED_TOY_SET.has(toyId)) {
    return { ok: false, error: `Invalid or unsupported toy_id: ${String(toyId)}` };
  }

  const bodyText = typeof raw.body === "string" ? cleanText(raw.body, MAX_TOY_BODY_LEN) : "";

  if (toyId === "dice_tray") return validateDiceTrayEvent(action, data, bodyText);
  if (toyId === "turn_tracker") return validateTurnTrackerEvent(action, data, bodyText);
  if (toyId === "whiteboard") return validateWhiteboardEvent(action, data, bodyText);
  if (toyId === "timer") return validateTimerEvent(action, data, bodyText);
  return { ok: false, error: "Unsupported toy_id" };
}

function sortTurnEntriesDesc(entries) {
  return [...entries].sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    return a.label.localeCompare(b.label) || a.id.localeCompare(b.id);
  });
}

function hasRawRemainingMs(rawEvent) {
  if (!isPlainObject(rawEvent)) return false;
  if (isPlainObject(rawEvent.toy) && isPlainObject(rawEvent.toy.data)) {
    return rawEvent.toy.data.remaining_ms !== undefined;
  }
  return rawEvent.remaining_ms !== undefined;
}

/**
 * Pure state reducer applying a validated ``toy_event`` to a channel's toys state.
 * Never mutates the input state.
 */
export function applyToyEvent(state, rawEvent, nowMs = Date.now()) {
  const checked = validateToyEvent(rawEvent);
  if (!checked.ok) {
    return { ok: false, state, event: null, error: checked.error };
  }
  const event = checked.event;
  const { toy_id: toyId, action, data } = event.toy;
  const base = state ?? createInitialToysState();

  if (toyId === "dice_tray") {
    if (action === "clear") {
      return {
        ok: true,
        event,
        error: null,
        state: {
          ...base,
          diceHistory: [],
        },
      };
    }
    const nextHistory = [...base.diceHistory, event];
    const capped =
      nextHistory.length > DICE_HISTORY_CAP
        ? nextHistory.slice(nextHistory.length - DICE_HISTORY_CAP)
        : nextHistory;
    return {
      ok: true,
      event,
      error: null,
      state: {
        ...base,
        diceHistory: capped,
      },
    };
  }

  if (toyId === "whiteboard") {
    const prevWb = base.whiteboard ?? { boardId: null, strokes: [] };
    if (action === "clear") {
      return {
        ok: true,
        event,
        error: null,
        state: {
          ...base,
          whiteboard: {
            boardId: data.board_id,
            strokes: [],
          },
        },
      };
    }
    if (action === "undo") {
      let nextStrokes;
      if (data.stroke_id) {
        const idx = prevWb.strokes.findIndex((s) => s.stroke_id === data.stroke_id);
        nextStrokes =
          idx >= 0
            ? [...prevWb.strokes.slice(0, idx), ...prevWb.strokes.slice(idx + 1)]
            : prevWb.strokes;
      } else {
        nextStrokes = prevWb.strokes.slice(0, Math.max(0, prevWb.strokes.length - 1));
      }
      return {
        ok: true,
        event,
        error: null,
        state: {
          ...base,
          whiteboard: {
            boardId: data.board_id,
            strokes: nextStrokes,
          },
        },
      };
    }
    // "stroke"
    const nextStrokes = [
      ...prevWb.strokes,
      {
        stroke_id: data.stroke_id,
        color_slot: data.color_slot,
        width: data.width,
        points: data.points,
      },
    ];
    const cappedStrokes =
      nextStrokes.length > WHITEBOARD_MAX_STROKES
        ? nextStrokes.slice(nextStrokes.length - WHITEBOARD_MAX_STROKES)
        : nextStrokes;
    return {
      ok: true,
      event,
      error: null,
      state: {
        ...base,
        whiteboard: {
          boardId: data.board_id,
          strokes: cappedStrokes,
        },
      },
    };
  }

  if (toyId === "turn_tracker") {
    const prev = base.turnTracker;
    if (action === "reset" || action === "clear") {
      return {
        ok: true,
        event,
        error: null,
        state: {
          ...base,
          turnTracker: {
            trackerId: data.tracker_id,
            entries: [],
            activeIndex: 0,
            round: 1,
          },
        },
      };
    }
    if (action === "add") {
      const existingIdx = prev.entries.findIndex((e) => e.id === data.id);
      if (existingIdx < 0 && prev.entries.length >= TURN_TRACKER_CAP) {
        return {
          ok: false,
          state,
          event: null,
          error: `Turn tracker is full (max ${TURN_TRACKER_CAP} entries)`,
        };
      }
      const nextEntry = { id: data.id, label: data.label, score: data.score };
      const updated =
        existingIdx >= 0
          ? prev.entries.map((e, i) => (i === existingIdx ? nextEntry : e))
          : [...prev.entries, nextEntry];
      const sorted = sortTurnEntriesDesc(updated).slice(0, TURN_TRACKER_CAP);
      const activeIndex = sorted.length > 0 ? Math.min(prev.activeIndex, sorted.length - 1) : 0;
      return {
        ok: true,
        event,
        error: null,
        state: {
          ...base,
          turnTracker: {
            trackerId: data.tracker_id,
            entries: sorted,
            activeIndex,
            round: prev.round,
          },
        },
      };
    }
    if (action === "remove") {
      const filtered = prev.entries.filter((e) => e.id !== data.id);
      const activeIndex = filtered.length > 0 ? Math.min(prev.activeIndex, filtered.length - 1) : 0;
      return {
        ok: true,
        event,
        error: null,
        state: {
          ...base,
          turnTracker: {
            trackerId: data.tracker_id,
            entries: filtered,
            activeIndex,
            round: prev.round,
          },
        },
      };
    }
    if (action === "sort_desc") {
      const sorted = sortTurnEntriesDesc(prev.entries);
      return {
        ok: true,
        event,
        error: null,
        state: {
          ...base,
          turnTracker: {
            trackerId: data.tracker_id,
            entries: sorted,
            activeIndex: 0,
            round: prev.round,
          },
        },
      };
    }
    if (action === "next" || action === "advance") {
      const entries = data.order ? sortTurnEntriesDesc(data.order) : prev.entries;
      if (!entries.length) {
        return {
          ok: true,
          event,
          error: null,
          state: {
            ...base,
            turnTracker: { trackerId: data.tracker_id, entries: [], activeIndex: 0, round: 1 },
          },
        };
      }
      let nextIdx;
      let nextRound;
      if (data.active_index !== undefined) {
        nextIdx = Math.min(data.active_index, entries.length - 1);
        nextRound =
          data.round !== undefined
            ? data.round
            : nextIdx === 0 && prev.activeIndex !== 0
              ? Math.min(MAX_TURN_ROUND, prev.round + 1)
              : prev.round;
      } else {
        nextIdx = prev.activeIndex + 1;
        nextRound = prev.round;
        if (nextIdx >= entries.length) {
          nextIdx = 0;
          nextRound = Math.min(MAX_TURN_ROUND, prev.round + 1);
        }
        if (data.round !== undefined) {
          nextRound = data.round;
        }
      }
      return {
        ok: true,
        event,
        error: null,
        state: {
          ...base,
          turnTracker: {
            trackerId: data.tracker_id,
            entries,
            activeIndex: nextIdx,
            round: nextRound,
          },
        },
      };
    }
    // "start" | "set"
    const sorted = sortTurnEntriesDesc(data.order ?? prev.entries).slice(0, TURN_TRACKER_CAP);
    const activeIndex = sorted.length > 0 ? Math.min(data.active_index ?? 0, sorted.length - 1) : 0;
    return {
      ok: true,
      event,
      error: null,
      state: {
        ...base,
        turnTracker: {
          trackerId: data.tracker_id,
          entries: sorted,
          activeIndex,
          round: data.round ?? 1,
        },
      },
    };
  }

  // timer
  const prevTimer = base.timer;
  if (action === "reset") {
    return {
      ok: true,
      event,
      error: null,
      state: {
        ...base,
        timer: {
          timerId: data.timer_id,
          durationMs: data.duration_ms,
          remainingMs: data.duration_ms,
          status: "idle",
          endsAtMs: null,
        },
      },
    };
  }
  if (action === "pause") {
    const remaining = hasRawRemainingMs(rawEvent)
      ? data.remaining_ms
      : computeTimerRemainingMs(prevTimer, nowMs);
    const clampedRemaining = Math.max(0, Math.min(data.duration_ms, remaining));
    return {
      ok: true,
      event,
      error: null,
      state: {
        ...base,
        timer: {
          timerId: data.timer_id,
          durationMs: data.duration_ms,
          remainingMs: clampedRemaining,
          status: "paused",
          endsAtMs: null,
        },
      },
    };
  }
  // "start"
  const remaining = data.remaining_ms;
  const endsAtMs = data.ends_at_ms !== null ? data.ends_at_ms : Math.floor(nowMs) + remaining;
  return {
    ok: true,
    event,
    error: null,
    state: {
      ...base,
      timer: {
        timerId: data.timer_id,
        durationMs: data.duration_ms,
        remainingMs: remaining,
        status: remaining === 0 ? "done" : "running",
        endsAtMs,
      },
    },
  };
}

/**
 * Generic canonical nested ``turn_tracker`` event builder.
 */
export function createTurnEvent({
  action = "set",
  trackerId = "default",
  order = undefined,
  id = undefined,
  label = undefined,
  score = undefined,
  activeIndex = undefined,
  round = undefined,
} = {}) {
  const data = { tracker_id: cleanText(String(trackerId), MAX_TOY_ID_LEN) || "default" };
  if (order !== undefined) data.order = order;
  if (id !== undefined && id !== null) data.id = id;
  if (label !== undefined && label !== null) data.label = label;
  if (score !== undefined && score !== null) data.score = score;
  if (activeIndex !== undefined) data.active_index = activeIndex;
  if (round !== undefined) data.round = round;
  const checked = validateTurnTrackerEvent(action, data, "");
  if (!checked.ok) {
    throw new RangeError(checked.error);
  }
  return checked.event;
}

/**
 * Build a canonical nested ``turn_tracker`` ``set`` event adding a participant (capped at 32, sorted desc).
 */
export function buildAddTurnEvent(tracker, { label, score = 0, id = null } = {}) {
  const currentEntries = Array.isArray(tracker?.entries) ? tracker.entries : [];
  if (currentEntries.length >= TURN_TRACKER_CAP) {
    throw new RangeError(`Turn tracker is full (max ${TURN_TRACKER_CAP} entries)`);
  }
  const cleanLabel = cleanText(String(label ?? ""), MAX_TOY_LABEL_LEN);
  if (!cleanLabel) {
    throw new Error("Turn entry label is required");
  }
  const numScore = Number(score);
  if (!Number.isFinite(numScore) || numScore < MIN_TURN_SCORE || numScore > MAX_TURN_SCORE) {
    throw new RangeError(`Turn score must be a finite number in ${MIN_TURN_SCORE}..${MAX_TURN_SCORE}`);
  }
  const entryId = id ? cleanText(String(id), MAX_TOY_ID_LEN) : generateToyUuid();
  const nextOrder = sortTurnEntriesDesc([
    ...currentEntries,
    { id: entryId, label: cleanLabel, score: numScore },
  ]);
  return createTurnEvent({
    action: "set",
    trackerId: tracker?.trackerId || "default",
    order: nextOrder,
    activeIndex: Math.min(tracker?.activeIndex ?? 0, nextOrder.length - 1),
    round: tracker?.round ?? 1,
  });
}

/**
 * Build a canonical nested ``turn_tracker`` ``next`` event.
 */
export function buildAdvanceTurnEvent(tracker) {
  return createTurnEvent({
    action: "next",
    trackerId: tracker?.trackerId || "default",
  });
}

/**
 * Build a canonical nested ``turn_tracker`` ``clear`` event.
 */
export function buildClearTurnEvent(tracker) {
  return createTurnEvent({
    action: "clear",
    trackerId: tracker?.trackerId || "default",
  });
}

/**
 * Build a canonical nested ``timer`` ``toy_event`` with UTC ``ends_at_ms``.
 */
export function buildTimerEvent({
  action = "start",
  durationMs = TIMER_DEFAULT_MS,
  remainingMs = undefined,
  endsAtMs = undefined,
  timerId = "default",
  nowMs = Date.now(),
} = {}) {
  if (!TIMER_ACTIONS.has(action)) {
    throw new Error(`Invalid timer action: ${String(action)}`);
  }
  if (!Number.isInteger(durationMs) || durationMs < TIMER_MIN_MS || durationMs > TIMER_MAX_MS) {
    throw new RangeError(`Timer duration must be ${TIMER_MIN_MS}..${TIMER_MAX_MS} ms (10s..180m)`);
  }
  const rem =
    remainingMs !== undefined
      ? Math.max(0, Math.min(durationMs, Math.floor(remainingMs)))
      : durationMs;
  const resolvedEndsAt =
    action === "start"
      ? (endsAtMs !== undefined && endsAtMs !== null ? Math.floor(endsAtMs) : Math.floor(nowMs) + rem)
      : null;

  const data = {
    timer_id: cleanText(String(timerId), MAX_TOY_ID_LEN) || "default",
    duration_ms: durationMs,
    remaining_ms: rem,
    ends_at_ms: resolvedEndsAt,
  };
  return wrapCanonicalEvent("timer", action, data, formatTimerSummary(action, data));
}

export const createTimerEvent = buildTimerEvent;

/**
 * Compute remaining milliseconds for a timer from UTC ``endsAtMs`` when running.
 */
export function computeTimerRemainingMs(timer, nowMs = Date.now()) {
  if (!timer) return 0;
  if (timer.status === "running" && Number.isFinite(timer.endsAtMs)) {
    return Math.max(0, timer.endsAtMs - Math.floor(nowMs));
  }
  return Math.max(0, Math.floor(timer.remainingMs ?? 0));
}

/**
 * Format milliseconds as ``MM:SS`` or ``H:MM:SS``.
 */
export function formatTimerMs(ms) {
  const totalSec = Math.max(0, Math.ceil((Number.isFinite(ms) ? ms : 0) / 1000));
  const hours = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  const mm = String(mins).padStart(2, "0");
  const ss = String(secs).padStart(2, "0");
  return hours > 0 ? `${hours}:${mm}:${ss}` : `${mm}:${ss}`;
}

/**
 * Format a compact human-readable one-line summary for a ``toy_event`` message badge/card.
 */
export function summarizeToyEvent(event) {
  const checked = validateToyEvent(event);
  if (!checked.ok) return "Invalid toy payload";
  const { toy_id: toyId, action, data } = checked.event.toy;
  if (toyId === "dice_tray") {
    if (action === "clear") return "Dice Tray cleared";
    return formatDiceSummary(data.notation, data.results, data.total);
  }
  if (toyId === "turn_tracker") {
    return formatTurnSummary(action, data);
  }
  if (toyId === "whiteboard") {
    return formatWhiteboardSummary(action, data);
  }
  if (toyId === "timer") {
    return formatTimerSummary(action, data);
  }
  return "Room Toy event";
}
