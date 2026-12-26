/**
 * Pure declarative Room Toys validators, CSPRNG dice roller, and state reducers.
 *
 * SECURITY INVARIANT:
 * - Zero untrusted code execution (no eval, Function, or dynamic handlers).
 * - Strictly allowlists toy IDs: dice_tray, turn_tracker, timer.
 * - Strictly bounds all numeric inputs, array lengths, and text fields.
 * - Dice rolls use CSPRNG crypto.getRandomValues with unbiased rejection sampling.
 */

export const ALLOWED_TOY_IDS = Object.freeze(["dice_tray", "turn_tracker", "timer"]);
const ALLOWED_TOY_SET = new Set(ALLOWED_TOY_IDS);

export const MIN_DICE_COUNT = 1;
export const MAX_DICE_COUNT = 100;
export const MIN_DICE_SIDES = 2;
export const MAX_DICE_SIDES = 1000;
export const MAX_DICE_MODIFIER = 10_000;
export const DICE_HISTORY_CAP = 50;

export const TURN_TRACKER_CAP = 32;
export const MAX_TURN_ROUND = 10_000;
export const MAX_TOY_LABEL_LEN = 64;
export const MAX_TOY_ID_LEN = 64;
export const MAX_TOY_NOTATION_LEN = 32;

export const TIMER_MIN_MS = 10_000; // 10 seconds
export const TIMER_MAX_MS = 180 * 60 * 1000; // 180 minutes (10,800,000 ms)
export const TIMER_DEFAULT_MS = 5 * 60 * 1000; // 5 minutes

const TURN_ACTIONS = new Set(["start", "advance", "set", "reset", "clear"]);
const TIMER_ACTIONS = new Set(["start", "pause", "resume", "reset"]);
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/g;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function cleanText(value, maxLen) {
  if (typeof value !== "string") return "";
  return value.replace(CONTROL_CHARS_RE, "").trim().slice(0, maxLen);
}

function hasControlChars(value) {
  return typeof value === "string" && /[\u0000-\u001f\u007f]/.test(value);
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

function defaultGetRandomValues(typedArray) {
  if (!globalThis.crypto || typeof globalThis.crypto.getRandomValues !== "function") {
    throw new Error("CSPRNG crypto.getRandomValues is unavailable");
  }
  return globalThis.crypto.getRandomValues(typedArray);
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

/**
 * Format a dice notation string such as "2d6+3", "1d20", or "3d8-1".
 */
export function formatDiceNotation(count, sides, modifier = 0) {
  if (modifier > 0) return `${count}d${sides}+${modifier}`;
  if (modifier < 0) return `${count}d${sides}${modifier}`;
  return `${count}d${sides}`;
}

/**
 * Roll dice using CSPRNG crypto.getRandomValues (unbiased rejection sampling).
 * Returns a validated canonical ``toy_event`` payload.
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
  if (!Number.isInteger(modifier) || modifier < -MAX_DICE_MODIFIER || modifier > MAX_DICE_MODIFIER) {
    throw new RangeError(`Dice modifier must be an integer between ${-MAX_DICE_MODIFIER} and ${MAX_DICE_MODIFIER}`);
  }
  const rng = getRandomValues ?? defaultGetRandomValues;
  const results = new Array(count);
  let sum = 0;
  for (let i = 0; i < count; i += 1) {
    const rolled = rollSingleDie(sides, rng);
    results[i] = rolled;
    sum += rolled;
  }
  return {
    v: 1,
    kind: "toy_event",
    toy: "dice_tray",
    roll_id: rollId ? cleanText(String(rollId), MAX_TOY_ID_LEN) : generateToyUuid(),
    notation: formatDiceNotation(count, sides, modifier),
    count,
    sides,
    results,
    modifier,
    total: sum + modifier,
    ts_ms: Number.isFinite(nowMs) ? Math.floor(nowMs) : Date.now(),
  };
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
    timer: {
      timerId: null,
      durationMs: TIMER_DEFAULT_MS,
      remainingMs: TIMER_DEFAULT_MS,
      status: "idle", // "idle" | "running" | "paused" | "done"
      endsAtMs: null,
    },
  };
}

function validateDiceTrayEvent(raw) {
  const results = raw.results;
  if (!Array.isArray(results) || results.length < MIN_DICE_COUNT || results.length > MAX_DICE_COUNT) {
    return { ok: false, error: `dice_tray results must contain ${MIN_DICE_COUNT}..${MAX_DICE_COUNT} values` };
  }

  let count = results.length;
  if (raw.count !== undefined) {
    if (!Number.isInteger(raw.count) || raw.count < MIN_DICE_COUNT || raw.count > MAX_DICE_COUNT) {
      return { ok: false, error: `dice_tray count must be an integer in ${MIN_DICE_COUNT}..${MAX_DICE_COUNT}` };
    }
    if (raw.count !== results.length) {
      return { ok: false, error: "dice_tray count does not match results length" };
    }
    count = raw.count;
  }

  let sides = null;
  if (raw.sides !== undefined) {
    if (!Number.isInteger(raw.sides) || raw.sides < MIN_DICE_SIDES || raw.sides > MAX_DICE_SIDES) {
      return { ok: false, error: `dice_tray sides must be an integer in ${MIN_DICE_SIDES}..${MAX_DICE_SIDES}` };
    }
    sides = raw.sides;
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

  const modifier = raw.modifier === undefined ? 0 : raw.modifier;
  if (!Number.isInteger(modifier) || modifier < -MAX_DICE_MODIFIER || modifier > MAX_DICE_MODIFIER) {
    return { ok: false, error: "dice_tray modifier out of bounds" };
  }

  const computedTotal = sum + modifier;
  if (raw.total !== undefined && raw.total !== computedTotal) {
    return { ok: false, error: "dice_tray total does not match sum(results) + modifier" };
  }

  let notation = sides !== null ? formatDiceNotation(count, sides, modifier) : `${count}d?`;
  if (raw.notation !== undefined) {
    if (typeof raw.notation !== "string" || hasControlChars(raw.notation) || raw.notation.length > MAX_TOY_NOTATION_LEN) {
      return { ok: false, error: "dice_tray notation is invalid" };
    }
    notation = raw.notation.trim();
  }

  const rollId = raw.roll_id !== undefined ? cleanText(String(raw.roll_id), MAX_TOY_ID_LEN) : generateToyUuid();
  if (!rollId) {
    return { ok: false, error: "dice_tray roll_id is invalid" };
  }

  const tsMs =
    raw.ts_ms !== undefined && Number.isFinite(raw.ts_ms) && raw.ts_ms >= 0
      ? Math.floor(raw.ts_ms)
      : Date.now();

  return {
    ok: true,
    event: {
      v: 1,
      kind: "toy_event",
      toy: "dice_tray",
      roll_id: rollId,
      notation,
      count,
      ...(sides !== null ? { sides } : {}),
      results: normalizedResults,
      modifier,
      total: computedTotal,
      ts_ms: tsMs,
    },
  };
}

function validateTurnTrackerEvent(raw) {
  const action = typeof raw.action === "string" ? raw.action : "";
  if (!TURN_ACTIONS.has(action)) {
    return { ok: false, error: "turn_tracker action must be start, advance, set, reset, or clear" };
  }

  const rawOrder = raw.order ?? raw.entries;
  let normalizedOrder = undefined;
  if (rawOrder !== undefined) {
    if (!Array.isArray(rawOrder) || rawOrder.length > TURN_TRACKER_CAP) {
      return { ok: false, error: `turn_tracker order must be an array of at most ${TURN_TRACKER_CAP} entries` };
    }
    const seenIds = new Set();
    normalizedOrder = [];
    for (const entry of rawOrder) {
      if (!isPlainObject(entry)) {
        return { ok: false, error: "turn_tracker entry must be a plain object" };
      }
      const id = cleanText(entry.id, MAX_TOY_ID_LEN);
      if (!id || FORBIDDEN_KEYS.has(id)) {
        return { ok: false, error: "turn_tracker entry id is invalid" };
      }
      if (seenIds.has(id)) {
        return { ok: false, error: "turn_tracker duplicate entry id" };
      }
      seenIds.add(id);

      const label = cleanText(entry.label, MAX_TOY_LABEL_LEN);
      if (!label) {
        return { ok: false, error: "turn_tracker entry label is required" };
      }

      const rawScore = entry.score ?? entry.initiative;
      if (typeof rawScore !== "number" || !Number.isFinite(rawScore) || Math.abs(rawScore) > 1_000_000) {
        return { ok: false, error: "turn_tracker entry score must be a finite number" };
      }
      normalizedOrder.push({ id, label, score: rawScore });
    }
  }

  let activeIndex = 0;
  if (raw.active_index !== undefined) {
    if (!Number.isInteger(raw.active_index) || raw.active_index < 0 || raw.active_index >= TURN_TRACKER_CAP) {
      return { ok: false, error: "turn_tracker active_index out of bounds" };
    }
    if (normalizedOrder && normalizedOrder.length > 0 && raw.active_index >= normalizedOrder.length) {
      return { ok: false, error: "turn_tracker active_index exceeds order length" };
    }
    activeIndex = raw.active_index;
  }

  let round = 1;
  if (raw.round !== undefined) {
    if (!Number.isInteger(raw.round) || raw.round < 1 || raw.round > MAX_TURN_ROUND) {
      return { ok: false, error: "turn_tracker round out of bounds" };
    }
    round = raw.round;
  }

  const trackerId =
    raw.tracker_id !== undefined ? cleanText(String(raw.tracker_id), MAX_TOY_ID_LEN) : "default";
  if (!trackerId) {
    return { ok: false, error: "turn_tracker tracker_id is invalid" };
  }

  return {
    ok: true,
    event: {
      v: 1,
      kind: "toy_event",
      toy: "turn_tracker",
      tracker_id: trackerId,
      action,
      ...(normalizedOrder !== undefined ? { order: normalizedOrder } : {}),
      active_index: activeIndex,
      round,
    },
  };
}

function parseUtcEndsAtMs(raw) {
  if (raw.ends_at_ms !== undefined && raw.ends_at_ms !== null) {
    if (!Number.isInteger(raw.ends_at_ms) || raw.ends_at_ms <= 0) {
      return { ok: false, error: "timer ends_at_ms must be a positive UTC epoch integer" };
    }
    return { ok: true, value: raw.ends_at_ms };
  }
  if (raw.ends_at !== undefined && raw.ends_at !== null) {
    if (typeof raw.ends_at !== "string") {
      return { ok: false, error: "timer ends_at must be an ISO-8601 UTC string or null" };
    }
    const parsed = Date.parse(raw.ends_at);
    if (!Number.isFinite(parsed) || parsed <= 0) {
      return { ok: false, error: "timer ends_at is not a valid ISO-8601 timestamp" };
    }
    return { ok: true, value: Math.floor(parsed) };
  }
  return { ok: true, value: null };
}

function validateTimerEvent(raw) {
  const action = typeof raw.action === "string" ? raw.action : "";
  if (!TIMER_ACTIONS.has(action)) {
    return { ok: false, error: "timer action must be start, pause, resume, or reset" };
  }

  const durationMs = raw.duration_ms;
  if (!Number.isInteger(durationMs) || durationMs < TIMER_MIN_MS || durationMs > TIMER_MAX_MS) {
    return { ok: false, error: `timer duration_ms must be an integer in ${TIMER_MIN_MS}..${TIMER_MAX_MS} (10s..180m)` };
  }

  const remainingMs = raw.remaining_ms === undefined ? durationMs : raw.remaining_ms;
  if (!Number.isInteger(remainingMs) || remainingMs < 0 || remainingMs > durationMs) {
    return { ok: false, error: "timer remaining_ms must be an integer between 0 and duration_ms" };
  }

  const endsAtParsed = parseUtcEndsAtMs(raw);
  if (!endsAtParsed.ok) return endsAtParsed;

  const timerId = raw.timer_id !== undefined ? cleanText(String(raw.timer_id), MAX_TOY_ID_LEN) : "default";
  if (!timerId) {
    return { ok: false, error: "timer timer_id is invalid" };
  }

  return {
    ok: true,
    event: {
      v: 1,
      kind: "toy_event",
      toy: "timer",
      timer_id: timerId,
      action,
      duration_ms: durationMs,
      remaining_ms: remainingMs,
      ends_at_ms: endsAtParsed.value,
      ends_at: endsAtParsed.value !== null ? new Date(endsAtParsed.value).toISOString() : null,
    },
  };
}

/**
 * Strictly validate an untrusted decrypted ``toy_event`` payload.
 * Never throws; returns ``{ ok: true, event }`` or ``{ ok: false, error }``.
 */
export function validateToyEvent(raw) {
  if (!isPlainObject(raw)) {
    return { ok: false, error: "toy_event must be a plain object" };
  }
  if (raw.kind !== "toy_event") {
    return { ok: false, error: "toy_event kind must be 'toy_event'" };
  }
  if (raw.v !== undefined && raw.v !== 1) {
    return { ok: false, error: "Unsupported toy_event version" };
  }

  const toyId = raw.toy ?? raw.toy_id;
  if (typeof toyId !== "string" || FORBIDDEN_KEYS.has(toyId) || !ALLOWED_TOY_SET.has(toyId)) {
    return { ok: false, error: `Invalid or unsupported toy_id: ${String(toyId)}` };
  }

  if (toyId === "dice_tray") return validateDiceTrayEvent(raw);
  if (toyId === "turn_tracker") return validateTurnTrackerEvent(raw);
  if (toyId === "timer") return validateTimerEvent(raw);
  return { ok: false, error: "Unsupported toy_id" };
}

function sortTurnEntriesDesc(entries) {
  return [...entries].sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    return a.label.localeCompare(b.label) || a.id.localeCompare(b.id);
  });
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
  const base = state ?? createInitialToysState();

  if (event.toy === "dice_tray") {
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

  if (event.toy === "turn_tracker") {
    const prev = base.turnTracker;
    if (event.action === "reset" || event.action === "clear") {
      return {
        ok: true,
        event,
        error: null,
        state: {
          ...base,
          turnTracker: {
            trackerId: event.tracker_id,
            entries: [],
            activeIndex: 0,
            round: 1,
          },
        },
      };
    }
    if (event.action === "advance") {
      const entries = event.order ? sortTurnEntriesDesc(event.order) : prev.entries;
      if (!entries.length) {
        return {
          ok: true,
          event,
          error: null,
          state: {
            ...base,
            turnTracker: { trackerId: event.tracker_id, entries: [], activeIndex: 0, round: 1 },
          },
        };
      }
      let nextIdx = prev.activeIndex + 1;
      let nextRound = prev.round;
      if (nextIdx >= entries.length) {
        nextIdx = 0;
        nextRound = Math.min(MAX_TURN_ROUND, prev.round + 1);
      }
      return {
        ok: true,
        event,
        error: null,
        state: {
          ...base,
          turnTracker: {
            trackerId: event.tracker_id,
            entries,
            activeIndex: nextIdx,
            round: nextRound,
          },
        },
      };
    }
    // "start" | "set"
    const sorted = sortTurnEntriesDesc(event.order ?? prev.entries).slice(0, TURN_TRACKER_CAP);
    const activeIndex = sorted.length > 0 ? Math.min(event.active_index, sorted.length - 1) : 0;
    return {
      ok: true,
      event,
      error: null,
      state: {
        ...base,
        turnTracker: {
          trackerId: event.tracker_id,
          entries: sorted,
          activeIndex,
          round: event.round,
        },
      },
    };
  }

  // timer
  const prevTimer = base.timer;
  if (event.action === "reset") {
    return {
      ok: true,
      event,
      error: null,
      state: {
        ...base,
        timer: {
          timerId: event.timer_id,
          durationMs: event.duration_ms,
          remainingMs: event.duration_ms,
          status: "idle",
          endsAtMs: null,
        },
      },
    };
  }
  if (event.action === "pause") {
    const remaining =
      rawEvent.remaining_ms !== undefined
        ? event.remaining_ms
        : computeTimerRemainingMs(prevTimer, nowMs);
    const clampedRemaining = Math.max(0, Math.min(event.duration_ms, remaining));
    return {
      ok: true,
      event,
      error: null,
      state: {
        ...base,
        timer: {
          timerId: event.timer_id,
          durationMs: event.duration_ms,
          remainingMs: clampedRemaining,
          status: "paused",
          endsAtMs: null,
        },
      },
    };
  }
  // "start" | "resume"
  const remaining = event.action === "start" ? event.remaining_ms : Math.min(event.duration_ms, event.remaining_ms);
  const endsAtMs = event.ends_at_ms !== null ? event.ends_at_ms : Math.floor(nowMs) + remaining;
  return {
    ok: true,
    event,
    error: null,
    state: {
      ...base,
      timer: {
        timerId: event.timer_id,
        durationMs: event.duration_ms,
        remainingMs: remaining,
        status: remaining === 0 ? "done" : "running",
        endsAtMs,
      },
    },
  };
}

/**
 * Build a ``turn_tracker`` ``set`` event adding a combatant/participant (capped at 32, sorted desc).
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
  if (!Number.isFinite(numScore) || Math.abs(numScore) > 1_000_000) {
    throw new RangeError("Turn score must be a finite number");
  }
  const entryId = id ? cleanText(String(id), MAX_TOY_ID_LEN) : generateToyUuid();
  const nextOrder = sortTurnEntriesDesc([
    ...currentEntries,
    { id: entryId, label: cleanLabel, score: numScore },
  ]);
  return {
    v: 1,
    kind: "toy_event",
    toy: "turn_tracker",
    tracker_id: tracker?.trackerId || "default",
    action: "set",
    order: nextOrder,
    active_index: Math.min(tracker?.activeIndex ?? 0, nextOrder.length - 1),
    round: tracker?.round ?? 1,
  };
}

/**
 * Build a ``turn_tracker`` ``advance`` event.
 */
export function buildAdvanceTurnEvent(tracker) {
  return {
    v: 1,
    kind: "toy_event",
    toy: "turn_tracker",
    tracker_id: tracker?.trackerId || "default",
    action: "advance",
    active_index: 0,
    round: tracker?.round ?? 1,
  };
}

/**
 * Build a ``turn_tracker`` ``clear`` event.
 */
export function buildClearTurnEvent(tracker) {
  return {
    v: 1,
    kind: "toy_event",
    toy: "turn_tracker",
    tracker_id: tracker?.trackerId || "default",
    action: "clear",
    order: [],
    active_index: 0,
    round: 1,
  };
}

/**
 * Build a validated ``timer`` ``toy_event`` with UTC ``ends_at_ms``.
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
    action === "start" || action === "resume"
      ? (endsAtMs !== undefined && endsAtMs !== null ? Math.floor(endsAtMs) : Math.floor(nowMs) + rem)
      : null;

  return {
    v: 1,
    kind: "toy_event",
    toy: "timer",
    timer_id: cleanText(String(timerId), MAX_TOY_ID_LEN) || "default",
    action,
    duration_ms: durationMs,
    remaining_ms: rem,
    ends_at_ms: resolvedEndsAt,
    ends_at: resolvedEndsAt !== null ? new Date(resolvedEndsAt).toISOString() : null,
  };
}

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
  const ev = checked.event;
  if (ev.toy === "dice_tray") {
    const rolls = ev.results.slice(0, 12).join(", ");
    const ellipsis = ev.results.length > 12 ? ", …" : "";
    return `Dice ${ev.notation}: [${rolls}${ellipsis}] = ${ev.total}`;
  }
  if (ev.toy === "turn_tracker") {
    if (ev.action === "clear" || ev.action === "reset") return "Turn Tracker cleared";
    const count = ev.order ? ev.order.length : 0;
    if (ev.action === "advance") return `Turn Tracker: next turn (round ${ev.round})`;
    return `Turn Tracker (${count} entries, round ${ev.round})`;
  }
  if (ev.toy === "timer") {
    if (ev.action === "reset") return `Timer reset (${formatTimerMs(ev.duration_ms)})`;
    return `Timer ${ev.action}: ${formatTimerMs(ev.remaining_ms)}`;
  }
  return "Room Toy event";
}
