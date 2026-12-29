/**
 * Campfire Web DOM builders, UI utilities, and shared constants.
 * Layer 0 — imported by helpers, models, and controllers.
 * Zero external dependencies — pure ES module extracted from app.js.
 */

import { PQC_SUITE_VERSION } from "./crypto.js";

export const RENDER_REGIONS = Object.freeze({
  BANNERS:        1 << 0,
  HEADER:         1 << 1,
  SIDEBAR:        1 << 2,
  PROFILE_FOOTER: 1 << 3,
  CALL_BAR:       1 << 4,
  MESSAGES:       1 << 5,
  TOYS:           1 << 6,
  TOYS_TIMER:     1 << 7,
  COMPOSER:       1 << 8,
  RIGHT_RAIL:     1 << 9,
  MODAL:          1 << 10,
  CAMPSITE_BODY:  1 << 11,
  ALL:            0xfff,
});

export const MIN_GROUP_DM_PICK = 2;

export const MAX_GROUP_DM_PICK = 15;

export const MAX_AI_MEMORY_EVENTS = 20;

export const MAX_AI_MEMORY_JSON_CHARS = 16384;

export const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/g;

export const CONTROL_AND_BIDI_RE = /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]+/g;

export const LIGHTBOX_SRC_ALLOWLIST_RE =
  /^(?:blob:[^\s\u0000-\u001f\u007f]+|data:image\/(?:png|jpeg|webp);base64,[A-Za-z0-9+/=]+)$/i;

export const PREVIEW_FAILED_CACHE_MAX = 256;

export function sanitizeLightboxLabel(raw, maxLen = 128) {
  return String(raw ?? "")
    .replace(CONTROL_AND_BIDI_RE, "")
    .trim()
    .slice(0, maxLen);
}

export const HYBRID_KEM_PUB_LEN = 1216;

export const HYBRID_KEM_PRIV_LEN = 2432;

export const HYBRID_SIG_PRIV_LEN = 4064;

export const HYDRATE_COOLDOWN_MS = 5000;

export const HH_MM_RE = /^(?:[01]\d|2[0-3]):[0-5]\d$/;

export const COMPOSER_MAX_HEIGHT_PX = 160;

export function wrapComposerSelection(textarea, prefix, suffix = prefix) {
  const value = String(textarea?.value ?? "");
  const start = Number.isInteger(textarea?.selectionStart) ? textarea.selectionStart : value.length;
  const end = Number.isInteger(textarea?.selectionEnd) ? textarea.selectionEnd : start;
  const lo = Math.max(0, Math.min(start, end, value.length));
  const hi = Math.max(lo, Math.min(Math.max(start, end), value.length));
  const selected = value.slice(lo, hi);
  const nextValue = `${value.slice(0, lo)}${prefix}${selected}${suffix}${value.slice(hi)}`;
  const nextStart = lo + prefix.length;
  const nextEnd = nextStart + selected.length;
  if (textarea && typeof textarea === "object") {
    textarea.value = nextValue;
    try {
      textarea.selectionStart = nextStart;
      textarea.selectionEnd = nextEnd;
    } catch {
      // Ignore selection assignment errors on detached/mock nodes.
    }
  }
  return { value: nextValue, selectionStart: nextStart, selectionEnd: nextEnd };
}

export function autoGrowTextarea(textarea, maxPx = COMPOSER_MAX_HEIGHT_PX) {
  if (!textarea || !textarea.style) return;
  textarea.style.height = "auto";
  const rawScroll = Number(textarea.scrollHeight);
  if (Number.isFinite(rawScroll) && rawScroll > 0) {
    textarea.style.height = `${Math.min(maxPx, rawScroll)}px`;
  }
}

export function generateUuidV4() {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID().toLowerCase();
  }
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function hhmmToMinutes(hhmm, fallback = 0) {
  const s = String(hhmm ?? "").trim();
  if (!HH_MM_RE.test(s)) return Math.min(1439, Math.max(0, Number(fallback) || 0));
  const [hh, mm] = s.split(":").map((part) => Number.parseInt(part, 10));
  return Math.min(1439, Math.max(0, hh * 60 + mm));
}

export function minutesToHhmm(mins, fallback = "22:00") {
  const n = Number(mins);
  if (!Number.isFinite(n)) return fallback;
  const clamped = Math.min(1439, Math.max(0, Math.round(n)));
  return `${String(Math.floor(clamped / 60)).padStart(2, "0")}:${String(clamped % 60).padStart(2, "0")}`;
}

export function toNullProtoMap(src) {
  const out = Object.create(null);
  if (!src || typeof src !== "object") return out;
  for (const key of Object.keys(src)) {
    if (Object.hasOwn(src, key)) {
      out[key] = src[key];
    }
  }
  return out;
}

export function cloneNestedNullProtoMap(src) {
  const out = Object.create(null);
  if (!src || typeof src !== "object") return out;
  for (const key of Object.keys(src)) {
    if (Object.hasOwn(src, key) && src[key] && typeof src[key] === "object") {
      out[key] = toNullProtoMap(src[key]);
    }
  }
  return out;
}

export function concatUint8Arrays(...parts) {
  let total = 0;
  for (const part of parts) total += part.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

export const SLASH_COMMANDS = [
  { name: "/help", description: "List available commands" },
  { name: "/poll", description: "Create an encrypted poll (question | opt1 | opt2)" },
  { name: "/verify", description: "Open the Safety Fingerprint verification modal" },
  { name: "/theme", description: "Switch theme preset or open Theme Settings" },
  { name: "/status", description: "Inspect PQ crypto & connection status" },
  { name: "/me", description: "Send an action message" },
];

export const MAX_EMBED_TITLE_LEN = 256;

export const MAX_EMBED_DESCRIPTION_LEN = 2048;

export const MAX_EMBED_FIELDS = 25;

export const MAX_EMBED_FIELD_NAME_LEN = 256;

export const MAX_EMBED_FIELD_VALUE_LEN = 1024;

export const MAX_EMBED_FOOTER_LEN = 256;

export const MAX_EMBED_BUTTONS = 5;

export const MAX_EMBED_BUTTON_LABEL_LEN = 80;

export function clampText(value, maxLen) {
  if (value === undefined || value === null) return "";
  const s = String(value);
  return s.length > maxLen ? s.slice(0, maxLen) : s;
}

export const DEMO_CHANNELS = [
  { id: "ch-campfire", name: "hearth", kind: "campfire", hasBots: true, botCount: 1, botNames: ["hearthbot"], active_bridges: [], unread: 0, epoch: 3 },
  { id: "ch-general", name: "general", kind: "text", hasBots: false, botCount: 0, botNames: [], active_bridges: [], unread: 2, epoch: 4 },
  { id: "ch-video", name: "studio-2d", kind: "video", hasBots: false, botCount: 0, botNames: [], active_bridges: [], unread: 0, epoch: 2 },
  { id: "ch-ops", name: "ops-alerts", kind: "text", hasBots: true, botCount: 1, botNames: ["hearthbot"], active_bridges: [], unread: 1, epoch: 5 },
];

export const DEMO_FRIENDS = [
  { id: "u-maya", username: "maya", handle: "maya@campfire.local", status: "accepted", presence: "online", isBot: false },
  { id: "u-dev", username: "devon", handle: "devon@campfire.local", status: "accepted", presence: "away", isBot: false },
  { id: "u-bot", username: "hearthbot", handle: "hearthbot@campfire.local", status: "accepted", presence: "online", isBot: true },
  { id: "u-sam", username: "sam", handle: "sam@campfire.local", status: "pending_in", presence: "offline", isBot: false },
];

export const DEMO_DMS = [
  {
    id: "dm-maya",
    channelId: "ch-dm-maya",
    is_group: false,
    owner_id: null,
    peer: "maya",
    handle: "maya@campfire.local",
    participants: [{ id: "u-maya", username: "maya", handle: "maya@campfire.local", presence: "online" }],
    presence: "online",
    unread: 1,
  },
  {
    id: "dm-dev",
    channelId: "ch-dm-dev",
    is_group: false,
    owner_id: null,
    peer: "devon",
    handle: "devon@campfire.local",
    participants: [{ id: "u-dev", username: "devon", handle: "devon@campfire.local", presence: "away" }],
    presence: "away",
    unread: 0,
  },
];

export function createInitialMessages() {
  return {
    "ch-campfire": [
      {
        id: "m-1",
        author: "hearthbot",
        isBot: true,
        time: "12:02",
        text: "Welcome to **#hearth** (audio-only campfire, zero 3D). Use `/help` to browse commands.",
        embed: {
          title: "Campfire Lite Status",
          fields: [
            { name: "Mode", value: "Audio-only campfire / 2D video" },
            { name: "Cipher Suite", value: `${PQC_SUITE_VERSION} (fail-closed)` },
          ],
          buttons: [
            { label: "Verify Safety Number", action: "open_verify" },
            { label: "Protocol Docs", url: "https://campfire.invalid/protocol" },
          ],
        },
        reactions: [{ emoji: "🔥", count: 3 }],
      },
      {
        id: "m-2",
        author: "maya",
        isBot: false,
        time: "12:04",
        text: "Check out our Friday meetup poll below — votes stay opaque UUIDs on the server.",
        poll: {
          id: "poll-1",
          question: "Friday audio campfire topic?",
          options: [
            { id: "opt-1", label: "PQ key rotation deep-dive", votes: 4 },
            { id: "opt-2", label: "Theme showcase & custom palettes", votes: 6 },
            { id: "opt-3", label: "Open Q&A", votes: 2 },
          ],
          votedOptionId: null,
        },
        reactions: [],
      },
    ],
    "ch-general": [
      {
        id: "m-3",
        author: "devon",
        isBot: false,
        time: "11:48",
        text: "Testing markdown `AES-256-GCM` + @maya mention highlighting with **theme tokens**.",
        reactions: [{ emoji: "👍", count: 2 }],
      },
    ],
  };
}

export function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "className") {
      node.className = v;
    } else if (k === "textContent") {
      node.textContent = v;
    } else if (k === "onClick") {
      node.addEventListener("click", v);
    } else if (k.startsWith("on") && typeof v === "function") {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else if (k === "disabled" || k === "checked" || k === "selected") {
      node[k] = Boolean(v);
    } else {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

export function replaceChildrenSafe(host, nodes) {
  if (!host) return;
  while (host.firstChild) host.removeChild(host.firstChild);
  if (nodes === null || nodes === undefined || nodes === false) return;
  const list = Array.isArray(nodes) ? nodes : [nodes];
  for (const node of list) {
    if (node === null || node === undefined || node === false) continue;
    host.appendChild(typeof node === "string" ? document.createTextNode(node) : node);
  }
}

export function syncInputValue(inputEl, value) {
  if (!inputEl) return;
  const next = value === undefined || value === null ? "" : String(value);
  if (inputEl.value !== next) {
    inputEl.value = next;
  }
}

export function saveScrollTop(node) {
  return typeof node?.scrollTop === "number" ? node.scrollTop : null;
}

export function restoreScrollTop(node, scrollTop) {
  if (scrollTop !== null && typeof node?.scrollTop === "number") {
    node.scrollTop = scrollTop;
  }
}

export function safeSigJson(value) {
  if (value === null || value === undefined) return "";
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

export function createEmptyE2eeState() {
  return {
    deviceId: null,
    vaultDeviceId: null,
    ikSigPub: null,
    ikSigPriv: null,
    dkKemPub: null,
    dkKemPriv: null,
    vaultDkKemPriv: null,
    vaultKey: null,
    cekKeyring: new Map(),
    get channelCeks() {
      return this.cekKeyring;
    },
    treekemLeafStates: new Map(),
    peerKeysByDeviceId: new Map(),
    peerKeysByUserId: new Map(),
    tofuFingerprints: new Map(),
  };
}

export function generateClientUuid() {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function formatMessageTime(isoOrDate) {
  if (!isoOrDate) return "";
  const s = String(isoOrDate);
  if (s.length >= 16 && s[10] === "T") return s.slice(11, 16);
  if (/^\d{2}:\d{2}$/.test(s)) return s;
  return "";
}

export function makeAvatarNode(name, avatarDataUrl = null, sizeClass = "") {
  const cls = sizeClass ? `avatar ${sizeClass}` : "avatar";
  if (avatarDataUrl) {
    const img = el("img", { className: cls, src: avatarDataUrl, alt: `${name} avatar` });
    return img;
  }
  const initial = String(name || "?").trim().charAt(0).toUpperCase() || "?";
  return el("span", { className: cls, "aria-hidden": "true" }, [initial]);
}
