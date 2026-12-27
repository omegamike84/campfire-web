/**
 * Campfire zero-3D Web/PWA Lite Client UI controller.
 *
 * SECURITY INVARIANTS:
 * - ZERO raw HTML string interpolation — strictly DOM builders + textContent + sanitize.js.
 * - ZERO hardcoded hex colors — all styling uses ThemeManager CSS custom properties.
 * - Fail-closed PQ cryptography: never downgrades when ML-KEM-768 / ML-DSA-65 WASM is absent.
 * - Encrypted IndexedDB cache wiped completely on logout.
 */

import { ApiError, CampfireApiClient, constantTimeEqual, enforceSecurePeerUrl } from "./api.js";
import { cropAvatarToCircularData } from "./avatar_crop.js";
import { EncryptedCache } from "./cache.js";
import {
  buildMutualEdges,
  filterDirectoryCards,
  HYBRID_SIG_PUB_LEN,
  renderConstellationCanvas,
  summarizeCardRooms,
  validateAndVerifyServerCardEnvelope,
} from "./campsite.js";
import {
  computeSafetyFingerprint,
  fromBase64,
  generateAesKeyBytes,
  getPqStatus,
  isPqAvailable,
  PQC_SUITE_VERSION,
  pqSigVerify,
} from "./crypto.js";
import { LiveKitAdapter } from "./livekit_adapter.js";
import { clearMarkdownCache, renderMarkdownToFragment, sanitizeUrl } from "./sanitize.js";
import {
  applyThemeToDocument,
  CUSTOM_PREFIX,
  exportThemeJson,
  getPalette,
  loadThemeState,
  MAX_UI_SCALE,
  MIN_UI_SCALE,
  parseCustomThemeJson,
  PRESET_LABELS,
  PRESET_ORDER,
  saveThemeState,
} from "./themes.js";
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
  MAX_DICE_MODIFIER,
  MAX_DICE_SIDES,
  MIN_DICE_COUNT,
  MIN_DICE_SIDES,
  rollDice,
  summarizeToyEvent,
  TIMER_MAX_MS,
  TIMER_MIN_MS,
  TURN_TRACKER_CAP,
  validateToyEvent,
} from "./toys.js";
import { VirtualMessageList } from "./virtual_list.js";
import { buildPeerWsUrl, CampfireWsClient, extractWsPayload } from "./ws.js";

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

const MIN_GROUP_DM_PICK = 2;
const MAX_GROUP_DM_PICK = 15;
const MAX_AI_MEMORY_EVENTS = 20;
const MAX_AI_MEMORY_JSON_CHARS = 16384;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/g;

export const FEDERATION_ERROR_MESSAGES = Object.freeze({
  friend_acceptance_required:
    "Friend request must be accepted before exchanging federated DMs with this user.",
  peer_not_trusted:
    "That server is not a trusted peer under your server's federation policy.",
  federated_group_dms_not_supported:
    "Federated group DMs are not supported in V1. Use a 1:1 DM for remote friends.",
  guest_stream_broadcast_forbidden:
    "Visiting guests are not permitted to start screen broadcasts on this server.",
  federation_disabled:
    "Federation is currently disabled on this server.",
  peer_suspended:
    "Connection to that federated server has been suspended.",
});

export function formatFederationError(err, fallback = "Federation request failed.") {
  if (!err) return fallback;
  const code = typeof err === "string" ? err : err.code || err.detail || err.message || "";
  if (typeof code === "string" && Object.hasOwn(FEDERATION_ERROR_MESSAGES, code)) {
    return FEDERATION_ERROR_MESSAGES[code];
  }
  const msg = typeof err === "string" ? err : err.message;
  if (typeof msg === "string" && Object.hasOwn(FEDERATION_ERROR_MESSAGES, msg)) {
    return FEDERATION_ERROR_MESSAGES[msg];
  }
  return msg || fallback;
}

export function sanitizePeerDomain(raw) {
  return String(raw ?? "")
    .replace(CONTROL_CHARS_RE, "")
    .trim()
    .toLowerCase()
    .replace(/\.+$/, "")
    .slice(0, 255);
}

export function sanitizeRemoteDisplay(raw, maxLen = 64) {
  return String(raw ?? "")
    .replace(CONTROL_CHARS_RE, "")
    .trim()
    .slice(0, maxLen);
}

export function extractHandleDomain(handle) {
  const s = String(handle ?? "").trim().toLowerCase();
  const idx = s.lastIndexOf("@");
  if (idx <= 0 || idx === s.length - 1) return "";
  return sanitizePeerDomain(s.slice(idx + 1));
}

export function formatCanonicalHandle(username, homeDomain = "") {
  const rawUser = String(username ?? "").replace(CONTROL_CHARS_RE, "").trim().toLowerCase();
  if (!rawUser) return "";
  if (rawUser.includes("@")) {
    const at = rawUser.lastIndexOf("@");
    const u = rawUser.slice(0, at);
    const d = sanitizePeerDomain(rawUser.slice(at + 1));
    return d ? `${u}@${d}` : u;
  }
  const d = sanitizePeerDomain(homeDomain);
  return d ? `${rawUser}@${d}` : rawUser;
}

export function isRemoteHandle(handle, localHomeDomain = "") {
  const domain = extractHandleDomain(handle);
  if (!domain) return false;
  const local = sanitizePeerDomain(localHomeDomain);
  if (!local) return true;
  return domain !== local;
}

export function formatVisitorBadge(homeDomain) {
  const domain = sanitizePeerDomain(homeDomain) || "remote";
  return `[Visitor · ${domain}]`;
}

export function normalizeFederationPeer(raw) {
  if (!raw || typeof raw !== "object") return null;
  const domain = sanitizePeerDomain(raw.domain);
  if (!domain) return null;
  const rawBaseUrl = typeof raw.base_url === "string" && raw.base_url.trim() ? sanitizeUrl(raw.base_url.trim()) : null;
  return {
    domain,
    rawDomain: String(raw.domain ?? "").replace(CONTROL_CHARS_RE, "").trim().toLowerCase().replace(/\.+$/, ""),
    base_url: rawBaseUrl,
    community_name: sanitizeRemoteDisplay(raw.community_name || domain, 80) || domain,
    fingerprint_sha384: String(raw.fingerprint_sha384 ?? "").replace(CONTROL_CHARS_RE, "").trim().toLowerCase(),
    status: raw.status === "suspended" ? "suspended" : "peered",
    allow_campfires: Boolean(raw.allow_campfires),
    allow_text_channels: Boolean(raw.allow_text_channels),
    allow_stream_broadcast: Boolean(raw.allow_stream_broadcast),
    max_concurrent_guests: Number(raw.max_concurrent_guests ?? 0),
  };
}

export const AI_AGENT_BOUNDARY_TOOLTIP =
  "Text-channel CEK only — zero voice, video, or 3D access.";

export function normalizeAiAgentBadge(raw) {
  if (!raw || typeof raw !== "object") return null;
  const botUserId = raw.bot_user_id || raw.botUserId || raw.id || "";
  if (!botUserId) return null;
  const providerType =
    String(raw.provider_type ?? raw.providerType ?? "cloud").toLowerCase() === "local"
      ? "local"
      : "cloud";
  const rawLabel =
    typeof (raw.provider_label ?? raw.providerLabel) === "string"
      ? (raw.provider_label ?? raw.providerLabel).trim()
      : "";
  const providerLabel = rawLabel || (providerType === "local" ? "Ollama" : "Cloud");
  const username = typeof raw.username === "string" ? raw.username.trim() : "";
  const displayName =
    typeof (raw.display_name ?? raw.displayName) === "string"
      ? (raw.display_name ?? raw.displayName).trim()
      : "";
  return {
    bot_user_id: String(botUserId),
    username: username || displayName || "ai-agent",
    display_name: displayName || username || "AI Agent",
    provider_type: providerType,
    provider_label: providerLabel,
  };
}

export function formatAiChannelBadge(agent) {
  const providerType =
    String(agent?.provider_type ?? agent?.providerType ?? "cloud").toLowerCase() === "local"
      ? "local"
      : "cloud";
  const rawLabel =
    typeof (agent?.provider_label ?? agent?.providerLabel) === "string"
      ? (agent.provider_label ?? agent.providerLabel).trim()
      : "";
  const kindLabel = providerType === "local" ? "Local" : "Cloud";
  const provider = rawLabel || (providerType === "local" ? "Ollama" : "Cloud");
  return `[AI Agent · ${kindLabel}: ${provider}]`;
}

export function formatAiMessageBadge(agent) {
  const providerType =
    String(agent?.provider_type ?? agent?.providerType ?? "cloud").toLowerCase() === "local"
      ? "local"
      : "cloud";
  const rawLabel =
    typeof (agent?.provider_label ?? agent?.providerLabel) === "string"
      ? (agent.provider_label ?? agent.providerLabel).trim()
      : "";
  const kindLabel = providerType === "local" ? "Local" : "Cloud";
  const provider = rawLabel || (providerType === "local" ? "Ollama" : "Cloud");
  return `[AI · ${kindLabel}: ${provider}]`;
}

export function formatAiBoundaryTooltip(agent) {
  const norm = normalizeAiAgentBadge(agent);
  if (!norm) return AI_AGENT_BOUNDARY_TOOLTIP;
  const kindLabel = norm.provider_type === "local" ? "Local" : "Cloud";
  return `${norm.display_name} (${kindLabel}: ${norm.provider_label}) — ${AI_AGENT_BOUNDARY_TOOLTIP}`;
}

const SLASH_COMMANDS = [
  { name: "/help", description: "List available commands" },
  { name: "/poll", description: "Create an encrypted poll (question | opt1 | opt2)" },
  { name: "/verify", description: "Open the Safety Fingerprint verification modal" },
  { name: "/theme", description: "Switch theme preset or open Theme Settings" },
  { name: "/status", description: "Inspect PQ crypto & connection status" },
  { name: "/me", description: "Send an action message" },
];

const MAX_EMBED_TITLE_LEN = 256;
const MAX_EMBED_DESCRIPTION_LEN = 2048;
const MAX_EMBED_FIELDS = 25;
const MAX_EMBED_FIELD_NAME_LEN = 256;
const MAX_EMBED_FIELD_VALUE_LEN = 1024;
const MAX_EMBED_FOOTER_LEN = 256;
const MAX_EMBED_BUTTONS = 5;
const MAX_EMBED_BUTTON_LABEL_LEN = 80;

function clampText(value, maxLen) {
  if (value === undefined || value === null) return "";
  const s = String(value);
  return s.length > maxLen ? s.slice(0, maxLen) : s;
}

const DEMO_CHANNELS = [
  { id: "ch-campfire", name: "hearth", kind: "campfire", hasBots: true, botCount: 1, botNames: ["hearthbot"], unread: 0, epoch: 3 },
  { id: "ch-general", name: "general", kind: "text", hasBots: false, botCount: 0, botNames: [], unread: 2, epoch: 4 },
  { id: "ch-video", name: "studio-2d", kind: "video", hasBots: false, botCount: 0, botNames: [], unread: 0, epoch: 2 },
  { id: "ch-ops", name: "ops-alerts", kind: "text", hasBots: true, botCount: 1, botNames: ["hearthbot"], unread: 1, epoch: 5 },
];

const DEMO_FRIENDS = [
  { id: "u-maya", username: "maya", handle: "maya@campfire.local", status: "accepted", presence: "online", isBot: false },
  { id: "u-dev", username: "devon", handle: "devon@campfire.local", status: "accepted", presence: "away", isBot: false },
  { id: "u-bot", username: "hearthbot", handle: "hearthbot@campfire.local", status: "accepted", presence: "online", isBot: true },
  { id: "u-sam", username: "sam", handle: "sam@campfire.local", status: "pending_in", presence: "offline", isBot: false },
];

const DEMO_DMS = [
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

function normalizeDmThread(raw, selfUserId = null) {
  if (!raw || typeof raw !== "object") return null;
  const id = raw.dm_id || raw.id || raw.channel_id || raw.channelId;
  const channelId = raw.channel_id || raw.channelId || id;
  if (!id || !channelId) return null;
  const isGroup = Boolean(raw.is_group);
  const rawParticipants = Array.isArray(raw.participants) ? raw.participants : [];
  const participants = rawParticipants.map((p) => ({
    id: p.id,
    username: p.username || p.display_name || p.handle || "member",
    handle: p.handle || "",
    display_name: p.display_name || p.username || "member",
    presence: p.presence || "offline",
  }));
  const peerObj = raw.peer && typeof raw.peer === "object" ? raw.peer : null;
  const peerName = isGroup
    ? (typeof raw.label === "string" && raw.label.trim()
        ? raw.label.trim()
        : (participants.length
            ? participants
                .filter((p) => !selfUserId || p.id !== selfUserId)
                .map((p) => p.username)
                .slice(0, 3)
                .join(", ") || "Group DM"
            : "Group DM"))
    : (peerObj ? peerObj.username : (typeof raw.peer === "string" ? raw.peer : "DM"));
  return {
    id,
    channelId,
    is_group: isGroup,
    owner_id: raw.owner_id ?? null,
    name_ciphertext_b64: raw.name_ciphertext_b64 ?? null,
    name_nonce_b64: raw.name_nonce_b64 ?? null,
    peer: peerName,
    handle: peerObj?.handle || raw.handle || "",
    participants,
    memberCount: isGroup
      ? Math.max(participants.length, Number(raw.member_count || 0))
      : Math.max(participants.length, 2),
    presence: peerObj?.presence || raw.presence || "offline",
    unread: Number(raw.unread_count ?? raw.unread ?? 0),
    epoch: Number(raw.current_key_epoch ?? raw.epoch ?? 1),
  };
}

function createInitialMessages() {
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

function el(tag, props = {}, children = []) {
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

function replaceChildrenSafe(host, nodes) {
  if (!host) return;
  while (host.firstChild) host.removeChild(host.firstChild);
  if (nodes === null || nodes === undefined || nodes === false) return;
  const list = Array.isArray(nodes) ? nodes : [nodes];
  for (const node of list) {
    if (node === null || node === undefined || node === false) continue;
    host.appendChild(typeof node === "string" ? document.createTextNode(node) : node);
  }
}

function syncInputValue(inputEl, value) {
  if (!inputEl) return;
  const next = value === undefined || value === null ? "" : String(value);
  if (inputEl.value !== next) {
    inputEl.value = next;
  }
}

function saveScrollTop(node) {
  return typeof node?.scrollTop === "number" ? node.scrollTop : null;
}

function restoreScrollTop(node, scrollTop) {
  if (scrollTop !== null && typeof node?.scrollTop === "number") {
    node.scrollTop = scrollTop;
  }
}

function safeSigJson(value) {
  if (value === null || value === undefined) return "";
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function makeAvatarNode(name, avatarDataUrl = null, sizeClass = "") {
  const cls = sizeClass ? `avatar ${sizeClass}` : "avatar";
  if (avatarDataUrl) {
    const img = el("img", { className: cls, src: avatarDataUrl, alt: `${name} avatar` });
    return img;
  }
  const initial = String(name || "?").trim().charAt(0).toUpperCase() || "?";
  return el("span", { className: cls, "aria-hidden": "true" }, [initial]);
}

export class CampfireApp {
  constructor(root) {
    this.root = root;
    this.themeState = loadThemeState();
    applyThemeToDocument(this.themeState.preset, this.themeState);

    this.api = new CampfireApiClient();
    this.ws = new CampfireWsClient({
      getToken: () => this.api.getAccessToken(),
      onEvent: (frame) => this.handleWsEvent(frame),
      onStatus: (status) => {
        this.state.wsStatus = status;
        this.render(RENDER_REGIONS.PROFILE_FOOTER);
      },
      onClose: (event) => {
        if (event?.code === 4403) {
          this.handleGuestEvicted(event?.reason || "forbidden");
        }
      },
    });
    this._homeSession = null;
    this.livekit = new LiveKitAdapter({
      onState: (lkState) => {
        this.state.call = lkState;
        this.render(RENDER_REGIONS.CALL_BAR | RENDER_REGIONS.HEADER);
      },
    });
    this.cache = null;
    this._toyTimerInterval = null;

    this.state = {
      view: "auth", // "auth" | "workspace"
      authMode: "login", // "login" | "register"
      notice: null, // { kind: "warning"|"danger"|"success", text }
      wsStatus: "closed",
      user: null,
      avatarDataUrl: null,
      avatarsByUserId: {},
      usersById: {},
      channels: [...DEMO_CHANNELS],
      activeChannelId: DEMO_CHANNELS[0].id,
      friends: [...DEMO_FRIENDS],
      dms: DEMO_DMS.map((d) => ({ ...d, participants: [...d.participants] })),
      commandsByChannel: {},
      messagesByChannel: createInitialMessages(),
      toysByChannel: {},
      toysOpen: false,
      activeToyTab: "dice_tray", // "dice_tray" | "turn_tracker" | "timer"
      diceDraft: { count: "2", sides: "6", modifier: "0" },
      turnDraft: { label: "", score: "10" },
      timerDraftSeconds: "300",
      groupDraftMemberIds: [],
      customRooms: [],
      jukeboxTracksByChannel: {},
      composerText: "",
      commandMatches: [],
      call: this.livekit.getState(),
      sidebarOpen: false,
      railOpen: false,
      aiAgentsEnabled: false,
      aiMemoryModalAgent: null,
      aiMemoryStatus: {},
      aiMemoryLoading: {},
      aiMemoryEvents: [],
      homeDomain: "",
      federationEnabled: false,
      dmFederationPolicy: "peered_only",
      federationPeers: [],
      guestMode: false,
      guestPeer: null,
      guestEnteredChannelIds: [],
      guestMinEpochByChannel: {},
      channelMembersByChannel: {},
      friendHandleInput: "",
      modal: null, // null | "themes" | "verify" | "profile" | "new_group" | "group_members" | "ai_agents" | "campsite"
      verifyFingerprint: "",
      verifyError: "",
      themeImportError: "",
      demoMode: false,
      campsiteSource: "neighborhood", // "neighborhood" | "nexus"
      campsiteView: "map", // "map" | "list"
      campsiteRelayUrl: "",
      campsiteQuery: "",
      campsiteTag: "",
      campsiteTheme: "",
      campsiteMinOpenSeats: "",
      campsiteCards: [],
      campsiteEdges: [],
      campsiteSelectedDomain: "",
      campsiteLoading: false,
      campsiteError: "",
      campsiteTotal: 0,
    };
    this._campsiteCanvas = null;
    this._lastCampsiteNodes = [];

    while (this.root.firstChild) this.root.removeChild(this.root.firstChild);
    const bannersHost = el("div", { className: "shell-banners-host" });
    const viewHost = el("div", { className: "shell-view-host" });
    const modalHost = el("div", { className: "shell-modal-host" });
    this.root.appendChild(bannersHost);
    this.root.appendChild(viewHost);
    this.root.appendChild(modalHost);
    this._shell = {
      bannersHost,
      viewHost,
      modalHost,
      mountedView: null,
      authView: null,
      authMode: null,
      workspace: null,
      modalName: null,
      campsiteRefs: null,
      toyTimerRefs: null,
      virtualList: null,
    };

    this.registerServiceWorker();
    this.render(RENDER_REGIONS.ALL);
  }

  destroy() {
    this._stopToyTimerTick();
    clearMarkdownCache();
    if (this._shell?.virtualList) {
      this._shell.virtualList.destroy();
      this._shell.virtualList = null;
    }
    this._campsiteCanvas = null;
    this._lastCampsiteNodes = [];
    if (this._shell) {
      this._shell.workspace = null;
      this._shell.campsiteRefs = null;
      this._shell.toyTimerRefs = null;
      this._shell.modalName = null;
    }
  }

  registerServiceWorker() {
    if (typeof navigator !== "undefined" && "serviceWorker" in navigator) {
      navigator.serviceWorker
        .register("/sw.js", { type: "module" })
        .catch(() => {
          // Non-fatal in dev or unsupported contexts.
        });
    }
  }

  setNotice(kind, text) {
    this.state.notice = text ? { kind, text } : null;
    this.render(RENDER_REGIONS.BANNERS);
  }

  async initEncryptedCache(options = {}) {
    const keyBytes = options.keyBytes ?? (await generateAesKeyBytes());
    this.cache = new EncryptedCache({ keyBytes, adapter: options.adapter ?? null });
    await this.cache.purgeUnreadable();
  }

  _stopToyTimerTick() {
    if (this._toyTimerInterval) {
      clearInterval(this._toyTimerInterval);
      this._toyTimerInterval = null;
    }
  }

  _syncToyTimerTick() {
    const chId = this.state.activeChannelId;
    const toys = chId ? this.state.toysByChannel[chId] : null;
    const isRunning = Boolean(this.state.toysOpen && toys?.timer?.status === "running");
    if (isRunning && !this._toyTimerInterval && typeof setInterval === "function") {
      this._toyTimerInterval = setInterval(() => {
        const active = this.state.toysByChannel[this.state.activeChannelId];
        if (!active || active.timer.status !== "running" || !this.state.toysOpen) {
          this._stopToyTimerTick();
          return;
        }
        if (computeTimerRemainingMs(active.timer, Date.now()) <= 0) {
          active.timer = { ...active.timer, remainingMs: 0, status: "done", endsAtMs: null };
          this._stopToyTimerTick();
          this.render(RENDER_REGIONS.TOYS);
          return;
        }
        this.render(RENDER_REGIONS.TOYS_TIMER);
      }, 1000);
    } else if (!isRunning) {
      this._stopToyTimerTick();
    }
  }

  getChannelToys(channelId = this.state.activeChannelId) {
    if (!channelId) return createInitialToysState();
    if (!this.state.toysByChannel[channelId]) {
      this.state.toysByChannel[channelId] = createInitialToysState();
    }
    return this.state.toysByChannel[channelId];
  }

  applyChannelToyEvent(channelId, rawEvent, { appendMessage = false, author = null, isBot = false } = {}) {
    const current = this.getChannelToys(channelId);
    const res = applyToyEvent(current, rawEvent, Date.now());
    if (!res.ok) {
      this.setNotice("warning", res.error || "Rejected invalid toy_event payload.");
      return res;
    }
    this.state.toysByChannel[channelId] = res.state;
    if (appendMessage && channelId) {
      const list = this.state.messagesByChannel[channelId] ?? [];
      const now = new Date();
      const hh = String(now.getHours()).padStart(2, "0");
      const mm = String(now.getMinutes()).padStart(2, "0");
      list.push({
        id: `m-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        author: author || this.state.user?.username || "you",
        isBot,
        time: `${hh}:${mm}`,
        kind: "toy_event",
        text: "",
        toyEvent: res.event,
        reactions: [],
      });
      this.state.messagesByChannel[channelId] = list;
    }
    this._syncToyTimerTick();
    this.render(appendMessage ? (RENDER_REGIONS.TOYS | RENDER_REGIONS.MESSAGES) : RENDER_REGIONS.TOYS);
    return res;
  }

  _upsertDmThread(raw) {
    const normalized = normalizeDmThread(raw, this.state.user?.id);
    if (!normalized) return;
    const idx = this.state.dms.findIndex(
      (d) => d.id === normalized.id || d.channelId === normalized.channelId,
    );
    if (idx >= 0) {
      this.state.dms = this.state.dms.map((d, i) => (i === idx ? normalized : d));
    } else {
      this.state.dms = [...this.state.dms, normalized];
    }
  }

  handleWsEvent(frame) {
    if (!frame || typeof frame !== "object") return;
    const payload = extractWsPayload(frame);
    if (frame.type === "presence_update" && payload.user_id) {
      this.state.friends = this.state.friends.map((f) =>
        f.id === payload.user_id ? { ...f, presence: payload.status } : f,
      );
      this.render(RENDER_REGIONS.RIGHT_RAIL);
    } else if (frame.type === "cek_rotation_required") {
      const reason = typeof payload.reason === "string" && payload.reason.trim() ? payload.reason.trim() : "";
      const reasonSuffix = reason ? ` — ${reason.replaceAll("_", " ")}` : "";
      this.setNotice(
        "warning",
        `Key rotation required for channel ${payload.channel_id ?? "unknown"} (epoch + 1${reasonSuffix}).`,
      );
    } else if (frame.type === "cek_envelope_available") {
      const chId = payload.channel_id ? String(payload.channel_id) : "";
      if (chId) {
        const incomingEpoch = Number(payload.epoch);
        if (Number.isFinite(incomingEpoch) && incomingEpoch > 0) {
          this.state.channels = this.state.channels.map((c) =>
            c.id === chId && incomingEpoch > (c.epoch ?? 0) ? { ...c, epoch: incomingEpoch } : c,
          );
          this.state.dms = this.state.dms.map((d) =>
            d.channelId === chId && incomingEpoch > (d.epoch ?? 0) ? { ...d, epoch: incomingEpoch } : d,
          );
        }
        const shouldRefresh =
          chId === this.state.activeChannelId ||
          this.state.guestEnteredChannelIds.includes(chId) ||
          this.state.dms.some((d) => d.channelId === chId);
        if (shouldRefresh) {
          void this._refreshChannelEnvelopesAndMessages(chId);
        }
      }
    } else if (frame.type === "guest_entered") {
      const chId = payload.channel_id ? String(payload.channel_id) : "";
      const userId = payload.user_id ? String(payload.user_id) : "";
      const homeDomain = sanitizePeerDomain(payload.home_domain || extractHandleDomain(payload.handle)) || "remote";
      const displayName = sanitizeRemoteDisplay(payload.display_name || payload.handle || "guest", 64) || "guest";
      const handle = formatCanonicalHandle(payload.handle || displayName, homeDomain);
      if (chId && userId) {
        const list = Array.isArray(this.state.channelMembersByChannel[chId])
          ? this.state.channelMembersByChannel[chId]
          : [];
        const entry = {
          id: userId,
          username: displayName,
          display_name: displayName,
          handle,
          home_domain: homeDomain,
          is_remote: true,
          is_guest: true,
          min_epoch: Number(payload.min_epoch ?? 0),
        };
        const idx = list.findIndex((m) => String(m.id) === userId);
        const nextList = idx >= 0 ? list.map((m, i) => (i === idx ? entry : m)) : [...list, entry];
        this.state.channelMembersByChannel = {
          ...this.state.channelMembersByChannel,
          [chId]: nextList,
        };
      }
      this.state.notice = { kind: "success", text: `${displayName} ${formatVisitorBadge(homeDomain)} joined.` };
      this.render(RENDER_REGIONS.RIGHT_RAIL | RENDER_REGIONS.BANNERS);
    } else if (frame.type === "guest_left") {
      const chId = payload.channel_id ? String(payload.channel_id) : "";
      const userId = payload.user_id ? String(payload.user_id) : "";
      const homeDomain = sanitizePeerDomain(payload.home_domain || extractHandleDomain(payload.handle)) || "remote";
      const displayName = sanitizeRemoteDisplay(payload.display_name || payload.handle || "guest", 64) || "guest";
      if (chId && userId && Array.isArray(this.state.channelMembersByChannel[chId])) {
        this.state.channelMembersByChannel = {
          ...this.state.channelMembersByChannel,
          [chId]: this.state.channelMembersByChannel[chId].filter((m) => String(m.id) !== userId),
        };
      }
      this.state.notice = { kind: "warning", text: `${displayName} ${formatVisitorBadge(homeDomain)} left.` };
      this.render(RENDER_REGIONS.RIGHT_RAIL | RENDER_REGIONS.BANNERS);
    } else if (frame.type === "peer_suspended") {
      const suspendedDomain = sanitizePeerDomain(payload.peer_domain);
      if (this.state.guestMode) {
        const guestHome = sanitizePeerDomain(this.state.guestPeer?.homeDomain);
        if (!suspendedDomain || suspendedDomain === guestHome) {
          void this.returnHome({
            noticeKind: "danger",
            noticeText: "Access for your home community was suspended by this server. Returned home.",
          });
          return;
        }
      }
      if (suspendedDomain) {
        this.state.federationPeers = this.state.federationPeers.map((p) =>
          p.domain === suspendedDomain ? { ...p, status: "suspended" } : p,
        );
        const updatedMembers = {};
        for (const [chId, list] of Object.entries(this.state.channelMembersByChannel)) {
          updatedMembers[chId] = (Array.isArray(list) ? list : []).filter(
            (m) => sanitizePeerDomain(m.home_domain) !== suspendedDomain,
          );
        }
        this.state.channelMembersByChannel = updatedMembers;
      }
      this.state.notice = {
        kind: "danger",
        text: `Peer ${suspendedDomain || "unknown"} was suspended — visiting guests evicted and key rotation required.`,
      };
      this.render(RENDER_REGIONS.SIDEBAR | RENDER_REGIONS.RIGHT_RAIL | RENDER_REGIONS.BANNERS);
    } else if (frame.type === "dm_thread_created" || frame.type === "dm_members_updated") {
      this._upsertDmThread(payload);
      this.render(
        RENDER_REGIONS.SIDEBAR |
          RENDER_REGIONS.HEADER |
          (this.state.modal === "group_members" ? RENDER_REGIONS.MODAL : 0),
      );
    } else if (frame.type === "dm_removed") {
      const removedIds = new Set();
      if (payload.dm_id) removedIds.add(payload.dm_id);
      if (payload.channel_id) removedIds.add(payload.channel_id);
      if (removedIds.size > 0) {
        const matched = this.state.dms.filter(
          (d) => removedIds.has(d.id) || removedIds.has(d.channelId),
        );
        for (const d of matched) {
          if (d.id) removedIds.add(d.id);
          if (d.channelId) removedIds.add(d.channelId);
        }
        this.state.dms = this.state.dms.filter(
          (d) => !removedIds.has(d.id) && !removedIds.has(d.channelId),
        );
        for (const id of removedIds) {
          delete this.state.messagesByChannel[id];
          delete this.state.toysByChannel[id];
          this._shell?.virtualList?.clearChannel(id);
        }
        clearMarkdownCache();
        const activeChanged = removedIds.has(this.state.activeChannelId);
        if (activeChanged) {
          this.state.activeChannelId = this.state.channels[0]?.id ?? this.state.dms[0]?.channelId ?? null;
        }
        this._syncToyTimerTick();
        this.render(
          RENDER_REGIONS.SIDEBAR |
            RENDER_REGIONS.HEADER |
            RENDER_REGIONS.MESSAGES |
            RENDER_REGIONS.TOYS |
            (activeChanged ? RENDER_REGIONS.COMPOSER : 0) |
            RENDER_REGIONS.RIGHT_RAIL |
            (this.state.modal === "group_members" ? RENDER_REGIONS.MODAL : 0),
        );
      }
    } else if (frame.type === "jukebox_updated") {
      const chId = payload.channel_id || "__global__";
      const existing = this.state.jukeboxTracksByChannel[chId] ?? [];
      if (payload.action === "deleted" && payload.track_id) {
        this.state.jukeboxTracksByChannel[chId] = existing.filter((t) => t.id !== payload.track_id);
      }
    } else if (frame.type === "custom_room_updated") {
      if (payload.action === "deleted" && payload.scene_id) {
        this.state.customRooms = this.state.customRooms.filter((r) => r.scene_id !== payload.scene_id);
      }
    } else if (frame.type === "channel_updated") {
      const chObj =
        payload.channel && typeof payload.channel === "object"
          ? payload.channel
          : payload;
      const chId = chObj.id ?? chObj.channel_id;
      if (chId) {
        const incomingAi = Array.isArray(chObj.ai_agents)
          ? chObj.ai_agents.map(normalizeAiAgentBadge).filter(Boolean)
          : null;
        this.state.channels = this.state.channels.map((c) => {
          if (c.id !== chId) return c;
          const botNames = Array.isArray(chObj.bot_names) ? chObj.bot_names : (c.botNames ?? []);
          const botCount = Number(chObj.bot_count ?? botNames.length ?? c.botCount ?? 0);
          const hasBots = Boolean(chObj.has_bots ?? botCount > 0);
          return {
            ...c,
            hasBots,
            botCount,
            botNames,
            aiAgents: incomingAi !== null ? incomingAi : this._getChannelAiAgents(c),
          };
        });
        this.render(
          chId === this.state.activeChannelId
            ? RENDER_REGIONS.SIDEBAR | RENDER_REGIONS.HEADER | RENDER_REGIONS.MESSAGES
            : RENDER_REGIONS.SIDEBAR,
        );
      }
    } else if (frame.type === "server_settings_updated") {
      if (typeof payload.ai_agents_enabled === "boolean") {
        this.state.aiAgentsEnabled = payload.ai_agents_enabled;
        if (this.state.modal === "ai_agents") this.render(RENDER_REGIONS.MODAL);
      }
    } else if (
      frame.type === "ai_memory_request" ||
      frame.type === "ai_memory_forget" ||
      frame.type === "ai_memory_purge"
    ) {
      const selfId = this.state.user?.id ?? null;
      const isSelfEvent = Boolean(selfId && payload.user_id && String(payload.user_id) === String(selfId));
      const botId = payload.bot_user_id ? String(payload.bot_user_id) : "";
      const action =
        frame.type === "ai_memory_request"
          ? "view"
          : frame.type === "ai_memory_forget"
            ? "forget"
            : "ban_purge";
      // Record metadata only — never leak other users' IDs, memory data, or secrets.
      this.state.aiMemoryEvents = [
        ...this.state.aiMemoryEvents.slice(-(MAX_AI_MEMORY_EVENTS - 1)),
        {
          type: frame.type,
          action,
          bot_user_id: botId || null,
          isSelf: isSelfEvent,
          receivedAt: new Date().toISOString(),
        },
      ];
      if (isSelfEvent && botId) {
        const msg =
          action === "view"
            ? "Memory view request queued for AI agent."
            : action === "forget"
              ? "Memory forget request queued for AI agent."
              : "Memory purge requested for AI agent.";
        this.state.aiMemoryStatus = {
          ...this.state.aiMemoryStatus,
          [botId]: {
            ...(this.state.aiMemoryStatus[botId] ?? {}),
            kind: action === "view" ? "warning" : "success",
            action,
            status: "pending",
            text: msg,
            updatedAt: new Date().toISOString(),
          },
        };
      }
      if (this.state.modal === "ai_agents") this.render(RENDER_REGIONS.MODAL);
    }
  }

  _getChannelAiAgents(ch) {
    if (!ch || ch.kind !== "text") return [];
    const list = Array.isArray(ch.aiAgents)
      ? ch.aiAgents
      : Array.isArray(ch.ai_agents)
        ? ch.ai_agents
        : [];
    return list.map(normalizeAiAgentBadge).filter(Boolean);
  }

  _resolveAiAgentForMessage(message, ch) {
    if (!message || typeof message !== "object") return null;
    const agents = this._getChannelAiAgents(ch);
    if (!agents.length) return null;
    const senderId = message.sender_user_id ?? message.senderId ?? null;
    if (!senderId) return null;
    return agents.find((a) => a.bot_user_id === String(senderId)) ?? null;
  }

  openAiAgentsModal(agent = null) {
    if (this.state.guestMode) {
      this.setNotice("warning", "AI agent controls are disabled in guest mode.");
      return;
    }
    this.state.aiMemoryModalAgent = agent ? normalizeAiAgentBadge(agent) : null;
    this.state.modal = "ai_agents";
    this.render(RENDER_REGIONS.MODAL);
  }

  async requestViewAiMemories(botId, { refresh = false } = {}) {
    const id = String(botId || "").trim();
    if (!id) return null;
    this.state.aiMemoryLoading = { ...this.state.aiMemoryLoading, [id]: true };
    this.render(RENDER_REGIONS.MODAL);
    try {
      const res = await this.api.viewMyAiMemories(id, { refresh });
      const status = res?.status === "fulfilled" ? "fulfilled" : "pending";
      const responseJson =
        res && typeof res.response_json === "object" && res.response_json !== null
          ? res.response_json
          : null;
      const text =
        status === "fulfilled"
          ? responseJson
            ? "Agent returned your stored memory snapshot."
            : "No stored memories reported by this agent."
          : "View request queued — waiting for AI agent to respond.";
      this.state.aiMemoryStatus = {
        ...this.state.aiMemoryStatus,
        [id]: {
          kind: status === "fulfilled" ? "success" : "warning",
          action: "view",
          status,
          responseJson,
          text,
          updatedAt: new Date().toISOString(),
        },
      };
      return res;
    } catch (err) {
      this.state.aiMemoryStatus = {
        ...this.state.aiMemoryStatus,
        [id]: {
          kind: "danger",
          action: "view",
          status: "error",
          responseJson: null,
          text: err?.message || "Failed to request AI agent memories.",
          updatedAt: new Date().toISOString(),
        },
      };
      return null;
    } finally {
      this.state.aiMemoryLoading = { ...this.state.aiMemoryLoading, [id]: false };
      this.render(RENDER_REGIONS.MODAL);
    }
  }

  async requestForgetAiMemories(botId) {
    const id = String(botId || "").trim();
    if (!id) return null;
    this.state.aiMemoryLoading = { ...this.state.aiMemoryLoading, [id]: true };
    this.render(RENDER_REGIONS.MODAL);
    try {
      const res = await this.api.forgetMyAiMemories(id);
      const status = res?.status === "fulfilled" ? "fulfilled" : "pending";
      const text =
        status === "fulfilled"
          ? "AI agent confirmed deletion of your stored memories."
          : "Forget request queued — AI agent instructed to delete your memories.";
      this.state.aiMemoryStatus = {
        ...this.state.aiMemoryStatus,
        [id]: {
          kind: "success",
          action: "forget",
          status,
          responseJson: null,
          text,
          updatedAt: new Date().toISOString(),
        },
      };
      return res;
    } catch (err) {
      this.state.aiMemoryStatus = {
        ...this.state.aiMemoryStatus,
        [id]: {
          kind: "danger",
          action: "forget",
          status: "error",
          responseJson: null,
          text: err?.message || "Failed to request AI agent memory deletion.",
          updatedAt: new Date().toISOString(),
        },
      };
      return null;
    } finally {
      this.state.aiMemoryLoading = { ...this.state.aiMemoryLoading, [id]: false };
      this.render(RENDER_REGIONS.MODAL);
    }
  }

  async createGroupDmFromDraft() {
    const uniqueIds = Array.from(new Set(this.state.groupDraftMemberIds));
    if (uniqueIds.length < MIN_GROUP_DM_PICK || uniqueIds.length > MAX_GROUP_DM_PICK) {
      this.setNotice("warning", `Select between ${MIN_GROUP_DM_PICK} and ${MAX_GROUP_DM_PICK} friends for a group DM.`);
      return;
    }
    if (this.state.demoMode) {
      const selfId = this.state.user?.id || "demo-user";
      const selfName = this.state.user?.username || "wanderer";
      const picked = this.state.friends.filter((f) => uniqueIds.includes(f.id));
      if (picked.some((f) => f.isRemote || f.is_remote || isRemoteHandle(f.handle, this.state.homeDomain))) {
        this.setNotice("warning", FEDERATION_ERROR_MESSAGES.federated_group_dms_not_supported);
        return;
      }
      const id = `dm-group-${Date.now()}`;
      const newDm = normalizeDmThread(
        {
          dm_id: id,
          channel_id: id,
          is_group: true,
          owner_id: selfId,
          participants: [
            { id: selfId, username: selfName, presence: "online" },
            ...picked.map((f) => ({ id: f.id, username: f.username, handle: f.handle, presence: f.presence })),
          ],
          unread_count: 0,
        },
        selfId,
      );
      this.state.dms = [...this.state.dms, newDm];
      this.state.activeChannelId = newDm.channelId;
      this.state.groupDraftMemberIds = [];
      this.state.modal = null;
      this.state.notice = { kind: "success", text: `Created group DM (${newDm.memberCount} members).` };
      this.render(
        RENDER_REGIONS.BANNERS |
          RENDER_REGIONS.SIDEBAR |
          RENDER_REGIONS.HEADER |
          RENDER_REGIONS.MESSAGES |
          RENDER_REGIONS.TOYS |
          RENDER_REGIONS.RIGHT_RAIL |
          RENDER_REGIONS.COMPOSER |
          RENDER_REGIONS.MODAL,
      );
      return;
    }
    try {
      const created = await this.api.createGroupDm(uniqueIds, null);
      const normalized = normalizeDmThread(created, this.state.user?.id);
      if (normalized) {
        this._upsertDmThread(created);
        this.state.activeChannelId = normalized.channelId;
      }
      this.state.groupDraftMemberIds = [];
      this.state.modal = null;
      this.state.notice = { kind: "success", text: "Group DM created." };
      this.render(
        RENDER_REGIONS.BANNERS |
          RENDER_REGIONS.SIDEBAR |
          RENDER_REGIONS.HEADER |
          RENDER_REGIONS.MESSAGES |
          RENDER_REGIONS.TOYS |
          RENDER_REGIONS.RIGHT_RAIL |
          RENDER_REGIONS.COMPOSER |
          RENDER_REGIONS.MODAL,
      );
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Failed to create group DM."));
    }
  }

  async sendFriendRequest(rawHandle) {
    if (this.state.guestMode) {
      this.setNotice("warning", "Friends are disabled while visiting a federated server.");
      return null;
    }
    const handle = String(rawHandle ?? "").replace(CONTROL_CHARS_RE, "").trim().toLowerCase();
    if (!handle) return null;
    if (this.state.demoMode) {
      const canonical = formatCanonicalHandle(handle, this.state.homeDomain || "campfire.local");
      const domain = extractHandleDomain(canonical);
      const isRemote = isRemoteHandle(canonical, this.state.homeDomain || "campfire.local");
      const displayUser = canonical.split("@")[0];
      const friend = {
        id: `u-req-${Date.now()}`,
        username: displayUser,
        handle: canonical,
        home_domain: domain || this.state.homeDomain || "campfire.local",
        is_remote: isRemote,
        isRemote,
        status: "pending_out",
        presence: "offline",
        isBot: false,
      };
      this.state.friends = [...this.state.friends, friend];
      this.state.friendHandleInput = "";
      this.state.notice = { kind: "success", text: `Friend request sent to ${canonical}.` };
      this.render(RENDER_REGIONS.RIGHT_RAIL | RENDER_REGIONS.BANNERS);
      return friend;
    }
    try {
      const res = await this.api.sendFriendRequest(handle);
      const canonical = formatCanonicalHandle(
        res?.peer_handle || handle,
        res?.peer_domain || this.state.homeDomain,
      );
      const domain = sanitizePeerDomain(res?.peer_domain || extractHandleDomain(canonical));
      const isRemote = isRemoteHandle(canonical, this.state.homeDomain);
      const entry = {
        id: res?.peer_user_id || res?.id || canonical,
        username: sanitizeRemoteDisplay(res?.display_name || res?.username || canonical.split("@")[0], 64),
        handle: canonical,
        home_domain: domain,
        is_remote: isRemote,
        isRemote,
        status: res?.status || "pending_out",
        presence: res?.presence || "offline",
        isBot: Boolean(res?.is_bot),
      };
      const exists = this.state.friends.some((f) => f.id === entry.id || f.handle === entry.handle);
      this.state.friends = exists
        ? this.state.friends.map((f) => (f.id === entry.id || f.handle === entry.handle ? entry : f))
        : [...this.state.friends, entry];
      this.state.friendHandleInput = "";
      this.state.notice = { kind: "success", text: `Friend request sent to ${canonical}.` };
      this.render(RENDER_REGIONS.RIGHT_RAIL | RENDER_REGIONS.BANNERS);
      return res;
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Failed to send friend request."));
      return null;
    }
  }

  async startDmWithFriend(friend) {
    if (this.state.guestMode) {
      this.setNotice("warning", "Direct messages are disabled while visiting a federated server.");
      return null;
    }
    if (!friend) return null;
    if (this.state.demoMode) {
      const existing = this.state.dms.find((d) => !d.is_group && d.handle === friend.handle);
      if (existing) {
        this.state.activeChannelId = existing.channelId;
        this.render(
          RENDER_REGIONS.SIDEBAR |
            RENDER_REGIONS.HEADER |
            RENDER_REGIONS.MESSAGES |
            RENDER_REGIONS.TOYS |
            RENDER_REGIONS.RIGHT_RAIL |
            RENDER_REGIONS.COMPOSER,
        );
        return existing;
      }
      const dm = normalizeDmThread(
        {
          dm_id: `dm-${Date.now()}`,
          channel_id: `ch-dm-${Date.now()}`,
          is_group: false,
          peer: friend.username,
          handle: friend.handle,
          presence: friend.presence,
          participants: [
            {
              id: friend.id,
              username: friend.username,
              handle: friend.handle,
              presence: friend.presence,
            },
          ],
        },
        this.state.user?.id,
      );
      this.state.dms = [...this.state.dms, dm];
      this.state.activeChannelId = dm.channelId;
      this.render(
        RENDER_REGIONS.SIDEBAR |
          RENDER_REGIONS.HEADER |
          RENDER_REGIONS.MESSAGES |
          RENDER_REGIONS.TOYS |
          RENDER_REGIONS.RIGHT_RAIL |
          RENDER_REGIONS.COMPOSER,
      );
      return dm;
    }
    try {
      const created = await this.api.createDm(
        friend.handle ? { peerHandle: friend.handle } : { peerUserId: friend.id },
      );
      const normalized = normalizeDmThread(created, this.state.user?.id);
      if (normalized) {
        this._upsertDmThread(created);
        this.state.activeChannelId = normalized.channelId;
      }
      this.render(
        RENDER_REGIONS.SIDEBAR |
          RENDER_REGIONS.HEADER |
          RENDER_REGIONS.MESSAGES |
          RENDER_REGIONS.TOYS |
          RENDER_REGIONS.RIGHT_RAIL |
          RENDER_REGIONS.COMPOSER,
      );
      return created;
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Failed to open direct message."));
      return null;
    }
  }

  async selectChannel(channelId) {
    if (!channelId) return;
    const prevChannelId = this.state.activeChannelId;
    if (
      this.state.guestMode &&
      prevChannelId &&
      prevChannelId !== channelId &&
      this.state.guestEnteredChannelIds.includes(prevChannelId)
    ) {
      await this.api.guestLeaveChannel(prevChannelId).catch(() => {});
      this.state.guestEnteredChannelIds = this.state.guestEnteredChannelIds.filter(
        (id) => id !== prevChannelId,
      );
      const nextMinEpochs = { ...this.state.guestMinEpochByChannel };
      delete nextMinEpochs[prevChannelId];
      this.state.guestMinEpochByChannel = nextMinEpochs;
    }
    this.state.activeChannelId = channelId;
    this.state.sidebarOpen = false;
    const ch = this.state.channels.find((c) => c.id === channelId);
    if (ch) ch.unread = 0;
    const dm = this.state.dms.find((d) => d.channelId === channelId);
    if (dm) dm.unread = 0;
    if (this.state.guestMode && ch) {
      await this.enterGuestChannel(channelId);
    }
    this._syncToyTimerTick();
    this.render(
      RENDER_REGIONS.SIDEBAR |
        RENDER_REGIONS.HEADER |
        RENDER_REGIONS.MESSAGES |
        RENDER_REGIONS.TOYS |
        RENDER_REGIONS.RIGHT_RAIL |
        RENDER_REGIONS.COMPOSER,
    );
  }

  async _refreshChannelEnvelopesAndMessages(channelId) {
    if (!channelId || !this.api || typeof this.api.getMyEnvelopes !== "function") return;
    try {
      await this.api.getMyEnvelopes(channelId).catch(() => null);
      const messagesRes = await this.api.listMessages(channelId).catch(() => null);
      if (Array.isArray(messagesRes)) {
        this.state.messagesByChannel = {
          ...this.state.messagesByChannel,
          [channelId]: messagesRes.map((m) => ({
            id: m.id,
            author: sanitizeRemoteDisplay(m.author_username || m.author || "member", 64),
            home_domain: sanitizePeerDomain(m.home_domain || m.author_home_domain),
            is_remote: Boolean(m.is_remote),
            is_guest: Boolean(m.is_guest),
            isBot: Boolean(m.is_bot),
            time: m.created_at ? String(m.created_at).slice(11, 16) : "",
            text: typeof m.text === "string" ? m.text : "[Encrypted message — PQ key envelope pending]",
            reactions: [],
          })),
        };
        this.render(RENDER_REGIONS.MESSAGES);
      }
    } catch {
      // Ignore transient refresh failures.
    }
  }

  async enterGuestChannel(channelId) {
    if (!this.state.guestMode || !channelId) return null;
    try {
      const enterRes = await this.api.guestEnterChannel(channelId);
      const enteredSet = new Set(this.state.guestEnteredChannelIds);
      enteredSet.add(channelId);
      this.state.guestEnteredChannelIds = Array.from(enteredSet);
      this.state.guestMinEpochByChannel = {
        ...this.state.guestMinEpochByChannel,
        [channelId]: Number(enterRes?.min_epoch ?? enterRes?.current_key_epoch ?? 1),
      };
      // Only fetch envelopes/messages AFTER guest/enter succeeds (zero-history floor).
      await this._refreshChannelEnvelopesAndMessages(channelId);
      if (enterRes?.cek_rotation_required) {
        this.setNotice(
          "warning",
          `Waiting for room members to rotate channel key to epoch ${Number(enterRes.current_key_epoch ?? 0) + 1} for zero-history access.`,
        );
      }
      this.render(RENDER_REGIONS.MESSAGES | RENDER_REGIONS.RIGHT_RAIL);
      return enterRes;
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Unable to enter federated channel."));
      return null;
    }
  }

  async openCampsiteModal() {
    if (this.state.guestMode) {
      this.setNotice("warning", "Return home to explore The Campsite discovery directory.");
      return;
    }
    this.state.modal = "campsite";
    this.render(RENDER_REGIONS.MODAL);
    if (this.state.campsiteCards.length === 0 && !this.state.campsiteLoading && !this.state.demoMode) {
      await this.refreshCampsiteDirectory();
    }
  }

  async refreshCampsiteDirectory({ verifierFn = null } = {}) {
    this.state.campsiteLoading = true;
    this.state.campsiteError = "";
    this.render(
      this.state.modal === "campsite" && this._shell?.campsiteRefs
        ? RENDER_REGIONS.CAMPSITE_BODY
        : RENDER_REGIONS.MODAL,
    );
    try {
      const source = this.state.campsiteSource;
      const rawEntries = [];
      let total = 0;

      if (source === "nexus") {
        const relayUrl = String(this.state.campsiteRelayUrl || "").trim();
        if (!relayUrl) {
          throw new ApiError("Enter an https:// Nexus relay URL first.", {
            code: "invalid_peer_url",
          });
        }
        const payload = await this.api.fetchNexusDirectory(relayUrl, {
          q: this.state.campsiteQuery,
          tag: this.state.campsiteTag,
          theme: this.state.campsiteTheme,
          minOpenSeats: this.state.campsiteMinOpenSeats,
        });
        const list = Array.isArray(payload?.cards) ? payload.cards : [];
        for (const item of list) {
          rawEntries.push({ envelope: item, hopDistance: 2, isLocal: false });
        }
        total = Number.isFinite(Number(payload?.total)) ? Number(payload.total) : list.length;
      } else {
        const payload = await this.api.getFederationDirectory();
        if (payload?.local_card) {
          rawEntries.push({ envelope: payload.local_card, hopDistance: 0, isLocal: true });
        }
        const list = Array.isArray(payload?.cards) ? payload.cards : [];
        for (const item of list) {
          rawEntries.push({
            envelope: item,
            hopDistance: Number(item?.hop_distance) === 2 ? 2 : 1,
            isLocal: false,
          });
        }
        total = rawEntries.length;
      }

      const effectiveVerifier =
        typeof verifierFn === "function"
          ? verifierFn
          : isPqAvailable()
            ? (pubKeyBytes, messageBytes, sigBytes) =>
                pqSigVerify(messageBytes, sigBytes, pubKeyBytes)
            : null;

      const verifiedCards = [];
      const seenDomains = new Set();
      let rejectedCount = 0;
      for (const raw of rawEntries) {
        const res = await validateAndVerifyServerCardEnvelope(raw.envelope, {
          verifierFn: effectiveVerifier,
        });
        if (!res.ok) {
          rejectedCount += 1;
          continue;
        }
        // Fail closed: never accept or display unverified third-party Nexus cards.
        if (source === "nexus" && !raw.isLocal && !res.signatureVerified) {
          rejectedCount += 1;
          continue;
        }
        if (seenDomains.has(res.domain)) continue;
        seenDomains.add(res.domain);
        const unverifiedGossip =
          source === "neighborhood" && !raw.isLocal && !res.signatureVerified;
        verifiedCards.push({
          card: res.card,
          signature: res.signature,
          domain: res.domain,
          hop_distance: raw.hopDistance,
          isLocal: raw.isLocal,
          signatureVerified: res.signatureVerified,
          source,
          unverifiedGossip,
        });
      }

      this.state.campsiteCards = verifiedCards;
      this.state.campsiteEdges = buildMutualEdges(verifiedCards);
      this.state.campsiteTotal = total || verifiedCards.length;
      if (
        !this.state.campsiteSelectedDomain ||
        !seenDomains.has(this.state.campsiteSelectedDomain)
      ) {
        this.state.campsiteSelectedDomain = verifiedCards[0]?.domain || "";
      }
      if (verifiedCards.length === 0 && rejectedCount > 0) {
        this.state.campsiteError =
          source === "nexus" && !effectiveVerifier
            ? `Post-quantum verifier unavailable: rejected ${rejectedCount} unverified Nexus server card(s).`
            : `${rejectedCount} server card(s) failed verification and were hidden.`;
      }
    } catch (err) {
      this.state.campsiteCards = [];
      this.state.campsiteEdges = [];
      this.state.campsiteSelectedDomain = "";
      this.state.campsiteTotal = 0;
      this.state.campsiteError =
        err?.message || "Failed to load Campfire discovery directory.";
    } finally {
      this.state.campsiteLoading = false;
      this.render(
        this.state.modal === "campsite" && this._shell?.campsiteRefs
          ? RENDER_REGIONS.CAMPSITE_BODY
          : RENDER_REGIONS.MODAL,
      );
    }
  }

  async visitCampsiteCard(entry) {
    if (!entry?.card) return false;
    const card = entry.card;
    const domain = String(card.domain || "").trim().toLowerCase();
    const existing = this.state.federationPeers.find(
      (p) =>
        p?.status === "peered" &&
        String(p.rawDomain || p.domain || "").trim().toLowerCase() === domain,
    );
    if (!existing) {
      this.setNotice(
        "warning",
        "This server is not an active peered portal. Copy its URL to connect directly.",
      );
      return false;
    }
    const ok = await this.visitPortal(existing);
    if (ok && this.state.modal === "campsite") {
      this.state.modal = null;
      this.render(RENDER_REGIONS.MODAL);
    }
    return ok;
  }

  _drawCampsiteCanvas() {
    if (this.state.modal !== "campsite" || this.state.campsiteView !== "map") {
      this._lastCampsiteNodes = [];
      return;
    }
    const canvas = this._campsiteCanvas;
    if (!canvas) return;
    const filtered = filterDirectoryCards(this.state.campsiteCards, {
      query: this.state.campsiteQuery,
      tag: this.state.campsiteTag,
      theme: this.state.campsiteTheme,
      minOpenSeats: this.state.campsiteMinOpenSeats,
    });
    const rendered = renderConstellationCanvas(
      canvas,
      filtered,
      this.state.campsiteEdges,
      this.state.campsiteSelectedDomain,
    );
    this._lastCampsiteNodes = rendered.nodes || [];
  }

  _mountCampsiteModal(close) {
    const applyFilters = () => {
      this.render(RENDER_REGIONS.CAMPSITE_BODY);
    };
    const handleFilterKey = (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        applyFilters();
      }
    };
    const relayInput = el("input", {
      type: "url",
      placeholder: "https://nexus.campfire.example",
      value: this.state.campsiteRelayUrl,
      "aria-label": "Nexus relay URL",
      onInput: (e) => {
        this.state.campsiteRelayUrl = e.target.value;
      },
      onKeyDown: (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          void this.refreshCampsiteDirectory();
        }
      },
    });
    const queryInput = el("input", {
      type: "search",
      placeholder: "Search communities or rooms...",
      value: this.state.campsiteQuery,
      "aria-label": "Search communities",
      onInput: (e) => {
        this.state.campsiteQuery = e.target.value;
      },
      onChange: applyFilters,
      onKeyDown: handleFilterKey,
    });
    const tagInput = el("input", {
      type: "text",
      placeholder: "tag (e.g. cozy)",
      value: this.state.campsiteTag,
      "aria-label": "Filter by tag",
      onInput: (e) => {
        this.state.campsiteTag = e.target.value;
      },
      onChange: applyFilters,
      onKeyDown: handleFilterKey,
    });
    const themeInput = el("input", {
      type: "text",
      placeholder: "theme (e.g. forest)",
      value: this.state.campsiteTheme,
      "aria-label": "Filter by theme",
      onInput: (e) => {
        this.state.campsiteTheme = e.target.value;
      },
      onChange: applyFilters,
      onKeyDown: handleFilterKey,
    });
    const seatsInput = el("input", {
      type: "number",
      min: "0",
      max: "16",
      placeholder: "min seats",
      value: this.state.campsiteMinOpenSeats,
      "aria-label": "Minimum open seats",
      onInput: (e) => {
        this.state.campsiteMinOpenSeats = e.target.value;
      },
      onChange: applyFilters,
      onKeyDown: handleFilterKey,
    });

    const srcNeighborhoodBtn = el(
      "button",
      {
        type: "button",
        className: this.state.campsiteSource === "neighborhood" ? "primary" : "",
        onClick: () => {
          this.state.campsiteSource = "neighborhood";
          void this.refreshCampsiteDirectory();
        },
      },
      ["Neighborhood (1–2 hops)"],
    );
    const srcNexusBtn = el(
      "button",
      {
        type: "button",
        className: this.state.campsiteSource === "nexus" ? "primary" : "",
        onClick: () => {
          this.state.campsiteSource = "nexus";
          this.render(RENDER_REGIONS.CAMPSITE_BODY);
        },
      },
      ["Nexus / Campsite Relay"],
    );
    const viewMapBtn = el(
      "button",
      {
        type: "button",
        className: this.state.campsiteView === "map" ? "primary" : "",
        onClick: () => {
          this.state.campsiteView = "map";
          this.render(RENDER_REGIONS.CAMPSITE_BODY);
        },
      },
      ["2D Constellation Map"],
    );
    const viewListBtn = el(
      "button",
      {
        type: "button",
        className: this.state.campsiteView !== "map" ? "primary" : "",
        onClick: () => {
          this.state.campsiteView = "list";
          this.render(RENDER_REGIONS.CAMPSITE_BODY);
        },
      },
      ["Searchable List"],
    );

    const nexusRow = el("div", { className: "campsite-relay-row hidden" }, [
      relayInput,
      el(
        "button",
        {
          type: "button",
          className: "primary",
          onClick: () => {
            void this.refreshCampsiteDirectory();
          },
        },
        ["Load"],
      ),
    ]);
    const neighborhoodStatsSpan = el("span", { className: "muted" }, [""]);
    const neighborhoodRow = el("div", { className: "row-inline" }, [
      el(
        "button",
        {
          type: "button",
          onClick: () => {
            void this.refreshCampsiteDirectory();
          },
        },
        ["Refresh Neighborhood"],
      ),
      neighborhoodStatsSpan,
    ]);

    const errorHost = el("div", { className: "campsite-error-host" });
    const resultsHost = el("div", { className: "campsite-results-host" });
    const previewHost = el("div", { className: "campsite-preview-host" });

    this._shell.campsiteRefs = {
      srcNeighborhoodBtn,
      srcNexusBtn,
      viewMapBtn,
      viewListBtn,
      nexusRow,
      neighborhoodRow,
      neighborhoodStatsSpan,
      relayInput,
      queryInput,
      tagInput,
      themeInput,
      seatsInput,
      errorHost,
      resultsHost,
      previewHost,
      canvasActive: false,
      close,
    };

    this._patchCampsiteBody();

    return [
      el("div", { className: "campsite-toolbar" }, [
        el("div", { className: "row-inline" }, [srcNeighborhoodBtn, srcNexusBtn]),
        el("div", { className: "row-inline" }, [viewMapBtn, viewListBtn]),
      ]),
      nexusRow,
      neighborhoodRow,
      el("div", { className: "campsite-filters" }, [
        queryInput,
        tagInput,
        themeInput,
        seatsInput,
        el("button", { type: "button", onClick: applyFilters }, ["Filter"]),
      ]),
      errorHost,
      resultsHost,
      previewHost,
    ];
  }

  _patchCampsiteBody() {
    const refs = this._shell?.campsiteRefs;
    if (!refs) return;
    const filtered = filterDirectoryCards(this.state.campsiteCards, {
      query: this.state.campsiteQuery,
      tag: this.state.campsiteTag,
      theme: this.state.campsiteTheme,
      minOpenSeats: this.state.campsiteMinOpenSeats,
    });
    const selectedEntry =
      filtered.find((e) => e.domain === this.state.campsiteSelectedDomain) || filtered[0] || null;
    if (selectedEntry && selectedEntry.domain !== this.state.campsiteSelectedDomain) {
      this.state.campsiteSelectedDomain = selectedEntry.domain;
    }

    const isMap = this.state.campsiteView === "map";
    const isNexus = this.state.campsiteSource === "nexus";

    refs.srcNeighborhoodBtn.className = !isNexus ? "primary" : "";
    refs.srcNexusBtn.className = isNexus ? "primary" : "";
    refs.viewMapBtn.className = isMap ? "primary" : "";
    refs.viewListBtn.className = !isMap ? "primary" : "";
    refs.nexusRow.className = isNexus ? "campsite-relay-row" : "campsite-relay-row hidden";
    refs.neighborhoodRow.className = !isNexus ? "row-inline" : "row-inline hidden";
    refs.neighborhoodStatsSpan.textContent = `${filtered.length} shown · ${this.state.campsiteEdges.length} mutual portals`;

    syncInputValue(refs.relayInput, this.state.campsiteRelayUrl);
    syncInputValue(refs.queryInput, this.state.campsiteQuery);
    syncInputValue(refs.tagInput, this.state.campsiteTag);
    syncInputValue(refs.themeInput, this.state.campsiteTheme);
    syncInputValue(refs.seatsInput, this.state.campsiteMinOpenSeats);

    replaceChildrenSafe(
      refs.errorHost,
      this.state.campsiteError
        ? [el("div", { className: "banner danger" }, [this.state.campsiteError])]
        : [],
    );

    if (this.state.campsiteLoading) {
      this._campsiteCanvas = null;
      refs.canvasActive = false;
      replaceChildrenSafe(refs.resultsHost, [
        el("div", { className: "campsite-empty muted" }, ["Loading verified server cards..."]),
      ]);
    } else if (filtered.length === 0) {
      this._campsiteCanvas = null;
      refs.canvasActive = false;
      replaceChildrenSafe(refs.resultsHost, [
        el("div", { className: "campsite-empty muted" }, [
          this.state.campsiteCards.length === 0
            ? "No listed communities loaded yet. Click Load to query the selected source."
            : "No communities match the active filters.",
        ]),
      ]);
    } else if (isMap) {
      if (!refs.canvasActive || !this._campsiteCanvas) {
        const canvas = el("canvas", {
          className: "campsite-canvas",
          width: "640",
          height: "300",
          role: "img",
          "aria-label": "2D Campsite Constellation Map",
          onClick: (e) => {
            const rect = canvas.getBoundingClientRect?.();
            if (!rect || rect.width <= 0 || rect.height <= 0) return;
            const x = ((e.clientX - rect.left) / rect.width) * Number(canvas.width || 640);
            const y = ((e.clientY - rect.top) / rect.height) * Number(canvas.height || 300);
            let hit = null;
            let bestDist = Infinity;
            for (const node of this._lastCampsiteNodes || []) {
              const dx = x - node.x;
              const dy = y - node.y;
              const d = Math.hypot(dx, dy);
              if (d <= node.radius + 10 && d < bestDist) {
                bestDist = d;
                hit = node;
              }
            }
            if (hit) {
              this.state.campsiteSelectedDomain = hit.domain;
              this.render(RENDER_REGIONS.CAMPSITE_BODY);
            }
          },
        });
        this._campsiteCanvas = canvas;
        refs.canvasActive = true;
        replaceChildrenSafe(refs.resultsHost, [
          el("div", { className: "campsite-map-wrap" }, [canvas]),
        ]);
      }
    } else {
      this._campsiteCanvas = null;
      refs.canvasActive = false;
      replaceChildrenSafe(refs.resultsHost, [
        el(
          "div",
          { className: "campsite-list" },
          filtered.map((entry) => {
            const c = entry.card;
            const stats = summarizeCardRooms(c);
            const safeDomain = sanitizePeerDomain(c.domain) || "unknown";
            const safeName = sanitizeRemoteDisplay(c.community_name || safeDomain, 120);
            const safeDesc = sanitizeRemoteDisplay(c.description || "", 200);
            const active = selectedEntry && entry.domain === selectedEntry.domain;
            const hopLabel = entry.isLocal ? "Home" : `Hop ${entry.hop_distance || 1}`;
            const isUnverifiedGossip = Boolean(
              entry.unverifiedGossip ||
                (!entry.isLocal && entry.source === "neighborhood" && !entry.signatureVerified),
            );
            return el(
              "button",
              {
                type: "button",
                className: active ? "campsite-list-item active" : "campsite-list-item",
                onClick: () => {
                  this.state.campsiteSelectedDomain = entry.domain;
                  this.render(RENDER_REGIONS.CAMPSITE_BODY);
                },
              },
              [
                el("div", { className: "campsite-list-head" }, [
                  el("span", { className: "campsite-list-name" }, [safeName]),
                  el("span", { className: "badge" }, [hopLabel]),
                  !entry.signatureVerified
                    ? el(
                        "span",
                        {
                          className: "badge warning",
                          title:
                            "Browser JS does not run native ML-DSA-65 verification unless a PQ verifier hook is configured.",
                        },
                        ["Unverified in browser"],
                      )
                    : el("span", { className: "badge live" }, ["Signature verified"]),
                  isUnverifiedGossip
                    ? el(
                        "span",
                        {
                          className: "badge warning",
                          title:
                            "Non-local neighborhood gossip card was not PQ-signature verified in this browser.",
                        },
                        ["Unverified gossip"],
                      )
                    : null,
                  el("span", { className: stats.openSeats > 0 ? "badge live" : "badge" }, [
                    `${stats.totalOccupants}/${stats.totalCapacity} seated`,
                  ]),
                ]),
                el("div", { className: "muted campsite-list-domain" }, [safeDomain]),
                safeDesc ? el("div", { className: "campsite-list-desc" }, [safeDesc]) : null,
              ],
            );
          }),
        ),
      ]);
    }

    let previewPanel = null;
    if (selectedEntry) {
      const c = selectedEntry.card;
      const safeDomain = sanitizePeerDomain(c.domain) || "unknown";
      const safeName = sanitizeRemoteDisplay(c.community_name || safeDomain, 120);
      const safeDesc = sanitizeRemoteDisplay(c.description || "No description provided.", 500);
      const safeTags = Array.isArray(c.tags)
        ? c.tags.slice(0, 12).map((t) => sanitizeRemoteDisplay(t, 24)).filter(Boolean)
        : [];
      const safeRooms = Array.isArray(c.listed_rooms) ? c.listed_rooms.slice(0, 32) : [];
      const rawLink = typeof c.public_link === "string" ? sanitizeUrl(c.public_link) : null;
      const safePublicLink = rawLink && rawLink.startsWith("https://") ? rawLink : null;
      const rawApiBase = typeof c.api_base_url === "string" ? sanitizeUrl(c.api_base_url) : null;
      const safeCopyUrl =
        safePublicLink ||
        (rawApiBase && (rawApiBase.startsWith("https://") || rawApiBase.startsWith("http://"))
          ? rawApiBase
          : `https://${safeDomain}`);
      const hopLabel = selectedEntry.isLocal ? "Home Server" : `Hop ${selectedEntry.hop_distance || 1}`;
      const isSelectedUnverifiedGossip = Boolean(
        selectedEntry.unverifiedGossip ||
          (!selectedEntry.isLocal &&
            selectedEntry.source === "neighborhood" &&
            !selectedEntry.signatureVerified),
      );
      const isPeeredLocal = this.state.federationPeers.some(
        (p) =>
          p.status === "peered" &&
          String(p.rawDomain || p.domain || "").trim().toLowerCase() === selectedEntry.domain,
      );

      previewPanel = el("div", { className: "campsite-preview" }, [
        el("div", { className: "campsite-preview-head" }, [
          el("div", {}, [
            el("h3", { className: "campsite-preview-title" }, [safeName]),
            el("div", { className: "muted" }, [safeDomain]),
          ]),
          el("div", { className: "row-inline" }, [
            el("span", { className: "badge" }, [hopLabel]),
            el("span", { className: "badge" }, [c.require_invite ? "Invite Only" : "Open"]),
            !selectedEntry.signatureVerified
              ? el(
                  "span",
                  {
                    className: "badge warning",
                    title:
                      "Browser JS does not run native ML-DSA-65 verification unless a PQ verifier hook is configured.",
                  },
                  ["Unverified in browser"],
                )
              : el("span", { className: "badge live" }, ["Signature verified"]),
            isSelectedUnverifiedGossip
              ? el(
                  "span",
                  {
                    className: "badge warning",
                    title:
                      "Non-local neighborhood gossip card was not PQ-signature verified in this browser.",
                  },
                  ["Unverified gossip"],
                )
              : null,
            isPeeredLocal ? el("span", { className: "badge live" }, ["Peered"]) : null,
          ]),
        ]),
        el("div", { className: "campsite-preview-desc" }, [safeDesc]),
        safeTags.length > 0
          ? el(
              "div",
              { className: "row-inline" },
              safeTags.map((t) => el("span", { className: "badge" }, [`#${t}`])),
            )
          : null,
        safePublicLink
          ? el("div", {}, [
              el(
                "a",
                { href: safePublicLink, target: "_blank", rel: "noopener noreferrer" },
                [safePublicLink],
              ),
            ])
          : null,
        el("div", { className: "section-label" }, [
          `Listed Public Rooms (${safeRooms.length})`,
        ]),
        safeRooms.length > 0
          ? el(
              "div",
              { className: "campsite-rooms" },
              safeRooms.map((r) => {
                const occ = Math.max(0, Number(r?.occupant_count) || 0);
                const maxOcc = Math.max(0, Number(r?.max_occupants) || 0);
                const roomName = sanitizeRemoteDisplay(r?.name || "room", 100);
                const roomType = sanitizeRemoteDisplay(r?.type || "campfire", 24);
                const roomTheme = r?.theme_tag ? sanitizeRemoteDisplay(r.theme_tag, 40) : "";
                return el("div", { className: "campsite-room-row" }, [
                  el("span", { className: "campsite-room-name" }, [
                    `# ${roomName}`,
                  ]),
                  el("span", { className: "row-inline" }, [
                    roomTheme ? el("span", { className: "badge" }, [roomTheme]) : null,
                    el("span", { className: "badge" }, [roomType]),
                    el("span", { className: occ > 0 ? "badge live" : "badge" }, [
                      `${occ}/${maxOcc}`,
                    ]),
                  ]),
                ]);
              }),
            )
          : el("div", { className: "muted" }, ["No public rooms listed."]),
        el("div", { className: "row-inline" }, [
          !selectedEntry.isLocal && isPeeredLocal
            ? el(
                "button",
                {
                  type: "button",
                  className: "primary",
                  onClick: () => {
                    void this.visitCampsiteCard(selectedEntry);
                  },
                },
                ["Visit via Portal"],
              )
            : !selectedEntry.isLocal
              ? el("div", { className: "row-inline" }, [
                  el("span", { className: "badge warning" }, ["Not peered"]),
                  el(
                    "button",
                    {
                      type: "button",
                      onClick: async () => {
                        const clip = globalThis.navigator?.clipboard;
                        if (clip && typeof clip.writeText === "function") {
                          try {
                            await clip.writeText(safeCopyUrl);
                            this.setNotice("info", `Copied URL: ${safeCopyUrl}`);
                            return;
                          } catch {
                            // Fall through to manual copy notice.
                          }
                        }
                        this.setNotice("info", `Server URL: ${safeCopyUrl}`);
                      },
                    },
                    ["Copy URL"],
                  ),
                ])
              : null,
          el("button", { type: "button", onClick: refs.close }, ["Close"]),
        ]),
      ]);
    }
    replaceChildrenSafe(refs.previewHost, previewPanel ? [previewPanel] : []);
    this._drawCampsiteCanvas();
  }

  renderCampsiteModal(close) {
    return this._mountCampsiteModal(close);
  }

  async visitPortal(peerInput) {
    if (this.state.guestMode) {
      this.setNotice("warning", "Return home before visiting another federated server.");
      return false;
    }
    const peer = normalizeFederationPeer(peerInput);
    if (!peer || peer.status !== "peered") {
      this.setNotice("danger", "Selected server is not an active peered portal.");
      return false;
    }
    const homeApi = this.api;
    const homeWs = this.ws;
    const candidateBase = peer.base_url || `https://${peer.rawDomain}`;
    try {
      const safeCandidateBase = enforceSecurePeerUrl(candidateBase, {
        label: "Peer discovery URL",
      });
      const allowedHosts = new Set();
      try {
        allowedHosts.add(new URL(`https://${peer.rawDomain}`).hostname.toLowerCase());
      } catch {
        allowedHosts.add(peer.rawDomain.toLowerCase());
      }
      if (peer.base_url) {
        try {
          allowedHosts.add(new URL(peer.base_url).hostname.toLowerCase());
        } catch {
          // Ignore unparseable pinned base_url; candidate validation above handles it.
        }
      }

      // 1. Discover /.well-known/campfire-server without sending home auth/cookies.
      const wellKnown = await homeApi.discoverWellKnown(safeCandidateBase);
      if (wellKnown?.federation_enabled === false) {
        throw new ApiError("federation_disabled", { code: "federation_disabled" });
      }
      const pinnedFp = String(peer.fingerprint_sha384 ?? "").trim().toLowerCase();
      const wkFp = String(wellKnown?.server_sig_fingerprint_sha384 ?? "").trim().toLowerCase();
      if (!pinnedFp || !wkFp) {
        throw new ApiError("Peer server PQ key fingerprint missing — connection refused.", {
          code: "peer_fingerprint_missing",
        });
      }
      if (!constantTimeEqual(wkFp, pinnedFp)) {
        throw new ApiError("Peer server PQ key fingerprint mismatch — connection refused.", {
          code: "peer_fingerprint_mismatch",
        });
      }
      const peerBaseUrl = enforceSecurePeerUrl(wellKnown?.api_base_url || safeCandidateBase, {
        label: "Peer api_base_url",
      });
      const peerApiHost = new URL(peerBaseUrl).hostname.toLowerCase();
      if (!allowedHosts.has(peerApiHost)) {
        throw new ApiError(
          "Peer api_base_url hostname does not match peer domain — connection refused.",
          { code: "peer_origin_mismatch" },
        );
      }

      // 2. Verify /api/v1/info on the isolated peer client (domain + pinned PQ fingerprint).
      const peerApi = homeApi.createPeerClient(peerBaseUrl);
      const peerInfo = await peerApi.getServerInfo();
      const infoDomain = sanitizePeerDomain(peerInfo?.home_domain);
      if (!infoDomain || infoDomain !== peer.rawDomain) {
        throw new ApiError(
          "Peer server home_domain mismatch on /api/v1/info — connection refused.",
          { code: "peer_domain_mismatch" },
        );
      }
      const infoFp = String(peerInfo?.server_sig_fingerprint_sha384 ?? "").trim().toLowerCase();
      if (!infoFp) {
        throw new ApiError("Peer server /api/v1/info PQ key fingerprint missing — connection refused.", {
          code: "peer_fingerprint_missing",
        });
      }
      if (!constantTimeEqual(infoFp, pinnedFp)) {
        throw new ApiError("Peer server /api/v1/info PQ key fingerprint mismatch — connection refused.", {
          code: "peer_fingerprint_mismatch",
        });
      }

      // 3. Mint short-lived PQ Guest Passport on HOME server.
      const minted = await homeApi.mintGuestPassport({
        targetDomain: peer.rawDomain,
        ttlSeconds: 300,
      });

      // 4. Exchange passport on PEER server using isolated client (zero home token leak).
      const exchanged = await peerApi.exchangeGuestPassport(minted.passport);
      peerApi.setTokens({ accessToken: exchanged.access_token, refreshToken: null });

      // 5. Snapshot home state for clean Return Home restoration.
      this._homeSession = {
        api: homeApi,
        ws: homeWs,
        user: this.state.user,
        homeDomain: this.state.homeDomain,
        channels: this.state.channels,
        activeChannelId: this.state.activeChannelId,
        friends: this.state.friends,
        dms: this.state.dms,
        federationPeers: this.state.federationPeers,
        messagesByChannel: this.state.messagesByChannel,
        toysByChannel: this.state.toysByChannel,
        channelMembersByChannel: this.state.channelMembersByChannel,
        aiAgentsEnabled: this.state.aiAgentsEnabled,
        federationEnabled: this.state.federationEnabled,
        dmFederationPolicy: this.state.dmFederationPolicy,
        avatarDataUrl: this.state.avatarDataUrl,
        demoMode: this.state.demoMode,
      };

      // 6. Disconnect home WS while visiting peer; switch active API & WS to guest session.
      this._shell?.virtualList?.resetAll();
      clearMarkdownCache();
      homeWs.disconnect();
      this.api = peerApi;
      this.ws = new CampfireWsClient({
        url: buildPeerWsUrl(peerBaseUrl),
        getToken: () => peerApi.getAccessToken(),
        onEvent: (frame) => this.handleWsEvent(frame),
        onStatus: (status) => {
          this.state.wsStatus = status;
          this.render(RENDER_REGIONS.PROFILE_FOOTER);
        },
        onClose: (event) => {
          if (event?.code === 4403) {
            this.handleGuestEvicted(event?.reason || "forbidden");
          }
        },
      });

      const guestHomeDomain = sanitizePeerDomain(
        exchanged?.user?.home_domain || this.state.homeDomain || extractHandleDomain(this.state.user?.handle),
      ) || "home";
      const accessible = Array.isArray(exchanged?.accessible_channels) ? exchanged.accessible_channels : [];

      this.state.guestMode = true;
      this.state.guestPeer = {
        domain: peer.domain,
        communityName: peer.community_name,
        baseUrl: peerBaseUrl,
        homeDomain: guestHomeDomain,
        peerDomain: peer.domain,
        allow_stream_broadcast: Boolean(exchanged?.allow_stream_broadcast),
      };
      this.state.guestEnteredChannelIds = [];
      this.state.guestMinEpochByChannel = {};
      this.state.user = exchanged.user;
      this.state.homeDomain = peer.domain;
      this.state.friends = [];
      this.state.dms = [];
      this.state.federationPeers = [];
      this.state.messagesByChannel = {};
      this.state.toysByChannel = {};
      this.state.channelMembersByChannel = {};
      this.state.modal = null;
      this.state.toysOpen = false;
      this._stopToyTimerTick();
      this.state.channels = accessible.map((c) => ({
        id: c.id,
        name: sanitizeRemoteDisplay(c.name, 64) || "channel",
        kind: c.type || c.channel_type || "text",
        hasBots: false,
        botCount: 0,
        botNames: [],
        aiAgents: [],
        unread: 0,
        epoch: Number(c.current_key_epoch ?? 1),
      }));
      this.state.activeChannelId = this.state.channels[0]?.id ?? null;

      // Connect guest WS BEFORE entering channel so cek_envelope_available is not missed.
      this.ws.connect();
      if (this.state.activeChannelId) {
        await this.enterGuestChannel(this.state.activeChannelId);
      }
      this.state.notice = {
        kind: "success",
        text: `Visiting ${peer.community_name} (${peer.domain}) as ${formatVisitorBadge(guestHomeDomain)}.`,
      };
      this.render(RENDER_REGIONS.ALL);
      return true;
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Failed to visit federated portal."));
      return false;
    }
  }

  async returnHome({ noticeText = "Returned home.", noticeKind = "success" } = {}) {
    if (!this.state.guestMode) return;
    const peerApi = this.api;
    const peerWs = this.ws;
    const enteredIds = [...this.state.guestEnteredChannelIds];

    for (const chId of enteredIds) {
      await peerApi.guestLeaveChannel(chId).catch(() => {});
    }
    peerWs.disconnect();
    await this.livekit.leave().catch(() => {});
    peerApi.clearTokens();

    const saved = this._homeSession;
    this._homeSession = null;

    this._shell?.virtualList?.resetAll();
    clearMarkdownCache();
    this.state.guestMode = false;
    this.state.guestPeer = null;
    this.state.guestEnteredChannelIds = [];
    this.state.guestMinEpochByChannel = {};
    this.state.modal = null;
    this.state.toysOpen = false;
    this._stopToyTimerTick();

    if (saved) {
      this.api = saved.api;
      this.ws = saved.ws;
      this.state.user = saved.user;
      this.state.homeDomain = saved.homeDomain;
      this.state.channels = saved.channels;
      this.state.activeChannelId = saved.activeChannelId;
      this.state.friends = saved.friends;
      this.state.dms = saved.dms;
      this.state.federationPeers = saved.federationPeers;
      this.state.messagesByChannel = saved.messagesByChannel;
      this.state.toysByChannel = saved.toysByChannel;
      this.state.channelMembersByChannel = saved.channelMembersByChannel;
      this.state.aiAgentsEnabled = saved.aiAgentsEnabled;
      this.state.federationEnabled = saved.federationEnabled;
      this.state.dmFederationPolicy = saved.dmFederationPolicy;
      this.state.avatarDataUrl = saved.avatarDataUrl;
      this.state.demoMode = saved.demoMode;
      if (!saved.demoMode && this.api.getAccessToken()) {
        this.ws.connect();
      }
    }
    this.state.notice = noticeText ? { kind: noticeKind, text: noticeText } : null;
    this.render(RENDER_REGIONS.ALL);
  }

  handleGuestEvicted(reason = "forbidden") {
    if (this.state.guestMode) {
      const msg =
        reason === "peer_suspended"
          ? "Peer connection was suspended by the host server. Returned home."
          : reason === "banned"
            ? "Your guest access was banned by the host server. Returned home."
            : "Guest session ended (4403 forbidden). Returned home.";
      void this.returnHome({ noticeKind: "danger", noticeText: msg });
      return;
    }
    this.setNotice("danger", `Connection closed by server (4403: ${sanitizeRemoteDisplay(reason, 64) || "forbidden"}).`);
  }

  async addMemberToGroupDm(dm, userId) {
    if (!dm?.is_group || !userId) return;
    if (this.state.demoMode) {
      const friend = this.state.friends.find((f) => f.id === userId);
      if (!friend) return;
      if (dm.participants.some((p) => p.id === userId)) return;
      if (dm.participants.length >= 16) {
        this.setNotice("warning", "Group DM is full (max 16 members).");
        return;
      }
      const nextParticipants = [
        ...dm.participants,
        { id: friend.id, username: friend.username, handle: friend.handle, presence: friend.presence },
      ];
      this._upsertDmThread({ ...dm, dm_id: dm.id, channel_id: dm.channelId, participants: nextParticipants });
      this.state.notice = { kind: "success", text: `Added ${friend.username} to group DM.` };
      this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.SIDEBAR | RENDER_REGIONS.HEADER | RENDER_REGIONS.MODAL);
      return;
    }
    try {
      const updated = await this.api.addGroupDmMember(dm.id, userId);
      this._upsertDmThread(updated);
      this.state.notice = { kind: "success", text: "Added member (CEK rotation triggered)." };
      this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.SIDEBAR | RENDER_REGIONS.HEADER | RENDER_REGIONS.MODAL);
    } catch (err) {
      this.setNotice("danger", err?.message || "Failed to add member.");
    }
  }

  async removeMemberOrLeaveGroupDm(dm, targetUserId = this.state.user?.id) {
    if (!dm?.is_group || !targetUserId) return;
    const isSelf = targetUserId === this.state.user?.id;
    const wipeLocalDm = () => {
      const removedIds = new Set([dm.id, dm.channelId].filter(Boolean));
      const matched = this.state.dms.filter(
        (d) => removedIds.has(d.id) || removedIds.has(d.channelId),
      );
      for (const d of matched) {
        if (d.id) removedIds.add(d.id);
        if (d.channelId) removedIds.add(d.channelId);
      }
      this.state.dms = this.state.dms.filter(
        (d) => !removedIds.has(d.id) && !removedIds.has(d.channelId),
      );
      for (const id of removedIds) {
        delete this.state.messagesByChannel[id];
        delete this.state.toysByChannel[id];
        this._shell?.virtualList?.clearChannel(id);
      }
      clearMarkdownCache();
      const activeChanged = removedIds.has(this.state.activeChannelId);
      if (activeChanged) {
        this.state.activeChannelId = this.state.channels[0]?.id ?? this.state.dms[0]?.channelId ?? null;
        this._syncToyTimerTick();
      }
      this.state.modal = null;
      this.state.notice = { kind: "success", text: "Left group DM." };
      this.render(
        RENDER_REGIONS.BANNERS |
          RENDER_REGIONS.SIDEBAR |
          RENDER_REGIONS.HEADER |
          RENDER_REGIONS.MESSAGES |
          RENDER_REGIONS.TOYS |
          (activeChanged ? RENDER_REGIONS.COMPOSER : 0) |
          RENDER_REGIONS.RIGHT_RAIL |
          RENDER_REGIONS.MODAL,
      );
    };
    if (this.state.demoMode) {
      if (isSelf) {
        wipeLocalDm();
        return;
      }
      const nextParticipants = dm.participants.filter((p) => p.id !== targetUserId);
      this._upsertDmThread({ ...dm, dm_id: dm.id, channel_id: dm.channelId, participants: nextParticipants });
      this.state.notice = { kind: "success", text: "Removed member from group DM." };
      this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.SIDEBAR | RENDER_REGIONS.HEADER | RENDER_REGIONS.MODAL);
      return;
    }
    try {
      await this.api.removeGroupDmMember(dm.id, targetUserId);
      if (isSelf) {
        wipeLocalDm();
      } else {
        this.state.notice = { kind: "success", text: "Removed member (CEK rotation triggered)." };
        this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.SIDEBAR | RENDER_REGIONS.HEADER | RENDER_REGIONS.MODAL);
      }
    } catch (err) {
      this.setNotice("danger", err?.message || "Failed to update group DM members.");
    }
  }

  async enterWorkspace({ user, demoMode = false }) {
    this.state.user = user;
    this.state.demoMode = demoMode;
    this.state.view = "workspace";
    if (!this.cache) {
      await this.initEncryptedCache();
    }
    if (demoMode) {
      if (!this.state.channels.length) {
        this.state.channels = DEMO_CHANNELS.map((c) => ({ ...c, botNames: [...c.botNames] }));
        this.state.activeChannelId = this.state.channels[0].id;
        this.state.friends = DEMO_FRIENDS.map((f) => ({ ...f }));
        this.state.dms = DEMO_DMS.map((d) => ({ ...d, participants: [...d.participants] }));
        this.state.messagesByChannel = createInitialMessages();
      }
    } else {
      try {
        const info = await this.api.getServerInfo();
        this.state.aiAgentsEnabled = Boolean(info?.ai_agents_enabled);
        this.state.homeDomain = sanitizePeerDomain(info?.home_domain || user?.home_domain);
        this.state.federationEnabled = Boolean(info?.federation_enabled);
        this.state.dmFederationPolicy =
          typeof info?.dm_federation_policy === "string" ? info.dm_federation_policy : "peered_only";
      } catch {
        // Fail closed when server info cannot be loaded.
        this.state.aiAgentsEnabled = false;
        this.state.federationEnabled = false;
      }
      try {
        const channels = await this.api.listChannels();
        if (Array.isArray(channels) && channels.length) {
          this.state.channels = channels.map((c) => {
            const botNames = Array.isArray(c.bot_names) ? c.bot_names : [];
            const botCount = Number(c.bot_count ?? botNames.length ?? 0);
            const hasBots = Boolean(c.has_bots ?? botCount > 0);
            const aiAgents = Array.isArray(c.ai_agents)
              ? c.ai_agents.map(normalizeAiAgentBadge).filter(Boolean)
              : [];
            return {
              id: c.id,
              name: c.name,
              kind: c.channel_type || c.kind || "text",
              hasBots,
              botCount,
              botNames,
              aiAgents,
              unread: Number(c.unread_count || 0),
              epoch: Number(c.current_key_epoch || 1),
            };
          });
          this.state.activeChannelId = this.state.channels[0].id;
        }
      } catch {
        // Keep fallback UI state and inform user.
      }
      try {
        const dms = await this.api.listDms();
        if (Array.isArray(dms)) {
          this.state.dms = dms
            .map((d) => normalizeDmThread(d, user?.id))
            .filter(Boolean);
        }
      } catch {
        // Non-fatal if DMs list is unavailable.
      }
      if (this.state.federationEnabled) {
        try {
          const peers = await this.api.listFederationPeers();
          if (Array.isArray(peers)) {
            this.state.federationPeers = peers.map(normalizeFederationPeer).filter(Boolean);
          }
        } catch {
          // Non-fatal if peer list is unavailable.
        }
      }
      this.ws.connect();
    }
    this.render(RENDER_REGIONS.ALL);
  }

  async logout() {
    try {
      if (!this.state.demoMode && this.api.getAccessToken()) {
        await this.api.logout();
      }
    } catch {
      // Proceed with local wipe regardless of server reachability.
    }
    this._stopToyTimerTick();
    this._shell?.virtualList?.resetAll();
    clearMarkdownCache();
    this.ws.disconnect();
    await this.livekit.leave();
    this.api.clearTokens();
    if (this.cache) {
      await this.cache.wipe();
      this.cache = null;
    }
    this.state.user = null;
    this.state.avatarDataUrl = null;
    this.state.avatarsByUserId = {};
    this.state.usersById = {};
    this.state.channels = [];
    this.state.activeChannelId = null;
    this.state.friends = [];
    this.state.dms = [];
    this.state.commandsByChannel = {};
    this.state.messagesByChannel = {};
    this.state.toysByChannel = {};
    this.state.toysOpen = false;
    this.state.activeToyTab = "dice_tray";
    this.state.diceDraft = { count: "2", sides: "6", modifier: "0" };
    this.state.turnDraft = { label: "", score: "10" };
    this.state.timerDraftSeconds = "300";
    this.state.groupDraftMemberIds = [];
    this.state.customRooms = [];
    this.state.jukeboxTracksByChannel = {};
    this.state.composerText = "";
    this.state.commandMatches = [];
    this.state.verifyFingerprint = "";
    this.state.verifyError = "";
    this.state.themeImportError = "";
    this.state.sidebarOpen = false;
    this.state.railOpen = false;
    this.state.aiAgentsEnabled = false;
    this.state.aiMemoryModalAgent = null;
    this.state.aiMemoryStatus = {};
    this.state.aiMemoryLoading = {};
    this.state.aiMemoryEvents = [];
    this.state.homeDomain = "";
    this.state.federationEnabled = false;
    this.state.dmFederationPolicy = "peered_only";
    this.state.federationPeers = [];
    this.state.guestMode = false;
    this.state.guestPeer = null;
    this.state.guestEnteredChannelIds = [];
    this.state.guestMinEpochByChannel = {};
    this.state.channelMembersByChannel = {};
    this.state.friendHandleInput = "";
    this._homeSession = null;
    this.state.wsStatus = "closed";
    this.state.campsiteSource = "neighborhood";
    this.state.campsiteView = "map";
    this.state.campsiteRelayUrl = "";
    this.state.campsiteQuery = "";
    this.state.campsiteTag = "";
    this.state.campsiteTheme = "";
    this.state.campsiteMinOpenSeats = "";
    this.state.campsiteCards = [];
    this.state.campsiteEdges = [];
    this.state.campsiteSelectedDomain = "";
    this.state.campsiteLoading = false;
    this.state.campsiteError = "";
    this.state.campsiteTotal = 0;
    this._campsiteCanvas = null;
    this._lastCampsiteNodes = [];
    this.state.call = this.livekit.getState();
    this.state.view = "auth";
    this.state.modal = null;
    this.state.demoMode = false;
    this.state.notice = { kind: "success", text: "Signed out and wiped encrypted local cache." };
    this.render(RENDER_REGIONS.ALL);
  }

  async openVerifyModal(peerUserId = null) {
    this.state.verifyFingerprint = "";
    this.state.verifyError = "";

    const failClosed = (message) => {
      this.state.verifyFingerprint = "";
      this.state.verifyError = message;
      this.state.modal = "verify";
      this.state.notice = { kind: "warning", text: message };
      this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.MODAL);
    };

    const selfId = this.state.user?.id ? String(this.state.user.id) : "";
    let targetPeerId = peerUserId ? String(peerUserId).trim() : "";
    if (!targetPeerId) {
      const activeDm = this.state.dms.find((d) => d.channelId === this.state.activeChannelId);
      if (activeDm && Array.isArray(activeDm.participants)) {
        const peer = activeDm.participants.find((p) => p?.id && String(p.id) !== selfId);
        if (peer?.id) targetPeerId = String(peer.id);
      }
    }
    if (!targetPeerId) {
      const members = this.state.channelMembersByChannel?.[this.state.activeChannelId];
      if (Array.isArray(members)) {
        const peer = members.find((m) => {
          const mid = m?.user_id ?? m?.id;
          return mid && String(mid) !== selfId;
        });
        if (peer) targetPeerId = String(peer.user_id ?? peer.id);
      }
    }

    if (this.state.demoMode || !selfId || !targetPeerId || targetPeerId === selfId) {
      failClosed(
        "Safety fingerprint unavailable: select a peer DM or load real post-quantum identity keys first.",
      );
      return;
    }

    const extractActiveIkSigPubBytes = (keysList) => {
      if (!Array.isArray(keysList)) return null;
      const active = keysList.find(
        (k) => k && !k.revoked_at && typeof k.ik_sig_pub === "string" && k.ik_sig_pub.trim().length > 0,
      );
      if (!active) return null;
      try {
        const bytes = fromBase64(active.ik_sig_pub.trim());
        return bytes.byteLength === HYBRID_SIG_PUB_LEN ? bytes : null;
      } catch {
        return null;
      }
    };

    try {
      const [localKeys, peerKeys] = await Promise.all([
        this.api.listUserKeys(selfId),
        this.api.listUserKeys(targetPeerId),
      ]);
      const localPubBytes = extractActiveIkSigPubBytes(localKeys);
      const peerPubBytes = extractActiveIkSigPubBytes(peerKeys);
      if (!localPubBytes || !peerPubBytes) {
        failClosed(
          "Safety fingerprint unavailable: active ik_sig_pub key missing for you or your peer.",
        );
        return;
      }
      const fp = await computeSafetyFingerprint(localPubBytes, peerPubBytes);
      this.state.verifyFingerprint = fp;
      this.state.verifyError = "";
      this.state.modal = "verify";
      this.render(RENDER_REGIONS.MODAL);
    } catch (err) {
      failClosed(
        `Safety fingerprint unavailable: failed to load peer identity keys (${err?.message || "network error"}).`,
      );
    }
  }

  updateCommandAutocomplete(text) {
    if (text.startsWith("/") && !text.includes(" ")) {
      const prefix = text.toLowerCase();
      this.state.commandMatches = SLASH_COMMANDS.filter((c) => c.name.startsWith(prefix));
    } else {
      this.state.commandMatches = [];
    }
  }

  async submitComposer() {
    const raw = this.state.composerText.trim();
    if (!raw) return;

    // Slash commands
    if (raw === "/verify") {
      this.state.composerText = "";
      this.state.commandMatches = [];
      this.render(RENDER_REGIONS.COMPOSER);
      await this.openVerifyModal();
      return;
    }
    if (raw === "/theme") {
      this.state.composerText = "";
      this.state.commandMatches = [];
      this.state.modal = "themes";
      this.render(RENDER_REGIONS.COMPOSER | RENDER_REGIONS.MODAL);
      return;
    }
    if (raw === "/status") {
      const pq = getPqStatus();
      this.state.composerText = "";
      this.state.commandMatches = [];
      this.appendLocalMessage(
        "system",
        true,
        `PQ Provider: **${pq.available ? "ACTIVE" : "UNAVAILABLE (fail-closed)"}** | WSS: \`${this.state.wsStatus}\``,
      );
      this.render(RENDER_REGIONS.COMPOSER);
      return;
    }
    if (raw.startsWith("/poll ")) {
      if (this.state.guestMode) {
        this.setNotice("warning", "Poll creation is disabled while visiting as a guest.");
        return;
      }
      const parts = raw.slice(6).split("|").map((s) => s.trim()).filter(Boolean);
      if (parts.length >= 3) {
        const [question, ...labels] = parts;
        this.state.composerText = "";
        this.state.commandMatches = [];
        this.appendLocalMessage(this.state.user?.username || "you", false, "", {
          poll: {
            id: `poll-${Date.now()}`,
            question,
            options: labels.map((label, idx) => ({ id: `opt-${idx}`, label, votes: 0 })),
            votedOptionId: null,
          },
        });
        this.render(RENDER_REGIONS.COMPOSER);
        return;
      }
    }
    if (raw === "/help") {
      this.state.composerText = "";
      this.state.commandMatches = [];
      this.appendLocalMessage(
        "hearthbot",
        true,
        "Commands: `/help`, `/poll Question | A | B`, `/verify`, `/theme`, `/status`, `/me <action>`",
      );
      this.render(RENDER_REGIONS.COMPOSER);
      return;
    }

    // Refuse plaintext message send to server when PQ provider is absent (fail-closed).
    if (!this.state.demoMode && !isPqAvailable()) {
      this.setNotice(
        "danger",
        "Refusing to send message: ML-KEM-768 / ML-DSA-65 WASM provider is not loaded (fail-closed).",
      );
      return;
    }

    const displayText = raw.startsWith("/me ") ? `*${this.state.user?.username || "you"} ${raw.slice(4)}*` : raw;
    this.appendLocalMessage(this.state.user?.username || "you", false, displayText);
    if (this.cache) {
      await this.cache.setJson(`msg:${this.state.activeChannelId}:latest`, {
        text: displayText,
        ts: new Date().toISOString(),
      });
    }
    this.state.composerText = "";
    this.state.commandMatches = [];
    this.render(RENDER_REGIONS.COMPOSER);
  }

  appendLocalMessage(author, isBot, text, extra = {}) {
    const chId = this.state.activeChannelId;
    const list = this.state.messagesByChannel[chId] ?? [];
    const now = new Date();
    const hh = String(now.getHours()).padStart(2, "0");
    const mm = String(now.getMinutes()).padStart(2, "0");
    list.push({
      id: `m-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      author,
      isBot,
      time: `${hh}:${mm}`,
      text,
      reactions: [],
      ...extra,
    });
    this.state.messagesByChannel[chId] = list;
    this.render(RENDER_REGIONS.MESSAGES);
  }

  async handleAvatarFile(file) {
    if (this.state.guestMode) {
      this.setNotice("warning", "Avatar upload is disabled while visiting a federated server.");
      return;
    }
    try {
      const result = await cropAvatarToCircularData(file);
      const dataUrl = `data:${result.mime};base64,${result.base64}`;
      this.state.avatarDataUrl = dataUrl;
      if (!this.state.demoMode && this.api.getAccessToken()) {
        await this.api.uploadMyAvatar(result.base64);
      }
      this.state.notice = {
        kind: "success",
        text: `Avatar cropped to ${result.width}×${result.height} ${result.mime} (${Math.round(result.sizeBytes / 1024)} KiB, EXIF stripped).`,
      };
      this.render(
        RENDER_REGIONS.BANNERS |
          RENDER_REGIONS.PROFILE_FOOTER |
          RENDER_REGIONS.MESSAGES |
          (this.state.modal === "profile" ? RENDER_REGIONS.MODAL : 0),
      );
    } catch (err) {
      this.setNotice("danger", err?.message || "Avatar processing failed.");
    }
  }

  async joinActiveCall(mode) {
    if (!isPqAvailable()) {
      this.setNotice(
        "warning",
        "PQ provider unavailable — cannot derive SFrame MEK for an E2EE call (fail-closed).",
      );
      return;
    }
    try {
      const res = await this.livekit.join({
        channelId: this.state.activeChannelId,
        livekitUrl: "",
        token: "",
        roomName: this.state.activeChannelId,
        mode,
      });
      if (!res.ok) {
        this.setNotice("warning", formatFederationError(res.message || res));
      }
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Failed to join call."));
    }
  }

  setThemePreset(presetId) {
    this.themeState.preset = presetId;
    applyThemeToDocument(presetId, this.themeState);
    saveThemeState(this.themeState);
    this.render(RENDER_REGIONS.MODAL);
  }

  setUiScale(scale) {
    const clamped = Math.min(MAX_UI_SCALE, Math.max(MIN_UI_SCALE, Number(scale) || 1.0));
    this.themeState.uiScale = clamped;
    applyThemeToDocument(this.themeState.preset, this.themeState);
    saveThemeState(this.themeState);
    this.render(RENDER_REGIONS.MODAL);
  }

  importCustomTheme(rawJson) {
    const res = parseCustomThemeJson(rawJson);
    if (!res.ok) {
      this.state.themeImportError = `Invalid theme JSON: ${res.error}`;
      this.render(RENDER_REGIONS.MODAL);
      return;
    }
    const id = `${CUSTOM_PREFIX}${res.slug}`;
    this.themeState.customThemes[id] = { id, slug: res.slug, name: res.name, tokens: res.tokens };
    this.themeState.preset = id;
    this.state.themeImportError = "";
    applyThemeToDocument(id, this.themeState);
    saveThemeState(this.themeState);
    this.render(RENDER_REGIONS.MODAL);
  }

  exportCurrentTheme() {
    const palette = getPalette(this.themeState.preset, this.themeState.customThemes);
    const label =
      this.themeState.customThemes[this.themeState.preset]?.name ||
      PRESET_LABELS[this.themeState.preset] ||
      this.themeState.preset;
    const json = exportThemeJson(label, palette);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${label.toLowerCase().replace(/\s+/g, "_")}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  renderGuestBanner() {
    if (!this.state.guestMode || !this.state.guestPeer) return null;
    const homeDomain = sanitizePeerDomain(this.state.guestPeer.homeDomain) || "home";
    const peerDomain = sanitizePeerDomain(this.state.guestPeer.domain) || "remote";
    const community = sanitizeRemoteDisplay(this.state.guestPeer.communityName || peerDomain, 80);
    return el("div", { className: "banner guest", role: "status" }, [
      el("div", { className: "guest-banner-main" }, [
        el("span", { className: "badge visitor" }, [formatVisitorBadge(homeDomain)]),
        el("span", {}, [`Visiting ${community} (${peerDomain})`]),
      ]),
      el(
        "button",
        {
          type: "button",
          className: "primary compact-btn",
          onClick: () => this.returnHome(),
        },
        ["Return Home"],
      ),
    ]);
  }

  renderNoticeBanner() {
    if (!this.state.notice) return null;
    return el("div", { className: `banner ${this.state.notice.kind}`, role: "status" }, [
      el("span", {}, [this.state.notice.text]),
      el("button", { className: "ghost", onClick: () => this.setNotice(null, "") }, ["Dismiss"]),
    ]);
  }

  renderPqBanner() {
    const pq = getPqStatus();
    if (pq.available) return null;
    return el("div", { className: "banner warning", role: "alert" }, [
      el("span", {}, [
        "PQ Crypto Module Required: ML-KEM-768 / ML-DSA-65 WASM provider is not loaded. Real server E2EE sends fail closed — no classical downgrade.",
      ]),
    ]);
  }

  renderAuthView() {
    const pq = getPqStatus();
    const userInput = el("input", {
      id: "auth-username",
      type: "text",
      placeholder: "username",
      autocomplete: "username",
      required: true,
    });
    const passInput = el("input", {
      id: "auth-password",
      type: "password",
      placeholder: "passphrase",
      autocomplete: this.state.authMode === "login" ? "current-password" : "new-password",
      required: true,
    });

    const form = el(
      "form",
      {
        className: "field",
        onSubmit: async (e) => {
          e.preventDefault();
          const username = userInput.value.trim();
          if (!username) return;
          if (!pq.available) {
            this.setNotice(
              "danger",
              "Cannot establish E2EE session: ML-KEM-768 / ML-DSA-65 browser WASM provider is required. Use Preview UI to inspect the client safely.",
            );
            return;
          }
          await this.enterWorkspace({ user: { id: "self", username, handle: `${username}@local` }, demoMode: false });
        },
      },
      [
        el("div", { className: "field" }, [el("label", { for: "auth-username" }, ["Username"]), userInput]),
        el("div", { className: "field" }, [el("label", { for: "auth-password" }, ["Passphrase"]), passInput]),
        el("button", { type: "submit", className: "primary" }, [
          this.state.authMode === "login" ? "Sign In (PQ-E2EE)" : "Create Account (PQ-E2EE)",
        ]),
      ],
    );

    return el("div", { className: "auth-screen" }, [
      el("div", { className: "auth-card" }, [
        el("div", { className: "auth-brand" }, [
          el("img", { src: "/icon.svg", alt: "Campfire logo" }),
          el("div", {}, [
            el("h1", {}, ["Campfire Lite"]),
            el("div", { className: "muted" }, ["Zero-3D Web/PWA Client · Protocol v0.10"]),
          ]),
        ]),
        el("div", { className: pq.available ? "pq-notice ok" : "pq-notice" }, [
          el("strong", {}, [pq.available ? "PQ Provider Ready: " : "Fail-Closed PQ Check: "]),
          pq.available
            ? "ML-KEM-768 + ML-DSA-65 active."
            : "No ML-KEM-768 / ML-DSA-65 WASM module loaded. Live E2EE authentication refuses to downgrade to classical-only cryptography.",
        ]),
        el("div", { className: "auth-tabs" }, [
          el(
            "button",
            {
              type: "button",
              className: this.state.authMode === "login" ? "active" : "",
              onClick: () => {
                this.state.authMode = "login";
                this.render(RENDER_REGIONS.ALL);
              },
            },
            ["Sign In"],
          ),
          el(
            "button",
            {
              type: "button",
              className: this.state.authMode === "register" ? "active" : "",
              onClick: () => {
                this.state.authMode = "register";
                this.render(RENDER_REGIONS.ALL);
              },
            },
            ["Register"],
          ),
        ]),
        form,
        el("div", { className: "row-inline" }, [
          el(
            "button",
            {
              type: "button",
              onClick: () =>
                this.enterWorkspace({
                  user: { id: "demo-user", username: "wanderer", handle: "wanderer@campfire.local" },
                  demoMode: true,
                }),
            },
            ["Open Offline Preview"],
          ),
          el(
            "button",
            {
              type: "button",
              onClick: () => {
                this.state.modal = "themes";
                this.render(RENDER_REGIONS.MODAL);
              },
            },
            ["Themes"],
          ),
        ]),
      ]),
    ]);
  }

  _buildSidebarNavItems() {
    const channelPrefix = (kind) => (kind === "campfire" ? "🔥" : kind === "video" ? "🎥" : "#");
    const isGuest = Boolean(this.state.guestMode);
    return [
      el("div", { className: "section-label" }, ["Channels"]),
      ...this.state.channels.map((ch) =>
        el(
          "button",
          {
            className: ch.id === this.state.activeChannelId ? "nav-item active" : "nav-item",
            onClick: () => {
              void this.selectChannel(ch.id);
            },
          },
          [
            el("span", { className: "nav-item-main" }, [
              `${channelPrefix(ch.kind)} ${ch.name}`,
            ]),
            el("span", { className: "row-inline" }, [
              !isGuest && ch.hasBots ? el("span", { className: "badge present" }, ["Bot Present"]) : null,
              ch.unread > 0 ? el("span", { className: "badge unread" }, [String(ch.unread)]) : null,
            ]),
          ],
        ),
      ),
      !isGuest
        ? el("div", { className: "section-header" }, [
            el("span", { className: "section-label" }, ["Direct Messages"]),
            el(
              "button",
              {
                type: "button",
                className: "compact-btn",
                onClick: () => {
                  this.state.groupDraftMemberIds = [];
                  this.state.modal = "new_group";
                  this.render(RENDER_REGIONS.MODAL);
                },
              },
              ["New Group"],
            ),
          ])
        : null,
      ...(!isGuest
        ? this.state.dms.map((dm) => {
            const dmDomain = extractHandleDomain(dm.handle);
            const dmIsRemote = !dm.is_group && isRemoteHandle(dm.handle, this.state.homeDomain);
            return el(
              "button",
              {
                className: dm.channelId === this.state.activeChannelId ? "nav-item active" : "nav-item",
                onClick: () => {
                  void this.selectChannel(dm.channelId);
                },
              },
              [
                el("span", { className: "nav-item-main" }, [
                  makeAvatarNode(dm.is_group ? "G" : dm.peer, null, "sm"),
                  sanitizeRemoteDisplay(dm.peer, 64),
                  dmIsRemote ? el("span", { className: "badge visitor" }, [formatVisitorBadge(dmDomain)]) : null,
                ]),
                el("span", { className: "row-inline" }, [
                  dm.is_group
                    ? el("span", { className: "badge" }, [String(dm.memberCount || dm.participants?.length || 0)])
                    : null,
                  dm.unread > 0 ? el("span", { className: "badge unread" }, [String(dm.unread)]) : null,
                ]),
              ],
            );
          })
        : []),
      !isGuest && this.state.federationPeers.length > 0
        ? el("div", { className: "section-label" }, ["Portals"])
        : null,
      ...(!isGuest
        ? this.state.federationPeers.map((peer) => {
            const safeDomain = sanitizePeerDomain(peer.domain);
            const safeCommunity = sanitizeRemoteDisplay(peer.community_name || safeDomain, 80);
            const isPeered = peer.status === "peered";
            return el(
              "button",
              {
                type: "button",
                className: "portal-item",
                disabled: !isPeered,
                onClick: () => {
                  void this.visitPortal(peer);
                },
              },
              [
                el("span", { className: "portal-item-title" }, [
                  el("span", {}, [`🌐 ${safeCommunity}`]),
                  el("span", { className: isPeered ? "badge live" : "badge" }, [
                    isPeered ? "Visit" : "Suspended",
                  ]),
                ]),
                el("span", { className: "portal-item-domain" }, [safeDomain]),
              ],
            );
          })
        : []),
    ];
  }

  _buildProfileFooter() {
    const isGuest = Boolean(this.state.guestMode);
    return el("div", { className: "profile-footer" }, [
      el("div", { className: "profile-info" }, [
        makeAvatarNode(this.state.user?.username, isGuest ? null : this.state.avatarDataUrl),
        el("div", {}, [
          el("div", { className: "profile-name" }, [
            sanitizeRemoteDisplay(this.state.user?.username || "guest", 64),
          ]),
          isGuest && this.state.guestPeer
            ? el("span", { className: "badge visitor" }, [
                formatVisitorBadge(this.state.guestPeer.homeDomain),
              ])
            : el("div", { className: "muted" }, [this.state.demoMode ? "Preview" : this.state.wsStatus]),
        ]),
      ]),
      el("div", { className: "row-inline" }, [
        !isGuest
          ? el(
              "button",
              {
                className: "ghost",
                title: "Profile & Avatar",
                onClick: () => {
                  this.state.modal = "profile";
                  this.render(RENDER_REGIONS.MODAL);
                },
              },
              ["⚙"],
            )
          : null,
        isGuest
          ? el(
              "button",
              {
                className: "ghost",
                title: "Return Home",
                onClick: () => this.returnHome(),
              },
              ["↩"],
            )
          : el("button", { className: "ghost", title: "Sign out & wipe cache", onClick: () => this.logout() }, ["⎋"]),
      ]),
    ]);
  }

  renderCallBar() {
    if (!this.state.call?.connected) return null;
    return el("div", { className: "call-bar" }, [
      el("span", {}, [
        `Active ${this.state.call.mode === "video" ? "2D Video" : "Audio Campfire"} · SFrame E2EE`,
      ]),
      el("div", { className: "call-bar-actions" }, [
        el("button", { onClick: () => this.livekit.toggleMute() }, [
          this.state.call.muted ? "Unmute" : "Mute",
        ]),
        this.state.call.mode === "video"
          ? el("button", { onClick: () => this.livekit.toggleCamera() }, [
              this.state.call.cameraEnabled ? "Camera Off" : "Camera On",
            ])
          : null,
        el("button", { className: "danger", onClick: () => this.livekit.leave() }, ["Leave Call"]),
      ]),
    ]);
  }

  renderEmbed(embed) {
    const title = embed.title ? clampText(embed.title, MAX_EMBED_TITLE_LEN) : "";
    const description = embed.description ? clampText(embed.description, MAX_EMBED_DESCRIPTION_LEN) : "";
    const fields = Array.isArray(embed.fields) ? embed.fields.slice(0, MAX_EMBED_FIELDS) : [];
    const footerRaw = typeof embed.footer === "string" ? embed.footer : embed.footer?.text;
    const footerText = footerRaw ? clampText(footerRaw, MAX_EMBED_FOOTER_LEN) : "";
    const buttons = Array.isArray(embed.buttons) ? embed.buttons.slice(0, MAX_EMBED_BUTTONS) : [];

    return el("div", { className: "embed-card" }, [
      title ? el("div", { className: "embed-title" }, [title]) : null,
      description ? el("div", {}, [renderMarkdownToFragment(description)]) : null,
      fields.length
        ? el(
            "div",
            { className: "embed-fields" },
            fields.map((f) =>
              el("div", {}, [
                el("div", { className: "embed-field-name" }, [clampText(f?.name, MAX_EMBED_FIELD_NAME_LEN)]),
                el("div", {}, [clampText(f?.value, MAX_EMBED_FIELD_VALUE_LEN)]),
              ]),
            ),
          )
        : null,
      footerText ? el("div", { className: "embed-footer muted" }, [footerText]) : null,
      buttons.length
        ? el(
            "div",
            { className: "embed-buttons" },
            buttons.map((btn) => {
              const label = clampText(btn?.label, MAX_EMBED_BUTTON_LABEL_LEN);
              const buttonId = btn?.id ?? btn?.custom_id ?? "";
              if (btn?.url) {
                const safeHref = sanitizeUrl(btn.url);
                if (!safeHref) return null;
                return el(
                  "a",
                  {
                    href: safeHref,
                    target: "_blank",
                    rel: "noopener noreferrer nofollow",
                    className: "badge",
                    "data-button-id": buttonId || undefined,
                  },
                  [label],
                );
              }
              return el(
                "button",
                {
                  type: "button",
                  "data-button-id": buttonId || undefined,
                  onClick: () => {
                    if (btn?.action === "open_verify") this.openVerifyModal();
                  },
                },
                [label],
              );
            }),
          )
        : null,
    ]);
  }

  renderPoll(poll, channelId = null, messageId = null) {
    const total = poll.options.reduce((acc, o) => acc + o.votes, 0);
    return el("div", { className: "poll-card" }, [
      el("div", { className: "poll-question" }, [poll.question]),
      ...poll.options.map((opt) => {
        const pct = total > 0 ? Math.round((opt.votes / total) * 100) : 0;
        const voted = poll.votedOptionId === opt.id;
        return el(
          "button",
          {
            type: "button",
            className: voted ? "poll-option voted" : "poll-option",
            onClick: () => {
              let livePoll = poll;
              if (channelId && messageId !== null && messageId !== undefined) {
                const liveList = this.state.messagesByChannel[channelId];
                const liveMsg = Array.isArray(liveList)
                  ? liveList.find((item) => item && item.id === messageId)
                  : null;
                if (!liveMsg?.poll) return;
                livePoll = liveMsg.poll;
              }
              const liveOpt = livePoll.options.find((o) => o.id === opt.id);
              if (!liveOpt || livePoll.votedOptionId === liveOpt.id) return;
              if (livePoll.votedOptionId) {
                const prev = livePoll.options.find((o) => o.id === livePoll.votedOptionId);
                if (prev && prev.votes > 0) prev.votes -= 1;
              }
              livePoll.votedOptionId = liveOpt.id;
              liveOpt.votes += 1;
              this.render(RENDER_REGIONS.MESSAGES);
            },
          },
          [
            el("span", {}, [opt.label]),
            el("span", { className: "muted" }, [`${opt.votes} (${pct}%)`]),
          ],
        );
      }),
      el("div", { className: "muted" }, [`${total} vote${total === 1 ? "" : "s"} · opaque UUID tally`]),
    ]);
  }

  _messageRowSig(m, activeChannel) {
    if (!m || typeof m !== "object") return "null";
    const selfName = this.state.user?.username || "";
    const selfMention = selfName ? `@${selfName}` : "";
    const isMention = Boolean(selfMention && m.text?.includes(selfMention));
    const isVisitor = Boolean(m.isGuest || m.is_guest || m.isRemote || m.is_remote);
    const isSelfAuthor = Boolean(!this.state.guestMode && !isVisitor && selfName && m.author === selfName);
    const selfAvatar = isSelfAuthor ? (this.state.avatarDataUrl || "") : "";
    const homeDomain = isVisitor
      ? (m.homeDomain || m.home_domain || extractHandleDomain(m.handle) || "")
      : "";
    const aiAgent = this._resolveAiAgentForMessage(m, activeChannel);
    const aiKey = aiAgent
      ? `${aiAgent.bot_user_id}|${aiAgent.provider_type}|${aiAgent.provider_label}|${aiAgent.display_name}|${aiAgent.username}`
      : "";
    const isToyEvent = m.kind === "toy_event";
    const toySig = isToyEvent && m.toyEvent ? safeSigJson(m.toyEvent) : "";
    const embedSig = m.embed ? safeSigJson(m.embed) : "";
    const pollSig = m.poll
      ? safeSigJson({
          id: m.poll.id,
          q: m.poll.question,
          v: m.poll.votedOptionId,
          o: m.poll.options,
        })
      : "";
    const reactionsSig =
      Array.isArray(m.reactions) && m.reactions.length
        ? m.reactions.map((r) => `${r.emoji}:${r.count}`).join(",")
        : "";
    return JSON.stringify([
      m.id ?? "",
      m.edited_at ?? "",
      m.text ?? "",
      m.author ?? "",
      m.time ?? "",
      m.kind ?? "",
      Boolean(m.isBot),
      isVisitor,
      homeDomain,
      selfAvatar,
      isMention,
      Boolean(this.state.guestMode),
      aiKey,
      toySig,
      embedSig,
      pollSig,
      reactionsSig,
    ]);
  }

  _buildMessageRow(m, activeChannel) {
    const channelId = activeChannel?.id ?? this.state.activeChannelId;
    const msgId = m?.id ?? null;
    const selfMention = this.state.user?.username ? `@${this.state.user.username}` : "";
    const isMention = selfMention && m.text?.includes(selfMention);
    const isVisitor = Boolean(m.isGuest || m.is_guest || m.isRemote || m.is_remote);
    const selfAvatar =
      !this.state.guestMode && !isVisitor && m.author === this.state.user?.username
        ? this.state.avatarDataUrl
        : null;
    const isToyEvent = m.kind === "toy_event";
    const toyValidation = isToyEvent && m.toyEvent ? validateToyEvent(m.toyEvent) : null;
    const aiAgent = this._resolveAiAgentForMessage(m, activeChannel);
    return el("div", { className: isMention ? "message-row mention" : "message-row" }, [
      makeAvatarNode(m.author, selfAvatar),
      el("div", { className: "message-body" }, [
        el("div", { className: "message-meta" }, [
          el("span", { className: "message-author" }, [sanitizeRemoteDisplay(m.author, 64)]),
          isVisitor
            ? el("span", { className: "badge visitor" }, [
                formatVisitorBadge(m.homeDomain || m.home_domain || extractHandleDomain(m.handle)),
              ])
            : null,
          aiAgent && !this.state.guestMode
            ? el(
                "span",
                {
                  className: aiAgent.provider_type === "local" ? "badge ai-agent local" : "badge ai-agent",
                  title: formatAiBoundaryTooltip(aiAgent),
                },
                [formatAiMessageBadge(aiAgent)],
              )
            : m.isBot
              ? el("span", { className: "badge bot" }, ["BOT"])
              : null,
          isToyEvent ? el("span", { className: "badge toy" }, ["[Toy]"]) : null,
          el("span", { className: "message-time" }, [m.time]),
        ]),
        m.text ? el("div", { className: "message-text" }, [renderMarkdownToFragment(m.text)]) : null,
        isToyEvent
          ? el("div", { className: "toy-event-card" }, [
              toyValidation?.ok ? summarizeToyEvent(toyValidation.event) : "Unsupported or invalid toy event",
            ])
          : null,
        m.embed ? this.renderEmbed(m.embed) : null,
        m.poll ? this.renderPoll(m.poll, channelId, msgId) : null,
        Array.isArray(m.reactions) && m.reactions.length
          ? el(
              "div",
              { className: "reactions-row" },
              m.reactions.map((r) => {
                const emoji = r.emoji;
                return el(
                  "button",
                  {
                    type: "button",
                    className: "reaction-chip",
                    onClick: () => {
                      if (!channelId || msgId === null || msgId === undefined) return;
                      const liveList = this.state.messagesByChannel[channelId];
                      const liveMsg = Array.isArray(liveList)
                        ? liveList.find((item) => item && item.id === msgId)
                        : null;
                      const liveReaction = liveMsg?.reactions?.find(
                        (item) => item && item.emoji === emoji,
                      );
                      if (!liveReaction) return;
                      liveReaction.count += 1;
                      this.render(RENDER_REGIONS.MESSAGES);
                    },
                  },
                  [`${r.emoji} ${r.count}`],
                );
              }),
            )
          : null,
      ]),
    ]);
  }

  renderToysPanel() {
    if (!this.state.toysOpen) {
      if (this._shell) this._shell.toyTimerRefs = null;
      return null;
    }
    const chId = this.state.activeChannelId;
    const toys = this.getChannelToys(chId);
    const activeTab = this.state.activeToyTab;
    if (activeTab !== "timer" && this._shell) {
      this._shell.toyTimerRefs = null;
    }

    const tabs = el("div", { className: "toys-tabs" }, [
      el(
        "button",
        {
          type: "button",
          className: activeTab === "dice_tray" ? "active" : "",
          onClick: () => {
            this.state.activeToyTab = "dice_tray";
            this.render(RENDER_REGIONS.TOYS);
          },
        },
        ["Dice Tray"],
      ),
      el(
        "button",
        {
          type: "button",
          className: activeTab === "turn_tracker" ? "active" : "",
          onClick: () => {
            this.state.activeToyTab = "turn_tracker";
            this.render(RENDER_REGIONS.TOYS);
          },
        },
        ["Turn Tracker"],
      ),
      el(
        "button",
        {
          type: "button",
          className: activeTab === "timer" ? "active" : "",
          onClick: () => {
            this.state.activeToyTab = "timer";
            this.render(RENDER_REGIONS.TOYS);
          },
        },
        ["Timer"],
      ),
    ]);

    let body = null;
    if (activeTab === "dice_tray") {
      const countInput = el("input", {
        type: "number",
        className: "toys-num-input",
        min: String(MIN_DICE_COUNT),
        max: String(MAX_DICE_COUNT),
        value: this.state.diceDraft.count,
        onInput: (e) => {
          this.state.diceDraft.count = e.target.value;
        },
      });
      const sidesInput = el("input", {
        type: "number",
        className: "toys-num-input",
        min: String(MIN_DICE_SIDES),
        max: String(MAX_DICE_SIDES),
        value: this.state.diceDraft.sides,
        onInput: (e) => {
          this.state.diceDraft.sides = e.target.value;
        },
      });
      const modInput = el("input", {
        type: "number",
        className: "toys-num-input",
        min: String(-MAX_DICE_MODIFIER),
        max: String(MAX_DICE_MODIFIER),
        value: this.state.diceDraft.modifier,
        onInput: (e) => {
          this.state.diceDraft.modifier = e.target.value;
        },
      });
      const historyRows = [...toys.diceHistory].reverse();
      body = el("div", { className: "field" }, [
        el(
          "form",
          {
            className: "toys-form-row",
            onSubmit: (e) => {
              e.preventDefault();
              try {
                const event = rollDice({
                  count: Number.parseInt(this.state.diceDraft.count, 10),
                  sides: Number.parseInt(this.state.diceDraft.sides, 10),
                  modifier: Number.parseInt(this.state.diceDraft.modifier || "0", 10),
                });
                this.applyChannelToyEvent(chId, event, { appendMessage: true });
              } catch (err) {
                this.setNotice("warning", err?.message || "Invalid dice parameters.");
              }
            },
          },
          [
            el("div", { className: "field" }, [el("label", {}, [`Dice (${MIN_DICE_COUNT}–${MAX_DICE_COUNT})`]), countInput]),
            el("div", { className: "field" }, [el("label", {}, [`Sides (${MIN_DICE_SIDES}–${MAX_DICE_SIDES})`]), sidesInput]),
            el("div", { className: "field" }, [el("label", {}, ["Modifier"]), modInput]),
            el("button", { type: "submit", className: "primary" }, ["Roll"]),
          ],
        ),
        el("div", { className: "muted" }, [`History (${historyRows.length}/${DICE_HISTORY_CAP}, CSPRNG)`]),
        historyRows.length
          ? el(
              "div",
              { className: "toys-history" },
              historyRows.map((ev) =>
                el("div", { className: "toys-history-row" }, [summarizeToyEvent(ev)]),
              ),
            )
          : el("div", { className: "muted" }, ["No rolls yet."]),
      ]);
    } else if (activeTab === "turn_tracker") {
      const tracker = toys.turnTracker;
      const labelInput = el("input", {
        type: "text",
        className: "toys-label-input",
        maxlength: "64",
        placeholder: "Participant name",
        value: this.state.turnDraft.label,
        onInput: (e) => {
          this.state.turnDraft.label = e.target.value;
        },
      });
      const scoreInput = el("input", {
        type: "number",
        className: "toys-num-input",
        value: this.state.turnDraft.score,
        onInput: (e) => {
          this.state.turnDraft.score = e.target.value;
        },
      });
      body = el("div", { className: "field" }, [
        el(
          "form",
          {
            className: "toys-form-row",
            onSubmit: (e) => {
              e.preventDefault();
              try {
                const ev = buildAddTurnEvent(tracker, {
                  label: this.state.turnDraft.label,
                  score: Number(this.state.turnDraft.score),
                });
                this.state.turnDraft.label = "";
                this.applyChannelToyEvent(chId, ev, { appendMessage: true });
              } catch (err) {
                this.setNotice("warning", err?.message || "Could not add turn entry.");
              }
            },
          },
          [
            el("div", { className: "field" }, [el("label", {}, ["Name"]), labelInput]),
            el("div", { className: "field" }, [el("label", {}, ["Initiative"]), scoreInput]),
            el("button", { type: "submit", className: "primary" }, ["Add"]),
            el(
              "button",
              {
                type: "button",
                disabled: tracker.entries.length === 0,
                onClick: () => {
                  const ev = buildAdvanceTurnEvent(tracker);
                  this.applyChannelToyEvent(chId, ev, { appendMessage: true });
                },
              },
              ["Next Turn"],
            ),
            el(
              "button",
              {
                type: "button",
                className: "danger",
                disabled: tracker.entries.length === 0,
                onClick: () => {
                  const ev = buildClearTurnEvent(tracker);
                  this.applyChannelToyEvent(chId, ev, { appendMessage: true });
                },
              },
              ["Clear"],
            ),
          ],
        ),
        el("div", { className: "muted" }, [
          `Round ${tracker.round} · ${tracker.entries.length}/${TURN_TRACKER_CAP} entries (sorted desc)`,
        ]),
        tracker.entries.length
          ? el(
              "div",
              { className: "turn-list" },
              tracker.entries.map((entry, idx) =>
                el(
                  "div",
                  { className: idx === tracker.activeIndex ? "turn-row active" : "turn-row" },
                  [
                    el("span", {}, [idx === tracker.activeIndex ? `▸ ${entry.label}` : entry.label]),
                    el("span", { className: "badge" }, [String(entry.score)]),
                  ],
                ),
              ),
            )
          : el("div", { className: "muted" }, ["No entries yet."]),
      ]);
    } else {
      const timer = toys.timer;
      const remaining = computeTimerRemainingMs(timer, Date.now());
      const durationInput = el("input", {
        type: "number",
        className: "toys-num-input",
        min: String(TIMER_MIN_MS / 1000),
        max: String(TIMER_MAX_MS / 1000),
        value: this.state.timerDraftSeconds,
        onInput: (e) => {
          this.state.timerDraftSeconds = e.target.value;
        },
      });
      const displayEl = el("span", { className: "timer-display" }, [formatTimerMs(remaining)]);
      const statusBadgeEl = el("span", { className: "badge" }, [timer.status]);
      if (this._shell) {
        this._shell.toyTimerRefs = {
          displayEl,
          statusBadgeEl,
          renderedStatus: timer.status,
          channelId: chId,
        };
      }
      body = el("div", { className: "field" }, [
        el("div", { className: "row-inline" }, [displayEl, statusBadgeEl]),
        el("div", { className: "toys-form-row" }, [
          el("div", { className: "field" }, [el("label", {}, ["Seconds (10–10800)"]), durationInput]),
          el(
            "button",
            {
              type: "button",
              className: "primary",
              onClick: () => {
                try {
                  const sec = Number.parseInt(this.state.timerDraftSeconds, 10);
                  const ev = buildTimerEvent({
                    action: "start",
                    durationMs: sec * 1000,
                    nowMs: Date.now(),
                  });
                  this.applyChannelToyEvent(chId, ev, { appendMessage: true });
                } catch (err) {
                  this.setNotice("warning", err?.message || "Invalid timer duration.");
                }
              },
            },
            ["Start"],
          ),
          timer.status === "running"
            ? el(
                "button",
                {
                  type: "button",
                  onClick: () => {
                    const rem = computeTimerRemainingMs(timer, Date.now());
                    const ev = buildTimerEvent({
                      action: "pause",
                      durationMs: timer.durationMs,
                      remainingMs: rem,
                    });
                    this.applyChannelToyEvent(chId, ev, { appendMessage: false });
                  },
                },
                ["Pause"],
              )
            : timer.status === "paused"
              ? el(
                  "button",
                  {
                    type: "button",
                    onClick: () => {
                      const ev = buildTimerEvent({
                        action: "start",
                        durationMs: timer.durationMs,
                        remainingMs: timer.remainingMs,
                        nowMs: Date.now(),
                      });
                      this.applyChannelToyEvent(chId, ev, { appendMessage: false });
                    },
                  },
                  ["Resume"],
                )
              : null,
          el(
            "button",
            {
              type: "button",
              onClick: () => {
                const ev = buildTimerEvent({
                  action: "reset",
                  durationMs: timer.durationMs,
                });
                this.applyChannelToyEvent(chId, ev, { appendMessage: false });
              },
            },
            ["Reset"],
          ),
        ]),
      ]);
    }

    return el("section", { className: "toys-panel", "aria-label": "Room Toys" }, [
      el("div", { className: "toys-header" }, [
        el("div", { className: "row-inline" }, [
          el("span", { className: "pane-title" }, ["Room Toys"]),
          tabs,
        ]),
        el(
          "button",
          {
            type: "button",
            className: "ghost compact-btn",
            onClick: () => {
              this.state.toysOpen = false;
              this._syncToyTimerTick();
              this.render(RENDER_REGIONS.TOYS | RENDER_REGIONS.HEADER);
            },
          },
          ["✕"],
        ),
      ]),
      body,
    ]);
  }

  renderCommandPopupOnly(host) {
    while (host.firstChild) host.removeChild(host.firstChild);
    if (!this.state.commandMatches.length) return;
    host.appendChild(
      el(
        "div",
        { className: "command-popup", role: "listbox" },
        this.state.commandMatches.map((cmd) =>
          el(
            "button",
            {
              type: "button",
              className: "command-option",
              onClick: () => {
                this.state.composerText = `${cmd.name} `;
                this.state.commandMatches = [];
                this.render(RENDER_REGIONS.COMPOSER);
              },
            },
            [el("strong", {}, [cmd.name]), el("span", { className: "muted" }, [cmd.description])],
          ),
        ),
      ),
    );
  }

  _buildRightRailListItems() {
    const isGuest = Boolean(this.state.guestMode);
    const activeMembers = Array.isArray(this.state.channelMembersByChannel[this.state.activeChannelId])
      ? this.state.channelMembersByChannel[this.state.activeChannelId]
      : [];
    return [
      ...(!isGuest
        ? this.state.friends.map((f) => {
            const handle = formatCanonicalHandle(
              f.handle || f.username,
              f.home_domain || this.state.homeDomain,
            );
            const fDomain = sanitizePeerDomain(f.home_domain || extractHandleDomain(handle));
            const fIsRemote = Boolean(f.is_remote || f.isRemote || isRemoteHandle(handle, this.state.homeDomain));
            return el("div", { className: "nav-item" }, [
              el("span", { className: "nav-item-main" }, [
                makeAvatarNode(f.username, null, "sm"),
                el("span", { className: "member-item-meta" }, [
                  el("span", { className: "row-inline" }, [
                    sanitizeRemoteDisplay(f.username, 64),
                    fIsRemote && fDomain
                      ? el("span", { className: "badge visitor" }, [formatVisitorBadge(fDomain)])
                      : null,
                    f.isBot ? el("span", { className: "badge bot" }, ["BOT"]) : null,
                  ]),
                  fIsRemote ? el("span", { className: "member-handle" }, [handle]) : null,
                ]),
              ]),
              el("span", { className: "row-inline" }, [
                !f.isBot && f.status === "accepted"
                  ? el(
                      "button",
                      {
                        type: "button",
                        className: "compact-btn",
                        title: `Message ${handle}`,
                        onClick: () => void this.startDmWithFriend(f),
                      },
                      ["DM"],
                    )
                  : null,
                el(
                  "span",
                  { className: f.presence === "online" ? "badge live" : "badge" },
                  [
                    f.status === "pending_in"
                      ? "Pending"
                      : f.status === "pending_out"
                        ? "Sent"
                        : f.presence,
                  ],
                ),
              ]),
            ]);
          })
        : []),
      activeMembers.length > 0
        ? el("div", { className: "section-label" }, ["Visitors in Channel"])
        : null,
      ...activeMembers.map((m) => {
        const mDomain = sanitizePeerDomain(m.home_domain || extractHandleDomain(m.handle));
        return el("div", { className: "nav-item" }, [
          el("span", { className: "nav-item-main" }, [
            makeAvatarNode(m.display_name || m.username, null, "sm"),
            el("span", { className: "member-item-meta" }, [
              sanitizeRemoteDisplay(m.display_name || m.username, 64),
              el("span", { className: "badge visitor" }, [formatVisitorBadge(mDomain)]),
            ]),
          ]),
        ]);
      }),
      el("div", { className: "section-label" }, ["Security & Appearance"]),
      el("button", { className: "nav-item", onClick: () => this.openVerifyModal() }, [
        "Safety Fingerprint",
      ]),
      el(
        "button",
        {
          className: "nav-item",
          onClick: () => {
            this.state.modal = "themes";
            this.render(RENDER_REGIONS.MODAL);
          },
        },
        ["Theme Settings"],
      ),
    ];
  }

  renderModal() {
    if (!this.state.modal) return null;
    if (
      this.state.guestMode &&
      (this.state.modal === "profile" ||
        this.state.modal === "new_group" ||
        this.state.modal === "group_members" ||
        this.state.modal === "ai_agents" ||
        this.state.modal === "campsite")
    ) {
      return null;
    }
    const close = () => {
      this.state.modal = null;
      this.state.aiMemoryModalAgent = null;
      this.state.themeImportError = "";
      this.render(RENDER_REGIONS.MODAL);
    };

    let body;
    let title = "";
    let cardClass = "modal-card";
    if (this.state.modal === "verify") {
      title = "Safety Fingerprint";
      if (this.state.verifyError || !this.state.verifyFingerprint) {
        body = [
          el("div", { className: "notice warning", role: "alert" }, [
            this.state.verifyError ||
              "Safety fingerprint unavailable: peer post-quantum identity keys could not be loaded.",
          ]),
          el("div", { className: "muted" }, [
            "Verification fails closed until both identity keys (ik_sig_pub) are fetched from the server.",
          ]),
          el("div", { className: "row-inline" }, [
            el("button", { className: "primary", onClick: close }, ["Close"]),
          ]),
        ];
      } else {
        body = [
          el("div", { className: "muted" }, [
            "Compare this SHA-384 safety number out-of-band with your peer to confirm post-quantum key authenticity.",
          ]),
          el("div", { className: "fingerprint-box" }, [this.state.verifyFingerprint]),
          el("div", { className: "row-inline" }, [
            el("button", { className: "primary", onClick: close }, ["Done"]),
          ]),
        ];
      }
    } else if (this.state.modal === "profile") {
      title = "Profile & Avatar";
      const fileInput = el("input", {
        type: "file",
        accept: "image/png,image/webp,image/jpeg",
        onChange: (e) => {
          const file = e.target.files?.[0];
          if (file) this.handleAvatarFile(file);
        },
      });
      body = [
        el("div", { className: "row-inline" }, [
          makeAvatarNode(this.state.user?.username, this.state.avatarDataUrl, "lg"),
          el("div", {}, [
            el("div", { className: "message-author" }, [this.state.user?.username || "guest"]),
            el("div", { className: "muted" }, ["Cropped client-side to 256×256 circle (EXIF/GPS stripped)."]),
          ]),
        ]),
        el("div", { className: "field" }, [el("label", {}, ["Upload Avatar Image"]), fileInput]),
        el("div", { className: "row-inline" }, [
          el(
            "button",
            {
              className: "danger",
              onClick: async () => {
                this.state.avatarDataUrl = null;
                if (!this.state.demoMode && this.api.getAccessToken()) {
                  await this.api.deleteMyAvatar().catch(() => {});
                }
                this.render(RENDER_REGIONS.PROFILE_FOOTER | RENDER_REGIONS.MESSAGES | RENDER_REGIONS.MODAL);
              },
            },
            ["Remove Avatar"],
          ),
          el("button", { onClick: close }, ["Close"]),
        ]),
      ];
    } else if (this.state.modal === "new_group") {
      title = "New Group DM";
      const eligibleFriends = this.state.friends.filter(
        (f) => f.status === "accepted" && !f.isBot && f.id !== this.state.user?.id,
      );
      const selected = new Set(this.state.groupDraftMemberIds);
      const canSubmit = selected.size >= MIN_GROUP_DM_PICK && selected.size <= MAX_GROUP_DM_PICK;
      body = [
        el("div", { className: "muted" }, [
          `Pick ${MIN_GROUP_DM_PICK}–${MAX_GROUP_DM_PICK} friends to start an end-to-end encrypted group DM (${selected.size} selected).`,
        ]),
        eligibleFriends.length
          ? el(
              "div",
              { className: "group-picker-list" },
              eligibleFriends.map((f) => {
                const checked = selected.has(f.id);
                return el("label", { className: "group-picker-row" }, [
                  el("span", { className: "row-inline" }, [
                    el("input", {
                      type: "checkbox",
                      checked,
                      onChange: () => {
                        const next = new Set(this.state.groupDraftMemberIds);
                        if (next.has(f.id)) {
                          next.delete(f.id);
                        } else if (next.size < MAX_GROUP_DM_PICK) {
                          next.add(f.id);
                        }
                        this.state.groupDraftMemberIds = Array.from(next);
                        this.render(RENDER_REGIONS.MODAL);
                      },
                    }),
                    makeAvatarNode(f.username, null, "sm"),
                    el("span", {}, [f.username]),
                  ]),
                  el("span", { className: "badge" }, [f.presence || "offline"]),
                ]);
              }),
            )
          : el("div", { className: "muted" }, ["No eligible accepted friends available."]),
        el("div", { className: "row-inline" }, [
          el(
            "button",
            {
              type: "button",
              className: "primary",
              disabled: !canSubmit,
              onClick: () => this.createGroupDmFromDraft(),
            },
            ["Create Group"],
          ),
          el("button", { type: "button", onClick: close }, ["Cancel"]),
        ]),
      ];
    } else if (this.state.modal === "group_members") {
      const dm = this.state.dms.find((d) => d.channelId === this.state.activeChannelId && d.is_group);
      title = dm ? `Group Members (${dm.memberCount || dm.participants.length})` : "Group Members";
      if (!dm) {
        body = [
          el("div", { className: "muted" }, ["Group DM is no longer active."]),
          el("button", { type: "button", onClick: close }, ["Close"]),
        ];
      } else {
        const selfId = this.state.user?.id;
        const isOwner = Boolean(dm.owner_id && selfId && dm.owner_id === selfId);
        const existingIds = new Set(dm.participants.map((p) => p.id));
        const addable = this.state.friends.filter(
          (f) => f.status === "accepted" && !f.isBot && !existingIds.has(f.id),
        );
        body = [
          el("div", { className: "section-label" }, ["Members"]),
          el(
            "div",
            { className: "group-member-list" },
            dm.participants.map((p) =>
              el("div", { className: "group-member-row" }, [
                el("span", { className: "row-inline" }, [
                  makeAvatarNode(p.username, null, "sm"),
                  el("span", {}, [p.username]),
                  dm.owner_id === p.id ? el("span", { className: "badge" }, ["Owner"]) : null,
                ]),
                isOwner && p.id !== selfId
                  ? el(
                      "button",
                      {
                        type: "button",
                        className: "danger compact-btn",
                        onClick: () => this.removeMemberOrLeaveGroupDm(dm, p.id),
                      },
                      ["Remove"],
                    )
                  : null,
              ]),
            ),
          ),
          isOwner && addable.length
            ? el("div", { className: "field" }, [
                el("div", { className: "section-label" }, ["Add Member"]),
                el(
                  "div",
                  { className: "group-member-list" },
                  addable.map((f) =>
                    el("div", { className: "group-member-row" }, [
                      el("span", { className: "row-inline" }, [
                        makeAvatarNode(f.username, null, "sm"),
                        el("span", {}, [f.username]),
                      ]),
                      el(
                        "button",
                        {
                          type: "button",
                          className: "compact-btn",
                          onClick: () => this.addMemberToGroupDm(dm, f.id),
                        },
                        ["Add"],
                      ),
                    ]),
                  ),
                ),
              ])
            : null,
          el("div", { className: "row-inline" }, [
            el(
              "button",
              {
                type: "button",
                className: "danger",
                onClick: () => this.removeMemberOrLeaveGroupDm(dm, selfId),
              },
              ["Leave Group"],
            ),
            el("button", { type: "button", onClick: close }, ["Close"]),
          ]),
        ];
      }
    } else if (this.state.modal === "ai_agents") {
      const ch = this.state.channels.find((c) => c.id === this.state.activeChannelId);
      const agents = this._getChannelAiAgents(ch);
      title = "AI Agents & Memory Privacy";
      body = [
        el("div", { className: "pq-notice" }, [
          el("strong", {}, ["Zero-Knowledge Boundary: "]),
          AI_AGENT_BOUNDARY_TOOLTIP,
        ]),
        !this.state.aiAgentsEnabled && !this.state.demoMode
          ? el("div", { className: "muted" }, [
              "AI agents are currently disabled server-wide. You can still view or forget any previously stored memories.",
            ])
          : null,
        agents.length
          ? el(
              "div",
              { className: "ai-agent-list" },
              agents.map((agent) => {
                const statusEntry = this.state.aiMemoryStatus[agent.bot_user_id] ?? null;
                const isLoading = Boolean(this.state.aiMemoryLoading[agent.bot_user_id]);
                const jsonText = statusEntry?.responseJson
                  ? clampText(JSON.stringify(statusEntry.responseJson, null, 2), MAX_AI_MEMORY_JSON_CHARS)
                  : "";
                return el("div", { className: "ai-agent-card" }, [
                  el("div", { className: "ai-agent-card-header" }, [
                    el("span", { className: "row-inline" }, [
                      el("strong", {}, [agent.display_name]),
                      el("span", { className: "muted" }, [`@${agent.username}`]),
                    ]),
                    el(
                      "span",
                      {
                        className: agent.provider_type === "local" ? "badge ai-agent local" : "badge ai-agent",
                        title: formatAiBoundaryTooltip(agent),
                      },
                      [formatAiChannelBadge(agent)],
                    ),
                  ]),
                  el("div", { className: "row-inline" }, [
                    el(
                      "button",
                      {
                        type: "button",
                        disabled: isLoading,
                        onClick: () => this.requestViewAiMemories(agent.bot_user_id),
                      },
                      ["View My AI Memories"],
                    ),
                    el(
                      "button",
                      {
                        type: "button",
                        className: "danger",
                        disabled: isLoading,
                        onClick: () => this.requestForgetAiMemories(agent.bot_user_id),
                      },
                      ["Forget My AI Memories"],
                    ),
                  ]),
                  isLoading
                    ? el("div", { className: "ai-memory-status" }, ["Contacting server…"])
                    : statusEntry
                      ? el(
                          "div",
                          {
                            className: `ai-memory-status ${statusEntry.kind || ""}`.trim(),
                            role: "status",
                          },
                          [
                            el("div", {}, [statusEntry.text]),
                            jsonText
                              ? el("pre", { className: "fingerprint-box ai-memory-json" }, [jsonText])
                              : null,
                          ],
                        )
                      : null,
                ]);
              }),
            )
          : el("div", { className: "muted" }, ["No AI agents are invited to this text channel."]),
        el("div", { className: "row-inline" }, [
          el("button", { type: "button", onClick: close }, ["Close"]),
        ]),
      ];
    } else if (this.state.modal === "campsite") {
      title = "Explore Campsite";
      cardClass = "modal-card modal-card-wide";
      body = this.renderCampsiteModal(close);
    } else if (this.state.modal === "themes") {
      title = "Theme Settings (13-Token Parity)";
      const allCustomIds = Object.keys(this.themeState.customThemes).sort();
      const jsonInput = el("textarea", {
        rows: 5,
        placeholder: '{"name": "My Theme", "tokens": { ... exact 13 tokens ... }}',
      });
      body = [
        el("div", { className: "section-label" }, ["Built-in Presets"]),
        el(
          "div",
          { className: "theme-grid" },
          PRESET_ORDER.map((id) =>
            el(
              "button",
              {
                type: "button",
                className: this.themeState.preset === id ? "theme-btn active" : "theme-btn",
                onClick: () => this.setThemePreset(id),
              },
              [PRESET_LABELS[id]],
            ),
          ),
        ),
        allCustomIds.length ? el("div", { className: "section-label" }, ["Custom Themes"]) : null,
        allCustomIds.length
          ? el(
              "div",
              { className: "theme-grid" },
              allCustomIds.map((id) =>
                el(
                  "button",
                  {
                    type: "button",
                    className: this.themeState.preset === id ? "theme-btn active" : "theme-btn",
                    onClick: () => this.setThemePreset(id),
                  },
                  [this.themeState.customThemes[id].name],
                ),
              ),
            )
          : null,
        el("div", { className: "field" }, [
          el("label", {}, [`UI Scale: ${Math.round(this.themeState.uiScale * 100)}%`]),
          el("input", {
            type: "range",
            min: String(MIN_UI_SCALE),
            max: String(MAX_UI_SCALE),
            step: "0.05",
            value: String(this.themeState.uiScale),
            onInput: (e) => this.setUiScale(e.target.value),
          }),
        ]),
        el("div", { className: "field" }, [
          el("label", {}, ["Import Custom Theme JSON"]),
          jsonInput,
          this.state.themeImportError
            ? el("div", { className: "muted" }, [this.state.themeImportError])
            : null,
        ]),
        el("div", { className: "row-inline" }, [
          el(
            "button",
            { className: "primary", onClick: () => this.importCustomTheme(jsonInput.value) },
            ["Import Theme"],
          ),
          el("button", { onClick: () => this.exportCurrentTheme() }, ["Export Current JSON"]),
          el("button", { onClick: close }, ["Close"]),
        ]),
      ];
    }

    return el("div", { className: "modal-backdrop", onClick: (e) => e.target === e.currentTarget && close() }, [
      el("div", { className: cardClass, role: "dialog", "aria-modal": "true" }, [
        el("div", { className: "modal-header" }, [
          el("h2", {}, [title]),
          el("button", { className: "ghost", onClick: close }, ["✕"]),
        ]),
        ...body,
      ]),
    ]);
  }

  _buildHeaderContent() {
    const ch = this.state.channels.find((c) => c.id === this.state.activeChannelId);
    const dm = this.state.dms.find((d) => d.channelId === this.state.activeChannelId);
    const headerTitle = ch ? `# ${ch.name}` : dm ? (dm.is_group ? dm.peer : `@ ${dm.peer}`) : "Campfire";
    const isAudioOrVideo = ch && (ch.kind === "campfire" || ch.kind === "video");
    const channelAiAgents = this._getChannelAiAgents(ch);

    return el("div", { className: "pane-header" }, [
      el("div", { className: "row-inline" }, [
        el(
          "button",
          {
            className: "ghost mobile-only",
            onClick: () => {
              this.state.sidebarOpen = !this.state.sidebarOpen;
              this._syncDrawerClasses();
            },
          },
          ["☰"],
        ),
        el("span", { className: "pane-title" }, [headerTitle]),
        ...(!this.state.guestMode
          ? channelAiAgents.map((agent) =>
              el(
                "button",
                {
                  type: "button",
                  className: agent.provider_type === "local" ? "badge ai-agent local" : "badge ai-agent",
                  title: formatAiBoundaryTooltip(agent),
                  "aria-label": `${formatAiChannelBadge(agent)} — open AI agent memory controls`,
                  onClick: () => this.openAiAgentsModal(agent),
                },
                [formatAiChannelBadge(agent)],
              ),
            )
          : []),
        !this.state.guestMode && ch?.hasBots ? el("span", { className: "badge present" }, ["Bot Present"]) : null,
        ch ? el("span", { className: "badge" }, [`epoch ${ch.epoch}`]) : null,
        dm?.is_group
          ? el("span", { className: "badge" }, [`${dm.memberCount || dm.participants?.length || 0} members`])
          : null,
      ]),
      el("div", { className: "header-actions" }, [
        dm?.is_group
          ? el(
              "button",
              {
                type: "button",
                className: "ghost",
                onClick: () => {
                  this.state.modal = "group_members";
                  this.render(RENDER_REGIONS.MODAL);
                },
              },
              ["Members"],
            )
          : null,
        dm?.is_group
          ? el(
              "button",
              {
                type: "button",
                className: "danger",
                onClick: () => this.removeMemberOrLeaveGroupDm(dm, this.state.user?.id),
              },
              ["Leave"],
            )
          : null,
        isAudioOrVideo
          ? el(
              "button",
              { onClick: () => this.joinActiveCall(ch.kind === "video" ? "video" : "audio") },
              [ch.kind === "video" ? "Join 2D Video" : "Join Audio"],
            )
          : null,
        el(
          "button",
          {
            type: "button",
            className: this.state.toysOpen ? "primary" : "ghost",
            onClick: () => {
              this.state.toysOpen = !this.state.toysOpen;
              this._syncToyTimerTick();
              this.render(RENDER_REGIONS.TOYS | RENDER_REGIONS.HEADER);
            },
          },
          ["Toys"],
        ),
        !this.state.guestMode
          ? el(
              "button",
              {
                type: "button",
                className: "ghost",
                "aria-label": "Explore Campsite",
                onClick: () => {
                  void this.openCampsiteModal();
                },
              },
              ["Explore"],
            )
          : null,
        el("button", { className: "ghost", onClick: () => this.openVerifyModal() }, ["Verify"]),
        el(
          "button",
          {
            className: "ghost",
            onClick: () => {
              this.state.modal = "themes";
              this.render(RENDER_REGIONS.MODAL);
            },
          },
          ["Theme"],
        ),
        el(
          "button",
          {
            className: "ghost mobile-only",
            onClick: () => {
              this.state.railOpen = !this.state.railOpen;
              this._syncDrawerClasses();
            },
          },
          [this.state.guestMode ? "Visitors" : "Friends"],
        ),
      ]),
    ]);
  }

  _ensureWorkspaceShell() {
    if (this._shell.mountedView === "workspace" && this._shell.workspace) {
      return false;
    }
    if (this._shell.virtualList) {
      this._shell.virtualList.destroy();
      this._shell.virtualList = null;
    }

    const sidebarTitleEl = el("span", { className: "pane-title" }, ["Campfire Server"]);
    const sidebarScrollEl = el("div", { className: "sidebar-scroll" });
    const profileFooterHost = el("div", { className: "profile-footer-host" });
    const sidebarEl = el("aside", { className: this.state.sidebarOpen ? "sidebar open" : "sidebar" }, [
      el("div", { className: "pane-header" }, [
        sidebarTitleEl,
        el(
          "button",
          {
            className: "ghost mobile-only",
            onClick: () => {
              this.state.sidebarOpen = false;
              this._syncDrawerClasses();
            },
          },
          ["✕"],
        ),
      ]),
      sidebarScrollEl,
      profileFooterHost,
    ]);

    const headerHost = el("div", { className: "header-host" });
    const callBarHost = el("div", { className: "call-bar-host" });
    const messageListEl = el("div", { className: "message-list" });
    const toysHost = el("div", { className: "toys-host" });

    const composerPopupHost = el("div", {});
    const composerInput = el("input", {
      type: "text",
      className: "composer-input",
      placeholder: "Message (supports /commands, **bold**, `code`, links)…",
      value: this.state.composerText,
      onInput: (e) => {
        this.state.composerText = e.target.value;
        this.updateCommandAutocomplete(this.state.composerText);
        this.renderCommandPopupOnly(composerPopupHost);
      },
    });
    const composerWrap = el("div", { className: "composer-wrap" }, [
      composerPopupHost,
      el(
        "form",
        {
          className: "composer-form",
          onSubmit: (e) => {
            e.preventDefault();
            this.submitComposer();
          },
        },
        [composerInput, el("button", { type: "submit", className: "primary" }, ["Send"])],
      ),
    ]);

    const chatMainEl = el("main", { className: "chat-main" }, [
      headerHost,
      callBarHost,
      messageListEl,
      toysHost,
      composerWrap,
    ]);

    const railTitleEl = el("span", { className: "pane-title" }, ["Home · Friends"]);
    const railScrollEl = el("div", { className: "rail-scroll" });
    const friendsLabelEl = el("div", { className: "section-label" }, ["Friends"]);
    const friendAddInput = el("input", {
      type: "text",
      className: "friend-add-input",
      placeholder: "username@domain",
      value: this.state.friendHandleInput,
      onInput: (e) => {
        this.state.friendHandleInput = e.target.value;
      },
    });
    const friendAddForm = el(
      "form",
      {
        className: "friend-add-form",
        onSubmit: (e) => {
          e.preventDefault();
          void this.sendFriendRequest(this.state.friendHandleInput);
        },
      },
      [friendAddInput, el("button", { type: "submit", className: "compact-btn" }, ["Add"])],
    );
    const railListHost = el("div", { className: "rail-list-host" });
    railScrollEl.appendChild(friendsLabelEl);
    railScrollEl.appendChild(friendAddForm);
    railScrollEl.appendChild(railListHost);

    const rightRailEl = el("aside", { className: this.state.railOpen ? "right-rail open" : "right-rail" }, [
      el("div", { className: "pane-header" }, [
        railTitleEl,
        el(
          "button",
          {
            className: "ghost mobile-only",
            onClick: () => {
              this.state.railOpen = false;
              this._syncDrawerClasses();
            },
          },
          ["✕"],
        ),
      ]),
      railScrollEl,
    ]);

    const workspaceEl = el("div", { className: "workspace" }, [
      sidebarEl,
      chatMainEl,
      rightRailEl,
    ]);

    replaceChildrenSafe(this._shell.viewHost, [workspaceEl]);
    this._shell.mountedView = "workspace";
    this._shell.authView = null;
    this._shell.authMode = null;
    this._shell.virtualList = new VirtualMessageList(messageListEl, document);
    this._shell.workspace = {
      workspaceEl,
      sidebarEl,
      sidebarTitleEl,
      sidebarScrollEl,
      profileFooterHost,
      headerHost,
      callBarHost,
      messageListEl,
      toysHost,
      composerPopupHost,
      composerInput,
      rightRailEl,
      railTitleEl,
      railScrollEl,
      friendsLabelEl,
      friendAddForm,
      friendAddInput,
      railListHost,
    };
    return true;
  }

  _teardownWorkspaceShell() {
    this._stopToyTimerTick();
    if (this._shell.virtualList) {
      this._shell.virtualList.destroy();
      this._shell.virtualList = null;
    }
    this._shell.workspace = null;
    this._shell.campsiteRefs = null;
    this._campsiteCanvas = null;
    this._lastCampsiteNodes = [];
    this._shell.toyTimerRefs = null;
    this._shell.mountedView = null;
  }

  _syncDrawerClasses() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    const nextSidebar = this.state.sidebarOpen ? "sidebar open" : "sidebar";
    if (ws.sidebarEl.className !== nextSidebar) {
      ws.sidebarEl.className = nextSidebar;
    }
    const nextRail = this.state.railOpen ? "right-rail open" : "right-rail";
    if (ws.rightRailEl.className !== nextRail) {
      ws.rightRailEl.className = nextRail;
    }
  }

  _patchBanners() {
    const pqBanner = this.renderPqBanner();
    const guestBanner = this.renderGuestBanner();
    const noticeBanner = this.renderNoticeBanner();
    replaceChildrenSafe(this._shell.bannersHost, [pqBanner, guestBanner, noticeBanner]);
  }

  _patchSidebar() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    const isGuest = Boolean(this.state.guestMode);
    ws.sidebarTitleEl.textContent = isGuest && this.state.guestPeer
      ? sanitizeRemoteDisplay(this.state.guestPeer.communityName || this.state.guestPeer.domain, 64)
      : "Campfire Server";
    const saved = saveScrollTop(ws.sidebarScrollEl);
    replaceChildrenSafe(ws.sidebarScrollEl, this._buildSidebarNavItems());
    restoreScrollTop(ws.sidebarScrollEl, saved);
  }

  _patchProfileFooter() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    replaceChildrenSafe(ws.profileFooterHost, [this._buildProfileFooter()]);
  }

  _patchHeader() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    replaceChildrenSafe(ws.headerHost, [this._buildHeaderContent()]);
  }

  _patchCallBar() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    const bar = this.renderCallBar();
    replaceChildrenSafe(ws.callBarHost, bar ? [bar] : []);
  }

  _patchMessages() {
    const ws = this._shell?.workspace;
    const vl = this._shell?.virtualList;
    if (!ws || !vl) return;
    const chId = this.state.activeChannelId;
    const activeChannel = this.state.channels.find((c) => c.id === chId) ?? null;
    const messages = this.state.messagesByChannel[chId] ?? [];
    const emptyEl = el("div", { className: "muted" }, ["No messages yet. Say hello or type /help."]);
    vl.update({
      channelId: chId || "",
      items: messages,
      getKey: (m, i) => (m && m.id !== undefined && m.id !== null && m.id !== "" ? String(m.id) : `idx:${i}`),
      getSig: (m) => this._messageRowSig(m, activeChannel),
      renderRow: (m) => this._buildMessageRow(m, activeChannel),
      emptyEl,
    });
  }

  _patchToys() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    const panel = this.renderToysPanel();
    replaceChildrenSafe(ws.toysHost, panel ? [panel] : []);
  }

  _patchToysTimer() {
    const refs = this._shell?.toyTimerRefs;
    if (!this.state.toysOpen || !refs || refs.channelId !== this.state.activeChannelId) {
      return;
    }
    const toys = this.getChannelToys(this.state.activeChannelId);
    const timer = toys.timer;
    const remaining = computeTimerRemainingMs(timer, Date.now());
    if (timer.status !== refs.renderedStatus) {
      this._patchToys();
      return;
    }
    refs.displayEl.textContent = formatTimerMs(remaining);
  }

  _patchComposer() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    syncInputValue(ws.composerInput, this.state.composerText);
    ws.composerInput.setAttribute(
      "placeholder",
      "Message (supports /commands, **bold**, `code`, links)…",
    );
    ws.composerInput.disabled = false;
    this.renderCommandPopupOnly(ws.composerPopupHost);
  }

  _patchRightRail() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    const isGuest = Boolean(this.state.guestMode);
    ws.railTitleEl.textContent = isGuest ? "Channel Visitors" : "Home · Friends";
    ws.friendsLabelEl.className = isGuest ? "section-label hidden" : "section-label";
    ws.friendAddForm.className = isGuest ? "friend-add-form hidden" : "friend-add-form";
    syncInputValue(ws.friendAddInput, this.state.friendHandleInput);
    const saved = saveScrollTop(ws.railScrollEl);
    replaceChildrenSafe(ws.railListHost, this._buildRightRailListItems());
    restoreScrollTop(ws.railScrollEl, saved);
  }

  _patchModal() {
    if (this.state.modal !== "campsite" || this.state.guestMode) {
      this._shell.campsiteRefs = null;
      this._campsiteCanvas = null;
      this._lastCampsiteNodes = [];
    }
    const modal = this.renderModal();
    if (!modal) {
      this._shell.modalName = null;
      this._shell.campsiteRefs = null;
      this._campsiteCanvas = null;
      this._lastCampsiteNodes = [];
      replaceChildrenSafe(this._shell.modalHost, []);
      return;
    }
    this._shell.modalName = this.state.modal;
    replaceChildrenSafe(this._shell.modalHost, [modal]);
  }

  render(mask = RENDER_REGIONS.ALL) {
    const effectiveMask = typeof mask === "number" ? mask : RENDER_REGIONS.ALL;
    if (this.root.getAttribute?.("data-view") !== this.state.view) {
      this.root.setAttribute("data-view", this.state.view);
    }

    if (effectiveMask & RENDER_REGIONS.BANNERS) {
      this._patchBanners();
    }

    if (this.state.view === "workspace") {
      const justMounted = this._ensureWorkspaceShell();
      const wsMask = justMounted ? RENDER_REGIONS.ALL : effectiveMask;
      this._syncDrawerClasses();
      if (wsMask & RENDER_REGIONS.SIDEBAR) this._patchSidebar();
      if (wsMask & RENDER_REGIONS.PROFILE_FOOTER) this._patchProfileFooter();
      if (wsMask & RENDER_REGIONS.HEADER) this._patchHeader();
      if (wsMask & RENDER_REGIONS.CALL_BAR) this._patchCallBar();
      if (wsMask & RENDER_REGIONS.MESSAGES) this._patchMessages();
      if (wsMask & RENDER_REGIONS.TOYS) {
        this._patchToys();
      } else if (wsMask & RENDER_REGIONS.TOYS_TIMER) {
        this._patchToysTimer();
      }
      if (wsMask & RENDER_REGIONS.COMPOSER) this._patchComposer();
      if (wsMask & RENDER_REGIONS.RIGHT_RAIL) this._patchRightRail();
    } else {
      if (this._shell.mountedView === "workspace") {
        this._teardownWorkspaceShell();
      }
      const shouldRebuildAuth =
        this._shell.mountedView !== "auth" ||
        this._shell.authMode !== this.state.authMode ||
        effectiveMask === RENDER_REGIONS.ALL;
      if (shouldRebuildAuth) {
        const authNode = this.renderAuthView();
        replaceChildrenSafe(this._shell.viewHost, [authNode]);
        this._shell.mountedView = "auth";
        this._shell.authView = authNode;
        this._shell.authMode = this.state.authMode;
      }
    }

    if (effectiveMask & RENDER_REGIONS.MODAL) {
      this._patchModal();
    } else if (effectiveMask & RENDER_REGIONS.CAMPSITE_BODY) {
      if (this.state.modal === "campsite" && !this.state.guestMode) {
        if (this._shell.modalName === "campsite" && this._shell.campsiteRefs) {
          this._patchCampsiteBody();
        } else {
          this._patchModal();
        }
      }
    }
  }
}

if (typeof document !== "undefined") {
  const root = document.getElementById("app");
  if (root) {
    new CampfireApp(root);
  }
}
