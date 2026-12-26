/**
 * Campfire zero-3D Web/PWA Lite Client UI controller.
 *
 * SECURITY INVARIANTS:
 * - ZERO raw HTML string interpolation — strictly DOM builders + textContent + sanitize.js.
 * - ZERO hardcoded hex colors — all styling uses ThemeManager CSS custom properties.
 * - Fail-closed PQ cryptography: never downgrades when ML-KEM-768 / ML-DSA-65 WASM is absent.
 * - Encrypted IndexedDB cache wiped completely on logout.
 */

import { CampfireApiClient } from "./api.js";
import { cropAvatarToCircularData } from "./avatar_crop.js";
import { EncryptedCache } from "./cache.js";
import { computeSafetyFingerprint, generateAesKeyBytes, getPqStatus, isPqAvailable, PQC_SUITE_VERSION } from "./crypto.js";
import { LiveKitAdapter } from "./livekit_adapter.js";
import { renderMarkdownToFragment, sanitizeUrl } from "./sanitize.js";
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
import { CampfireWsClient, extractWsPayload } from "./ws.js";

const MIN_GROUP_DM_PICK = 2;
const MAX_GROUP_DM_PICK = 15;
const MAX_AI_MEMORY_EVENTS = 20;
const MAX_AI_MEMORY_JSON_CHARS = 16384;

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
        this.render();
      },
    });
    this.livekit = new LiveKitAdapter({
      onState: (lkState) => {
        this.state.call = lkState;
        this.render();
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
      modal: null, // null | "themes" | "verify" | "profile" | "new_group" | "group_members" | "ai_agents"
      verifyFingerprint: "",
      themeImportError: "",
      demoMode: false,
    };

    this.registerServiceWorker();
    this.render();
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
    this.render();
  }

  async initEncryptedCache() {
    const keyBytes = await generateAesKeyBytes();
    this.cache = new EncryptedCache({ keyBytes });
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
        }
        this.render();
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
    this.render();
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
      this.render();
    } else if (frame.type === "cek_rotation_required") {
      this.setNotice("warning", `Key rotation required for channel ${payload.channel_id ?? "unknown"} (epoch + 1).`);
    } else if (frame.type === "dm_thread_created" || frame.type === "dm_members_updated") {
      this._upsertDmThread(payload);
      this.render();
    } else if (frame.type === "dm_removed") {
      const removedId = payload.dm_id || payload.channel_id;
      if (removedId) {
        this.state.dms = this.state.dms.filter(
          (d) => d.id !== removedId && d.channelId !== removedId,
        );
        delete this.state.messagesByChannel[removedId];
        delete this.state.toysByChannel[removedId];
        if (this.state.activeChannelId === removedId) {
          this.state.activeChannelId = this.state.channels[0]?.id ?? this.state.dms[0]?.channelId ?? null;
        }
        this._syncToyTimerTick();
        this.render();
      }
    } else if (frame.type === "jukebox_updated") {
      const chId = payload.channel_id || "__global__";
      const existing = this.state.jukeboxTracksByChannel[chId] ?? [];
      if (payload.action === "deleted" && payload.track_id) {
        this.state.jukeboxTracksByChannel[chId] = existing.filter((t) => t.id !== payload.track_id);
      }
      this.render();
    } else if (frame.type === "custom_room_updated") {
      if (payload.action === "deleted" && payload.scene_id) {
        this.state.customRooms = this.state.customRooms.filter((r) => r.scene_id !== payload.scene_id);
      }
      this.render();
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
        this.render();
      }
    } else if (frame.type === "server_settings_updated") {
      if (typeof payload.ai_agents_enabled === "boolean") {
        this.state.aiAgentsEnabled = payload.ai_agents_enabled;
        this.render();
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
      this.render();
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
    this.state.aiMemoryModalAgent = agent ? normalizeAiAgentBadge(agent) : null;
    this.state.modal = "ai_agents";
    this.render();
  }

  async requestViewAiMemories(botId, { refresh = false } = {}) {
    const id = String(botId || "").trim();
    if (!id) return null;
    this.state.aiMemoryLoading = { ...this.state.aiMemoryLoading, [id]: true };
    this.render();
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
      this.render();
    }
  }

  async requestForgetAiMemories(botId) {
    const id = String(botId || "").trim();
    if (!id) return null;
    this.state.aiMemoryLoading = { ...this.state.aiMemoryLoading, [id]: true };
    this.render();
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
      this.render();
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
      this.setNotice("success", `Created group DM (${newDm.memberCount} members).`);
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
      this.setNotice("success", "Group DM created.");
    } catch (err) {
      this.setNotice("danger", err?.message || "Failed to create group DM.");
    }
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
      this.setNotice("success", `Added ${friend.username} to group DM.`);
      return;
    }
    try {
      const updated = await this.api.addGroupDmMember(dm.id, userId);
      this._upsertDmThread(updated);
      this.setNotice("success", "Added member (CEK rotation triggered).");
    } catch (err) {
      this.setNotice("danger", err?.message || "Failed to add member.");
    }
  }

  async removeMemberOrLeaveGroupDm(dm, targetUserId = this.state.user?.id) {
    if (!dm?.is_group || !targetUserId) return;
    const isSelf = targetUserId === this.state.user?.id;
    if (this.state.demoMode) {
      if (isSelf) {
        this.state.dms = this.state.dms.filter((d) => d.id !== dm.id);
        delete this.state.messagesByChannel[dm.channelId];
        delete this.state.toysByChannel[dm.channelId];
        if (this.state.activeChannelId === dm.channelId) {
          this.state.activeChannelId = this.state.channels[0]?.id ?? this.state.dms[0]?.channelId ?? null;
        }
        this.state.modal = null;
        this.setNotice("success", "Left group DM.");
        return;
      }
      const nextParticipants = dm.participants.filter((p) => p.id !== targetUserId);
      this._upsertDmThread({ ...dm, dm_id: dm.id, channel_id: dm.channelId, participants: nextParticipants });
      this.setNotice("success", "Removed member from group DM.");
      return;
    }
    try {
      await this.api.removeGroupDmMember(dm.id, targetUserId);
      if (isSelf) {
        this.state.dms = this.state.dms.filter((d) => d.id !== dm.id);
        delete this.state.messagesByChannel[dm.channelId];
        delete this.state.toysByChannel[dm.channelId];
        if (this.state.activeChannelId === dm.channelId) {
          this.state.activeChannelId = this.state.channels[0]?.id ?? this.state.dms[0]?.channelId ?? null;
        }
        this.state.modal = null;
        this.setNotice("success", "Left group DM.");
      } else {
        this.setNotice("success", "Removed member (CEK rotation triggered).");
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
      } catch {
        // Fail closed when server info cannot be loaded.
        this.state.aiAgentsEnabled = false;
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
      this.ws.connect();
    }
    this.render();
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
    this.state.themeImportError = "";
    this.state.sidebarOpen = false;
    this.state.railOpen = false;
    this.state.aiAgentsEnabled = false;
    this.state.aiMemoryModalAgent = null;
    this.state.aiMemoryStatus = {};
    this.state.aiMemoryLoading = {};
    this.state.aiMemoryEvents = [];
    this.state.call = this.livekit.getState();
    this.state.view = "auth";
    this.state.modal = null;
    this.state.demoMode = false;
    this.setNotice("success", "Signed out and wiped encrypted local cache.");
  }

  async openVerifyModal() {
    const pq = getPqStatus();
    const fp = await computeSafetyFingerprint(
      `campfire-local:${this.state.user?.username ?? "guest"}:${pq.suite}`,
      `campfire-peer:${this.state.activeChannelId}`,
    );
    this.state.verifyFingerprint = fp;
    this.state.modal = "verify";
    this.render();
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
      await this.openVerifyModal();
      return;
    }
    if (raw === "/theme") {
      this.state.composerText = "";
      this.state.commandMatches = [];
      this.state.modal = "themes";
      this.render();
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
      return;
    }
    if (raw.startsWith("/poll ")) {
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
    this.render();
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
    this.render();
  }

  async handleAvatarFile(file) {
    try {
      const result = await cropAvatarToCircularData(file);
      const dataUrl = `data:${result.mime};base64,${result.base64}`;
      this.state.avatarDataUrl = dataUrl;
      if (!this.state.demoMode && this.api.getAccessToken()) {
        await this.api.uploadMyAvatar(result.base64);
      }
      this.setNotice("success", `Avatar cropped to ${result.width}×${result.height} ${result.mime} (${Math.round(result.sizeBytes / 1024)} KiB, EXIF stripped).`);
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
    const res = await this.livekit.join({
      channelId: this.state.activeChannelId,
      livekitUrl: "",
      token: "",
      roomName: this.state.activeChannelId,
      mode,
    });
    if (!res.ok) {
      this.setNotice("warning", res.message);
    }
  }

  setThemePreset(presetId) {
    this.themeState.preset = presetId;
    applyThemeToDocument(presetId, this.themeState);
    saveThemeState(this.themeState);
    this.render();
  }

  setUiScale(scale) {
    const clamped = Math.min(MAX_UI_SCALE, Math.max(MIN_UI_SCALE, Number(scale) || 1.0));
    this.themeState.uiScale = clamped;
    applyThemeToDocument(this.themeState.preset, this.themeState);
    saveThemeState(this.themeState);
    this.render();
  }

  importCustomTheme(rawJson) {
    const res = parseCustomThemeJson(rawJson);
    if (!res.ok) {
      this.state.themeImportError = `Invalid theme JSON: ${res.error}`;
      this.render();
      return;
    }
    const id = `${CUSTOM_PREFIX}${res.slug}`;
    this.themeState.customThemes[id] = { id, slug: res.slug, name: res.name, tokens: res.tokens };
    this.themeState.preset = id;
    this.state.themeImportError = "";
    applyThemeToDocument(id, this.themeState);
    saveThemeState(this.themeState);
    this.render();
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
            el("div", { className: "muted" }, ["Zero-3D Web/PWA Client · Protocol v0.7"]),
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
                this.render();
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
                this.render();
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
                this.render();
              },
            },
            ["Themes"],
          ),
        ]),
      ]),
    ]);
  }

  renderSidebar() {
    const channelPrefix = (kind) => (kind === "campfire" ? "🔥" : kind === "video" ? "🎥" : "#");
    return el("aside", { className: this.state.sidebarOpen ? "sidebar open" : "sidebar" }, [
      el("div", { className: "pane-header" }, [
        el("span", { className: "pane-title" }, ["Campfire Server"]),
        el(
          "button",
          {
            className: "ghost mobile-only",
            onClick: () => {
              this.state.sidebarOpen = false;
              this.render();
            },
          },
          ["✕"],
        ),
      ]),
      el("div", { className: "sidebar-scroll" }, [
        el("div", { className: "section-label" }, ["Channels"]),
        ...this.state.channels.map((ch) =>
          el(
            "button",
            {
              className: ch.id === this.state.activeChannelId ? "nav-item active" : "nav-item",
              onClick: () => {
                this.state.activeChannelId = ch.id;
                this.state.sidebarOpen = false;
                ch.unread = 0;
                this._syncToyTimerTick();
                this.render();
              },
            },
            [
              el("span", { className: "nav-item-main" }, [
                `${channelPrefix(ch.kind)} ${ch.name}`,
              ]),
              el("span", { className: "row-inline" }, [
                ch.hasBots ? el("span", { className: "badge present" }, ["Bot Present"]) : null,
                ch.unread > 0 ? el("span", { className: "badge unread" }, [String(ch.unread)]) : null,
              ]),
            ],
          ),
        ),
        el("div", { className: "section-header" }, [
          el("span", { className: "section-label" }, ["Direct Messages"]),
          el(
            "button",
            {
              type: "button",
              className: "compact-btn",
              onClick: () => {
                this.state.groupDraftMemberIds = [];
                this.state.modal = "new_group";
                this.render();
              },
            },
            ["New Group"],
          ),
        ]),
        ...this.state.dms.map((dm) =>
          el(
            "button",
            {
              className: dm.channelId === this.state.activeChannelId ? "nav-item active" : "nav-item",
              onClick: () => {
                this.state.activeChannelId = dm.channelId;
                this.state.sidebarOpen = false;
                dm.unread = 0;
                this._syncToyTimerTick();
                this.render();
              },
            },
            [
              el("span", { className: "nav-item-main" }, [
                makeAvatarNode(dm.is_group ? "G" : dm.peer, null, "sm"),
                dm.peer,
              ]),
              el("span", { className: "row-inline" }, [
                dm.is_group
                  ? el("span", { className: "badge" }, [String(dm.memberCount || dm.participants?.length || 0)])
                  : null,
                dm.unread > 0 ? el("span", { className: "badge unread" }, [String(dm.unread)]) : null,
              ]),
            ],
          ),
        ),
      ]),
      el("div", { className: "profile-footer" }, [
        el("div", { className: "profile-info" }, [
          makeAvatarNode(this.state.user?.username, this.state.avatarDataUrl),
          el("div", {}, [
            el("div", { className: "profile-name" }, [this.state.user?.username || "guest"]),
            el("div", { className: "muted" }, [this.state.demoMode ? "Preview" : this.state.wsStatus]),
          ]),
        ]),
        el("div", { className: "row-inline" }, [
          el(
            "button",
            {
              className: "ghost",
              title: "Profile & Avatar",
              onClick: () => {
                this.state.modal = "profile";
                this.render();
              },
            },
            ["⚙"],
          ),
          el("button", { className: "ghost", title: "Sign out & wipe cache", onClick: () => this.logout() }, ["⎋"]),
        ]),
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

  renderPoll(poll) {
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
              if (poll.votedOptionId === opt.id) return;
              if (poll.votedOptionId) {
                const prev = poll.options.find((o) => o.id === poll.votedOptionId);
                if (prev && prev.votes > 0) prev.votes -= 1;
              }
              poll.votedOptionId = opt.id;
              opt.votes += 1;
              this.render();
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

  renderMessages() {
    const ch = this.state.channels.find((c) => c.id === this.state.activeChannelId);
    const messages = this.state.messagesByChannel[this.state.activeChannelId] ?? [];
    if (!messages.length) {
      return el("div", { className: "message-list" }, [
        el("div", { className: "muted" }, ["No messages yet. Say hello or type /help."]),
      ]);
    }
    const selfMention = this.state.user?.username ? `@${this.state.user.username}` : "";
    return el(
      "div",
      { className: "message-list" },
      messages.map((m) => {
        const isMention = selfMention && m.text?.includes(selfMention);
        const isToyEvent = m.kind === "toy_event";
        const toyValidation = isToyEvent && m.toyEvent ? validateToyEvent(m.toyEvent) : null;
        const aiAgent = this._resolveAiAgentForMessage(m, ch);
        return el("div", { className: isMention ? "message-row mention" : "message-row" }, [
          makeAvatarNode(m.author, m.author === this.state.user?.username ? this.state.avatarDataUrl : null),
          el("div", { className: "message-body" }, [
            el("div", { className: "message-meta" }, [
              el("span", { className: "message-author" }, [m.author]),
              aiAgent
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
            m.poll ? this.renderPoll(m.poll) : null,
            Array.isArray(m.reactions) && m.reactions.length
              ? el(
                  "div",
                  { className: "reactions-row" },
                  m.reactions.map((r) =>
                    el(
                      "button",
                      {
                        type: "button",
                        className: "reaction-chip",
                        onClick: () => {
                          r.count += 1;
                          this.render();
                        },
                      },
                      [`${r.emoji} ${r.count}`],
                    ),
                  ),
                )
              : null,
          ]),
        ]);
      }),
    );
  }

  renderToysPanel() {
    if (!this.state.toysOpen) return null;
    const chId = this.state.activeChannelId;
    const toys = this.getChannelToys(chId);
    const activeTab = this.state.activeToyTab;

    const tabs = el("div", { className: "toys-tabs" }, [
      el(
        "button",
        {
          type: "button",
          className: activeTab === "dice_tray" ? "active" : "",
          onClick: () => {
            this.state.activeToyTab = "dice_tray";
            this.render();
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
            this.render();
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
            this.render();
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
      body = el("div", { className: "field" }, [
        el("div", { className: "row-inline" }, [
          el("span", { className: "timer-display" }, [formatTimerMs(remaining)]),
          el("span", { className: "badge" }, [timer.status]),
        ]),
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
              this.render();
            },
          },
          ["✕"],
        ),
      ]),
      body,
    ]);
  }

  renderComposer() {
    const input = el("input", {
      type: "text",
      className: "composer-input",
      placeholder: "Message (supports /commands, **bold**, `code`, links)…",
      value: this.state.composerText,
      onInput: (e) => {
        this.state.composerText = e.target.value;
        this.updateCommandAutocomplete(this.state.composerText);
        this.renderCommandPopupOnly(popupHost);
      },
    });
    const popupHost = el("div", {});
    this.renderCommandPopupOnly(popupHost);

    return el("div", { className: "composer-wrap" }, [
      popupHost,
      el(
        "form",
        {
          className: "composer-form",
          onSubmit: (e) => {
            e.preventDefault();
            this.submitComposer();
          },
        },
        [input, el("button", { type: "submit", className: "primary" }, ["Send"])],
      ),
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
                this.render();
              },
            },
            [el("strong", {}, [cmd.name]), el("span", { className: "muted" }, [cmd.description])],
          ),
        ),
      ),
    );
  }

  renderRightRail() {
    return el("aside", { className: this.state.railOpen ? "right-rail open" : "right-rail" }, [
      el("div", { className: "pane-header" }, [
        el("span", { className: "pane-title" }, ["Home · Friends"]),
        el(
          "button",
          {
            className: "ghost mobile-only",
            onClick: () => {
              this.state.railOpen = false;
              this.render();
            },
          },
          ["✕"],
        ),
      ]),
      el("div", { className: "rail-scroll" }, [
        el("div", { className: "section-label" }, ["Friends"]),
        ...this.state.friends.map((f) =>
          el("div", { className: "nav-item" }, [
            el("span", { className: "nav-item-main" }, [
              makeAvatarNode(f.username, null, "sm"),
              f.username,
              f.isBot ? el("span", { className: "badge bot" }, ["BOT"]) : null,
            ]),
            el(
              "span",
              { className: f.presence === "online" ? "badge live" : "badge" },
              [f.status === "pending_in" ? "Pending" : f.presence],
            ),
          ]),
        ),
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
              this.render();
            },
          },
          ["Theme Settings"],
        ),
      ]),
    ]);
  }

  renderModal() {
    if (!this.state.modal) return null;
    const close = () => {
      this.state.modal = null;
      this.state.aiMemoryModalAgent = null;
      this.state.themeImportError = "";
      this.render();
    };

    let body;
    let title = "";
    if (this.state.modal === "verify") {
      title = "Safety Fingerprint";
      body = [
        el("div", { className: "muted" }, [
          "Compare this SHA-384 safety number out-of-band with your peer to confirm post-quantum key authenticity.",
        ]),
        el("div", { className: "fingerprint-box" }, [this.state.verifyFingerprint]),
        el("div", { className: "row-inline" }, [
          el("button", { className: "primary", onClick: close }, ["Done"]),
        ]),
      ];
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
                this.render();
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
                        this.render();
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
      el("div", { className: "modal-card", role: "dialog", "aria-modal": "true" }, [
        el("div", { className: "modal-header" }, [
          el("h2", {}, [title]),
          el("button", { className: "ghost", onClick: close }, ["✕"]),
        ]),
        ...body,
      ]),
    ]);
  }

  renderWorkspace() {
    const ch = this.state.channels.find((c) => c.id === this.state.activeChannelId);
    const dm = this.state.dms.find((d) => d.channelId === this.state.activeChannelId);
    const headerTitle = ch ? `# ${ch.name}` : dm ? (dm.is_group ? dm.peer : `@ ${dm.peer}`) : "Campfire";
    const isAudioOrVideo = ch && (ch.kind === "campfire" || ch.kind === "video");
    const channelAiAgents = this._getChannelAiAgents(ch);

    return el("div", { className: "workspace" }, [
      this.renderSidebar(),
      el("main", { className: "chat-main" }, [
        el("div", { className: "pane-header" }, [
          el("div", { className: "row-inline" }, [
            el(
              "button",
              {
                className: "ghost mobile-only",
                onClick: () => {
                  this.state.sidebarOpen = !this.state.sidebarOpen;
                  this.render();
                },
              },
              ["☰"],
            ),
            el("span", { className: "pane-title" }, [headerTitle]),
            ...channelAiAgents.map((agent) =>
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
            ),
            ch?.hasBots ? el("span", { className: "badge present" }, ["Bot Present"]) : null,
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
                      this.render();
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
                  this.render();
                },
              },
              ["Toys"],
            ),
            el("button", { className: "ghost", onClick: () => this.openVerifyModal() }, ["Verify"]),
            el(
              "button",
              {
                className: "ghost",
                onClick: () => {
                  this.state.modal = "themes";
                  this.render();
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
                  this.render();
                },
              },
              ["Friends"],
            ),
          ]),
        ]),
        this.renderCallBar(),
        this.renderMessages(),
        this.renderToysPanel(),
        this.renderComposer(),
      ]),
      this.renderRightRail(),
    ]);
  }

  render() {
    this.root.setAttribute("data-view", this.state.view);
    while (this.root.firstChild) this.root.removeChild(this.root.firstChild);
    const pqBanner = this.renderPqBanner();
    const noticeBanner = this.renderNoticeBanner();
    if (pqBanner) this.root.appendChild(pqBanner);
    if (noticeBanner) this.root.appendChild(noticeBanner);
    this.root.appendChild(
      this.state.view === "workspace" ? this.renderWorkspace() : this.renderAuthView(),
    );
    const modal = this.renderModal();
    if (modal) this.root.appendChild(modal);
  }
}

if (typeof document !== "undefined") {
  const root = document.getElementById("app");
  if (root) {
    new CampfireApp(root);
  }
}
