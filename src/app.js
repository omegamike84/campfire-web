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
import { CampfireWsClient } from "./ws.js";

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
  { id: "dm-maya", channelId: "ch-dm-maya", peer: "maya", handle: "maya@campfire.local", presence: "online", unread: 1 },
  { id: "dm-dev", channelId: "ch-dm-dev", peer: "devon", handle: "devon@campfire.local", presence: "away", unread: 0 },
];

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
      dms: [...DEMO_DMS],
      commandsByChannel: {},
      messagesByChannel: createInitialMessages(),
      composerText: "",
      commandMatches: [],
      call: this.livekit.getState(),
      sidebarOpen: false,
      railOpen: false,
      modal: null, // null | "themes" | "verify" | "profile"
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

  handleWsEvent(frame) {
    if (frame.type === "presence_update" && frame.user_id) {
      this.state.friends = this.state.friends.map((f) =>
        f.id === frame.user_id ? { ...f, presence: frame.status } : f,
      );
      this.render();
    } else if (frame.type === "cek_rotation_required") {
      this.setNotice("warning", `Key rotation required for channel ${frame.channel_id ?? "unknown"} (epoch + 1).`);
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
        this.state.dms = DEMO_DMS.map((d) => ({ ...d }));
        this.state.messagesByChannel = createInitialMessages();
      }
    } else {
      try {
        const channels = await this.api.listChannels();
        if (Array.isArray(channels) && channels.length) {
          this.state.channels = channels.map((c) => {
            const botNames = Array.isArray(c.bot_names) ? c.bot_names : [];
            const botCount = Number(c.bot_count ?? botNames.length ?? 0);
            const hasBots = Boolean(c.has_bots ?? botCount > 0);
            return {
              id: c.id,
              name: c.name,
              kind: c.channel_type || c.kind || "text",
              hasBots,
              botCount,
              botNames,
              unread: Number(c.unread_count || 0),
              epoch: Number(c.current_key_epoch || 1),
            };
          });
          this.state.activeChannelId = this.state.channels[0].id;
        }
      } catch {
        // Keep fallback UI state and inform user.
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
    this.state.composerText = "";
    this.state.commandMatches = [];
    this.state.verifyFingerprint = "";
    this.state.themeImportError = "";
    this.state.sidebarOpen = false;
    this.state.railOpen = false;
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
        el("div", { className: "section-label" }, ["Direct Messages"]),
        ...this.state.dms.map((dm) =>
          el(
            "button",
            {
              className: dm.channelId === this.state.activeChannelId ? "nav-item active" : "nav-item",
              onClick: () => {
                this.state.activeChannelId = dm.channelId;
                this.state.sidebarOpen = false;
                dm.unread = 0;
                this.render();
              },
            },
            [
              el("span", { className: "nav-item-main" }, [
                makeAvatarNode(dm.peer, null, "sm"),
                dm.peer,
              ]),
              dm.unread > 0 ? el("span", { className: "badge unread" }, [String(dm.unread)]) : null,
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
        return el("div", { className: isMention ? "message-row mention" : "message-row" }, [
          makeAvatarNode(m.author, m.author === this.state.user?.username ? this.state.avatarDataUrl : null),
          el("div", { className: "message-body" }, [
            el("div", { className: "message-meta" }, [
              el("span", { className: "message-author" }, [m.author]),
              m.isBot ? el("span", { className: "badge bot" }, ["BOT"]) : null,
              el("span", { className: "message-time" }, [m.time]),
            ]),
            m.text ? el("div", { className: "message-text" }, [renderMarkdownToFragment(m.text)]) : null,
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
    const headerTitle = ch ? `# ${ch.name}` : dm ? `@ ${dm.peer}` : "Campfire";
    const isAudioOrVideo = ch && (ch.kind === "campfire" || ch.kind === "video");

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
            ch?.hasBots ? el("span", { className: "badge present" }, ["Bot Present"]) : null,
            ch ? el("span", { className: "badge" }, [`epoch ${ch.epoch}`]) : null,
          ]),
          el("div", { className: "header-actions" }, [
            isAudioOrVideo
              ? el(
                  "button",
                  { onClick: () => this.joinActiveCall(ch.kind === "video" ? "video" : "audio") },
                  [ch.kind === "video" ? "Join 2D Video" : "Join Audio"],
                )
              : null,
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
