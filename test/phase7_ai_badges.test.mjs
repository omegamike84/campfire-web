import test from "node:test";
import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { CampfireApiClient } from "../src/api.js";
import {
  AI_AGENT_BOUNDARY_TOOLTIP,
  CampfireApp,
  formatAiBoundaryTooltip,
  formatAiChannelBadge,
  formatAiMessageBadge,
  normalizeAiAgentBadge,
} from "../src/app.js";
import { KNOWN_WS_EVENTS, PHASE7_WS_EVENTS } from "../src/ws.js";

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
    trigger(type, event = {}) {
      for (const fn of this.listeners.get(type) ?? []) {
        fn({ target: this, currentTarget: this, preventDefault() {}, ...event });
      }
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
    if (!node) return "";
    if (node.nodeType === 3) return node.textContent;
    return (node.childNodes || []).map(findText).join("");
  };

  const findAll = (node, predicate, out = []) => {
    if (!node) return out;
    if (predicate(node)) out.push(node);
    for (const child of node.childNodes || []) {
      findAll(child, predicate, out);
    }
    return out;
  };

  const restore = () => {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  };

  return { root, findText, findAll, restore };
}

test("AI agent badge formatting distinguishes Cloud vs Local Ollama and fails safe", () => {
  const cloud = {
    bot_user_id: "bot-cloud-1",
    username: "scribe",
    display_name: "Scribe",
    provider_type: "cloud",
    provider_label: "Anthropic",
  };
  const local = {
    bot_user_id: "bot-local-1",
    username: "hearth-ollama",
    display_name: "Hearth Local",
    provider_type: "local",
    provider_label: "Ollama",
  };

  assert.equal(formatAiChannelBadge(cloud), "[AI Agent · Cloud: Anthropic]");
  assert.equal(formatAiMessageBadge(cloud), "[AI · Cloud: Anthropic]");

  assert.equal(formatAiChannelBadge(local), "[AI Agent · Local: Ollama]");
  assert.equal(formatAiMessageBadge(local), "[AI · Local: Ollama]");

  // Default provider labels when omitted
  assert.equal(formatAiChannelBadge({ provider_type: "local" }), "[AI Agent · Local: Ollama]");
  assert.equal(formatAiMessageBadge({ provider_type: "local" }), "[AI · Local: Ollama]");
  assert.equal(formatAiChannelBadge({ provider_type: "cloud" }), "[AI Agent · Cloud: Cloud]");
  assert.equal(formatAiMessageBadge({ provider_type: "cloud" }), "[AI · Cloud: Cloud]");

  // Unknown provider_type fails safe to Cloud so users are never misled
  assert.equal(
    formatAiChannelBadge({ provider_type: "unknown", provider_label: "Mystery" }),
    "[AI Agent · Cloud: Mystery]",
  );

  // Normalization & tooltip boundary wording
  const norm = normalizeAiAgentBadge(local);
  assert.equal(norm.bot_user_id, "bot-local-1");
  assert.equal(norm.provider_type, "local");
  assert.equal(normalizeAiAgentBadge({}), null);

  const tooltip = formatAiBoundaryTooltip(cloud);
  assert.match(tooltip, /Text-channel CEK only/i);
  assert.match(tooltip, /zero voice/i);
  assert.match(tooltip, /3D/i);
  assert.match(AI_AGENT_BOUNDARY_TOOLTIP, /CEK only/i);
});

test("viewMyAiMemories and forgetMyAiMemories use exact methods, URLs, and encodeURIComponent", async () => {
  const calls = [];
  const api = new CampfireApiClient({
    baseUrl: "https://campfire.example",
    fetchImpl: async (url, init) => {
      calls.push({ url, method: init.method, headers: init.headers });
      return {
        ok: true,
        status: 200,
        json: async () => ({ id: "req-1", action: "view", status: "pending" }),
      };
    },
  });
  api.setTokens({ accessToken: "tok-secret" });

  const trickyBotId = "bot/id?foo=1#bar baz";
  const encoded = encodeURIComponent(trickyBotId);

  await api.viewMyAiMemories(trickyBotId);
  assert.equal(calls[0].method, "GET");
  assert.equal(calls[0].url, `https://campfire.example/api/v1/ai-agents/${encoded}/memories/me`);
  assert.equal(calls[0].headers.Authorization, "Bearer tok-secret");

  await api.viewMyAiMemories(trickyBotId, { refresh: true });
  assert.equal(calls[1].method, "GET");
  assert.equal(
    calls[1].url,
    `https://campfire.example/api/v1/ai-agents/${encoded}/memories/me?refresh=true`,
  );

  await api.forgetMyAiMemories(trickyBotId);
  assert.equal(calls[2].method, "DELETE");
  assert.equal(calls[2].url, `https://campfire.example/api/v1/ai-agents/${encoded}/memories/me`);
  assert.equal(calls[2].headers.Authorization, "Bearer tok-secret");
});

test("enterWorkspace tracks aiAgentsEnabled from /api/v1/info and fails closed on error", async () => {
  const env = createMinimalDomEnv();
  try {
    const app = new CampfireApp(env.root);
    app.ws = { connect() {}, disconnect() {} };
    app.api.getServerInfo = async () => ({ ai_agents_enabled: true });
    app.api.listChannels = async () => [
      {
        id: "ch-text",
        name: "general",
        channel_type: "text",
        current_key_epoch: 2,
        ai_agents: [
          {
            bot_user_id: "bot-1",
            username: "scribe",
            display_name: "Scribe",
            provider_type: "cloud",
            provider_label: "Anthropic",
          },
        ],
      },
      {
        id: "ch-voice",
        name: "hearth",
        channel_type: "campfire",
        current_key_epoch: 1,
        ai_agents: [
          {
            bot_user_id: "bot-2",
            username: "ghost",
            display_name: "Ghost",
            provider_type: "local",
            provider_label: "Ollama",
          },
        ],
      },
    ];
    app.api.listDms = async () => [];

    await app.enterWorkspace({ user: { id: "u-alice", username: "alice" }, demoMode: false });
    assert.equal(app.state.aiAgentsEnabled, true);
    assert.equal(app.state.channels[0].aiAgents.length, 1);

    // Text channel renders AI badge in header
    const headerText = env.findText(env.root);
    assert.ok(headerText.includes("[AI Agent · Cloud: Anthropic]"));

    const badgeBtns = env.findAll(env.root, (n) => n.tagName === "BUTTON" && n.className.includes("ai-agent"));
    assert.equal(badgeBtns.length, 1);
    assert.match(badgeBtns[0].getAttribute("title"), /Text-channel CEK only/i);

    // Voice/campfire channel does NOT render AI agent badge in header
    app.state.activeChannelId = "ch-voice";
    app.render();
    assert.equal(env.findText(env.root).includes("[AI Agent · Local: Ollama]"), false);

    // Fail closed when /api/v1/info throws
    app.api.getServerInfo = async () => {
      throw new Error("offline");
    };
    await app.enterWorkspace({ user: { id: "u-alice", username: "alice" }, demoMode: false });
    assert.equal(app.state.aiAgentsEnabled, false);
  } finally {
    env.restore();
  }
});

test("channel header badge opens modal with View/Forget controls and safe XSS-free message rendering", async () => {
  const env = createMinimalDomEnv();
  try {
    const cloudAgent = {
      bot_user_id: "bot-cloud",
      username: "scribe",
      display_name: "Scribe",
      provider_type: "cloud",
      provider_label: "OpenAI",
    };
    const localAgent = {
      bot_user_id: "bot-local",
      username: "ollama-helper",
      display_name: "Ollama Helper",
      provider_type: "local",
      provider_label: "Ollama",
    };

    const app = new CampfireApp(env.root);
    app.state.view = "workspace";
    app.state.demoMode = false;
    app.state.aiAgentsEnabled = true;
    app.state.user = { id: "u-alice", username: "alice" };
    app.state.channels = [
      {
        id: "ch-1",
        name: "lab",
        kind: "text",
        hasBots: true,
        botCount: 2,
        botNames: ["scribe", "ollama-helper"],
        aiAgents: [cloudAgent, localAgent],
        unread: 0,
        epoch: 4,
      },
    ];
    app.state.activeChannelId = "ch-1";
    app.state.messagesByChannel = {
      "ch-1": [
        { id: "m1", author: "scribe", isBot: true, sender_user_id: "bot-cloud", time: "12:00", text: "Hello" },
        { id: "m2", author: "ollama-helper", isBot: true, sender_user_id: "bot-local", time: "12:01", text: "Hi!" },
        // Human user impersonating display name must NOT get AI badge
        { id: "m3", author: "Scribe", isBot: false, sender_user_id: "u-impostor", time: "12:02", text: "Fake" },
        // Bot or human with matching username/display_name but non-matching sender_user_id must NOT get AI badge
        { id: "m4", author: "scribe", isBot: true, sender_user_id: "u-fake-bot", time: "12:03", text: "Spoofed bot name" },
        // Spoofed message.aiAgent / message.ai_agent properties must NOT be trusted
        {
          id: "m5",
          author: "alice",
          isBot: false,
          sender_user_id: "u-alice",
          time: "12:04",
          text: "Spoofed direct badge",
          aiAgent: { bot_user_id: "bot-cloud", provider_type: "local", provider_label: "Ollama" },
          ai_agent: { bot_user_id: "bot-cloud", provider_type: "cloud", provider_label: "FakeCloud" },
        },
        // Matching author name without sender_user_id must NOT get AI badge
        { id: "m6", author: "ollama-helper", isBot: true, time: "12:05", text: "Missing sender_user_id" },
      ],
    };
    app.render();

    const msgBadges = env.findAll(env.root, (n) => n.tagName === "SPAN" && n.className.includes("ai-agent"));
    assert.deepEqual(
      msgBadges.map((n) => env.findText(n)),
      ["[AI · Cloud: OpenAI]", "[AI · Local: Ollama]"],
    );
    assert.match(msgBadges[0].getAttribute("title"), /CEK only/i);
    assert.match(msgBadges[1].getAttribute("title"), /zero voice/i);

    // Click channel header badge to open modal
    const headerBadges = env.findAll(env.root, (n) => n.tagName === "BUTTON" && n.className.includes("ai-agent"));
    assert.equal(headerBadges.length, 2);
    headerBadges[0].trigger("click");
    assert.equal(app.state.modal, "ai_agents");

    const viewCalls = [];
    const forgetCalls = [];
    app.api.viewMyAiMemories = async (botId) => {
      viewCalls.push(botId);
      return {
        status: "fulfilled",
        action: "view",
        response_json: { note: "<img src=x onerror=alert(1)>" },
      };
    };
    app.api.forgetMyAiMemories = async (botId) => {
      forgetCalls.push(botId);
      return { status: "pending", action: "forget" };
    };

    const viewButtons = env.findAll(env.root, (n) => n.tagName === "BUTTON" && env.findText(n) === "View My AI Memories");
    const forgetButtons = env.findAll(env.root, (n) => n.tagName === "BUTTON" && env.findText(n) === "Forget My AI Memories");
    assert.equal(viewButtons.length, 2);
    assert.equal(forgetButtons.length, 2);

    await app.requestViewAiMemories("bot-cloud");
    assert.deepEqual(viewCalls, ["bot-cloud"]);
    // Rendered safely as text inside <pre>, NOT as an <img> element
    const imgs = env.findAll(env.root, (n) => n.tagName === "IMG" && n.getAttribute("onerror"));
    assert.equal(imgs.length, 0);
    assert.ok(env.findText(env.root).includes("<img src=x onerror=alert(1)>"));

    await app.requestForgetAiMemories("bot-local");
    assert.deepEqual(forgetCalls, ["bot-local"]);
    assert.ok(env.findText(env.root).includes("Forget request queued"));
  } finally {
    env.restore();
  }
});

test("WS ai_memory_* events do not leak other users data, channel_updated updates badges, and logout wipes state", async () => {
  const env = createMinimalDomEnv();
  try {
    assert.deepEqual(Array.from(PHASE7_WS_EVENTS), [
      "ai_memory_request",
      "ai_memory_forget",
      "ai_memory_purge",
    ]);
    assert.equal(KNOWN_WS_EVENTS.has("server_settings_updated"), true);
    for (const ev of PHASE7_WS_EVENTS) {
      assert.equal(KNOWN_WS_EVENTS.has(ev), true);
    }

    const app = new CampfireApp(env.root);
    app.state.view = "workspace";
    app.state.user = { id: "u-alice", username: "alice" };
    app.state.aiAgentsEnabled = true;
    app.state.channels = [
      { id: "ch-1", name: "general", kind: "text", hasBots: false, botCount: 0, botNames: [], aiAgents: [], unread: 0, epoch: 1 },
    ];
    app.state.activeChannelId = "ch-1";
    app.state.messagesByChannel = { "ch-1": [] };

    // Event for another user must NOT leak bob's user_id or secrets into state/UI
    app.handleWsEvent({
      type: "ai_memory_purge",
      payload: {
        request_id: "req-bob",
        bot_user_id: "bot-1",
        user_id: "u-bob-secret-id",
        action: "ban_purge",
        response_json: { secret: "top-secret-bob-memory" },
      },
    });
    assert.equal(app.state.aiMemoryEvents.length, 1);
    assert.equal(app.state.aiMemoryEvents[0].isSelf, false);
    assert.equal(JSON.stringify(app.state.aiMemoryEvents).includes("u-bob-secret-id"), false);
    assert.equal(JSON.stringify(app.state.aiMemoryEvents).includes("top-secret-bob-memory"), false);
    assert.equal(app.state.aiMemoryStatus["bot-1"], undefined);
    assert.equal(app.state.notice, null);

    // Event for self updates status safely
    app.handleWsEvent({
      type: "ai_memory_forget",
      payload: {
        request_id: "req-alice",
        bot_user_id: "bot-1",
        user_id: "u-alice",
        action: "forget",
      },
    });
    assert.equal(app.state.aiMemoryStatus["bot-1"]?.action, "forget");
    assert.equal(app.state.aiMemoryStatus["bot-1"]?.status, "pending");

    // ai_memory_request for self updates status safely
    app.handleWsEvent({
      type: "ai_memory_request",
      payload: {
        request_id: "req-alice-2",
        bot_user_id: "bot-2",
        user_id: "u-alice",
        action: "view",
      },
    });
    assert.equal(app.state.aiMemoryStatus["bot-2"]?.action, "view");

    // channel_updated with nested {"channel": {...}} wire format updates channel badges live
    app.handleWsEvent({
      type: "channel_updated",
      payload: {
        channel: {
          id: "ch-1",
          has_bots: true,
          bot_count: 1,
          bot_names: ["local-ai"],
          ai_agents: [
            {
              bot_user_id: "bot-local",
              username: "local-ai",
              display_name: "Local AI",
              provider_type: "local",
              provider_label: "Ollama",
            },
          ],
        },
      },
    });
    assert.ok(env.findText(env.root).includes("[AI Agent · Local: Ollama]"));
    assert.equal(app.state.channels[0].hasBots, true);
    assert.equal(app.state.channels[0].botCount, 1);
    assert.deepEqual(app.state.channels[0].botNames, ["local-ai"]);
    assert.equal(app.state.channels[0].aiAgents.length, 1);

    // channel_updated also clears badges when nested payload reports empty ai_agents
    app.handleWsEvent({
      type: "channel_updated",
      payload: {
        channel: {
          id: "ch-1",
          has_bots: false,
          bot_count: 0,
          bot_names: [],
          ai_agents: [],
        },
      },
    });
    assert.equal(env.findText(env.root).includes("[AI Agent · Local: Ollama]"), false);
    assert.equal(app.state.channels[0].hasBots, false);
    assert.equal(app.state.channels[0].botCount, 0);
    assert.deepEqual(app.state.channels[0].aiAgents, []);

    // server_settings_updated toggles aiAgentsEnabled live without clobbering on unrelated updates
    assert.equal(app.state.aiAgentsEnabled, true);
    app.handleWsEvent({
      type: "server_settings_updated",
      payload: { community_name: "Campfire", ai_agents_enabled: false },
    });
    assert.equal(app.state.aiAgentsEnabled, false);
    app.handleWsEvent({
      type: "server_settings_updated",
      payload: { community_name: "Campfire Updated" },
    });
    assert.equal(app.state.aiAgentsEnabled, false);
    app.handleWsEvent({
      type: "server_settings_updated",
      payload: { ai_agents_enabled: true },
    });
    assert.equal(app.state.aiAgentsEnabled, true);

    // Event buffer is bounded
    for (let i = 0; i < 30; i += 1) {
      app.handleWsEvent({
        type: "ai_memory_request",
        payload: { bot_user_id: `bot-${i}`, user_id: "u-other" },
      });
    }
    assert.ok(app.state.aiMemoryEvents.length <= 20);

    // Open modal, then verify logout wipes ALL AI agent state/UI
    app.openAiAgentsModal({ bot_user_id: "bot-local", provider_type: "local", provider_label: "Ollama" });
    app.state.aiMemoryLoading = { "bot-local": true };
    assert.equal(app.state.modal, "ai_agents");

    app.ws = { disconnect() {} };
    app.livekit = { leave: async () => {}, getState: () => ({ connected: false }) };
    await app.logout();

    assert.equal(app.state.aiAgentsEnabled, false);
    assert.equal(app.state.aiMemoryModalAgent, null);
    assert.deepEqual(app.state.aiMemoryStatus, {});
    assert.deepEqual(app.state.aiMemoryLoading, {});
    assert.deepEqual(app.state.aiMemoryEvents, []);
    assert.equal(app.state.modal, null);
    assert.deepEqual(app.state.channels, []);
  } finally {
    env.restore();
  }
});

test("zero hardcoded #RRGGBB hex colors outside src/themes.js and zero unsafe DOM/code sinks", async () => {
  const srcDir = path.join(WEB_ROOT, "src");
  const files = await readdir(srcDir);
  const hexRe = /#[0-9a-fA-F]{6}\b/;

  for (const name of files) {
    if (name === "themes.js") continue;
    const content = await readFile(path.join(srcDir, name), "utf8");
    assert.equal(hexRe.test(content), false, `Found hardcoded #RRGGBB hex color in src/${name}`);
    const codeOnly = content
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/^\s*\/\/.*$/gm, "");
    assert.equal(codeOnly.includes("innerHTML"), false, `innerHTML forbidden in src/${name}`);
    assert.equal(codeOnly.includes("outerHTML"), false, `outerHTML forbidden in src/${name}`);
    assert.equal(codeOnly.includes("insertAdjacentHTML"), false, `insertAdjacentHTML forbidden in src/${name}`);
    assert.equal(codeOnly.includes("document.write"), false, `document.write forbidden in src/${name}`);
    assert.equal(/\beval\s*\(/.test(codeOnly), false, `eval() forbidden in src/${name}`);
    assert.equal(/\bnew\s+Function\b/.test(codeOnly), false, `new Function forbidden in src/${name}`);
  }
});
