import test from "node:test";
import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { CampfireApiClient } from "../src/api.js";
import {
  CampfireApp,
  normalizePartySummary,
  normalizePortalSummary,
  sanitizeContactCardUri,
  VALID_CHANNEL_FED_ACCESS,
  VALID_PORTAL_WARMTH,
  VALID_REACHABILITY_MODES,
} from "../src/app.js";
import {
  clampConstellationZoom,
  computeConstellationLayout,
  CONSTELLATION_HOVER_LABEL_THRESHOLD,
  createConstellationViewport,
  getNexusPaginationState,
  panConstellationBy,
  renderConstellationCanvas,
  screenToWorldConstellation,
  shouldShowConstellationLabel,
  zoomConstellationAt,
} from "../src/campsite.js";
import { KNOWN_WS_EVENTS, PHASE14_WS_EVENTS } from "../src/ws.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");

function makeFakeCard(index, hopDistance = 2) {
  const domain = `camp-${String(index).padStart(4, "0")}.example`;
  return {
    domain,
    hop_distance: hopDistance,
    isLocal: hopDistance === 0,
    card: {
      domain,
      community_name: `Camp ${index}`,
      description: "Test node",
      tags: ["cozy"],
      listed_rooms: [
        {
          channel_id: `00000000-0000-4000-8000-${String(index).padStart(12, "0")}`,
          name: "hearth",
          type: "campfire",
          scene_id: "retro_forest_camp_2d_v1",
          theme_tag: "forest",
          federation_access: "federated_public",
          occupant_count: index % 4,
          max_occupants: 8,
        },
      ],
      linked_portals: [],
    },
  };
}

function makeMockCanvas(width = 640, height = 360) {
  const drawnTexts = [];
  const transforms = [];
  const translates = [];
  const scales = [];
  const ctx = {
    fillStyle: "",
    strokeStyle: "",
    lineWidth: 1,
    globalAlpha: 1,
    font: "",
    textAlign: "",
    textBaseline: "",
    clearRect() {},
    fillRect() {},
    beginPath() {},
    arc() {},
    moveTo() {},
    lineTo() {},
    fill() {},
    stroke() {},
    save() {},
    restore() {},
    setLineDash() {},
    setTransform(...args) {
      transforms.push(args);
    },
    translate(x, y) {
      translates.push([x, y]);
    },
    scale(x, y) {
      scales.push([x, y]);
    },
    measureText(text) {
      return { width: String(text).length * 6 };
    },
    fillText(text, x, y) {
      drawnTexts.push({ text: String(text), x, y });
    },
  };
  return {
    width,
    height,
    dataset: {},
    getContext(kind) {
      return kind === "2d" ? ctx : null;
    },
    _drawnTexts: drawnTexts,
    _transforms: transforms,
    _translates: translates,
    _scales: scales,
  };
}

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
      this.dataset = {};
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
      this.attrs.set(k, String(v));
      if (k === "value") this.value = String(v);
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    getContext() {
      return null;
    }
  }
  const origDoc = globalThis.document;
  globalThis.document = {
    createElement(tag) {
      return new FakeNode(tag);
    },
    createTextNode(text) {
      return new FakeNode("#text", String(text));
    },
    createDocumentFragment() {
      return new FakeNode("#fragment");
    },
    getElementById() {
      return null;
    },
    addEventListener() {},
  };
  return {
    root: new FakeNode("div"),
    restore() {
      globalThis.document = origDoc;
    },
  };
}

function collectText(node) {
  if (!node) return "";
  if (node.nodeType === 3) return node.textContent || "";
  return (node.childNodes || []).map(collectText).join(" ");
}

function findByClass(node, cls, out = []) {
  if (!node) return out;
  const classes = String(node.className || "").split(/\s+/);
  if (classes.includes(cls)) out.push(node);
  for (const child of node.childNodes || []) findByClass(child, cls, out);
  return out;
}

test("PHASE14_WS_EVENTS exports exact locked Phase 14 events and is in KNOWN_WS_EVENTS", () => {
  assert.deepEqual(PHASE14_WS_EVENTS, [
    "portal_updated",
    "party_updated",
    "party_whisper_envelope",
    "visit_key_available",
  ]);
  assert.equal(Object.isFrozen(PHASE14_WS_EVENTS), true);
  for (const evt of PHASE14_WS_EVENTS) {
    assert.equal(KNOWN_WS_EVENTS.has(evt), true, `KNOWN_WS_EVENTS missing ${evt}`);
  }
});

test("CampfireApiClient implements all Phase 14 endpoints with exact portal_id case and validation", async () => {
  const calls = [];
  const api = new CampfireApiClient({
    baseUrl: "https://home.example",
    fetchImpl: async (url, init) => {
      calls.push({
        url: String(url),
        method: init.method,
        body: init.body ? JSON.parse(init.body) : null,
      });
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
  });
  api.setTokens({ accessToken: "tok" });

  await api.getChannelPortals("chan-1");
  await api.upsertChannelPortal("chan-1", "Portal_EastWing/01", {
    target_domain: "peer.example",
    target_channel_id: "00000000-0000-4000-8000-000000000099",
    display_label: "East Wing",
  });
  await api.deleteChannelPortal("chan-1", "Portal_EastWing/01");
  await api.gatherParty("chan-1", { target_domain: "peer.example" });
  await api.joinParty("chan-1", { party_id: "party-1" });
  await api.leaveParty("chan-1", { party_id: "party-1" });
  await api.departParty("chan-1", {
    party_id: "party-1",
    target_domain: "peer.example",
    target_channel_id: "00000000-0000-4000-8000-000000000099",
    ttl_seconds: 120,
  });
  await api.returnHomeParty("chan-1", { party_id: "party-1" });
  await api.postPartyWhisperEnvelopes("chan-1", { party_id: "party-1", party_epoch: 2, envelopes: [] });
  await api.getPartyWhisperEnvelopes("chan-1", {
    partyId: "party-1",
    epoch: 2,
    deviceId: "dev-1",
  });
  await api.updateMyReachability("contact_card_only");
  await api.listMyContactCards();
  await api.createContactCard({ label: "Game Night", maxUses: 5, expiresInHours: 48 });
  await api.deleteContactCard("card-9");
  await api.updateChannelFederationAccess("chan-1", "open_guests");
  await api.postVisitKeys("chan-1", { visit_epoch: 3, envelopes: [] });
  await api.getVisitKeys("chan-1", { epoch: 3, deviceId: "dev-2" });

  assert.equal(calls[0].method, "GET");
  assert.equal(calls[0].url, "https://home.example/api/v1/channels/chan-1/portals");

  assert.equal(calls[1].method, "PUT");
  assert.equal(
    calls[1].url,
    "https://home.example/api/v1/admin/channels/chan-1/portals/Portal_EastWing%2F01",
  );
  assert.deepEqual(calls[1].body, {
    target_domain: "peer.example",
    target_channel_id: "00000000-0000-4000-8000-000000000099",
    display_label: "East Wing",
  });

  assert.equal(calls[2].method, "DELETE");
  assert.equal(
    calls[2].url,
    "https://home.example/api/v1/admin/channels/chan-1/portals/Portal_EastWing%2F01",
  );

  assert.equal(calls[3].url, "https://home.example/api/v1/channels/chan-1/party/gather");
  assert.equal(calls[4].url, "https://home.example/api/v1/channels/chan-1/party/join");
  assert.equal(calls[5].url, "https://home.example/api/v1/channels/chan-1/party/leave");
  assert.equal(calls[6].url, "https://home.example/api/v1/channels/chan-1/party/depart");
  assert.equal(calls[6].body.ttl_seconds, 120);
  assert.equal(calls[7].url, "https://home.example/api/v1/channels/chan-1/party/return-home");
  assert.equal(calls[8].url, "https://home.example/api/v1/channels/chan-1/party/whisper-envelopes");
  assert.equal(
    calls[9].url,
    "https://home.example/api/v1/channels/chan-1/party/whisper-envelopes?party_id=party-1&epoch=2&device_id=dev-1",
  );
  assert.equal(calls[10].method, "PUT");
  assert.equal(calls[10].url, "https://home.example/api/v1/users/me/reachability");
  assert.deepEqual(calls[10].body, { inbound_reachability: "contact_card_only" });
  assert.equal(calls[11].method, "GET");
  assert.equal(calls[11].url, "https://home.example/api/v1/users/me/contact-cards");
  assert.equal(calls[12].method, "POST");
  assert.equal(calls[12].url, "https://home.example/api/v1/users/me/contact-cards");
  assert.deepEqual(calls[12].body, {
    label: "Game Night",
    max_uses: 5,
    expires_in_hours: 48,
  });
  assert.equal(calls[13].method, "DELETE");
  assert.equal(calls[13].url, "https://home.example/api/v1/users/me/contact-cards/card-9");
  assert.equal(calls[14].method, "PUT");
  assert.equal(calls[14].url, "https://home.example/api/v1/admin/channels/chan-1/federation-access");
  assert.deepEqual(calls[14].body, { federation_access: "open_guests" });
  assert.equal(calls[15].method, "POST");
  assert.equal(calls[15].url, "https://home.example/api/v1/channels/chan-1/visit-keys");
  assert.equal(
    calls[16].url,
    "https://home.example/api/v1/channels/chan-1/visit-keys?epoch=3&device_id=dev-2",
  );

  // Validation rejects unknown reachability / federation_access values.
  assert.throws(() => api.updateMyReachability("everyone"), /Invalid reachability mode/);
  assert.throws(() => api.updateChannelFederationAccess("chan-1", "world_writable"), /Invalid channel federation access/);
});

test("computeConstellationLayout scales cleanly to 520 nodes (bounded, finite, non-NaN, no overlap)", () => {
  const cards = [makeFakeCard(0, 0)];
  for (let i = 1; i < 520; i += 1) {
    cards.push(makeFakeCard(i, i < 40 ? 1 : 2));
  }
  const width = 640;
  const height = 360;
  const nodes = computeConstellationLayout(cards, { width, height });
  assert.equal(nodes.length, 520);

  for (const n of nodes) {
    assert.equal(Number.isFinite(n.x), true);
    assert.equal(Number.isFinite(n.y), true);
    assert.equal(Number.isFinite(n.radius), true);
    assert.equal(Number.isNaN(n.x), false);
    assert.equal(Number.isNaN(n.y), false);
    assert.ok(n.x - n.radius >= 0, `node ${n.domain} clipped left: ${n.x - n.radius}`);
    assert.ok(n.x + n.radius <= width, `node ${n.domain} clipped right: ${n.x + n.radius}`);
    assert.ok(n.y - n.radius >= 0, `node ${n.domain} clipped top: ${n.y - n.radius}`);
    assert.ok(n.y + n.radius <= height, `node ${n.domain} clipped bottom: ${n.y + n.radius}`);
  }

  let overlaps = 0;
  for (let i = 0; i < nodes.length; i += 1) {
    const a = nodes[i];
    for (let j = i + 1; j < nodes.length; j += 1) {
      const b = nodes[j];
      const dist = Math.hypot(b.x - a.x, b.y - a.y);
      if (dist < a.radius + b.radius) overlaps += 1;
    }
  }
  assert.equal(overlaps, 0, `expected zero overlaps for 520 nodes, got ${overlaps}`);
});

test("hover-only label LOD activates when nodes.length > 40 and supports DPR + pan/zoom", () => {
  assert.equal(CONSTELLATION_HOVER_LABEL_THRESHOLD, 40);
  assert.equal(shouldShowConstellationLabel(40, { isHovered: false, isSelected: false }), true);
  assert.equal(shouldShowConstellationLabel(41, { isHovered: false, isSelected: false }), false);
  assert.equal(shouldShowConstellationLabel(41, { isHovered: true, isSelected: false }), true);
  assert.equal(shouldShowConstellationLabel(41, { isHovered: false, isSelected: true }), true);

  const cards = Array.from({ length: 45 }, (_, i) => makeFakeCard(i, i === 0 ? 0 : 2));
  const canvas = makeMockCanvas(640, 300);
  const theme = {
    bg_base: "var(--cf-bg-base)",
    bg_surface: "var(--cf-bg-surface)",
    bg_elevated: "var(--cf-bg-elevated)",
    border: "var(--cf-border)",
    text_primary: "var(--cf-text-primary)",
    text_muted: "var(--cf-text-muted)",
    accent: "var(--cf-accent)",
    accent_hover: "var(--cf-accent-hover)",
    success: "var(--cf-success)",
    warning: "var(--cf-warning)",
  };

  renderConstellationCanvas(canvas, cards, [], "", theme, {
    dpr: 2,
    applyDpr: true,
    cssWidth: 640,
    cssHeight: 300,
    viewport: createConstellationViewport({ zoom: 1.5, panX: 12, panY: -8 }),
  });
  assert.equal(canvas.width, 1280);
  assert.equal(canvas.height, 600);
  assert.deepEqual(canvas._transforms[0], [2, 0, 0, 2, 0, 0]);
  assert.equal(canvas._drawnTexts.length, 0, "expected 0 labels when >40 nodes and none hovered/selected");

  const canvasHovered = makeMockCanvas(640, 300);
  const targetDomain = cards[3].domain;
  const selectedDomain = cards[5].domain;
  renderConstellationCanvas(canvasHovered, cards, [], selectedDomain, theme, {
    hoveredDomain: targetDomain,
    dpr: 1,
  });
  assert.equal(canvasHovered._drawnTexts.length, 2);

  // Viewport math round-trips cleanly and clamps zoom.
  const vp0 = createConstellationViewport();
  const vpPan = panConstellationBy(vp0, 40, -25);
  assert.equal(vpPan.panX, 40);
  assert.equal(vpPan.panY, -25);
  const vpZoom = zoomConstellationAt(vpPan, 2, 320, 180, 640, 360);
  assert.equal(vpZoom.zoom, 2);
  const world = screenToWorldConstellation(320, 180, vpZoom, 640, 360);
  assert.ok(Number.isFinite(world.x) && Number.isFinite(world.y));
  assert.equal(clampConstellationZoom(99), 6);
  assert.equal(clampConstellationZoom(0.01), 0.25);
});

test("getNexusPaginationState handles limit/offset/total cleanly", () => {
  const first = getNexusPaginationState({ limit: 50, offset: 0, total: 125 });
  assert.deepEqual(first, {
    limit: 50,
    offset: 0,
    total: 125,
    page: 1,
    totalPages: 3,
    hasPrev: false,
    hasNext: true,
    prevOffset: 0,
    nextOffset: 50,
  });

  const middle = getNexusPaginationState({ limit: 50, offset: 50, total: 125 });
  assert.equal(middle.page, 2);
  assert.equal(middle.hasPrev, true);
  assert.equal(middle.hasNext, true);
  assert.equal(middle.prevOffset, 0);
  assert.equal(middle.nextOffset, 100);

  const last = getNexusPaginationState({ limit: 50, offset: 100, total: 125 });
  assert.equal(last.page, 3);
  assert.equal(last.hasPrev, true);
  assert.equal(last.hasNext, false);

  const clamped = getNexusPaginationState({ limit: 50, offset: 999, total: 125 });
  assert.equal(clamped.offset, 100);
  assert.equal(clamped.page, 3);
});

test("Portal warmth, Party Travel state, WS events, room_snapshot hydration, and UI strip work", () => {
  const env = createMinimalDomEnv();
  try {
    const app = new CampfireApp(env.root);
    app.state.user = { id: "u1", username: "alice" };
    app.state.channels = [{ id: "ch1", name: "hearth", kind: "campfire" }];
    app.state.activeChannelId = "ch1";

    // Null-prototype maps prevent prototype pollution.
    assert.equal(Object.getPrototypeOf(app.state.portalsByChannel), null);
    assert.equal(Object.getPrototypeOf(app.state.partiesByChannel), null);
    assert.equal(normalizePortalSummary({ portal_id: "__proto__" }), null);
    assert.equal(normalizePartySummary({ party_id: "constructor", member_ids: ["u1"] }), null);
    assert.deepEqual(VALID_PORTAL_WARMTH, ["warm", "full", "offline"]);
    assert.deepEqual(VALID_REACHABILITY_MODES, [
      "friends_only",
      "peered_servers",
      "message_requests",
      "contact_card_only",
    ]);
    assert.deepEqual(VALID_CHANNEL_FED_ACCESS, ["local_only", "peered_only", "open_guests"]);

    // Hydrate portals & party from room_snapshot.
    app.applyRoomSnapshot("ch1", {
      channel_id: "ch1",
      occupants: [],
      portals: [
        {
          portal_id: "Portal_Warm_01",
          target_domain: "oak.example",
          target_channel_id: "00000000-0000-4000-8000-000000000010",
          display_label: "Oak Camp",
          warmth_status: "warm",
          occupant_count: 3,
          max_occupants: 8,
        },
        {
          portal_id: "Portal_Full_02",
          target_domain: "pine.example",
          display_label: "Pine Lodge",
          warmth_status: "full",
          occupant_count: 8,
          max_occupants: 8,
        },
      ],
    });
    assert.equal(app._getChannelPortals("ch1").length, 2);
    assert.equal(app._getChannelPortals("ch1")[0].portal_id, "Portal_Full_02");
    assert.equal(app._getChannelPortals("ch1")[1].portal_id, "Portal_Warm_01");

    // WS portal_updated upsert (adds offline doorway) & exact-case delete.
    app.handleWsEvent({
      type: "portal_updated",
      payload: {
        channel_id: "ch1",
        action: "upsert",
        portal_id: "Portal_Offline_03",
        portal: {
          portal_id: "Portal_Offline_03",
          target_domain: "mist.example",
          display_label: "Mist Cabin",
          warmth_status: "offline",
          occupant_count: 0,
          max_occupants: 6,
        },
      },
    });
    assert.equal(app._getChannelPortals("ch1").length, 3);

    // Strip before party shows Gather Party + warm/full/offline badges.
    const stripBefore = app._buildPortalPartyStrip();
    const textBefore = collectText(stripBefore);
    assert.match(textBefore, /Oak Camp · warm \(3\/8\)/);
    assert.match(textBefore, /Pine Lodge · full \(8\/8\)/);
    assert.match(textBefore, /Mist Cabin · offline \(0\/6\)/);
    assert.match(textBefore, /Gather Party/);

    // WS party_updated, party_whisper_envelope, visit_key_available.
    app.handleWsEvent({
      type: "party_updated",
      payload: {
        channel_id: "ch1",
        action: "gather",
        party: {
          party_id: "p1",
          channel_id: "ch1",
          leader_user_id: "u1",
          member_ids: ["u1", "u2"],
          status: "gathering",
          party_epoch: 4,
        },
      },
    });
    app.handleWsEvent({
      type: "party_whisper_envelope",
      payload: {
        channel_id: "ch1",
        party_id: "p1",
        party_epoch: 4,
        recipient_device_id: "d1",
      },
    });
    app.handleWsEvent({
      type: "visit_key_available",
      payload: {
        channel_id: "ch1",
        visit_epoch: 7,
        recipient_device_id: "d1",
      },
    });

    const stripActive = app._buildPortalPartyStrip();
    const textActive = collectText(stripActive);
    assert.match(textActive, /Party \(2\)/);
    assert.match(textActive, /Depart Together/);
    assert.match(textActive, /Return Home Together/);
    assert.match(textActive, /Squad Whisper \(MEK_party · e4\)/);
    assert.match(textActive, /CEK_visit ready · e7/);

    // Deleting exact case portal_id removes it; lowercase wrong case does not.
    app.handleWsEvent({
      type: "portal_updated",
      payload: { channel_id: "ch1", action: "delete", portal_id: "portal_offline_03" },
    });
    assert.equal(app._getChannelPortals("ch1").length, 3);
    app.handleWsEvent({
      type: "portal_updated",
      payload: { channel_id: "ch1", action: "delete", portal_id: "Portal_Offline_03" },
    });
    assert.equal(app._getChannelPortals("ch1").length, 2);

    // Profile/Account modal renders Inbound Reachability selector & PQ Contact Card URI.
    app.state.modal = "profile";
    app.state.inboundReachability = "contact_card_only";
    app.state.contactCardLastUri = "campfire://contact/home.example/tok_abc123";
    app._patchModal();
    const modalText = collectText(app._shell.modalHost);
    assert.match(modalText, /Inbound Reachability & PQ Contact Cards/);
    assert.match(modalText, /campfire:\/\/contact\/home\.example\/tok_abc123/);
    assert.equal(findByClass(app._shell.modalHost, "reachability-select").length, 1);

    // Return home clears party state.
    app.handleWsEvent({
      type: "party_updated",
      payload: { channel_id: "ch1", action: "return_home", party: null, visit_epoch: 8 },
    });
    assert.equal(app._getChannelParty("ch1"), null);
  } finally {
    env.restore();
  }
});

test("sanitizeContactCardUri allows valid campfire://contact URIs and blocks injections", () => {
  const valid = "campfire://contact/home.example/intro_AbC-123.xyz";
  assert.equal(sanitizeContactCardUri(valid), valid);
  // Repeated calls must remain stable (no sticky /g regex bug).
  assert.equal(sanitizeContactCardUri(valid), valid);
  assert.equal(sanitizeContactCardUri("javascript:alert(1)"), "");
  assert.equal(sanitizeContactCardUri("https://home.example/contact/abc"), "");
  assert.equal(sanitizeContactCardUri("data:text/html,<script>alert(1)</script>"), "");
  assert.equal(sanitizeContactCardUri("campfire://contact/home.example/<script>"), "");
  assert.equal(sanitizeContactCardUri("campfire://contact/home.example/foo bar"), "");
  assert.equal(sanitizeContactCardUri("campfire://contact/home.example/foo\nbar"), "");
  assert.equal(sanitizeContactCardUri(`campfire://contact/${"a".repeat(600)}`), "");
});

test("static invariants: zero unsafe DOM sinks in src/ and zero hardcoded hex colors in src/styles.css", async () => {
  const srcDir = path.join(WEB_ROOT, "src");
  const files = (await readdir(srcDir)).filter((f) => f.endsWith(".js"));
  const sinkRe = /\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/;
  const badSinks = [];
  for (const file of files) {
    const content = await readFile(path.join(srcDir, file), "utf8");
    const m = sinkRe.exec(content);
    if (m) badSinks.push(`${file}: ${m[1]}`);
  }
  assert.deepEqual(badSinks, [], `Found unsafe DOM sinks: ${badSinks.join(", ")}`);

  const css = await readFile(path.join(srcDir, "styles.css"), "utf8");
  const hexMatches = css.match(/#[0-9a-fA-F]{3,8}\b/g) ?? [];
  assert.deepEqual(hexMatches, [], `Found hardcoded hex colors in styles.css: ${hexMatches.join(", ")}`);
});
