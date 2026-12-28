import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { CampfireApiClient } from "../src/api.js";
import {
  CampfireApp,
  DEFAULT_TABLE_ID,
  FIRST_PARTY_CARTRIDGES,
  FIRST_PARTY_CARTRIDGE_SIGNER_FP_SHA384,
  normalizeTableSession,
} from "../src/app.js";
import { KNOWN_WS_EVENTS, PHASE13_WS_EVENTS } from "../src/ws.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");

const EXPECTED_FP =
  "5b111f593cdb2af66d3965b3797cd8aa3d255cef2d1c3021868d8ef52d2c64b45b7519af42f4ec0ee2627ada3b9fff6d";
const EXPECTED_CARTRIDGE_IDS = [
  "deck_52",
  "liars_dice",
  "tavern_chess",
  "hearth_battlemap",
  "pixel_coaster",
];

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
      this.selected = false;
      this.value = "";
      this.width = 320;
      this.height = 240;
      this.clicked = false;
      this.style = { setProperty() {} };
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
      const s = String(v);
      this.attrs.set(k, s);
      if (k === "value") this.value = s;
      if (k === "width") this.width = Number(s);
      if (k === "height") this.height = Number(s);
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    removeAttribute(k) {
      this.attrs.delete(k);
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    click() {
      this.clicked = true;
    }
    contains() {
      return false;
    }
    getContext() {
      return {
        save() {},
        restore() {},
        fillRect() {},
        strokeRect() {},
        beginPath() {},
        arc() {},
        fill() {},
        stroke() {},
        moveTo() {},
        lineTo() {},
        fillText() {},
      };
    }
    toDataURL(mime = "image/png") {
      return `data:${mime};base64,iVBORw0KGgo=`;
    }
    getBoundingClientRect() {
      return { top: 0, left: 0, width: this.width, height: this.height };
    }
  }
  const fakeDoc = {
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => new FakeNode("#text", String(text)),
    createDocumentFragment: () => new FakeNode("#fragment"),
    getElementById: () => null,
    activeElement: null,
    documentElement: new FakeNode("html"),
    body: new FakeNode("body"),
  };
  return { FakeNode, fakeDoc };
}

function withFakeDom(fn) {
  const prevDocument = globalThis.document;
  const prevWindow = globalThis.window;
  const prevLocalStorage = globalThis.localStorage;
  const prevGetComputedStyle = globalThis.getComputedStyle;
  const { fakeDoc } = createMinimalDomEnv();
  const store = new Map();
  globalThis.document = fakeDoc;
  globalThis.window = {
    addEventListener() {},
    removeEventListener() {},
    matchMedia: () => ({ matches: false }),
    location: { protocol: "https:", host: "campfire.example", origin: "https://campfire.example" },
  };
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  globalThis.getComputedStyle = () => ({
    getPropertyValue: (name) => (name.startsWith("--cf-") ? `var(${name})` : ""),
  });
  try {
    return fn(fakeDoc);
  } finally {
    globalThis.document = prevDocument;
    globalThis.window = prevWindow;
    globalThis.localStorage = prevLocalStorage;
    globalThis.getComputedStyle = prevGetComputedStyle;
  }
}

function collectNodes(root, predicate, out = []) {
  if (!root) return out;
  if (predicate(root)) out.push(root);
  for (const child of root.childNodes || []) {
    collectNodes(child, predicate, out);
  }
  return out;
}

function getAllText(node) {
  if (!node) return "";
  if (node.nodeType === 3) return String(node.textContent || "");
  return (node.childNodes || []).map(getAllText).join("");
}

function createTestApp(fakeDoc, { api = null } = {}) {
  const root = fakeDoc.createElement("div");
  const app = new CampfireApp(root);
  if (api) app.api = api;
  app.state.view = "workspace";
  app.state.demoMode = true;
  app.state.user = { id: "user-alice", username: "alice" };
  app.state.channels = [
    {
      id: "ch-fire-1",
      name: "hearth",
      kind: "campfire",
      epoch: 1,
      unread: 0,
      hasBots: false,
      aiAgents: [],
      active_bridges: [],
      is_archived: false,
    },
  ];
  app.state.activeChannelId = "ch-fire-1";
  return app;
}

test("PHASE13_WS_EVENTS is exported and spread into KNOWN_WS_EVENTS", () => {
  assert.deepEqual(PHASE13_WS_EVENTS, [
    "table_session_updated",
    "table_state_updated",
    "table_private_slice",
  ]);
  assert.equal(Object.isFrozen(PHASE13_WS_EVENTS), true);
  for (const evt of PHASE13_WS_EVENTS) {
    assert.equal(KNOWN_WS_EVENTS.has(evt), true, `KNOWN_WS_EVENTS missing ${evt}`);
  }
});

test("FIRST_PARTY_CARTRIDGE_SIGNER_FP_SHA384 and FIRST_PARTY_CARTRIDGES match signed bundles", () => {
  assert.equal(FIRST_PARTY_CARTRIDGE_SIGNER_FP_SHA384, EXPECTED_FP);
  assert.equal(Object.isFrozen(FIRST_PARTY_CARTRIDGES), true);
  assert.deepEqual(
    FIRST_PARTY_CARTRIDGES.map((c) => c.id),
    EXPECTED_CARTRIDGE_IDS,
  );
  for (const cart of FIRST_PARTY_CARTRIDGES) {
    assert.equal(cart.url, `./cartridges/${cart.id}.cfcart`);
    assert.match(cart.archive_sha384, /^[0-9a-f]{96}$/);
    assert.match(cart.wasm_sha384, /^[0-9a-f]{96}$/);
    assert.equal(
      existsSync(path.join(WEB_ROOT, "public", "cartridges", `${cart.id}.cfcart`)),
      true,
      `Missing public/cartridges/${cart.id}.cfcart`,
    );
  }
});

test("all 7 Phase 13 tabletop API helpers use exact URLs, methods, table_id case, and JSON bodies", async () => {
  const calls = [];
  const api = new CampfireApiClient({
    baseUrl: "https://campfire.example",
    fetchImpl: async (url, init) => {
      calls.push({
        url,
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

  const chId = "ch-123";
  const mixedTableId = "Table_hearth_01";

  await api.listTables(chId);
  await api.openTable(chId, mixedTableId, {
    cartridge_id: "deck_52",
    cartridge_sha384: "a".repeat(96),
    max_seats: 8,
  });
  await api.seatTable(chId, mixedTableId, { action: "join", seat_index: 0 });
  await api.seatTable(chId, mixedTableId, { action: "leave", seat_index: 0 });
  await api.closeTable(chId, mixedTableId);
  await api.postTableEnvelope(chId, mixedTableId, {
    table_epoch: 1,
    seq: 1,
    envelope_kind: "rng_commit",
    ciphertext_b64: "AQID",
  });
  await api.postTableSlices(chId, mixedTableId, {
    table_epoch: 1,
    seat_index: 0,
    envelopes: [],
  });
  await api.getTableSlices(chId, mixedTableId, {
    epoch: 2,
    device_id: "dev-uuid-1",
  });

  // Also ensure special characters in table_id are encoded without lowercasing.
  await api.closeTable(chId, "Table_Alpha/02");

  assert.deepEqual(calls, [
    {
      url: "https://campfire.example/api/v1/channels/ch-123/tables",
      method: "GET",
      body: null,
    },
    {
      url: "https://campfire.example/api/v1/channels/ch-123/tables/Table_hearth_01/open",
      method: "POST",
      body: { cartridge_id: "deck_52", cartridge_sha384: "a".repeat(96), max_seats: 8 },
    },
    {
      url: "https://campfire.example/api/v1/channels/ch-123/tables/Table_hearth_01/seat",
      method: "POST",
      body: { action: "join", seat_index: 0 },
    },
    {
      url: "https://campfire.example/api/v1/channels/ch-123/tables/Table_hearth_01/seat",
      method: "POST",
      body: { action: "leave", seat_index: 0 },
    },
    {
      url: "https://campfire.example/api/v1/channels/ch-123/tables/Table_hearth_01/close",
      method: "POST",
      body: null,
    },
    {
      url: "https://campfire.example/api/v1/channels/ch-123/tables/Table_hearth_01/envelope",
      method: "POST",
      body: { table_epoch: 1, seq: 1, envelope_kind: "rng_commit", ciphertext_b64: "AQID" },
    },
    {
      url: "https://campfire.example/api/v1/channels/ch-123/tables/Table_hearth_01/slices",
      method: "POST",
      body: { table_epoch: 1, seat_index: 0, envelopes: [] },
    },
    {
      url: "https://campfire.example/api/v1/channels/ch-123/tables/Table_hearth_01/slices?epoch=2&device_id=dev-uuid-1",
      method: "GET",
      body: null,
    },
    {
      url: "https://campfire.example/api/v1/channels/ch-123/tables/Table_Alpha%2F02/close",
      method: "POST",
      body: null,
    },
  ]);

  assert.throws(
    () => api.seatTable(chId, mixedTableId, { action: "spectate", seat_index: 0 }),
    /Invalid table seat action/i,
  );
});

test("tablesByChannel uses null-prototype maps, hydrates from room_snapshot, and handles WS events", () => {
  withFakeDom((fakeDoc) => {
    const app = createTestApp(fakeDoc);
    assert.equal(Object.getPrototypeOf(app.state.tablesByChannel), null);
    assert.equal(normalizeTableSession({ table_id: "__proto__" }), null);
    assert.equal(normalizeTableSession({ table_id: "constructor" }), null);

    // Hydrate from room_snapshot
    app.handleWsEvent({
      type: "room_snapshot",
      payload: {
        channel_id: "ch-fire-1",
        occupants: [],
        booths: [],
        tables: [
          {
            table_id: "Table_hearth_01",
            table_epoch: 1,
            cartridge_id: "liars_dice",
            cartridge_sha384: "b".repeat(96),
            max_seats: 8,
            host_user_id: "user-alice",
            seats: { 0: "user-alice" },
            seq: 2,
            open: true,
          },
        ],
      },
    });

    const chTables = app.state.tablesByChannel["ch-fire-1"];
    assert.equal(Object.getPrototypeOf(chTables), null);
    assert.equal(Object.hasOwn(chTables, "Table_hearth_01"), true);
    assert.equal(Object.getPrototypeOf(chTables["Table_hearth_01"].seats), null);
    assert.equal(chTables["Table_hearth_01"].table_id, "Table_hearth_01");
    assert.equal(app._getMyTableSeat("ch-fire-1", "Table_hearth_01"), 0);

    // table_state_updated updates seq and RNG commit-reveal status
    app.handleWsEvent({
      type: "table_state_updated",
      payload: {
        channel_id: "ch-fire-1",
        table_id: "Table_hearth_01",
        table_epoch: 1,
        seq: 3,
        envelope_kind: "rng_commit",
        ciphertext_b64: "AQID",
      },
    });
    assert.equal(app.state.tablesByChannel["ch-fire-1"]["Table_hearth_01"].seq, 3);
    assert.equal(app.state.tablesByChannel["ch-fire-1"]["Table_hearth_01"].rng_status, "commit_pending");

    app.handleWsEvent({
      type: "table_state_updated",
      payload: {
        channel_id: "ch-fire-1",
        table_id: "Table_hearth_01",
        table_epoch: 1,
        seq: 4,
        envelope_kind: "rng_reveal",
        ciphertext_b64: "BAUG",
      },
    });
    assert.equal(app.state.tablesByChannel["ch-fire-1"]["Table_hearth_01"].rng_status, "revealed");

    // table_session_updated with open: false removes the table cleanly
    app.handleWsEvent({
      type: "table_session_updated",
      payload: {
        channel_id: "ch-fire-1",
        table: {
          table_id: "Table_hearth_01",
          table_epoch: 1,
          open: false,
        },
      },
    });
    assert.equal(Object.hasOwn(app.state.tablesByChannel["ch-fire-1"], "Table_hearth_01"), false);
  });
});

test("Secret Hand Peek is disabled for spectators and never passes raw wrapped_slice_b64 ciphertext to WASM", () => {
  withFakeDom((fakeDoc) => {
    const app = createTestApp(fakeDoc);
    const sliceCalls = [];
    app._tabletopHost = {
      loaded: true,
      setPrivateSlice(bytes) {
        sliceCalls.push(bytes ? new Uint8Array(bytes) : null);
      },
      render() {
        return { ok: true };
      },
      renderToCanvas2d() {},
    };
    app.state.tabletopActiveTableId = DEFAULT_TABLE_ID;
    app.state.tablesByChannel["ch-fire-1"] = Object.create(null);
    app.state.tablesByChannel["ch-fire-1"][DEFAULT_TABLE_ID] = normalizeTableSession({
      table_id: DEFAULT_TABLE_ID,
      table_epoch: 1,
      cartridge_id: "deck_52",
      max_seats: 8,
      seats: {},
      open: true,
    });

    // Spectator: modal button disabled & toggle refuses to enable.
    app.state.modal = "tabletop";
    const spectatorModal = app.renderModal();
    const spectatorPeekBtn = collectNodes(
      spectatorModal,
      (n) => n.tagName === "BUTTON" && getAllText(n).includes("Secret Hand Peek"),
    )[0];
    assert.ok(spectatorPeekBtn);
    assert.equal(spectatorPeekBtn.disabled, true);
    assert.match(spectatorPeekBtn.getAttribute("title") ?? "", /shoulder-surfing|screen share/i);
    assert.equal(app.toggleTabletopSecretPeek(true), false);
    assert.equal(app.state.tabletopSecretPeek, false);

    // Join seat 0 and receive an encrypted slice envelope (without local PQ decryption keys loaded).
    app.state.tablesByChannel["ch-fire-1"][DEFAULT_TABLE_ID] = normalizeTableSession({
      table_id: DEFAULT_TABLE_ID,
      table_epoch: 1,
      cartridge_id: "deck_52",
      max_seats: 8,
      seats: { 0: "user-alice" },
      open: true,
    });
    app._e2ee = { deviceId: "dev-alice-1", dkKemPriv: null, dkKemPub: null };

    // Slice addressed to another seat/device MUST be ignored.
    app.handleWsEvent({
      type: "table_private_slice",
      payload: {
        channel_id: "ch-fire-1",
        table_id: DEFAULT_TABLE_ID,
        table_epoch: 1,
        seat_index: 2,
        recipient_device_id: "dev-bob-2",
        wrapped_slice_b64: "b3RoZXItc2VhdA==",
      },
    });
    assert.equal(Object.keys(app.state.tabletopPrivateSliceByTable).length, 0);

    // Matching seat/device encrypted slice arrives.
    app.handleWsEvent({
      type: "table_private_slice",
      payload: {
        channel_id: "ch-fire-1",
        table_id: DEFAULT_TABLE_ID,
        table_epoch: 1,
        seat_index: 0,
        recipient_device_id: "dev-alice-1",
        wrapped_slice_b64: "c2VjcmV0LWhhbmQ=",
      },
    });
    assert.equal(app.state.tabletopSecretPeek, false);
    assert.equal(app.state.tabletopPrivateSliceBytes, null);

    // Toggle ON without local PQ keys -> MUST fail closed (NEVER pass ciphertext to host.setPrivateSlice!).
    assert.equal(app.toggleTabletopSecretPeek(true), true);
    assert.equal(app.state.tabletopPrivateSliceBytes, null);
    assert.equal(app.state.tabletopSliceStatus, "Encrypted slice awaiting local decryption");
    assert.equal(
      sliceCalls.some((c) => c instanceof Uint8Array && c.byteLength > 0),
      false,
      "Raw wrapped_slice_b64 ciphertext MUST NEVER be passed to host.setPrivateSlice()",
    );

    const peekModalText = getAllText(app.renderModal());
    assert.equal(peekModalText.includes("Encrypted slice awaiting local decryption"), true);

    // Toggle OFF -> clears cached slice metadata and calls host.setPrivateSlice(null).
    app.toggleTabletopSecretPeek(false);
    assert.equal(app.state.tabletopSecretPeek, false);
    assert.equal(app.state.tabletopPrivateSliceBytes, null);
    assert.equal(Object.keys(app.state.tabletopPrivateSliceByTable).length, 0);
    assert.equal(sliceCalls[sliceCalls.length - 1], null);
  });
});

test("normalizeTableSession preserves seq = -1 and modal displays Seq — and tamper/signer badges", () => {
  const omitted = normalizeTableSession({ table_id: "Table_hearth_01", table_epoch: 1, open: true });
  assert.equal(omitted.seq, -1);

  const explicitNeg = normalizeTableSession({
    table_id: "Table_hearth_01",
    table_epoch: 1,
    seq: -1,
    rng_status: "tamper",
    open: true,
  });
  assert.equal(explicitNeg.seq, -1);
  assert.equal(explicitNeg.rng_status, "tamper");

  withFakeDom((fakeDoc) => {
    const app = createTestApp(fakeDoc);
    app.state.tablesByChannel["ch-fire-1"] = Object.create(null);
    app.state.tablesByChannel["ch-fire-1"]["Table_hearth_01"] = explicitNeg;
    app.state.tabletopLoadedReport = {
      signature: { signer_fp_sha384: FIRST_PARTY_CARTRIDGE_SIGNER_FP_SHA384 },
    };
    app.state.tabletopError = "Sample tabletop error";
    app.state.modal = "tabletop";
    const modal = app.renderModal();
    const modalText = getAllText(modal);
    assert.equal(modalText.includes("Seq —"), true);
    assert.equal(modalText.includes("RNG: Tamper Detected"), true);
    assert.equal(modalText.includes("Signer: Verified 1P"), true);
    assert.equal(
      collectNodes(modal, (n) => n.className === "badge tabletop-rng tabletop-rng-tamper").length,
      1,
    );
    assert.equal(
      collectNodes(modal, (n) => n.className === "banner warning").length,
      1,
      "Expected tabletop error to use defined .banner.warning style",
    );

    // Export PNG button disabled when no cartridge host is loaded.
    const exportBtn = collectNodes(
      modal,
      (n) => n.tagName === "BUTTON" && getAllText(n).includes("Export PNG"),
    )[0];
    assert.ok(exportBtn);
    assert.equal(exportBtn.disabled, true);

    // Roll Dice / Next Turn hidden when active cartridge is NOT hearth_battlemap.
    assert.equal(modalText.includes("Roll Dice"), false);
    assert.equal(modalText.includes("Next Turn"), false);
  });
});

test("handleTabletopCanvasPointerDown sends action click and mutates real pixel_coaster cartridge", async () => {
  const coasterPath = path.join(WEB_ROOT, "public", "cartridges", "pixel_coaster.cfcart");
  const coasterBytes = await readFile(coasterPath);
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevLs = globalThis.localStorage;
  const prevGcs = globalThis.getComputedStyle;
  const { fakeDoc } = createMinimalDomEnv();
  const store = new Map();
  globalThis.document = fakeDoc;
  globalThis.window = {
    addEventListener() {},
    removeEventListener() {},
    matchMedia: () => ({ matches: false }),
    location: { protocol: "https:", host: "campfire.example", origin: "https://campfire.example" },
  };
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  globalThis.getComputedStyle = () => ({
    getPropertyValue: (name) => (name.startsWith("--cf-") ? `var(${name})` : ""),
  });
  try {
    const app = createTestApp(fakeDoc);
    app.state.modal = "tabletop";
    app.renderModal();

    // Verify mismatched archive_sha384 pin fails closed when trusted signer is NOT overridden
    const badMetaRes = await app.launchTabletopCartridge("deck_52", {
      fetchImpl: async () => new Response(coasterBytes, { status: 200 }),
      verifyOptions: { verifySigFn: async () => true },
    });
    assert.equal(badMetaRes, false);
    assert.match(app.state.tabletopError, /archive SHA-384 pin mismatch/i);

    // Now launch pixel_coaster validly (with test verifySigFn matching real pinned SHA-384!)
    const launched = await app.launchTabletopCartridge("pixel_coaster", {
      fetchImpl: async () => new Response(coasterBytes, { status: 200 }),
      verifyOptions: { verifySigFn: async () => true },
    });
    assert.equal(launched, true);

    // Click inside pixel_coaster drawing grid (CANVAS_X=32, CANVAS_Y=28 -> pick (64, 64))
    const tick = app.handleTabletopCanvasPointerDown({ clientX: 64, clientY: 64 });
    assert.ok(tick, "Expected tick result from handleTabletopCanvasPointerDown");
    assert.equal(tick.ok, true);
    assert.ok(tick.emittedState instanceof Uint8Array);
    assert.equal(tick.emittedState.byteLength, 2056);
    assert.equal(app.state.tabletopLastEmittedState.byteLength, 2056);
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
    globalThis.localStorage = prevLs;
    globalThis.getComputedStyle = prevGcs;
  }
});

test("Battlemap quick buttons bridge into toy_event and Tabletop OS renders all required controls", () => {
  withFakeDom((fakeDoc) => {
    const app = createTestApp(fakeDoc);
    app.state.tablesByChannel["ch-fire-1"] = Object.create(null);
    app.state.tablesByChannel["ch-fire-1"]["Table_hearth_01"] = normalizeTableSession({
      table_id: "Table_hearth_01",
      table_epoch: 1,
      cartridge_id: "hearth_battlemap",
      max_seats: 8,
      seats: { 1: "user-bob" },
      seq: 5,
      open: true,
      rng_status: "commit_pending",
    });

    // Verify header has Tabletop button in active Campfire room.
    const header = app._buildHeaderContent();
    const headerBtns = collectNodes(header, (n) => n.tagName === "BUTTON");
    assert.ok(
      headerBtns.some((b) => getAllText(b).includes("Tabletop")),
      "Expected Tabletop button in Campfire room header",
    );

    // Open modal and inspect controls.
    app.state.modal = "tabletop";
    const modal = app.renderModal();
    const modalText = getAllText(modal);
    for (const cart of FIRST_PARTY_CARTRIDGES) {
      assert.equal(modalText.includes(cart.name), true, `Missing launcher for ${cart.id}`);
    }
    for (let i = 1; i <= 8; i += 1) {
      assert.equal(modalText.includes(`Seat ${i}`), true, `Missing Seat ${i} control`);
    }
    assert.equal(modalText.includes("Spectator"), true, "Expected Spectator badge when not seated");
    assert.equal(modalText.includes("RNG: Commit Pending"), true, "Expected Commit-Reveal RNG badge");
    assert.equal(modalText.includes("Secret Hand Peek"), true, "Expected Secret Hand Peek toggle");
    assert.equal(modalText.includes("Roll Dice"), true, "Expected Roll Dice button");
    assert.equal(modalText.includes("Next Turn"), true, "Expected Next Turn button");
    assert.equal(modalText.includes("Export PNG"), true, "Expected Export PNG button");

    const canvases = collectNodes(modal, (n) => n.tagName === "CANVAS");
    assert.equal(canvases.length, 1, "Expected 1 interactive canvas");

    // Battlemap quick buttons bridge into existing toy_event pipeline.
    const rollRes = app.bridgeBattlemapRollDice("ch-fire-1");
    assert.equal(rollRes?.ok, true);
    assert.equal(rollRes?.event?.kind, "toy_event");
    assert.equal(rollRes?.event?.toy?.toy_id, "dice_tray");

    const turnRes = app.bridgeBattlemapNextTurn("ch-fire-1");
    assert.equal(turnRes?.ok, true);
    assert.equal(turnRes?.event?.kind, "toy_event");
    assert.equal(turnRes?.event?.toy?.toy_id, "turn_tracker");

    const msgs = app.state.messagesByChannel["ch-fire-1"] ?? [];
    assert.equal(msgs.filter((m) => m.kind === "toy_event").length, 2);

    // Pixel Coaster Export PNG hook uses safe DOM APIs and returns PNG data URL.
    app.state.tabletopActiveCartridgeId = "pixel_coaster";
    const exported = app.exportTabletopCanvasPng(canvases[0]);
    assert.equal(exported.ok, true);
    assert.equal(exported.filename, "pixel_coaster.png");
    assert.match(exported.dataUrl, /^data:image\/png;base64,/);
  });
});

test("static security checks: 0 unsafe DOM sinks in src/ and 0 hardcoded hex colors in styles.css and wasm_cartridge_host.js", async () => {
  const srcDir = path.join(WEB_ROOT, "src");
  const files = (await readdir(srcDir)).filter((f) => f.endsWith(".js"));
  const bannedSinks = ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"];
  let sinkCount = 0;

  for (const file of files) {
    const content = await readFile(path.join(srcDir, file), "utf8");
    for (const sink of bannedSinks) {
      if (content.includes(sink)) {
        sinkCount += 1;
        assert.fail(`Found banned DOM sink '${sink}' in src/${file}`);
      }
    }
  }
  assert.equal(sinkCount, 0);

  const hexColorRe = /#[0-9a-fA-F]{3,8}\b/g;
  const stylesCss = await readFile(path.join(srcDir, "styles.css"), "utf8");
  assert.deepEqual(stylesCss.match(hexColorRe) ?? [], [], "Found hardcoded hex color in src/styles.css");

  const wasmHostJs = await readFile(path.join(srcDir, "wasm_cartridge_host.js"), "utf8");
  assert.deepEqual(
    wasmHostJs.match(hexColorRe) ?? [],
    [],
    "Found hardcoded hex color in src/wasm_cartridge_host.js",
  );
});
