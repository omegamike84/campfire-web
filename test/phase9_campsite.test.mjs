import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { webcrypto } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { CampfireApiClient } from "../src/api.js";
import { CampfireApp } from "../src/app.js";
import {
  buildMutualEdges,
  canonicalJsonCompact,
  filterDirectoryCards,
  HYBRID_SIG_LEN,
  HYBRID_SIG_PUB_LEN,
  layoutConstellationNodes,
  renderConstellationCanvas,
  SERVER_CARD_SIG_DOMAIN,
  validateAndVerifyServerCardEnvelope,
} from "../src/campsite.js";
import { toBase64, toHex, utf8Decode, utf8Encode } from "../src/crypto.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");

async function sha384Hex(bytes) {
  const digest = await webcrypto.subtle.digest("SHA-384", bytes);
  return toHex(new Uint8Array(digest)).toLowerCase();
}

async function makeValidEnvelope(overrides = {}, { sigByte = 0x55, keySeed = 0x11 } = {}) {
  const pubKey = new Uint8Array(HYBRID_SIG_PUB_LEN);
  for (let i = 0; i < pubKey.length; i += 1) pubKey[i] = (keySeed + i) & 0xff;
  const sig = new Uint8Array(HYBRID_SIG_LEN).fill(sigByte);
  const fp = await sha384Hex(pubKey);
  const card = {
    schema_version: 1,
    domain: "alpha.example",
    api_base_url: "https://alpha.example",
    community_name: "Alpha Campfire",
    description: "Cozy late-night chats.",
    tags: ["cozy", "retro-gaming"],
    public_link: "https://alpha.example/welcome",
    require_invite: false,
    server_sig_public_key: toBase64(pubKey),
    server_sig_fingerprint_sha384: fp,
    listed_rooms: [
      {
        channel_id: "00000000-0000-4000-8000-000000000001",
        name: "hearth",
        type: "campfire",
        scene_id: "retro_forest_camp_2d_v1",
        theme_tag: "forest",
        federation_access: "federated_public",
        occupant_count: 2,
        max_occupants: 8,
      },
    ],
    linked_portals: ["beta.example"],
    issued_at: "2026-12-26T20:00:00Z",
    expires_at: "2026-12-26T21:00:00Z",
    ...overrides,
  };
  return {
    envelope: {
      card,
      signature: toBase64(sig),
    },
    pubKey,
    sig,
    fp,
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
      this.width = 640;
      this.height = 300;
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
      if (k === "width") this.width = Number(s) || this.width;
      if (k === "height") this.height = Number(s) || this.height;
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    getContext(kind) {
      if (kind !== "2d") return null;
      return {
        clearRect() {},
        fillRect() {},
        save() {},
        restore() {},
        beginPath() {},
        arc() {},
        moveTo() {},
        lineTo() {},
        stroke() {},
        fill() {},
        fillText() {},
        setLineDash() {},
      };
    }
    getBoundingClientRect() {
      return { left: 0, top: 0, width: this.width, height: this.height };
    }
    async click() {
      const fns = this.listeners.get("click") ?? [];
      for (const fn of fns) {
        await fn({ target: this, currentTarget: this, preventDefault() {} });
      }
    }
  }

  function findAll(node, pred, out = []) {
    if (!node) return out;
    if (pred(node)) out.push(node);
    for (const c of node.childNodes ?? []) findAll(c, pred, out);
    return out;
  }

  function collectText(node) {
    if (!node) return "";
    if (node.nodeType === 3) return node.textContent;
    return (node.childNodes ?? []).map(collectText).join("");
  }

  const prevDoc = globalThis.document;
  const prevComputed = globalThis.getComputedStyle;
  globalThis.document = {
    createElement: (tag) => new FakeNode(tag),
    createTextNode: (text) => new FakeNode("#text", String(text)),
    createDocumentFragment: () => new FakeNode("#fragment"),
    getElementById: () => null,
    documentElement: {
      style: { setProperty() {} },
      setAttribute() {},
    },
  };
  globalThis.getComputedStyle = () => ({
    getPropertyValue: (name) => `var(${name})`,
  });

  return {
    root: new FakeNode("div"),
    findAll,
    collectText,
    restore() {
      globalThis.document = prevDoc;
      globalThis.getComputedStyle = prevComputed;
    },
  };
}

test("canonicalJsonCompact matches Python json.dumps byte-for-byte on Unicode, emoji, control chars & integers", () => {
  const sample = {
    z: [1, -42, 0, true, false, null],
    a: "Hello 🔥 café 世界",
    ctrl: 'quote " slash \\ \n\t\r\b\f\x00\x1f\x7f',
    delOnly: "\x7f",
    nested: { b: 2, a: 1, "🔑": "value", "é": "latin" },
    intKey: 9007199254740991,
    negZero: -0,
  };

  const jsCanonical = canonicalJsonCompact(sample);
  assert.equal(
    jsCanonical.includes("\\ud83d\\udd25"),
    true,
    "Emoji U+1F525 must serialize as lowercase surrogate pair",
  );
  assert.equal(jsCanonical.includes("\\u00e9"), true);
  assert.equal(jsCanonical.includes("\\u4e16\\u754c"), true);
  assert.equal(jsCanonical.includes('"negZero":0'), true);
  assert.equal(jsCanonical.includes("\\u0000"), true);
  assert.equal(jsCanonical.includes("\\u001f"), true);
  assert.equal(jsCanonical.includes("\\u007f"), true);
  assert.equal(jsCanonical.includes("\x7f"), false);

  // Cross-verify byte-for-byte against Python 3 including 0x7F (DEL) and all 0x00..0xFF code points.
  const allLatin1 = {
    all: Array.from({ length: 256 }, (_, i) => String.fromCharCode(i)).join(""),
  };
  const pyOut = execFileSync(
    "python3",
    [
      "-c",
      [
        "import json, sys",
        "obj = json.loads(sys.stdin.read())",
        "sys.stdout.write(json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True))",
      ].join("; "),
    ],
    { input: JSON.stringify(sample), encoding: "utf8" },
  );
  assert.equal(jsCanonical, pyOut);
  const pyAllOut = execFileSync(
    "python3",
    [
      "-c",
      [
        "import json, sys",
        "obj = json.loads(sys.stdin.read())",
        "sys.stdout.write(json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True))",
      ].join("; "),
    ],
    { input: JSON.stringify(allLatin1), encoding: "utf8" },
  );
  assert.equal(canonicalJsonCompact(allLatin1), pyAllOut);
  const pyDelOut = execFileSync(
    "python3",
    [
      "-c",
      'import json, sys; sys.stdout.write(json.dumps({"del": "\\x7f"}, sort_keys=True, separators=(",", ":"), ensure_ascii=True))',
    ],
    { encoding: "utf8" },
  );
  assert.equal(canonicalJsonCompact({ del: "\x7f" }), pyDelOut);
  assert.throws(() => canonicalJsonCompact({ bad: Number.NaN }), TypeError);
});

test("validateAndVerifyServerCardEnvelope enforces schema, HTTPS, origin, TTL, PQ key/sig & verifierFn", async () => {
  const now = new Date("2026-12-26T20:30:00Z");
  const { envelope, pubKey, sig } = await makeValidEnvelope();

  // Valid envelope + PQ verifier hook sees exact domain prefix + canonical JSON bytes.
  let seenPub;
  let seenMsg;
  let seenSig;
  const okRes = await validateAndVerifyServerCardEnvelope(envelope, {
    now,
    verifierFn: async (p, m, s) => {
      seenPub = p;
      seenMsg = m;
      seenSig = s;
      return true;
    },
  });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.signatureVerified, true);
  assert.deepEqual(seenPub, pubKey);
  assert.deepEqual(seenSig, sig);
  assert.equal(
    utf8Decode(seenMsg),
    `${SERVER_CARD_SIG_DOMAIN}${canonicalJsonCompact(envelope.card)}`,
  );

  // Tampered signature rejected by verifierFn.
  const badSig = await validateAndVerifyServerCardEnvelope(envelope, {
    now,
    verifierFn: async () => false,
  });
  assert.equal(badSig.ok, false);
  assert.equal(badSig.code, "invalid_signature");

  // Expired card rejected.
  const expired = await makeValidEnvelope({
    issued_at: "2026-12-26T18:00:00Z",
    expires_at: "2026-12-26T19:00:00Z",
  });
  assert.equal(
    (await validateAndVerifyServerCardEnvelope(expired.envelope, { now })).code,
    "expired_card",
  );

  // Future issued_at > now + 300s rejected.
  const future = await makeValidEnvelope({
    issued_at: "2026-12-26T20:36:00Z",
    expires_at: "2026-12-26T21:36:00Z",
  });
  assert.equal(
    (await validateAndVerifyServerCardEnvelope(future.envelope, { now })).code,
    "issued_in_future",
  );

  // TTL > 86400 rejected.
  const tooLong = await makeValidEnvelope({
    issued_at: "2026-12-26T20:00:00Z",
    expires_at: "2026-12-27T20:00:01Z",
  });
  assert.equal(
    (await validateAndVerifyServerCardEnvelope(tooLong.envelope, { now })).code,
    "invalid_ttl",
  );

  // Insecure non-loopback http:// api_base_url rejected.
  const insecureApi = await makeValidEnvelope({ api_base_url: "http://alpha.example" });
  assert.equal(
    (await validateAndVerifyServerCardEnvelope(insecureApi.envelope, { now })).code,
    "insecure_api_base_url",
  );

  // Loopback http://127.0.0.1 matching domain accepted.
  const loopback = await makeValidEnvelope({
    domain: "127.0.0.1",
    api_base_url: "http://127.0.0.1:8080",
  });
  assert.equal((await validateAndVerifyServerCardEnvelope(loopback.envelope, { now })).ok, true);

  // Cross-origin api_base_url host mismatch rejected.
  const crossOrigin = await makeValidEnvelope({ api_base_url: "https://evil.example" });
  assert.equal(
    (await validateAndVerifyServerCardEnvelope(crossOrigin.envelope, { now })).code,
    "api_base_host_mismatch",
  );

  // public_link strictly requires https://.
  const httpLink = await makeValidEnvelope({ public_link: "http://alpha.example/info" });
  assert.equal(
    (await validateAndVerifyServerCardEnvelope(httpLink.envelope, { now })).code,
    "insecure_public_link",
  );

  // schema_version must be 1.
  const badSchema = await makeValidEnvelope({ schema_version: 2 });
  assert.equal(
    (await validateAndVerifyServerCardEnvelope(badSchema.envelope, { now })).code,
    "unsupported_schema_version",
  );

  // local_only room must never appear on a card.
  const localRoom = await makeValidEnvelope({
    listed_rooms: [
      {
        ...envelope.card.listed_rooms[0],
        federation_access: "local_only",
      },
    ],
  });
  assert.equal(
    (await validateAndVerifyServerCardEnvelope(localRoom.envelope, { now })).code,
    "invalid_listed_rooms",
  );

  // Wrong pubkey length and mismatched fingerprint rejected.
  const badPub = await makeValidEnvelope({ server_sig_public_key: toBase64(new Uint8Array(64)) });
  assert.equal(
    (await validateAndVerifyServerCardEnvelope(badPub.envelope, { now })).code,
    "invalid_public_key",
  );
  const badFp = await makeValidEnvelope({ server_sig_fingerprint_sha384: "0".repeat(96) });
  assert.equal(
    (await validateAndVerifyServerCardEnvelope(badFp.envelope, { now })).code,
    "fingerprint_mismatch",
  );
  assert.equal(
    (await validateAndVerifyServerCardEnvelope({ card: envelope.card, signature: toBase64(new Uint8Array(100)) }, { now })).code,
    "invalid_signature_length",
  );

  // Fail closed when crypto.subtle is unavailable unless explicit test override is passed.
  const origCryptoDesc = Object.getOwnPropertyDescriptor(globalThis, "crypto");
  Object.defineProperty(globalThis, "crypto", {
    value: { subtle: undefined },
    configurable: true,
    writable: true,
  });
  try {
    const noSubtleRes = await validateAndVerifyServerCardEnvelope(envelope, { now });
    assert.equal(noSubtleRes.ok, false);
    assert.equal(noSubtleRes.reason, "crypto_subtle_unavailable");
    assert.equal(noSubtleRes.code, "crypto_subtle_unavailable");

    const overrideRes = await validateAndVerifyServerCardEnvelope(envelope, {
      now,
      allowMissingSubtle: true,
    });
    assert.equal(overrideRes.ok, true);
    assert.equal(overrideRes.signatureVerified, false);
  } finally {
    if (origCryptoDesc) {
      Object.defineProperty(globalThis, "crypto", origCryptoDesc);
    } else {
      delete globalThis.crypto;
    }
  }
});

test("buildMutualEdges, filterDirectoryCards, layoutConstellationNodes & renderConstellationCanvas", () => {
  const cards = [
    {
      hop_distance: 0,
      isLocal: true,
      card: {
        domain: "alpha.example",
        community_name: "Alpha Campfire",
        description: "Late night retro gaming",
        tags: ["cozy", "retro"],
        linked_portals: ["beta.example", "unlisted.example", "oneway.example", "alpha.example"],
        listed_rooms: [
          { name: "hearth", type: "campfire", theme_tag: "forest", scene_id: "forest_v1", occupant_count: 2, max_occupants: 8 },
        ],
      },
    },
    {
      hop_distance: 1,
      card: {
        domain: "beta.example",
        community_name: "Beta Pines",
        description: "Quiet synth lounge",
        tags: ["music", "cozy"],
        linked_portals: ["alpha.example", "gamma.example"],
        listed_rooms: [
          { name: "studio", type: "video", theme_tag: "space", scene_id: "orbit_v1", occupant_count: 5, max_occupants: 6 },
        ],
      },
    },
    {
      hop_distance: 2,
      card: {
        domain: "gamma.example",
        community_name: "Gamma Cabin",
        description: "Tabletop dice & maps",
        tags: ["tabletop"],
        linked_portals: ["beta.example"],
        listed_rooms: [
          { name: "tavern", type: "campfire", theme_tag: "cabin", scene_id: "cabin_v1", occupant_count: 1, max_occupants: 12 },
        ],
      },
    },
    {
      hop_distance: 2,
      card: {
        domain: "oneway.example",
        community_name: "OneWay",
        description: "Does not link back to alpha",
        tags: ["misc"],
        linked_portals: [],
        listed_rooms: [],
      },
    },
  ];

  // Only mutual edges between listed servers appear.
  assert.deepEqual(buildMutualEdges(cards), [
    { source: "alpha.example", target: "beta.example" },
    { source: "beta.example", target: "gamma.example" },
  ]);

  // Filtering combinations.
  assert.equal(filterDirectoryCards(cards, { query: "synth" }).length, 1);
  assert.equal(filterDirectoryCards(cards, { tag: "cozy" }).length, 2);
  assert.equal(filterDirectoryCards(cards, { theme: "space" }).length, 1);
  assert.equal(filterDirectoryCards(cards, { minOpenSeats: 10 }).length, 1);
  assert.equal(filterDirectoryCards(cards, { tag: "cozy", minOpenSeats: 4 }).length, 1);

  // Deterministic radial layout fits inside bounds with hop-0 centered.
  const nodes = layoutConstellationNodes(cards, 640, 360);
  assert.equal(nodes.length, 4);
  const alpha = nodes.find((n) => n.domain === "alpha.example");
  assert.equal(alpha.x, 320);
  assert.equal(alpha.y, 180);
  for (const n of nodes) {
    assert.ok(n.x >= n.radius && n.x <= 640 - n.radius);
    assert.ok(n.y >= n.radius && n.y <= 360 - n.radius);
  }
  assert.deepEqual(layoutConstellationNodes(cards, 640, 360), nodes);

  // Pure 2D canvas rendering reads CSS custom properties from getComputedStyle(canvas).
  const readVars = [];
  const ops = [];
  const fakeCanvas = {
    width: 640,
    height: 360,
    getContext: (kind) =>
      kind === "2d"
        ? {
            clearRect: (...a) => ops.push(["clearRect", ...a]),
            fillRect: (...a) => ops.push(["fillRect", ...a]),
            save() {},
            restore() {},
            beginPath() {},
            arc: (...a) => ops.push(["arc", ...a]),
            moveTo() {},
            lineTo() {},
            stroke: () => ops.push(["stroke"]),
            fill: () => ops.push(["fill"]),
            fillText: (t) => ops.push(["fillText", t]),
            setLineDash() {},
          }
        : null,
  };
  const prevComputed = globalThis.getComputedStyle;
  globalThis.getComputedStyle = () => ({
    getPropertyValue: (name) => {
      readVars.push(name);
      return `var(${name})`;
    },
  });
  try {
    const rendered = renderConstellationCanvas(fakeCanvas, cards, null, "alpha.example");
    assert.equal(rendered.nodes.length, 4);
    assert.equal(rendered.edges.length, 2);
    assert.ok(readVars.includes("--cf-bg-base"));
    assert.ok(readVars.includes("--cf-accent"));
    assert.ok(ops.some((o) => o[0] === "fillText" && o[1] === "Alpha Campfire"));
  } finally {
    globalThis.getComputedStyle = prevComputed;
  }
});

test("api.js getServerCard, getFederationDirectory & fetchNexusDirectory enforce HTTPS and strict token isolation", async () => {
  const calls = [];
  const api = new CampfireApiClient({
    baseUrl: "https://home.example",
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return {
        ok: true,
        status: 200,
        json: async () => ({ cards: [], edges: [], total: 0, generated_at: "2026-12-26T20:00:00Z" }),
      };
    },
  });
  api.setTokens({ accessToken: "SECRET_HOME_BEARER", refreshToken: "SECRET_REFRESH" });

  await api.getServerCard();
  assert.equal(calls[0].url, "https://home.example/api/v1/federation/card");
  assert.equal(calls[0].init.headers.Authorization, undefined);

  await api.getFederationDirectory();
  assert.equal(calls[1].url, "https://home.example/api/v1/federation/directory");
  assert.equal(calls[1].init.headers.Authorization, "Bearer SECRET_HOME_BEARER");

  // External Nexus relay: MUST NOT send home Bearer token or cookies.
  await api.fetchNexusDirectory("https://nexus.campfire.example/", {
    q: "cozy forest",
    tag: "Retro",
    theme: "Forest",
    minOpenSeats: 3,
    limit: 25,
    offset: 10,
  });
  const nexusCall = calls[2];
  assert.equal(
    nexusCall.url,
    "https://nexus.campfire.example/api/v1/nexus/directory?q=cozy+forest&tag=retro&theme=forest&min_open_seats=3&limit=25&offset=10",
  );
  assert.equal(nexusCall.init.headers.Authorization, undefined);
  assert.equal(nexusCall.init.credentials, "omit");

  // Loopback http:// allowed for local relay dev/testing, still token-isolated.
  await api.fetchNexusDirectory("http://127.0.0.1:9000", { q: "test" });
  assert.equal(calls[3].url, "http://127.0.0.1:9000/api/v1/nexus/directory?q=test");
  assert.equal(calls[3].init.headers.Authorization, undefined);
  assert.equal(calls[3].init.credentials, "omit");

  // Non-loopback http:// rejected.
  assert.throws(() => api.fetchNexusDirectory("http://nexus.campfire.example"), /https:\/\//i);
  // Credentials in relay URL rejected (by sanitizeUrl / enforceSecurePeerUrl).
  assert.throws(() => api.fetchNexusDirectory("https://user:pass@nexus.example"), {
    code: "invalid_peer_url",
  });
});

test("CampfireApp Explore Campsite modal toggles Map/List, filters, renders XSS-safely & visits via Portal", async () => {
  const dom = createMinimalDomEnv();
  try {
    const app = new CampfireApp(dom.root);
    const xssPayload = '<script>alert("xss")</script> & "Friends"';
    const alpha = await makeValidEnvelope({
      domain: "alpha.example",
      api_base_url: "https://alpha.example",
      community_name: xssPayload,
      description: 'Desc with <b>tags</b> & "quotes"',
      public_link: "https://alpha.example/welcome",
      linked_portals: ["beta.example"],
      issued_at: new Date(Date.now() - 60_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
      expires_at: new Date(Date.now() + 3600_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    });
    const badCard = await makeValidEnvelope(
      {
        domain: "evil.example",
        api_base_url: "https://evil.example",
        public_link: "javascript:alert(1)",
        issued_at: new Date(Date.now() - 60_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
        expires_at: new Date(Date.now() + 3600_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
      },
      { keySeed: 0x44 },
    );
    const beta = await makeValidEnvelope(
      {
        domain: "beta.example",
        api_base_url: "https://beta.example",
        community_name: "Beta Pines",
        description: "Quiet synth lounge",
        tags: ["music"],
        public_link: "https://beta.example/welcome",
        linked_portals: ["alpha.example"],
        issued_at: new Date(Date.now() - 60_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
        expires_at: new Date(Date.now() + 3600_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
      },
      { keySeed: 0x33 },
    );

    const visited = [];
    app.visitPortal = async (peer) => {
      visited.push(peer);
      return true;
    };
    app.api.getFederationDirectory = async () => ({
      local_card: alpha.envelope,
      cards: [{ hop_distance: 1, ...beta.envelope }, { hop_distance: 2, ...badCard.envelope }],
    });

    app.state.view = "workspace";
    app.state.user = { id: "u1", username: "alice" };
    app.state.channels = [{ id: "ch1", name: "general", kind: "text", epoch: 1 }];
    app.state.activeChannelId = "ch1";
    // Start WITHOUT beta.example in federationPeers to verify no synthetic peering.
    app.state.federationPeers = [];

    await app.openCampsiteModal();
    assert.equal(app.state.modal, "campsite");
    assert.equal(app.state.campsiteCards.length, 2);
    assert.equal(app.state.campsiteEdges.length, 1);

    // Map view renders a 2D <canvas> and strictly safe textContent without double-escaping.
    const canvases = dom.findAll(dom.root, (n) => n.tagName === "CANVAS");
    assert.equal(canvases.length, 1);
    const fullText = dom.collectText(dom.root);
    assert.ok(fullText.includes(xssPayload), "Expected raw textContent without double-escaping");
    assert.equal(fullText.includes("&lt;script&gt;"), false);
    assert.ok(
      fullText.includes("Unverified in browser"),
      "Expected unmistakable unverified badge when signatureVerified is false",
    );
    assert.equal(dom.findAll(dom.root, (n) => n.tagName === "SCRIPT").length, 0);
    // Defense-in-depth: even if state somehow held a javascript: public_link, UI drops it.
    app.state.campsiteCards[0].card.public_link = "javascript:alert(1)";
    app.render();
    assert.equal(
      dom.findAll(dom.root, (n) => n.tagName === "A" && String(n.getAttribute("href")).startsWith("javascript:")).length,
      0,
    );

    // Toggle to Searchable List view and select unpeered Beta Pines.
    const listBtn = dom.findAll(
      dom.root,
      (n) => n.tagName === "BUTTON" && dom.collectText(n) === "Searchable List",
    )[0];
    assert.ok(listBtn);
    await listBtn.click();
    assert.equal(app.state.campsiteView, "list");

    const listUnverifiedBadges = dom.findAll(
      dom.root,
      (n) =>
        n.className === "badge warning" && dom.collectText(n) === "Unverified in browser",
    );
    assert.ok(
      listUnverifiedBadges.length >= 2,
      "Expected warning badge on unverified list items and preview panel",
    );

    const betaBtn = dom.findAll(
      dom.root,
      (n) => n.tagName === "BUTTON" && dom.collectText(n).includes("Beta Pines"),
    )[0];
    assert.ok(betaBtn);
    await betaBtn.click();
    assert.equal(app.state.campsiteSelectedDomain, "beta.example");

    // Unpeered card MUST NOT offer "Visit via Portal" or synthesize status: "peered".
    assert.equal(
      dom.findAll(dom.root, (n) => n.tagName === "BUTTON" && dom.collectText(n) === "Visit via Portal").length,
      0,
    );
    assert.ok(
      dom.findAll(dom.root, (n) => n.className === "badge warning" && dom.collectText(n) === "Not peered").length >= 1,
    );
    const copyUrlBtn = dom.findAll(
      dom.root,
      (n) => n.tagName === "BUTTON" && dom.collectText(n) === "Copy URL",
    )[0];
    assert.ok(copyUrlBtn);
    await copyUrlBtn.click();
    assert.ok(String(app.state.notice?.text || "").includes("https://beta.example/welcome"));

    const betaEntry = app.state.campsiteCards.find((e) => e.domain === "beta.example");
    const blockedVisit = await app.visitCampsiteCard(betaEntry);
    assert.equal(blockedVisit, false);
    assert.equal(visited.length, 0);

    // Also verify a pending (non-peered) entry cannot be spoofed as peered.
    app.state.federationPeers = [
      {
        domain: "beta.example",
        rawDomain: "beta.example",
        base_url: "https://beta.example",
        community_name: "Beta Pines",
        fingerprint_sha384: beta.fp,
        status: "pending",
      },
    ];
    assert.equal(await app.visitCampsiteCard(betaEntry), false);
    assert.equal(visited.length, 0);

    // Once beta.example IS genuinely peered, "Visit via Portal" is shown and passes the real peer.
    app.state.federationPeers = [
      {
        domain: "beta.example",
        rawDomain: "beta.example",
        base_url: "https://beta.example",
        community_name: "Beta Pines",
        fingerprint_sha384: beta.fp,
        status: "peered",
      },
    ];
    app.render();

    const visitBtn = dom.findAll(
      dom.root,
      (n) => n.tagName === "BUTTON" && dom.collectText(n) === "Visit via Portal",
    )[0];
    assert.ok(visitBtn);
    await visitBtn.click();
    assert.equal(visited.length, 1);
    assert.equal(visited[0].domain, "beta.example");
    assert.equal(visited[0].fingerprint_sha384, beta.fp);
    assert.equal(app.state.modal, null);

    // Guest mode blocks Explore Campsite.
    app.state.guestMode = true;
    await app.openCampsiteModal();
    assert.equal(app.state.modal, null);
  } finally {
    dom.restore();
  }
});

test("Zero hardcoded hex colors outside src/themes.js and version is bumped to 0.9.0", async () => {
  const srcDir = path.join(WEB_ROOT, "src");
  const files = await readdir(srcDir);
  const hexColorRe = /#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{5})?\b/g;

  for (const file of files) {
    if (file === "themes.js") continue;
    const raw = await readFile(path.join(srcDir, file), "utf8");
    const matches = raw.match(hexColorRe) ?? [];
    assert.deepEqual(matches, [], `Hardcoded hex color(s) found in src/${file}: ${matches.join(", ")}`);
  }

  const pkg = JSON.parse(await readFile(path.join(WEB_ROOT, "package.json"), "utf8"));
  assert.equal(pkg.version, "0.9.0");
  const sw = await readFile(path.join(srcDir, "sw.js"), "utf8");
  assert.ok(sw.includes('const CACHE_NAME = "campfire-shell-v0.15.0";'));
  assert.ok(sw.includes('"/src/campsite.js"'));
  const appJs = await readFile(path.join(srcDir, "app.js"), "utf8");
  assert.equal(appJs.includes("innerHTML"), false);
  assert.equal(appJs.includes("outerHTML"), false);
  assert.equal(appJs.includes("insertAdjacentHTML"), false);
  assert.equal(appJs.includes("document.write"), false);
});
