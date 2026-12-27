import test from "node:test";
import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { ApiError, CampfireApiClient, constantTimeEqual, enforceSecurePeerUrl } from "../src/api.js";
import {
  CampfireApp,
  FEDERATION_ERROR_MESSAGES,
  formatCanonicalHandle,
  formatFederationError,
  formatVisitorBadge,
  isRemoteHandle,
  normalizeFederationPeer,
  sanitizePeerDomain,
  sanitizeRemoteDisplay,
} from "../src/app.js";
import {
  buildPeerWsUrl,
  CampfireWsClient,
  KNOWN_WS_EVENTS,
  PHASE8_WS_EVENTS,
} from "../src/ws.js";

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
      this.value = "";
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

class MockWebSocket {
  static instances = [];
  constructor(url) {
    this.url = url;
    this.readyState = 1;
    this.sent = [];
    this.listeners = new Map();
    this.closed = false;
    this.closeCode = null;
    this.closeReason = null;
    MockWebSocket.instances.push(this);
  }
  addEventListener(type, fn) {
    const list = this.listeners.get(type) ?? [];
    list.push(fn);
    this.listeners.set(type, list);
  }
  send(data) {
    this.sent.push(JSON.parse(data));
  }
  emit(type, event = {}) {
    for (const fn of this.listeners.get(type) ?? []) {
      fn(event);
    }
  }
  close(code = 1000, reason = "") {
    this.closed = true;
    this.closeCode = code;
    this.closeReason = reason;
    this.readyState = 3;
  }
}

test("API federation methods enforce strict cross-origin token isolation and exact v0.10 paths", async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith("/.well-known/campfire-server")) {
      return new Response(
        JSON.stringify({
          domain: "beta.example",
          api_base_url: "https://beta.example",
          api_version: "v1",
          pqc_suite_version: "mlkem768-mldsa65-aes256gcm-v1",
          server_sig_fingerprint_sha384: "b".repeat(96),
          federation_enabled: true,
        }),
        { status: 200 },
      );
    }
    if (url.endsWith("/api/v1/federation/peers")) {
      return new Response(JSON.stringify([{ domain: "beta.example", status: "peered" }]), { status: 200 });
    }
    if (url.endsWith("/api/v1/federation/passports")) {
      return new Response(
        JSON.stringify({
          passport: "cfp1.hdr.pay.sig",
          target_domain: "beta.example",
          expires_in_seconds: 300,
          exp: 1999999999,
          jti: "jti-1",
        }),
        { status: 200 },
      );
    }
    if (url.endsWith("/api/v1/federation/guest/exchange")) {
      return new Response(
        JSON.stringify({
          access_token: "peer-guest-jwt",
          expires_in_seconds: 3600,
          user: { id: "u-1", username: "alice", home_domain: "alpha.example", is_remote: true, role: "guest" },
          device_id: "d-1",
          peer_domain: "alpha.example",
          accessible_channels: [],
        }),
        { status: 200 },
      );
    }
    if (url.endsWith("/guest/enter")) {
      return new Response(
        JSON.stringify({
          channel_id: "ch-1",
          min_epoch: 2,
          current_key_epoch: 1,
          cek_rotation_required: true,
          expires_at: "2026-12-26T21:00:00Z",
        }),
        { status: 200 },
      );
    }
    if (url.endsWith("/guest/leave")) {
      return new Response(
        JSON.stringify({ channel_id: "ch-1", left: true, cek_rotation_required: true }),
        { status: 200 },
      );
    }
    return new Response(JSON.stringify({ detail: "friend_acceptance_required" }), { status: 403 });
  };

  const homeApi = new CampfireApiClient({ baseUrl: "https://alpha.example", fetchImpl });
  homeApi.setTokens({ accessToken: "SECRET-HOME-BEARER", refreshToken: "SECRET-HOME-REFRESH" });

  // 1. Discovery against peer never leaks home Bearer token or cookies.
  await homeApi.discoverWellKnown("https://beta.example/");
  assert.equal(calls[0].url, "https://beta.example/.well-known/campfire-server");
  assert.equal(calls[0].init.headers.Authorization, undefined);
  assert.equal(calls[0].init.credentials, "omit");

  // 2. Listing peers goes to home server with home Bearer token.
  await homeApi.listFederationPeers();
  assert.equal(calls[1].url, "https://alpha.example/api/v1/federation/peers");
  assert.equal(calls[1].init.headers.Authorization, "Bearer SECRET-HOME-BEARER");

  // 3. Minting passport clamps ttl_seconds to <= 300.
  await homeApi.mintGuestPassport({ targetDomain: "BETA.EXAMPLE", channelId: "ch-9", ttlSeconds: 9999 });
  assert.equal(calls[2].url, "https://alpha.example/api/v1/federation/passports");
  assert.equal(calls[2].init.headers.Authorization, "Bearer SECRET-HOME-BEARER");
  assert.deepEqual(JSON.parse(calls[2].init.body), {
    target_domain: "beta.example",
    ttl_seconds: 300,
    channel_id: "ch-9",
  });

  // 4. Exchanging passport against peer NEVER leaks home Bearer token or cookies.
  await homeApi.exchangeGuestPassport("cfp1.hdr.pay.sig", "https://beta.example");
  assert.equal(calls[3].url, "https://beta.example/api/v1/federation/guest/exchange");
  assert.equal(calls[3].init.headers.Authorization, undefined);
  assert.equal(calls[3].init.credentials, "omit");

  // 5. Accidental auth:true request against a different baseUrl is blocked outright.
  await assert.rejects(
    () => homeApi.request("/api/v1/channels", { baseUrl: "https://beta.example", auth: true }),
    (err) => err instanceof ApiError && err.code === "cross_origin_token_blocked",
  );

  // 6. Isolated peer client starts with empty tokens and credentials: "omit".
  const peerApi = homeApi.createPeerClient("https://beta.example");
  assert.equal(peerApi.getAccessToken(), null);
  assert.equal(peerApi.getRefreshToken(), null);
  peerApi.setTokens({ accessToken: "PEER-GUEST-JWT", refreshToken: null });

  await peerApi.guestEnterChannel("ch-1");
  assert.equal(calls[4].url, "https://beta.example/api/v1/channels/ch-1/guest/enter");
  assert.equal(calls[4].init.headers.Authorization, "Bearer PEER-GUEST-JWT");
  assert.equal(calls[4].init.credentials, "omit");

  await peerApi.guestLeaveChannel("ch-1");
  assert.equal(calls[5].url, "https://beta.example/api/v1/channels/ch-1/guest/leave");
  assert.equal(calls[5].init.headers.Authorization, "Bearer PEER-GUEST-JWT");

  // 7. Slug error codes are preserved on ApiError.
  await assert.rejects(
    () => homeApi.createDm({ peerHandle: "bob@beta.example" }),
    (err) => err instanceof ApiError && err.status === 403 && err.code === "friend_acceptance_required",
  );
});

test("WS client exposes Phase 8 events, builds peer WSS URL without queries, and stops on close 4403", () => {
  assert.deepEqual(PHASE8_WS_EVENTS, ["guest_entered", "guest_left", "peer_suspended"]);
  for (const ev of PHASE8_WS_EVENTS) {
    assert.equal(KNOWN_WS_EVENTS.has(ev), true, `Missing ${ev} in KNOWN_WS_EVENTS`);
  }

  assert.equal(
    buildPeerWsUrl("https://beta.example/ignored?token=leak"),
    "wss://beta.example/api/v1/ws",
  );
  assert.equal(
    buildPeerWsUrl("http://localhost:8080/api?x=1"),
    "ws://localhost:8080/api/v1/ws",
  );
  assert.throws(() => buildPeerWsUrl("http://peer.local:8080/api?x=1"));

  MockWebSocket.instances = [];
  const statuses = [];
  const events = [];
  const closes = [];
  const ws = new CampfireWsClient({
    url: "wss://beta.example/api/v1/ws",
    getToken: () => "guest-jwt",
    onEvent: (f) => events.push(f),
    onStatus: (s) => statuses.push(s),
    onClose: (e) => closes.push(e),
    WebSocketImpl: MockWebSocket,
  });

  ws.connect();
  const sock = MockWebSocket.instances[0];
  sock.emit("open");
  assert.deepEqual(sock.sent[0], { type: "auth", token: "guest-jwt" });

  sock.emit("message", { data: JSON.stringify({ type: "guest_entered", payload: { channel_id: "ch-1" } }) });
  sock.emit("message", { data: JSON.stringify({ type: "guest_left", payload: { channel_id: "ch-1" } }) });
  sock.emit("message", { data: JSON.stringify({ type: "peer_suspended", payload: { peer_domain: "alpha.example" } }) });
  assert.deepEqual(events.map((e) => e.type), ["guest_entered", "guest_left", "peer_suspended"]);

  sock.emit("close", { code: 4403, reason: "peer_suspended" });
  assert.equal(statuses.at(-1), "forbidden");
  assert.equal(closes.length, 1);
  assert.equal(closes[0].code, 4403);
  assert.equal(ws._reconnectTimer, null, "4403 must not schedule reconnect");
  ws.disconnect();
});

test("CampfireApp portal guest flow enters channel before fetching messages, hides local controls, and restores home state", async () => {
  const { root, findText, findAll, restore } = createMinimalDomEnv();
  const prevWs = globalThis.WebSocket;
  globalThis.WebSocket = MockWebSocket;
  MockWebSocket.instances = [];

  try {
    const app = new CampfireApp(root);
    const callOrder = [];
    const peerAuthHeaders = [];
    const homeToken = "HOME-SUPER-SECRET-TOKEN";
    const peerGuestToken = "PEER-GUEST-TOKEN";
    const peerFp = "a".repeat(96);

    class OrderTrackingWs extends MockWebSocket {
      constructor(url) {
        callOrder.push(`ws:${url}`);
        super(url);
      }
    }
    globalThis.WebSocket = OrderTrackingWs;

    const fakeFetch = async (url, init = {}) => {
      callOrder.push(url);
      if (url.startsWith("https://beta.example")) {
        peerAuthHeaders.push(init.headers?.Authorization ?? null);
      }
      if (url === "https://beta.example/.well-known/campfire-server") {
        return new Response(
          JSON.stringify({
            domain: "beta.example",
            api_base_url: "https://beta.example",
            api_version: "v1",
            pqc_suite_version: "mlkem768-mldsa65-aes256gcm-v1",
            server_sig_fingerprint_sha384: peerFp,
            federation_enabled: true,
          }),
          { status: 200 },
        );
      }
      if (url === "https://beta.example/api/v1/info") {
        return new Response(
          JSON.stringify({
            home_domain: "beta.example",
            pqc_suite_version: "mlkem768-mldsa65-aes256gcm-v1",
            server_sig_fingerprint_sha384: peerFp,
          }),
          { status: 200 },
        );
      }
      if (url === "https://alpha.example/api/v1/federation/passports") {
        return new Response(
          JSON.stringify({
            passport: "cfp1.hdr.pay.sig",
            target_domain: "beta.example",
            expires_in_seconds: 300,
            exp: 1999999999,
            jti: "jti-visit",
          }),
          { status: 200 },
        );
      }
      if (url === "https://beta.example/api/v1/federation/guest/exchange") {
        return new Response(
          JSON.stringify({
            access_token: peerGuestToken,
            expires_in_seconds: 3600,
            allow_stream_broadcast: false,
            user: {
              id: "u-alice",
              username: "alice",
              display_name: "Alice",
              home_domain: "alpha.example",
              handle: "alice@alpha.example",
              role: "guest",
              is_remote: true,
            },
            device_id: "d-alice",
            peer_domain: "alpha.example",
            accessible_channels: [
              {
                id: "beta-ch-1",
                name: "commons",
                type: "text",
                federation_access: "federated_all",
                current_key_epoch: 3,
                max_occupants: 16,
              },
              {
                id: "beta-ch-2",
                name: "lounge",
                type: "text",
                federation_access: "federated_all",
                current_key_epoch: 1,
                max_occupants: 16,
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url === "https://beta.example/api/v1/channels/beta-ch-1/guest/enter") {
        return new Response(
          JSON.stringify({
            channel_id: "beta-ch-1",
            min_epoch: 4,
            current_key_epoch: 3,
            cek_rotation_required: true,
            expires_at: "2026-12-26T21:00:00Z",
          }),
          { status: 200 },
        );
      }
      if (url === "https://beta.example/api/v1/channels/beta-ch-2/guest/enter") {
        return new Response(
          JSON.stringify({
            channel_id: "beta-ch-2",
            min_epoch: 2,
            current_key_epoch: 1,
            cek_rotation_required: false,
            expires_at: "2026-12-26T21:00:00Z",
          }),
          { status: 200 },
        );
      }
      if (url === "https://beta.example/api/v1/channels/beta-ch-1/envelopes/me") {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      if (url === "https://beta.example/api/v1/channels/beta-ch-2/envelopes/me") {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      if (url.startsWith("https://beta.example/api/v1/channels/beta-ch-1/messages")) {
        return new Response(
          JSON.stringify([
            {
              id: "m-beta-1",
              author_username: "bob",
              home_domain: "beta.example",
              is_remote: false,
              text: "Welcome traveler!",
              created_at: "2026-12-26T20:20:00Z",
            },
            {
              id: "m-beta-2",
              author_username: "carol",
              home_domain: "gamma.example",
              is_remote: true,
              is_guest: true,
              text: "Hi from gamma!",
              created_at: "2026-12-26T20:21:00Z",
            },
          ]),
          { status: 200 },
        );
      }
      if (url.startsWith("https://beta.example/api/v1/channels/beta-ch-2/messages")) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      if (url === "https://beta.example/api/v1/channels/beta-ch-1/guest/leave") {
        return new Response(
          JSON.stringify({ channel_id: "beta-ch-1", left: true, cek_rotation_required: true }),
          { status: 200 },
        );
      }
      if (url === "https://beta.example/api/v1/channels/beta-ch-2/guest/leave") {
        return new Response(
          JSON.stringify({ channel_id: "beta-ch-2", left: true, cek_rotation_required: true }),
          { status: 200 },
        );
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    app.api = new CampfireApiClient({ baseUrl: "https://alpha.example", fetchImpl: fakeFetch });
    app.api.setTokens({ accessToken: homeToken, refreshToken: "HOME-REFRESH" });
    app.state.view = "workspace";
    app.state.user = { id: "u-alice", username: "alice", home_domain: "alpha.example", handle: "alice@alpha.example" };
    app.state.homeDomain = "alpha.example";
    app.state.federationEnabled = true;
    app.state.channels = [{ id: "alpha-ch-1", name: "home-hearth", kind: "text", hasBots: true, aiAgents: [{ bot_user_id: "b1", username: "scribe", display_name: "Scribe", provider_type: "local", provider_label: "Ollama" }], unread: 0, epoch: 2 }];
    app.state.activeChannelId = "alpha-ch-1";
    app.state.friends = [{ id: "u-maya", username: "maya", handle: "maya@alpha.example", status: "accepted", presence: "online", isBot: false }];
    app.state.dms = [{ id: "dm-1", channelId: "dm-1", is_group: false, peer: "maya", handle: "maya@alpha.example", participants: [], presence: "online", unread: 0 }];
    app.state.federationPeers = [{ domain: "beta.example", community_name: "Beta Hearth", fingerprint_sha384: peerFp, status: "peered", allow_stream_broadcast: true }];
    app.render();

    // Portals section visible on home server.
    assert.ok(findText(root).includes("Portals"));
    assert.ok(findText(root).includes("Beta Hearth"));
    assert.ok(findText(root).includes("Direct Messages"));

    // Rejects mismatched fingerprint fail-closed.
    const badResult = await app.visitPortal({
      domain: "beta.example",
      community_name: "Beta Hearth",
      fingerprint_sha384: "f".repeat(96),
      status: "peered",
    });
    assert.equal(badResult, false);
    assert.equal(app.state.guestMode, false);

    // Valid portal visit succeeds.
    callOrder.length = 0;
    peerAuthHeaders.length = 0;
    const ok = await app.visitPortal(app.state.federationPeers[0]);
    assert.equal(ok, true);
    assert.equal(app.state.guestMode, true);
    assert.equal(app.api.getAccessToken(), peerGuestToken);
    // allow_stream_broadcast MUST come from exchangeGuestPassport response (false), not home peer (true).
    assert.equal(app.state.guestPeer.allow_stream_broadcast, false);

    // Verify home Bearer token was NEVER sent to beta.example.
    assert.equal(peerAuthHeaders.some((h) => h && h.includes(homeToken)), false);
    assert.equal(peerAuthHeaders[0], null, "well-known must send no auth header");
    assert.equal(peerAuthHeaders[1], null, "api/v1/info must send no auth header");
    assert.equal(peerAuthHeaders[2], null, "guest/exchange must send no auth header");

    // Verify guest WS connects strictly BEFORE guest/enter, and guest/enter runs BEFORE envelopes/me and messages.
    const wsIdx = callOrder.indexOf("ws:wss://beta.example/api/v1/ws");
    const enterIdx = callOrder.indexOf("https://beta.example/api/v1/channels/beta-ch-1/guest/enter");
    const envIdx = callOrder.indexOf("https://beta.example/api/v1/channels/beta-ch-1/envelopes/me");
    const msgIdx = callOrder.findIndex((u) => u.startsWith("https://beta.example/api/v1/channels/beta-ch-1/messages"));
    assert.ok(wsIdx >= 0 && enterIdx > wsIdx, "guest WS must connect before guest/enter");
    assert.ok(envIdx > enterIdx && msgIdx > enterIdx, "envelopes/me and messages must run after guest/enter");

    // Guest UI banner + Return Home visible; visitor badge rendered for Carol; local controls hidden.
    const guestText = findText(root);
    assert.ok(guestText.includes("[Visitor · alpha.example]"));
    assert.ok(guestText.includes("Return Home"));
    assert.ok(guestText.includes("[Visitor · gamma.example]"));
    assert.equal(guestText.includes("Direct Messages"), false);
    assert.equal(guestText.includes("New Group"), false);
    assert.equal(guestText.includes("Portals"), false);
    assert.equal(guestText.includes("Profile & Avatar"), false);
    assert.equal(guestText.includes("[AI Agent"), false);

    // /poll refused in guest mode.
    app.state.composerText = "/poll Q | A | B";
    await app.submitComposer();
    assert.match(app.state.notice.text, /poll creation is disabled/i);

    // Switching guest channel leaves the previous guest channel before entering the new one.
    callOrder.length = 0;
    await app.selectChannel("beta-ch-2");
    const leavePrevIdx = callOrder.indexOf("https://beta.example/api/v1/channels/beta-ch-1/guest/leave");
    const enterNextIdx = callOrder.indexOf("https://beta.example/api/v1/channels/beta-ch-2/guest/enter");
    assert.ok(leavePrevIdx >= 0 && enterNextIdx > leavePrevIdx, "selectChannel must call guestLeaveChannel(prev) before entering next");
    assert.deepEqual(app.state.guestEnteredChannelIds, ["beta-ch-2"]);

    // Clicking Return Home leaves guest channel, clears guest token, restores home session.
    const returnBtn = findAll(root, (n) => n.tagName === "BUTTON" && findText(n) === "Return Home")[0];
    assert.ok(returnBtn);
    await app.returnHome();

    assert.equal(callOrder.includes("https://beta.example/api/v1/channels/beta-ch-2/guest/leave"), true);
    assert.equal(app.state.guestMode, false);
    assert.equal(app.api.getAccessToken(), homeToken);
    assert.equal(app.state.activeChannelId, "alpha-ch-1");
    assert.equal(app.state.homeDomain, "alpha.example");
    assert.equal(app.state.friends.length, 1);
    assert.equal(app.state.dms.length, 1);
    assert.equal(app.state.federationPeers.length, 1);
    assert.ok(findText(root).includes("Direct Messages"));
    assert.ok(findText(root).includes("Portals"));
    app.ws.disconnect();
  } finally {
    globalThis.WebSocket = prevWs;
    restore();
  }
});

test("WS peer_suspended and close 4403 auto-return home from guest mode; error messages and XSS sanitization work", async () => {
  const { root, findText, findAll, restore } = createMinimalDomEnv();
  const prevWs = globalThis.WebSocket;
  globalThis.WebSocket = MockWebSocket;
  MockWebSocket.instances = [];

  try {
    // Error code mapping
    assert.equal(formatFederationError({ code: "friend_acceptance_required" }), FEDERATION_ERROR_MESSAGES.friend_acceptance_required);
    assert.equal(formatFederationError({ code: "peer_not_trusted" }), FEDERATION_ERROR_MESSAGES.peer_not_trusted);
    assert.equal(formatFederationError({ code: "federated_group_dms_not_supported" }), FEDERATION_ERROR_MESSAGES.federated_group_dms_not_supported);
    assert.equal(formatFederationError({ code: "guest_stream_broadcast_forbidden" }), FEDERATION_ERROR_MESSAGES.guest_stream_broadcast_forbidden);

    // Handle helpers
    assert.equal(formatCanonicalHandle("Alice", "Alpha.Example"), "alice@alpha.example");
    assert.equal(isRemoteHandle("bob@beta.example", "alpha.example"), true);
    assert.equal(isRemoteHandle("alice@alpha.example", "alpha.example"), false);

    // Control-char stripping WITHOUT double-escaping (createTextNode prevents XSS).
    const evilDomain = "<img src=x onerror=alert(1)>.evil";
    const evilName = "<script>alert('xss')</script>";
    const ampName = "O'Brien & Co.\u0000\n";
    assert.equal(sanitizePeerDomain("Alpha.Example.\u0000\r\n"), "alpha.example");
    assert.equal(sanitizeRemoteDisplay(ampName), "O'Brien & Co.");
    assert.equal(sanitizeRemoteDisplay(ampName).includes("&amp;"), false);
    assert.equal(sanitizeRemoteDisplay(ampName).includes("&#39;"), false);
    assert.equal(formatCanonicalHandle("O'Brien", "Alpha.Example"), "o'brien@alpha.example");
    assert.equal(formatVisitorBadge("Beta.Example\u0007"), "[Visitor · beta.example]");
    const evilPeer = normalizeFederationPeer({
      domain: evilDomain,
      base_url: "javascript:alert(1)",
      community_name: evilName,
      status: "peered",
    });
    assert.equal(evilPeer.base_url, null);
    assert.equal(evilPeer.community_name.includes("&lt;"), false);

    const app = new CampfireApp(root);
    app.state.view = "workspace";
    app.state.demoMode = true;
    app.state.homeDomain = "alpha.example";
    app.state.federationPeers = [evilPeer];
    app.state.messagesByChannel[app.state.activeChannelId] = [
      {
        id: "m-xss",
        author: evilName,
        home_domain: evilDomain,
        is_guest: true,
        time: "12:00",
        text: "hello",
        reactions: [],
      },
      {
        id: "m-amp",
        author: ampName,
        home_domain: "beta.example",
        is_guest: true,
        time: "12:01",
        text: "plain text",
        reactions: [],
      },
    ];
    app.render();

    // No <script> or <img> injection elements exist anywhere in the DOM tree,
    // and textContent is NOT double-escaped into HTML entities.
    assert.equal(findAll(root, (n) => n.tagName === "SCRIPT").length, 0);
    assert.equal(findAll(root, (n) => n.tagName === "IMG").length, 0);
    const renderedText = findText(root);
    assert.ok(renderedText.includes("O'Brien & Co."));
    assert.equal(renderedText.includes("&amp;"), false);
    assert.equal(renderedText.includes("&#39;"), false);
    assert.equal(renderedText.includes("&lt;script&gt;"), false);

    // guest_entered & guest_left update channel visitors list and emit notices.
    const chId = app.state.activeChannelId;
    app.handleWsEvent({
      type: "guest_entered",
      payload: {
        channel_id: chId,
        user_id: "g-1",
        handle: "visitor@beta.example",
        home_domain: "beta.example",
        display_name: "Visitor",
        min_epoch: 5,
      },
    });
    assert.equal(app.state.channelMembersByChannel[chId].length, 1);
    assert.ok(findText(root).includes("[Visitor · beta.example]"));

    app.handleWsEvent({
      type: "guest_left",
      payload: {
        channel_id: chId,
        user_id: "g-1",
        handle: "visitor@beta.example",
        home_domain: "beta.example",
      },
    });
    assert.equal(app.state.channelMembersByChannel[chId].length, 0);

    // cek_rotation_required surfaces guest reason.
    app.handleWsEvent({
      type: "cek_rotation_required",
      payload: { channel_id: chId, reason: "guest_kicked" },
    });
    assert.match(app.state.notice.text, /guest kicked/i);

    // Simulate guest mode evicted by peer_suspended.
    const homeApi = new CampfireApiClient({ baseUrl: "https://alpha.example" });
    homeApi.setTokens({ accessToken: "HOME-TOK" });
    const peerApi = new CampfireApiClient({
      baseUrl: "https://beta.example",
      fetchImpl: async () => new Response(JSON.stringify({ left: true }), { status: 200 }),
    });
    peerApi.setTokens({ accessToken: "GUEST-TOK" });
    app._homeSession = {
      api: homeApi,
      ws: app.ws,
      user: { id: "u-1", username: "alice", home_domain: "alpha.example" },
      homeDomain: "alpha.example",
      channels: app.state.channels,
      activeChannelId: chId,
      friends: app.state.friends,
      dms: app.state.dms,
      federationPeers: app.state.federationPeers,
      messagesByChannel: app.state.messagesByChannel,
      toysByChannel: {},
      channelMembersByChannel: {},
      aiAgentsEnabled: false,
      federationEnabled: true,
      dmFederationPolicy: "peered_only",
      avatarDataUrl: null,
      demoMode: true,
    };
    app.api = peerApi;
    app.state.guestMode = true;
    app.state.guestPeer = { domain: "beta.example", communityName: "Beta", homeDomain: "alpha.example", baseUrl: "https://beta.example" };
    app.state.guestEnteredChannelIds = ["beta-ch-1"];

    app.handleWsEvent({ type: "peer_suspended", payload: { peer_domain: "alpha.example" } });
    // Allow async returnHome microtasks to settle.
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(app.state.guestMode, false);
    assert.equal(app.api.getAccessToken(), "HOME-TOK");
    assert.match(app.state.notice.text, /suspended/i);

    // Federated Group DM rejected cleanly.
    app.state.friends = [
      { id: "f-local", username: "maya", handle: "maya@alpha.example", status: "accepted", presence: "online", isBot: false },
      { id: "f-remote", username: "bob", handle: "bob@beta.example", status: "accepted", presence: "online", isBot: false, isRemote: true },
    ];
    app.state.groupDraftMemberIds = ["f-local", "f-remote"];
    await app.createGroupDmFromDraft();
    assert.equal(app.state.notice.text, FEDERATION_ERROR_MESSAGES.federated_group_dms_not_supported);
  } finally {
    globalThis.WebSocket = prevWs;
    restore();
  }
});

test("Portal discovery enforces https/loopback, origin pinning, fail-closed PQ fingerprints, /api/v1/info verification, and federation_enabled", async () => {
  const { root, restore } = createMinimalDomEnv();
  const prevWs = globalThis.WebSocket;
  globalThis.WebSocket = MockWebSocket;
  MockWebSocket.instances = [];

  try {
    // Helper checks
    assert.equal(constantTimeEqual("abc", "abc"), true);
    assert.equal(constantTimeEqual("abc", "abd"), false);
    assert.equal(constantTimeEqual("abc", "abcd"), false);

    assert.equal(enforceSecurePeerUrl("https://beta.example"), "https://beta.example");
    assert.equal(enforceSecurePeerUrl("http://localhost:8080"), "http://localhost:8080");
    assert.equal(enforceSecurePeerUrl("http://127.0.0.1:8080"), "http://127.0.0.1:8080");
    assert.equal(enforceSecurePeerUrl("http://[::1]:8080"), "http://[::1]:8080");
    assert.throws(
      () => enforceSecurePeerUrl("http://beta.example"),
      (err) => err instanceof ApiError && err.code === "insecure_peer_url",
    );

    const peerFp = "c".repeat(96);
    const makeApp = (handlers) => {
      const app = new CampfireApp(root);
      app.api = new CampfireApiClient({
        baseUrl: "https://alpha.example",
        fetchImpl: async (url) => {
          if (handlers[url]) return handlers[url]();
          throw new Error(`Unexpected URL: ${url}`);
        },
      });
      app.api.setTokens({ accessToken: "HOME-TOK" });
      app.state.homeDomain = "alpha.example";
      app.state.user = { id: "u-1", username: "alice", home_domain: "alpha.example" };
      return app;
    };

    const basePeer = {
      domain: "beta.example",
      community_name: "Beta",
      fingerprint_sha384: peerFp,
      status: "peered",
    };

    // 1. Missing wellKnown.server_sig_fingerprint_sha384 fails closed.
    {
      const app = makeApp({
        "https://beta.example/.well-known/campfire-server": () =>
          new Response(
            JSON.stringify({
              domain: "beta.example",
              api_base_url: "https://beta.example",
              federation_enabled: true,
            }),
            { status: 200 },
          ),
      });
      assert.equal(await app.visitPortal(basePeer), false);
      assert.equal(app.state.guestMode, false);
      assert.match(app.state.notice.text, /fingerprint missing/i);
    }

    // 2. Missing peer.fingerprint_sha384 fails closed.
    {
      const app = makeApp({
        "https://beta.example/.well-known/campfire-server": () =>
          new Response(
            JSON.stringify({
              domain: "beta.example",
              api_base_url: "https://beta.example",
              federation_enabled: true,
              server_sig_fingerprint_sha384: peerFp,
            }),
            { status: 200 },
          ),
      });
      assert.equal(await app.visitPortal({ ...basePeer, fingerprint_sha384: "" }), false);
      assert.equal(app.state.guestMode, false);
      assert.match(app.state.notice.text, /fingerprint missing/i);
    }

    // 3. wellKnown.federation_enabled === false rejected.
    {
      const app = makeApp({
        "https://beta.example/.well-known/campfire-server": () =>
          new Response(
            JSON.stringify({
              domain: "beta.example",
              api_base_url: "https://beta.example",
              federation_enabled: false,
              server_sig_fingerprint_sha384: peerFp,
            }),
            { status: 200 },
          ),
      });
      assert.equal(await app.visitPortal(basePeer), false);
      assert.equal(app.state.guestMode, false);
      assert.equal(app.state.notice.text, FEDERATION_ERROR_MESSAGES.federation_disabled);
    }

    // 4. Non-loopback http:// api_base_url rejected.
    {
      const app = makeApp({
        "https://beta.example/.well-known/campfire-server": () =>
          new Response(
            JSON.stringify({
              domain: "beta.example",
              api_base_url: "http://beta.example",
              federation_enabled: true,
              server_sig_fingerprint_sha384: peerFp,
            }),
            { status: 200 },
          ),
      });
      assert.equal(await app.visitPortal(basePeer), false);
      assert.equal(app.state.guestMode, false);
      assert.match(app.state.notice.text, /must use https:\/\//i);
    }

    // 5. Cross-origin api_base_url hostname rejected.
    {
      const app = makeApp({
        "https://beta.example/.well-known/campfire-server": () =>
          new Response(
            JSON.stringify({
              domain: "beta.example",
              api_base_url: "https://evil.example",
              federation_enabled: true,
              server_sig_fingerprint_sha384: peerFp,
            }),
            { status: 200 },
          ),
      });
      assert.equal(await app.visitPortal(basePeer), false);
      assert.equal(app.state.guestMode, false);
      assert.match(app.state.notice.text, /hostname does not match/i);
    }

    // 6. /api/v1/info home_domain mismatch rejected.
    {
      const app = makeApp({
        "https://beta.example/.well-known/campfire-server": () =>
          new Response(
            JSON.stringify({
              domain: "beta.example",
              api_base_url: "https://beta.example",
              federation_enabled: true,
              server_sig_fingerprint_sha384: peerFp,
            }),
            { status: 200 },
          ),
        "https://beta.example/api/v1/info": () =>
          new Response(
            JSON.stringify({
              home_domain: "impostor.example",
              server_sig_fingerprint_sha384: peerFp,
            }),
            { status: 200 },
          ),
      });
      assert.equal(await app.visitPortal(basePeer), false);
      assert.equal(app.state.guestMode, false);
      assert.match(app.state.notice.text, /home_domain mismatch/i);
    }

    // 7. /api/v1/info server_sig_fingerprint_sha384 mismatch rejected.
    {
      const app = makeApp({
        "https://beta.example/.well-known/campfire-server": () =>
          new Response(
            JSON.stringify({
              domain: "beta.example",
              api_base_url: "https://beta.example",
              federation_enabled: true,
              server_sig_fingerprint_sha384: peerFp,
            }),
            { status: 200 },
          ),
        "https://beta.example/api/v1/info": () =>
          new Response(
            JSON.stringify({
              home_domain: "beta.example",
              server_sig_fingerprint_sha384: "d".repeat(96),
            }),
            { status: 200 },
          ),
      });
      assert.equal(await app.visitPortal(basePeer), false);
      assert.equal(app.state.guestMode, false);
      assert.match(app.state.notice.text, /fingerprint mismatch/i);
    }

    // 8. Non-loopback http:// discovery URL rejected before fetch.
    {
      const app = makeApp({});
      assert.equal(await app.visitPortal({ ...basePeer, base_url: "http://beta.example" }), false);
      assert.equal(app.state.guestMode, false);
      assert.match(app.state.notice.text, /must use https:\/\//i);
    }
  } finally {
    globalThis.WebSocket = prevWs;
    restore();
  }
});

test("cek_envelope_available is known WS event and refreshes envelopes & reloads messages", async () => {
  assert.equal(KNOWN_WS_EVENTS.has("cek_envelope_available"), true);

  const { root, restore } = createMinimalDomEnv();
  try {
    const app = new CampfireApp(root);
    const calls = [];
    app.api = new CampfireApiClient({
      baseUrl: "https://beta.example",
      fetchImpl: async (url) => {
        calls.push(url);
        if (url.endsWith("/envelopes/me")) {
          return new Response(JSON.stringify([{ epoch: 5 }]), { status: 200 });
        }
        if (url.includes("/messages")) {
          return new Response(
            JSON.stringify([
              {
                id: "m-rotated-1",
                author_username: "bob",
                home_domain: "beta.example",
                text: "Decrypted after rotation!",
                created_at: "2026-12-26T20:30:00Z",
              },
            ]),
            { status: 200 },
          );
        }
        throw new Error(`Unexpected URL: ${url}`);
      },
    });
    app.api.setTokens({ accessToken: "GUEST-TOK" });
    app.state.channels = [{ id: "beta-ch-1", name: "commons", kind: "text", epoch: 3, unread: 0 }];
    app.state.activeChannelId = "beta-ch-1";
    app.state.guestEnteredChannelIds = ["beta-ch-1"];

    app.handleWsEvent({
      type: "cek_envelope_available",
      payload: { channel_id: "beta-ch-1", epoch: 5 },
    });

    await new Promise((r) => setTimeout(r, 20));
    assert.equal(app.state.channels[0].epoch, 5);
    assert.equal(calls.length, 2);
    assert.equal(calls[0], "https://beta.example/api/v1/channels/beta-ch-1/envelopes/me");
    assert.ok(calls[1].startsWith("https://beta.example/api/v1/channels/beta-ch-1/messages"));
    assert.equal(
      app.state.messagesByChannel["beta-ch-1"][0].text,
      "[Encrypted message — PQ key envelope pending]",
    );
  } finally {
    restore();
  }
});

test("zero hardcoded #RRGGBB hex colors exist outside src/themes.js", async () => {
  const srcDir = path.join(WEB_ROOT, "src");
  const entries = await readdir(srcDir);
  const hexRe = /#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3}\b/g;
  for (const file of entries) {
    if (file === "themes.js") continue;
    if (!/\.(js|css|mjs)$/.test(file)) continue;
    const content = await readFile(path.join(srcDir, file), "utf8");
    const matches = content.match(hexRe) ?? [];
    assert.deepEqual(matches, [], `Unexpected hardcoded hex color(s) in src/${file}: ${matches.join(", ")}`);
  }
});
