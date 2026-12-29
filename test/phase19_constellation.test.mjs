import assert from "node:assert/strict";
import test from "node:test";

import {
  WebRtcP2pSession,
  isNonPeeredFederatedDm,
  selectSafeIceConfig,
} from "../src/p2p_file_transfer.js";
import { VALID_REACHABILITY_MODES, normalizeDmThread } from "../src/app_domain_models.js";
import { CampfireApp } from "../src/app.js";

test("Web Phase 19 reachability modes include constellation_servers", () => {
  assert.ok(VALID_REACHABILITY_MODES.includes("constellation_servers"));
});

test("Web Phase 19 selectSafeIceConfig enforces TURN relay or blocks without TURN", () => {
  const mixed = [
    { urls: "stun:stun.example.org:3478" },
    { urls: ["stun:s2.example.org:3478", "turns:turn.example.org:5349"], username: "u", credential: "p" },
  ];
  assert.equal(isNonPeeredFederatedDm({ peer_trust_tier: "local", is_peered_domain: true }), false);
  assert.equal(isNonPeeredFederatedDm({ peer_trust_tier: "peered", is_peered_domain: true }), false);
  assert.equal(isNonPeeredFederatedDm({ peer_trust_tier: "constellation", is_peered_domain: false }), true);
  assert.equal(isNonPeeredFederatedDm({ peer_trust_tier: "lease" }), true);
  // Fail-closed on missing, null, or empty DM metadata.
  assert.equal(isNonPeeredFederatedDm(undefined), true);
  assert.equal(isNonPeeredFederatedDm(null), true);
  assert.equal(isNonPeeredFederatedDm({}), true);
  assert.equal(
    selectSafeIceConfig([{ urls: "stun:stun.example.org:3478" }], undefined).mode,
    "blocked_no_turn",
  );
  assert.equal(
    selectSafeIceConfig([{ urls: "stun:stun.example.org:3478" }], {}).mode,
    "blocked_no_turn",
  );

  const direct = selectSafeIceConfig(mixed, { peer_trust_tier: "peered", is_peered_domain: true });
  assert.equal(direct.mode, "direct");
  assert.equal(direct.rtcConfig?.iceTransportPolicy, "all");

  const relay = selectSafeIceConfig(mixed, { peer_trust_tier: "constellation", is_peered_domain: false });
  assert.equal(relay.mode, "relay_only");
  assert.equal(relay.rtcConfig?.iceTransportPolicy, "relay");
  assert.deepEqual(relay.rtcConfig?.iceServers[0].urls, ["turns:turn.example.org:5349"]);

  const blocked = selectSafeIceConfig([{ urls: "stun:stun.example.org:3478" }], {
    peer_trust_tier: "lease",
    is_peered_domain: false,
  });
  assert.equal(blocked.mode, "blocked_no_turn");
  assert.equal(blocked.rtcConfig, null);
});

test("Web Phase 19 WebRtcP2pSession filters non-relay ICE candidates in relay mode", async () => {
  const emitted = [];
  let fakePc = null;
  class FakePeerConnection {
    constructor(cfg) {
      this.cfg = cfg;
      this.listeners = new Map();
      fakePc = this;
    }
    addEventListener(name, fn) {
      this.listeners.set(name, fn);
    }
    removeEventListener(name) {
      this.listeners.delete(name);
    }
    createDataChannel() {
      return {
        binaryType: "arraybuffer",
        bufferedAmount: 0,
        bufferedAmountLowThreshold: 0,
        addEventListener() {},
        close() {},
      };
    }
    close() {}
    emitIce(candidate) {
      const fn = this.listeners.get("icecandidate");
      if (fn) fn({ candidate });
    }
  }

  const origRtc = globalThis.RTCPeerConnection;
  globalThis.RTCPeerConnection = FakePeerConnection;
  try {
    const sess = new WebRtcP2pSession({
      role: "sender",
      transferId: "11111111-1111-4111-8111-111111111111",
      iceServers: [{ urls: "turns:turn.example.org:5349", username: "u", credential: "p" }],
      iceTransportPolicy: "relay",
      onIceCandidate: (c) => emitted.push(c.candidate),
    });
    assert.ok(sess);
    sess._ensurePeerConnection();
    assert.equal(fakePc.cfg.iceTransportPolicy, "relay");
    fakePc.emitIce({ candidate: "candidate:1 1 UDP 2122252543 192.168.1.5 54321 typ host" });
    fakePc.emitIce({ candidate: "candidate:2 1 UDP 1686052607 203.0.113.5 54321 typ srflx raddr 192.168.1.5" });
    fakePc.emitIce({ candidate: "candidate:3 1 UDP 41885439 198.51.100.2 54321 typ relay raddr 203.0.113.5" });
    assert.equal(emitted.length, 1);
    assert.ok(emitted[0].includes(" typ relay"));
    sess.close();
  } finally {
    globalThis.RTCPeerConnection = origRtc;
  }
});

test("Web H3 normalizeDmThread preserves peer_trust_tier and is_peered_domain", () => {
  const nonPeered = normalizeDmThread({
    dm_id: "dm-1",
    channel_id: "ch-1",
    peer_trust_tier: "constellation",
    is_peered_domain: false,
  });
  assert.equal(nonPeered.peer_trust_tier, "constellation");
  assert.equal(nonPeered.is_peered_domain, false);

  const peered = normalizeDmThread({
    dm_id: "dm-2",
    channel_id: "ch-2",
    peer_trust_tier: "peered",
    is_peered_domain: true,
  });
  assert.equal(peered.peer_trust_tier, "peered");
  assert.equal(peered.is_peered_domain, true);

  const missing = normalizeDmThread({
    dm_id: "dm-3",
    channel_id: "ch-3",
  });
  assert.equal(missing.peer_trust_tier, undefined);
  assert.equal(missing.is_peered_domain, undefined);
  assert.equal(isNonPeeredFederatedDm(missing), true);
});

test("Web H3 sendFriendRequest preserves intro_token case on campfire://contact URIs", async () => {
  const captured = [];
  const fakeApp = Object.create(CampfireApp.prototype);
  fakeApp.state = { guestMode: false, demoMode: false, homeDomain: "a.example", friends: [] };
  fakeApp.setNotice = () => {};
  fakeApp.refreshFriendsAndDms = async () => {};
  fakeApp.api = {
    sendFriendRequest: async (handle, introToken) => {
      captured.push({ handle, introToken });
      return { status: "pending_out" };
    },
  };
  await fakeApp.sendFriendRequest("campfire://contact/Alice@B.Example?fp=aa&intro=AbCdEf123_-XyZ");
  assert.deepEqual(captured, [{ handle: "alice@b.example", introToken: "AbCdEf123_-XyZ" }]);
});
