import assert from "node:assert/strict";
import test from "node:test";

import {
  isNonPeeredFederatedDm,
  selectSafeIceConfig,
} from "../src/p2p_file_transfer.js";
import { VALID_REACHABILITY_MODES } from "../src/app_domain_models.js";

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
