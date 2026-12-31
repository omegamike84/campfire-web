import test from "node:test";
import assert from "node:assert/strict";
import {
  FEDERATION_POSTURES,
  deriveFederationPosture,
  federationPosturePatch,
} from "../src/app_federation_discovery.js";

test("Phase 28 web exposes 4 federation postures with aligned ceilings", () => {
  assert.deepEqual(
    FEDERATION_POSTURES.map((p) => p.id),
    ["isolated", "peered_cards", "constellation", "open"],
  );
  assert.equal(deriveFederationPosture({ federation_enabled: false, dm_federation_policy: "open" }), "isolated");
  assert.equal(deriveFederationPosture({ federation_enabled: true, dm_federation_policy: "peered_only" }), "peered_cards");
  assert.equal(deriveFederationPosture({ federation_enabled: true, dm_federation_policy: "constellation" }), "constellation");
  assert.equal(deriveFederationPosture({ federation_enabled: true, dm_federation_policy: "open" }), "open");

  assert.equal(federationPosturePatch("peered_cards").default_federation_discoverability, "leases_only");
  assert.equal(federationPosturePatch("peered_cards").allow_contact_card_dms, true);
  assert.equal(federationPosturePatch("constellation").default_federation_discoverability, "constellation");
  assert.equal(federationPosturePatch("open").default_federation_discoverability, "anyone");
});
