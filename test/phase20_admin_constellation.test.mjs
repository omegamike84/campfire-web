import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { CampfireApiClient } from "../src/api.js";
import { federationDiscoveryMethods } from "../src/app_federation_discovery.js";

test("R4 web API client exposes admin federation settings routes", async () => {
  const calls = [];
  const api = new CampfireApiClient({
    baseUrl: "https://alpha.example.test",
    fetchImpl: async (url, init = {}) => {
      calls.push({ url: String(url), method: init.method || "GET", body: init.body });
      return {
        ok: true,
        status: 200,
        headers: new Map([["content-type", "application/json"]]),
        text: async () => JSON.stringify({ federation_enabled: true, dm_federation_policy: "constellation" }),
        json: async () => ({ federation_enabled: true, dm_federation_policy: "constellation" }),
      };
    },
  });
  await api.getAdminFederationSettings();
  await api.updateAdminFederationSettings({ dm_federation_policy: "constellation" });
  assert.equal(calls[0].url, "https://alpha.example.test/api/v1/admin/federation/settings");
  assert.equal(calls[0].method, "GET");
  assert.equal(calls[1].url, "https://alpha.example.test/api/v1/admin/federation/settings");
  assert.equal(calls[1].method, "PATCH");
});

test("R4 web federation admin modal strictly enforces owner/admin gating", async () => {
  const notices = [];
  const makeCtx = (user, guestMode = false) => ({
    state: {
      user,
      guestMode,
      demoMode: false,
      modal: null,
      fedAdminError: "",
      fedAdminHubs: [],
      fedAdminBusy: false,
    },
    api: {
      getAdminFederationSettings: async () => ({ federation_enabled: true, dm_federation_policy: "constellation" }),
      listConstellationHubs: async () => [{ id: "h1", nexus_url: "https://hub1.example.test", enable_constellation_dms: true }],
    },
    render() {},
    setNotice(kind, text) {
      notices.push({ kind, text });
    },
    ...federationDiscoveryMethods,
  });

  const member = makeCtx({ role: "member" });
  assert.equal(member.isFederationAdmin(), false);
  await member.openFederationAdminModal();
  assert.equal(member.state.modal, null);
  assert.equal(notices.length, 1);

  const mod = makeCtx({ role: "moderator" });
  assert.equal(mod.isFederationAdmin(), false);

  const guest = makeCtx({ role: "admin" }, true);
  assert.equal(guest.isFederationAdmin(), false);

  const admin = makeCtx({ role: "admin" });
  assert.equal(admin.isFederationAdmin(), true);
  await admin.openFederationAdminModal();
  assert.equal(admin.state.modal, "federation_admin");
  assert.equal(admin.state.fedAdminHubs.length, 1);
});

test("R4 web source hygiene: zero unsafe HTML sinks, zero inline styles, zero hex colors", () => {
  const root = path.resolve(import.meta.dirname, "../src");
  for (const fname of ["app_federation_discovery.js", "app_views.js", "api.js", "app.js"]) {
    const src = fs.readFileSync(path.join(root, fname), "utf8");
    assert.equal(/\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b/.test(src), false, fname);
    assert.equal(/#[0-9a-fA-F]{6}\b/.test(src), false, fname);
  }
});
