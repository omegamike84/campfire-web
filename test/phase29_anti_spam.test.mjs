import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.resolve(__dirname, "..", "src");

test("Phase 29 Web: Filtered Requests, Block & Flag Spam, quarantine toggle & static hygiene", () => {
  const apiSrc = fs.readFileSync(path.join(SRC_DIR, "api.js"), "utf8");
  const viewsSrc = fs.readFileSync(path.join(SRC_DIR, "app_views.js"), "utf8");
  const fedSrc = fs.readFileSync(path.join(SRC_DIR, "app_federation_discovery.js"), "utf8");

  assert.ok(apiSrc.includes("report_spam: true"));
  assert.ok(apiSrc.includes("listFederationSpamSignals"));
  assert.ok(apiSrc.includes("reportSpamDomainToNexus"));
  assert.ok(apiSrc.includes("quarantine_unpeered_requests"));
  assert.ok(!apiSrc.includes("if (payload && typeof payload === \"object\" && payload.quarantine_unpeered_requests"));

  assert.ok(viewsSrc.includes("Filtered Requests ("));
  assert.ok(viewsSrc.includes("Block & Flag Spam"));
  assert.ok(viewsSrc.includes("quarantine-unpeered-checkbox"));

  assert.ok(fedSrc.includes("Flagged Spam Domains"));
  assert.ok(fedSrc.includes("Submit Abuse Report to Issuing Nexus"));
  assert.ok(fedSrc.includes("invite_token"));

  // Strict hygiene check across modified JS files
  for (const name of ["api.js", "app_views.js", "app_federation_discovery.js", "app_auth_session.js"]) {
    const content = fs.readFileSync(path.join(SRC_DIR, name), "utf8");
    assert.ok(!/\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b/.test(content), `${name} must not use raw HTML injection`);
    assert.ok(!/#[0-9a-fA-F]{6}\b/.test(content), `${name} must not contain raw hex colors`);
  }
});
