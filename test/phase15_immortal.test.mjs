import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { CampfireApiClient } from "../src/api.js";
import { CampfireApp } from "../src/app.js";
import { registerPqProvider } from "../src/crypto.js";
import {
  ALLOWED_REPLICATION_ENTRY_TYPES,
  canonicalJsonUtf8,
  COMMUNITY_MIGRATION_SIG_DOMAIN,
  COMMUNITY_ROOT_DOMAIN,
  computeCommunityId,
  computeReplicationEntryHash,
  MAX_COMMUNITY_STEWARDS,
  REPLICATION_LOG_GENESIS_PREV_HASH,
  REPLICATION_LOG_SIG_DOMAIN,
  verifyDomainMigrationCert,
  verifyReplicationLogEntry,
} from "../src/e2ee_protocol.js";
import { createDirectWasmPqProvider, WASM_INTEGRITY_SHA384 } from "../src/pq_wasm_loader.js";
import {
  APP_SHELL_ASSETS,
  purgeOriginCaches,
  shouldBypassCache,
} from "../src/sw.js";
import { KNOWN_WS_EVENTS, PHASE15_WS_EVENTS } from "../src/ws.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const WASM_PATH = path.join(WEB_ROOT, "public", "assets", "campfire_pq.wasm");
const VECTORS_PATH = path.resolve(WEB_ROOT, "../campfire-sdk/vectors/pqc_immortal_v1_vectors.json");

const vectors = JSON.parse(await readFile(VECTORS_PATH, "utf8"));
const wasmBytes = new Uint8Array(await readFile(WASM_PATH));
const pq = await createDirectWasmPqProvider(wasmBytes, {
  expectedSha384: WASM_INTEGRITY_SHA384,
});
registerPqProvider(pq);
const verifyHybridSig = (msg, sig, pub) => pq.sigVerify(msg, sig, pub);

const textDecoder = new TextDecoder("utf-8", { fatal: true });

test("Phase 15 constants and canonicalJsonUtf8 match pqc_immortal_v1_vectors.json", () => {
  assert.equal(COMMUNITY_ROOT_DOMAIN, vectors.constants.community_root_domain_utf8);
  assert.equal(COMMUNITY_MIGRATION_SIG_DOMAIN, vectors.constants.community_migration_sig_domain_utf8);
  assert.equal(REPLICATION_LOG_SIG_DOMAIN, vectors.constants.replication_log_sig_domain_utf8);
  assert.equal(
    REPLICATION_LOG_GENESIS_PREV_HASH,
    vectors.constants.replication_log_genesis_prev_hash,
  );
  assert.deepEqual(
    [...ALLOWED_REPLICATION_ENTRY_TYPES].sort(),
    [...vectors.constants.allowed_replication_entry_types].sort(),
  );

  const encoded = canonicalJsonUtf8({
    z: "café",
    a: "🔥",
    nested: { b: 2, a: [true, null, 1] },
  });
  const str = textDecoder.decode(encoded);
  assert.equal(str, '{"a":"🔥","nested":{"a":[true,null,1],"b":2},"z":"café"}');
  assert.throws(() => canonicalJsonUtf8({ bad: Number.NaN }));
});

test("computeCommunityId matches vector byte-for-byte and enforces uniqueness/bounds", async () => {
  const fps = vectors.stewards.map((s) => s.steward_sig_fp);
  const cid = await computeCommunityId(vectors.threshold, fps);
  assert.equal(cid, vectors.community_id);

  // Order-invariant.
  const cidReversed = await computeCommunityId(vectors.threshold, [...fps].reverse());
  assert.equal(cidReversed, vectors.community_id);

  // Rejects duplicates, bad threshold, and malformed fp.
  await assert.rejects(() => computeCommunityId(2, [fps[0], fps[0]]), /unique/i);
  await assert.rejects(() => computeCommunityId(0, fps));
  await assert.rejects(() => computeCommunityId(4, fps));
  await assert.rejects(() => computeCommunityId(1, ["not-a-hex-fp"]));
});

test("verifyDomainMigrationCert verifies valid vector and rejects tampered/insufficient/duplicate certs", async () => {
  const stewards = vectors.stewards.map((s) => ({
    label: s.label,
    steward_sig_fp: s.steward_sig_fp,
    steward_sig_pub: s.steward_sig_pub_b64,
  }));

  const ok = await verifyDomainMigrationCert(vectors.migration_cert_valid, stewards, {
    requiredThreshold: vectors.threshold,
    expectedCommunityId: vectors.community_id,
    lastSeq: 0,
    verifySigFn: verifyHybridSig,
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.communityId, vectors.community_id);
  assert.equal(ok.monotonicSeq, 1);
  assert.equal(ok.oldDomain, "old.campfire.example");
  assert.equal(ok.newDomain, "new.campfire.example");
  assert.equal(ok.newApiBaseUrl, "https://new.campfire.example");
  assert.equal(ok.newOrigin, "https://new.campfire.example");
  assert.equal(ok.verifiedSignerCount, 2);

  // Also works when activeStewards uses steward_sig_pub_b64 (as in vector JSON directly).
  const okRawStewards = await verifyDomainMigrationCert(vectors.migration_cert_valid, vectors.stewards, {
    requiredThreshold: vectors.threshold,
    verifySigFn: verifyHybridSig,
  });
  assert.equal(okRawStewards.ok, true);

  // Stale monotonic_seq rejected.
  const stale = await verifyDomainMigrationCert(vectors.migration_cert_valid, stewards, {
    requiredThreshold: vectors.threshold,
    expectedCommunityId: vectors.community_id,
    lastSeq: 1,
    verifySigFn: verifyHybridSig,
  });
  assert.equal(stale.ok, false);
  assert.equal(stale.reason, "stale_monotonic_seq");

  // Tampered vector payload fails closed (domain/URL mismatch caught before sig check).
  const tampered = await verifyDomainMigrationCert(vectors.migration_cert_tampered_payload, stewards, {
    requiredThreshold: vectors.threshold,
    expectedCommunityId: vectors.community_id,
    verifySigFn: verifyHybridSig,
  });
  assert.equal(tampered.ok, false);
  assert.equal(tampered.reason, "new_api_base_url_host_mismatch");

  // Tampered non-URL field (reason) fails closed at hybrid signature verification.
  const tamperedReason = await verifyDomainMigrationCert(
    { ...vectors.migration_cert_valid, reason: "Tampered reason" },
    stewards,
    {
      requiredThreshold: vectors.threshold,
      expectedCommunityId: vectors.community_id,
      verifySigFn: verifyHybridSig,
    },
  );
  assert.equal(tamperedReason.ok, false);
  assert.equal(tamperedReason.reason, "invalid_steward_signature");

  // Insufficient quorum fails closed.
  const insufficient = await verifyDomainMigrationCert(vectors.migration_cert_insufficient_quorum, stewards, {
    requiredThreshold: vectors.threshold,
    expectedCommunityId: vectors.community_id,
    verifySigFn: verifyHybridSig,
  });
  assert.equal(insufficient.ok, false);
  assert.equal(insufficient.reason, "insufficient_quorum");

  // Duplicate steward fp in quorum_sigs fails closed.
  const dup = await verifyDomainMigrationCert(vectors.migration_cert_duplicate_steward, stewards, {
    requiredThreshold: vectors.threshold,
    expectedCommunityId: vectors.community_id,
    verifySigFn: verifyHybridSig,
  });
  assert.equal(dup.ok, false);
  assert.equal(dup.reason, "duplicate_steward_sig");

  // Duplicate steward fp in activeStewards fails closed.
  const dupActive = await verifyDomainMigrationCert(
    vectors.migration_cert_valid,
    [stewards[0], stewards[0], stewards[1]],
    {
      requiredThreshold: vectors.threshold,
      verifySigFn: verifyHybridSig,
    },
  );
  assert.equal(dupActive.ok, false);
  assert.equal(dupActive.reason, "duplicate_active_steward_fp");

  // Unsafe new_api_base_url variants rejected.
  for (const badUrl of [
    "https://new.campfire.example?x=1",
    "https://new.campfire.example#frag",
    "https://user:pass@new.campfire.example",
    "http://new.campfire.example",
    "https://other.example",
  ]) {
    const res = await verifyDomainMigrationCert(
      { ...vectors.migration_cert_valid, new_api_base_url: badUrl },
      stewards,
      {
        requiredThreshold: vectors.threshold,
        expectedCommunityId: vectors.community_id,
        verifySigFn: verifyHybridSig,
      },
    );
    assert.equal(res.ok, false, `Expected rejection for ${badUrl}`);
  }

  // Uppercase domain rejected.
  const upperDomain = await verifyDomainMigrationCert(
    { ...vectors.migration_cert_valid, new_domain: "New.Campfire.Example" },
    stewards,
    {
      requiredThreshold: vectors.threshold,
      verifySigFn: verifyHybridSig,
    },
  );
  assert.equal(upperDomain.ok, false);
  assert.equal(upperDomain.reason, "invalid_new_domain");

  // Mismatched new_server_sig_fp rejected.
  const badServerFp = await verifyDomainMigrationCert(
    { ...vectors.migration_cert_valid, new_server_sig_fp: "a".repeat(96) },
    stewards,
    {
      requiredThreshold: vectors.threshold,
      verifySigFn: verifyHybridSig,
    },
  );
  assert.equal(badServerFp.ok, false);
  assert.equal(badServerFp.reason, "new_server_sig_fp_mismatch");

  // ISO string issued_at is accepted by validator (signature check runs).
  for (const goodIssuedAt of [
    "2026-01-01T00:00:00Z",
    "2026-01-01T00:00:00+00:00",
    "2026-01-01T00:00:00.123Z",
  ]) {
    let sigCalledWithIso = false;
    const isoRes = await verifyDomainMigrationCert(
      { ...vectors.migration_cert_valid, issued_at: goodIssuedAt },
      stewards,
      {
        requiredThreshold: vectors.threshold,
        verifySigFn: async () => {
          sigCalledWithIso = true;
          return false;
        },
      },
    );
    assert.equal(sigCalledWithIso, true, `Expected valid issued_at: ${goodIssuedAt}`);
    assert.equal(isoRes.ok, false);
    assert.equal(isoRes.reason, "invalid_steward_signature");
  }

  // Invalid issued_at values fail closed before signature check.
  for (const badIssuedAt of [
    0,
    -5,
    1.5,
    "",
    "not-a-date",
    "2026-01-01",
    "2026-01-01T00:00:00+02:00",
    "2026-02-31T00:00:00Z",
    " 2026-01-01T00:00:00Z ",
    null,
  ]) {
    const res = await verifyDomainMigrationCert(
      { ...vectors.migration_cert_valid, issued_at: badIssuedAt },
      stewards,
      {
        requiredThreshold: vectors.threshold,
        verifySigFn: verifyHybridSig,
      },
    );
    assert.equal(res.ok, false, `Expected rejection for issued_at=${String(badIssuedAt)}`);
    assert.equal(res.reason, "invalid_issued_at");
  }

  // Oversized reason (>256 chars) rejected.
  const longReason = await verifyDomainMigrationCert(
    { ...vectors.migration_cert_valid, reason: "x".repeat(257) },
    stewards,
    {
      requiredThreshold: vectors.threshold,
      verifySigFn: verifyHybridSig,
    },
  );
  assert.equal(longReason.ok, false);
  assert.equal(longReason.reason, "reason_too_long");

  // Excessive quorum_sigs (> MAX_COMMUNITY_STEWARDS) rejected.
  const tooManySigs = Array.from({ length: MAX_COMMUNITY_STEWARDS + 1 }, () => ({
    ...vectors.migration_cert_valid.quorum_sigs[0],
  }));
  const tooManyRes = await verifyDomainMigrationCert(
    { ...vectors.migration_cert_valid, quorum_sigs: tooManySigs },
    stewards,
    {
      requiredThreshold: vectors.threshold,
      verifySigFn: verifyHybridSig,
    },
  );
  assert.equal(tooManyRes.ok, false);
  assert.equal(tooManyRes.reason, "too_many_quorum_sigs");
});

test("computeReplicationEntryHash and verifyReplicationLogEntry match vector chain byte-for-byte", async () => {
  let prevHash = REPLICATION_LOG_GENESIS_PREV_HASH;
  let expectedSeq = 1;

  for (const entry of vectors.replication_log) {
    assert.equal(entry.prev_entry_hash, prevHash);
    assert.equal(entry.seq, expectedSeq);

    const hash = await computeReplicationEntryHash(
      entry.prev_entry_hash,
      entry.seq,
      entry.entry_type,
      entry.entity_id,
      entry.payload_json,
    );
    assert.equal(hash, entry.entry_hash);

    const verified = await verifyReplicationLogEntry(
      entry,
      vectors.server_identity.server_sig_pub_b64,
      {
        expectedPrevHash: prevHash,
        expectedSeq,
        verifySigFn: verifyHybridSig,
      },
    );
    assert.equal(verified.ok, true);
    assert.equal(verified.entryHash, entry.entry_hash);

    prevHash = entry.entry_hash;
    expectedSeq += 1;
  }

  // Tampered payload fails hash check.
  const first = vectors.replication_log[0];
  const tampered = await verifyReplicationLogEntry(
    { ...first, payload_json: { ...first.payload_json, note: "tampered" } },
    vectors.server_identity.server_sig_pub_b64,
    { verifySigFn: verifyHybridSig },
  );
  assert.equal(tampered.ok, false);
  assert.equal(tampered.reason, "entry_hash_mismatch");

  // Tampered prev hash breaks chain.
  const second = vectors.replication_log[1];
  const badChain = await verifyReplicationLogEntry(
    second,
    vectors.server_identity.server_sig_pub_b64,
    {
      expectedPrevHash: REPLICATION_LOG_GENESIS_PREV_HASH,
      verifySigFn: verifyHybridSig,
    },
  );
  assert.equal(badChain.ok, false);
  assert.equal(badChain.reason, "prev_entry_hash_mismatch");
});

test("sw.js bypasses /api/v1/community/* and /api/v1/keeper/* and purgeOriginCaches clears stale shell caches", async () => {
  const origin = "https://campfire.example";
  assert.equal(shouldBypassCache(`${origin}/api/v1/community/root`, "GET", origin), true);
  assert.equal(shouldBypassCache(`${origin}/api/v1/community/migration-cert`, "GET", origin), true);
  assert.equal(shouldBypassCache(`${origin}/api/v1/keeper/log`, "GET", origin), true);
  assert.equal(shouldBypassCache(`${origin}/api/v1/keeper/status`, "GET", origin), true);
  assert.equal(shouldBypassCache(`${origin}/api/v1/keeper/blobs/abc`, "GET", origin), true);

  const store = new Set(["campfire-shell-v0.9.0", "campfire-shell-v0.15.0-abc123", "other-app-cache"]);
  const fakeCaches = {
    async keys() {
      return [...store];
    },
    async delete(key) {
      return store.delete(key);
    },
  };
  const deleted = await purgeOriginCaches(fakeCaches);
  assert.deepEqual(deleted.sort(), ["campfire-shell-v0.15.0-abc123", "campfire-shell-v0.9.0"]);
  assert.deepEqual([...store], ["other-app-cache"]);

  // Verify message handler handles campfire_domain_migration and posts ack without cross-origin fetches.
  const listeners = new Map();
  const prevSelf = globalThis.self;
  const prevCaches = globalThis.caches;
  const msgStore = new Set(["campfire-shell-v0.15.0", "keep-other"]);
  const acks = [];
  globalThis.self = {
    location: { origin: "https://old.campfire.example" },
    addEventListener(type, fn) {
      listeners.set(type, fn);
    },
  };
  globalThis.caches = {
    async keys() {
      return [...msgStore];
    },
    async delete(key) {
      return msgStore.delete(key);
    },
  };
  try {
    await import("../src/sw.js?phase15_msg_test=1");
    const onMessage = listeners.get("message");
    assert.equal(typeof onMessage, "function");
    let waited = null;
    onMessage({
      data: { type: "campfire_domain_migration", newOrigin: "https://new.campfire.example" },
      ports: [{ postMessage: (m) => acks.push(m) }],
      waitUntil(p) {
        waited = p;
      },
    });
    await waited;
    assert.deepEqual([...msgStore], ["keep-other"]);
    assert.equal(acks.length, 1);
    assert.equal(acks[0].type, "campfire_domain_migration_ack");
    assert.equal(acks[0].ok, true);
    assert.equal(acks[0].newOrigin, "https://new.campfire.example");
    assert.deepEqual(acks[0].deletedCaches, ["campfire-shell-v0.15.0"]);

    // Non-loopback http: origin must NOT be echoed; loopback http: IS allowed.
    for (const [inputOrigin, expectedOrigin] of [
      ["http://evil.campfire.example", null],
      ["http://127.0.0.1.evil.example", null],
      ["javascript:alert(1)", null],
      ["http://localhost:8080", "http://localhost:8080"],
      ["http://127.0.0.1:8080", "http://127.0.0.1:8080"],
      ["http://[::1]:8080", "http://[::1]:8080"],
      ["https://new.campfire.example", "https://new.campfire.example"],
    ]) {
      const originAcks = [];
      let originWaited = null;
      onMessage({
        data: { type: "campfire_domain_migration", newOrigin: inputOrigin },
        ports: [{ postMessage: (m) => originAcks.push(m) }],
        waitUntil(p) {
          originWaited = p;
        },
      });
      await originWaited;
      assert.equal(originAcks.length, 1);
      assert.equal(originAcks[0].newOrigin, expectedOrigin, `Unexpected ack for ${inputOrigin}`);
    }
  } finally {
    globalThis.self = prevSelf;
    globalThis.caches = prevCaches;
  }

  // Verify every src/*.js (except sw.js) is listed in APP_SHELL_ASSETS and scripts/build.mjs.
  const srcFiles = (await readdir(path.join(WEB_ROOT, "src")))
    .filter((f) => f.endsWith(".js") && f !== "sw.js");
  const buildScript = await readFile(path.join(WEB_ROOT, "scripts", "build.mjs"), "utf8");
  for (const file of srcFiles) {
    assert.equal(APP_SHELL_ASSETS.includes(`/src/${file}`), true, `Missing in APP_SHELL_ASSETS: ${file}`);
    assert.equal(buildScript.includes(`"${file}"`), true, `Missing in scripts/build.mjs: ${file}`);
  }
});

test("PHASE15_WS_EVENTS export and CampfireApiClient Phase 15 route/method wiring", async () => {
  assert.deepEqual([...PHASE15_WS_EVENTS], ["community_migration_announced"]);
  assert.equal(KNOWN_WS_EVENTS.has("community_migration_announced"), true);

  const calls = [];
  const api = new CampfireApiClient({
    baseUrl: "https://campfire.example",
    fetchImpl: async (url, init) => {
      calls.push({ url, method: init.method, headers: init.headers, body: init.body });
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
  });
  api.setTokens({ accessToken: "tok-123" });

  await api.getCommunityRoot();
  await api.setCommunityQuorum({ threshold: 2, stewards: [] });
  await api.publishMigrationCert({ community_id: "x" });
  await api.registerKeeper(1_073_741_824);
  await api.getKeeperStatus();
  await api.unregisterKeeper();
  await api.triggerKeeperSnapshot();
  await api.getKeeperLog({ sinceSeq: 42, limit: 100 });
  await api.downloadKeeperBlob("blob-id/1");
  await api.repitchCommunity({ source_server_sig_pub: "pub", entries: [] });

  assert.equal(calls.length, 10);
  assert.equal(calls[0].method, "GET");
  assert.equal(calls[0].url, "https://campfire.example/api/v1/community/root");
  assert.equal(calls[0].headers.Authorization, undefined);

  assert.equal(calls[1].method, "PUT");
  assert.equal(calls[1].url, "https://campfire.example/api/v1/admin/community/quorum");

  assert.equal(calls[2].method, "POST");
  assert.equal(calls[2].url, "https://campfire.example/api/v1/admin/community/migration-cert");
  assert.deepEqual(JSON.parse(calls[2].body), { cert: { community_id: "x" } });

  assert.equal(calls[3].method, "POST");
  assert.equal(calls[3].url, "https://campfire.example/api/v1/keeper/register");
  assert.deepEqual(JSON.parse(calls[3].body), { quota_bytes: 1_073_741_824 });

  assert.equal(calls[4].method, "GET");
  assert.equal(calls[4].url, "https://campfire.example/api/v1/keeper/status");

  assert.equal(calls[5].method, "DELETE");
  assert.equal(calls[5].url, "https://campfire.example/api/v1/keeper/register");

  assert.equal(calls[6].method, "POST");
  assert.equal(calls[6].url, "https://campfire.example/api/v1/keeper/snapshot");

  assert.equal(calls[7].method, "GET");
  assert.equal(calls[7].url, "https://campfire.example/api/v1/keeper/log?since_seq=42&limit=100");

  assert.equal(calls[8].method, "GET");
  assert.equal(calls[8].url, "https://campfire.example/api/v1/keeper/blobs/blob-id%2F1");

  assert.equal(calls[9].method, "POST");
  assert.equal(calls[9].url, "https://campfire.example/api/v1/admin/community/repitch");

  // Rejects invalid keeper quota.
  assert.throws(() => api.registerKeeper(100), /quota_bytes/i);
});

test("loadCommunityRoot rejects swapped steward_sig_pub, honors latest_migration_cert, and surfaces non-404 errors", async () => {
  const validStewards = vectors.stewards.map((s) => ({
    label: s.label,
    steward_sig_fp: s.steward_sig_fp,
    steward_sig_pub: s.steward_sig_pub_b64,
  }));

  function createMockApp(getCommunityRoot) {
    const notices = [];
    return {
      _destroyed: false,
      notices,
      state: {
        demoMode: false,
        communityRoots: Object.create(null),
        activeCommunityId: null,
        activeCommunityOrigin: "",
        homeDomain: "old.campfire.example",
        communityRootLoading: false,
        communityRootError: "",
        modal: null,
      },
      api: {
        getBaseUrl: () => "https://old.campfire.example",
        getCommunityRoot,
      },
      setNotice(kind, text) {
        notices.push({ kind, text });
      },
      render() {},
    };
  }

  // Swapped steward_sig_pub (pubkey from steward 1 paired with fp of steward 0) must be rejected.
  const swappedStewards = [
    { ...validStewards[0], steward_sig_pub: validStewards[1].steward_sig_pub },
    validStewards[1],
    validStewards[2],
  ];
  const swappedApp = createMockApp(async () => ({
    community_id: vectors.community_id,
    quorum_threshold: vectors.threshold,
    quorum_seq: 1,
    stewards: swappedStewards,
  }));
  const swappedRes = await CampfireApp.prototype.loadCommunityRoot.call(swappedApp);
  assert.equal(swappedRes, null);
  assert.equal(swappedApp.state.activeCommunityId, null);
  assert.equal(Object.keys(swappedApp.state.communityRoots).length, 0);
  assert.equal(swappedApp.notices[0]?.kind, "danger");

  // Valid root with latest_migration_cert must pin root AND honor verified migration.
  const migratedApp = createMockApp(async () => ({
    community_id: vectors.community_id,
    quorum_threshold: vectors.threshold,
    quorum_seq: 1,
    stewards: validStewards,
    latest_migration_cert: vectors.migration_cert_valid,
  }));
  const migratedRes = await CampfireApp.prototype.loadCommunityRoot.call(migratedApp);
  assert.ok(migratedRes);
  assert.equal(migratedRes.community_id, vectors.community_id);
  assert.equal(migratedRes.last_migration_seq, 1);
  assert.equal(migratedRes.active_domain, "new.campfire.example");
  assert.equal(migratedRes.active_api_base_url, "https://new.campfire.example");
  assert.equal(migratedApp.state.activeCommunityOrigin, "https://new.campfire.example");
  assert.equal(migratedApp.state.homeDomain, "new.campfire.example");

  // Non-404 error must be surfaced honestly (warning notice + communityRootError + console.warn).
  const prevWarn = console.warn;
  const warned = [];
  console.warn = (...args) => warned.push(args);
  try {
    const errApp = createMockApp(async () => {
      const err = new Error("Service temporarily unavailable");
      err.status = 503;
      throw err;
    });
    const errRes = await CampfireApp.prototype.loadCommunityRoot.call(errApp);
    assert.equal(errRes, null);
    assert.equal(errApp.state.communityRootError, "Service temporarily unavailable");
    assert.equal(warned.length, 1);
    assert.equal(errApp.notices[0]?.kind, "warning");
    assert.match(errApp.notices[0]?.text ?? "", /Service temporarily unavailable/);

    // 404 should stay quiet (no notice, no communityRootError).
    const notFoundApp = createMockApp(async () => {
      const err = new Error("Not found");
      err.status = 404;
      throw err;
    });
    const notFoundRes = await CampfireApp.prototype.loadCommunityRoot.call(notFoundApp);
    assert.equal(notFoundRes, null);
    assert.equal(notFoundApp.state.communityRootError, "");
    assert.equal(notFoundApp.notices.length, 0);
  } finally {
    console.warn = prevWarn;
  }
});

test("handleCommunityMigrationAnnounced reports honest SW cache-purge status and plain-language transition copy", async () => {
  const validStewards = vectors.stewards.map((s) => ({
    label: s.label,
    steward_sig_fp: s.steward_sig_fp,
    steward_sig_pub: s.steward_sig_pub_b64,
  }));

  function createPinnedApp() {
    const notices = [];
    const roots = Object.create(null);
    roots[vectors.community_id] = {
      community_id: vectors.community_id,
      quorum_threshold: vectors.threshold,
      quorum_seq: 1,
      stewards: validStewards,
      last_migration_seq: 0,
      active_domain: "old.campfire.example",
      active_api_base_url: "https://old.campfire.example",
      active_server_sig_fp: "",
    };
    return {
      notices,
      state: {
        communityRoots: roots,
        activeCommunityId: vectors.community_id,
        activeCommunityOrigin: "https://old.campfire.example",
        homeDomain: "old.campfire.example",
        modal: null,
      },
      setNotice(kind, text) {
        notices.push({ kind, text });
      },
      render() {},
    };
  }

  const prevNavigatorDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  try {
    // Absent SW controller -> honest copy saying cache was NOT purged automatically.
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: { serviceWorker: { controller: null } },
    });
    const noSwApp = createPinnedApp();
    const noSwRes = await CampfireApp.prototype.handleCommunityMigrationAnnounced.call(
      noSwApp,
      vectors.migration_cert_valid,
    );
    assert.equal(noSwRes.ok, true);
    assert.equal(noSwRes.cachePurgeRequested, false);
    assert.equal(noSwApp.notices[0]?.kind, "success");
    assert.match(noSwApp.notices[0]?.text ?? "", /old\.campfire\.example.*new\.campfire\.example/);
    assert.match(noSwApp.notices[0]?.text ?? "", /not purged/i);

    // Present SW controller -> posts migration message and reports cache purge requested.
    const posted = [];
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: { serviceWorker: { controller: { postMessage: (msg) => posted.push(msg) } } },
    });
    const withSwApp = createPinnedApp();
    const withSwRes = await CampfireApp.prototype.handleCommunityMigrationAnnounced.call(
      withSwApp,
      vectors.migration_cert_valid,
    );
    assert.equal(withSwRes.ok, true);
    assert.equal(withSwRes.cachePurgeRequested, true);
    assert.equal(posted.length, 1);
    assert.equal(posted[0].type, "campfire_domain_migration");
    assert.equal(posted[0].newOrigin, "https://new.campfire.example");
    assert.match(withSwApp.notices[0]?.text ?? "", /purge requested/i);

    // Rejection notice must NOT leak raw internal error codes like "(insufficient_quorum)".
    const badApp = createPinnedApp();
    const badRes = await CampfireApp.prototype.handleCommunityMigrationAnnounced.call(
      badApp,
      vectors.migration_cert_insufficient_quorum,
    );
    assert.equal(badRes.ok, false);
    assert.equal(badRes.reason, "insufficient_quorum");
    assert.equal(badApp.notices[0]?.kind, "danger");
    assert.equal(badApp.notices[0]?.text.includes("insufficient_quorum"), false);
  } finally {
    if (prevNavigatorDesc) {
      Object.defineProperty(globalThis, "navigator", prevNavigatorDesc);
    } else {
      delete globalThis.navigator;
    }
  }
});

test("Security invariants: zero unsafe DOM sinks and zero hardcoded hex colors in touched files", async () => {
  const files = ["sw.js", "e2ee_protocol.js", "api.js", "ws.js", "app.js", "styles.css"];
  const hexColorRe = /#[0-9a-fA-F]{6}\b/g;
  const unsafeSinks = ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"];
  for (const file of files) {
    const raw = await readFile(path.join(WEB_ROOT, "src", file), "utf8");
    const hexMatches = raw.match(hexColorRe) ?? [];
    assert.deepEqual(hexMatches, [], `Hardcoded hex color(s) in src/${file}: ${hexMatches.join(", ")}`);
    for (const sink of unsafeSinks) {
      assert.equal(raw.includes(sink), false, `Unsafe DOM sink ${sink} found in src/${file}`);
    }
  }
});
