import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { CampfireApiClient } from "../src/api.js";
import { fromBase64, registerPqProvider, toBase64, toHex } from "../src/crypto.js";
import * as e2ee from "../src/e2ee_protocol.js";
import { createDirectWasmPqProvider, WASM_INTEGRITY_SHA384 } from "../src/pq_wasm_loader.js";
import { APP_SHELL_ASSETS, isAppShellAsset, shouldBypassCache } from "../src/sw.js";
import {
  buildCekEnvelopeSigPayload,
  buildMerkleBatchSigPayload,
  buildMerkleProofs,
  buildTreekemCommitSigPayload,
  CEK_MERKLE_BATCH_SIG_DOMAIN,
  CEK_MERKLE_LEAF_DOMAIN,
  CEK_MERKLE_NODE_DOMAIN,
  computeMerkleLeafHash,
  computeMerkleRoot,
  deriveTreekemCekForMember,
  detectPhase16Capabilities,
  PQC_MERKLE_BATCH_PROFILE,
  PQC_SUITE_TREEKEM_V2,
  TREEKEM_CEK_INFO,
  TREEKEM_COMMIT_SIG_DOMAIN,
  TREEKEM_NODE_PRIV_AAD_PREFIX,
  TREEKEM_NODE_PRIV_INFO,
  TREEKEM_PATH_INFO,
  TREEKEM_WRAP_AAD_PREFIX,
  TREEKEM_WRAP_INFO,
  verifyMerkleBatchSig,
  verifyMerkleProof,
  verifyTreekemCommitSig,
} from "../src/treekem.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const WASM_PATH = path.join(WEB_ROOT, "public", "assets", "campfire_pq.wasm");
const VECTORS_PATH = path.resolve(WEB_ROOT, "../campfire-sdk/vectors/pqc_scale_v2_vectors.json");

const vectors = JSON.parse(await readFile(VECTORS_PATH, "utf8"));
const wasmBytes = new Uint8Array(await readFile(WASM_PATH));
const pq = await createDirectWasmPqProvider(wasmBytes, {
  expectedSha384: WASM_INTEGRITY_SHA384,
});
registerPqProvider(pq);

const verifyHybridSig = (msg, sig, pub) => pq.sigVerify(msg, sig, pub);
const kemDecap = (ct, sk, pub) => pq.kemDecapsulate(ct, sk, pub);

test("Phase 16 constants match pqc_scale_v2_vectors.json and re-export from e2ee_protocol.js", () => {
  const c = vectors.constants;
  assert.equal(PQC_MERKLE_BATCH_PROFILE, c.merkle_batch_profile);
  assert.equal(PQC_SUITE_TREEKEM_V2, c.treekem_suite_version);
  assert.equal(CEK_MERKLE_LEAF_DOMAIN, c.cek_merkle_leaf_domain);
  assert.equal(CEK_MERKLE_NODE_DOMAIN, c.cek_merkle_node_domain);
  assert.equal(CEK_MERKLE_BATCH_SIG_DOMAIN, c.cek_merkle_batch_sig_domain);
  assert.equal(TREEKEM_PATH_INFO, c.treekem_path_info);
  assert.equal(TREEKEM_CEK_INFO, c.treekem_cek_info);
  assert.equal(TREEKEM_NODE_PRIV_INFO, c.treekem_node_priv_info);
  assert.equal(TREEKEM_NODE_PRIV_AAD_PREFIX, c.treekem_node_priv_aad_prefix);
  assert.equal(TREEKEM_WRAP_INFO, c.treekem_wrap_info);
  assert.equal(TREEKEM_WRAP_AAD_PREFIX, c.treekem_wrap_aad_prefix);
  assert.equal(TREEKEM_COMMIT_SIG_DOMAIN, c.treekem_commit_sig_domain);

  assert.equal(e2ee.PQC_SUITE_TREEKEM_V2, PQC_SUITE_TREEKEM_V2);
  assert.equal(e2ee.CEK_MERKLE_BATCH_SIG_DOMAIN, CEK_MERKLE_BATCH_SIG_DOMAIN);
  assert.equal(e2ee.TREEKEM_COMMIT_SIG_DOMAIN, TREEKEM_COMMIT_SIG_DOMAIN);
  assert.equal(e2ee.computeMerkleLeafHash, computeMerkleLeafHash);
  assert.equal(e2ee.verifyMerkleProof, verifyMerkleProof);
  assert.equal(e2ee.verifyMerkleBatchSig, verifyMerkleBatchSig);
  assert.equal(e2ee.deriveTreekemCekForMember, deriveTreekemCekForMember);
  assert.equal(e2ee.detectPhase16Capabilities, detectPhase16Capabilities);
});

test("merkle_batch vectors: all 5 leaf hashes, root, all 5 proofs, tamper rejection, 92B payload, real WASM sig", async () => {
  const mb = vectors.merkle_batch;
  assert.equal(mb.envelopes.length, 5);
  assert.equal(mb.leaf_count, 5);

  const leafHashes = [];
  for (let i = 0; i < mb.envelopes.length; i += 1) {
    const env = mb.envelopes[i];
    const sigPayload = buildCekEnvelopeSigPayload(
      mb.channel_id,
      mb.epoch,
      mb.sender_device_id,
      env.recipient_device_id,
      env.kem_ciphertext_b64,
      env.wrapped_cek_b64,
    );
    const leafHash = await computeMerkleLeafHash(sigPayload);
    assert.equal(leafHash.byteLength, 48);
    assert.equal(toHex(leafHash), env.leaf_hash_hex, `leaf hash mismatch at index ${i}`);
    leafHashes.push(leafHash);
  }

  const root = await computeMerkleRoot(leafHashes);
  assert.equal(root.byteLength, 48);
  assert.equal(toHex(root), mb.merkle_root_hex);

  const built = await buildMerkleProofs(leafHashes);
  assert.equal(toHex(built.root), mb.merkle_root_hex);
  for (let i = 0; i < mb.envelopes.length; i += 1) {
    const env = mb.envelopes[i];
    assert.deepEqual(built.proofs[i], env.merkle_proof, `proof mismatch at index ${i}`);
    const ok = await verifyMerkleProof(leafHashes[i], env.merkle_proof, mb.merkle_root_hex, {
      leafCount: mb.leaf_count,
    });
    assert.equal(ok, true, `proof verification failed at index ${i}`);
  }

  // Tampered proof must be rejected.
  const tamperedIdx = mb.tampered_proof_envelope_index;
  assert.equal(
    await verifyMerkleProof(leafHashes[tamperedIdx], mb.tampered_proof, mb.merkle_root_hex, {
      leafCount: mb.leaf_count,
    }),
    false,
  );
  // Malformed proof steps (uppercase hex, extra key, bad side, excessive depth) rejected.
  assert.equal(
    await verifyMerkleProof(
      leafHashes[0],
      [{ hash: mb.envelopes[0].merkle_proof[0].hash.toUpperCase(), side: "R" }],
      mb.merkle_root_hex,
    ),
    false,
  );
  assert.equal(
    await verifyMerkleProof(
      leafHashes[0],
      [{ ...mb.envelopes[0].merkle_proof[0], extra: 1 }],
      mb.merkle_root_hex,
    ),
    false,
  );
  assert.equal(
    await verifyMerkleProof(leafHashes[0], mb.envelopes[0].merkle_proof, mb.merkle_root_hex, {
      leafCount: 1,
    }),
    false,
  );

  // Exact 92-byte root signing payload.
  const rootSigPayload = buildMerkleBatchSigPayload(
    mb.channel_id,
    mb.epoch,
    mb.sender_device_id,
    root,
    mb.leaf_count,
  );
  assert.equal(rootSigPayload.byteLength, 92);
  assert.equal(toHex(rootSigPayload), mb.root_sig_payload_hex);

  // Real WASM hybrid Ed25519+ML-DSA-65 verification.
  const validSig = await verifyMerkleBatchSig({
    channelId: mb.channel_id,
    epoch: mb.epoch,
    senderDeviceId: mb.sender_device_id,
    merkleRoot: mb.merkle_root_hex,
    leafCount: mb.leaf_count,
    signature: mb.batch_sig_b64,
    senderIkSigPub: mb.sender_ik_sig_pub_b64,
    verifySigFn: verifyHybridSig,
  });
  assert.equal(validSig, true);

  // Tampered leaf_count must fail signature verification.
  const tamperedCountOk = await verifyMerkleBatchSig({
    channelId: mb.channel_id,
    epoch: mb.epoch,
    senderDeviceId: mb.sender_device_id,
    merkleRoot: mb.merkle_root_hex,
    leafCount: mb.tampered_leaf_count,
    signature: mb.batch_sig_b64,
    senderIkSigPub: mb.sender_ik_sig_pub_b64,
    verifySigFn: verifyHybridSig,
  });
  assert.equal(tamperedCountOk, false);

  // Tampered epoch must fail.
  assert.equal(
    await verifyMerkleBatchSig({
      channelId: mb.channel_id,
      epoch: mb.epoch + 1,
      senderDeviceId: mb.sender_device_id,
      merkleRoot: mb.merkle_root_hex,
      leafCount: mb.leaf_count,
      signature: mb.batch_sig_b64,
      senderIkSigPub: mb.sender_ik_sig_pub_b64,
      verifySigFn: verifyHybridSig,
    }),
    false,
  );
});

test("treekem_v2 vectors: canonical payload, real WASM sig, all remaining leaves derive CEK, removed leaf 3 rejected", async () => {
  const tk = vectors.treekem_v2;
  const commit = tk.commit_payload;

  // Canonical sig payload matches byte-for-byte.
  const canonicalPayload = buildTreekemCommitSigPayload(commit);
  assert.equal(toBase64(canonicalPayload), tk.canonical_sig_payload_b64);

  // Real WASM hybrid sig verification.
  const sigValid = await verifyTreekemCommitSig(commit, tk.sender_ik_sig_pub_b64, {
    verifySigFn: verifyHybridSig,
  });
  assert.equal(sigValid, true);

  // Tampered commit rejected.
  assert.equal(
    await verifyTreekemCommitSig({ ...commit, epoch: commit.epoch + 1 }, tk.sender_ik_sig_pub_b64, {
      verifySigFn: verifyHybridSig,
    }),
    false,
  );
  assert.equal(
    await verifyTreekemCommitSig(
      { ...commit, removed_leaf_indices: [3, 4] },
      tk.sender_ik_sig_pub_b64,
      { verifySigFn: verifyHybridSig },
    ),
    false,
  );

  // Helper to build a member leaf's initial private key map (own leaf + initial ancestor nodes,
  // excluding nodes dirtied/not owned; for vector testing give leaf its direct path from initial_node_privs_b64).
  const cap = 8; // leaf_count = 8
  function leafNodePrivs(leafIdx) {
    const map = new Map();
    let idx = cap - 1 + leafIdx;
    while (true) {
      const b64 = tk.initial_node_privs_b64[String(idx)];
      if (b64) map.set(idx, fromBase64(b64));
      if (idx === 0) break;
      idx = Math.floor((idx - 1) / 2);
    }
    return map;
  }

  // Remaining leaves 1, 2, 4, 5, 6, 7 all derive exact expected_cek_hex with real WASM kemDecap.
  for (const leafIdx of [1, 2, 4, 5, 6, 7]) {
    const res = await deriveTreekemCekForMember({
      commitPayload: commit,
      ownLeafIdx: leafIdx,
      nodePrivs: leafNodePrivs(leafIdx),
      nodePubs: tk.initial_node_pubs_b64,
      senderIkSigPub: tk.sender_ik_sig_pub_b64,
      channelId: tk.channel_id,
      verifySigFn: verifyHybridSig,
      kemDecapFn: kemDecap,
    });
    assert.equal(
      toHex(res.cek),
      tk.expected_cek_hex,
      `CEK mismatch for remaining leaf ${leafIdx}`,
    );
    assert.equal(res.newNodePrivs.has(0), true, `leaf ${leafIdx} must decrypt root node 0 priv`);
  }

  // Removed leaf 3 MUST fail to derive CEK.
  await assert.rejects(
    () =>
      deriveTreekemCekForMember({
        commitPayload: commit,
        ownLeafIdx: 3,
        nodePrivs: leafNodePrivs(3),
        nodePubs: tk.initial_node_pubs_b64,
        senderIkSigPub: tk.sender_ik_sig_pub_b64,
        channelId: tk.channel_id,
        verifySigFn: verifyHybridSig,
        kemDecapFn: kemDecap,
      }),
    /removed/i,
  );

  // Even using leaf 3's leaf-only private key (node 10) directly cannot match any copath ciphertext.
  const leaf3Only = new Map([[cap - 1 + 3, fromBase64(tk.initial_node_privs_b64[String(cap - 1 + 3)])]]);
  await assert.rejects(
    () =>
      deriveTreekemCekForMember({
        commitPayload: { ...commit, removed_leaf_indices: [] },
        ownLeafIdx: 3,
        nodePrivs: leaf3Only,
        nodePubs: tk.initial_node_pubs_b64,
        senderIkSigPub: tk.sender_ik_sig_pub_b64,
        verifySigFn: async () => true,
        kemDecapFn: kemDecap,
      }),
    /no matching/i,
  );

  // Fail-closed: invalid commit signature MUST reject BEFORE calling kemDecapFn.
  let decapCalled = false;
  await assert.rejects(
    () =>
      deriveTreekemCekForMember({
        commitPayload: { ...commit, epoch: commit.epoch + 1 },
        ownLeafIdx: 1,
        nodePrivs: leafNodePrivs(1),
        nodePubs: tk.initial_node_pubs_b64,
        senderIkSigPub: tk.sender_ik_sig_pub_b64,
        verifySigFn: verifyHybridSig,
        kemDecapFn: async (...args) => {
          decapCalled = true;
          return kemDecap(...args);
        },
      }),
    /signature/i,
  );
  assert.equal(decapCalled, false);
});

test("sw.js caches /src/treekem.js and api.js exposes Phase 16 routes/methods", async () => {
  assert.equal(APP_SHELL_ASSETS.includes("/src/treekem.js"), true);
  assert.equal(isAppShellAsset("https://campfire.example/src/treekem.js", "https://campfire.example"), true);
  assert.equal(
    shouldBypassCache("https://campfire.example/src/treekem.js", "GET", "https://campfire.example"),
    false,
  );

  const calls = [];
  const api = new CampfireApiClient({
    baseUrl: "https://campfire.example",
    fetchImpl: async (url, init) => {
      calls.push({ url, method: init.method, body: init.body ? JSON.parse(init.body) : null });
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
  });
  api.setTokens({ accessToken: "tok" });

  await api.uploadEnvelopesMerkle("ch/1", {
    epoch: 7,
    senderDeviceId: "dev-1",
    envelopes: [],
    merkleRoot: "root-b64",
    batchSig: "sig-b64",
    leafCount: 5,
  });
  await api.getChannelTreekemState("ch/1");
  await api.commitChannelTreekem("ch/1", { epoch: 2, commit_sig: "sig" });
  await api.listChannelTreekemCommits("ch/1", { sinceEpoch: 3, limit: 50 });

  assert.equal(calls.length, 4);
  assert.equal(calls[0].method, "POST");
  assert.equal(calls[0].url, "https://campfire.example/api/v1/channels/ch%2F1/envelopes");
  assert.equal(calls[0].body.mode, "merkle_batch");
  assert.equal(calls[0].body.merkle_root, "root-b64");
  assert.equal(calls[0].body.batch_sig, "sig-b64");
  assert.equal(calls[0].body.leaf_count, 5);
  assert.equal(calls[0].body.sender_device_id, "dev-1");

  assert.equal(calls[1].method, "GET");
  assert.equal(calls[1].url, "https://campfire.example/api/v1/channels/ch%2F1/keys/tree");

  assert.equal(calls[2].method, "POST");
  assert.equal(calls[2].url, "https://campfire.example/api/v1/channels/ch%2F1/keys/tree/commit");
  assert.deepEqual(calls[2].body, { epoch: 2, commit_sig: "sig" });

  assert.equal(calls[3].method, "GET");
  assert.equal(
    calls[3].url,
    "https://campfire.example/api/v1/channels/ch%2F1/keys/tree/commits?since_epoch=3&limit=50",
  );
});

test("detectPhase16Capabilities fails closed and treekem.js meets security/style invariants", async () => {
  assert.deepEqual(detectPhase16Capabilities(null), { merkleBatchV1: false, treekemV2: false });
  assert.deepEqual(detectPhase16Capabilities({}), { merkleBatchV1: false, treekemV2: false });
  assert.deepEqual(detectPhase16Capabilities({ capabilities: ["merkle_batch_v1"] }), {
    merkleBatchV1: true,
    treekemV2: false,
  });
  assert.deepEqual(
    detectPhase16Capabilities({ capabilities: ["merkle_batch_v1", "treekem_v2"] }),
    { merkleBatchV1: true, treekemV2: true },
  );

  const src = await readFile(path.join(WEB_ROOT, "src/treekem.js"), "utf8");
  for (const sink of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"]) {
    assert.equal(src.includes(sink), false, `Unsafe DOM sink ${sink} found in src/treekem.js`);
  }
  assert.equal(/#[0-9a-fA-F]{6}\b/.test(src), false, "Hardcoded hex color found in src/treekem.js");
  assert.equal(/from\s+["']node:/.test(src), false, "Node-only import found in src/treekem.js");
  assert.equal(/\brequire\(/.test(src), false, "CommonJS require found in src/treekem.js");
});
