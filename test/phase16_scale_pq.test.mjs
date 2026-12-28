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

  // Epoch monotonicity: epoch <= currentEpoch MUST reject before calling kemDecapFn.
  decapCalled = false;
  for (const staleEpoch of [commit.epoch, commit.epoch + 1]) {
    await assert.rejects(
      () =>
        deriveTreekemCekForMember({
          commitPayload: commit,
          ownLeafIdx: 1,
          nodePrivs: leafNodePrivs(1),
          nodePubs: tk.initial_node_pubs_b64,
          senderIkSigPub: tk.sender_ik_sig_pub_b64,
          channelId: tk.channel_id,
          currentEpoch: staleEpoch,
          verifySigFn: verifyHybridSig,
          kemDecapFn: async (...args) => {
            decapCalled = true;
            return kemDecap(...args);
          },
        }),
      /currentEpoch/i,
    );
  }
  assert.equal(decapCalled, false);

  // Valid strictly newer epoch succeeds when currentEpoch < commit.epoch.
  const newerRes = await deriveTreekemCekForMember({
    commitPayload: commit,
    ownLeafIdx: 1,
    nodePrivs: leafNodePrivs(1),
    nodePubs: tk.initial_node_pubs_b64,
    senderIkSigPub: tk.sender_ik_sig_pub_b64,
    channelId: tk.channel_id,
    currentEpoch: commit.epoch - 1,
    verifySigFn: verifyHybridSig,
    kemDecapFn: kemDecap,
  });
  assert.equal(toHex(newerRes.cek), tk.expected_cek_hex);

  // Removed-leaf re-insertion: any r in removed_leaf_indices mapped to (capacity - 1) + r
  // appearing in updated_nodes MUST be rejected before calling kemDecapFn.
  decapCalled = false;
  const removedLeafIdx = 3;
  const removedNodeIdx = cap - 1 + removedLeafIdx;
  const reinsertCommit = {
    ...commit,
    updated_nodes: [
      ...commit.updated_nodes,
      {
        node_idx: removedNodeIdx,
        node_pub_b64: commit.updated_nodes[0].node_pub_b64,
        encrypted_node_priv_b64: commit.updated_nodes[0].encrypted_node_priv_b64,
      },
    ],
  };
  await assert.rejects(
    () =>
      deriveTreekemCekForMember({
        commitPayload: reinsertCommit,
        ownLeafIdx: 1,
        nodePrivs: leafNodePrivs(1),
        nodePubs: tk.initial_node_pubs_b64,
        senderIkSigPub: tk.sender_ik_sig_pub_b64,
        channelId: tk.channel_id,
        verifySigFn: async () => true,
        kemDecapFn: async (...args) => {
          decapCalled = true;
          return kemDecap(...args);
        },
      }),
    /re-?insert|updated_nodes/i,
  );
  assert.equal(decapCalled, false);

  // node_priv <-> node_pub binding: kemPubFromPrivFn mismatch MUST reject.
  const wrongPub = new Uint8Array(1216);
  wrongPub.fill(0xaa);
  await assert.rejects(
    () =>
      deriveTreekemCekForMember({
        commitPayload: commit,
        ownLeafIdx: 1,
        nodePrivs: leafNodePrivs(1),
        nodePubs: tk.initial_node_pubs_b64,
        senderIkSigPub: tk.sender_ik_sig_pub_b64,
        channelId: tk.channel_id,
        verifySigFn: verifyHybridSig,
        kemDecapFn: kemDecap,
        kemPubFromPrivFn: async () => wrongPub,
      }),
    /node_pub/i,
  );

  // kemPubFromPrivFn returning the matching node_pub_b64 succeeds.
  const pubByNode = new Map(
    commit.updated_nodes.map((n) => [n.node_idx, fromBase64(n.node_pub_b64)]),
  );
  let pubCheckCount = 0;
  const boundRes = await deriveTreekemCekForMember({
    commitPayload: commit,
    ownLeafIdx: 1,
    nodePrivs: leafNodePrivs(1),
    nodePubs: tk.initial_node_pubs_b64,
    senderIkSigPub: tk.sender_ik_sig_pub_b64,
    channelId: tk.channel_id,
    verifySigFn: verifyHybridSig,
    kemDecapFn: kemDecap,
    kemPubFromPrivFn: async () => {
      pubCheckCount += 1;
      // Matching check order is bottom-up along leaf 1's updated ancestors (3 -> 1 -> 0).
      const checkedNodeIdx = [3, 1, 0][pubCheckCount - 1];
      return pubByNode.get(checkedNodeIdx);
    },
  });
  assert.equal(pubCheckCount, 3);
  assert.equal(toHex(boundRes.cek), tk.expected_cek_hex);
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

  const mb = vectors.merkle_batch;
  const expectedRootB64 = toBase64(
    Uint8Array.from(mb.merkle_root_hex.match(/.{2}/g).map((h) => Number.parseInt(h, 16))),
  );
  await api.uploadEnvelopesMerkle("ch/1", {
    epoch: mb.epoch,
    sender_device_id: mb.sender_device_id,
    envelopes: mb.envelopes,
    merkle_root_hex: mb.merkle_root_hex,
    batch_sig_b64: mb.batch_sig_b64,
    leaf_count: mb.leaf_count,
  });

  const tk = vectors.treekem_v2;
  await api.getChannelTreekemState("ch/1");
  await api.commitChannelTreekem("ch/1", {
    ...tk.commit_payload,
    updated_nodes: tk.commit_payload.updated_nodes.map((n, idx) =>
      idx === 0 ? { ...n, device_id: "dev-root" } : n,
    ),
  });
  await api.listChannelTreekemCommits("ch/1", { sinceEpoch: 3, limit: 50 });

  assert.equal(calls.length, 4);
  assert.equal(calls[0].method, "POST");
  assert.equal(calls[0].url, "https://campfire.example/api/v1/channels/ch%2F1/envelopes");
  assert.equal(calls[0].body.mode, "merkle_batch");
  assert.equal(calls[0].body.epoch, mb.epoch);
  assert.equal(calls[0].body.merkle_root, expectedRootB64);
  assert.equal(fromBase64(calls[0].body.merkle_root).byteLength, 48);
  assert.equal(calls[0].body.batch_sig, mb.batch_sig_b64);
  assert.equal("merkle_root_hex" in calls[0].body, false);
  assert.equal("batch_sig_b64" in calls[0].body, false);
  assert.equal(calls[0].body.leaf_count, mb.leaf_count);
  assert.equal(calls[0].body.sender_device_id, mb.sender_device_id);
  assert.equal(calls[0].body.envelopes.length, mb.envelopes.length);
  for (let i = 0; i < mb.envelopes.length; i += 1) {
    const sent = calls[0].body.envelopes[i];
    const src = mb.envelopes[i];
    assert.equal(sent.recipient_device_id, src.recipient_device_id);
    assert.equal(sent.kem_ciphertext, src.kem_ciphertext_b64);
    assert.equal(sent.wrapped_cek, src.wrapped_cek_b64);
    assert.equal("kem_ciphertext_b64" in sent, false);
    assert.equal("wrapped_cek_b64" in sent, false);
    assert.equal("leaf_hash_hex" in sent, false);
    assert.deepEqual(sent.merkle_proof, src.merkle_proof);
  }

  // Invalid merkle_root length fails closed.
  assert.throws(
    () =>
      api.uploadEnvelopesMerkle("ch/1", {
        epoch: 1,
        sender_device_id: "dev-1",
        envelopes: [],
        merkle_root: toBase64(new Uint8Array(32)),
        batch_sig: "sig",
      }),
    /48 bytes/i,
  );

  assert.equal(calls[1].method, "GET");
  assert.equal(calls[1].url, "https://campfire.example/api/v1/channels/ch%2F1/keys/tree");

  assert.equal(calls[2].method, "POST");
  assert.equal(calls[2].url, "https://campfire.example/api/v1/channels/ch%2F1/keys/tree/commit");
  const sentCommit = calls[2].body;
  assert.equal("pqc_suite_version" in sentCommit, false);
  assert.equal("channel_id" in sentCommit, false);
  assert.deepEqual(Object.keys(sentCommit).sort(), [
    "copath_ciphertexts",
    "epoch",
    "leaf_count",
    "removed_leaf_indices",
    "sender_device_id",
    "sender_sig_b64",
    "updated_nodes",
  ]);
  assert.equal(sentCommit.epoch, tk.commit_payload.epoch);
  assert.equal(sentCommit.sender_device_id, tk.commit_payload.sender_device_id);
  assert.equal(sentCommit.leaf_count, tk.commit_payload.leaf_count);
  assert.deepEqual(sentCommit.removed_leaf_indices, tk.commit_payload.removed_leaf_indices);
  assert.equal(sentCommit.sender_sig_b64, tk.commit_payload.sender_sig_b64);
  assert.equal(sentCommit.updated_nodes.length, tk.commit_payload.updated_nodes.length);
  for (let i = 0; i < tk.commit_payload.updated_nodes.length; i += 1) {
    assert.equal(sentCommit.updated_nodes[i].node_idx, tk.commit_payload.updated_nodes[i].node_idx);
    assert.equal(
      sentCommit.updated_nodes[i].node_pub_b64,
      tk.commit_payload.updated_nodes[i].node_pub_b64,
    );
    assert.equal(
      sentCommit.updated_nodes[i].encrypted_node_priv_b64,
      tk.commit_payload.updated_nodes[i].encrypted_node_priv_b64,
    );
  }
  assert.equal(sentCommit.updated_nodes[0].device_id, "dev-root");
  assert.equal("device_id" in sentCommit.updated_nodes[1], false);
  assert.deepEqual(sentCommit.copath_ciphertexts, tk.commit_payload.copath_ciphertexts);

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
  assert.deepEqual(
    detectPhase16Capabilities({ capabilities: ["  MERKLE_BATCH_V1  ", " TreeKEM_V2\t"] }),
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
