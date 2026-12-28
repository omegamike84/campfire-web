import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  ATTACHMENT_BLOCK_SIZE,
  ATTACHMENT_SMALL_BUCKETS,
  CF_PAD_HEADER_LEN,
  CF_PAD_MAGIC,
  CF_PAD_VERSION,
  MAX_MESSAGE_PAD_PLAINTEXT,
  MESSAGE_PAD_BUCKETS,
  decryptAndVerifyMessage,
  detectPhase165Capabilities,
  encryptChannelMessage,
  encryptMessageEdit,
  padAttachmentPayload,
  padMessagePayload,
  unpadAttachmentPayload,
  unpadMessagePayload,
} from "../src/e2ee_protocol.js";
import { sha384Hex, utf8Encode } from "../src/crypto.js";
import { KNOWN_WS_EVENTS, PHASE165_WS_EVENTS } from "../src/ws.js";

function fromHex(hexStr) {
  return new Uint8Array(Buffer.from(hexStr, "hex"));
}

function toHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

const __dirname = dirname(fileURLToPath(import.meta.url));
const VECTORS_PATH = resolve(__dirname, "../../campfire-sdk/vectors/pqc_privacy_v1_vectors.json");

function loadVectors() {
  return JSON.parse(readFileSync(VECTORS_PATH, "utf8"));
}

test("campfire-web matches pqc_privacy_v1_vectors message padding byte-for-byte", async () => {
  const vec = loadVectors();
  const c = vec.constants;
  assert.equal(toHex(CF_PAD_MAGIC), c.cf_pad_magic_hex);
  assert.equal(CF_PAD_HEADER_LEN, c.cf_pad_header_len);
  assert.equal(CF_PAD_VERSION, c.cf_pad_version);
  assert.deepEqual([...MESSAGE_PAD_BUCKETS], c.message_pad_buckets);
  assert.equal(MAX_MESSAGE_PAD_PLAINTEXT, c.max_message_pad_plaintext);
  assert.deepEqual([...ATTACHMENT_SMALL_BUCKETS], c.attachment_small_buckets);
  assert.equal(ATTACHMENT_BLOCK_SIZE, c.attachment_block_size);

  for (const item of vec.message_pad_cases) {
    const raw = item.raw_hex
      ? fromHex(item.raw_hex)
      : new Uint8Array(item.raw_len).fill(0x6d);
    const padded = padMessagePayload(raw);
    assert.equal(padded.byteLength, item.bucket_len);
    assert.equal(await sha384Hex(raw), item.raw_sha384);
    assert.equal(await sha384Hex(padded), item.padded_sha384);
    if (item.padded_hex) {
      assert.equal(toHex(padded), item.padded_hex);
    }
    assert.deepEqual(unpadMessagePayload(padded), raw);
  }

  const legacy = fromHex(vec.legacy_passthrough_hex);
  assert.deepEqual(unpadMessagePayload(legacy), legacy);

  for (const bad of vec.malformed_message_pad_cases) {
    assert.throws(() => unpadMessagePayload(fromHex(bad.hex)));
  }
});

test("campfire-web matches pqc_privacy_v1_vectors attachment padding byte-for-byte", async () => {
  const vec = loadVectors();
  const fillMap = {
    empty: 0,
    exact_4096: 0x41,
    spill_16384: 0x42,
    exact_65536: 0x43,
    spill_131072: 0x44,
    clamped_max: 0x45,
  };
  for (const item of vec.attachment_pad_cases) {
    const raw = new Uint8Array(item.raw_len);
    if (item.raw_len > 0) raw.fill(fillMap[item.label]);
    const padded = padAttachmentPayload(raw, item.max_plaintext_bytes);
    assert.equal(padded.byteLength, item.bucket_len);
    assert.equal(await sha384Hex(raw), item.raw_sha384);
    assert.equal(await sha384Hex(padded), item.padded_sha384);
    assert.deepEqual(unpadAttachmentPayload(padded, item.max_plaintext_bytes), raw);
  }
});

test("campfire-web deniable 1:1 DM send, edit, and fail-closed verification", async () => {
  const vec = loadVectors();
  const dm = vec.deniable_dm_envelope;
  const cek = fromHex(dm.cek_hex);
  const fakePub = new Uint8Array(1984).fill(0x22);

  const rawVectorMsg = {
    id: dm.message_id,
    channel_id: dm.channel_id,
    author_id: dm.author_id,
    sender_device_id: "01950000-0000-7000-8000-00000000dev1",
    epoch: dm.epoch,
    reply_to_id: null,
    message_type: "default",
    nonce: Buffer.from(fromHex(dm.nonce_hex)).toString("base64"),
    ciphertext: Buffer.from(fromHex(dm.ciphertext_hex)).toString("base64"),
    sender_sig: null,
  };

  // Fail-closed outside 1:1 DMs
  const rejected = await decryptAndVerifyMessage({
    rawMessage: rawVectorMsg,
    channelId: dm.channel_id,
    cek,
    senderIkSigPub: fakePub,
    allowDeniable1to1: false,
  });
  assert.equal(rejected.ok, false);
  assert.equal(rejected.error, "missing_signature");

  // Static-CEK unsigned 1:1 DM MUST fail closed (requires active ratchet envelope)
  const unsignedStatic = await decryptAndVerifyMessage({
    rawMessage: rawVectorMsg,
    channelId: dm.channel_id,
    cek,
    senderIkSigPub: null,
    allowDeniable1to1: true,
  });
  assert.equal(unsignedStatic.ok, false);
  assert.equal(unsignedStatic.error, "missing_signature");

  // Present-but-empty sig MUST fail closed even on 1:1 DM
  const emptySig = await decryptAndVerifyMessage({
    rawMessage: { ...rawVectorMsg, sender_sig: "" },
    channelId: dm.channel_id,
    cek,
    senderIkSigPub: fakePub,
    allowDeniable1to1: true,
  });
  assert.equal(emptySig.ok, false);
  assert.equal(emptySig.error, "malformed_signature");

  // Present-but-tampered sig MUST always fail even on 1:1 DM
  const tampered = await decryptAndVerifyMessage({
    rawMessage: { ...rawVectorMsg, sender_sig: Buffer.alloc(3373, 1).toString("base64") },
    channelId: dm.channel_id,
    cek,
    senderIkSigPub: fakePub,
    allowDeniable1to1: true,
  });
  assert.equal(tampered.ok, false);
  assert.equal(tampered.error, "invalid_signature");

  // Deniable padded send & edit roundtrip
  const req = await encryptChannelMessage({
    channelId: dm.channel_id,
    messageId: dm.message_id,
    authorId: dm.author_id,
    senderDeviceId: "01950000-0000-7000-8000-00000000dev1",
    epoch: 1,
    payloadObj: { v: 1, kind: "text", body: "padded roundtrip" },
    cek,
    ikSigPriv: null,
    deniable: true,
    pad: true,
  });
  assert.equal(req.sender_sig, null);
  const ctLen = Buffer.from(req.ciphertext, "base64").byteLength - 16;
  assert.ok(MESSAGE_PAD_BUCKETS.includes(ctLen));

  const editReq = await encryptMessageEdit({
    channelId: dm.channel_id,
    messageId: dm.message_id,
    authorId: dm.author_id,
    senderDeviceId: "01950000-0000-7000-8000-00000000dev1",
    epoch: 1,
    payloadObj: { v: 1, kind: "text", body: "padded edited" },
    cek,
    ikSigPriv: null,
    deniable: true,
    pad: true,
  });
  assert.equal(editReq.sender_sig, null);
  const decEdit = await decryptAndVerifyMessage({
    rawMessage: {
      ...editReq,
      id: dm.message_id,
      channel_id: dm.channel_id,
      author_id: dm.author_id,
      edited_at: new Date().toISOString(),
      message_type: "default",
    },
    channelId: dm.channel_id,
    cek,
    senderIkSigPub: null,
    allowDeniable1to1: true,
  });
  assert.equal(decEdit.ok, false);
  assert.equal(decEdit.error, "missing_signature");

  // Capabilities helper
  assert.deepEqual(
    detectPhase165Capabilities({ capabilities: ["deniable_dm_v1", "cf_pad_v1", "dm_delete_on_delivery"] }),
    { deniableDmV1: true, cfPadV1: true, dmDeleteOnDelivery: true },
  );
  assert.deepEqual(detectPhase165Capabilities({ capabilities: [] }), {
    deniableDmV1: false,
    cfPadV1: false,
    dmDeleteOnDelivery: false,
  });
  assert.ok(PHASE165_WS_EVENTS.includes("dm_server_purged"));
  assert.ok(KNOWN_WS_EVENTS.has("dm_server_purged"));
  assert.ok(utf8Encode("test").byteLength === 4);
});
