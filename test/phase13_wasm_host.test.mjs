import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { deflateRawSync } from "node:zlib";
import { fileURLToPath } from "node:url";

import {
  CAMPFIRE_ABI_IMPORTS,
  CARTRIDGE_PACK_SIG_DOMAIN,
  CFCART_MAX_ARCHIVE_BYTES,
  CFCART_MAX_MEMORY_PAGES,
  CFCART_MAX_WASM_BYTES,
  DEFAULT_MAX_FUEL,
  HYBRID_SIG_LEN,
  HYBRID_SIG_PUB_LEN,
  MAX_DRAW_COMMANDS_PER_TICK,
  MAX_DRAW_TEXT_BYTES,
  MAX_EMIT_STATE_BYTES,
  MAX_SFX_PER_TICK,
  PALETTE_TOKEN_NAMES,
  PQC_SUITE_VERSION,
  RNG_COMMIT_PREFIX,
  RNG_SEED_PREFIX,
  TABLE_SLICE_AAD_PREFIX,
  TABLE_SLICE_SIG_DOMAIN,
  TABLE_STATE_AAD_PREFIX,
  TABLE_STATE_SIG_DOMAIN,
  WasmCartridgeHost,
  buildCartridgePackSigPayload,
  buildTableSliceAad,
  buildTableStateAad,
  computeRngCommit,
  deriveRngRoundSeed,
  deriveRngU32,
  deriveRngU32Sync,
  hexToBytes,
  instrumentWasmFuel,
  parseCfcartZip,
  resolveThemePalette,
  validateWasmBinary,
  verifyCfcartBytes,
  verifyRngCommit,
} from "../src/wasm_cartridge_host.js";
import { PRESETS, PRESET_ORDER, computeContrast, tokenToCssVar } from "../src/themes.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(WEB_ROOT, "..");
const VECTORS_PATH = path.join(REPO_ROOT, "campfire-sdk/vectors/pqc_tabletop_v1_vectors.json");
const HOST_SRC_PATH = path.join(WEB_ROOT, "src/wasm_cartridge_host.js");

const utf8 = (s) => new TextEncoder().encode(s);
const utf8Dec = (b) => new TextDecoder().decode(b);
const toHex = (b) => Buffer.from(b).toString("hex");
const sha384Hex = (b) => createHash("sha384").update(b).digest("hex");

// ---------------------------------------------------------------------------
// Tiny WASM 1.0 MVP builder for deterministic & adversarial test modules
// ---------------------------------------------------------------------------

function uleb(n) {
  let v = n >>> 0;
  const out = [];
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function sleb(n) {
  let v = n | 0;
  const out = [];
  while (true) {
    const b = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return out;
}

function wasmStr(s) {
  const b = Array.from(utf8(s));
  return [...uleb(b.length), ...b];
}

function wasmSec(id, payload) {
  return [id, ...uleb(payload.length), ...payload];
}

function wasmFuncType(params, results) {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function wasmBody(locals, code) {
  const localBytes = [...uleb(locals.length)];
  for (const [count, valType] of locals) {
    localBytes.push(...uleb(count), valType);
  }
  const full = [...localBytes, ...code, 0x0b];
  return [...uleb(full.length), ...full];
}

const I32 = 0x7f;

function buildCartridgeWasm({
  extraTypes = [],
  imports = [], // [{ mod, name, kind, typeIdx }]
  memoryFlags = 0x01,
  memoryMin = 1,
  memoryMax = 16,
  includeMemory = true,
  globals = [], // [{ valType, mut, initBytes }]
  startFuncIdx = null,
  funcs = null, // [{ typeIdx, locals, code }]
  exports: customExports = null,
  dataSegments = [], // [{ offset, bytes }]
  extraSections = [],
} = {}) {
  const types = [
    wasmFuncType([I32], []), // 0: (i32) -> ()
    wasmFuncType([I32, I32], []), // 1: (i32, i32) -> ()
    wasmFuncType([], [I32]), // 2: () -> (i32)
    wasmFuncType([], []), // 3: () -> ()
    wasmFuncType([I32, I32, I32], [I32]), // 4: (i32, i32, i32) -> (i32)
    wasmFuncType([I32], [I32]), // 5: (i32) -> (i32)
    wasmFuncType([I32, I32, I32, I32, I32, I32], []), // 6: (6xi32) -> ()
    ...extraTypes,
  ];

  const defaultFuncs = [
    { typeIdx: 2, locals: [], code: [0x41, ...sleb(256)] }, // cf_io_buf -> 256
    { typeIdx: 2, locals: [], code: [0x41, ...sleb(16384)] }, // cf_io_cap -> 16384
    { typeIdx: 1, locals: [], code: [] }, // cf_init
    { typeIdx: 1, locals: [], code: [] }, // cf_on_input
    { typeIdx: 1, locals: [], code: [] }, // cf_on_state_sync
    { typeIdx: 3, locals: [], code: [] }, // cf_render
  ];
  const activeFuncs = funcs ?? defaultFuncs;
  const funcImportCount = imports.filter((i) => (i.kind ?? 0) === 0).length;

  const activeExports = customExports ?? [
    { name: "memory", kind: 0x02, index: 0 },
    { name: "cf_io_buf", kind: 0x00, index: funcImportCount + 0 },
    { name: "cf_io_cap", kind: 0x00, index: funcImportCount + 1 },
    { name: "cf_init", kind: 0x00, index: funcImportCount + 2 },
    { name: "cf_on_input", kind: 0x00, index: funcImportCount + 3 },
    { name: "cf_on_state_sync", kind: 0x00, index: funcImportCount + 4 },
    { name: "cf_render", kind: 0x00, index: funcImportCount + 5 },
  ];

  const out = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  out.push(...wasmSec(1, [...uleb(types.length), ...types.flat()]));

  if (imports.length > 0) {
    const impPayload = [...uleb(imports.length)];
    for (const imp of imports) {
      const kind = imp.kind ?? 0x00;
      impPayload.push(...wasmStr(imp.mod), ...wasmStr(imp.name), kind);
      if (kind === 0x00) {
        impPayload.push(...uleb(imp.typeIdx));
      } else if (kind === 0x03) {
        impPayload.push(I32, 0x00);
      }
    }
    out.push(...wasmSec(2, impPayload));
  }

  out.push(...wasmSec(3, [...uleb(activeFuncs.length), ...activeFuncs.flatMap((f) => uleb(f.typeIdx))]));

  if (includeMemory) {
    const memPayload = memoryFlags === 0x01
      ? [0x01, 0x01, ...uleb(memoryMin), ...uleb(memoryMax)]
      : [0x01, memoryFlags, ...uleb(memoryMin)];
    out.push(...wasmSec(5, memPayload));
  }

  if (globals.length > 0) {
    const gPayload = [...uleb(globals.length)];
    for (const g of globals) {
      gPayload.push(g.valType, g.mut, ...g.initBytes, 0x0b);
    }
    out.push(...wasmSec(6, gPayload));
  }

  const expPayload = [...uleb(activeExports.length)];
  for (const e of activeExports) {
    expPayload.push(...wasmStr(e.name), e.kind, ...uleb(e.index));
  }
  out.push(...wasmSec(7, expPayload));

  if (startFuncIdx !== null) {
    out.push(...wasmSec(8, uleb(startFuncIdx)));
  }

  const codePayload = [...uleb(activeFuncs.length), ...activeFuncs.flatMap((f) => wasmBody(f.locals ?? [], f.code))];
  out.push(...wasmSec(10, codePayload));

  if (dataSegments.length > 0) {
    const dPayload = [...uleb(dataSegments.length)];
    for (const seg of dataSegments) {
      dPayload.push(0x00, 0x41, ...sleb(seg.offset), 0x0b, ...uleb(seg.bytes.length), ...seg.bytes);
    }
    out.push(...wasmSec(11, dPayload));
  }

  for (const extra of extraSections) {
    out.push(...extra);
  }
  return Uint8Array.from(out);
}

// ---------------------------------------------------------------------------
// Minimal ZIP builder for .cfcart adversarial tests
// ---------------------------------------------------------------------------

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let j = 0; j < 8; j += 1) c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c >>> 0;
  }
  return t;
})();

function zipCrc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.byteLength; i += 1) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function buildZip(entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBytes = Buffer.from(entry.name, "utf8");
    const raw = Buffer.from(entry.data);
    const method = entry.method ?? 0;
    const comp = method === 8 ? deflateRawSync(raw) : raw;
    const crc = entry.crcOverride !== undefined ? entry.crcOverride : zipCrc32(raw);
    const extAttr = (entry.externalAttr ?? (0o100644 << 16)) >>> 0;
    const gpFlag = entry.gpFlag ?? 0;

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(gpFlag, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(comp.length, 18);
    lfh.writeUInt32LE(raw.length, 22);
    lfh.writeUInt16LE(nameBytes.length, 26);
    localParts.push(lfh, nameBytes, comp);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(0x0314, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(gpFlag, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(comp.length, 20);
    cdh.writeUInt32LE(raw.length, 24);
    cdh.writeUInt16LE(nameBytes.length, 28);
    cdh.writeUInt32LE(extAttr, 38);
    cdh.writeUInt32LE(offset, 42);
    cdParts.push(cdh, nameBytes);

    offset += lfh.length + nameBytes.length + comp.length;
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return new Uint8Array(Buffer.concat([...localParts, cdBuf, eocd]));
}

function makeSignedCfcart({
  wasmBytes = buildCartridgeWasm(),
  method = 8,
  manifestOverrides = {},
  sigOverrides = {},
  signerPub = Buffer.alloc(HYBRID_SIG_PUB_LEN, 0x42),
  sigBytes = Buffer.alloc(HYBRID_SIG_LEN, 0x7a),
} = {}) {
  const wasmSha = sha384Hex(wasmBytes);
  const manifestObj = {
    schema_version: 1,
    cartridge_id: "tavern_demo",
    name: "Tavern Demo",
    version: "1.0.0",
    author: "campfire",
    min_seats: 1,
    max_seats: 4,
    canvas_width: 256,
    canvas_height: 256,
    wasm_sha384: wasmSha,
    capabilities: ["canvas2d", "input", "sfx", "commit_reveal_rng", "private_seat_slice"],
    ...manifestOverrides,
  };
  const signerFp = sha384Hex(signerPub);
  const sigObj = {
    suite: PQC_SUITE_VERSION,
    signer_pub_b64: signerPub.toString("base64"),
    signer_fp_sha384: signerFp,
    sig_b64: sigBytes.toString("base64"),
    ...sigOverrides,
  };
  const manifestRaw = utf8(JSON.stringify(manifestObj, null, 2));
  const sigRaw = utf8(JSON.stringify(sigObj, null, 2));
  const archive = buildZip([
    { name: "cartridge.wasm", data: wasmBytes, method },
    { name: "manifest.json", data: manifestRaw, method },
    { name: "signature.json", data: sigRaw, method },
  ]);
  return { archive, manifestRaw, sigRaw, wasmBytes, signerPub, signerFp, sigBytes, manifestObj };
}

// ---------------------------------------------------------------------------
// 1. Cross-language PQ tabletop vectors (byte-for-byte!)
// ---------------------------------------------------------------------------

test("pqc_tabletop_v1_vectors.json matches byte-for-byte across all sections", async () => {
  const vectors = JSON.parse(readFileSync(VECTORS_PATH, "utf8"));
  assert.equal(PQC_SUITE_VERSION, vectors.pqc_suite_version);

  // Constants
  assert.equal(CARTRIDGE_PACK_SIG_DOMAIN, vectors.constants.cartridge_pack_sig_domain_utf8);
  assert.equal(TABLE_STATE_AAD_PREFIX, vectors.constants.table_state_aad_prefix_utf8);
  assert.equal(TABLE_STATE_SIG_DOMAIN, vectors.constants.table_state_sig_domain_utf8);
  assert.equal(TABLE_SLICE_AAD_PREFIX, vectors.constants.table_slice_aad_prefix_utf8);
  assert.equal(TABLE_SLICE_SIG_DOMAIN, vectors.constants.table_slice_sig_domain_utf8);
  assert.equal(RNG_COMMIT_PREFIX, vectors.constants.rng_commit_prefix_utf8);
  assert.equal(RNG_SEED_PREFIX, vectors.constants.rng_seed_prefix_utf8);

  // Cartridge pack signature payload
  const packVec = vectors.cartridge_pack_sig_payload;
  const packPayload = buildCartridgePackSigPayload(
    packVec.cartridge_id,
    packVec.version,
    packVec.wasm_sha384,
    packVec.manifest_sha384,
  );
  assert.equal(utf8Dec(packPayload), packVec.expected_utf8);
  assert.equal(toHex(packPayload), packVec.expected_hex);

  // Table state AAD
  const stateVec = vectors.table_state_aad;
  const stateAad = buildTableStateAad(
    stateVec.channel_id,
    stateVec.table_id,
    stateVec.cartridge_id,
    stateVec.table_epoch,
    stateVec.seq,
    stateVec.sender_device_id,
  );
  assert.equal(utf8Dec(stateAad), stateVec.expected_utf8);
  assert.equal(toHex(stateAad), stateVec.expected_hex);

  // Table slice AAD
  const sliceVec = vectors.table_slice_aad;
  const sliceAad = buildTableSliceAad(
    sliceVec.channel_id,
    sliceVec.table_id,
    sliceVec.table_epoch,
    sliceVec.seat_index,
    sliceVec.sender_device_id,
    sliceVec.recipient_device_id,
  );
  assert.equal(utf8Dec(sliceAad), sliceVec.expected_utf8);
  assert.equal(toHex(sliceAad), sliceVec.expected_hex);

  // RNG commit
  const commitVec = vectors.rng_commit;
  const salt = hexToBytes(commitVec.salt_32b_hex);
  const seed = hexToBytes(commitVec.seed_32b_hex);
  const commit = await computeRngCommit(
    commitVec.channel_id,
    commitVec.table_id,
    commitVec.round_id,
    commitVec.seat_index,
    salt,
    seed,
  );
  assert.equal(toHex(commit), commitVec.expected_hex);
  assert.equal(
    await verifyRngCommit(
      commitVec.channel_id,
      commitVec.table_id,
      commitVec.round_id,
      commitVec.seat_index,
      salt,
      seed,
      commit,
    ),
    true,
  );

  // Commit tamper checks fail closed
  const badCommit = commit.slice();
  badCommit[0] ^= 0x01;
  assert.equal(
    await verifyRngCommit(commitVec.channel_id, commitVec.table_id, commitVec.round_id, commitVec.seat_index, salt, seed, badCommit),
    false,
  );
  const badSeed = seed.slice();
  badSeed[31] ^= 0x80;
  assert.equal(
    await verifyRngCommit(commitVec.channel_id, commitVec.table_id, commitVec.round_id, commitVec.seat_index, salt, badSeed, commit),
    false,
  );
  const badSalt = salt.slice();
  badSalt[0] ^= 0x01;
  assert.equal(
    await verifyRngCommit(commitVec.channel_id, commitVec.table_id, commitVec.round_id, commitVec.seat_index, badSalt, seed, commit),
    false,
  );
  assert.equal(
    await verifyRngCommit(commitVec.channel_id, commitVec.table_id, commitVec.round_id + 1, commitVec.seat_index, salt, seed, commit),
    false,
  );
  assert.equal(
    await verifyRngCommit(commitVec.channel_id, commitVec.table_id, commitVec.round_id, commitVec.seat_index, salt, seed, commit.subarray(0, 47)),
    false,
  );

  // RNG round seed (unordered seats -> sorted ascending) & u32 derivation
  const rngVec = vectors.rng_round_seed;
  const roundSeed = await deriveRngRoundSeed(
    rngVec.channel_id,
    rngVec.table_id,
    rngVec.round_id,
    rngVec.seat_seeds_unordered,
  );
  assert.equal(toHex(roundSeed), rngVec.expected_hex);

  for (const [idxStr, expectedU32] of Object.entries(rngVec.expected_u32)) {
    const idx = Number(idxStr);
    assert.equal(await deriveRngU32(roundSeed, idx), expectedU32);
    assert.equal(deriveRngU32Sync(roundSeed, idx), expectedU32);
  }
  // Cross-check large uint32 index between async WebCrypto SHA-384 and sync pure-JS SHA-384
  assert.equal(deriveRngU32Sync(roundSeed, 0xffffffff), await deriveRngU32(roundSeed, 0xffffffff));
});

// ---------------------------------------------------------------------------
// 2. Static WASM 1.0 MVP Validator
// ---------------------------------------------------------------------------

test("validateWasmBinary accepts valid module with all 10 campfire ABI imports", () => {
  const abiTypes = [
    wasmFuncType([I32, I32, I32, I32, I32], []), // 7: draw_circle
    wasmFuncType([I32, I32, I32], []), // 8: draw_pixel
  ];
  const wasm = buildCartridgeWasm({
    extraTypes: abiTypes,
    imports: [
      { mod: "campfire", name: "clear", typeIdx: 0 },
      { mod: "campfire", name: "draw_rect", typeIdx: 6 },
      { mod: "campfire", name: "draw_circle", typeIdx: 7 },
      { mod: "campfire", name: "draw_line", typeIdx: 6 },
      { mod: "campfire", name: "draw_text", typeIdx: 6 },
      { mod: "campfire", name: "draw_pixel", typeIdx: 8 },
      { mod: "campfire", name: "play_sfx", typeIdx: 0 },
      { mod: "campfire", name: "emit_state", typeIdx: 1 },
      { mod: "campfire", name: "get_private_slice", typeIdx: 4 },
      { mod: "campfire", name: "get_rng_u32", typeIdx: 5 },
    ],
  });
  const report = validateWasmBinary(wasm);
  assert.equal(report.memoryMinPages, 1);
  assert.equal(report.memoryMaxPages, 16);
  assert.equal(report.imports.length, 10);
  assert.equal(Object.keys(CAMPFIRE_ABI_IMPORTS).length, 10);
});

test("validateWasmBinary rejects WASI, env, oversized mem, missing max, start section, and >2 MiB", () => {
  // WASI import
  const wasiWasm = buildCartridgeWasm({
    imports: [{ mod: "wasi_snapshot_preview1", name: "fd_write", typeIdx: 0 }],
  });
  assert.throws(() => validateWasmBinary(wasiWasm), /Unauthorized WASM import module/);

  // Unknown env import
  const envWasm = buildCartridgeWasm({
    imports: [{ mod: "env", name: "fetch", typeIdx: 0 }],
  });
  assert.throws(() => validateWasmBinary(envWasm), /Unauthorized WASM import module/);

  // Unknown campfire import
  const badFieldWasm = buildCartridgeWasm({
    imports: [{ mod: "campfire", name: "open_socket", typeIdx: 0 }],
  });
  assert.throws(() => validateWasmBinary(badFieldWasm), /Unauthorized WASM import/);

  // Mismatched campfire import signature
  const badSigWasm = buildCartridgeWasm({
    imports: [{ mod: "campfire", name: "clear", typeIdx: 3 }], // () -> () instead of (i32) -> ()
  });
  assert.throws(() => validateWasmBinary(badSigWasm), /Mismatched ABI signature/);

  // Non-function import kind
  const globalImpWasm = buildCartridgeWasm({
    imports: [{ mod: "campfire", name: "clear", kind: 0x03, typeIdx: 0 }],
  });
  assert.throws(() => validateWasmBinary(globalImpWasm), /only functions allowed/);

  // Memory max > 256 pages
  const bigMemWasm = buildCartridgeWasm({
    memoryFlags: 0x01,
    memoryMin: 1,
    memoryMax: CFCART_MAX_MEMORY_PAGES + 1,
  });
  assert.throws(() => validateWasmBinary(bigMemWasm), /exceeds cap/);

  // Missing memory max (flags == 0x00)
  const noMaxWasm = buildCartridgeWasm({
    memoryFlags: 0x00,
    memoryMin: 1,
  });
  assert.throws(() => validateWasmBinary(noMaxWasm), /explicit maximum limit/);

  // Start section (8)
  const startWasm = buildCartridgeWasm({
    startFuncIdx: 5,
  });
  assert.throws(() => validateWasmBinary(startWasm), /start section \(8\) is forbidden/);

  // Oversized module (> 2 MiB)
  const oversized = new Uint8Array(CFCART_MAX_WASM_BYTES + 1);
  oversized.set([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00], 0);
  assert.throws(() => validateWasmBinary(oversized), /exceeds maximum/);

  // Unknown section id (13)
  const unknownSec = buildCartridgeWasm({
    extraSections: [wasmSec(13, [0x00])],
  });
  assert.throws(() => validateWasmBinary(unknownSec), /Unknown WASM section id 13/);

  // Missing required export (cf_render)
  const missingExp = buildCartridgeWasm({
    exports: [
      { name: "memory", kind: 0x02, index: 0 },
      { name: "cf_io_buf", kind: 0x00, index: 0 },
      { name: "cf_io_cap", kind: 0x00, index: 1 },
      { name: "cf_init", kind: 0x00, index: 2 },
      { name: "cf_on_input", kind: 0x00, index: 3 },
      { name: "cf_on_state_sync", kind: 0x00, index: 4 },
    ],
  });
  assert.throws(() => validateWasmBinary(missingExp), /missing required exports: cf_render/);
});

// ---------------------------------------------------------------------------
// 3. Fuel metering traps infinite loops & recursion in < 4 ms
// ---------------------------------------------------------------------------

test("instrumentWasmFuel traps infinite-loop cartridge in < 4 ms with fuel_exhausted", async () => {
  const infLoopWasm = buildCartridgeWasm({
    funcs: [
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(256)] },
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(16384)] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      // cf_render: loop (void) br 0 end
      { typeIdx: 3, locals: [], code: [0x03, 0x40, 0x0c, 0x00, 0x0b] },
    ],
  });

  // Ensure instrumentWasmFuel produces valid WASM
  const instrumented = instrumentWasmFuel(infLoopWasm, DEFAULT_MAX_FUEL);
  assert.ok(instrumented.byteLength > infLoopWasm.byteLength);

  const host = new WasmCartridgeHost({ maxFuel: DEFAULT_MAX_FUEL });
  await host.load(infLoopWasm);

  const t0 = performance.now();
  const res = host.render();
  const elapsedMs = performance.now() - t0;

  assert.equal(res.ok, false);
  assert.equal(res.error, "fuel_exhausted");
  assert.equal(res.fuelUsed, DEFAULT_MAX_FUEL + 1);
  assert.ok(elapsedMs < 4, `Expected fuel trap in < 4 ms, took ${elapsedMs.toFixed(2)} ms`);
});

test("instrumentWasmFuel traps infinite recursion in < 4 ms with fuel_exhausted", async () => {
  const recWasm = buildCartridgeWasm({
    funcs: [
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(256)] },
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(16384)] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      // cf_render: call cf_render (func index 5)
      { typeIdx: 3, locals: [], code: [0x10, 0x05] },
    ],
  });

  const host = new WasmCartridgeHost({ maxFuel: 5000 });
  await host.load(recWasm);

  const t0 = performance.now();
  const res = host.render();
  const elapsedMs = performance.now() - t0;

  assert.equal(res.ok, false);
  assert.equal(res.error, "fuel_exhausted");
  assert.ok(elapsedMs < 4, `Expected recursion fuel trap in < 4 ms, took ${elapsedMs.toFixed(2)} ms`);
});

// ---------------------------------------------------------------------------
// 4. OOM memory.grow(300) returns -1 cleanly
// ---------------------------------------------------------------------------

test("OOM memory.grow(300) returns -1 cleanly without crashing host", async () => {
  const oomWasm = buildCartridgeWasm({
    memoryMin: 1,
    memoryMax: 16,
    imports: [{ mod: "campfire", name: "emit_state", typeIdx: 1 }],
    funcs: [
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(256)] },
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(16384)] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      // cf_render: store result of memory.grow(300) at addr 0, emit_state(0, 4)
      {
        typeIdx: 3,
        locals: [],
        code: [
          0x41, 0x00, // i32.const 0
          0x41, ...sleb(300), // i32.const 300
          0x40, 0x00, // memory.grow
          0x36, 0x02, 0x00, // i32.store align=4 offset=0
          0x41, 0x00, // ptr = 0
          0x41, 0x04, // len = 4
          0x10, 0x00, // call emit_state
        ],
      },
    ],
  });

  const host = new WasmCartridgeHost();
  await host.load(oomWasm);
  const res = host.render();
  assert.equal(res.ok, true);
  assert.ok(res.emittedState instanceof Uint8Array);
  assert.equal(res.emittedState.byteLength, 4);
  const val = new DataView(res.emittedState.buffer).getInt32(0, true);
  assert.equal(val, -1);
});

// ---------------------------------------------------------------------------
// 5. Cross-seat private slice isolation & sync RNG ABI
// ---------------------------------------------------------------------------

test("get_private_slice enforces localSeat isolation and get_rng_u32 matches vectors", async () => {
  const vectors = JSON.parse(readFileSync(VECTORS_PATH, "utf8"));
  const roundSeed = hexToBytes(vectors.rng_round_seed.expected_hex);

  const wasm = buildCartridgeWasm({
    imports: [
      { mod: "campfire", name: "get_private_slice", typeIdx: 4 }, // func 0
      { mod: "campfire", name: "emit_state", typeIdx: 1 }, // func 1
      { mod: "campfire", name: "get_rng_u32", typeIdx: 5 }, // func 2
    ],
    funcs: [
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(256)] },
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(16384)] },
      // cf_init(seat_count, local_seat)
      { typeIdx: 1, locals: [], code: [] },
      // cf_on_input(ptr, len): call get_private_slice(ptr, 512, len), store ret at 0, emit_state(0, 4 + ret)
      {
        typeIdx: 1,
        locals: [[1, I32]],
        code: [
          0x20, 0x00, // local.get 0 (read seatIndex from first byte of input!)
          0x2d, 0x00, 0x00, // i32.load8_u
          0x41, ...sleb(512), // dstPtr = 512
          0x41, ...sleb(64), // maxLen = 64
          0x10, 0x00, // call get_private_slice
          0x21, 0x02, // local.set 2 (copiedLen)
          0x41, 0x00, // addr 0
          0x20, 0x02, // copiedLen
          0x36, 0x02, 0x00, // store copiedLen at addr 0
          0x41, 0x00,
          0x41, 0x04,
          0x10, 0x01, // emit_state(0, 4)
        ],
      },
      { typeIdx: 1, locals: [], code: [] },
      // cf_render: store get_rng_u32(0), (1), (5) at 0, 4, 8 and emit_state(0, 12)
      {
        typeIdx: 3,
        locals: [],
        code: [
          0x41, 0x00, 0x41, 0x00, 0x10, 0x02, 0x36, 0x02, 0x00,
          0x41, 0x04, 0x41, 0x01, 0x10, 0x02, 0x36, 0x02, 0x00,
          0x41, 0x08, 0x41, 0x05, 0x10, 0x02, 0x36, 0x02, 0x00,
          0x41, 0x00, 0x41, 0x0c, 0x10, 0x01,
        ],
      },
    ],
  });

  const host = new WasmCartridgeHost();
  await host.load(wasm);
  host.setRngSeed(roundSeed);
  host.setPrivateSlice(utf8("SECRET_SEAT_2_HAND"));
  assert.equal(host.init(4, 2).ok, true);

  // Cross-seat attempt (seat 0 != localSeat 2) -> MUST return 0!
  const cross = host.onInput(Uint8Array.of(0));
  assert.equal(cross.ok, true);
  assert.equal(new DataView(cross.emittedState.buffer).getInt32(0, true), 0);

  // Local seat (seat 2 == localSeat 2) -> returns 18 bytes and copies exact bytes!
  const selfRead = host.onInput(Uint8Array.of(2));
  assert.equal(selfRead.ok, true);
  assert.equal(new DataView(selfRead.emittedState.buffer).getInt32(0, true), 18);
  const copied = new Uint8Array(host.memory.buffer, 512, 18);
  assert.equal(utf8Dec(copied), "SECRET_SEAT_2_HAND");

  // Verify synchronous get_rng_u32 ABI matches pqc_tabletop_v1_vectors.json byte-for-byte
  const renderRes = host.render();
  assert.equal(renderRes.ok, true);
  const rdv = new DataView(renderRes.emittedState.buffer);
  assert.equal(rdv.getUint32(0, true), vectors.rng_round_seed.expected_u32["0"]);
  assert.equal(rdv.getUint32(4, true), vectors.rng_round_seed.expected_u32["1"]);
  assert.equal(rdv.getUint32(8, true), vectors.rng_round_seed.expected_u32["5"]);
});

// ---------------------------------------------------------------------------
// 6. Host draw / SFX / text sanitization / emit_state caps + Canvas2D adapter
// ---------------------------------------------------------------------------

test("Host enforces draw/SFX/emit_state caps and sanitizes control chars in draw_text", async () => {
  const dirtyText = utf8(`HI\x00\x07\x1b\x7f\x85\x9fOK_${"X".repeat(200)}`);
  const wasm = buildCartridgeWasm({
    imports: [
      { mod: "campfire", name: "clear", typeIdx: 0 }, // 0
      { mod: "campfire", name: "draw_text", typeIdx: 6 }, // 1
      { mod: "campfire", name: "play_sfx", typeIdx: 0 }, // 2
      { mod: "campfire", name: "emit_state", typeIdx: 1 }, // 3
    ],
    dataSegments: [{ offset: 64, bytes: Array.from(dirtyText) }],
    funcs: [
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(256)] },
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(16384)] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      {
        typeIdx: 3,
        locals: [[1, I32]],
        code: [
          // clear(0)
          0x41, 0x00, 0x10, 0x00,
          // draw_text(10, 20, 64, 220, 3, 14) -> capped at 128 B and stripped of ctrl chars
          0x41, 10, 0x41, 20, 0x41, ...sleb(64), 0x41, ...sleb(220), 0x41, 3, 0x41, 14, 0x10, 0x01,
          // play_sfx invalid (-1, 6) ignored; emit 12 valid -> capped at 8
          0x41, ...sleb(-1), 0x10, 0x02,
          0x41, ...sleb(6), 0x10, 0x02,
          0x41, 0x00, 0x21, 0x00,
          0x03, 0x40,
            0x41, 0x01, 0x10, 0x02,
            0x20, 0x00, 0x41, 0x01, 0x6a, 0x22, 0x00,
            0x41, ...sleb(12), 0x49, 0x0d, 0x00,
          0x0b,
          // emit oversized state (MAX_EMIT_STATE_BYTES + 1) -> dropped
          0x41, 0x00, 0x41, ...sleb(MAX_EMIT_STATE_BYTES + 1), 0x10, 0x03,
        ],
      },
    ],
  });

  const host = new WasmCartridgeHost({ maxDrawCommands: MAX_DRAW_COMMANDS_PER_TICK });
  await host.load(wasm);
  const res = host.render();
  assert.equal(res.ok, true);
  assert.equal(res.sfxQueue.length, MAX_SFX_PER_TICK);
  assert.equal(res.emittedState, null);

  const textCmd = res.drawCommands.find((c) => c.op === "draw_text");
  assert.ok(textCmd);
  assert.ok(textCmd.text.startsWith("HIOK_"));
  assert.ok(textCmd.text.length <= MAX_DRAW_TEXT_BYTES);
  assert.equal(/[\u0000-\u001f\u007f-\u009f]/.test(textCmd.text), false);

  // Canvas2D rendering test with mock ctx (no hardcoded colors)
  const calls = [];
  const mockCtx = {
    save() { calls.push("save"); },
    restore() { calls.push("restore"); },
    fillRect(...args) { calls.push(["fillRect", ...args, this.fillStyle]); },
    fillText(...args) { calls.push(["fillText", ...args, this.fillStyle]); },
  };
  const mockPalette = PALETTE_TOKEN_NAMES.map((name) => `var(${name})`);
  host.renderToCanvas2d(mockCtx, mockPalette, 512, 512);
  assert.ok(calls.some((c) => Array.isArray(c) && c[0] === "fillText" && c[1].startsWith("HIOK_")));
});

// ---------------------------------------------------------------------------
// 7. `.cfcart` ZIP reader & full verification
// ---------------------------------------------------------------------------

test("parseCfcartZip & verifyCfcartBytes accept valid STORE/DEFLATE and reject attacks", async () => {
  const validDeflate = makeSignedCfcart({ method: 8 });
  const verified = await verifyCfcartBytes(validDeflate.archive, {
    verifySigFn: async (payload, sig, pub) => {
      assert.equal(pub.byteLength, HYBRID_SIG_PUB_LEN);
      assert.equal(sig.byteLength, HYBRID_SIG_LEN);
      assert.ok(utf8Dec(payload).startsWith(CARTRIDGE_PACK_SIG_DOMAIN));
      return true;
    },
    trustedSignerFpSha384: validDeflate.signerFp,
  });
  assert.equal(verified.manifest.cartridge_id, "tavern_demo");

  // STORE (0) archive also works
  const validStore = makeSignedCfcart({ method: 0 });
  const parsedStore = await parseCfcartZip(validStore.archive);
  assert.deepEqual(Object.keys(parsedStore).sort(), ["cartridge.wasm", "manifest.json", "signature.json"]);

  // Wrong trusted fingerprint pin fails closed
  await assert.rejects(
    () => verifyCfcartBytes(validDeflate.archive, {
      verifySigFn: async () => true,
      trustedSignerFpSha384: "0".repeat(96),
    }),
    /not in trusted allowlist/,
  );

  // Rejected signature fails closed
  await assert.rejects(
    () => verifyCfcartBytes(validDeflate.archive, { verifySigFn: async () => false }),
    /Invalid Hybrid/,
  );

  // Traversal entry rejected
  const traversalZip = buildZip([
    { name: "../manifest.json", data: validDeflate.manifestRaw },
    { name: "cartridge.wasm", data: validDeflate.wasmBytes },
    { name: "signature.json", data: validDeflate.sigRaw },
  ]);
  await assert.rejects(() => parseCfcartZip(traversalZip), /Unsafe ZIP entry path/);

  // Extra 4th entry rejected
  const extraZip = buildZip([
    { name: "manifest.json", data: validDeflate.manifestRaw },
    { name: "cartridge.wasm", data: validDeflate.wasmBytes },
    { name: "signature.json", data: validDeflate.sigRaw },
    { name: "evil.txt", data: utf8("nope") },
  ]);
  await assert.rejects(() => parseCfcartZip(extraZip), /strictly 3 files/);

  // Oversized archive (> 2 MiB) rejected
  const huge = new Uint8Array(CFCART_MAX_ARCHIVE_BYTES + 1);
  await assert.rejects(() => parseCfcartZip(huge), /exceeds maximum/);

  // Bad wasm_sha384 hash rejected
  const badHash = makeSignedCfcart({ manifestOverrides: { wasm_sha384: "a".repeat(96) } });
  await assert.rejects(
    () => verifyCfcartBytes(badHash.archive, { verifySigFn: async () => true }),
    /does not match cartridge\.wasm SHA-384/,
  );

  // Bad CRC-32 rejected
  const badCrc = buildZip([
    { name: "manifest.json", data: validDeflate.manifestRaw, crcOverride: 0xdeadbeef },
    { name: "cartridge.wasm", data: validDeflate.wasmBytes },
    { name: "signature.json", data: validDeflate.sigRaw },
  ]);
  await assert.rejects(() => parseCfcartZip(badCrc), /CRC-32 mismatch/);

  // Unsupported compression method (99) rejected
  const badMethod = buildZip([
    { name: "manifest.json", data: validDeflate.manifestRaw, method: 99 },
    { name: "cartridge.wasm", data: validDeflate.wasmBytes },
    { name: "signature.json", data: validDeflate.sigRaw },
  ]);
  await assert.rejects(() => parseCfcartZip(badMethod), /unsupported compression method/);
});

// ---------------------------------------------------------------------------
// 8. Static hygiene checks: 0 unsafe DOM sinks, 0 hardcoded hex colors
// ---------------------------------------------------------------------------

test("src/wasm_cartridge_host.js has zero unsafe DOM sinks and zero hardcoded hex colors", () => {
  const src = readFileSync(HOST_SRC_PATH, "utf8");

  const unsafeDomPatterns = [
    /\binnerHTML\b/,
    /\bouterHTML\b/,
    /\binsertAdjacentHTML\b/,
    /\bdocument\.write\b/,
    /\beval\s*\(/,
    /\bnew\s+Function\b/,
  ];
  for (const re of unsafeDomPatterns) {
    assert.equal(re.test(src), false, `Found forbidden unsafe sink matching ${re}`);
  }

  const hexColorRe = /#[0-9a-fA-F]{3,8}\b/g;
  const matches = src.match(hexColorRe) ?? [];
  assert.deepEqual(matches, [], `Found hardcoded hex color literals: ${matches.join(", ")}`);

  assert.equal(PALETTE_TOKEN_NAMES.length, 16);
  for (const token of PALETTE_TOKEN_NAMES) {
    assert.ok(token.startsWith("--cf-"), `Expected --cf-* CSS var, got ${token}`);
  }
});

// ---------------------------------------------------------------------------
// 9. Phase 13 Audit Remediation Regression Tests
// ---------------------------------------------------------------------------

test("instrumentWasmFuel rejects direct access to reserved __cf_fuel global and bulk memory 0xfc ops", () => {
  // Attempt to overwrite __cf_fuel (global index == originalGlobalCount == 0) via global.set
  const tamperSetWasm = buildCartridgeWasm({
    funcs: [
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(256)] },
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(16384)] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 3, locals: [], code: [0x41, ...sleb(100000), 0x24, 0x00] },
    ],
  });
  assert.throws(
    () => instrumentWasmFuel(tamperSetWasm, DEFAULT_MAX_FUEL),
    /Forbidden access to reserved fuel global/,
  );

  // Attempt to read __cf_fuel (global index == originalGlobalCount == 1) with 1 user global present
  const tamperGetWasm = buildCartridgeWasm({
    globals: [{ valType: I32, mut: 1, initBytes: [0x41, 0x00] }],
    funcs: [
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(256)] },
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(16384)] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 3, locals: [], code: [0x23, 0x01, 0x1a] },
    ],
  });
  assert.throws(
    () => instrumentWasmFuel(tamperGetWasm, DEFAULT_MAX_FUEL),
    /Forbidden access to reserved fuel global/,
  );

  // Valid access to user global 0 is still allowed
  const validGlobalWasm = buildCartridgeWasm({
    globals: [{ valType: I32, mut: 1, initBytes: [0x41, 0x00] }],
    funcs: [
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(256)] },
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(16384)] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 3, locals: [], code: [0x41, 0x01, 0x24, 0x00] },
    ],
  });
  assert.ok(instrumentWasmFuel(validGlobalWasm, DEFAULT_MAX_FUEL).byteLength > validGlobalWasm.byteLength);

  // Reject unmetered 0xfc memory.fill (sub-opcode 11)
  const memFillWasm = buildCartridgeWasm({
    funcs: [
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(256)] },
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(16384)] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 3, locals: [], code: [0x41, 0x00, 0x41, 0x00, 0x41, 0x10, 0xfc, 0x0b, 0x00] },
    ],
  });
  assert.throws(() => instrumentWasmFuel(memFillWasm, DEFAULT_MAX_FUEL), /Forbidden bulk memory/);

  // Reject unmetered 0xfc memory.copy (sub-opcode 10)
  const memCopyWasm = buildCartridgeWasm({
    funcs: [
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(256)] },
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(16384)] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 3, locals: [], code: [0x41, 0x00, 0x41, 0x00, 0x41, 0x10, 0xfc, 0x0a, 0x00, 0x00] },
    ],
  });
  assert.throws(() => instrumentWasmFuel(memCopyWasm, DEFAULT_MAX_FUEL), /Forbidden bulk memory/);
});

test("host.load() clears prior privateSlice, rngSeed, localSeat and meters cf_io_buf/cf_io_cap", async () => {
  const simpleWasm = buildCartridgeWasm();
  const host = new WasmCartridgeHost({ maxFuel: 1000 });
  assert.equal(host.localSeat, -1);

  await host.load(simpleWasm);
  const seed = new Uint8Array(48).fill(0xaa);
  const slice = utf8("PRIOR_SECRET_SLICE");
  host.setRngSeed(seed);
  host.setPrivateSlice(slice);
  host.init(4, 2);

  const prevSliceRef = host.privateSlice;
  const prevSeedRef = host.rngSeed;

  // Reloading MUST clear & zero prior privateSlice/rngSeed and reset localSeat to -1
  await host.load(simpleWasm);
  assert.equal(host.localSeat, -1);
  assert.equal(host.rngSeed, null);
  assert.equal(host.privateSlice.byteLength, 0);
  assert.equal(prevSliceRef.every((b) => b === 0), true, "Expected prior privateSlice buffer zeroed");
  assert.equal(prevSeedRef.every((b) => b === 0), true, "Expected prior rngSeed buffer zeroed");

  // Infinite loop inside cf_io_buf() must be trapped via _runTick fuel metering
  const evilIoBufWasm = buildCartridgeWasm({
    funcs: [
      { typeIdx: 2, locals: [], code: [0x03, 0x40, 0x0c, 0x00, 0x0b, 0x41, 0x00] }, // cf_io_buf loops forever
      { typeIdx: 2, locals: [], code: [0x41, ...sleb(16384)] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 1, locals: [], code: [] },
      { typeIdx: 3, locals: [], code: [] },
    ],
  });
  await assert.rejects(() => host.load(evilIoBufWasm), /fuel_exhausted/);
  assert.equal(host.loaded, false);
});

test("verifyCfcartBytes fails closed on invalid non-function verifySigFn", async () => {
  const valid = makeSignedCfcart({ method: 8 });
  for (const badFn of [true, false, "verify", 42, null, {}]) {
    await assert.rejects(
      () => verifyCfcartBytes(valid.archive, { verifySigFn: badFn }),
      /verifySigFn option must be a function/,
    );
  }
});

test("resolveThemePalette achieves WCAG AA contrast across all 7 built-in presets", () => {
  const prevGetComputedStyle = globalThis.getComputedStyle;
  try {
    for (const presetId of PRESET_ORDER) {
      const tokens = PRESETS[presetId];
      const cssVars = new Map(
        Object.entries(tokens).map(([k, v]) => [tokenToCssVar(k), v]),
      );
      globalThis.getComputedStyle = () => ({
        getPropertyValue: (name) => cssVars.get(name) ?? "",
      });
      const palette = resolveThemePalette({});
      assert.equal(palette.length, 16);

      const bg = palette[0];
      const text = palette[3];
      const danger = palette[7];
      const highlight = palette[8];
      const suitRed = palette[9];
      const suitDark = palette[10];
      const tokenBlue = palette[11];
      const tokenViolet = palette[14];
      const cardFace = palette[15];

      assert.ok(
        computeContrast(suitDark, cardFace) >= 4.5,
        `${presetId}: SUIT_DARK(${suitDark}) vs CARD_FACE(${cardFace}) < 4.5:1`,
      );
      assert.ok(
        computeContrast(suitRed, cardFace) >= 4.5,
        `${presetId}: SUIT_RED(${suitRed}) vs CARD_FACE(${cardFace}) < 4.5:1`,
      );
      assert.ok(
        computeContrast(text, bg) >= 4.5,
        `${presetId}: TEXT(${text}) vs BG(${bg}) < 4.5:1`,
      );
      assert.ok(
        computeContrast(danger, bg) >= 4.5,
        `${presetId}: DANGER(${danger}) vs BG(${bg}) < 4.5:1`,
      );
      assert.ok(
        computeContrast(highlight, bg) >= 4.5,
        `${presetId}: HIGHLIGHT(${highlight}) vs BG(${bg}) < 4.5:1`,
      );
      assert.ok(
        computeContrast(cardFace, tokenBlue) >= 4.5,
        `${presetId}: CARD_FACE(${cardFace}) vs TOKEN_BLUE(${tokenBlue}) < 4.5:1`,
      );
      assert.ok(
        computeContrast(cardFace, tokenViolet) >= 4.5,
        `${presetId}: CARD_FACE(${cardFace}) vs TOKEN_VIOLET(${tokenViolet}) < 4.5:1`,
      );
      assert.notEqual(
        tokenBlue.toLowerCase(),
        palette[5].toLowerCase(),
        `${presetId}: TOKEN_BLUE must be distinct from ACCENT`,
      );
    }
  } finally {
    globalThis.getComputedStyle = prevGetComputedStyle;
  }
});
