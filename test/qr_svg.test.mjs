import assert from "node:assert/strict";
import test from "node:test";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { encodeQrMatrix, MAX_QR_BYTE_LENGTH, qrToSvgPath } from "../src/qr_svg.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");

const SAMPLE_OTPAUTH_URI =
  "otpauth://totp/Campfire:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Campfire";

function assertFinderAt(modules, topRow, leftCol, label) {
  for (let dr = 0; dr < 7; dr += 1) {
    for (let dc = 0; dc < 7; dc += 1) {
      const expected =
        dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4);
      assert.equal(
        modules[topRow + dr][leftCol + dc],
        expected,
        `${label} finder mismatch at (${dr}, ${dc})`,
      );
    }
  }
}

function assertQrInvariants(text) {
  const mat = encodeQrMatrix(text);
  const expectedSize = 21 + 4 * (mat.version - 1);
  assert.equal(mat.size, expectedSize);
  assert.equal(mat.modules.length, expectedSize);
  for (const row of mat.modules) {
    assert.equal(row.length, expectedSize);
  }

  // 3 Finder patterns (7x7).
  assertFinderAt(mat.modules, 0, 0, "top-left");
  assertFinderAt(mat.modules, 0, mat.size - 7, "top-right");
  assertFinderAt(mat.modules, mat.size - 7, 0, "bottom-left");

  // White separators around all 3 finders.
  for (let i = 0; i < 8; i += 1) {
    assert.equal(mat.modules[7][i], false, `TL bottom separator (${i})`);
    assert.equal(mat.modules[i][7], false, `TL right separator (${i})`);
    assert.equal(mat.modules[7][mat.size - 1 - i], false, `TR bottom separator (${i})`);
    assert.equal(mat.modules[i][mat.size - 8], false, `TR left separator (${i})`);
    assert.equal(mat.modules[mat.size - 8][i], false, `BL top separator (${i})`);
    assert.equal(mat.modules[mat.size - 1 - i][7], false, `BL right separator (${i})`);
  }

  // Timing patterns (alternating dark/light starting dark at index 8).
  for (let i = 8; i < mat.size - 8; i += 1) {
    const expected = i % 2 === 0;
    assert.equal(mat.modules[6][i], expected, `horizontal timing at col ${i}`);
    assert.equal(mat.modules[i][6], expected, `vertical timing at row ${i}`);
  }

  // Dark module at (4*version + 9, 8).
  assert.equal(mat.modules[4 * mat.version + 9][8], true, "dark module must be true");
  return mat;
}

test("encodes realistic otpauth://totp URI with valid ISO/IEC 18004 geometry", () => {
  const mat = assertQrInvariants(SAMPLE_OTPAUTH_URI);
  assert.equal(mat.version, 5);
  assert.equal(mat.size, 37);

  const mat2 = encodeQrMatrix(SAMPLE_OTPAUTH_URI);
  assert.deepEqual(mat2, mat);
});

test("encodes Versions 1 through 10 including Version Info (V7-V10)", () => {
  const lengths = [1, 14, 15, 26, 27, 42, 43, 62, 63, 84, 85, 106, 107, 122, 123, 152, 153, 180, 181, 213];
  for (const len of lengths) {
    const mat = assertQrInvariants("A".repeat(len));
    assert.ok(mat.version >= 1 && mat.version <= 10);
  }
  const v7 = assertQrInvariants("B".repeat(110));
  assert.equal(v7.version, 7);
  // ISO/IEC 18004 Annex D Version 7 version info = 0x07C94.
  assert.equal(v7.modules[v7.size - 11][0], false);
  assert.equal(v7.modules[v7.size - 9][0], true);
  assert.equal(v7.modules[0][v7.size - 9], true);
});

test("qrToSvgPath applies quiet zone, emits safe path commands, and avoids innerHTML", async () => {
  const svg = qrToSvgPath(SAMPLE_OTPAUTH_URI, 4);
  assert.equal(svg.viewBoxSize, svg.size + 8);
  assert.match(svg.pathData, /^(M\d+ \d+h\d+v1h-\d+z)+$/);

  const payload = "otpauth://totp/<script>alert(1)</script>?secret=JBSWY3DPEHPK3PXP";
  const injected = qrToSvgPath(payload, 2);
  assert.equal(injected.viewBoxSize, injected.size + 4);
  assert.match(injected.pathData, /^(M\d+ \d+h\d+v1h-\d+z)+$/);
  assert.equal(injected.pathData.includes("<"), false);

  const src = await readFile(path.join(WEB_ROOT, "src/qr_svg.js"), "utf8");
  assert.equal(src.includes("innerHTML"), false);
  assert.equal(src.includes("outerHTML"), false);
  assert.equal(src.includes("document.write"), false);
});

test("rejects empty and oversized (>213 UTF-8 bytes) inputs", () => {
  assert.throws(() => encodeQrMatrix(""), /non-empty/i);
  assert.throws(() => qrToSvgPath(""), /non-empty/i);
  assert.throws(() => encodeQrMatrix("x".repeat(MAX_QR_BYTE_LENGTH + 1)), /213/);
  assert.throws(() => encodeQrMatrix("€".repeat(72)), /213/);
});
