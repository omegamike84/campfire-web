/**
 * Offline ISO/IEC 18004 QR Code SVG encoder (Byte mode 0100, ECC Level M, Versions 1..10).
 * Zero external dependencies, zero network requests, zero HTML/DOM APIs.
 */

// ISO/IEC 18004 Tables 1, 7, 9 — Versions 1..10, ECC Level M, Byte mode.
const VERSION_SPECS = [
  { version: 1, ecPerBlock: 10, g1Blocks: 1, g1DataCw: 16, g2Blocks: 0, g2DataCw: 0, maxBytes: 14 },
  { version: 2, ecPerBlock: 16, g1Blocks: 1, g1DataCw: 28, g2Blocks: 0, g2DataCw: 0, maxBytes: 26 },
  { version: 3, ecPerBlock: 26, g1Blocks: 1, g1DataCw: 44, g2Blocks: 0, g2DataCw: 0, maxBytes: 42 },
  { version: 4, ecPerBlock: 18, g1Blocks: 2, g1DataCw: 32, g2Blocks: 0, g2DataCw: 0, maxBytes: 62 },
  { version: 5, ecPerBlock: 24, g1Blocks: 2, g1DataCw: 43, g2Blocks: 0, g2DataCw: 0, maxBytes: 84 },
  { version: 6, ecPerBlock: 16, g1Blocks: 4, g1DataCw: 27, g2Blocks: 0, g2DataCw: 0, maxBytes: 106 },
  { version: 7, ecPerBlock: 18, g1Blocks: 4, g1DataCw: 31, g2Blocks: 0, g2DataCw: 0, maxBytes: 122 },
  { version: 8, ecPerBlock: 22, g1Blocks: 2, g1DataCw: 38, g2Blocks: 2, g2DataCw: 39, maxBytes: 152 },
  { version: 9, ecPerBlock: 22, g1Blocks: 3, g1DataCw: 36, g2Blocks: 2, g2DataCw: 37, maxBytes: 180 },
  { version: 10, ecPerBlock: 26, g1Blocks: 4, g1DataCw: 43, g2Blocks: 1, g2DataCw: 44, maxBytes: 213 },
];

export const MAX_QR_BYTE_LENGTH = 213;

// ISO/IEC 18004 Annex E Table E.1 — Alignment pattern center coordinates.
const ALIGNMENT_COORDS = [
  [],
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
];

// ECC Level M indicator in 5-bit format data (Table 12: L=01, M=00, Q=11, H=10).
const ECC_M_FORMAT_BITS = 0b00;
const FORMAT_MASK = 0x5412;
const FORMAT_BCH_POLY = 0x537;
const VERSION_BCH_POLY = 0x1f25;

// GF(256) log/exp tables for primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) {
      x ^= 0x11d;
    }
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i += 1) {
    const next = new Uint8Array(poly.length + 1);
    const root = GF_EXP[i];
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  return poly;
}

function rsComputeEc(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i += 1) {
    const factor = data[i] ^ rem[0];
    for (let j = 0; j < ecCount - 1; j += 1) {
      rem[j] = rem[j + 1] ^ gfMul(gen[j + 1], factor);
    }
    rem[ecCount - 1] = gfMul(gen[ecCount], factor);
  }
  return rem;
}

function computeFormatInfo(maskPattern) {
  const data = (ECC_M_FORMAT_BITS << 3) | (maskPattern & 0x07);
  let rem = data << 10;
  for (let bit = 14; bit >= 10; bit -= 1) {
    if ((rem & (1 << bit)) !== 0) {
      rem ^= FORMAT_BCH_POLY << (bit - 10);
    }
  }
  return (((data << 10) | rem) ^ FORMAT_MASK) & 0x7fff;
}

function computeVersionInfo(version) {
  let rem = version << 12;
  for (let bit = 17; bit >= 12; bit -= 1) {
    if ((rem & (1 << bit)) !== 0) {
      rem ^= VERSION_BCH_POLY << (bit - 12);
    }
  }
  return ((version << 12) | rem) & 0x3ffff;
}

function selectVersion(byteLength) {
  for (const spec of VERSION_SPECS) {
    if (byteLength <= spec.maxBytes) return spec;
  }
  throw new Error(
    `QR code input exceeds maximum capacity of ${MAX_QR_BYTE_LENGTH} UTF-8 bytes (Version 10, ECC M); got ${byteLength} bytes.`,
  );
}

function buildDataCodewords(bytes, spec) {
  const totalDataCw = spec.g1Blocks * spec.g1DataCw + spec.g2Blocks * spec.g2DataCw;
  const totalBits = totalDataCw * 8;
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i -= 1) {
      bits.push((val >>> i) & 1);
    }
  };

  // Byte mode indicator (0100) + character count indicator (8 bits V1-9, 16 bits V10).
  pushBits(0b0100, 4);
  const countBits = spec.version <= 9 ? 8 : 16;
  pushBits(bytes.length, countBits);
  for (let i = 0; i < bytes.length; i += 1) {
    pushBits(bytes[i], 8);
  }

  // Terminator (up to 4 zero bits).
  const terminatorLen = Math.min(4, totalBits - bits.length);
  for (let i = 0; i < terminatorLen; i += 1) {
    bits.push(0);
  }
  // Pad to byte boundary.
  while (bits.length % 8 !== 0) {
    bits.push(0);
  }

  const codewords = new Uint8Array(totalDataCw);
  const byteCount = bits.length / 8;
  for (let i = 0; i < byteCount; i += 1) {
    let b = 0;
    for (let j = 0; j < 8; j += 1) {
      b = (b << 1) | bits[i * 8 + j];
    }
    codewords[i] = b;
  }

  // Alternating pad bytes 0xEC, 0x11.
  let padIdx = 0;
  for (let i = byteCount; i < totalDataCw; i += 1) {
    codewords[i] = padIdx % 2 === 0 ? 0xec : 0x11;
    padIdx += 1;
  }
  return codewords;
}

function buildInterleavedCodewords(dataCodewords, spec) {
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;

  for (let i = 0; i < spec.g1Blocks; i += 1) {
    const block = dataCodewords.slice(offset, offset + spec.g1DataCw);
    offset += spec.g1DataCw;
    dataBlocks.push(block);
    ecBlocks.push(rsComputeEc(block, spec.ecPerBlock));
  }
  for (let i = 0; i < spec.g2Blocks; i += 1) {
    const block = dataCodewords.slice(offset, offset + spec.g2DataCw);
    offset += spec.g2DataCw;
    dataBlocks.push(block);
    ecBlocks.push(rsComputeEc(block, spec.ecPerBlock));
  }

  const maxDataLen = Math.max(spec.g1DataCw, spec.g2DataCw);
  const totalBlocks = spec.g1Blocks + spec.g2Blocks;
  const result = new Uint8Array(dataCodewords.length + totalBlocks * spec.ecPerBlock);
  let pos = 0;

  for (let i = 0; i < maxDataLen; i += 1) {
    for (let b = 0; b < totalBlocks; b += 1) {
      if (i < dataBlocks[b].length) {
        result[pos++] = dataBlocks[b][i];
      }
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i += 1) {
    for (let b = 0; b < totalBlocks; b += 1) {
      result[pos++] = ecBlocks[b][i];
    }
  }
  return result;
}

function createMatrix(size) {
  return Array.from({ length: size }, () => Array(size).fill(false));
}

function setFunctionModule(modules, isFunction, r, c, dark) {
  modules[r][c] = dark;
  isFunction[r][c] = true;
}

function placeFinderWithSeparator(modules, isFunction, size, topRow, leftCol) {
  for (let dr = -1; dr <= 7; dr += 1) {
    for (let dc = -1; dc <= 7; dc += 1) {
      const r = topRow + dr;
      const c = leftCol + dc;
      if (r < 0 || r >= size || c < 0 || c >= size) continue;
      const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const dark =
        inOuter &&
        (dr === 0 ||
          dr === 6 ||
          dc === 0 ||
          dc === 6 ||
          (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
      setFunctionModule(modules, isFunction, r, c, dark);
    }
  }
}

function placeAlignmentPattern(modules, isFunction, centerRow, centerCol) {
  for (let dr = -2; dr <= 2; dr += 1) {
    for (let dc = -2; dc <= 2; dc += 1) {
      const dist = Math.max(Math.abs(dr), Math.abs(dc));
      setFunctionModule(modules, isFunction, centerRow + dr, centerCol + dc, dist !== 1);
    }
  }
}

function reserveFormatInfo(modules, isFunction, size) {
  for (let i = 0; i <= 8; i += 1) {
    if (i !== 6) {
      setFunctionModule(modules, isFunction, 8, i, false);
      setFunctionModule(modules, isFunction, i, 8, false);
    }
  }
  for (let i = 0; i < 8; i += 1) {
    setFunctionModule(modules, isFunction, 8, size - 1 - i, false);
  }
  for (let i = 0; i < 7; i += 1) {
    setFunctionModule(modules, isFunction, size - 1 - i, 8, false);
  }
}

function writeFormatInfo(modules, size, maskPattern) {
  const format = computeFormatInfo(maskPattern);
  const bit = (idx) => ((format >>> idx) & 1) === 1;

  // Copy 1 around top-left finder (ISO/IEC 18004 Figure 25: MSB=14 -> LSB=0).
  modules[8][0] = bit(14);
  modules[8][1] = bit(13);
  modules[8][2] = bit(12);
  modules[8][3] = bit(11);
  modules[8][4] = bit(10);
  modules[8][5] = bit(9);
  modules[8][7] = bit(8);
  modules[8][8] = bit(7);
  modules[7][8] = bit(6);
  modules[5][8] = bit(5);
  modules[4][8] = bit(4);
  modules[3][8] = bit(3);
  modules[2][8] = bit(2);
  modules[1][8] = bit(1);
  modules[0][8] = bit(0);

  // Copy 2: bottom-left vertical (bits 14..8) and top-right horizontal (bits 7..0).
  for (let i = 0; i < 7; i += 1) {
    modules[size - 1 - i][8] = bit(14 - i);
  }
  for (let i = 0; i < 8; i += 1) {
    modules[8][size - 8 + i] = bit(7 - i);
  }
}

function writeVersionInfo(modules, isFunction, size, version) {
  if (version < 7) return;
  const info = computeVersionInfo(version);
  for (let i = 0; i < 18; i += 1) {
    const dark = ((info >>> i) & 1) === 1;
    const a = size - 11 + (i % 3);
    const b = Math.floor(i / 3);
    setFunctionModule(modules, isFunction, a, b, dark);
    setFunctionModule(modules, isFunction, b, a, dark);
  }
}

function placeDataBits(modules, isFunction, size, codewords) {
  const totalBits = codewords.length * 8;
  let bitIdx = 0;
  let upward = true;

  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5; // Skip vertical timing column.
    for (let step = 0; step < size; step += 1) {
      const r = upward ? size - 1 - step : step;
      for (let j = 0; j < 2; j += 1) {
        const c = right - j;
        if (isFunction[r][c]) continue;
        let dark = false;
        if (bitIdx < totalBits) {
          const byte = codewords[bitIdx >>> 3];
          dark = ((byte >>> (7 - (bitIdx & 7))) & 1) === 1;
          bitIdx += 1;
        }
        modules[r][c] = dark;
      }
    }
    upward = !upward;
  }
}

function shouldFlipMask(mask, r, c) {
  switch (mask) {
    case 0:
      return (r + c) % 2 === 0;
    case 1:
      return r % 2 === 0;
    case 2:
      return c % 3 === 0;
    case 3:
      return (r + c) % 3 === 0;
    case 4:
      return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5:
      return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6:
      return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7:
      return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default:
      return false;
  }
}

function applyMask(base, isFunction, size, mask) {
  const masked = createMatrix(size);
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      masked[r][c] = !isFunction[r][c] && shouldFlipMask(mask, r, c) ? !base[r][c] : base[r][c];
    }
  }
  return masked;
}

function countFinderLikePatterns(line) {
  let hits = 0;
  const n = line.length;
  for (let i = 0; i <= n - 11; i += 1) {
    const patA =
      line[i] &&
      !line[i + 1] &&
      line[i + 2] &&
      line[i + 3] &&
      line[i + 4] &&
      !line[i + 5] &&
      line[i + 6] &&
      !line[i + 7] &&
      !line[i + 8] &&
      !line[i + 9] &&
      !line[i + 10];
    const patB =
      !line[i] &&
      !line[i + 1] &&
      !line[i + 2] &&
      !line[i + 3] &&
      line[i + 4] &&
      !line[i + 5] &&
      line[i + 6] &&
      line[i + 7] &&
      line[i + 8] &&
      !line[i + 9] &&
      line[i + 10];
    if (patA || patB) hits += 1;
  }
  return hits;
}

function evaluatePenalty(modules, size) {
  let penalty = 0;

  // Rule 1: 5+ consecutive same-color modules in rows and columns.
  for (let r = 0; r < size; r += 1) {
    let runLen = 1;
    for (let c = 1; c < size; c += 1) {
      if (modules[r][c] === modules[r][c - 1]) {
        runLen += 1;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }
  for (let c = 0; c < size; c += 1) {
    let runLen = 1;
    for (let r = 1; r < size; r += 1) {
      if (modules[r][c] === modules[r - 1][c]) {
        runLen += 1;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }

  // Rule 2: 2x2 blocks of the same color.
  for (let r = 0; r < size - 1; r += 1) {
    for (let c = 0; c < size - 1; c += 1) {
      const v = modules[r][c];
      if (modules[r][c + 1] === v && modules[r + 1][c] === v && modules[r + 1][c + 1] === v) {
        penalty += 3;
      }
    }
  }

  // Rule 3: Finder-like 1:1:3:1:1 patterns preceded or followed by 4 light modules.
  const colLine = Array(size).fill(false);
  for (let r = 0; r < size; r += 1) {
    penalty += countFinderLikePatterns(modules[r]) * 40;
  }
  for (let c = 0; c < size; c += 1) {
    for (let r = 0; r < size; r += 1) {
      colLine[r] = modules[r][c];
    }
    penalty += countFinderLikePatterns(colLine) * 40;
  }

  // Rule 4: Dark/light balance.
  let darkCount = 0;
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (modules[r][c]) darkCount += 1;
    }
  }
  const total = size * size;
  const pct = (darkCount * 100) / total;
  const prev5 = Math.floor(pct / 5) * 5;
  const next5 = prev5 + 5;
  const k = Math.min(Math.abs(prev5 - 50) / 5, Math.abs(next5 - 50) / 5);
  penalty += k * 10;

  return penalty;
}

export function encodeQrMatrix(text) {
  if (typeof text !== "string" || text.length === 0) {
    throw new Error("QR code input must be a non-empty string.");
  }
  const bytes = new TextEncoder().encode(text);
  if (bytes.length === 0) {
    throw new Error("QR code input must encode to at least 1 UTF-8 byte.");
  }
  const spec = selectVersion(bytes.length);
  const version = spec.version;
  const size = 21 + 4 * (version - 1);

  const dataCw = buildDataCodewords(bytes, spec);
  const interleaved = buildInterleavedCodewords(dataCw, spec);

  const modules = createMatrix(size);
  const isFunction = createMatrix(size);

  // Finder patterns + white separators.
  placeFinderWithSeparator(modules, isFunction, size, 0, 0);
  placeFinderWithSeparator(modules, isFunction, size, 0, size - 7);
  placeFinderWithSeparator(modules, isFunction, size, size - 7, 0);

  // Alignment patterns (skipping overlaps with finder regions).
  const coords = ALIGNMENT_COORDS[version];
  for (let i = 0; i < coords.length; i += 1) {
    for (let j = 0; j < coords.length; j += 1) {
      const r = coords[i];
      const c = coords[j];
      const overlapsTopLeft = r <= 8 && c <= 8;
      const overlapsTopRight = r <= 8 && c >= size - 9;
      const overlapsBottomLeft = r >= size - 9 && c <= 8;
      if (overlapsTopLeft || overlapsTopRight || overlapsBottomLeft) continue;
      placeAlignmentPattern(modules, isFunction, r, c);
    }
  }

  // Timing patterns.
  for (let i = 8; i < size - 8; i += 1) {
    const dark = i % 2 === 0;
    if (!isFunction[6][i]) setFunctionModule(modules, isFunction, 6, i, dark);
    if (!isFunction[i][6]) setFunctionModule(modules, isFunction, i, 6, dark);
  }

  // Dark module (always at row 4*version + 9, col 8).
  setFunctionModule(modules, isFunction, 4 * version + 9, 8, true);

  // Reserve format info and write version info (V7..V10).
  reserveFormatInfo(modules, isFunction, size);
  writeVersionInfo(modules, isFunction, size, version);

  // Place interleaved data + EC bits.
  placeDataBits(modules, isFunction, size, interleaved);

  // Choose mask pattern with lowest ISO/IEC 18004 penalty score.
  let bestModules = modules;
  let bestPenalty = Infinity;
  for (let mask = 0; mask < 8; mask += 1) {
    const candidate = applyMask(modules, isFunction, size, mask);
    writeFormatInfo(candidate, size, mask);
    const penalty = evaluatePenalty(candidate, size);
    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestModules = candidate;
    }
  }

  return { size, version, modules: bestModules };
}

export function qrToSvgPath(text, quietZone = 4) {
  const qz = Number.isFinite(quietZone) ? Math.max(0, Math.floor(quietZone)) : 4;
  const { size, version, modules } = encodeQrMatrix(text);
  const parts = [];

  for (let r = 0; r < size; r += 1) {
    const row = modules[r];
    let c = 0;
    while (c < size) {
      if (!row[c]) {
        c += 1;
        continue;
      }
      const start = c;
      while (c < size && row[c]) {
        c += 1;
      }
      const len = c - start;
      parts.push(`M${start + qz} ${r + qz}h${len}v1h-${len}z`);
    }
  }

  return {
    viewBoxSize: size + qz * 2,
    size,
    version,
    pathData: parts.join(""),
  };
}
