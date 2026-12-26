/**
 * Client-side HTML5 canvas circular avatar crop & resize (256x256 PNG/WebP).
 * Redrawing onto a fresh canvas strips all EXIF / GPS / camera metadata.
 */

import { toBase64 } from "./crypto.js";

export const AVATAR_SIZE = 256;
export const AVATAR_MAX_BYTES = 256 * 1024;
export const AVATAR_MAX_INPUT_BYTES = 10 * 1024 * 1024;
export const AVATAR_MAX_DIMENSION = 4096;
export const AVATAR_MAX_PIXELS = 4096 * 4096;
const ALLOWED_INPUT_MIME = new Set(["image/png", "image/jpeg", "image/webp"]);
const ALLOWED_MIME = new Set(["image/webp", "image/png"]);
const HEADER_PROBE_BYTES = 256 * 1024;

function toUint8Array(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new TypeError("Expected Uint8Array or ArrayBuffer for image header inspection.");
}

function readAscii(bytes, start, length) {
  if (start + length > bytes.length) return "";
  let out = "";
  for (let i = 0; i < length; i += 1) {
    out += String.fromCharCode(bytes[start + i]);
  }
  return out;
}

/**
 * Pure binary header dimension parser for PNG (IHDR), JPEG (SOF0-SOF3),
 * WebP (VP8 / VP8L / VP8X), and GIF (GIF87a / GIF89a).
 * Runs without DOM / Image decoding to block decompression bombs before decode.
 */
export function parseImageHeaderDimensions(input) {
  const bytes = toUint8Array(input);
  if (bytes.length < 10) {
    throw new Error("Image header is truncated or too short.");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  // PNG: 8-byte signature + IHDR chunk (length 13, width uint32 BE, height uint32 BE)
  if (
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    if (bytes.length < 24) {
      throw new Error("Truncated PNG IHDR header.");
    }
    const chunkLen = view.getUint32(8, false);
    const chunkType = readAscii(bytes, 12, 4);
    if (chunkType !== "IHDR" || chunkLen !== 13) {
      throw new Error("Invalid PNG header: missing IHDR chunk.");
    }
    return {
      format: "png",
      width: view.getUint32(16, false),
      height: view.getUint32(20, false),
    };
  }

  // GIF: "GIF87a" or "GIF89a" + width uint16 LE + height uint16 LE
  const gifSig = readAscii(bytes, 0, 6);
  if (gifSig === "GIF87a" || gifSig === "GIF89a") {
    return {
      format: "gif",
      width: view.getUint16(6, true),
      height: view.getUint16(8, true),
    };
  }

  // WebP: RIFF....WEBP followed by VP8X, VP8L, or "VP8 "
  if (readAscii(bytes, 0, 4) === "RIFF" && bytes.length >= 12 && readAscii(bytes, 8, 4) === "WEBP") {
    if (bytes.length < 20) {
      throw new Error("Truncated WebP header.");
    }
    const chunkType = readAscii(bytes, 12, 4);
    const chunkSize = view.getUint32(16, true);
    if (chunkType === "VP8X") {
      if (chunkSize < 10 || bytes.length < 30) {
        throw new Error("Truncated WebP VP8X header.");
      }
      const width = 1 + (bytes[24] | (bytes[25] << 8) | (bytes[26] << 16));
      const height = 1 + (bytes[27] | (bytes[28] << 8) | (bytes[29] << 16));
      return { format: "webp", width, height };
    }
    if (chunkType === "VP8L") {
      if (chunkSize < 5 || bytes.length < 25) {
        throw new Error("Truncated WebP VP8L header.");
      }
      if (bytes[20] !== 0x2f) {
        throw new Error("Invalid WebP VP8L signature byte.");
      }
      const bits = view.getUint32(21, true);
      const width = (bits & 0x3fff) + 1;
      const height = ((bits >>> 14) & 0x3fff) + 1;
      return { format: "webp", width, height };
    }
    if (chunkType === "VP8 ") {
      if (chunkSize < 10 || bytes.length < 30) {
        throw new Error("Truncated WebP VP8 header.");
      }
      if (bytes[23] !== 0x9d || bytes[24] !== 0x01 || bytes[25] !== 0x2a) {
        throw new Error("Invalid WebP VP8 frame start code.");
      }
      const width = view.getUint16(26, true) & 0x3fff;
      const height = view.getUint16(28, true) & 0x3fff;
      return { format: "webp", width, height };
    }
    throw new Error(`Unsupported or corrupt WebP chunk "${chunkType}".`);
  }

  // JPEG: SOI (0xFF 0xD8), scan markers for SOF0..SOF3 (0xC0..0xC3)
  if (bytes[0] === 0xff && bytes[1] === 0xd8) {
    let offset = 2;
    while (offset < bytes.length) {
      if (bytes[offset] !== 0xff) {
        throw new Error("Corrupt JPEG marker stream.");
      }
      while (offset < bytes.length && bytes[offset] === 0xff) {
        offset += 1;
      }
      if (offset >= bytes.length) {
        throw new Error("Truncated JPEG marker header.");
      }
      const marker = bytes[offset];
      offset += 1;
      if (marker === 0xd9 || marker === 0xda) {
        throw new Error("JPEG header missing SOF frame dimensions.");
      }
      // Standalone markers without length field (RST0..RST7, TEM, SOI).
      if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01 || marker === 0xd8) {
        continue;
      }
      if (offset + 2 > bytes.length) {
        throw new Error("Truncated JPEG segment length.");
      }
      const segLen = view.getUint16(offset, false);
      if (segLen < 2 || offset + segLen > bytes.length) {
        throw new Error("Truncated or invalid JPEG segment.");
      }
      if (marker === 0xc0 || marker === 0xc1 || marker === 0xc2 || marker === 0xc3) {
        if (segLen < 7) {
          throw new Error("Truncated JPEG SOF frame header.");
        }
        const height = view.getUint16(offset + 3, false);
        const width = view.getUint16(offset + 5, false);
        return { format: "jpeg", width, height };
      }
      offset += segLen;
    }
    throw new Error("Truncated JPEG header: SOF marker not found.");
  }

  throw new Error("Unsupported or corrupt image header signature.");
}

/**
 * Inspect image header dimensions and reject zero/corrupt dimensions or
 * decompression bombs (> 4096x4096 or > 16_777_216 total pixels).
 */
export function validateImageHeaderDimensions(
  input,
  {
    maxWidth = AVATAR_MAX_DIMENSION,
    maxHeight = AVATAR_MAX_DIMENSION,
    maxPixels = AVATAR_MAX_PIXELS,
  } = {},
) {
  const { format, width, height } = parseImageHeaderDimensions(input);
  if (!Number.isInteger(width) || !Number.isInteger(height) || width <= 0 || height <= 0) {
    throw new Error("Image header has zero or invalid dimensions.");
  }
  if (width > maxWidth || height > maxHeight) {
    throw new Error(`Image dimensions ${width}x${height} exceed maximum ${maxWidth}x${maxHeight}.`);
  }
  if (width * height > maxPixels) {
    throw new Error(`Image exceeds maximum pixel count (${maxPixels}).`);
  }
  return { format, width, height };
}

export function computeSquareCropRect(srcWidth, srcHeight) {
  const side = Math.min(srcWidth, srcHeight);
  const sx = Math.max(0, Math.floor((srcWidth - side) / 2));
  const sy = Math.max(0, Math.floor((srcHeight - side) / 2));
  return { sx, sy, side };
}

function drawCircularCrop(img, srcW, srcH, targetSize) {
  const canvas = document.createElement("canvas");
  canvas.width = targetSize;
  canvas.height = targetSize;
  const ctx = canvas.getContext("2d");
  if (!ctx) {
    throw new Error("HTML5 2D canvas context unavailable.");
  }

  // Circular clip mask so avatar previews and encoded pixels are cleanly rounded.
  ctx.clearRect(0, 0, targetSize, targetSize);
  ctx.save();
  ctx.beginPath();
  ctx.arc(targetSize / 2, targetSize / 2, targetSize / 2, 0, Math.PI * 2);
  ctx.closePath();
  ctx.clip();

  const { sx, sy, side } = computeSquareCropRect(srcW, srcH);
  ctx.drawImage(img, sx, sy, side, side, 0, 0, targetSize, targetSize);
  ctx.restore();
  return canvas;
}

function loadImageFromFile(file) {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      URL.revokeObjectURL(url);
      resolve(img);
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error("Could not decode image file."));
    };
    img.src = url;
  });
}

function canvasToBlob(canvas, mime, quality) {
  return new Promise((resolve, reject) => {
    canvas.toBlob(
      (blob) => {
        if (!blob) reject(new Error("Canvas encoding failed."));
        else resolve(blob);
      },
      mime,
      quality,
    );
  });
}

/**
 * Crop & resize an uploaded image File/Blob to a circular 256x256 WebP/PNG avatar.
 * Redraws raw pixels onto a new canvas so all EXIF/GPS chunks are stripped.
 */
export async function cropAvatarToCircularData(file, { size = AVATAR_SIZE, preferredMime = "image/webp" } = {}) {
  if (!file) throw new Error("No image file provided.");
  if (typeof file.size !== "number" || file.size <= 0 || file.size > AVATAR_MAX_INPUT_BYTES) {
    throw new Error(`Avatar input file must be between 1 byte and ${AVATAR_MAX_INPUT_BYTES} bytes.`);
  }
  if (!ALLOWED_INPUT_MIME.has(file.type)) {
    throw new Error(`Unsupported avatar MIME type "${file.type || "unknown"}". Allowed: image/png, image/jpeg, image/webp.`);
  }

  let outSize = Math.max(16, Math.min(AVATAR_SIZE, Math.floor(size)));
  const mime = ALLOWED_MIME.has(preferredMime) ? preferredMime : "image/png";

  // Inspect header dimensions BEFORE creating new Image() to block decompression bombs.
  const probeSlice =
    typeof file.slice === "function" ? file.slice(0, HEADER_PROBE_BYTES) : file;
  let headerBytes = new Uint8Array(await probeSlice.arrayBuffer());
  let headerDims;
  try {
    headerDims = validateImageHeaderDimensions(headerBytes);
  } catch (err) {
    // Large JPEG EXIF/ICC segments may push SOF past the initial probe window.
    const hasJpegMagic =
      headerBytes.length >= 2 && headerBytes[0] === 0xff && headerBytes[1] === 0xd8;
    if (
      hasJpegMagic &&
      file.type === "image/jpeg" &&
      file.size > HEADER_PROBE_BYTES &&
      /truncated/i.test(String(err?.message || ""))
    ) {
      headerBytes = new Uint8Array(await file.arrayBuffer());
      headerDims = validateImageHeaderDimensions(headerBytes);
    } else {
      throw err;
    }
  }
  if (!headerDims.width || !headerDims.height) {
    throw new Error("Image header has zero dimensions.");
  }

  const img = await loadImageFromFile(file);
  const srcW = img.naturalWidth || img.width;
  const srcH = img.naturalHeight || img.height;
  if (!srcW || !srcH) {
    throw new Error("Image has zero dimensions.");
  }
  if (srcW > AVATAR_MAX_DIMENSION || srcH > AVATAR_MAX_DIMENSION || srcW * srcH > AVATAR_MAX_PIXELS) {
    throw new Error(`Image exceeds maximum pixel count (${AVATAR_MAX_PIXELS}).`);
  }

  let canvas = drawCircularCrop(img, srcW, srcH, outSize);
  let blob = await canvasToBlob(canvas, mime, 0.88);
  let finalMime = blob.type || mime;
  if (blob.size > AVATAR_MAX_BYTES && finalMime === "image/webp") {
    blob = await canvasToBlob(canvas, "image/webp", 0.5);
  }
  if (blob.size > AVATAR_MAX_BYTES && outSize > 64) {
    outSize = Math.max(64, Math.floor(outSize / 2));
    canvas = drawCircularCrop(img, srcW, srcH, outSize);
    blob = await canvasToBlob(canvas, "image/webp", 0.5);
    finalMime = blob.type || "image/webp";
  }
  if (blob.size > AVATAR_MAX_BYTES) {
    blob = await canvasToBlob(canvas, "image/png", 1.0);
    finalMime = blob.type || "image/png";
  }
  if (blob.size > AVATAR_MAX_BYTES) {
    throw new Error(`Avatar exceeds ${AVATAR_MAX_BYTES} bytes after compression.`);
  }

  const bytes = new Uint8Array(await blob.arrayBuffer());
  return {
    blob,
    base64: toBase64(bytes),
    mime: finalMime,
    sizeBytes: bytes.byteLength,
    width: outSize,
    height: outSize,
  };
}
