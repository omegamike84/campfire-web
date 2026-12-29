/**
 * Campfire Web image, EXIF, attachment, and trace media helpers.
 * Layer 1 — pure helpers.
 * Zero external dependencies — pure ES module extracted from app.js.
 */

import { sanitizePeerDomain } from "./app_domain_models.js";

export const TRACE_SAFE_IMAGE_MIMES = new Set(["image/png", "image/webp"]);

export const TRACE_SAFE_AUDIO_CODECS = new Map([
  ["opus", "audio/webm;codecs=opus"],
  ["ogg", "audio/ogg;codecs=opus"],
  ["webm", "audio/webm"],
  ["mp3", "audio/mpeg"],
  ["mpeg", "audio/mpeg"],
  ["wav", "audio/wav"],
  ["aac", "audio/aac"],
  ["mp4", "audio/mp4"],
  ["audio/ogg", "audio/ogg"],
  ["audio/webm", "audio/webm"],
  ["audio/mpeg", "audio/mpeg"],
  ["audio/wav", "audio/wav"],
  ["audio/mp4", "audio/mp4"],
]);

export function resolveTraceAudioMime(codec) {
  const key = String(codec ?? "").trim().toLowerCase();
  return TRACE_SAFE_AUDIO_CODECS.get(key) ?? "audio/webm";
}

export async function stripImageExifToBytes(
  fileOrBlob,
  { maxDimension = 1600, mime = "image/webp", quality = 0.85 } = {},
) {
  if (!fileOrBlob || typeof createImageBitmap !== "function" || typeof document === "undefined") {
    throw new Error("Canvas image re-encoding is unavailable in this environment (cannot strip EXIF).");
  }
  const safeMime = TRACE_SAFE_IMAGE_MIMES.has(mime) ? mime : "image/webp";
  // Pre-decode header pixel-bomb guard (<= 4096x4096 / 16M px) before createImageBitmap.
  if (typeof fileOrBlob.arrayBuffer === "function") {
    const hdrBuf = new Uint8Array(await fileOrBlob.slice(0, Math.min(fileOrBlob.size ?? 65536, 65536)).arrayBuffer());
    const dv = new DataView(hdrBuf.buffer, hdrBuf.byteOffset, hdrBuf.byteLength);
    let w = 0;
    let h = 0;
    if (hdrBuf.byteLength >= 24 && hdrBuf[0] === 0x89 && hdrBuf[1] === 0x50 && hdrBuf[2] === 0x4e && hdrBuf[3] === 0x47) {
      w = dv.getUint32(16, false);
      h = dv.getUint32(20, false);
    } else if (hdrBuf.byteLength >= 10 && hdrBuf[0] === 0x47 && hdrBuf[1] === 0x49 && hdrBuf[2] === 0x46) {
      w = dv.getUint16(6, true);
      h = dv.getUint16(8, true);
    } else if (hdrBuf.byteLength >= 30 && hdrBuf[0] === 0x52 && hdrBuf[1] === 0x49 && hdrBuf[2] === 0x46 && hdrBuf[3] === 0x46 && hdrBuf[8] === 0x57 && hdrBuf[9] === 0x45 && hdrBuf[10] === 0x42 && hdrBuf[11] === 0x50) {
      const tag = String.fromCharCode(hdrBuf[12], hdrBuf[13], hdrBuf[14], hdrBuf[15]);
      if (tag === "VP8X") {
        w = 1 + (hdrBuf[24] | (hdrBuf[25] << 8) | (hdrBuf[26] << 16));
        h = 1 + (hdrBuf[27] | (hdrBuf[28] << 8) | (hdrBuf[29] << 16));
      } else if (tag === "VP8L" && hdrBuf[20] === 0x2f) {
        w = 1 + (((hdrBuf[22] & 0x3f) << 8) | hdrBuf[21]);
        h = 1 + (((hdrBuf[24] & 0x0f) << 10) | (hdrBuf[23] << 2) | ((hdrBuf[22] & 0xc0) >> 6));
      } else if (tag === "VP8 " && hdrBuf[23] === 0x9d && hdrBuf[24] === 0x01 && hdrBuf[25] === 0x2a) {
        w = dv.getUint16(26, true) & 0x3fff;
        h = dv.getUint16(28, true) & 0x3fff;
      }
    } else if (hdrBuf.byteLength >= 4 && hdrBuf[0] === 0xff && hdrBuf[1] === 0xd8) {
      let off = 2;
      while (off + 9 < hdrBuf.byteLength) {
        if (hdrBuf[off] !== 0xff) { off += 1; continue; }
        const mk = hdrBuf[off + 1];
        if (mk === 0xff) { off += 1; continue; }
        if (mk === 0xd8 || mk === 0xd9 || (mk >= 0xd0 && mk <= 0xd7)) { off += 2; continue; }
        const slen = dv.getUint16(off + 2, false);
        if (slen < 2 || off + 2 + slen > hdrBuf.byteLength) break;
        if ((mk >= 0xc0 && mk <= 0xc3) || (mk >= 0xc5 && mk <= 0xc7) || (mk >= 0xc9 && mk <= 0xcb) || (mk >= 0xcd && mk <= 0xcf)) {
          h = dv.getUint16(off + 5, false);
          w = dv.getUint16(off + 7, false);
          break;
        }
        off += 2 + slen;
      }
    }
    if (w > 4096 || h > 4096 || (w > 0 && h > 0 && w * h > 16_777_216)) {
      throw new Error("Image dimensions exceed safety limits.");
    }
  }
  const bitmap = await createImageBitmap(fileOrBlob);
  try {
    const srcW = Math.max(1, Number(bitmap.width) || 1);
    const srcH = Math.max(1, Number(bitmap.height) || 1);
    const scale = Math.min(1, maxDimension / Math.max(srcW, srcH));
    const width = Math.max(1, Math.round(srcW * scale));
    const height = Math.max(1, Math.round(srcH * scale));
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      throw new Error("2D canvas context unavailable (cannot strip EXIF).");
    }
    ctx.drawImage(bitmap, 0, 0, width, height);
    const blob = await new Promise((resolve, reject) => {
      canvas.toBlob(
        (out) => (out ? resolve(out) : reject(new Error("Canvas image export failed."))),
        safeMime,
        quality,
      );
    });
    const bytes = new Uint8Array(await blob.arrayBuffer());
    return { bytes, mime: blob.type || safeMime, width, height };
  } finally {
    if (typeof bitmap.close === "function") bitmap.close();
  }
}

export const ATTACHMENT_MAX_DECODE_DIM = 4096;

export const ATTACHMENT_MAX_IMAGE_PIXELS = 16_777_216;

export const ATTACHMENT_MAX_PREVIEW_DIM = 320;

export const DEFAULT_MAX_UPLOAD_BYTES = 25 * 1024 * 1024;

export function detectAllowedImageMime(bytes) {
  if (!bytes || bytes.byteLength < 3) return null;
  if (
    bytes.byteLength >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    return "image/png";
  }
  if (
    bytes.byteLength >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return "image/webp";
  }
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "image/jpeg";
  }
  return null;
}

export function readAttachmentImageDimensions(bytes) {
  if (!bytes || bytes.byteLength < 10) return null;
  const len = bytes.byteLength;
  const view = new DataView(bytes.buffer, bytes.byteOffset, len);
  if (len >= 24 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
    return { width: view.getUint32(16, false), height: view.getUint32(20, false) };
  }
  if (len >= 10 && bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46) {
    return { width: view.getUint16(6, true), height: view.getUint16(8, true) };
  }
  if (len >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8) {
    let off = 2;
    while (off + 9 < len) {
      if (bytes[off] !== 0xff) {
        off += 1;
        continue;
      }
      const marker = bytes[off + 1];
      if (marker === 0xff) {
        off += 1;
        continue;
      }
      if (marker === 0xd8 || marker === 0xd9 || (marker >= 0xd0 && marker <= 0xd7)) {
        off += 2;
        continue;
      }
      const segLen = view.getUint16(off + 2, false);
      if (segLen < 2 || off + 2 + segLen > len) break;
      if (
        (marker >= 0xc0 && marker <= 0xc3) ||
        (marker >= 0xc5 && marker <= 0xc7) ||
        (marker >= 0xc9 && marker <= 0xcb) ||
        (marker >= 0xcd && marker <= 0xcf)
      ) {
        return { height: view.getUint16(off + 5, false), width: view.getUint16(off + 7, false) };
      }
      off += 2 + segLen;
    }
    return null;
  }
  if (
    len >= 30 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    const tag = String.fromCharCode(bytes[12], bytes[13], bytes[14], bytes[15]);
    if (tag === "VP8X") {
      return {
        width: 1 + (bytes[24] | (bytes[25] << 8) | (bytes[26] << 16)),
        height: 1 + (bytes[27] | (bytes[28] << 8) | (bytes[29] << 16)),
      };
    }
    if (tag === "VP8L" && bytes[20] === 0x2f) {
      const b0 = bytes[21];
      const b1 = bytes[22];
      const b2 = bytes[23];
      const b3 = bytes[24];
      return {
        width: 1 + (((b1 & 0x3f) << 8) | b0),
        height: 1 + (((b3 & 0x0f) << 10) | (b2 << 2) | ((b1 & 0xc0) >> 6)),
      };
    }
    if (tag === "VP8 " && bytes[23] === 0x9d && bytes[24] === 0x01 && bytes[25] === 0x2a) {
      return {
        width: view.getUint16(26, true) & 0x3fff,
        height: view.getUint16(28, true) & 0x3fff,
      };
    }
  }
  return null;
}

export function isSafeAttachmentImage(bytes) {
  const mime = detectAllowedImageMime(bytes);
  if (!mime) return false;
  const dims = readAttachmentImageDimensions(bytes);
  if (!dims || dims.width < 1 || dims.height < 1) return false;
  if (dims.width > ATTACHMENT_MAX_DECODE_DIM || dims.height > ATTACHMENT_MAX_DECODE_DIM) {
    return false;
  }
  return dims.width * dims.height <= ATTACHMENT_MAX_IMAGE_PIXELS;
}

export async function stripAttachmentImageExif(raw) {
  const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
  const detectedMime = detectAllowedImageMime(bytes);
  if (!detectedMime) return bytes;
  if (!isSafeAttachmentImage(bytes)) {
    throw new Error("Image dimensions exceed safety limits or header is invalid.");
  }
  if (
    typeof createImageBitmap !== "function" ||
    typeof document === "undefined" ||
    typeof document.createElement !== "function" ||
    typeof Blob === "undefined"
  ) {
    throw new Error("Failed to strip image metadata: canvas APIs unavailable.");
  }
  const bmp = await createImageBitmap(new Blob([bytes.slice()], { type: detectedMime }));
  try {
    if (
      bmp.width < 1 ||
      bmp.height < 1 ||
      bmp.width > ATTACHMENT_MAX_DECODE_DIM ||
      bmp.height > ATTACHMENT_MAX_DECODE_DIM ||
      bmp.width * bmp.height > ATTACHMENT_MAX_IMAGE_PIXELS
    ) {
      throw new Error("Image dimensions exceed safety limits.");
    }
    const canvas = document.createElement("canvas");
    canvas.width = bmp.width;
    canvas.height = bmp.height;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      throw new Error("Failed to strip image metadata: canvas 2D context unavailable.");
    }
    ctx.drawImage(bmp, 0, 0);
    const blob = await new Promise((resolve) =>
      canvas.toBlob(resolve, detectedMime, detectedMime === "image/png" ? undefined : 0.92),
    );
    if (!blob) {
      throw new Error("Failed to strip image metadata: canvas re-encoding failed.");
    }
    return new Uint8Array(await blob.arrayBuffer());
  } finally {
    if (typeof bmp.close === "function") bmp.close();
  }
}

export async function createAttachmentPreviewWebp(safeRaw, maxDim = ATTACHMENT_MAX_PREVIEW_DIM) {
  const bytes = safeRaw instanceof Uint8Array ? safeRaw : new Uint8Array(safeRaw);
  const detectedMime = detectAllowedImageMime(bytes);
  if (!detectedMime || !isSafeAttachmentImage(bytes)) return null;
  if (
    typeof createImageBitmap !== "function" ||
    typeof document === "undefined" ||
    typeof document.createElement !== "function" ||
    typeof Blob === "undefined"
  ) {
    return null;
  }
  let bmp = null;
  try {
    bmp = await createImageBitmap(new Blob([bytes.slice()], { type: detectedMime }));
    if (
      bmp.width < 1 ||
      bmp.height < 1 ||
      bmp.width > ATTACHMENT_MAX_DECODE_DIM ||
      bmp.height > ATTACHMENT_MAX_DECODE_DIM ||
      bmp.width * bmp.height > ATTACHMENT_MAX_IMAGE_PIXELS
    ) {
      return null;
    }
    const scale = Math.min(1, maxDim / Math.max(bmp.width, bmp.height));
    const w = Math.max(1, Math.round(bmp.width * scale));
    const h = Math.max(1, Math.round(bmp.height * scale));
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    ctx.drawImage(bmp, 0, 0, w, h);
    const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/webp", 0.8));
    if (!blob) return null;
    return new Uint8Array(await blob.arrayBuffer());
  } catch {
    return null;
  } finally {
    if (bmp && typeof bmp.close === "function") bmp.close();
  }
}

export function normalizeAttachmentUploadId(uploaded, fallbackId) {
  const candidate = uploaded?.attachment_id ?? uploaded?.id;
  if (candidate !== undefined && candidate !== null && String(candidate).trim() !== "") {
    return String(candidate).trim();
  }
  return String(fallbackId);
}

export const P2P_IP_DISCLOSURE_NOTICE =
  "Direct P2P shares your IP with this friend · 0 server disk/bandwidth";

export function normalizeAttachmentSummary(raw) {
  if (!raw || typeof raw !== "object") return null;
  const attachmentId = raw.attachment_id || raw.id || "";
  if (!attachmentId) return null;
  const originRaw = typeof raw.origin_domain === "string" ? raw.origin_domain.trim().toLowerCase() : "";
  return {
    attachment_id: String(attachmentId),
    ciphertext_byte_size: Math.max(0, Number(raw.ciphertext_byte_size ?? 0) || 0),
    has_preview: Boolean(raw.has_preview || raw.origin_has_preview),
    origin_domain: originRaw ? sanitizePeerDomain(originRaw) : null,
  };
}
