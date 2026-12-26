/**
 * Client-side HTML5 canvas circular avatar crop & resize (256x256 PNG/WebP).
 * Redrawing onto a fresh canvas strips all EXIF / GPS / camera metadata.
 */

import { toBase64 } from "./crypto.js";

export const AVATAR_SIZE = 256;
export const AVATAR_MAX_BYTES = 256 * 1024;
export const AVATAR_MAX_INPUT_BYTES = 10 * 1024 * 1024;
export const AVATAR_MAX_PIXELS = 4096 * 4096;
const ALLOWED_INPUT_MIME = new Set(["image/png", "image/jpeg", "image/webp"]);
const ALLOWED_MIME = new Set(["image/webp", "image/png"]);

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

  const img = await loadImageFromFile(file);
  const srcW = img.naturalWidth || img.width;
  const srcH = img.naturalHeight || img.height;
  if (!srcW || !srcH) {
    throw new Error("Image has zero dimensions.");
  }
  if (srcW * srcH > AVATAR_MAX_PIXELS) {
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
