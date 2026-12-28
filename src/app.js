/**
 * Campfire zero-3D Web/PWA Lite Client UI controller.
 *
 * SECURITY INVARIANTS:
 * - ZERO raw HTML string interpolation — strictly DOM builders + textContent + sanitize.js.
 * - ZERO hardcoded hex colors — all styling uses ThemeManager CSS custom properties.
 * - Fail-closed PQ cryptography: never downgrades when ML-KEM-768 / ML-DSA-65 WASM is absent.
 * - Encrypted IndexedDB cache wiped completely on logout.
 */

import { ApiError, CampfireApiClient, constantTimeEqual, enforceSecurePeerUrl } from "./api.js";
import { cropAvatarToCircularData } from "./avatar_crop.js";
import { qrToSvgPath } from "./qr_svg.js";
import { DM_RATCHETS_CACHE_KEY, EncryptedCache, TOFU_PINS_CACHE_KEY } from "./cache.js";
import {
  buildMutualEdges,
  createConstellationViewport,
  filterDirectoryCards,
  getNexusPaginationState,
  HYBRID_SIG_PUB_LEN,
  panConstellationBy,
  renderConstellationCanvas,
  screenToWorldConstellation,
  summarizeCardRooms,
  validateAndVerifyServerCardEnvelope,
  zoomConstellationAt,
} from "./campsite.js";
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  computeSafetyFingerprint,
  deriveCacheCryptoKey,
  formatFingerprint,
  fromBase64,
  generateAesKeyBytes,
  getPqStatus,
  getRandomBytes,
  hkdfSha384,
  isPqAvailable,
  pqKemDecapsulate,
  pqKemKeypair,
  pqSigKeypair,
  PQC_SUITE_VERSION,
  pqSigVerify,
  registerPqProvider,
  sha384Hex,
  toBase64,
  utf8Decode,
  utf8Encode,
  zeroBytes,
} from "./crypto.js";
import {
  decryptAndVerifyMessage,
  decryptTraceBlob,
  deriveMek,
  derivePasswordKeys,
  encryptAndSignSparkNote,
  encryptAndSignTrace,
  encryptChannelMessage,
  encryptDeviceLabel,
  encryptMessageEdit,
  normalizeBridgeBadge,
  padAttachmentPayload,
  parseArchivedOrigin,
  parseBridgedAuthor,
  resolveDisplayedArchivedOrigin,
  resolveDisplayedBridgedAuthor,
  signDeviceSelfSig,
  TRACE_AUDIO_MAX_DURATION_MS,
  unpadAttachmentPayload,
  unwrapCekEnvelope,
  unwrapVault,
  VAULT_AAD_PASSWORD,
  verifyAndDecryptSparkNote,
  verifyAndDecryptTraceMeta,
  verifyDeviceSelfSig,
  verifyDomainMigrationCert,
  computeCommunityId,
  detectPhase16Capabilities,
  detectPhase165Capabilities,
  wrapCekEnvelope,
} from "./e2ee_protocol.js";
import { LiveKitAdapter } from "./livekit_adapter.js";
import {
  decryptP2pSignal,
  encryptP2pSignal,
  formatByteSize,
  P2P_DEFAULT_CHUNK_SIZE,
  P2P_HEX_SHA384_RE,
  P2P_MAX_CHUNK_SIZE,
  P2P_MAX_INCOMING_SIZE_BYTES,
  sanitizeFilename,
  WebRtcP2pSession,
} from "./p2p_file_transfer.js";
import { createWorkerPqProvider } from "./pq_wasm_loader.js";
import {
  DISAPPEARING_TTL_OPTIONS,
  formatDisappearingTtlLabel,
  normalizeDisappearingTtl,
  SpqrDoubleRatchet,
} from "./ratchet.js";
import {
  applyTreeKemCommit,
  verifyTreekemCommitSig,
} from "./treekem.js";
import { clearMarkdownCache, renderMarkdownToFragment, sanitizeUrl } from "./sanitize.js";
import {
  applyThemeToDocument,
  CUSTOM_PREFIX,
  exportThemeJson,
  getPalette,
  loadThemeState,
  MAX_UI_SCALE,
  MIN_UI_SCALE,
  parseCustomThemeJson,
  PRESET_LABELS,
  PRESET_ORDER,
  saveThemeState,
  SYSTEM_PRESET,
} from "./themes.js";
import {
  applyToyEvent,
  buildAddTurnEvent,
  buildAdvanceTurnEvent,
  buildClearTurnEvent,
  buildTimerEvent,
  computeTimerRemainingMs,
  createInitialToysState,
  DICE_HISTORY_CAP,
  formatTimerMs,
  MAX_DICE_COUNT,
  MAX_DICE_MODIFIER,
  MAX_DICE_SIDES,
  MIN_DICE_COUNT,
  MIN_DICE_SIDES,
  rollDice,
  summarizeToyEvent,
  TIMER_MAX_MS,
  TIMER_MIN_MS,
  TURN_TRACKER_CAP,
  validateToyEvent,
} from "./toys.js";
import { VirtualMessageList } from "./virtual_list.js";
import {
  buildTableSliceAad,
  resolveThemePalette,
  TABLE_SLICE_SIG_DOMAIN,
  verifyCfcartBytes,
  WasmCartridgeHost,
} from "./wasm_cartridge_host.js";
import { buildPeerWsUrl, CampfireWsClient, extractWsPayload } from "./ws.js";

export const RENDER_REGIONS = Object.freeze({
  BANNERS:        1 << 0,
  HEADER:         1 << 1,
  SIDEBAR:        1 << 2,
  PROFILE_FOOTER: 1 << 3,
  CALL_BAR:       1 << 4,
  MESSAGES:       1 << 5,
  TOYS:           1 << 6,
  TOYS_TIMER:     1 << 7,
  COMPOSER:       1 << 8,
  RIGHT_RAIL:     1 << 9,
  MODAL:          1 << 10,
  CAMPSITE_BODY:  1 << 11,
  ALL:            0xfff,
});

const MIN_GROUP_DM_PICK = 2;
const MAX_GROUP_DM_PICK = 15;
const MAX_AI_MEMORY_EVENTS = 20;
const MAX_AI_MEMORY_JSON_CHARS = 16384;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/g;
const CONTROL_AND_BIDI_RE = /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]+/g;
const LIGHTBOX_SRC_ALLOWLIST_RE =
  /^(?:blob:[^\s\u0000-\u001f\u007f]+|data:image\/(?:png|jpeg|webp);base64,[A-Za-z0-9+/=]+)$/i;
const PREVIEW_FAILED_CACHE_MAX = 256;

function sanitizeLightboxLabel(raw, maxLen = 128) {
  return String(raw ?? "")
    .replace(CONTROL_AND_BIDI_RE, "")
    .trim()
    .slice(0, maxLen);
}
const HYBRID_KEM_PUB_LEN = 1216;
const HYBRID_KEM_PRIV_LEN = 2432;
const HYBRID_SIG_PRIV_LEN = 4064;
const HYDRATE_COOLDOWN_MS = 5000;
const HH_MM_RE = /^(?:[01]\d|2[0-3]):[0-5]\d$/;

export const ZERO_METADATA_PUSH_COPY =
  "Zero-metadata privacy: push relays only receive an opaque wakeup tickle — zero sender handles, channel names, or message text ever leave your server.";

export const COMMUNITY_ROOTS_STORAGE_KEY = "campfire_community_roots_v1";
const HEX_SHA384_LOWER_RE = /^[0-9a-f]{96}$/;
const FORBIDDEN_ROOT_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const MIGRATION_REASON_COPY = Object.freeze({
  invalid_payload: "the announcement was malformed",
  community_not_pinned: "this community root is not pinned on your device yet",
  stale_monotonic_seq: "this migration notice is older than the one already applied",
  insufficient_quorum: "not enough steward signatures were included",
  duplicate_steward_sig: "a steward signature was duplicated",
  invalid_steward_signature: "a steward signature could not be verified",
  unknown_steward_signer: "an unrecognized steward tried to sign the move",
  community_id_mismatch: "it did not match this community's permanent ID",
  new_api_base_url_host_mismatch: "the destination server URL did not match its domain",
  insecure_new_api_base_url: "the destination server URL must use HTTPS",
  new_server_sig_fp_mismatch: "the destination server key fingerprint did not match",
  threshold_mismatch: "the quorum threshold did not match the pinned root",
  invalid_issued_at: "the timestamp was invalid",
  reason_too_long: "the migration reason exceeded the maximum length",
  too_many_quorum_sigs: "it included more steward signatures than allowed",
});

function decodeStrictHybridSigPub(pubB64) {
  if (typeof pubB64 !== "string" || pubB64.length === 0 || /\s/.test(pubB64)) {
    return null;
  }
  try {
    const bytes = fromBase64(pubB64);
    if (bytes.byteLength !== HYBRID_SIG_PUB_LEN) return null;
    if (toBase64(bytes) !== pubB64) return null;
    return bytes;
  } catch {
    return null;
  }
}

export function formatShortCommunityId(communityId) {
  const cid = String(communityId ?? "").trim().toLowerCase();
  if (!cid) return "—";
  if (cid.length <= 20) return cid;
  return `${cid.slice(0, 12)}…${cid.slice(-8)}`;
}

export function loadPinnedCommunityRoots(storage = globalThis.localStorage) {
  const out = Object.create(null);
  if (!storage || typeof storage.getItem !== "function") return out;
  try {
    const raw = storage.getItem(COMMUNITY_ROOTS_STORAGE_KEY);
    if (!raw) return out;
    const parsed = JSON.parse(raw, (key, value) => {
      if (FORBIDDEN_ROOT_KEYS.has(key)) return undefined;
      return value;
    });
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return out;
    for (const [key, entry] of Object.entries(parsed)) {
      const cid = String(key).trim().toLowerCase();
      if (!HEX_SHA384_LOWER_RE.test(cid)) continue;
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
      const threshold = Number(entry.quorum_threshold);
      const quorumSeq = Number(entry.quorum_seq);
      const stewards = Array.isArray(entry.stewards) ? entry.stewards : [];
      if (!Number.isSafeInteger(threshold) || threshold < 1 || threshold > 16) continue;
      if (!Number.isSafeInteger(quorumSeq) || quorumSeq < 0) continue;
      out[cid] = {
        community_id: cid,
        quorum_threshold: threshold,
        quorum_seq: quorumSeq,
        stewards,
        last_migration_seq:
          Number.isSafeInteger(Number(entry.last_migration_seq)) && Number(entry.last_migration_seq) >= 0
            ? Number(entry.last_migration_seq)
            : 0,
        active_domain: typeof entry.active_domain === "string" ? entry.active_domain : "",
        active_api_base_url:
          typeof entry.active_api_base_url === "string" ? entry.active_api_base_url : "",
        active_server_sig_fp:
          typeof entry.active_server_sig_fp === "string" ? entry.active_server_sig_fp : "",
      };
    }
  } catch {
    // Ignore malformed or restricted storage reads; never crash startup.
  }
  return out;
}

export function savePinnedCommunityRoots(rootsMap, storage = globalThis.localStorage) {
  if (!storage || typeof storage.setItem !== "function") return;
  try {
    const clean = {};
    if (rootsMap && typeof rootsMap === "object") {
      for (const [key, val] of Object.entries(rootsMap)) {
        const cid = String(key).trim().toLowerCase();
        if (!HEX_SHA384_LOWER_RE.test(cid) || !val || typeof val !== "object") continue;
        clean[cid] = {
          community_id: cid,
          quorum_threshold: val.quorum_threshold,
          quorum_seq: val.quorum_seq,
          stewards: Array.isArray(val.stewards) ? val.stewards : [],
          last_migration_seq: Number(val.last_migration_seq) || 0,
          active_domain: typeof val.active_domain === "string" ? val.active_domain : "",
          active_api_base_url:
            typeof val.active_api_base_url === "string" ? val.active_api_base_url : "",
          active_server_sig_fp:
            typeof val.active_server_sig_fp === "string" ? val.active_server_sig_fp : "",
        };
      }
    }
    storage.setItem(COMMUNITY_ROOTS_STORAGE_KEY, JSON.stringify(clean));
  } catch {
    // Ignore storage quota or restricted context errors.
  }
}

export const DEFAULT_NOTIFICATION_PREFS = Object.freeze({
  enabled: false,
  campfire_lit_threshold: 2,
  quiet_hours_enabled: false,
  quiet_hours_start: "22:00",
  quiet_hours_end: "07:00",
  spark_alerts: true,
  campfire_lit_alerts: true,
  notify_dm_messages: true,
  notify_dm_calls: true,
  muted_channel_ids: [],
});

export function createEmptyHearthState() {
  return {
    campfireLit: false,
    litChannels: [],
    activeSparks: [],
    mySparkId: null,
    mySparkChannelId: null,
    threshold: 2,
  };
}

export function urlBase64ToUint8Array(base64UrlString) {
  const s = String(base64UrlString ?? "").trim();
  if (!s) {
    throw new Error("VAPID public key is empty.");
  }
  return fromBase64(s);
}

export function validateUnifiedPushEndpoint(rawUrl) {
  const trimmed = String(rawUrl ?? "").trim();
  if (!trimmed) {
    throw new Error("UnifiedPush endpoint URL is required.");
  }
  const safe = sanitizeUrl(trimmed);
  if (!safe) {
    throw new Error("UnifiedPush endpoint must be a valid https:// URL.");
  }
  let parsed;
  try {
    parsed = new URL(safe);
  } catch {
    throw new Error("UnifiedPush endpoint must be a valid https:// URL.");
  }
  if (parsed.protocol !== "https:") {
    throw new Error("UnifiedPush endpoint must use https://.");
  }
  if (parsed.username || parsed.password || parsed.hash) {
    throw new Error("UnifiedPush endpoint must not include credentials or URL fragments.");
  }
  return parsed.toString();
}

export function normalizeSpark(raw) {
  if (!raw || typeof raw !== "object") return null;
  const sparkId = String(raw.spark_id ?? raw.id ?? "").trim().toLowerCase();
  const channelId = String(raw.channel_id ?? "").trim().toLowerCase();
  const userId = String(raw.user_id ?? "").trim().toLowerCase();
  if (!sparkId && !userId) return null;
  const username = sanitizeRemoteDisplay(
    raw.display_name || raw.username || raw.handle || (userId ? userId.slice(0, 8) : "camper"),
    64,
  );
  const noteCiphertext = String(raw.note_ciphertext ?? raw.ciphertext ?? raw.ciphertext_b64 ?? "");
  const noteNonce = String(raw.note_nonce ?? raw.nonce ?? raw.nonce_b64 ?? "");
  const noteSig = String(raw.note_sig ?? raw.sender_sig ?? raw.sender_sig_b64 ?? "");
  const hasEncryptedNote = Boolean(noteCiphertext && noteNonce && noteSig);
  const epoch = Number.isInteger(Number(raw.epoch ?? raw.note_epoch))
    ? Math.max(1, Number(raw.epoch ?? raw.note_epoch))
    : 1;
  const rawMinutes = Number(raw.eta_minutes ?? raw.ttl_minutes ?? 20);
  const etaMinutes = Number.isFinite(rawMinutes) && rawMinutes >= 0 ? Math.round(rawMinutes) : 20;
  return {
    spark_id: sparkId,
    channel_id: channelId,
    user_id: userId,
    username,
    epoch,
    eta_minutes: etaMinutes,
    ttl_minutes: etaMinutes,
    expires_at: typeof raw.expires_at === "string" ? raw.expires_at : "",
    note_nonce: noteNonce,
    note_ciphertext: noteCiphertext,
    note_sig: noteSig,
    hasEncryptedNote,
    decryptedNote: typeof raw.decryptedNote === "string" ? raw.decryptedNote : "",
    noteVerified: Boolean(raw.noteVerified),
  };
}

export function normalizeHearthStatus(raw, selfUserId = null) {
  if (!raw || typeof raw !== "object") return createEmptyHearthState();
  const rawSparks = Array.isArray(raw.active_sparks)
    ? raw.active_sparks
    : Array.isArray(raw.sparks)
      ? raw.sparks
      : [];
  const activeSparks = rawSparks.map(normalizeSpark).filter(Boolean);
  const rawLitChannels = Array.isArray(raw.lit_channels) ? raw.lit_channels : [];
  const litChannels = rawLitChannels
    .map((entry) => {
      if (typeof entry === "string") {
        return { channel_id: entry.trim().toLowerCase(), count: 0 };
      }
      if (!entry || typeof entry !== "object") return null;
      const cid = String(entry.channel_id ?? entry.id ?? "").trim().toLowerCase();
      if (!cid) return null;
      return {
        channel_id: cid,
        count: Number(entry.occupant_count ?? entry.count ?? entry.participant_count ?? 0) || 0,
      };
    })
    .filter(Boolean);
  const selfNorm = selfUserId ? String(selfUserId).trim().toLowerCase() : "";
  const mine = selfNorm ? activeSparks.find((s) => s.user_id === selfNorm) : null;
  const threshold = Math.min(16, Math.max(2, Number(raw.threshold ?? raw.campfire_lit_threshold ?? 2) || 2));
  const campfireLit = Boolean(raw.campfire_lit ?? raw.lit ?? litChannels.length > 0);
  return {
    campfireLit,
    litChannels,
    activeSparks,
    mySparkId: mine?.spark_id ?? null,
    mySparkChannelId: mine?.channel_id ?? null,
    threshold,
  };
}

export const EMBER_TIER_LABELS = Object.freeze({
  cold: "Cold",
  dim: "Dim",
  ember: "Ember",
  warm: "Warm",
  bright: "Bright",
  blazing: "Blazing",
});

const EMBER_TIER_SLUG_RE = /^[a-z0-9_-]{1,24}$/;
const TRACE_SAFE_IMAGE_MIMES = new Set(["image/png", "image/webp"]);
const TRACE_SAFE_AUDIO_CODECS = new Map([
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

export function normalizeEmberTier(rawTier) {
  const clean = String(rawTier ?? "").trim().toLowerCase();
  if (!clean || !EMBER_TIER_SLUG_RE.test(clean)) return "";
  return clean;
}

export function formatEmberTierLabel(rawTier) {
  const tier = normalizeEmberTier(rawTier);
  if (!tier) return "";
  if (EMBER_TIER_LABELS[tier]) return EMBER_TIER_LABELS[tier];
  return tier.charAt(0).toUpperCase() + tier.slice(1);
}

export function resolveTraceAudioMime(codec) {
  const key = String(codec ?? "").trim().toLowerCase();
  return TRACE_SAFE_AUDIO_CODECS.get(key) ?? "audio/webm";
}

export function normalizeTrace(raw, fallbackChannelId = "") {
  if (!raw || typeof raw !== "object") return null;
  const id = String(raw.id ?? raw.trace_id ?? "").trim().toLowerCase();
  const channelId = String(raw.channel_id ?? fallbackChannelId ?? "").trim().toLowerCase();
  if (!id || !channelId) return null;
  const surfaceId = String(raw.surface_id ?? "default").trim() || "default";
  const authorId = String(raw.author_id ?? "").trim().toLowerCase();
  const traceKind = String(raw.trace_kind ?? raw.kind ?? "pin_note").trim().toLowerCase();
  const epochRaw = Number(raw.epoch);
  const epoch = Number.isInteger(epochRaw) && epochRaw >= 1 ? epochRaw : 1;
  const ttlRaw = Number(raw.ttl_hours);
  const ttlHours = Number.isFinite(ttlRaw) && ttlRaw > 0 ? Math.round(ttlRaw) : 168;
  const expBytesRaw = Number(raw.expected_blob_bytes ?? 0);
  const expectedBlobBytes = Number.isSafeInteger(expBytesRaw) && expBytesRaw >= 0 ? expBytesRaw : 0;
  return {
    id,
    channel_id: channelId,
    surface_id: surfaceId,
    trace_kind: traceKind,
    author_id: authorId,
    author_username: sanitizeRemoteDisplay(
      raw.author_username || raw.display_name || raw.username || (authorId ? authorId.slice(0, 8) : "camper"),
      64,
    ),
    sender_device_id: String(raw.sender_device_id ?? ""),
    epoch,
    ttl_hours: ttlHours,
    meta_nonce: String(raw.meta_nonce ?? ""),
    meta_ciphertext: String(raw.meta_ciphertext ?? ""),
    sender_sig: String(raw.sender_sig ?? ""),
    expected_blob_bytes: expectedBlobBytes,
    has_blob: Boolean(raw.blob_uploaded ?? raw.has_blob ?? expectedBlobBytes > 0),
    created_at: typeof raw.created_at === "string" ? raw.created_at : "",
    expires_at: typeof raw.expires_at === "string" ? raw.expires_at : "",
    verified: Boolean(raw.verified),
    decryptError: typeof raw.decryptError === "string" ? raw.decryptError : "",
    meta: raw.meta && typeof raw.meta === "object" ? raw.meta : null,
    mediaBlobUrl: typeof raw.mediaBlobUrl === "string" ? raw.mediaBlobUrl : "",
    mediaLoading: Boolean(raw.mediaLoading),
    mediaError: typeof raw.mediaError === "string" ? raw.mediaError : "",
  };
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
export const COMPOSER_MAX_HEIGHT_PX = 160;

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

export function wrapComposerSelection(textarea, prefix, suffix = prefix) {
  const value = String(textarea?.value ?? "");
  const start = Number.isInteger(textarea?.selectionStart) ? textarea.selectionStart : value.length;
  const end = Number.isInteger(textarea?.selectionEnd) ? textarea.selectionEnd : start;
  const lo = Math.max(0, Math.min(start, end, value.length));
  const hi = Math.max(lo, Math.min(Math.max(start, end), value.length));
  const selected = value.slice(lo, hi);
  const nextValue = `${value.slice(0, lo)}${prefix}${selected}${suffix}${value.slice(hi)}`;
  const nextStart = lo + prefix.length;
  const nextEnd = nextStart + selected.length;
  if (textarea && typeof textarea === "object") {
    textarea.value = nextValue;
    try {
      textarea.selectionStart = nextStart;
      textarea.selectionEnd = nextEnd;
    } catch {
      // Ignore selection assignment errors on detached/mock nodes.
    }
  }
  return { value: nextValue, selectionStart: nextStart, selectionEnd: nextEnd };
}

export function autoGrowTextarea(textarea, maxPx = COMPOSER_MAX_HEIGHT_PX) {
  if (!textarea || !textarea.style) return;
  textarea.style.height = "auto";
  const rawScroll = Number(textarea.scrollHeight);
  if (Number.isFinite(rawScroll) && rawScroll > 0) {
    textarea.style.height = `${Math.min(maxPx, rawScroll)}px`;
  }
}

function normalizeAttachmentUploadId(uploaded, fallbackId) {
  const candidate = uploaded?.attachment_id ?? uploaded?.id;
  if (candidate !== undefined && candidate !== null && String(candidate).trim() !== "") {
    return String(candidate).trim();
  }
  return String(fallbackId);
}

export async function subscribeWebPushWithVapid({ api, registration, vapidPublicKey = null }) {
  if (!api || typeof api.registerPushSubscription !== "function") {
    throw new Error("Push API client is unavailable.");
  }
  if (!registration?.pushManager || typeof registration.pushManager.subscribe !== "function") {
    throw new Error("Browser PushManager is unavailable in this environment.");
  }
  let keyB64 = typeof vapidPublicKey === "string" ? vapidPublicKey.trim() : "";
  if (!keyB64) {
    const keyRes = await api.getVapidPublicKey();
    keyB64 = String(keyRes?.public_key_b64url ?? keyRes?.vapid_public_key ?? keyRes?.public_key ?? "").trim();
  }
  if (!keyB64) {
    throw new Error("Server did not return a VAPID public key.");
  }
  const applicationServerKey = urlBase64ToUint8Array(keyB64);
  const subscription = await registration.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey,
  });
  const json = typeof subscription?.toJSON === "function" ? subscription.toJSON() : subscription;
  const endpoint = String(json?.endpoint ?? "").trim();
  if (!endpoint) {
    throw new Error("Push subscription did not return an endpoint.");
  }
  const payload = {
    kind: "webpush",
    endpoint_url: endpoint,
    p256dh_b64: String(json?.keys?.p256dh ?? ""),
    auth_b64: String(json?.keys?.auth ?? ""),
  };
  const saved = await api.registerPushSubscription(payload);
  return { vapidPublicKey: keyB64, subscription, saved };
}

export async function unsubscribeWebPush({ api, registration = null, subscriptionId = null }) {
  let browserUnsubscribed = false;
  if (registration?.pushManager && typeof registration.pushManager.getSubscription === "function") {
    const existing = await registration.pushManager.getSubscription();
    if (existing && typeof existing.unsubscribe === "function") {
      browserUnsubscribed = Boolean(await existing.unsubscribe());
    }
  }
  let serverDeleted = false;
  if (subscriptionId && api && typeof api.deletePushSubscription === "function") {
    await api.deletePushSubscription(subscriptionId);
    serverDeleted = true;
  }
  return { browserUnsubscribed, serverDeleted };
}

function generateUuidV4() {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID().toLowerCase();
  }
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function hhmmToMinutes(hhmm, fallback = 0) {
  const s = String(hhmm ?? "").trim();
  if (!HH_MM_RE.test(s)) return Math.min(1439, Math.max(0, Number(fallback) || 0));
  const [hh, mm] = s.split(":").map((part) => Number.parseInt(part, 10));
  return Math.min(1439, Math.max(0, hh * 60 + mm));
}

function minutesToHhmm(mins, fallback = "22:00") {
  const n = Number(mins);
  if (!Number.isFinite(n)) return fallback;
  const clamped = Math.min(1439, Math.max(0, Math.round(n)));
  return `${String(Math.floor(clamped / 60)).padStart(2, "0")}:${String(clamped % 60).padStart(2, "0")}`;
}

function sanitizeNotificationPrefs(raw, fallback = DEFAULT_NOTIFICATION_PREFS) {
  const src = raw && typeof raw === "object" ? raw : {};
  const threshold = Number.parseInt(
    String(src.campfire_lit_threshold ?? fallback.campfire_lit_threshold ?? 2),
    10,
  );
  const start =
    src.quiet_hours_start_min !== undefined && src.quiet_hours_start_min !== null
      ? minutesToHhmm(src.quiet_hours_start_min, fallback.quiet_hours_start ?? "22:00")
      : String(src.quiet_hours_start ?? fallback.quiet_hours_start ?? "22:00");
  const end =
    src.quiet_hours_end_min !== undefined && src.quiet_hours_end_min !== null
      ? minutesToHhmm(src.quiet_hours_end_min, fallback.quiet_hours_end ?? "07:00")
      : String(src.quiet_hours_end ?? fallback.quiet_hours_end ?? "07:00");
  return {
    enabled: Boolean(src.push_enabled ?? src.enabled ?? fallback.enabled),
    campfire_lit_threshold: Number.isFinite(threshold) ? Math.min(16, Math.max(2, threshold)) : 2,
    quiet_hours_enabled: Boolean(src.quiet_hours_enabled ?? fallback.quiet_hours_enabled),
    quiet_hours_start: HH_MM_RE.test(start) ? start : "22:00",
    quiet_hours_end: HH_MM_RE.test(end) ? end : "07:00",
    spark_alerts: Boolean(src.notify_sparks ?? src.spark_alerts ?? fallback.spark_alerts ?? true),
    campfire_lit_alerts: Boolean(
      src.notify_campfire_lit ?? src.campfire_lit_alerts ?? fallback.campfire_lit_alerts ?? true,
    ),
    notify_dm_messages: Boolean(src.notify_dm_messages ?? fallback.notify_dm_messages ?? true),
    notify_dm_calls: Boolean(src.notify_dm_calls ?? fallback.notify_dm_calls ?? true),
    muted_channel_ids: Array.isArray(src.muted_channel_ids)
      ? src.muted_channel_ids.map((id) => String(id).trim().toLowerCase()).filter(Boolean)
      : [...(fallback.muted_channel_ids ?? [])],
  };
}

function toServerNotificationPrefs(prefs) {
  return {
    push_enabled: Boolean(prefs.enabled),
    notify_sparks: Boolean(prefs.spark_alerts),
    notify_campfire_lit: Boolean(prefs.campfire_lit_alerts),
    notify_dm_messages: Boolean(prefs.notify_dm_messages ?? true),
    notify_dm_calls: Boolean(prefs.notify_dm_calls ?? true),
    campfire_lit_threshold: Math.min(16, Math.max(2, Number(prefs.campfire_lit_threshold) || 2)),
    quiet_hours_enabled: Boolean(prefs.quiet_hours_enabled),
    quiet_hours_start_min: hhmmToMinutes(prefs.quiet_hours_start, 1320),
    quiet_hours_end_min: hhmmToMinutes(prefs.quiet_hours_end, 420),
  };
}

export const FEDERATION_ERROR_MESSAGES = Object.freeze({
  friend_acceptance_required:
    "Friend request must be accepted before exchanging federated DMs with this user.",
  peer_not_trusted:
    "That server is not a trusted peer under your server's federation policy.",
  federated_group_dms_not_supported:
    "Federated group DMs are not supported in V1. Use a 1:1 DM for remote friends.",
  guest_stream_broadcast_forbidden:
    "Visiting guests are not permitted to start screen broadcasts on this server.",
  federation_disabled:
    "Federation is currently disabled on this server.",
  peer_suspended:
    "Connection to that federated server has been suspended.",
});

export function formatFederationError(err, fallback = "Federation request failed.") {
  if (!err) return fallback;
  const code = typeof err === "string" ? err : err.code || err.detail || err.message || "";
  if (typeof code === "string" && Object.hasOwn(FEDERATION_ERROR_MESSAGES, code)) {
    return FEDERATION_ERROR_MESSAGES[code];
  }
  const msg = typeof err === "string" ? err : err.message;
  if (typeof msg === "string" && Object.hasOwn(FEDERATION_ERROR_MESSAGES, msg)) {
    return FEDERATION_ERROR_MESSAGES[msg];
  }
  return msg || fallback;
}

export function sanitizePeerDomain(raw) {
  return String(raw ?? "")
    .replace(CONTROL_CHARS_RE, "")
    .trim()
    .toLowerCase()
    .replace(/\.+$/, "")
    .slice(0, 255);
}

export function sanitizeRemoteDisplay(raw, maxLen = 64) {
  return String(raw ?? "")
    .replace(CONTROL_CHARS_RE, "")
    .trim()
    .slice(0, maxLen);
}

export function validateFederatedCallHostUrl(rawUrl, hostDomain) {
  if (typeof rawUrl !== "string") {
    throw new ApiError("Remote DM call host URL is required.", { code: "invalid_peer_url" });
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.includes("?") || trimmed.includes("#")) {
    throw new ApiError("Remote DM call host URL must not contain query or fragment components.", {
      code: "invalid_peer_url",
    });
  }
  const schemeSep = trimmed.indexOf("://");
  if (schemeSep < 0) {
    throw new ApiError("Remote DM call host URL must be http:// or https://.", {
      code: "invalid_peer_url",
    });
  }
  const rest = trimmed.slice(schemeSep + 3);
  const slashIdx = rest.indexOf("/");
  const authority = slashIdx >= 0 ? rest.slice(0, slashIdx) : rest;
  if (authority.includes("@")) {
    throw new ApiError("Remote DM call host URL must not contain userinfo.", {
      code: "invalid_peer_url",
    });
  }
  const hostBaseUrl = enforceSecurePeerUrl(trimmed, {
    label: "Remote DM call host URL",
  });
  const parsed = new URL(hostBaseUrl);
  if (parsed.username !== "" || parsed.password !== "" || parsed.search !== "" || parsed.hash !== "") {
    throw new ApiError("Remote DM call host URL must not contain userinfo, query, or fragment components.", {
      code: "invalid_peer_url",
    });
  }
  if (typeof hostDomain !== "string") {
    throw new ApiError("Remote DM call host_domain is required.", { code: "peer_domain_mismatch" });
  }
  const rawDomain = hostDomain.trim();
  if (!rawDomain || /[\s/@\\?#\u0000-\u001f\u007f]/.test(rawDomain)) {
    throw new ApiError("Remote DM call host_domain is invalid.", { code: "peer_domain_mismatch" });
  }
  const expectedHost = rawDomain.toLowerCase().replace(/\.+$/, "");
  const actualHost = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  if (!actualHost || !expectedHost || actualHost !== expectedHost) {
    throw new ApiError(
      "Remote DM call host_api_base_url hostname does not match host_domain — connection refused.",
      { code: "peer_domain_mismatch" },
    );
  }
  return hostBaseUrl;
}

export function extractHandleDomain(handle) {
  const s = String(handle ?? "").trim().toLowerCase();
  const idx = s.lastIndexOf("@");
  if (idx <= 0 || idx === s.length - 1) return "";
  return sanitizePeerDomain(s.slice(idx + 1));
}

export function formatCanonicalHandle(username, homeDomain = "") {
  const rawUser = String(username ?? "").replace(CONTROL_CHARS_RE, "").trim().toLowerCase();
  if (!rawUser) return "";
  if (rawUser.includes("@")) {
    const at = rawUser.lastIndexOf("@");
    const u = rawUser.slice(0, at);
    const d = sanitizePeerDomain(rawUser.slice(at + 1));
    return d ? `${u}@${d}` : u;
  }
  const d = sanitizePeerDomain(homeDomain);
  return d ? `${rawUser}@${d}` : rawUser;
}

export function isRemoteHandle(handle, localHomeDomain = "") {
  const domain = extractHandleDomain(handle);
  if (!domain) return false;
  const local = sanitizePeerDomain(localHomeDomain);
  if (!local) return true;
  return domain !== local;
}

export function formatVisitorBadge(homeDomain) {
  const domain = sanitizePeerDomain(homeDomain) || "remote";
  return `[Visitor · ${domain}]`;
}

export function normalizeFederationPeer(raw) {
  if (!raw || typeof raw !== "object") return null;
  const domain = sanitizePeerDomain(raw.domain);
  if (!domain) return null;
  const rawBaseUrl = typeof raw.base_url === "string" && raw.base_url.trim() ? sanitizeUrl(raw.base_url.trim()) : null;
  return {
    domain,
    rawDomain: String(raw.domain ?? "").replace(CONTROL_CHARS_RE, "").trim().toLowerCase().replace(/\.+$/, ""),
    base_url: rawBaseUrl,
    community_name: sanitizeRemoteDisplay(raw.community_name || domain, 80) || domain,
    fingerprint_sha384: String(raw.fingerprint_sha384 ?? "").replace(CONTROL_CHARS_RE, "").trim().toLowerCase(),
    status: raw.status === "suspended" ? "suspended" : "peered",
    allow_campfires: Boolean(raw.allow_campfires),
    allow_text_channels: Boolean(raw.allow_text_channels),
    allow_stream_broadcast: Boolean(raw.allow_stream_broadcast),
    max_concurrent_guests: Number(raw.max_concurrent_guests ?? 0),
  };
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

export const AI_AGENT_BOUNDARY_TOOLTIP =
  "Text-channel CEK only — zero voice, video, or 3D access.";

export function normalizeAiAgentBadge(raw) {
  if (!raw || typeof raw !== "object") return null;
  const botUserId = raw.bot_user_id || raw.botUserId || raw.id || "";
  if (!botUserId) return null;
  const providerType =
    String(raw.provider_type ?? raw.providerType ?? "cloud").toLowerCase() === "local"
      ? "local"
      : "cloud";
  const rawLabel =
    typeof (raw.provider_label ?? raw.providerLabel) === "string"
      ? (raw.provider_label ?? raw.providerLabel).trim()
      : "";
  const providerLabel = rawLabel || (providerType === "local" ? "Ollama" : "Cloud");
  const username = typeof raw.username === "string" ? raw.username.trim() : "";
  const displayName =
    typeof (raw.display_name ?? raw.displayName) === "string"
      ? (raw.display_name ?? raw.displayName).trim()
      : "";
  return {
    bot_user_id: String(botUserId),
    username: username || displayName || "ai-agent",
    display_name: displayName || username || "AI Agent",
    provider_type: providerType,
    provider_label: providerLabel,
  };
}

export function formatAiChannelBadge(agent) {
  const providerType =
    String(agent?.provider_type ?? agent?.providerType ?? "cloud").toLowerCase() === "local"
      ? "local"
      : "cloud";
  const rawLabel =
    typeof (agent?.provider_label ?? agent?.providerLabel) === "string"
      ? (agent.provider_label ?? agent.providerLabel).trim()
      : "";
  const kindLabel = providerType === "local" ? "Local" : "Cloud";
  const provider = rawLabel || (providerType === "local" ? "Ollama" : "Cloud");
  return `[AI Agent · ${kindLabel}: ${provider}]`;
}

export function formatAiMessageBadge(agent) {
  const providerType =
    String(agent?.provider_type ?? agent?.providerType ?? "cloud").toLowerCase() === "local"
      ? "local"
      : "cloud";
  const rawLabel =
    typeof (agent?.provider_label ?? agent?.providerLabel) === "string"
      ? (agent.provider_label ?? agent.providerLabel).trim()
      : "";
  const kindLabel = providerType === "local" ? "Local" : "Cloud";
  const provider = rawLabel || (providerType === "local" ? "Ollama" : "Cloud");
  return `[AI · ${kindLabel}: ${provider}]`;
}

export function normalizeChannelBridges(raw) {
  return Array.isArray(raw) ? raw.map(normalizeBridgeBadge).filter(Boolean) : [];
}

export function formatBridgeNetworkLabels(bridges) {
  const seen = new Set();
  const labels = [];
  for (const raw of Array.isArray(bridges) ? bridges : []) {
    const b = normalizeBridgeBadge(raw);
    if (!b) continue;
    const key = b.network_label.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    labels.push(b.network_label);
  }
  return labels.join("/");
}

export function formatBridgeBoundaryBannerText(bridges) {
  const labels = formatBridgeNetworkLabels(bridges);
  if (!labels) return "";
  return `[Bridge Active · ${labels} — leaves PQ E2EE boundary]`;
}

export function formatBridgeHeaderBadgeText(bridges) {
  const labels = formatBridgeNetworkLabels(bridges);
  if (!labels) return "";
  return `[Bridge · ${labels}]`;
}

export function formatAiBoundaryTooltip(agent) {
  const norm = normalizeAiAgentBadge(agent);
  if (!norm) return AI_AGENT_BOUNDARY_TOOLTIP;
  const kindLabel = norm.provider_type === "local" ? "Local" : "Cloud";
  return `${norm.display_name} (${kindLabel}: ${norm.provider_label}) — ${AI_AGENT_BOUNDARY_TOOLTIP}`;
}

// --- Phase 11 Wave 2: Graduated Presence Postures & PQ E2EE Booth Parity ---
export const VALID_POSTURES = Object.freeze(["open", "listening", "heads_down"]);

const POSTURE_LABELS = Object.freeze({
  open: "Open to Chat",
  listening: "Listening by the Fire",
  heads_down: "Heads-Down / Coding",
});

const POSTURE_PILL_LABELS = Object.freeze({
  open: "Open to Chat",
  listening: "Listening",
  heads_down: "Heads-Down",
});

export const WEB_BOOTH_LIMITATION_NOTE =
  "Web displays booth state only — desktop client required for MEK_booth spatial audio decryption.";

const POSTURE_WS_ERROR_CODES = new Set([
  "not_in_room",
  "invalid_posture",
  "invalid_channel_id",
  "forbidden",
]);

function toNullProtoMap(src) {
  const out = Object.create(null);
  if (!src || typeof src !== "object") return out;
  for (const key of Object.keys(src)) {
    if (Object.hasOwn(src, key)) {
      out[key] = src[key];
    }
  }
  return out;
}

function cloneNestedNullProtoMap(src) {
  const out = Object.create(null);
  if (!src || typeof src !== "object") return out;
  for (const key of Object.keys(src)) {
    if (Object.hasOwn(src, key) && src[key] && typeof src[key] === "object") {
      out[key] = toNullProtoMap(src[key]);
    }
  }
  return out;
}

export function normalizePosture(raw) {
  if (typeof raw !== "string") return "open";
  const cleaned = raw.trim().toLowerCase();
  return VALID_POSTURES.includes(cleaned) ? cleaned : "open";
}

export function formatPostureLabel(posture) {
  const norm = normalizePosture(posture);
  return POSTURE_LABELS[norm] || POSTURE_LABELS.open;
}

export function normalizeBoothSummary(raw) {
  if (!raw || typeof raw !== "object") return null;
  const boothId = sanitizeRemoteDisplay(raw.booth_id ?? raw.boothId ?? "", 64);
  if (!boothId) return null;
  const rawEpoch = raw.booth_epoch ?? raw.epoch ?? 0;
  const epoch =
    Number.isFinite(Number(rawEpoch)) && Number(rawEpoch) >= 0 ? Math.trunc(Number(rawEpoch)) : 0;
  const rawOccupants = Array.isArray(raw.occupant_ids ?? raw.occupantIds)
    ? (raw.occupant_ids ?? raw.occupantIds)
    : [];
  const seen = new Set();
  const occupantIds = [];
  for (const uid of rawOccupants) {
    const norm = String(uid ?? "").trim().toLowerCase();
    if (!norm || seen.has(norm)) continue;
    seen.add(norm);
    occupantIds.push(norm);
  }
  occupantIds.sort();
  const rawLeader = raw.key_leader_user_id ?? raw.keyLeaderUserId ?? null;
  const keyLeader =
    typeof rawLeader === "string" && rawLeader.trim()
      ? rawLeader.trim().toLowerCase()
      : occupantIds.length > 0
        ? occupantIds[0]
        : null;
  return {
    booth_id: boothId,
    epoch,
    occupant_ids: occupantIds,
    key_leader_user_id: keyLeader,
  };
}

// --- Phase 12 Wave 2: Bard Mode, Co-Watch & Activity Presence ---
export const VALID_BARD_LISTEN_MODES = Object.freeze(["room_aux", "solo_jukebox"]);

export function normalizeBardListenMode(raw) {
  const cleaned = String(raw ?? "").trim().toLowerCase();
  return VALID_BARD_LISTEN_MODES.includes(cleaned) ? cleaned : "room_aux";
}

export function normalizeBardQueueItem(raw) {
  if (!raw || typeof raw !== "object") return null;
  const itemId = sanitizeRemoteDisplay(raw.item_id ?? raw.id ?? "", 128);
  if (!itemId) return null;
  const rawSource = String(raw.source_kind ?? "jukebox").trim().toLowerCase();
  const sourceKind = rawSource === "local_stream" ? "local_stream" : "jukebox";
  const trackId =
    typeof raw.jukebox_track_id === "string" && raw.jukebox_track_id.trim()
      ? sanitizeRemoteDisplay(raw.jukebox_track_id, 128)
      : null;
  const titleCiphertext =
    typeof raw.title_ciphertext === "string" && raw.title_ciphertext.trim()
      ? raw.title_ciphertext.trim().slice(0, 1024)
      : null;
  const rawDuration = Number(raw.duration_ms ?? 0);
  const durationMs =
    Number.isFinite(rawDuration) && rawDuration >= 0 ? Math.min(43200000, Math.trunc(rawDuration)) : 0;
  const queuedBy =
    typeof raw.queued_by_user_id === "string" && raw.queued_by_user_id.trim()
      ? raw.queued_by_user_id.trim().toLowerCase()
      : null;
  const rawQueuedAt = Number(raw.queued_at_ms ?? 0);
  const queuedAtMs = Number.isFinite(rawQueuedAt) && rawQueuedAt >= 0 ? Math.trunc(rawQueuedAt) : 0;
  return {
    item_id: itemId,
    source_kind: sourceKind,
    jukebox_track_id: trackId,
    title_ciphertext: titleCiphertext,
    duration_ms: durationMs,
    queued_by_user_id: queuedBy,
    queued_at_ms: queuedAtMs,
  };
}

export function normalizeBardState(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const rawQueue = Array.isArray(raw.queue) ? raw.queue : [];
  const queue = rawQueue.map(normalizeBardQueueItem).filter(Boolean);
  const rawIndex = Number(raw.current_index ?? 0);
  const currentIndex =
    Number.isFinite(rawIndex) && rawIndex >= 0
      ? queue.length > 0
        ? Math.min(queue.length - 1, Math.trunc(rawIndex))
        : 0
      : 0;
  const rawPos = Number(raw.position_ms ?? 0);
  const positionMs =
    Number.isFinite(rawPos) && rawPos >= 0 ? Math.min(43200000, Math.trunc(rawPos)) : 0;
  const rawUpdated = Number(raw.updated_at_ms ?? 0);
  const updatedAtMs = Number.isFinite(rawUpdated) && rawUpdated >= 0 ? Math.trunc(rawUpdated) : 0;
  const controllerId =
    typeof raw.controller_user_id === "string" && raw.controller_user_id.trim()
      ? raw.controller_user_id.trim().toLowerCase()
      : null;
  return {
    enabled: Boolean(raw.enabled),
    controller_user_id: controllerId,
    queue,
    current_index: currentIndex,
    playing: Boolean(raw.playing),
    position_ms: positionMs,
    updated_at_ms: updatedAtMs,
  };
}

export function normalizeCowatchState(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const presenterId =
    typeof raw.presenter_user_id === "string" && raw.presenter_user_id.trim()
      ? raw.presenter_user_id.trim().toLowerCase()
      : null;
  const surfaceId =
    typeof raw.surface_id === "string" && raw.surface_id.trim()
      ? sanitizeRemoteDisplay(raw.surface_id, 64)
      : null;
  const pendingHandoffId =
    typeof raw.pending_handoff_to_user_id === "string" && raw.pending_handoff_to_user_id.trim()
      ? raw.pending_handoff_to_user_id.trim().toLowerCase()
      : null;
  const rawPos = Number(raw.position_ms ?? 0);
  const positionMs =
    Number.isFinite(rawPos) && rawPos >= 0 ? Math.min(86400000, Math.trunc(rawPos)) : 0;
  const rawRate = Number(raw.playback_rate ?? 1);
  const playbackRate =
    Number.isFinite(rawRate) && rawRate >= 0.25 && rawRate <= 2 ? rawRate : 1;
  const rawBitrate = Number(raw.max_bitrate_kbps ?? 0);
  const maxBitrateKbps =
    Number.isFinite(rawBitrate) && rawBitrate > 0 ? Math.trunc(rawBitrate) : 0;
  const rawUpdated = Number(raw.updated_at_ms ?? 0);
  const updatedAtMs = Number.isFinite(rawUpdated) && rawUpdated >= 0 ? Math.trunc(rawUpdated) : 0;
  return {
    active: Boolean(raw.active),
    presenter_user_id: presenterId,
    surface_id: surfaceId,
    playing: Boolean(raw.playing),
    position_ms: positionMs,
    playback_rate: playbackRate,
    max_bitrate_kbps: maxBitrateKbps,
    updated_at_ms: updatedAtMs,
    pending_handoff_to_user_id: pendingHandoffId,
  };
}

export function normalizeActivity(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const title = sanitizeRemoteDisplay(typeof raw.title === "string" ? raw.title : "", 128);
  if (!title) return null;
  const rawAppId = raw.app_id;
  const appId =
    typeof rawAppId === "number" && Number.isInteger(rawAppId) && rawAppId > 0
      ? rawAppId
      : null;
  const startedAt =
    typeof raw.started_at === "string" && raw.started_at.trim()
      ? sanitizeRemoteDisplay(raw.started_at, 64)
      : null;
  return {
    title,
    app_id: appId,
    started_at: startedAt,
  };
}

export function formatDurationMs(ms) {
  const safeMs = Number.isFinite(Number(ms)) && Number(ms) > 0 ? Math.floor(Number(ms)) : 0;
  const totalSec = Math.floor(safeMs / 1000);
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  const secStr = String(secs).padStart(2, "0");
  if (hrs > 0) {
    return `${hrs}:${String(mins).padStart(2, "0")}:${secStr}`;
  }
  return `${mins}:${secStr}`;
}

export function formatActivityBadgeText(activity) {
  const norm = normalizeActivity(activity);
  if (!norm) return "";
  return `Playing ${norm.title}`;
}

// --- Phase 13: Tabletop OS (First-Party Signed WASM Cartridges) ---
export const FIRST_PARTY_CARTRIDGE_SIGNER_FP_SHA384 =
  "5b111f593cdb2af66d3965b3797cd8aa3d255cef2d1c3021868d8ef52d2c64b45b7519af42f4ec0ee2627ada3b9fff6d";

export const DEFAULT_TABLE_ID = "Table_hearth_01";

export const TABLE_MIN_SEATS = 1;
export const TABLE_MAX_SEATS = 8;

export const FIRST_PARTY_CARTRIDGES = Object.freeze([
  Object.freeze({
    id: "deck_52",
    name: "52-Card Deck Sandbox",
    version: "1.0.0",
    min_seats: 1,
    max_seats: 8,
    canvas_width: 320,
    canvas_height: 240,
    capabilities: Object.freeze(["canvas2d", "input", "sfx", "commit_reveal_rng", "private_seat_slice"]),
    archive_sha384:
      "e94a744abf08110f4f3daddfd43464d2d8524d1a4eba51d61d273eb2fdecc6c424f2c50538e155f0c9540a241b222a7e",
    wasm_sha384:
      "1d9bf78fa9f3c580c84e0973ccab6f7be8f2e718780aeeb5e10f92bea8e37a89802f9567bd759b8e0383d2f9471facc6",
    url: "./cartridges/deck_52.cfcart",
  }),
  Object.freeze({
    id: "liars_dice",
    name: "Liar's Dice (Tavern Cup)",
    version: "1.0.0",
    min_seats: 2,
    max_seats: 8,
    canvas_width: 320,
    canvas_height: 240,
    capabilities: Object.freeze(["canvas2d", "input", "sfx", "commit_reveal_rng", "private_seat_slice"]),
    archive_sha384:
      "ddd0afb41e6eb6292b969e0461248f86ce1a8e64aa00ca7fa79700fcb835399cad6dcbb14bff161389294519f4bde118",
    wasm_sha384:
      "4a6106f0eadfd3b95e74b717cd571b35e6b23cbd85e418274aa9e63298bfd939c8c05d0f3e5672c41567be5a107a4062",
    url: "./cartridges/liars_dice.cfcart",
  }),
  Object.freeze({
    id: "tavern_chess",
    name: "Tavern Chess & Checkers",
    version: "1.0.0",
    min_seats: 2,
    max_seats: 2,
    canvas_width: 320,
    canvas_height: 240,
    capabilities: Object.freeze(["canvas2d", "input", "sfx"]),
    archive_sha384:
      "664605d58c27fd1ea34758766c9d890042e2f1f70a1523e8905ece3d29811f335f46553177fc79e7f7cdd34106894f05",
    wasm_sha384:
      "22435ae340b611c0ca8d3d80c89d749cbcc9e177b26bd01178d27e1d17d6e35782428503a7af5e5602cac75a28f53efa",
    url: "./cartridges/tavern_chess.cfcart",
  }),
  Object.freeze({
    id: "hearth_battlemap",
    name: "Tactical Hearth Battlemap",
    version: "1.0.0",
    min_seats: 1,
    max_seats: 8,
    canvas_width: 320,
    canvas_height: 240,
    capabilities: Object.freeze(["canvas2d", "input", "sfx", "private_seat_slice"]),
    archive_sha384:
      "8c7107d74e0ed4d766c2fa0f5084352aa477eec1523aa9d6ed2edb8d045277452ad55bf243e48c6741d941f29330297c",
    wasm_sha384:
      "83eded8366c5d885611d0c9215f90ed99324a610a906ed16884cf6b82bb9b5774ee20643cf162578006da7e54d98d494",
    url: "./cartridges/hearth_battlemap.cfcart",
  }),
  Object.freeze({
    id: "pixel_coaster",
    name: "Shared 64x64 Pixel Coaster",
    version: "1.0.0",
    min_seats: 1,
    max_seats: 8,
    canvas_width: 256,
    canvas_height: 256,
    capabilities: Object.freeze(["canvas2d", "input", "sfx"]),
    archive_sha384:
      "4a834ac66e1955cec44fb979ca9aa213122ccc586aedf7aae1120625819ab506f42931710ae7ebfc16a9682337321225",
    wasm_sha384:
      "5fbbbf67310262a5817f68741e5d3667783df0ed16e38843c1a73904b09b54ed670199a2f2cf2a0ee2b5e9df3ee12f92",
    url: "./cartridges/pixel_coaster.cfcart",
  }),
]);

export function normalizeTableSession(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const tableId = String(raw.table_id ?? raw.id ?? "").trim();
  if (!tableId || tableId === "__proto__" || tableId === "constructor" || tableId === "prototype") {
    return null;
  }
  const seats = Object.create(null);
  if (raw.seats && typeof raw.seats === "object" && !Array.isArray(raw.seats)) {
    for (const [k, v] of Object.entries(raw.seats)) {
      const idx = Number.parseInt(String(k), 10);
      if (Number.isInteger(idx) && idx >= 0 && idx < TABLE_MAX_SEATS && v) {
        seats[String(idx)] = String(v).trim().toLowerCase();
      }
    }
  }
  const maxSeatsNum = Number(raw.max_seats);
  const maxSeats =
    Number.isInteger(maxSeatsNum) && maxSeatsNum >= TABLE_MIN_SEATS && maxSeatsNum <= TABLE_MAX_SEATS
      ? maxSeatsNum
      : TABLE_MAX_SEATS;
  const epochNum = Number(raw.table_epoch);
  const seqNum =
    raw.seq === null || raw.seq === undefined || raw.seq === "" ? NaN : Number(raw.seq);
  const rawRngStatus = String(raw.rng_status ?? "idle").trim().toLowerCase();
  const rngStatus =
    rawRngStatus === "commit_pending" ||
    rawRngStatus === "revealed" ||
    rawRngStatus === "verified" ||
    rawRngStatus === "tamper"
      ? rawRngStatus
      : "idle";
  return {
    table_id: tableId,
    table_epoch: Number.isInteger(epochNum) && epochNum >= 0 ? epochNum : 0,
    cartridge_id: String(raw.cartridge_id ?? "").trim(),
    cartridge_sha384: String(raw.cartridge_sha384 ?? "").trim().toLowerCase(),
    max_seats: maxSeats,
    host_user_id: raw.host_user_id ? String(raw.host_user_id).trim().toLowerCase() : null,
    seats,
    seq: Number.isInteger(seqNum) && seqNum >= -1 ? seqNum : -1,
    open: raw.open !== false,
    latest_envelope:
      raw.latest_envelope && typeof raw.latest_envelope === "object" && !Array.isArray(raw.latest_envelope)
        ? { ...raw.latest_envelope }
        : null,
    rng_status: rngStatus,
  };
}

function getCartridgeMeta(cartridgeId) {
  const id = String(cartridgeId ?? "").trim();
  return FIRST_PARTY_CARTRIDGES.find((c) => c.id === id) ?? null;
}

function tableSliceKey(channelId, tableId) {
  return `${String(channelId ?? "").trim().toLowerCase()}|${String(tableId ?? "").trim()}`;
}

function formatRngStatusLabel(status) {
  if (status === "commit_pending") return "RNG: Commit Pending";
  if (status === "revealed") return "RNG: Revealed";
  if (status === "verified") return "RNG: Verified";
  if (status === "tamper") return "RNG: Tamper Detected";
  return "RNG: Idle";
}

// --- Phase 14: Diegetic Portals, Party Travel, Squad Whisper, Reachability & Contact Cards ---
export const VALID_PORTAL_WARMTH = Object.freeze(["warm", "full", "offline"]);
export const VALID_REACHABILITY_MODES = Object.freeze([
  "friends_only",
  "peered_servers",
  "message_requests",
  "contact_card_only",
]);
export const VALID_CHANNEL_FED_ACCESS = Object.freeze([
  "local_only",
  "peered_only",
  "open_guests",
]);

const UNSAFE_MAP_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const CONTACT_CARD_MAX_URI_LEN = 512;
const CONTACT_CARD_URI_RE = /^campfire:\/\/contact\/([^/?#\s]+)\?([^#\s]+)$/;
const CONTACT_CARD_LOCAL_RE = /^[a-z0-9._-]{1,64}$/;
const CONTACT_CARD_DOMAIN_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const CONTACT_CARD_FP_RE = /^[0-9a-f]{96}$/;
const CONTACT_CARD_INTRO_RE = /^[A-Za-z0-9_-]{8,256}$/;
const CONTACT_CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\s]/;

export function sanitizeContactCardUri(raw) {
  if (typeof raw !== "string") return "";
  if (raw.length === 0 || raw.length > CONTACT_CARD_MAX_URI_LEN) return "";
  if (raw !== raw.trim()) return "";
  if (CONTACT_CONTROL_CHARS_RE.test(raw)) return "";
  if (raw.includes("..")) return "";
  // Guard against script/html injection or alternate schemes.
  if (raw.includes("<") || raw.includes(">") || raw.includes('"') || raw.includes("'")) {
    return "";
  }
  const match = CONTACT_CARD_URI_RE.exec(raw);
  if (!match) return "";
  const [, rawHandle, rawQuery] = match;
  if (/[ /?#&=%|]/.test(rawHandle)) return "";
  const handleParts = rawHandle.toLowerCase().split("@");
  if (handleParts.length !== 2) return "";
  const [local, domain] = handleParts;
  if (!CONTACT_CARD_LOCAL_RE.test(local)) return "";
  if (!CONTACT_CARD_DOMAIN_RE.test(domain)) return "";

  const params = new Map();
  for (const segment of rawQuery.split("&")) {
    const eqIdx = segment.indexOf("=");
    if (!segment || eqIdx <= 0) return "";
    const key = segment.slice(0, eqIdx);
    const val = segment.slice(eqIdx + 1);
    if (val.includes("=")) return "";
    if (key !== "fp" && key !== "intro") return "";
    if (params.has(key)) return "";
    params.set(key, val);
  }
  if (params.size !== 2 || !params.has("fp") || !params.has("intro")) return "";
  const fp = params.get("fp");
  const intro = params.get("intro");
  if (!CONTACT_CARD_FP_RE.test(fp)) return "";
  if (!CONTACT_CARD_INTRO_RE.test(intro)) return "";
  return `campfire://contact/${local}@${domain}?fp=${fp}&intro=${intro}`;
}

export function normalizePortalSummary(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const portalId = String(raw.portal_id ?? raw.portalId ?? "").trim();
  if (!portalId || UNSAFE_MAP_KEYS.has(portalId)) return null;
  const rawWarmth = String(raw.warmth_status ?? raw.warmthStatus ?? "offline")
    .trim()
    .toLowerCase();
  const warmth = VALID_PORTAL_WARMTH.includes(rawWarmth) ? rawWarmth : "offline";
  const occ = Math.max(0, Number.parseInt(String(raw.occupant_count ?? 0), 10) || 0);
  const maxOcc = Math.max(0, Number.parseInt(String(raw.max_occupants ?? 0), 10) || 0);
  const openSeats =
    raw.open_seats !== undefined && raw.open_seats !== null
      ? Math.max(0, Number.parseInt(String(raw.open_seats), 10) || 0)
      : Math.max(0, maxOcc - occ);
  return {
    id: String(raw.id ?? portalId),
    channel_id: String(raw.channel_id ?? "").trim().toLowerCase(),
    portal_id: portalId,
    target_domain: sanitizePeerDomain(raw.target_domain ?? "") || String(raw.target_domain ?? "").trim().toLowerCase(),
    target_channel_id: raw.target_channel_id ? String(raw.target_channel_id).trim() : null,
    display_label: sanitizeRemoteDisplay(raw.display_label ?? portalId, 80) || portalId,
    warmth_status: warmth,
    occupant_count: occ,
    max_occupants: maxOcc,
    open_seats: openSeats,
  };
}

export function normalizePartySummary(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const partyId = String(raw.party_id ?? raw.id ?? "").trim();
  if (!partyId || UNSAFE_MAP_KEYS.has(partyId)) return null;
  const membersRaw = Array.isArray(raw.member_ids)
    ? raw.member_ids
    : Array.isArray(raw.members)
      ? raw.members
      : [];
  const memberIds = [];
  const seen = new Set();
  for (const m of membersRaw) {
    const uid =
      typeof m === "string"
        ? m.trim().toLowerCase()
        : String(m?.user_id ?? m?.id ?? "").trim().toLowerCase();
    if (uid && !seen.has(uid)) {
      seen.add(uid);
      memberIds.push(uid);
    }
  }
  const epochNum = Number.parseInt(String(raw.party_epoch ?? 0), 10);
  return {
    party_id: partyId,
    channel_id: String(raw.channel_id ?? "").trim().toLowerCase(),
    leader_user_id: raw.leader_user_id
      ? String(raw.leader_user_id).trim().toLowerCase()
      : (memberIds[0] ?? null),
    member_ids: memberIds,
    target_domain: sanitizePeerDomain(raw.target_domain ?? "") || "",
    target_channel_id: raw.target_channel_id ? String(raw.target_channel_id).trim() : null,
    status: String(raw.status ?? "gathering").trim().toLowerCase(),
    party_epoch: Number.isFinite(epochNum) && epochNum >= 0 ? epochNum : 0,
  };
}

export function normalizeReachabilityMode(raw) {
  const mode = String(raw ?? "").trim().toLowerCase();
  return VALID_REACHABILITY_MODES.includes(mode) ? mode : "friends_only";
}

function concatUint8Arrays(...parts) {
  let total = 0;
  for (const part of parts) total += part.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

const SLASH_COMMANDS = [
  { name: "/help", description: "List available commands" },
  { name: "/poll", description: "Create an encrypted poll (question | opt1 | opt2)" },
  { name: "/verify", description: "Open the Safety Fingerprint verification modal" },
  { name: "/theme", description: "Switch theme preset or open Theme Settings" },
  { name: "/status", description: "Inspect PQ crypto & connection status" },
  { name: "/me", description: "Send an action message" },
];

const MAX_EMBED_TITLE_LEN = 256;
const MAX_EMBED_DESCRIPTION_LEN = 2048;
const MAX_EMBED_FIELDS = 25;
const MAX_EMBED_FIELD_NAME_LEN = 256;
const MAX_EMBED_FIELD_VALUE_LEN = 1024;
const MAX_EMBED_FOOTER_LEN = 256;
const MAX_EMBED_BUTTONS = 5;
const MAX_EMBED_BUTTON_LABEL_LEN = 80;

function clampText(value, maxLen) {
  if (value === undefined || value === null) return "";
  const s = String(value);
  return s.length > maxLen ? s.slice(0, maxLen) : s;
}

const DEMO_CHANNELS = [
  { id: "ch-campfire", name: "hearth", kind: "campfire", hasBots: true, botCount: 1, botNames: ["hearthbot"], active_bridges: [], unread: 0, epoch: 3 },
  { id: "ch-general", name: "general", kind: "text", hasBots: false, botCount: 0, botNames: [], active_bridges: [], unread: 2, epoch: 4 },
  { id: "ch-video", name: "studio-2d", kind: "video", hasBots: false, botCount: 0, botNames: [], active_bridges: [], unread: 0, epoch: 2 },
  { id: "ch-ops", name: "ops-alerts", kind: "text", hasBots: true, botCount: 1, botNames: ["hearthbot"], active_bridges: [], unread: 1, epoch: 5 },
];

const DEMO_FRIENDS = [
  { id: "u-maya", username: "maya", handle: "maya@campfire.local", status: "accepted", presence: "online", isBot: false },
  { id: "u-dev", username: "devon", handle: "devon@campfire.local", status: "accepted", presence: "away", isBot: false },
  { id: "u-bot", username: "hearthbot", handle: "hearthbot@campfire.local", status: "accepted", presence: "online", isBot: true },
  { id: "u-sam", username: "sam", handle: "sam@campfire.local", status: "pending_in", presence: "offline", isBot: false },
];

const DEMO_DMS = [
  {
    id: "dm-maya",
    channelId: "ch-dm-maya",
    is_group: false,
    owner_id: null,
    peer: "maya",
    handle: "maya@campfire.local",
    participants: [{ id: "u-maya", username: "maya", handle: "maya@campfire.local", presence: "online" }],
    presence: "online",
    unread: 1,
  },
  {
    id: "dm-dev",
    channelId: "ch-dm-dev",
    is_group: false,
    owner_id: null,
    peer: "devon",
    handle: "devon@campfire.local",
    participants: [{ id: "u-dev", username: "devon", handle: "devon@campfire.local", presence: "away" }],
    presence: "away",
    unread: 0,
  },
];

function normalizeDmThread(raw, selfUserId = null) {
  if (!raw || typeof raw !== "object") return null;
  const id = raw.dm_id || raw.id || raw.channel_id || raw.channelId;
  const channelId = raw.channel_id || raw.channelId || id;
  if (!id || !channelId) return null;
  const isGroup = Boolean(raw.is_group);
  const rawParticipants = Array.isArray(raw.participants) ? raw.participants : [];
  const participants = rawParticipants.map((p) => ({
    id: p.id,
    username: p.username || p.display_name || p.handle || "member",
    handle: p.handle || "",
    display_name: p.display_name || p.username || "member",
    presence: p.presence || "offline",
  }));
  const peerObj = raw.peer && typeof raw.peer === "object" ? raw.peer : null;
  const peerName = isGroup
    ? (typeof raw.label === "string" && raw.label.trim()
        ? raw.label.trim()
        : (participants.length
            ? participants
                .filter((p) => !selfUserId || p.id !== selfUserId)
                .map((p) => p.username)
                .slice(0, 3)
                .join(", ") || "Group DM"
            : "Group DM"))
    : (peerObj ? peerObj.username : (typeof raw.peer === "string" ? raw.peer : "DM"));
  return {
    id,
    channelId,
    is_group: isGroup,
    owner_id: raw.owner_id ?? null,
    name_ciphertext_b64: raw.name_ciphertext_b64 ?? null,
    name_nonce_b64: raw.name_nonce_b64 ?? null,
    peer: peerName,
    handle: peerObj?.handle || raw.handle || "",
    participants,
    memberCount: isGroup
      ? Math.max(participants.length, Number(raw.member_count || 0))
      : Math.max(participants.length, 2),
    presence: peerObj?.presence || raw.presence || "offline",
    unread: Number(raw.unread_count ?? raw.unread ?? 0),
    epoch: Number(raw.current_key_epoch ?? raw.epoch ?? 1),
    disappearing_ttl_seconds: raw.disappearing_ttl_seconds ?? null,
    retention_mode:
      typeof raw.retention_mode === "string" && raw.retention_mode
        ? raw.retention_mode
        : raw.disappearing_ttl_seconds
          ? "disappearing"
          : "archive",
  };
}

function createInitialMessages() {
  return {
    "ch-campfire": [
      {
        id: "m-1",
        author: "hearthbot",
        isBot: true,
        time: "12:02",
        text: "Welcome to **#hearth** (audio-only campfire, zero 3D). Use `/help` to browse commands.",
        embed: {
          title: "Campfire Lite Status",
          fields: [
            { name: "Mode", value: "Audio-only campfire / 2D video" },
            { name: "Cipher Suite", value: `${PQC_SUITE_VERSION} (fail-closed)` },
          ],
          buttons: [
            { label: "Verify Safety Number", action: "open_verify" },
            { label: "Protocol Docs", url: "https://campfire.invalid/protocol" },
          ],
        },
        reactions: [{ emoji: "🔥", count: 3 }],
      },
      {
        id: "m-2",
        author: "maya",
        isBot: false,
        time: "12:04",
        text: "Check out our Friday meetup poll below — votes stay opaque UUIDs on the server.",
        poll: {
          id: "poll-1",
          question: "Friday audio campfire topic?",
          options: [
            { id: "opt-1", label: "PQ key rotation deep-dive", votes: 4 },
            { id: "opt-2", label: "Theme showcase & custom palettes", votes: 6 },
            { id: "opt-3", label: "Open Q&A", votes: 2 },
          ],
          votedOptionId: null,
        },
        reactions: [],
      },
    ],
    "ch-general": [
      {
        id: "m-3",
        author: "devon",
        isBot: false,
        time: "11:48",
        text: "Testing markdown `AES-256-GCM` + @maya mention highlighting with **theme tokens**.",
        reactions: [{ emoji: "👍", count: 2 }],
      },
    ],
  };
}

function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "className") {
      node.className = v;
    } else if (k === "textContent") {
      node.textContent = v;
    } else if (k === "onClick") {
      node.addEventListener("click", v);
    } else if (k.startsWith("on") && typeof v === "function") {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else if (k === "disabled" || k === "checked" || k === "selected") {
      node[k] = Boolean(v);
    } else {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function replaceChildrenSafe(host, nodes) {
  if (!host) return;
  while (host.firstChild) host.removeChild(host.firstChild);
  if (nodes === null || nodes === undefined || nodes === false) return;
  const list = Array.isArray(nodes) ? nodes : [nodes];
  for (const node of list) {
    if (node === null || node === undefined || node === false) continue;
    host.appendChild(typeof node === "string" ? document.createTextNode(node) : node);
  }
}

function syncInputValue(inputEl, value) {
  if (!inputEl) return;
  const next = value === undefined || value === null ? "" : String(value);
  if (inputEl.value !== next) {
    inputEl.value = next;
  }
}

function saveScrollTop(node) {
  return typeof node?.scrollTop === "number" ? node.scrollTop : null;
}

function restoreScrollTop(node, scrollTop) {
  if (scrollTop !== null && typeof node?.scrollTop === "number") {
    node.scrollTop = scrollTop;
  }
}

function safeSigJson(value) {
  if (value === null || value === undefined) return "";
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function createEmptyE2eeState() {
  return {
    deviceId: null,
    vaultDeviceId: null,
    ikSigPub: null,
    ikSigPriv: null,
    dkKemPub: null,
    dkKemPriv: null,
    vaultDkKemPriv: null,
    vaultKey: null,
    cekKeyring: new Map(),
    get channelCeks() {
      return this.cekKeyring;
    },
    treekemLeafStates: new Map(),
    peerKeysByDeviceId: new Map(),
    peerKeysByUserId: new Map(),
    tofuFingerprints: new Map(),
  };
}

function generateClientUuid() {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function formatMessageTime(isoOrDate) {
  if (!isoOrDate) return "";
  const s = String(isoOrDate);
  if (s.length >= 16 && s[10] === "T") return s.slice(11, 16);
  if (/^\d{2}:\d{2}$/.test(s)) return s;
  return "";
}

function makeAvatarNode(name, avatarDataUrl = null, sizeClass = "") {
  const cls = sizeClass ? `avatar ${sizeClass}` : "avatar";
  if (avatarDataUrl) {
    const img = el("img", { className: cls, src: avatarDataUrl, alt: `${name} avatar` });
    return img;
  }
  const initial = String(name || "?").trim().charAt(0).toUpperCase() || "?";
  return el("span", { className: cls, "aria-hidden": "true" }, [initial]);
}

export class CampfireApp {
  constructor(root) {
    this.root = root;
    this.themeState = loadThemeState();
    applyThemeToDocument(this.themeState.preset, this.themeState);
    this._themeMediaQuery = null;
    this._onThemeMediaChange = () => {
      if (this.themeState.preset === SYSTEM_PRESET) {
        applyThemeToDocument(SYSTEM_PRESET, this.themeState);
      }
    };
    if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
      try {
        this._themeMediaQuery = window.matchMedia("(prefers-color-scheme: light)");
        if (typeof this._themeMediaQuery?.addEventListener === "function") {
          this._themeMediaQuery.addEventListener("change", this._onThemeMediaChange);
        } else if (typeof this._themeMediaQuery?.addListener === "function") {
          this._themeMediaQuery.addListener(this._onThemeMediaChange);
        }
      } catch {
        this._themeMediaQuery = null;
      }
    }

    this.api = new CampfireApiClient();
    this.api.onTokensRefreshed = ({ accessToken }) => {
      if (accessToken) {
        this.state.accessToken = accessToken;
        if (this.ws && typeof this.ws.reauth === "function") {
          this.ws.reauth(accessToken);
        }
      }
    };
    this.ws = new CampfireWsClient({
      getToken: () => this.api.getAccessToken(),
      onEvent: (frame) => this.handleWsEvent(frame),
      onStatus: (status) => {
        this.state.wsStatus = status;
        this.render(RENDER_REGIONS.PROFILE_FOOTER);
      },
      onClose: (event) => {
        if (event?.code === 4403) {
          this.handleGuestEvicted(event?.reason || "forbidden");
        }
      },
      onUnauthorized: async () => {
        if (!this.api.getRefreshToken?.()) return null;
        try {
          const refreshed = await this.api.refreshAccessToken();
          return refreshed?.access_token ?? this.api.getAccessToken?.() ?? null;
        } catch {
          return null;
        }
      },
    });
    this._homeSession = null;
    this._e2ee = createEmptyE2eeState();
    this._homeE2ee = null;
    this._dmRatchets = new Map();
    this._pqWorkerProvider = null;
    this._pqInitPromise = null;
    this._sessionEpoch = 0;
    this._channelRefreshSeq = new Map();
    this._hydrateInflight = new Map();
    this._hydrateLastTs = new Map();
    this._destroyed = false;
    this.livekit = new LiveKitAdapter({
      onState: (lkState) => {
        this.state.call = lkState;
        this.render(RENDER_REGIONS.CALL_BAR | RENDER_REGIONS.HEADER);
      },
    });
    this.cache = null;
    this._toyTimerInterval = null;
    this._p2pSessions = new Map();
    this._rtcPeerConnectionImpl = null;
    this._pendingFileInputDm = null;
    this._previewUrlCache = new Map();
    this._previewInflight = new Set();
    this._previewFailedIds = new Set();
    this._modalPrevFocus = null;
    this._onWindowKeyDown = (event) => {
      if (!event || event.key !== "Escape") return;
      if (this.state.lightbox) {
        if (typeof event.preventDefault === "function") event.preventDefault();
        this.closeLightbox();
        return;
      }
      if (!this.state.modal) return;
      if (typeof event.preventDefault === "function") event.preventDefault();
      this._closeActiveModal({ restoreFocus: true });
    };
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
      window.addEventListener("keydown", this._onWindowKeyDown);
    }
    this._onSwMessage = (event) => {
      if (event?.data?.type === "campfire_push_wakeup") {
        void this.handlePushWakeupMessage(event.data);
      }
    };

    this.state = {
      view: "auth", // "auth" | "workspace"
      authMode: "login", // "login" | "register"
      authUsername: "",
      mfaRequired: false,
      accessToken: null,
      notice: null, // { kind: "warning"|"danger"|"success", text }
      wsStatus: "closed",
      user: null,
      avatarDataUrl: null,
      avatarsByUserId: {},
      usersById: {},
      channels: [...DEMO_CHANNELS],
      activeChannelId: DEMO_CHANNELS[0].id,
      friends: [...DEMO_FRIENDS],
      dms: DEMO_DMS.map((d) => ({ ...d, participants: [...d.participants] })),
      commandsByChannel: {},
      messagesByChannel: createInitialMessages(),
      toysByChannel: {},
      toysOpen: false,
      activeToyTab: "dice_tray", // "dice_tray" | "turn_tracker" | "timer"
      diceDraft: { count: "2", sides: "6", modifier: "0" },
      turnDraft: { label: "", score: "10" },
      timerDraftSeconds: "300",
      groupDraftMemberIds: [],
      customRooms: [],
      jukeboxTracksByChannel: {},
      composerText: "",
      commandMatches: [],
      call: this.livekit.getState(),
      incomingDmCall: null,
      activeDmCall: null,
      dmCallsByDmId: {},
      p2pTransfers: [],
      sidebarOpen: false,
      railOpen: false,
      aiAgentsEnabled: false,
      aiMemoryModalAgent: null,
      aiMemoryStatus: {},
      aiMemoryLoading: {},
      aiMemoryEvents: [],
      homeDomain: "",
      federationEnabled: false,
      merkleBatchV1Enabled: false,
      treekemV2Enabled: false,
      dmFederationPolicy: "peered_only",
      federationPeers: [],
      guestMode: false,
      guestPeer: null,
      guestEnteredChannelIds: [],
      guestMinEpochByChannel: {},
      channelMembersByChannel: {},
      friendHandleInput: "",
      modal: null, // null | "themes" | "verify" | "profile" | "new_group" | "group_members" | "ai_agents" | "campsite"
      lightbox: null, // null | { src, alt, filename }
      maxUploadBytes: DEFAULT_MAX_UPLOAD_BYTES,
      verifiedPeerIds: new Set(),
      verifyPeerUserId: "",
      verifyFingerprint: "",
      verifyError: "",
      themeImportError: "",
      demoMode: false,
      campsiteSource: "neighborhood", // "neighborhood" | "nexus"
      campsiteView: "map", // "map" | "list"
      campsiteRelayUrl: "",
      campsiteQuery: "",
      campsiteTag: "",
      campsiteTheme: "",
      campsiteMinOpenSeats: "",
      campsiteCards: [],
      campsiteEdges: [],
      campsiteSelectedDomain: "",
      campsiteLoading: false,
      campsiteError: "",
      campsiteTotal: 0,
      campsiteLimit: 50,
      campsiteOffset: 0,
      campsiteHoveredDomain: "",
      campsiteViewport: createConstellationViewport(),
      hearthStatus: createEmptyHearthState(),
      sparkDraftNote: "",
      sparkDraftTtlMinutes: "20",
      sparkDraftChannelId: "",
      sparkBusy: false,
      notificationPrefs: sanitizeNotificationPrefs(DEFAULT_NOTIFICATION_PREFS),
      pushSubscriptions: [],
      pushStatus: "idle", // "idle" | "subscribed" | "unsupported" | "error"
      pushError: "",
      unifiedPushDraftUrl: "",
      vapidPublicKey: "",
      pushBusy: false,
      mfaStatus: null,
      mfaEnrollData: null,
      mfaEnrollCode: "",
      mfaBackupCodes: null,
      mfaDisableOpen: false,
      mfaDisablePassword: "",
      mfaDisableCode: "",
      mfaBusy: false,
      mfaError: "",
      tracesByChannel: {},
      emberByChannel: {},
      tracesModalChannelId: "",
      tracesLoading: false,
      tracesBusy: false,
      tracesError: "",
      traceDraftTitle: "",
      traceDraftBody: "",
      traceDraftTtlHours: "168",
      traceDraftSurfaceId: "default",
      boothsByChannel: Object.create(null),
      occupantPosturesByChannel: Object.create(null),
      bardStateByChannel: Object.create(null),
      cowatchStateByChannel: Object.create(null),
      activitiesByUser: Object.create(null),
      bardListenMode: "room_aux",
      tablesByChannel: Object.create(null),
      tabletopActiveTableId: DEFAULT_TABLE_ID,
      tabletopActiveCartridgeId: null,
      tabletopLoadedReport: null,
      tabletopLoading: false,
      tabletopError: "",
      tabletopNotice: "",
      tabletopSecretPeek: false,
      tabletopPrivateSliceBytes: null,
      tabletopPrivateSliceByTable: Object.create(null),
      tabletopSliceStatus: "",
      tabletopRngStatus: "idle",
      tabletopSfxCount: 0,
      tabletopLastExportUrl: "",
      tabletopLastEmittedState: null,
      portalsByChannel: Object.create(null),
      selectedPortalByChannel: Object.create(null),
      partiesByChannel: Object.create(null),
      partyWhisperStatusByChannel: Object.create(null),
      visitKeysByChannel: Object.create(null),
      retentionTtlByChannel: Object.create(null),
      retentionModeByChannel: Object.create(null),
      deniableDmV1Enabled: false,
      dmDeleteOnDeliveryEnabled: false,
      rekeyInFlight: false,
      rekeyChannelId: null,
      replyToId: null,
      inboundReachability: "friends_only",
      contactCards: [],
      contactCardDraftLabel: "",
      contactCardDraftMaxUses: "10",
      contactCardLastUri: "",
      contactCardLastId: "",
      contactCardCopied: false,
      contactCardConfirmRevokeId: "",
      contactCardError: "",
      contactCardBusy: false,
      communityRoots: loadPinnedCommunityRoots(),
      activeCommunityId: null,
      activeCommunityOrigin: "",
      communityRootLoading: false,
      communityRootError: "",
      communityIdCopied: false,
      pinMismatches: [],
    };
    this._tabletopHost = null;
    this._tabletopCanvas = null;
    this._traceObjectUrls = new Set();
    this._pendingWsPosture = null;
    this._campsiteCanvas = null;
    this._lastCampsiteNodes = [];
    this._contactCardCopiedTimer = null;
    this._communityIdCopiedTimer = null;

    while (this.root.firstChild) this.root.removeChild(this.root.firstChild);
    const bannersHost = el("div", { className: "shell-banners-host" });
    const viewHost = el("div", { className: "shell-view-host" });
    const modalHost = el("div", { className: "shell-modal-host" });
    this.root.appendChild(bannersHost);
    this.root.appendChild(viewHost);
    this.root.appendChild(modalHost);
    this._shell = {
      bannersHost,
      viewHost,
      modalHost,
      mountedView: null,
      authView: null,
      authRefs: null,
      authMode: null,
      authPqAvailable: isPqAvailable(),
      authMfaRequired: false,
      workspace: null,
      modalName: null,
      campsiteRefs: null,
      toyTimerRefs: null,
      virtualList: null,
    };

    this.registerServiceWorker();
    if (
      !isPqAvailable() &&
      typeof globalThis.Worker === "function" &&
      typeof globalThis.WebAssembly === "object"
    ) {
      this._pqInitPromise = this.initBrowserPqWorker();
    }
    this.render(RENDER_REGIONS.ALL);
  }

  async initBrowserPqWorker(options = {}) {
    if (this._destroyed) return false;
    if (isPqAvailable()) return true;
    try {
      const provider = await createWorkerPqProvider(options);
      if (this._destroyed) {
        if (provider && typeof provider.terminate === "function") {
          try {
            provider.terminate();
          } catch {
            // Ignore worker termination errors.
          }
        }
        return false;
      }
      this._pqWorkerProvider = provider;
      registerPqProvider(provider);
      const mask =
        this.state.view === "auth"
          ? RENDER_REGIONS.BANNERS | RENDER_REGIONS.ALL
          : RENDER_REGIONS.BANNERS;
      this.render(mask);
      if (this.state.modal === "campsite" && !this.state.demoMode) {
        void this.refreshCampsiteDirectory();
      }
      return true;
    } catch (err) {
      if (!this._destroyed) {
        this.setNotice(
          "danger",
          err?.message
            ? `Failed to initialize PQ crypto worker: ${err.message}`
            : "Failed to initialize post-quantum crypto worker (fail-closed).",
        );
      }
      return false;
    }
  }

  _zeroE2eeState(target = this._e2ee) {
    if (!target) return;
    zeroBytes(target.ikSigPriv);
    zeroBytes(target.dkKemPriv);
    zeroBytes(target.vaultDkKemPriv);
    zeroBytes(target.vaultKey);
    if (target.cekKeyring instanceof Map) {
      for (const epochMap of target.cekKeyring.values()) {
        if (epochMap instanceof Map) {
          for (const cek of epochMap.values()) {
            zeroBytes(cek);
          }
          epochMap.clear();
        }
      }
      target.cekKeyring.clear();
    }
    if (target.treekemLeafStates instanceof Map) {
      for (const ls of target.treekemLeafStates.values()) {
        if (ls?.nodePrivs instanceof Map) {
          for (const priv of ls.nodePrivs.values()) {
            zeroBytes(priv);
          }
          ls.nodePrivs.clear();
        }
      }
      target.treekemLeafStates.clear();
    }
    if (target === this._e2ee && this._dmRatchets instanceof Map) {
      for (const ratchet of this._dmRatchets.values()) {
        try {
          ratchet?.wipe?.();
        } catch {
          // Ignore already-wiped ratchets.
        }
      }
      this._dmRatchets.clear();
    }
    target.peerKeysByDeviceId?.clear?.();
    target.peerKeysByUserId?.clear?.();
    target.tofuFingerprints?.clear?.();
    target.deviceId = null;
    target.vaultDeviceId = null;
    target.ikSigPub = null;
    target.ikSigPriv = null;
    target.dkKemPub = null;
    target.dkKemPriv = null;
    target.vaultDkKemPriv = null;
    target.vaultKey = null;
  }

  _bumpSessionEpoch() {
    this._sessionEpoch += 1;
    this._channelRefreshSeq.clear();
    this._hydrateInflight.clear();
    this._hydrateLastTs.clear();
    return this._sessionEpoch;
  }

  _setCek(channelId, epoch, cek32) {
    const chId = String(channelId || "");
    const ep = Number(epoch);
    if (!chId || !Number.isInteger(ep) || ep < 1) return;
    if (!(cek32 instanceof Uint8Array) || cek32.byteLength !== 32) {
      throw new Error("CEK must be 32 bytes");
    }
    let epochMap = this._e2ee.cekKeyring.get(chId);
    if (!epochMap) {
      epochMap = new Map();
      this._e2ee.cekKeyring.set(chId, epochMap);
    }
    const existing = epochMap.get(ep);
    if (existing) zeroBytes(existing);
    epochMap.set(ep, new Uint8Array(cek32));
  }

  _getCek(channelId, epoch) {
    const chId = String(channelId || "");
    const ep = Number(epoch);
    if (!chId || !Number.isInteger(ep) || ep < 1) return null;
    return this._e2ee.cekKeyring.get(chId)?.get(ep) ?? null;
  }

  _getLatestCek(channelId) {
    const chId = String(channelId || "");
    const epochMap = this._e2ee.cekKeyring.get(chId);
    if (!epochMap || epochMap.size === 0) return null;
    let bestEpoch = -1;
    let bestCek = null;
    for (const [ep, cek] of epochMap.entries()) {
      if (ep > bestEpoch) {
        bestEpoch = ep;
        bestCek = cek;
      }
    }
    return bestCek ? { epoch: bestEpoch, cek: bestCek } : null;
  }

  destroy() {
    this._destroyed = true;
    this._bumpSessionEpoch();
    this._stopToyTimerTick();
    this._cancelAllP2pTransfers();
    this._revokeAllTraceObjectUrls();
    this._revokeAllPreviewObjectUrls();
    this._clearDmCallState();
    clearMarkdownCache();
    this._zeroE2eeState(this._e2ee);
    if (this._homeE2ee) {
      this._zeroE2eeState(this._homeE2ee);
      this._homeE2ee = null;
    }
    if (this._pqWorkerProvider && typeof this._pqWorkerProvider.terminate === "function") {
      try {
        this._pqWorkerProvider.terminate();
      } catch {
        // Ignore worker termination errors.
      }
      this._pqWorkerProvider = null;
    }
    if (this._shell?.virtualList) {
      this._shell.virtualList.destroy();
      this._shell.virtualList = null;
    }
    if (
      typeof window !== "undefined" &&
      typeof window.removeEventListener === "function" &&
      this._onWindowKeyDown
    ) {
      window.removeEventListener("keydown", this._onWindowKeyDown);
    }
    if (this._themeMediaQuery && this._onThemeMediaChange) {
      try {
        if (typeof this._themeMediaQuery.removeEventListener === "function") {
          this._themeMediaQuery.removeEventListener("change", this._onThemeMediaChange);
        } else if (typeof this._themeMediaQuery.removeListener === "function") {
          this._themeMediaQuery.removeListener(this._onThemeMediaChange);
        }
      } catch {
        // Ignore matchMedia cleanup errors.
      }
      this._themeMediaQuery = null;
    }
    this._modalPrevFocus = null;
    if (
      typeof navigator !== "undefined" &&
      navigator.serviceWorker &&
      typeof navigator.serviceWorker.removeEventListener === "function" &&
      this._onSwMessage
    ) {
      navigator.serviceWorker.removeEventListener("message", this._onSwMessage);
    }
    this._campsiteCanvas = null;
    this._lastCampsiteNodes = [];
    if (this._shell) {
      this._shell.workspace = null;
      this._shell.campsiteRefs = null;
      this._shell.toyTimerRefs = null;
      this._shell.modalName = null;
    }
  }

  registerServiceWorker() {
    if (typeof navigator !== "undefined" && "serviceWorker" in navigator) {
      if (typeof navigator.serviceWorker.addEventListener === "function" && this._onSwMessage) {
        navigator.serviceWorker.addEventListener("message", this._onSwMessage);
      }
      navigator.serviceWorker
        .register("/sw.js", { type: "module" })
        .catch(() => {
          // Non-fatal in dev or unsupported contexts.
        });
    }
  }

  async handlePushWakeupMessage(_data) {
    if (this._destroyed || this.state.demoMode || this.state.guestMode) return;
    if (!this.api?.getAccessToken?.()) return;
    await Promise.allSettled([this.refreshHearthStatus(), this.refreshReadStates()]);
  }

  async refreshReadStates() {
    if (this._destroyed || this.state.demoMode || this.state.guestMode) return;
    if (!this.api?.getAccessToken?.() || typeof this.api.listReadStates !== "function") return;
    try {
      const res = await this.api.listReadStates();
      const items = Array.isArray(res) ? res : Array.isArray(res?.items) ? res.items : [];
      if (!items.length) return;
      const unreadByChannel = new Map();
      for (const entry of items) {
        if (!entry?.channel_id) continue;
        unreadByChannel.set(String(entry.channel_id), Math.max(0, Number(entry.unread_count ?? 0) || 0));
      }
      if (!unreadByChannel.size) return;
      this.state.channels = this.state.channels.map((ch) =>
        unreadByChannel.has(ch.id) ? { ...ch, unread: unreadByChannel.get(ch.id) } : ch,
      );
      this.state.dms = this.state.dms.map((dm) =>
        unreadByChannel.has(dm.channelId) ? { ...dm, unread: unreadByChannel.get(dm.channelId) } : dm,
      );
      this.render(RENDER_REGIONS.SIDEBAR);
    } catch {
      // Non-fatal when read-states endpoint is unavailable.
    }
  }

  async _decryptSparkNoteIfPossible(spark) {
    if (!spark || !spark.hasEncryptedNote) return spark;
    const cekEntry = this._getCek(spark.channel_id, spark.epoch) ?? this._getLatestCek(spark.channel_id);
    const cek = cekEntry instanceof Uint8Array ? cekEntry : cekEntry?.cek ?? null;
    if (!(cek instanceof Uint8Array)) return spark;

    let senderPub = null;
    const userEntry = this.state.usersById[spark.user_id];
    const cachedPubB64 = userEntry?.ik_sig_pub ?? userEntry?.ik_sig_pub_b64 ?? null;
    if (typeof cachedPubB64 === "string" && cachedPubB64) {
      try {
        senderPub = fromBase64(cachedPubB64);
      } catch {
        senderPub = null;
      }
    }
    if (!senderPub && typeof this.api.listUserKeys === "function" && spark.user_id) {
      try {
        const keys = await this.api.listUserKeys(spark.user_id);
        const list = Array.isArray(keys) ? keys : Array.isArray(keys?.devices) ? keys.devices : [];
        const dev = list.find((d) => typeof (d?.ik_sig_pub ?? d?.ik_sig_pub_b64) === "string");
        const pubB64 = dev?.ik_sig_pub ?? dev?.ik_sig_pub_b64 ?? "";
        if (pubB64) {
          senderPub = fromBase64(pubB64);
        }
      } catch {
        senderPub = null;
      }
    }
    if (!senderPub) return spark;

    const res = await verifyAndDecryptSparkNote({
      spark,
      channelId: spark.channel_id,
      sparkId: spark.spark_id,
      userId: spark.user_id,
      epoch: spark.epoch,
      cek,
      senderIkSigPub: senderPub,
    });
    if (res.ok && res.verified) {
      return { ...spark, decryptedNote: res.note, noteVerified: true };
    }
    return { ...spark, decryptedNote: "", noteVerified: false };
  }

  async refreshHearthStatus() {
    if (this._destroyed || this.state.demoMode || this.state.guestMode) return;
    if (!this.api?.getAccessToken?.() || typeof this.api.getHearthStatus !== "function") return;
    try {
      const raw = await this.api.getHearthStatus();
      const next = normalizeHearthStatus(raw, this.state.user?.id);
      const decryptedSparks = await Promise.all(
        next.activeSparks.map((s) => this._decryptSparkNoteIfPossible(s)),
      );
      if (this._destroyed) return;
      this.state.hearthStatus = { ...next, activeSparks: decryptedSparks };
      this.render(
        RENDER_REGIONS.SIDEBAR |
          RENDER_REGIONS.HEADER |
          (this.state.modal === "spark" ? RENDER_REGIONS.MODAL : 0),
      );
    } catch {
      // Non-fatal if hearth endpoint is unavailable on older servers.
    }
  }

  openSparkModal() {
    const defaultCh =
      this.state.channels.find((c) => c.id === this.state.activeChannelId)?.id ||
      this.state.channels[0]?.id ||
      "";
    this.state.sparkDraftChannelId = defaultCh;
    this.state.modal = "spark";
    this.render(RENDER_REGIONS.MODAL);
  }

  async lightSpark({ channelId = null, noteText = null, ttlMinutes = null } = {}) {
    if (this.state.guestMode) return false;
    const chId = String(
      channelId ?? this.state.sparkDraftChannelId ?? this.state.activeChannelId ?? this.state.channels[0]?.id ?? "",
    )
      .trim()
      .toLowerCase();
    const note = String(noteText ?? this.state.sparkDraftNote ?? "").trim().slice(0, 140);
    const ttl = Math.min(120, Math.max(5, Number(ttlMinutes ?? this.state.sparkDraftTtlMinutes ?? 20) || 20));
    if (!chId) {
      this.setNotice("warning", "Select a channel before lighting a spark.");
      return false;
    }

    const ch = this.state.channels.find((c) => String(c.id).toLowerCase() === chId);
    const epoch = Math.max(1, Number(ch?.epoch ?? 1) || 1);
    const selfId = String(this.state.user?.id ?? "local-user").trim().toLowerCase();
    const sparkId = generateUuidV4();

    if (this.state.demoMode) {
      const spark = normalizeSpark({
        spark_id: sparkId,
        channel_id: chId,
        user_id: selfId,
        username: this.state.user?.username || "you",
        epoch,
        ttl_minutes: ttl,
        decryptedNote: note,
        noteVerified: Boolean(note),
      });
      const others = this.state.hearthStatus.activeSparks.filter((s) => s.user_id !== selfId);
      this.state.hearthStatus = {
        ...this.state.hearthStatus,
        activeSparks: [spark, ...others],
        mySparkId: sparkId,
        mySparkChannelId: chId,
      };
      this.state.sparkDraftNote = "";
      this.state.modal = null;
      this.setNotice("success", `Spark lit for ${ttl}m in #${ch?.name || "channel"}.`);
      this.render(RENDER_REGIONS.SIDEBAR | RENDER_REGIONS.HEADER | RENDER_REGIONS.MODAL);
      return true;
    }

    const payload = {
      id: sparkId,
      channel_id: chId,
      ttl_minutes: ttl,
    };

    if (note) {
      const cek = this._getCek(ch?.id ?? chId, epoch) ?? this._getLatestCek(ch?.id ?? chId)?.cek ?? null;
      if (!(cek instanceof Uint8Array) || !this._e2ee?.ikSigPriv) {
        this.setNotice(
          "danger",
          "Cannot encrypt Spark note: channel CEK or post-quantum signing key is unavailable (fail-closed).",
        );
        return false;
      }
      const enc = await encryptAndSignSparkNote({
        channelId: chId,
        sparkId,
        userId: selfId,
        epoch,
        note,
        cek,
        ikSigPriv: this._e2ee.ikSigPriv,
      });
      payload.epoch = enc.epoch;
      if (this._e2ee?.deviceId) payload.sender_device_id = String(this._e2ee.deviceId);
      payload.note_nonce = enc.nonce;
      payload.note_ciphertext = enc.ciphertext;
      payload.sender_sig = enc.sender_sig;
    }

    this.state.sparkBusy = true;
    this.render(RENDER_REGIONS.MODAL);
    try {
      const res = await this.api.lightSpark(payload);
      const normalized = normalizeSpark({
        ...(res && typeof res === "object" ? res : {}),
        spark_id: res?.spark_id ?? sparkId,
        channel_id: res?.channel_id ?? chId,
        user_id: res?.user_id ?? selfId,
        username: this.state.user?.username || "you",
        epoch: res?.epoch ?? epoch,
        ttl_minutes: res?.ttl_minutes ?? ttl,
        decryptedNote: note,
        noteVerified: Boolean(note),
      });
      const others = this.state.hearthStatus.activeSparks.filter(
        (s) => s.user_id !== selfId && s.spark_id !== normalized.spark_id,
      );
      this.state.hearthStatus = {
        ...this.state.hearthStatus,
        activeSparks: [normalized, ...others],
        mySparkId: normalized.spark_id,
        mySparkChannelId: normalized.channel_id,
      };
      this.state.sparkDraftNote = "";
      this.state.modal = null;
      this.setNotice("success", `Spark lit for ${ttl}m.`);
      this.render(RENDER_REGIONS.SIDEBAR | RENDER_REGIONS.HEADER | RENDER_REGIONS.MODAL);
      return true;
    } catch (err) {
      this.setNotice("danger", err?.message || "Failed to light spark.");
      return false;
    } finally {
      this.state.sparkBusy = false;
      if (this.state.modal === "spark") this.render(RENDER_REGIONS.MODAL);
    }
  }

  async extinguishSpark() {
    if (this.state.guestMode) return false;
    const selfId = String(this.state.user?.id ?? "local-user").trim().toLowerCase();
    const mySparkId = this.state.hearthStatus.mySparkId;
    if (!this.state.demoMode && typeof this.api.extinguishSpark === "function") {
      try {
        await this.api.extinguishSpark();
      } catch (err) {
        this.setNotice("danger", err?.message || "Failed to extinguish spark.");
        return false;
      }
    }
    this.state.hearthStatus = {
      ...this.state.hearthStatus,
      activeSparks: this.state.hearthStatus.activeSparks.filter(
        (s) => s.spark_id !== mySparkId && s.user_id !== selfId,
      ),
      mySparkId: null,
      mySparkChannelId: null,
    };
    this.setNotice("success", "Spark extinguished.");
    this.render(
      RENDER_REGIONS.SIDEBAR |
        RENDER_REGIONS.HEADER |
        (this.state.modal === "spark" ? RENDER_REGIONS.MODAL : 0),
    );
    return true;
  }

  _revokeTraceObjectUrl(url) {
    if (!url || typeof url !== "string") return;
    if (this._traceObjectUrls) this._traceObjectUrls.delete(url);
    if (typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") {
      try {
        URL.revokeObjectURL(url);
      } catch {
        // Ignore revoke errors.
      }
    }
  }

  _revokeAllTraceObjectUrls() {
    if (this._traceObjectUrls && this._traceObjectUrls.size > 0) {
      for (const url of [...this._traceObjectUrls]) {
        this._revokeTraceObjectUrl(url);
      }
      this._traceObjectUrls.clear();
    }
    const map = this.state?.tracesByChannel;
    if (map && typeof map === "object") {
      for (const chId of Object.keys(map)) {
        const list = map[chId];
        if (!Array.isArray(list)) continue;
        let changed = false;
        const next = list.map((t) => {
          if (t && t.mediaBlobUrl) {
            changed = true;
            return { ...t, mediaBlobUrl: "" };
          }
          return t;
        });
        if (changed) map[chId] = next;
      }
    }
  }

  _lookupTraceSenderPub(trace) {
    if (!trace) return null;
    if (trace.sender_device_id && this._e2ee?.peerKeysByDeviceId instanceof Map) {
      const devEntry = this._e2ee.peerKeysByDeviceId.get(trace.sender_device_id);
      if (devEntry?.ikSigPub instanceof Uint8Array) return devEntry.ikSigPub;
      const b64 = devEntry?.ik_sig_pub ?? devEntry?.ik_sig_pub_b64 ?? "";
      if (typeof b64 === "string" && b64) {
        try {
          return fromBase64(b64);
        } catch {
          // fall through
        }
      }
    }
    if (
      this._e2ee?.deviceId &&
      trace.sender_device_id &&
      String(this._e2ee.deviceId) === String(trace.sender_device_id) &&
      this._e2ee?.ikSigPub instanceof Uint8Array
    ) {
      return this._e2ee.ikSigPub;
    }
    if (
      this.state.user?.id &&
      trace.author_id &&
      String(this.state.user.id).toLowerCase() === String(trace.author_id).toLowerCase() &&
      this._e2ee?.ikSigPub instanceof Uint8Array
    ) {
      return this._e2ee.ikSigPub;
    }
    const userEntry = this.state.usersById?.[trace.author_id];
    const cachedPubB64 = userEntry?.ik_sig_pub ?? userEntry?.ik_sig_pub_b64 ?? null;
    if (typeof cachedPubB64 === "string" && cachedPubB64) {
      try {
        return fromBase64(cachedPubB64);
      } catch {
        return null;
      }
    }
    return null;
  }

  async _decryptTraceIfPossible(channelId, trace) {
    if (!trace) return trace;
    const chId = String(channelId || trace.channel_id || "").trim().toLowerCase();
    const cekEntry = this._getCek(chId, trace.epoch) ?? this._getLatestCek(chId);
    const cek = cekEntry instanceof Uint8Array ? cekEntry : cekEntry?.cek ?? null;
    if (!(cek instanceof Uint8Array)) {
      return { ...trace, verified: false, meta: null, decryptError: "missing_cek" };
    }

    let senderPub = this._lookupTraceSenderPub(trace);
    if (!senderPub && typeof this.api?.listUserKeys === "function" && trace.author_id) {
      try {
        const keys = await this.api.listUserKeys(trace.author_id);
        const list = Array.isArray(keys) ? keys : Array.isArray(keys?.devices) ? keys.devices : [];
        const matched =
          (trace.sender_device_id
            ? list.find((d) => String(d?.device_id ?? d?.id ?? "") === String(trace.sender_device_id))
            : null) ?? list.find((d) => typeof (d?.ik_sig_pub ?? d?.ik_sig_pub_b64) === "string");
        const pubB64 = matched?.ik_sig_pub ?? matched?.ik_sig_pub_b64 ?? "";
        if (pubB64) senderPub = fromBase64(pubB64);
      } catch {
        senderPub = null;
      }
    }
    if (!senderPub) {
      return { ...trace, verified: false, meta: null, decryptError: "missing_sender_key" };
    }

    const res = await verifyAndDecryptTraceMeta({
      trace,
      channelId: chId,
      traceId: trace.id,
      surfaceId: trace.surface_id,
      authorId: trace.author_id,
      epoch: trace.epoch,
      cek,
      senderIkSigPub: senderPub,
    });
    if (res.ok && res.verified) {
      return { ...trace, verified: true, meta: res.meta, decryptError: "" };
    }
    return { ...trace, verified: false, meta: null, decryptError: res.error || "verification_failed" };
  }

  _getEmberInfo(channelId) {
    const norm = String(channelId ?? "").trim().toLowerCase();
    if (!norm) return null;
    return this.state.emberByChannel?.[norm] ?? null;
  }

  async refreshChannelTraces(channelId) {
    if (this._destroyed || this.state.guestMode) return;
    const normChId = String(channelId ?? this.state.activeChannelId ?? "").trim().toLowerCase();
    if (!normChId) return;
    if (this.state.demoMode || typeof this.api?.getChannelTraces !== "function") {
      if (this.state.modal === "traces") this.render(RENDER_REGIONS.MODAL);
      return;
    }
    if (!this.api?.getAccessToken?.()) return;
    this.state.tracesLoading = true;
    this.state.tracesError = "";
    if (this.state.modal === "traces") this.render(RENDER_REGIONS.MODAL);
    try {
      const res = await this.api.getChannelTraces(normChId);
      if (this._destroyed) return;
      const tier = normalizeEmberTier(res?.ember_tier);
      const warmth = Number.isFinite(Number(res?.ember_warmth)) ? Number(res.ember_warmth) : 0;
      this.state.emberByChannel = {
        ...this.state.emberByChannel,
        [normChId]: { ember_warmth: warmth, ember_tier: tier },
      };
      const rawTraces = Array.isArray(res?.traces) ? res.traces : [];
      const normalized = rawTraces.map((t) => normalizeTrace(t, normChId)).filter(Boolean);
      const decrypted = await Promise.all(
        normalized.map((t) => this._decryptTraceIfPossible(normChId, t)),
      );
      if (this._destroyed) return;
      const prevList = Array.isArray(this.state.tracesByChannel[normChId])
        ? this.state.tracesByChannel[normChId]
        : [];
      for (const old of prevList) {
        if (old?.mediaBlobUrl) this._revokeTraceObjectUrl(old.mediaBlobUrl);
      }
      this.state.tracesByChannel = {
        ...this.state.tracesByChannel,
        [normChId]: decrypted,
      };
    } catch (err) {
      this.state.tracesError = err?.message || "Failed to load hearth traces.";
    } finally {
      this.state.tracesLoading = false;
      this.render(
        RENDER_REGIONS.SIDEBAR |
          RENDER_REGIONS.HEADER |
          (this.state.modal === "traces" ? RENDER_REGIONS.MODAL : 0),
      );
    }
  }

  openTracesModal(channelId = null) {
    if (this.state.guestMode) return;
    const targetChId = String(channelId ?? this.state.activeChannelId ?? this.state.channels[0]?.id ?? "")
      .trim()
      .toLowerCase();
    if (!targetChId) return;
    this.state.tracesModalChannelId = targetChId;
    this.state.tracesError = "";
    this.state.modal = "traces";
    this.render(RENDER_REGIONS.MODAL);
    void this.refreshChannelTraces(targetChId);
  }

  _closeActiveModal({ restoreFocus = true } = {}) {
    if (!this.state.modal) return;
    if (this.state.modal === "traces") {
      this._revokeAllTraceObjectUrls();
      this.state.tracesModalChannelId = "";
      this.state.tracesError = "";
    }
    if (this.state.modal === "tabletop") {
      this._clearTabletopPrivateSlice();
      this.state.tabletopSecretPeek = false;
      this.state.tabletopError = "";
      this.state.tabletopNotice = "";
      this._tabletopCanvas = null;
    }
    if (this.state.modal === "profile") {
      this.state.mfaDisablePassword = "";
      this.state.mfaDisableCode = "";
      this.state.mfaEnrollCode = "";
    }
    this.state.modal = null;
    this.state.aiMemoryModalAgent = null;
    this.state.themeImportError = "";
    this.render(RENDER_REGIONS.MODAL);
    if (restoreFocus && this._modalPrevFocus && typeof this._modalPrevFocus.focus === "function") {
      const target = this._modalPrevFocus;
      this._modalPrevFocus = null;
      try {
        target.focus();
      } catch {
        // Ignore focus errors on detached elements.
      }
    } else if (!restoreFocus) {
      this._modalPrevFocus = null;
    }
  }

  closeTracesModal() {
    if (this.state.modal === "traces") {
      this._closeActiveModal({ restoreFocus: true });
      return;
    }
    this._revokeAllTraceObjectUrls();
    this.state.tracesModalChannelId = "";
    this.state.tracesError = "";
  }

  async postTraceNote({ channelId = null, surfaceId = null, title = null, body = null, ttlHours = null } = {}) {
    if (this.state.guestMode) return false;
    const chId = String(
      channelId ?? this.state.tracesModalChannelId ?? this.state.activeChannelId ?? "",
    )
      .trim()
      .toLowerCase();
    const surf = String(surfaceId ?? this.state.traceDraftSurfaceId ?? "default").trim() || "default";
    const cleanTitle = String(title ?? this.state.traceDraftTitle ?? "").trim().slice(0, 120);
    const cleanBody = String(body ?? this.state.traceDraftBody ?? "").trim().slice(0, 1500);
    const ttl = Math.min(720, Math.max(1, Number(ttlHours ?? this.state.traceDraftTtlHours ?? 168) || 168));
    if (!chId) {
      this.state.tracesError = "Select a channel first.";
      if (this.state.modal === "traces") this.render(RENDER_REGIONS.MODAL);
      return false;
    }
    if (!cleanTitle && !cleanBody) {
      this.state.tracesError = "Enter a title or note body.";
      if (this.state.modal === "traces") this.render(RENDER_REGIONS.MODAL);
      return false;
    }

    const ch = this.state.channels.find((c) => String(c.id).toLowerCase() === chId);
    const epoch = Math.max(1, Number(ch?.epoch ?? 1) || 1);
    const selfId = String(this.state.user?.id ?? "local-user").trim().toLowerCase();
    const traceId = generateUuidV4();

    if (this.state.demoMode) {
      const demoTrace = normalizeTrace(
        {
          id: traceId,
          channel_id: chId,
          surface_id: surf,
          trace_kind: "pin_note",
          author_id: selfId,
          author_username: this.state.user?.username || "you",
          epoch,
          ttl_hours: ttl,
          expected_blob_bytes: 0,
          verified: true,
          meta: { v: 1, kind: "pin_note", title: cleanTitle, body: cleanBody },
          created_at: new Date().toISOString(),
        },
        chId,
      );
      const existing = Array.isArray(this.state.tracesByChannel[chId])
        ? this.state.tracesByChannel[chId]
        : [];
      this.state.tracesByChannel = {
        ...this.state.tracesByChannel,
        [chId]: [demoTrace, ...existing],
      };
      this.state.traceDraftTitle = "";
      this.state.traceDraftBody = "";
      this.state.tracesError = "";
      this.render(RENDER_REGIONS.MODAL);
      return true;
    }

    const cekEntry = this._getCek(ch?.id ?? chId, epoch) ?? this._getLatestCek(ch?.id ?? chId);
    const cek = cekEntry instanceof Uint8Array ? cekEntry : cekEntry?.cek ?? null;
    if (!(cek instanceof Uint8Array) || !this._e2ee?.ikSigPriv) {
      this.state.tracesError =
        "Cannot encrypt trace note: channel CEK or post-quantum signing key is unavailable (fail-closed).";
      if (this.state.modal === "traces") this.render(RENDER_REGIONS.MODAL);
      return false;
    }

    this.state.tracesBusy = true;
    this.state.tracesError = "";
    if (this.state.modal === "traces") this.render(RENDER_REGIONS.MODAL);
    try {
      const enc = await encryptAndSignTrace({
        channelId: chId,
        traceId,
        surfaceId: surf,
        authorId: selfId,
        senderDeviceId: this._e2ee?.deviceId ? String(this._e2ee.deviceId) : "",
        epoch,
        ttlHours: ttl,
        kind: "pin_note",
        meta: { title: cleanTitle, body: cleanBody },
        cek,
        ikSigPriv: this._e2ee.ikSigPriv,
      });
      const res = await this.api.createChannelTrace(chId, enc.payload);
      const created = normalizeTrace(
        {
          ...(res && typeof res === "object" ? res : {}),
          id: res?.id ?? enc.id,
          channel_id: res?.channel_id ?? chId,
          surface_id: res?.surface_id ?? surf,
          trace_kind: "pin_note",
          author_id: res?.author_id ?? selfId,
          author_username: this.state.user?.username || "you",
          epoch: res?.epoch ?? epoch,
          ttl_hours: res?.ttl_hours ?? ttl,
          expected_blob_bytes: 0,
          verified: true,
          meta: { v: 1, kind: "pin_note", title: cleanTitle, body: cleanBody },
        },
        chId,
      );
      const prev = Array.isArray(this.state.tracesByChannel[chId])
        ? this.state.tracesByChannel[chId]
        : [];
      const deduped = prev.filter((t) => t.id !== created.id);
      this.state.tracesByChannel = {
        ...this.state.tracesByChannel,
        [chId]: [created, ...deduped],
      };
      this.state.traceDraftTitle = "";
      this.state.traceDraftBody = "";
      this.setNotice("success", "Encrypted trace note pinned.");
      return true;
    } catch (err) {
      this.state.tracesError = err?.message || "Failed to post encrypted trace note.";
      return false;
    } finally {
      this.state.tracesBusy = false;
      if (this.state.modal === "traces") this.render(RENDER_REGIONS.MODAL);
    }
  }

  async loadTraceMedia(channelId, trace) {
    const chId = String(channelId ?? trace?.channel_id ?? "").trim().toLowerCase();
    const tid = String(trace?.id ?? "").trim().toLowerCase();
    if (!chId || !tid || !trace?.verified || !trace?.meta) return null;
    if (trace.trace_kind === "pin_note") return null;
    if (trace.has_blob === false) {
      this._updateTraceItem(chId, tid, { mediaError: "Media blob upload pending.", mediaLoading: false });
      return null;
    }
    if (
      trace.trace_kind === "audio_postcard" &&
      (!Number.isInteger(trace.meta.duration_ms) || trace.meta.duration_ms > TRACE_AUDIO_MAX_DURATION_MS)
    ) {
      this._updateTraceItem(chId, tid, { mediaError: "Audio postcard exceeds 15s limit.", mediaLoading: false });
      return null;
    }
    this._updateTraceItem(chId, tid, { mediaLoading: true, mediaError: "" });
    try {
      const rawBuf = await this.api.downloadTraceBlob(chId, tid);
      const dec = await decryptTraceBlob({
        meta: trace.meta,
        blobCiphertext: rawBuf,
        channelId: chId,
        traceId: tid,
        surfaceId: trace.surface_id,
        expectedBlobBytes: trace.expected_blob_bytes,
      });
      if (!dec.ok || !dec.bytes) {
        this._updateTraceItem(chId, tid, {
          mediaLoading: false,
          mediaError: dec.error || "Media verification failed.",
        });
        return null;
      }
      const mimeType =
        trace.trace_kind === "pin_image"
          ? TRACE_SAFE_IMAGE_MIMES.has(dec.mime)
            ? dec.mime
            : "image/png"
          : resolveTraceAudioMime(dec.codec);
      if (typeof Blob !== "undefined" && typeof URL !== "undefined" && typeof URL.createObjectURL === "function") {
        if (trace.mediaBlobUrl) this._revokeTraceObjectUrl(trace.mediaBlobUrl);
        const blob = new Blob([dec.bytes], { type: mimeType });
        const url = URL.createObjectURL(blob);
        this._traceObjectUrls.add(url);
        this._updateTraceItem(chId, tid, { mediaLoading: false, mediaBlobUrl: url, mediaError: "" });
        return url;
      }
      this._updateTraceItem(chId, tid, { mediaLoading: false, mediaError: "" });
      return dec.bytes;
    } catch (err) {
      this._updateTraceItem(chId, tid, {
        mediaLoading: false,
        mediaError: err?.message || "Failed to load encrypted trace media.",
      });
      return null;
    }
  }

  _updateTraceItem(channelId, traceId, patch) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const tid = String(traceId ?? "").trim().toLowerCase();
    const list = this.state.tracesByChannel?.[chId];
    if (!Array.isArray(list)) return;
    this.state.tracesByChannel = {
      ...this.state.tracesByChannel,
      [chId]: list.map((t) => (t.id === tid ? { ...t, ...patch } : t)),
    };
    if (this.state.modal === "traces") this.render(RENDER_REGIONS.MODAL);
  }

  async deleteTrace(channelId, traceId) {
    if (this.state.guestMode) return false;
    const chId = String(channelId ?? "").trim().toLowerCase();
    const tid = String(traceId ?? "").trim().toLowerCase();
    if (!chId || !tid) return false;
    if (!this.state.demoMode && typeof this.api?.deleteChannelTrace === "function") {
      try {
        await this.api.deleteChannelTrace(chId, tid);
      } catch (err) {
        this.state.tracesError = err?.message || "Failed to delete trace.";
        if (this.state.modal === "traces") this.render(RENDER_REGIONS.MODAL);
        return false;
      }
    }
    const list = Array.isArray(this.state.tracesByChannel?.[chId])
      ? this.state.tracesByChannel[chId]
      : [];
    const target = list.find((t) => t.id === tid);
    if (target?.mediaBlobUrl) this._revokeTraceObjectUrl(target.mediaBlobUrl);
    this.state.tracesByChannel = {
      ...this.state.tracesByChannel,
      [chId]: list.filter((t) => t.id !== tid),
    };
    this.render(
      RENDER_REGIONS.HEADER | (this.state.modal === "traces" ? RENDER_REGIONS.MODAL : 0),
    );
    return true;
  }

  async refreshMfaStatus() {
    if (this.state.demoMode || !this.api.getAccessToken()) return;
    this.state.mfaError = "";
    try {
      const st = await this.api.getMfaStatus();
      this.state.mfaStatus = st ?? null;
    } catch (err) {
      this.state.mfaError = err?.message || "Could not load two-step sign-in status.";
    } finally {
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  }

  async startMfaEnrollment() {
    if (this.state.demoMode) {
      this.state.mfaError = "Two-step sign-in requires a live Campfire server connection.";
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return;
    }
    this.state.mfaBusy = true;
    this.state.mfaError = "";
    this.state.mfaBackupCodes = null;
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    try {
      const res = await this.api.enrollMfa();
      this.state.mfaEnrollData = res ?? null;
      this.state.mfaEnrollCode = "";
    } catch (err) {
      this.state.mfaError = err?.message || "Could not start two-step sign-in setup.";
    } finally {
      this.state.mfaBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  }

  async confirmMfaEnrollment() {
    const enroll = this.state.mfaEnrollData;
    const code = String(this.state.mfaEnrollCode || "").trim();
    if (!enroll || !/^\d{6}$/.test(code)) {
      this.state.mfaError = "Enter the 6-digit code from your authenticator app.";
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return;
    }
    this.state.mfaBusy = true;
    this.state.mfaError = "";
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    try {
      const res = await this.api.confirmMfa(enroll.pending_enrollment_token, code);
      this.state.mfaBackupCodes = Array.isArray(res?.backup_codes) ? res.backup_codes : null;
      this.state.mfaEnrollData = null;
      this.state.mfaEnrollCode = "";
      this.state.mfaStatus = await this.api.getMfaStatus().catch(() => ({
        ...(this.state.mfaStatus ?? {}),
        mfa_enabled: true,
      }));
      this.setNotice("success", "Two-step sign-in enabled. Save your backup codes now.");
    } catch (err) {
      this.state.mfaError = err?.message || "Could not verify your authenticator code.";
    } finally {
      this.state.mfaBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  }

  async disableMfaAccount() {
    const password = String(this.state.mfaDisablePassword || "");
    const code = String(this.state.mfaDisableCode || "").trim();
    const username = String(this.state.user?.username || "").trim();
    if (!password || !code || !username) {
      this.state.mfaError = "Enter your account password and a current 6-digit or backup code.";
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return;
    }
    this.state.mfaBusy = true;
    this.state.mfaError = "";
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    let derived = null;
    try {
      const challenge = await this.api.loginChallenge(username);
      const saltBytes = fromBase64(challenge.auth_salt);
      derived = await derivePasswordKeys(password, saltBytes, challenge.kdf_params_json);
      if (derived.master) zeroBytes(derived.master);
      if (derived.vaultKey) zeroBytes(derived.vaultKey);
      const isTotp = /^\d{6}$/.test(code);
      await this.api.disableMfa({
        auth_secret_b64: toBase64(derived.authSecret),
        totp_code: isTotp ? code : undefined,
        backup_code: isTotp ? undefined : code,
      });
      this.state.mfaDisablePassword = "";
      this.state.mfaDisableCode = "";
      this.state.mfaDisableOpen = false;
      this.state.mfaBackupCodes = null;
      this.state.mfaStatus = await this.api.getMfaStatus().catch(() => ({
        ...(this.state.mfaStatus ?? {}),
        mfa_enabled: false,
        backup_codes_remaining: 0,
      }));
      this.setNotice("success", "Two-step sign-in disabled.");
    } catch (err) {
      this.state.mfaError = err?.message || "Could not disable two-step sign-in.";
    } finally {
      if (derived?.authSecret) zeroBytes(derived.authSecret);
      this.state.mfaDisablePassword = "";
      this.state.mfaBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  }

  _buildQrCodeNode(otpauthUri) {
    let qr;
    try {
      qr = qrToSvgPath(String(otpauthUri || ""), 4);
    } catch (err) {
      return el("div", { className: "muted" }, [
        `QR code unavailable (${err?.message || "URI too long"}). Use the manual setup secret below instead.`,
      ]);
    }
    const SVG_NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", "qr-code-svg");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Authenticator QR code");
    svg.setAttribute("viewBox", `0 0 ${qr.viewBoxSize} ${qr.viewBoxSize}`);
    const pathEl = document.createElementNS(SVG_NS, "path");
    pathEl.setAttribute("d", qr.pathData);
    svg.appendChild(pathEl);
    return el("div", { className: "qr-code-frame" }, [svg]);
  }

  _renderMfaSection() {
    const mfa = this.state.mfaStatus;
    const enroll = this.state.mfaEnrollData;
    const backupCodes = this.state.mfaBackupCodes;
    const statusLabel = mfa?.mfa_enabled
      ? `Enabled (${Number(mfa.backup_codes_remaining) || 0} backup left)`
      : mfa?.mfa_enrollment_required
        ? "Required by server"
        : "Off";
    const children = [
      el("div", { className: "row-inline" }, [
        el("div", { className: "section-label" }, ["Two-Step Sign-In (TOTP)"]),
        el("span", { className: "muted" }, [statusLabel]),
      ]),
    ];
    if (this.state.mfaError) {
      children.push(el("div", { className: "muted push-error", role: "alert" }, [this.state.mfaError]));
    }
    if (!mfa?.mfa_enabled && !enroll) {
      children.push(
        el("div", { className: "row-inline" }, [
          el(
            "button",
            {
              type: "button",
              className: "primary",
              disabled: this.state.mfaBusy,
              onClick: () => {
                void this.startMfaEnrollment();
              },
            },
            ["Set Up Two-Step Sign-In"],
          ),
        ]),
      );
    }
    if (enroll) {
      const codeInput = el("input", {
        type: "text",
        maxlength: "6",
        placeholder: "123456",
        "aria-label": "6-digit authenticator code",
        value: String(this.state.mfaEnrollCode || ""),
        onInput: (e) => {
          this.state.mfaEnrollCode = e.target.value;
        },
      });
      children.push(
        el("div", { className: "mfa-stack" }, [
          el("div", { className: "muted" }, [
            "Scan this QR code or add the setup secret to your authenticator app, then enter the 6-digit code it displays.",
          ]),
          this._buildQrCodeNode(enroll.otpauth_uri),
          el("div", { className: "field" }, [
            el("label", {}, ["Manual Setup Secret"]),
            el("code", { className: "mfa-secret-code" }, [String(enroll.secret_b32 || "")]),
          ]),
          el("div", { className: "row-inline" }, [
            codeInput,
            el(
              "button",
              {
                type: "button",
                className: "primary",
                disabled: this.state.mfaBusy,
                onClick: () => {
                  void this.confirmMfaEnrollment();
                },
              },
              ["Verify & Enable"],
            ),
            el(
              "button",
              {
                type: "button",
                className: "ghost",
                onClick: () => {
                  this.state.mfaEnrollData = null;
                  this.state.mfaEnrollCode = "";
                  this.state.mfaError = "";
                  if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
                },
              },
              ["Cancel"],
            ),
          ]),
        ]),
      );
    }
    if (Array.isArray(backupCodes) && backupCodes.length > 0) {
      children.push(
        el("div", { className: "mfa-stack" }, [
          el("div", { className: "muted" }, ["Single-Use Backup Codes (save these now):"]),
          el(
            "div",
            { className: "backup-codes-grid" },
            backupCodes.map((code) => el("code", { className: "backup-code-item" }, [String(code)])),
          ),
        ]),
      );
    }
    if (mfa?.mfa_enabled) {
      children.push(
        el("div", { className: "row-inline" }, [
          el(
            "button",
            {
              type: "button",
              className: "danger",
              disabled: this.state.mfaBusy || Boolean(mfa.mfa_enrollment_required),
              onClick: () => {
                this.state.mfaDisableOpen = !this.state.mfaDisableOpen;
                this.state.mfaDisablePassword = "";
                this.state.mfaDisableCode = "";
                this.state.mfaError = "";
                if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
              },
            },
            ["Disable Two-Step Sign-In"],
          ),
        ]),
      );
      if (this.state.mfaDisableOpen) {
        const passInput = el("input", {
          type: "password",
          placeholder: "Account password",
          "aria-label": "Account password",
          value: String(this.state.mfaDisablePassword || ""),
          onInput: (e) => {
            this.state.mfaDisablePassword = e.target.value;
          },
        });
        const codeInput = el("input", {
          type: "text",
          placeholder: "6-digit or backup code",
          "aria-label": "Current authenticator or backup code",
          value: String(this.state.mfaDisableCode || ""),
          onInput: (e) => {
            this.state.mfaDisableCode = e.target.value;
          },
        });
        children.push(
          el("div", { className: "mfa-stack" }, [
            passInput,
            codeInput,
            el("div", { className: "row-inline" }, [
              el(
                "button",
                {
                  type: "button",
                  className: "danger",
                  disabled: this.state.mfaBusy,
                  onClick: () => {
                    void this.disableMfaAccount();
                  },
                },
                ["Confirm Disable"],
              ),
              el(
                "button",
                {
                  type: "button",
                  className: "ghost",
                  onClick: () => {
                    this.state.mfaDisableOpen = false;
                    this.state.mfaDisablePassword = "";
                    this.state.mfaDisableCode = "";
                    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
                  },
                },
                ["Cancel"],
              ),
            ]),
          ]),
        );
      }
    }
    return el("div", { className: "settings-section mfa-section" }, children);
  }

  async refreshNotificationSettings() {
    if (this._destroyed || this.state.demoMode || this.state.guestMode) return;
    if (!this.api?.getAccessToken?.()) return;
    this.state.pushBusy = true;
    this.state.pushError = "";
    try {
      const [prefsRes, subsRes, vapidRes] = await Promise.allSettled([
        this.api.getNotificationPreferences(),
        this.api.listPushSubscriptions(),
        this.api.getVapidPublicKey(),
      ]);
      if (this._destroyed) return;
      if (prefsRes.status === "fulfilled" && prefsRes.value) {
        this.state.notificationPrefs = sanitizeNotificationPrefs(prefsRes.value, this.state.notificationPrefs);
      }
      if (subsRes.status === "fulfilled") {
        const list = Array.isArray(subsRes.value)
          ? subsRes.value
          : Array.isArray(subsRes.value?.items)
            ? subsRes.value.items
            : [];
        this.state.pushSubscriptions = list;
        this.state.pushStatus = list.length > 0 ? "subscribed" : "idle";
      }
      if (vapidRes.status === "fulfilled" && vapidRes.value) {
        this.state.vapidPublicKey = String(
          vapidRes.value.public_key_b64url ??
            vapidRes.value.vapid_public_key ??
            vapidRes.value.public_key ??
            "",
        ).trim();
      }
    } catch (err) {
      this.state.pushError = err?.message || "Failed to load notification settings.";
    } finally {
      this.state.pushBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  }

  async saveNotificationPreferences(patch = {}) {
    const nextPrefs = sanitizeNotificationPrefs(
      { ...this.state.notificationPrefs, ...patch },
      this.state.notificationPrefs,
    );
    this.state.pushError = "";
    if (this.state.demoMode) {
      this.state.notificationPrefs = nextPrefs;
      this.setNotice("success", "Notification preferences updated (preview).");
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return true;
    }
    this.state.pushBusy = true;
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    try {
      const saved = await this.api.updateNotificationPreferences(toServerNotificationPrefs(nextPrefs));
      this.state.notificationPrefs = sanitizeNotificationPrefs(saved ?? nextPrefs, nextPrefs);
      this.setNotice("success", "Notification preferences saved.");
      return true;
    } catch (err) {
      this.state.pushError = err?.message || "Failed to save notification preferences.";
      this.setNotice("danger", this.state.pushError);
      return false;
    } finally {
      this.state.pushBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  }

  async enableBrowserWebPush() {
    this.state.pushError = "";
    if (this.state.demoMode) {
      this.state.pushError = "WebPush requires a live Campfire server connection.";
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return false;
    }
    if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) {
      this.state.pushStatus = "unsupported";
      this.state.pushError = "Service Worker / PushManager is not supported in this browser.";
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return false;
    }
    this.state.pushBusy = true;
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    try {
      const registration = await navigator.serviceWorker.ready;
      const { vapidPublicKey, saved } = await subscribeWebPushWithVapid({
        api: this.api,
        registration,
        vapidPublicKey: this.state.vapidPublicKey || null,
      });
      this.state.vapidPublicKey = vapidPublicKey;
      if (saved && saved.id) {
        this.state.pushSubscriptions = [
          ...this.state.pushSubscriptions.filter((s) => s.id !== saved.id),
          saved,
        ];
      } else {
        await this.refreshNotificationSettings();
      }
      this.state.pushStatus = "subscribed";
      const pausedSuffix = !this.state.notificationPrefs?.enabled
        ? ' Wakeups remain paused until "Enable push wakeups" is checked and saved.'
        : "";
      this.setNotice("success", `Zero-metadata WebPush enabled on this device.${pausedSuffix}`);
      return true;
    } catch (err) {
      this.state.pushStatus = "error";
      this.state.pushError = err?.message || "Failed to enable WebPush.";
      this.setNotice("danger", this.state.pushError);
      return false;
    } finally {
      this.state.pushBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  }

  async disableBrowserWebPush(subscriptionId = null) {
    this.state.pushError = "";
    this.state.pushBusy = true;
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    try {
      let registration = null;
      if (typeof navigator !== "undefined" && "serviceWorker" in navigator && navigator.serviceWorker.ready) {
        registration = await navigator.serviceWorker.ready.catch(() => null);
      }
      const targetId =
        subscriptionId ??
        this.state.pushSubscriptions.find((s) => s.kind === "webpush" || !s.kind)?.id ??
        null;
      await unsubscribeWebPush({ api: this.api, registration, subscriptionId: targetId });
      if (targetId) {
        this.state.pushSubscriptions = this.state.pushSubscriptions.filter((s) => s.id !== targetId);
      }
      this.state.pushStatus = this.state.pushSubscriptions.length > 0 ? "subscribed" : "idle";
      this.setNotice("success", "WebPush unsubscribed.");
      return true;
    } catch (err) {
      this.state.pushError = err?.message || "Failed to disable WebPush.";
      return false;
    } finally {
      this.state.pushBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  }

  async addUnifiedPushEndpoint(rawUrl) {
    this.state.pushError = "";
    let endpoint;
    try {
      endpoint = validateUnifiedPushEndpoint(rawUrl);
    } catch (err) {
      this.state.pushError = err.message;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return false;
    }
    this.state.pushBusy = true;
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    try {
      const saved = await this.api.registerPushSubscription({
        kind: "unifiedpush",
        endpoint_url: endpoint,
      });
      if (saved && saved.id) {
        this.state.pushSubscriptions = [
          ...this.state.pushSubscriptions.filter((s) => s.id !== saved.id),
          saved,
        ];
      }
      this.state.unifiedPushDraftUrl = "";
      this.state.pushStatus = "subscribed";
      const pausedSuffix = !this.state.notificationPrefs?.enabled
        ? ' Wakeups remain paused until "Enable push wakeups" is checked and saved.'
        : "";
      this.setNotice("success", `UnifiedPush endpoint registered (zero metadata).${pausedSuffix}`);
      return true;
    } catch (err) {
      this.state.pushError = err?.message || "Failed to register UnifiedPush endpoint.";
      return false;
    } finally {
      this.state.pushBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  }

  async removePushSubscription(subId) {
    if (!subId) return false;
    this.state.pushError = "";
    try {
      await this.api.deletePushSubscription(subId);
      this.state.pushSubscriptions = this.state.pushSubscriptions.filter((s) => s.id !== subId);
      this.state.pushStatus = this.state.pushSubscriptions.length > 0 ? "subscribed" : "idle";
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return true;
    } catch (err) {
      this.state.pushError = err?.message || "Failed to remove push subscription.";
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return false;
    }
  }

  setNotice(kind, text) {
    this.state.notice = text ? { kind, text } : null;
    this.render(RENDER_REGIONS.BANNERS);
  }

  async initEncryptedCache(options = {}) {
    let cryptoKey = options.cryptoKey ?? null;
    let keyBytes = options.keyBytes ?? null;
    if (!cryptoKey && !keyBytes) {
      if (this._e2ee?.vaultKey instanceof Uint8Array && this._e2ee.vaultKey.byteLength === 32) {
        const scope = `${this.state.serverUrl || this.api?.getBaseUrl?.() || ""}|${this.state.user?.id || ""}`;
        cryptoKey = await deriveCacheCryptoKey(this._e2ee.vaultKey, scope);
      } else {
        keyBytes = await generateAesKeyBytes();
      }
    }
    this.cache = new EncryptedCache({
      cryptoKey,
      keyBytes,
      adapter: options.adapter ?? null,
      ...(options.dbName !== undefined ? { dbName: options.dbName } : {}),
      ...(options.maxEntries !== undefined ? { maxEntries: options.maxEntries } : {}),
      ...(options.maxBytes !== undefined ? { maxBytes: options.maxBytes } : {}),
    });
    await this.cache.purgeUnreadable();
    await this._restoreTofuPinsFromCache();
    await this._restoreDmRatchetsFromCache();
  }

  _setTofuPin(pinKey, fingerprintHex) {
    const key = String(pinKey ?? "").trim();
    const fp = String(fingerprintHex ?? "").trim().toLowerCase();
    if (!key || !HEX_SHA384_LOWER_RE.test(fp)) return false;
    this._e2ee.tofuFingerprints.set(key, fp);
    if (Array.isArray(this.state.pinMismatches) && this.state.pinMismatches.length > 0) {
      this.state.pinMismatches = this.state.pinMismatches.filter((m) => m.pinKey !== key);
    }
    void this._persistTofuPins();
    return true;
  }

  async _persistTofuPins() {
    if (!this.cache || this.cache._wiped || this._destroyed) return false;
    try {
      await this.cache.saveTofuPins(this._e2ee.tofuFingerprints);
      return true;
    } catch {
      return false;
    }
  }

  async _restoreTofuPinsFromCache() {
    if (!this.cache || this.cache._wiped || this._destroyed) return 0;
    try {
      const pins = await this.cache.loadTofuPins();
      let restored = 0;
      for (const [key, fp] of pins.entries()) {
        if (!this._e2ee.tofuFingerprints.has(key)) {
          this._e2ee.tofuFingerprints.set(key, fp);
          restored += 1;
        }
      }
      return restored;
    } catch {
      return 0;
    }
  }

  _hasActiveDmRatchet(channelId) {
    const normChId = String(channelId ?? "").trim().toLowerCase();
    if (!normChId || !(this._dmRatchets instanceof Map)) return false;
    const ratchet = this._dmRatchets.get(normChId);
    return Boolean(ratchet && !ratchet._wiped && ratchet.canEncrypt);
  }

  getDmRatchet(channelId) {
    const normChId = String(channelId ?? "").trim().toLowerCase();
    if (!normChId || !(this._dmRatchets instanceof Map)) return null;
    const ratchet = this._dmRatchets.get(normChId);
    return ratchet && !ratchet._wiped ? ratchet : null;
  }

  async setDmRatchet(channelId, ratchet) {
    const normChId = String(channelId ?? "").trim().toLowerCase();
    if (!normChId) return false;
    if (!(this._dmRatchets instanceof Map)) {
      this._dmRatchets = new Map();
    }
    const existing = this._dmRatchets.get(normChId);
    if (existing && existing !== ratchet) {
      try {
        existing.wipe?.();
      } catch {
        // Ignore already-wiped ratchet.
      }
    }
    if (!ratchet) {
      this._dmRatchets.delete(normChId);
    } else {
      this._dmRatchets.set(normChId, ratchet);
    }
    await this._persistDmRatchets();
    return true;
  }

  async _persistDmRatchets() {
    if (!this.cache || this.cache._wiped || this._destroyed) return false;
    if (!(this._dmRatchets instanceof Map)) return false;
    try {
      const serialized = Object.create(null);
      for (const [chId, ratchet] of this._dmRatchets.entries()) {
        if (!ratchet || ratchet._wiped || typeof ratchet.exportState !== "function") continue;
        serialized[chId] = ratchet.exportState();
      }
      if (Object.keys(serialized).length === 0) {
        await this.cache.delete(DM_RATCHETS_CACHE_KEY);
      } else {
        await this.cache.setJson(DM_RATCHETS_CACHE_KEY, serialized);
      }
      return true;
    } catch {
      return false;
    }
  }

  async _restoreDmRatchetsFromCache() {
    if (!this.cache || this.cache._wiped || this._destroyed) return 0;
    try {
      const raw = await this.cache.getJson(DM_RATCHETS_CACHE_KEY);
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) return 0;
      let restored = 0;
      for (const [chId, stateObj] of Object.entries(raw)) {
        const normChId = String(chId ?? "").trim().toLowerCase();
        if (!normChId || this._dmRatchets.has(normChId)) continue;
        try {
          const session = SpqrDoubleRatchet.importState(stateObj);
          this._dmRatchets.set(normChId, session);
          restored += 1;
        } catch {
          // Ignore malformed persisted ratchet entry (fail closed).
        }
      }
      return restored;
    } catch {
      return 0;
    }
  }

  _recordPinMismatch({
    pinKey,
    kind = "peer",
    userId = "",
    label = "",
    oldFingerprint,
    newFingerprint,
  }) {
    const key = String(pinKey ?? "").trim();
    const oldFp = String(oldFingerprint ?? "").trim().toLowerCase();
    const newFp = String(newFingerprint ?? "").trim().toLowerCase();
    if (!key || !HEX_SHA384_LOWER_RE.test(oldFp) || !HEX_SHA384_LOWER_RE.test(newFp)) return null;
    if (oldFp === newFp) return null;

    const normalizedKind = kind === "server" ? "server" : "peer";
    const list = Array.isArray(this.state.pinMismatches) ? [...this.state.pinMismatches] : [];
    const existingIdx = list.findIndex((m) => m.pinKey === key);
    const prev = existingIdx >= 0 ? list[existingIdx] : null;
    const resolvedUserId =
      normalizedKind === "peer"
        ? String(
            userId || prev?.userId || this._e2ee.peerKeysByDeviceId?.get(key)?.userId || "",
          ).trim()
        : "";
    const preserveStep =
      prev && prev.oldFingerprint === oldFp && prev.newFingerprint === newFp ? prev.step : 0;
    const cleanLabel = sanitizeRemoteDisplay(
      label || (normalizedKind === "server" ? key.replace(/^server:/, "") : key.slice(0, 12)),
      64,
    );
    const entry = {
      pinKey: key,
      kind: normalizedKind,
      ...(resolvedUserId ? { userId: resolvedUserId } : {}),
      label: cleanLabel,
      oldFingerprint: oldFp,
      newFingerprint: newFp,
      oldSafetyCode: formatFingerprint(oldFp, 4, 24),
      newSafetyCode: formatFingerprint(newFp, 4, 24),
      step: preserveStep,
    };
    if (existingIdx >= 0) {
      list[existingIdx] = entry;
    } else {
      list.push(entry);
    }
    this.state.pinMismatches = list;
    let clearedVerified = false;
    if (resolvedUserId && this.state.verifiedPeerIds instanceof Set) {
      clearedVerified = this.state.verifiedPeerIds.delete(resolvedUserId);
    }
    this.render(
      RENDER_REGIONS.BANNERS |
        (this.state.modal === "pin_recovery" ? RENDER_REGIONS.MODAL : 0) |
        (clearedVerified
          ? RENDER_REGIONS.HEADER | RENDER_REGIONS.RIGHT_RAIL | RENDER_REGIONS.MODAL
          : 0),
    );
    return entry;
  }

  verifyOrPinServerKey(domain, fingerprintHex) {
    const cleanDomain = sanitizePeerDomain(domain || "");
    const fp = String(fingerprintHex ?? "").trim().toLowerCase();
    if (!cleanDomain || !HEX_SHA384_LOWER_RE.test(fp)) {
      return { ok: false, mismatch: false, reason: "invalid_server_key" };
    }
    const pinKey = `server:${cleanDomain}`;
    const pinned = this._e2ee.tofuFingerprints.get(pinKey);
    if (pinned && pinned !== fp) {
      this._recordPinMismatch({
        pinKey,
        kind: "server",
        label: cleanDomain,
        oldFingerprint: pinned,
        newFingerprint: fp,
      });
      this.setNotice(
        "danger",
        `Safety key changed for server ${cleanDomain}. Connections are paused until you review and confirm it.`,
      );
      return { ok: false, mismatch: true, pinKey };
    }
    if (!pinned) {
      this._setTofuPin(pinKey, fp);
    }
    return { ok: true, mismatch: false, pinKey };
  }

  beginPinRecovery(pinKey) {
    const key = String(pinKey ?? "").trim();
    if (!key || !Array.isArray(this.state.pinMismatches)) return false;
    let found = false;
    this.state.pinMismatches = this.state.pinMismatches.map((m) => {
      if (m.pinKey === key) {
        found = true;
        return { ...m, step: 1 };
      }
      return m;
    });
    if (found) {
      this.render(
        RENDER_REGIONS.BANNERS | (this.state.modal === "pin_recovery" ? RENDER_REGIONS.MODAL : 0),
      );
    }
    return found;
  }

  cancelPinRecovery(pinKey = null) {
    if (!Array.isArray(this.state.pinMismatches)) return false;
    const key = pinKey !== null && pinKey !== undefined ? String(pinKey).trim() : null;
    this.state.pinMismatches = this.state.pinMismatches.map((m) =>
      !key || m.pinKey === key ? { ...m, step: 0 } : m,
    );
    this.render(
      RENDER_REGIONS.BANNERS | (this.state.modal === "pin_recovery" ? RENDER_REGIONS.MODAL : 0),
    );
    return true;
  }

  async confirmPinRecovery(pinKey) {
    const key = String(pinKey ?? "").trim();
    const list = Array.isArray(this.state.pinMismatches) ? this.state.pinMismatches : [];
    const entry = list.find((m) => m.pinKey === key);
    if (!entry) {
      return { ok: false, error: "not_found" };
    }
    if (entry.step !== 1) {
      return { ok: false, error: "confirmation_required" };
    }
    this._e2ee.tofuFingerprints.set(entry.pinKey, entry.newFingerprint);
    let clearedVerified = false;
    if (entry.userId && this.state.verifiedPeerIds instanceof Set) {
      clearedVerified = this.state.verifiedPeerIds.delete(String(entry.userId));
    }
    this.state.pinMismatches = list.filter((m) => m.pinKey !== key);
    await this._persistTofuPins();
    if (this.state.pinMismatches.length === 0 && this.state.modal === "pin_recovery") {
      this.state.modal = null;
    }
    this.setNotice(
      "success",
      entry.kind === "server"
        ? `Saved safety key updated for server ${entry.label}.`
        : `Saved safety key updated for ${entry.label}. New messages can now be checked.`,
    );
    this.render(
      RENDER_REGIONS.BANNERS |
        RENDER_REGIONS.MODAL |
        (clearedVerified ? RENDER_REGIONS.HEADER | RENDER_REGIONS.RIGHT_RAIL : 0),
    );
    return { ok: true, pinKey: entry.pinKey, fingerprint: entry.newFingerprint };
  }

  openPinRecoveryModal() {
    this.state.modal = "pin_recovery";
    this.render(RENDER_REGIONS.MODAL);
  }

  _stopToyTimerTick() {
    if (this._toyTimerInterval) {
      clearInterval(this._toyTimerInterval);
      this._toyTimerInterval = null;
    }
  }

  _syncToyTimerTick() {
    const chId = this.state.activeChannelId;
    const toys = chId ? this.state.toysByChannel[chId] : null;
    const isRunning = Boolean(this.state.toysOpen && toys?.timer?.status === "running");
    if (isRunning && !this._toyTimerInterval && typeof setInterval === "function") {
      this._toyTimerInterval = setInterval(() => {
        const active = this.state.toysByChannel[this.state.activeChannelId];
        if (!active || active.timer.status !== "running" || !this.state.toysOpen) {
          this._stopToyTimerTick();
          return;
        }
        if (computeTimerRemainingMs(active.timer, Date.now()) <= 0) {
          active.timer = { ...active.timer, remainingMs: 0, status: "done", endsAtMs: null };
          this._stopToyTimerTick();
          this.render(RENDER_REGIONS.TOYS);
          return;
        }
        this.render(RENDER_REGIONS.TOYS_TIMER);
      }, 1000);
    } else if (!isRunning) {
      this._stopToyTimerTick();
    }
  }

  getChannelToys(channelId = this.state.activeChannelId) {
    if (!channelId) return createInitialToysState();
    if (!this.state.toysByChannel[channelId]) {
      this.state.toysByChannel[channelId] = createInitialToysState();
    }
    return this.state.toysByChannel[channelId];
  }

  applyChannelToyEvent(channelId, rawEvent, { appendMessage = false, author = null, isBot = false } = {}) {
    const current = this.getChannelToys(channelId);
    const res = applyToyEvent(current, rawEvent, Date.now());
    if (!res.ok) {
      this.setNotice("warning", res.error || "Rejected invalid toy_event payload.");
      return res;
    }
    this.state.toysByChannel[channelId] = res.state;
    if (appendMessage && channelId) {
      const list = this.state.messagesByChannel[channelId] ?? [];
      const now = new Date();
      const hh = String(now.getHours()).padStart(2, "0");
      const mm = String(now.getMinutes()).padStart(2, "0");
      list.push({
        id: `m-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        author: author || this.state.user?.username || "you",
        isBot,
        time: `${hh}:${mm}`,
        kind: "toy_event",
        text: "",
        toyEvent: res.event,
        reactions: [],
      });
      this.state.messagesByChannel[channelId] = list;
    }
    this._syncToyTimerTick();
    this.render(appendMessage ? (RENDER_REGIONS.TOYS | RENDER_REGIONS.MESSAGES) : RENDER_REGIONS.TOYS);
    return res;
  }

  _upsertDmThread(raw) {
    const normalized = normalizeDmThread(raw, this.state.user?.id);
    if (!normalized) return;
    const idx = this.state.dms.findIndex(
      (d) => d.id === normalized.id || d.channelId === normalized.channelId,
    );
    if (idx >= 0) {
      this.state.dms = this.state.dms.map((d, i) => (i === idx ? normalized : d));
    } else {
      this.state.dms = [...this.state.dms, normalized];
    }
  }

  handleWsEvent(frame) {
    if (!frame || typeof frame !== "object") return;
    const payload = extractWsPayload(frame);
    if (frame.type === "presence_update" && payload.user_id) {
      this.state.friends = this.state.friends.map((f) =>
        f.id === payload.user_id ? { ...f, presence: payload.status } : f,
      );
      this.render(RENDER_REGIONS.RIGHT_RAIL);
    } else if (frame.type === "cek_rotation_required") {
      const reason = typeof payload.reason === "string" && payload.reason.trim() ? payload.reason.trim() : "";
      const reasonSuffix = reason ? ` — ${reason.replaceAll("_", " ")}` : "";
      this.setNotice(
        "warning",
        `Key rotation required for channel ${payload.channel_id ?? "unknown"} (epoch + 1${reasonSuffix}).`,
      );
    } else if (frame.type === "cek_envelope_available") {
      const chId = payload.channel_id ? String(payload.channel_id) : "";
      if (chId) {
        const incomingEpoch = Number(payload.epoch);
        if (Number.isFinite(incomingEpoch) && incomingEpoch > 0) {
          this.state.channels = this.state.channels.map((c) =>
            c.id === chId && incomingEpoch > (c.epoch ?? 0) ? { ...c, epoch: incomingEpoch } : c,
          );
          this.state.dms = this.state.dms.map((d) =>
            d.channelId === chId && incomingEpoch > (d.epoch ?? 0) ? { ...d, epoch: incomingEpoch } : d,
          );
        }
        const shouldRefresh =
          chId === this.state.activeChannelId ||
          this.state.guestEnteredChannelIds.includes(chId) ||
          this.state.dms.some((d) => d.channelId === chId);
        if (shouldRefresh) {
          void this._refreshChannelEnvelopesAndMessages(chId);
        }
      }
    } else if (frame.type === "guest_entered") {
      const chId = payload.channel_id ? String(payload.channel_id) : "";
      const userId = payload.user_id ? String(payload.user_id) : "";
      const homeDomain = sanitizePeerDomain(payload.home_domain || extractHandleDomain(payload.handle)) || "remote";
      const displayName = sanitizeRemoteDisplay(payload.display_name || payload.handle || "guest", 64) || "guest";
      const handle = formatCanonicalHandle(payload.handle || displayName, homeDomain);
      if (chId && userId) {
        const list = Array.isArray(this.state.channelMembersByChannel[chId])
          ? this.state.channelMembersByChannel[chId]
          : [];
        const entry = {
          id: userId,
          username: displayName,
          display_name: displayName,
          handle,
          home_domain: homeDomain,
          is_remote: true,
          is_guest: true,
          min_epoch: Number(payload.min_epoch ?? 0),
        };
        const idx = list.findIndex((m) => String(m.id) === userId);
        const nextList = idx >= 0 ? list.map((m, i) => (i === idx ? entry : m)) : [...list, entry];
        this.state.channelMembersByChannel = {
          ...this.state.channelMembersByChannel,
          [chId]: nextList,
        };
      }
      this.state.notice = { kind: "success", text: `${displayName} ${formatVisitorBadge(homeDomain)} joined.` };
      this.render(RENDER_REGIONS.RIGHT_RAIL | RENDER_REGIONS.BANNERS);
    } else if (frame.type === "guest_left") {
      const chId = payload.channel_id ? String(payload.channel_id) : "";
      const userId = payload.user_id ? String(payload.user_id) : "";
      const homeDomain = sanitizePeerDomain(payload.home_domain || extractHandleDomain(payload.handle)) || "remote";
      const displayName = sanitizeRemoteDisplay(payload.display_name || payload.handle || "guest", 64) || "guest";
      if (chId && userId && Array.isArray(this.state.channelMembersByChannel[chId])) {
        this.state.channelMembersByChannel = {
          ...this.state.channelMembersByChannel,
          [chId]: this.state.channelMembersByChannel[chId].filter((m) => String(m.id) !== userId),
        };
      }
      this.state.notice = { kind: "warning", text: `${displayName} ${formatVisitorBadge(homeDomain)} left.` };
      this.render(RENDER_REGIONS.RIGHT_RAIL | RENDER_REGIONS.BANNERS);
    } else if (frame.type === "peer_suspended") {
      const suspendedDomain = sanitizePeerDomain(payload.peer_domain);
      if (this.state.guestMode) {
        const guestHome = sanitizePeerDomain(this.state.guestPeer?.homeDomain);
        if (!suspendedDomain || suspendedDomain === guestHome) {
          void this.returnHome({
            noticeKind: "danger",
            noticeText: "Access for your home community was suspended by this server. Returned home.",
          });
          return;
        }
      }
      if (suspendedDomain) {
        this.state.federationPeers = this.state.federationPeers.map((p) =>
          p.domain === suspendedDomain ? { ...p, status: "suspended" } : p,
        );
        const updatedMembers = {};
        for (const [chId, list] of Object.entries(this.state.channelMembersByChannel)) {
          updatedMembers[chId] = (Array.isArray(list) ? list : []).filter(
            (m) => sanitizePeerDomain(m.home_domain) !== suspendedDomain,
          );
        }
        this.state.channelMembersByChannel = updatedMembers;
      }
      this.state.notice = {
        kind: "danger",
        text: `Peer ${suspendedDomain || "unknown"} was suspended — visiting guests evicted and key rotation required.`,
      };
      this.render(RENDER_REGIONS.SIDEBAR | RENDER_REGIONS.RIGHT_RAIL | RENDER_REGIONS.BANNERS);
    } else if (frame.type === "dm_thread_created" || frame.type === "dm_members_updated") {
      this._upsertDmThread(payload);
      this.render(
        RENDER_REGIONS.SIDEBAR |
          RENDER_REGIONS.HEADER |
          (this.state.modal === "group_members" ? RENDER_REGIONS.MODAL : 0),
      );
    } else if (frame.type === "dm_removed") {
      const removedIds = new Set();
      if (payload.dm_id) removedIds.add(payload.dm_id);
      if (payload.channel_id) removedIds.add(payload.channel_id);
      if (removedIds.size > 0) {
        const matched = this.state.dms.filter(
          (d) => removedIds.has(d.id) || removedIds.has(d.channelId),
        );
        for (const d of matched) {
          if (d.id) removedIds.add(d.id);
          if (d.channelId) removedIds.add(d.channelId);
        }
        this.state.dms = this.state.dms.filter(
          (d) => !removedIds.has(d.id) && !removedIds.has(d.channelId),
        );
        for (const id of removedIds) {
          delete this.state.messagesByChannel[id];
          delete this.state.toysByChannel[id];
          this._shell?.virtualList?.clearChannel(id);
        }
        this._cancelAllP2pTransfers({ dmIds: removedIds });
        const callRemoved = this._clearDmCallState({ dmIds: removedIds });
        if (callRemoved && this.state.call?.connected && removedIds.has(this.state.call.channelId)) {
          void this.livekit.leave().catch(() => {});
        }
        clearMarkdownCache();
        const activeChanged = removedIds.has(this.state.activeChannelId);
        if (activeChanged) {
          this.state.activeChannelId = this.state.channels[0]?.id ?? this.state.dms[0]?.channelId ?? null;
        }
        this._syncToyTimerTick();
        this.render(
          RENDER_REGIONS.BANNERS |
            RENDER_REGIONS.CALL_BAR |
            RENDER_REGIONS.SIDEBAR |
            RENDER_REGIONS.HEADER |
            RENDER_REGIONS.MESSAGES |
            RENDER_REGIONS.TOYS |
            (activeChanged ? RENDER_REGIONS.COMPOSER : 0) |
            RENDER_REGIONS.RIGHT_RAIL |
            (this.state.modal === "group_members" ? RENDER_REGIONS.MODAL : 0),
        );
      }
    } else if (frame.type === "dm_call_ring") {
      this._handleDmCallRingEvent(payload);
    } else if (frame.type === "dm_call_accept") {
      this._handleDmCallAcceptEvent(payload);
    } else if (frame.type === "dm_call_decline") {
      this._handleDmCallDeclineEvent(payload);
    } else if (frame.type === "dm_call_end" || frame.type === "dm_call_timeout") {
      this._handleDmCallEndEvent(payload, { isTimeout: frame.type === "dm_call_timeout" });
    } else if (frame.type === "dm_p2p_signal") {
      void this._handleIncomingP2pSignal(payload);
    } else if (frame.type === "jukebox_updated") {
      const chId = payload.channel_id || "__global__";
      const existing = this.state.jukeboxTracksByChannel[chId] ?? [];
      if (payload.action === "deleted" && payload.track_id) {
        this.state.jukeboxTracksByChannel[chId] = existing.filter((t) => t.id !== payload.track_id);
      }
    } else if (frame.type === "custom_room_updated") {
      if (payload.action === "deleted" && payload.scene_id) {
        this.state.customRooms = this.state.customRooms.filter((r) => r.scene_id !== payload.scene_id);
      }
    } else if (frame.type === "channel_updated") {
      const chObj =
        payload.channel && typeof payload.channel === "object"
          ? payload.channel
          : payload;
      const chId = chObj.id ?? chObj.channel_id;
      if (chId) {
        const incomingAi = Array.isArray(chObj.ai_agents)
          ? chObj.ai_agents.map(normalizeAiAgentBadge).filter(Boolean)
          : null;
        const hasIncomingBridges = Object.prototype.hasOwnProperty.call(chObj, "active_bridges");
        const incomingBridges = hasIncomingBridges
          ? normalizeChannelBridges(chObj.active_bridges)
          : null;
        this.state.channels = this.state.channels.map((c) => {
          if (c.id !== chId) return c;
          const botNames = Array.isArray(chObj.bot_names) ? chObj.bot_names : (c.botNames ?? []);
          const botCount = Number(chObj.bot_count ?? botNames.length ?? c.botCount ?? 0);
          const hasBots = Boolean(chObj.has_bots ?? botCount > 0);
          const isArchived =
            chObj.is_archived !== undefined ? chObj.is_archived === true : c.is_archived === true;
          return {
            ...c,
            hasBots,
            botCount,
            botNames,
            is_archived: isArchived,
            aiAgents: incomingAi !== null ? incomingAi : this._getChannelAiAgents(c),
            active_bridges:
              incomingBridges !== null ? incomingBridges : normalizeChannelBridges(c.active_bridges),
          };
        });
        this.render(
          chId === this.state.activeChannelId
            ? RENDER_REGIONS.SIDEBAR |
                RENDER_REGIONS.HEADER |
                RENDER_REGIONS.MESSAGES |
                RENDER_REGIONS.COMPOSER
            : RENDER_REGIONS.SIDEBAR,
        );
      }
    } else if (frame.type === "message_created") {
      const chId = payload.channel_id ? String(payload.channel_id) : "";
      if (chId && !this.state.demoMode) {
        void this._handleIncomingWsMessageCreated(chId, payload);
      }
    } else if (frame.type === "message_updated") {
      const chId = payload.channel_id ? String(payload.channel_id) : "";
      if (chId && !this.state.demoMode) {
        void this._handleIncomingWsMessageUpdated(chId, payload);
      }
    } else if (frame.type === "message_deleted") {
      const chId = payload.channel_id ? String(payload.channel_id) : "";
      const msgId = payload.id || payload.message_id ? String(payload.id || payload.message_id) : "";
      if (chId && msgId) {
        const list = this.state.messagesByChannel[chId] ?? [];
        const idx = list.findIndex((m) => m && String(m.id) === msgId);
        if (idx >= 0) {
          const next = list.map((m, i) =>
            i === idx
              ? {
                  ...m,
                  deleted: true,
                  deleted_at: payload.deleted_at || new Date().toISOString(),
                  text: "[Message deleted]",
                  embed: null,
                  poll: null,
                  toyEvent: null,
                }
              : m,
          );
          this.state.messagesByChannel = { ...this.state.messagesByChannel, [chId]: next };
          if (chId === this.state.activeChannelId) {
            this.render(RENDER_REGIONS.MESSAGES);
          }
        }
      }
    } else if (frame.type === "server_settings_updated") {
      if (typeof payload.ai_agents_enabled === "boolean") {
        this.state.aiAgentsEnabled = payload.ai_agents_enabled;
        if (this.state.modal === "ai_agents") this.render(RENDER_REGIONS.MODAL);
      }
    } else if (
      frame.type === "ai_memory_request" ||
      frame.type === "ai_memory_forget" ||
      frame.type === "ai_memory_purge"
    ) {
      const selfId = this.state.user?.id ?? null;
      const isSelfEvent = Boolean(selfId && payload.user_id && String(payload.user_id) === String(selfId));
      const botId = payload.bot_user_id ? String(payload.bot_user_id) : "";
      const action =
        frame.type === "ai_memory_request"
          ? "view"
          : frame.type === "ai_memory_forget"
            ? "forget"
            : "ban_purge";
      // Record metadata only — never leak other users' IDs, memory data, or secrets.
      this.state.aiMemoryEvents = [
        ...this.state.aiMemoryEvents.slice(-(MAX_AI_MEMORY_EVENTS - 1)),
        {
          type: frame.type,
          action,
          bot_user_id: botId || null,
          isSelf: isSelfEvent,
          receivedAt: new Date().toISOString(),
        },
      ];
      if (isSelfEvent && botId) {
        const msg =
          action === "view"
            ? "Memory view request queued for AI agent."
            : action === "forget"
              ? "Memory forget request queued for AI agent."
              : "Memory purge requested for AI agent.";
        this.state.aiMemoryStatus = {
          ...this.state.aiMemoryStatus,
          [botId]: {
            ...(this.state.aiMemoryStatus[botId] ?? {}),
            kind: action === "view" ? "warning" : "success",
            action,
            status: "pending",
            text: msg,
            updatedAt: new Date().toISOString(),
          },
        };
      }
      if (this.state.modal === "ai_agents") this.render(RENDER_REGIONS.MODAL);
    } else if (frame.type === "spark_lit") {
      const spark = normalizeSpark(payload);
      if (spark) {
        const selfId = String(this.state.user?.id ?? "").trim().toLowerCase();
        const others = this.state.hearthStatus.activeSparks.filter(
          (s) => s.spark_id !== spark.spark_id && (!spark.user_id || s.user_id !== spark.user_id),
        );
        this.state.hearthStatus = {
          ...this.state.hearthStatus,
          activeSparks: [spark, ...others],
          ...(selfId && spark.user_id === selfId
            ? { mySparkId: spark.spark_id, mySparkChannelId: spark.channel_id }
            : {}),
        };
        if (spark.hasEncryptedNote && !this.state.demoMode) {
          void this._decryptSparkNoteIfPossible(spark).then((updated) => {
            if (this._destroyed || !updated?.noteVerified) return;
            this.state.hearthStatus = {
              ...this.state.hearthStatus,
              activeSparks: this.state.hearthStatus.activeSparks.map((s) =>
                s.spark_id === updated.spark_id ? updated : s,
              ),
            };
            this.render(RENDER_REGIONS.SIDEBAR | RENDER_REGIONS.HEADER);
          });
        }
        this.render(
          RENDER_REGIONS.SIDEBAR |
            RENDER_REGIONS.HEADER |
            (this.state.modal === "spark" ? RENDER_REGIONS.MODAL : 0),
        );
      }
    } else if (frame.type === "spark_extinguished") {
      const sparkId = String(payload.spark_id ?? payload.id ?? "").trim().toLowerCase();
      const userId = String(payload.user_id ?? "").trim().toLowerCase();
      const selfId = String(this.state.user?.id ?? "").trim().toLowerCase();
      const remaining = this.state.hearthStatus.activeSparks.filter((s) => {
        if (sparkId && s.spark_id === sparkId) return false;
        if (!sparkId && userId && s.user_id === userId) return false;
        return true;
      });
      const clearedMine =
        (sparkId && this.state.hearthStatus.mySparkId === sparkId) ||
        (userId && selfId && userId === selfId);
      this.state.hearthStatus = {
        ...this.state.hearthStatus,
        activeSparks: remaining,
        ...(clearedMine ? { mySparkId: null, mySparkChannelId: null } : {}),
      };
      this.render(
        RENDER_REGIONS.SIDEBAR |
          RENDER_REGIONS.HEADER |
          (this.state.modal === "spark" ? RENDER_REGIONS.MODAL : 0),
      );
    } else if (frame.type === "campfire_lit") {
      const chId = String(payload.channel_id ?? "").trim().toLowerCase();
      const count = Number(payload.occupant_count ?? payload.count ?? payload.participant_count ?? 0) || 0;
      const lit = Boolean(payload.lit ?? true);
      const prevLit = Array.isArray(this.state.hearthStatus.litChannels)
        ? this.state.hearthStatus.litChannels
        : [];
      let nextLitChannels = prevLit;
      if (chId) {
        const filtered = prevLit.filter((c) => c.channel_id !== chId);
        nextLitChannels = lit ? [...filtered, { channel_id: chId, count }] : filtered;
      }
      this.state.hearthStatus = {
        ...this.state.hearthStatus,
        campfireLit: lit || nextLitChannels.length > 0,
        litChannels: nextLitChannels,
        ...(Number.isFinite(Number(payload.threshold)) && Number(payload.threshold) >= 2
          ? { threshold: Number(payload.threshold) }
          : {}),
      };
      if (lit && !this.state.guestMode) {
        const ch = this.state.channels.find((c) => String(c.id).toLowerCase() === chId);
        const isMuted = this.state.notificationPrefs.muted_channel_ids.includes(chId);
        if (!isMuted) {
          const chName = ch ? `#${ch.name}` : "the hearth";
          const countLabel = count > 0 ? ` (${count} gathered)` : "";
          this.state.notice = { kind: "success", text: `🔥 Campfire Lit in ${chName}${countLabel}` };
        }
      }
      this.render(RENDER_REGIONS.SIDEBAR | RENDER_REGIONS.HEADER | RENDER_REGIONS.BANNERS);
    } else if (frame.type === "trace_created") {
      const chId = String(payload.channel_id ?? "").trim().toLowerCase();
      const trace = normalizeTrace(payload, chId);
      if (trace && chId) {
        const prev = Array.isArray(this.state.tracesByChannel[chId])
          ? this.state.tracesByChannel[chId]
          : [];
        const deduped = prev.filter((t) => t.id !== trace.id);
        this.state.tracesByChannel = {
          ...this.state.tracesByChannel,
          [chId]: [trace, ...deduped],
        };
        if (!this.state.demoMode) {
          const epoch = this._sessionEpoch;
          void this._decryptTraceIfPossible(chId, trace).then((updated) => {
            if (this._destroyed || epoch !== this._sessionEpoch) return;
            const cur = Array.isArray(this.state.tracesByChannel[chId])
              ? this.state.tracesByChannel[chId]
              : [];
            if (!cur.some((t) => t.id === updated.id)) return;
            this.state.tracesByChannel = {
              ...this.state.tracesByChannel,
              [chId]: cur.map((t) => (t.id === updated.id ? updated : t)),
            };
            if (this.state.modal === "traces") this.render(RENDER_REGIONS.MODAL);
          });
        }
        this.render(
          RENDER_REGIONS.HEADER | (this.state.modal === "traces" ? RENDER_REGIONS.MODAL : 0),
        );
      }
    } else if (frame.type === "trace_deleted") {
      const chId = String(payload.channel_id ?? "").trim().toLowerCase();
      const traceId = String(payload.trace_id ?? payload.id ?? "").trim().toLowerCase();
      if (traceId) {
        const targetChannels = chId ? [chId] : Object.keys(this.state.tracesByChannel || {});
        let mutated = false;
        const nextMap = { ...this.state.tracesByChannel };
        for (const cid of targetChannels) {
          const list = Array.isArray(nextMap[cid]) ? nextMap[cid] : null;
          if (!list) continue;
          const victim = list.find((t) => t.id === traceId);
          if (!victim) continue;
          if (victim.mediaBlobUrl) this._revokeTraceObjectUrl(victim.mediaBlobUrl);
          nextMap[cid] = list.filter((t) => t.id !== traceId);
          mutated = true;
        }
        if (mutated) {
          this.state.tracesByChannel = nextMap;
          this.render(
            RENDER_REGIONS.HEADER | (this.state.modal === "traces" ? RENDER_REGIONS.MODAL : 0),
          );
        }
      }
    } else if (frame.type === "ember_warmth_updated") {
      const chId = String(payload.channel_id ?? "").trim().toLowerCase();
      if (chId) {
        const tier = normalizeEmberTier(payload.ember_tier);
        const warmth = Number.isFinite(Number(payload.ember_warmth))
          ? Number(payload.ember_warmth)
          : 0;
        this.state.emberByChannel = {
          ...this.state.emberByChannel,
          [chId]: { ember_warmth: warmth, ember_tier: tier },
        };
        this.render(
          RENDER_REGIONS.SIDEBAR |
            RENDER_REGIONS.HEADER |
            (this.state.modal === "traces" ? RENDER_REGIONS.MODAL : 0),
        );
      }
    } else if (frame.type === "room_snapshot") {
      const chId = String(payload.channel_id ?? "").trim().toLowerCase();
      if (chId) {
        this.applyRoomSnapshot(chId, payload);
      }
    } else if (frame.type === "booth_state_changed") {
      const chId = String(payload.channel_id ?? "").trim().toLowerCase();
      const summary = normalizeBoothSummary(payload);
      if (chId && summary) {
        const prevContainer = this.state.boothsByChannel;
        const existingMap =
          prevContainer && typeof prevContainer === "object" && Object.hasOwn(prevContainer, chId)
            ? prevContainer[chId]
            : null;
        const prevMap = toNullProtoMap(existingMap);
        if (summary.occupant_ids.length > 0) {
          prevMap[summary.booth_id] = summary;
        } else if (Object.hasOwn(prevMap, summary.booth_id)) {
          delete prevMap[summary.booth_id];
        }
        const nextBooths = toNullProtoMap(prevContainer);
        nextBooths[chId] = prevMap;
        this.state.boothsByChannel = nextBooths;
        this.render(RENDER_REGIONS.HEADER | RENDER_REGIONS.RIGHT_RAIL);
      }
    } else if (frame.type === "posture_updated") {
      const chId = String(payload.channel_id ?? "").trim().toLowerCase();
      const userId = String(payload.user_id ?? "").trim().toLowerCase();
      if (chId && userId) {
        const posture = normalizePosture(payload.posture);
        const prevContainer = this.state.occupantPosturesByChannel;
        const existingMap =
          prevContainer && typeof prevContainer === "object" && Object.hasOwn(prevContainer, chId)
            ? prevContainer[chId]
            : null;
        const prevPostures = toNullProtoMap(existingMap);
        prevPostures[userId] = posture;
        const nextPostures = toNullProtoMap(prevContainer);
        nextPostures[chId] = prevPostures;
        this.state.occupantPosturesByChannel = nextPostures;
        if (
          this._pendingWsPosture &&
          this._pendingWsPosture.channelId === chId &&
          this._pendingWsPosture.userId === userId
        ) {
          this._pendingWsPosture = null;
        }
        this.render(RENDER_REGIONS.HEADER | RENDER_REGIONS.RIGHT_RAIL);
      }
    } else if (frame.type === "bard_state_updated") {
      const chId = String(payload.channel_id ?? "").trim().toLowerCase();
      if (chId) {
        this._setBardState(chId, payload.bard);
        this.render(RENDER_REGIONS.HEADER);
      }
    } else if (frame.type === "cowatch_state_updated") {
      const chId = String(payload.channel_id ?? "").trim().toLowerCase();
      if (chId) {
        this._setCowatchState(chId, payload.cowatch);
        this.render(RENDER_REGIONS.HEADER);
      }
    } else if (frame.type === "activity_updated") {
      const userId = String(payload.user_id ?? "").trim().toLowerCase();
      if (userId) {
        this._setUserActivity(userId, payload.activity);
        this.render(RENDER_REGIONS.RIGHT_RAIL);
      }
    } else if (frame.type === "table_session_updated") {
      const chId = String(payload.channel_id ?? "").trim().toLowerCase();
      if (chId && payload.table) {
        this._upsertTableSession(chId, payload.table);
        this.render(
          RENDER_REGIONS.HEADER | (this.state.modal === "tabletop" ? RENDER_REGIONS.MODAL : 0),
        );
      }
    } else if (frame.type === "table_state_updated") {
      const chId = String(payload.channel_id ?? "").trim().toLowerCase();
      const tableId = String(payload.table_id ?? "").trim();
      if (chId && tableId) {
        this._applyTableStateUpdate(chId, tableId, payload);
        this.render(
          RENDER_REGIONS.HEADER | (this.state.modal === "tabletop" ? RENDER_REGIONS.MODAL : 0),
        );
      }
    } else if (frame.type === "table_private_slice") {
      const chId = String(payload.channel_id ?? "").trim().toLowerCase();
      const tableId = String(payload.table_id ?? "").trim();
      if (chId && tableId) {
        this._applyTablePrivateSlice(chId, tableId, payload);
        if (this.state.modal === "tabletop") {
          this.render(RENDER_REGIONS.MODAL);
        }
      }
    } else if (frame.type === "portal_updated") {
      const chId = String(payload.channel_id ?? "").trim().toLowerCase();
      if (chId) {
        const action = String(payload.action ?? "upsert").trim().toLowerCase();
        const portalId = String(payload.portal_id ?? payload.portal?.portal_id ?? "").trim();
        if (action === "delete" && portalId) {
          this._deleteChannelPortal(chId, portalId);
        } else if (payload.portal) {
          this._upsertChannelPortal(chId, payload.portal);
        }
        this.render(RENDER_REGIONS.HEADER);
      }
    } else if (frame.type === "party_updated") {
      const chId = String(payload.channel_id ?? payload.party?.channel_id ?? "").trim().toLowerCase();
      if (chId) {
        const action = String(payload.action ?? "").trim().toLowerCase();
        if (action === "return_home" || !payload.party) {
          this._setChannelParty(chId, null);
        } else {
          this._setChannelParty(chId, payload.party);
        }
        if (payload.visit_epoch !== undefined && payload.visit_epoch !== null) {
          const visitEpochNum = Number.parseInt(String(payload.visit_epoch), 10);
          if (Number.isFinite(visitEpochNum) && visitEpochNum >= 0) {
            const nextVisit = toNullProtoMap(this.state.visitKeysByChannel);
            nextVisit[chId] = {
              ...(Object.hasOwn(nextVisit, chId) ? nextVisit[chId] : {}),
              visit_epoch: visitEpochNum,
            };
            this.state.visitKeysByChannel = nextVisit;
          }
        }
        this.render(RENDER_REGIONS.HEADER);
      }
    } else if (frame.type === "party_whisper_envelope") {
      const chId = String(payload.channel_id ?? "").trim().toLowerCase();
      if (chId) {
        const epochNum = Number.parseInt(String(payload.party_epoch ?? 0), 10);
        const nextWhisper = toNullProtoMap(this.state.partyWhisperStatusByChannel);
        nextWhisper[chId] = {
          available: true,
          party_id: String(payload.party_id ?? "").trim(),
          party_epoch: Number.isFinite(epochNum) && epochNum >= 0 ? epochNum : 0,
          recipient_device_id: String(payload.recipient_device_id ?? "").trim().toLowerCase(),
        };
        this.state.partyWhisperStatusByChannel = nextWhisper;
        this.render(RENDER_REGIONS.HEADER);
      }
    } else if (frame.type === "visit_key_available") {
      const chId = String(payload.channel_id ?? "").trim().toLowerCase();
      if (chId) {
        const epochNum = Number.parseInt(String(payload.visit_epoch ?? 0), 10);
        const nextVisit = toNullProtoMap(this.state.visitKeysByChannel);
        nextVisit[chId] = {
          available: true,
          visit_epoch: Number.isFinite(epochNum) && epochNum >= 0 ? epochNum : 0,
          recipient_device_id: String(payload.recipient_device_id ?? "").trim().toLowerCase(),
        };
        this.state.visitKeysByChannel = nextVisit;
        this.render(RENDER_REGIONS.HEADER);
      }
    } else if (frame.type === "retention_updated") {
      const rawChId = String(payload.channel_id ?? "").trim();
      const normChId = rawChId.toLowerCase();
      if (normChId) {
        let ttl = null;
        try {
          ttl = normalizeDisappearingTtl(payload.disappearing_ttl_seconds);
        } catch {
          return;
        }
        const nextRetention = toNullProtoMap(this.state.retentionTtlByChannel);
        nextRetention[normChId] = ttl;
        this.state.retentionTtlByChannel = nextRetention;
        const nextModes = toNullProtoMap(this.state.retentionModeByChannel);
        const resolvedMode =
          typeof payload.retention_mode === "string" && payload.retention_mode
            ? payload.retention_mode
            : ttl !== null
              ? "disappearing"
              : "archive";
        nextModes[normChId] = resolvedMode;
        this.state.retentionModeByChannel = nextModes;
        this.state.channels = this.state.channels.map((c) =>
          String(c.id ?? "").toLowerCase() === normChId
            ? { ...c, disappearing_ttl_seconds: ttl }
            : c,
        );
        this.state.dms = this.state.dms.map((d) =>
          String(d.channelId ?? d.id ?? "").toLowerCase() === normChId
            ? { ...d, disappearing_ttl_seconds: ttl, retention_mode: resolvedMode }
            : d,
        );
        this.render(RENDER_REGIONS.HEADER);
      }
    } else if (frame.type === "dm_server_purged") {
      // Phase 16.5: Delete-on-Delivery cleared the queued server copy.
      // NEVER wipe local EncryptedCache or DOM — local device keeps its decrypted copy.
      return;
    } else if (frame.type === "messages_expired") {
      const rawChId = String(payload.channel_id ?? "").trim();
      const normChId = rawChId.toLowerCase();
      const rawIds = Array.isArray(payload.message_ids) ? payload.message_ids : [];
      if (normChId && rawIds.length > 0) {
        const expiredIds = rawIds
          .map((id) => String(id ?? "").trim())
          .filter(Boolean);
        if (expiredIds.length > 0) {
          const expiredSet = new Set(expiredIds.map((id) => id.toLowerCase()));
          const nextByChannel = { ...this.state.messagesByChannel };
          let mutated = false;
          let removedCount = 0;
          for (const key of Object.keys(nextByChannel)) {
            if (!Object.hasOwn(nextByChannel, key)) continue;
            if (key.toLowerCase() !== normChId) continue;
            const list = Array.isArray(nextByChannel[key]) ? nextByChannel[key] : [];
            const filtered = list.filter(
              (m) => !(m && expiredSet.has(String(m.id ?? "").trim().toLowerCase())),
            );
            if (filtered.length !== list.length) {
              removedCount += list.length - filtered.length;
              nextByChannel[key] = filtered;
              mutated = true;
            }
          }
          if (mutated) {
            this.state.messagesByChannel = nextByChannel;
          }
          if (
            this.state.replyToId &&
            expiredSet.has(String(this.state.replyToId).trim().toLowerCase())
          ) {
            this.state.replyToId = null;
          }
          this._shell?.virtualList?.evictKeys?.(rawChId, expiredIds);
          clearMarkdownCache();
          void this.purgeExpiredMessagesFromCache(rawChId, expiredIds);
          const expiredCount = removedCount > 0 ? removedCount : expiredIds.length;
          if (String(this.state.activeChannelId ?? "").trim().toLowerCase() === normChId) {
            this.setNotice(
              "info",
              expiredCount === 1
                ? "1 message expired."
                : `${expiredCount} messages expired.`,
            );
            this.render(RENDER_REGIONS.MESSAGES);
          }
        }
      }
    } else if (frame.type === "community_migration_announced") {
      void this.handleCommunityMigrationAnnounced(payload);
    } else if (frame.type === "treekem_commit") {
      void this.handleTreekemCommit(payload);
    } else if (frame.type === "error") {
      const pending = this._pendingWsPosture;
      if (pending) {
        const errCode = String(payload.code ?? "").trim().toLowerCase();
        const errDetail = String(payload.detail ?? "").trim();
        const isPostureErr =
          POSTURE_WS_ERROR_CODES.has(errCode) &&
          (errCode !== "forbidden" || !errDetail.toLowerCase().includes("subscribe")) &&
          (!pending.sentAt || Date.now() - pending.sentAt <= 15000);
        if (isPostureErr) {
          this._pendingWsPosture = null;
          this._rollbackPosture(pending.channelId, pending.userId, pending.prevValue);
          this.setNotice(
            "warning",
            formatFederationError(errDetail || errCode, "Failed to update presence posture."),
          );
        }
      }
    }
  }

  async loadCommunityRoot() {
    if (this._destroyed || this.state.demoMode || typeof this.api?.getCommunityRoot !== "function") {
      return null;
    }
    this.state.communityRootLoading = true;
    this.state.communityRootError = "";
    try {
      const root = await this.api.getCommunityRoot();
      if (!root || typeof root !== "object") return null;
      const cid = String(root.community_id ?? "").trim().toLowerCase();
      if (!HEX_SHA384_LOWER_RE.test(cid)) return null;
      const threshold = Number(root.quorum_threshold);
      const quorumSeq = Number(root.quorum_seq ?? 0);
      const rawStewards = Array.isArray(root.stewards) ? root.stewards : [];
      if (!Number.isSafeInteger(threshold) || threshold < 1 || threshold > 16) return null;
      if (!Number.isSafeInteger(quorumSeq) || quorumSeq < 0) return null;
      if (rawStewards.length < threshold || rawStewards.length > 16) return null;

      const stewardFps = [];
      const seenStewardFps = new Set();
      const verifiedStewards = [];
      for (const s of rawStewards) {
        if (!s || typeof s !== "object" || Array.isArray(s)) {
          this.setNotice(
            "danger",
            "Rejected inconsistent community root: invalid steward entry.",
          );
          return null;
        }
        const fp = String(s.steward_sig_fp ?? "").trim().toLowerCase();
        if (!HEX_SHA384_LOWER_RE.test(fp) || seenStewardFps.has(fp)) {
          this.setNotice(
            "danger",
            "Rejected inconsistent community root: steward fingerprint is invalid or duplicated.",
          );
          return null;
        }
        const pubB64 = s.steward_sig_pub ?? s.steward_sig_pub_b64;
        const pubBytes = decodeStrictHybridSigPub(pubB64);
        if (!pubBytes) {
          this.setNotice(
            "danger",
            "Rejected inconsistent community root: steward public key is missing or malformed.",
          );
          return null;
        }
        const actualFp = await sha384Hex(pubBytes);
        if (!constantTimeEqual(actualFp, fp)) {
          this.setNotice(
            "danger",
            "Rejected inconsistent community root: steward public key does not match its fingerprint.",
          );
          return null;
        }
        seenStewardFps.add(fp);
        stewardFps.push(fp);
        verifiedStewards.push({ ...s, steward_sig_fp: fp });
      }

      let derivedCid;
      try {
        derivedCid = await computeCommunityId(threshold, stewardFps);
      } catch {
        this.setNotice(
          "danger",
          "Rejected inconsistent community root: steward quorum could not be verified.",
        );
        return null;
      }
      if (!constantTimeEqual(derivedCid, cid)) {
        this.setNotice(
          "danger",
          "Rejected inconsistent community root: steward quorum does not match community ID.",
        );
        return null;
      }

      const nextRoots = toNullProtoMap(this.state.communityRoots);
      const existing = nextRoots[cid];
      if (!existing) {
        nextRoots[cid] = {
          community_id: cid,
          quorum_threshold: threshold,
          quorum_seq: quorumSeq,
          stewards: verifiedStewards,
          last_migration_seq: 0,
          active_domain: this.state.homeDomain || "",
          active_api_base_url: this.api?.getBaseUrl?.() || "",
          active_server_sig_fp: "",
        };
      } else if (quorumSeq > existing.quorum_seq) {
        nextRoots[cid] = {
          ...existing,
          quorum_threshold: threshold,
          quorum_seq: quorumSeq,
          stewards: verifiedStewards,
        };
      }

      let entry = nextRoots[cid];
      if (
        root.latest_migration_cert &&
        typeof root.latest_migration_cert === "object" &&
        !Array.isArray(root.latest_migration_cert)
      ) {
        try {
          const certResult = await verifyDomainMigrationCert(
            root.latest_migration_cert,
            entry.stewards,
            {
              requiredThreshold: entry.quorum_threshold,
              expectedCommunityId: cid,
              lastSeq: Number(entry.last_migration_seq ?? 0),
              verifySigFn: pqSigVerify,
            },
          );
          if (certResult?.ok) {
            entry = {
              ...entry,
              last_migration_seq: certResult.monotonicSeq,
              active_domain: certResult.newDomain,
              active_api_base_url: certResult.newApiBaseUrl,
              active_server_sig_fp: certResult.newServerSigFp,
            };
            nextRoots[cid] = entry;
            this.state.activeCommunityOrigin = certResult.newOrigin;
            this.state.homeDomain = certResult.newDomain;
          } else {
            const certSeq = Number(root.latest_migration_cert.monotonic_seq);
            const alreadyApplied =
              certResult?.reason === "stale_monotonic_seq" &&
              Number.isSafeInteger(certSeq) &&
              certSeq <= Number(entry.last_migration_seq ?? 0);
            if (!alreadyApplied) {
              this.setNotice(
                "warning",
                "Ignored an unverified migration record returned with the community root.",
              );
            }
          }
        } catch {
          this.setNotice(
            "warning",
            "Ignored an unverified migration record returned with the community root.",
          );
        }
      }

      this.state.communityRoots = nextRoots;
      this.state.activeCommunityId = cid;
      savePinnedCommunityRoots(nextRoots);
      return nextRoots[cid];
    } catch (err) {
      const status = Number(err?.status ?? 0);
      if (status === 404) {
        this.state.communityRootError = "";
        return null;
      }
      const msg =
        err instanceof Error && err.message
          ? err.message
          : "Unable to load community root.";
      this.state.communityRootError = msg;
      console.warn("[campfire] Failed to load community root:", err);
      this.setNotice("warning", `Could not load community root: ${msg}`);
      return null;
    } finally {
      this.state.communityRootLoading = false;
      if (this.state.modal === "profile") {
        this.render(RENDER_REGIONS.MODAL);
      }
    }
  }

  async copyCommunityId(communityId = this.state.activeCommunityId) {
    const cid = String(communityId ?? "").trim().toLowerCase();
    if (!HEX_SHA384_LOWER_RE.test(cid)) return false;
    const clip = globalThis.navigator?.clipboard;
    let copied = false;
    if (clip && typeof clip.writeText === "function") {
      try {
        await clip.writeText(cid);
        copied = true;
      } catch {
        copied = false;
      }
    }
    this.state.communityIdCopied = copied;
    if (copied) {
      if (this._communityIdCopiedTimer) {
        clearTimeout(this._communityIdCopiedTimer);
      }
      this._communityIdCopiedTimer = setTimeout(() => {
        this._communityIdCopiedTimer = null;
        if (this.state.communityIdCopied) {
          this.state.communityIdCopied = false;
          if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
        }
      }, 2000);
      if (typeof this._communityIdCopiedTimer?.unref === "function") {
        this._communityIdCopiedTimer.unref();
      }
      this.setNotice("info", "Permanent community ID copied to clipboard.");
    } else {
      this.setNotice("warning", "Clipboard unavailable — copy the community ID manually.");
    }
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    return copied;
  }

  async handleCommunityMigrationAnnounced(payload) {
    const cert =
      payload && typeof payload === "object" && payload.cert && typeof payload.cert === "object"
        ? payload.cert
        : payload;
    if (!cert || typeof cert !== "object") {
      this.setNotice("danger", "Rejected malformed domain migration announcement.");
      return { ok: false, reason: "invalid_payload" };
    }
    const cid = String(cert.community_id ?? payload?.community_id ?? "").trim().toLowerCase();
    const pinned =
      this.state.communityRoots && HEX_SHA384_LOWER_RE.test(cid)
        ? this.state.communityRoots[cid]
        : null;
    if (!pinned) {
      this.setNotice(
        "warning",
        "Ignored migration announcement: this community root is not pinned on your device yet.",
      );
      return { ok: false, reason: "community_not_pinned" };
    }

    let result;
    try {
      result = await verifyDomainMigrationCert(cert, pinned.stewards, {
        requiredThreshold: pinned.quorum_threshold,
        expectedCommunityId: cid,
        lastSeq: Number(pinned.last_migration_seq ?? 0),
        verifySigFn: pqSigVerify,
      });
    } catch {
      result = { ok: false, reason: "verification_error" };
    }
    if (!result?.ok) {
      const reasonCode = result?.reason || "verification_failed";
      const plainReason = Object.hasOwn(MIGRATION_REASON_COPY, reasonCode)
        ? MIGRATION_REASON_COPY[reasonCode]
        : "the steward signatures or migration details could not be verified";
      this.setNotice(
        "danger",
        `Rejected domain migration announcement because ${plainReason}.`,
      );
      return { ok: false, reason: reasonCode };
    }

    const nextRoots = toNullProtoMap(this.state.communityRoots);
    nextRoots[cid] = {
      ...pinned,
      last_migration_seq: result.monotonicSeq,
      active_domain: result.newDomain,
      active_api_base_url: result.newApiBaseUrl,
      active_server_sig_fp: result.newServerSigFp,
    };
    this.state.communityRoots = nextRoots;
    this.state.activeCommunityId = cid;
    this.state.activeCommunityOrigin = result.newOrigin;
    this.state.homeDomain = result.newDomain;
    savePinnedCommunityRoots(nextRoots);

    // Notify service worker to purge stale shell caches for the old origin.
    let cachePurgeRequested = false;
    try {
      const swController =
        typeof navigator !== "undefined" ? navigator.serviceWorker?.controller : null;
      if (swController && typeof swController.postMessage === "function") {
        swController.postMessage({
          type: "campfire_domain_migration",
          newOrigin: result.newOrigin,
        });
        cachePurgeRequested = true;
      }
    } catch {
      cachePurgeRequested = false;
    }

    const cacheStatusText = cachePurgeRequested
      ? "Offline cache purge requested."
      : "No active service worker — offline cache was not purged automatically.";
    this.setNotice(
      "success",
      `Community moved from ${result.oldDomain} -> ${result.newDomain} (update #${result.monotonicSeq}). ${cacheStatusText}`,
    );
    this.render(
      RENDER_REGIONS.HEADER |
        (this.state.modal === "profile" ? RENDER_REGIONS.MODAL : 0),
    );
    return {
      ok: true,
      communityId: cid,
      oldDomain: result.oldDomain,
      newDomain: result.newDomain,
      newOrigin: result.newOrigin,
      newApiBaseUrl: result.newApiBaseUrl,
      monotonicSeq: result.monotonicSeq,
      cachePurgeRequested,
    };
  }

  async handleTreekemCommit(payload) {
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return { ok: false, reason: "invalid_payload" };
    }
    const commitPayload =
      payload.commit && typeof payload.commit === "object" && !Array.isArray(payload.commit)
        ? payload.commit
        : payload;
    const chId = String(commitPayload.channel_id ?? payload.channel_id ?? "").trim();
    const senderDevId = String(commitPayload.sender_device_id ?? "").trim();
    const epoch = Number(commitPayload.epoch);
    if (!chId) {
      return { ok: false, reason: "invalid_commit_fields" };
    }
    const isNotificationOnly =
      typeof commitPayload.sender_sig_b64 !== "string" ||
      !commitPayload.sender_sig_b64 ||
      !Array.isArray(commitPayload.updated_nodes);
    if (isNotificationOnly) {
      return this._fallbackSyncTreekemChannel(chId, commitPayload);
    }
    if (!senderDevId || !Number.isSafeInteger(epoch) || epoch < 1) {
      return { ok: false, reason: "invalid_commit_fields" };
    }

    const sessionEpoch = this._sessionEpoch;
    const senderEntry = this._e2ee.peerKeysByDeviceId.get(senderDevId);
    const pinnedFp = this._e2ee.tofuFingerprints.get(senderDevId);

    // Fail closed if the sender key is pinned to a different fingerprint.
    if (senderEntry?.ikSigPub && pinnedFp) {
      const actualFp = await sha384Hex(senderEntry.ikSigPub);
      if (sessionEpoch !== this._sessionEpoch) return { ok: false, reason: "session_changed" };
      if (actualFp !== pinnedFp) {
        this._recordPinMismatch({
          pinKey: senderDevId,
          kind: "peer",
          userId: senderEntry.userId || "",
          label: senderEntry.username || senderDevId.slice(0, 12),
          oldFingerprint: pinnedFp,
          newFingerprint: actualFp,
        });
        return { ok: false, reason: "pinned_key_mismatch" };
      }
      const sigOk = await verifyTreekemCommitSig(commitPayload, senderEntry.ikSigPub, {
        verifySigFn: pqSigVerify,
      });
      if (sessionEpoch !== this._sessionEpoch) return { ok: false, reason: "session_changed" };
      if (!sigOk) {
        return { ok: false, reason: "invalid_signature" };
      }
    } else {
      // Unknown or unpinned sender key: do NOT apply live commit; fall back cleanly.
      return this._fallbackSyncTreekemChannel(chId, commitPayload);
    }

    const leafState = this._e2ee.treekemLeafStates?.get(chId) ?? null;
    if (leafState && typeof leafState === "object") {
      let applied = null;
      try {
        applied = await applyTreeKemCommit({
          commitPayload,
          leafState,
          senderIkSigPub: senderEntry.ikSigPub,
          channelId: chId,
          verifySigFn: pqSigVerify,
          kemDecapFn: pqKemDecapsulate,
        });
        if (sessionEpoch !== this._sessionEpoch) {
          zeroBytes(applied.cek);
          return { ok: false, reason: "session_changed" };
        }
        this._setCek(chId, epoch, applied.cek);
        this._e2ee.treekemLeafStates.set(chId, applied.nextLeafState);
        this.state.channels = this.state.channels.map((c) =>
          c.id === chId && epoch > (c.epoch ?? 0) ? { ...c, epoch } : c,
        );
        this.state.dms = this.state.dms.map((d) =>
          d.channelId === chId && epoch > (d.epoch ?? 0) ? { ...d, epoch } : d,
        );
        return { ok: true, mode: "treekem_applied", channelId: chId, epoch };
      } catch {
        // Local leaf state may be behind or missing copath material; fall back cleanly.
        return this._fallbackSyncTreekemChannel(chId, commitPayload);
      } finally {
        if (applied?.cek) zeroBytes(applied.cek);
      }
    }

    return this._fallbackSyncTreekemChannel(chId, commitPayload);
  }

  async _fallbackSyncTreekemChannel(channelId, commitPayload = null) {
    const chId = String(channelId ?? "").trim();
    const sessionEpoch = this._sessionEpoch;
    let syncedCommits = 0;

    if (typeof this.api?.listChannelTreekemCommits === "function") {
      try {
        const currentLeaf = this._e2ee.treekemLeafStates?.get(chId) ?? null;
        const localEpoch =
          currentLeaf && Number.isSafeInteger(currentLeaf.epoch) && currentLeaf.epoch >= 0
            ? currentLeaf.epoch
            : 0;
        const sinceEpoch = localEpoch + 1;
        const res = await this.api.listChannelTreekemCommits(chId, { sinceEpoch });
        if (sessionEpoch !== this._sessionEpoch) {
          return { ok: false, reason: "session_changed" };
        }
        const rawCommits = Array.isArray(res)
          ? res
          : Array.isArray(res?.commits)
            ? res.commits
            : Array.isArray(res?.items)
              ? res.items
              : [];
        const commits = rawCommits
          .filter((c) => c && typeof c === "object")
          .map((c) => {
            const unwrapped =
              c.commit_json && typeof c.commit_json === "object" && !Array.isArray(c.commit_json)
                ? { ...c.commit_json }
                : { ...c };
            if (
              (typeof unwrapped.sender_sig_b64 !== "string" || !unwrapped.sender_sig_b64) &&
              typeof c.commit_sig === "string" &&
              c.commit_sig
            ) {
              unwrapped.sender_sig_b64 = c.commit_sig;
            }
            if (!unwrapped.channel_id && c.channel_id) {
              unwrapped.channel_id = c.channel_id;
            }
            if (!unwrapped.sender_device_id && c.sender_device_id) {
              unwrapped.sender_device_id = c.sender_device_id;
            }
            if (
              (unwrapped.epoch === undefined || unwrapped.epoch === null) &&
              c.epoch !== undefined
            ) {
              unwrapped.epoch = c.epoch;
            }
            if (
              (unwrapped.leaf_count === undefined || unwrapped.leaf_count === null) &&
              c.leaf_count !== undefined
            ) {
              unwrapped.leaf_count = c.leaf_count;
            }
            return unwrapped;
          })
          .sort((a, b) => Number(a.epoch ?? 0) - Number(b.epoch ?? 0));
        syncedCommits = commits.length;
        if (currentLeaf && commits.length > 0) {
          let activeLeaf = currentLeaf;
          for (const c of commits) {
            const cEpoch = Number(c.epoch ?? 0);
            if (Number.isSafeInteger(activeLeaf.epoch) && cEpoch <= activeLeaf.epoch) {
              continue;
            }
            const sDev = String(c.sender_device_id ?? "").trim();
            const sEntry = this._e2ee.peerKeysByDeviceId.get(sDev);
            const sPin = this._e2ee.tofuFingerprints.get(sDev);
            if (!sEntry?.ikSigPub || !sPin) {
              // Never skip an intermediate commit; fall back to pairwise envelope sync.
              break;
            }
            const sFp = await sha384Hex(sEntry.ikSigPub);
            if (sessionEpoch !== this._sessionEpoch) {
              return { ok: false, reason: "session_changed" };
            }
            if (sFp !== sPin) {
              // Never skip an intermediate commit on pin mismatch.
              break;
            }
            let applied = null;
            try {
              applied = await applyTreeKemCommit({
                commitPayload: c,
                leafState: activeLeaf,
                senderIkSigPub: sEntry.ikSigPub,
                channelId: chId,
                verifySigFn: pqSigVerify,
                kemDecapFn: pqKemDecapsulate,
              });
              if (sessionEpoch !== this._sessionEpoch) {
                zeroBytes(applied.cek);
                return { ok: false, reason: "session_changed" };
              }
              this._setCek(chId, cEpoch, applied.cek);
              activeLeaf = applied.nextLeafState;
              this._e2ee.treekemLeafStates.set(chId, activeLeaf);
            } catch {
              // Stop sequential replay and rely on pairwise envelope fallback below.
              break;
            } finally {
              if (applied?.cek) zeroBytes(applied.cek);
            }
          }
        }
      } catch {
        // Fall through to pairwise envelope sync.
      }
    }

    const targetEpoch = Number(commitPayload?.epoch ?? 0);
    const hasTargetCek = targetEpoch >= 1 ? Boolean(this._getCek(chId, targetEpoch)) : false;
    if (!hasTargetCek) {
      if (typeof this._refreshChannelEnvelopesAndMessages === "function") {
        await this._refreshChannelEnvelopesAndMessages(chId).catch(() => {});
      } else if (typeof this._hydrateChannelKeysAndCek === "function") {
        await this._hydrateChannelKeysAndCek(chId, { force: true }).catch(() => {});
      }
    }
    return {
      ok: true,
      mode: "fallback_sync",
      channelId: chId,
      epoch: targetEpoch >= 1 ? targetEpoch : null,
      syncedCommits,
    };
  }

  _rollbackPosture(channelId, userId, prevValue) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const uid = String(userId ?? "").trim().toLowerCase();
    if (!chId || !uid) return;
    const prevContainer = this.state.occupantPosturesByChannel;
    const existingMap =
      prevContainer && typeof prevContainer === "object" && Object.hasOwn(prevContainer, chId)
        ? prevContainer[chId]
        : null;
    const reverted = toNullProtoMap(existingMap);
    if (prevValue === undefined) {
      if (Object.hasOwn(reverted, uid)) delete reverted[uid];
    } else {
      reverted[uid] = prevValue;
    }
    const nextPostures = toNullProtoMap(prevContainer);
    nextPostures[chId] = reverted;
    this.state.occupantPosturesByChannel = nextPostures;
    this.render(RENDER_REGIONS.HEADER | RENDER_REGIONS.RIGHT_RAIL);
  }

  _getActiveBooths(channelId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return [];
    const container = this.state.boothsByChannel;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, chId)) return [];
    const map = container[chId];
    if (!map || typeof map !== "object") return [];
    return Object.values(map).filter(
      (b) => b && Array.isArray(b.occupant_ids) && b.occupant_ids.length > 0,
    );
  }

  _getUserActiveBooth(channelId, userId) {
    const uid = String(userId ?? "").trim().toLowerCase();
    if (!uid) return null;
    for (const booth of this._getActiveBooths(channelId)) {
      if (booth.occupant_ids.includes(uid)) return booth;
    }
    return null;
  }

  _getOccupantPosture(channelId, userId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const uid = String(userId ?? "").trim().toLowerCase();
    if (!chId || !uid) return "open";
    const container = this.state.occupantPosturesByChannel;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, chId)) {
      return "open";
    }
    const map = container[chId];
    if (!map || typeof map !== "object" || !Object.hasOwn(map, uid)) return "open";
    return normalizePosture(map[uid]);
  }

  _getBardState(channelId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return null;
    const container = this.state.bardStateByChannel;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, chId)) {
      return null;
    }
    return container[chId] ?? null;
  }

  _setBardState(channelId, rawBard) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return;
    const next = toNullProtoMap(this.state.bardStateByChannel);
    const normalized = normalizeBardState(rawBard);
    if (normalized) {
      next[chId] = normalized;
    } else if (Object.hasOwn(next, chId)) {
      delete next[chId];
    }
    this.state.bardStateByChannel = next;
  }

  _getCowatchState(channelId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return null;
    const container = this.state.cowatchStateByChannel;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, chId)) {
      return null;
    }
    return container[chId] ?? null;
  }

  _setCowatchState(channelId, rawCowatch) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return;
    const next = toNullProtoMap(this.state.cowatchStateByChannel);
    const normalized = normalizeCowatchState(rawCowatch);
    if (normalized) {
      next[chId] = normalized;
    } else if (Object.hasOwn(next, chId)) {
      delete next[chId];
    }
    this.state.cowatchStateByChannel = next;
  }

  // --- Phase 14: Diegetic Portals, Party Travel, Squad Whisper, Reachability & Contact Cards ---
  _getChannelPortals(channelId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return [];
    const container = this.state.portalsByChannel;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, chId)) {
      return [];
    }
    const portalMap = container[chId];
    if (!portalMap || typeof portalMap !== "object") return [];
    const list = [];
    for (const key of Object.keys(portalMap)) {
      if (portalMap[key]) list.push(portalMap[key]);
    }
    return list.sort((a, b) =>
      a.portal_id < b.portal_id ? -1 : a.portal_id > b.portal_id ? 1 : 0,
    );
  }

  _setChannelPortals(channelId, rawPortals) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return;
    const portalMap = Object.create(null);
    if (Array.isArray(rawPortals)) {
      for (const raw of rawPortals) {
        const normalized = normalizePortalSummary(raw);
        if (normalized) {
          portalMap[normalized.portal_id] = normalized;
        }
      }
    }
    const next = toNullProtoMap(this.state.portalsByChannel);
    next[chId] = portalMap;
    this.state.portalsByChannel = next;
  }

  _upsertChannelPortal(channelId, rawPortal) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const normalized = normalizePortalSummary(rawPortal);
    if (!chId || !normalized) return null;
    const prevContainer = this.state.portalsByChannel;
    const existingMap =
      prevContainer && typeof prevContainer === "object" && Object.hasOwn(prevContainer, chId)
        ? prevContainer[chId]
        : null;
    const portalMap = toNullProtoMap(existingMap);
    portalMap[normalized.portal_id] = normalized;
    const next = toNullProtoMap(prevContainer);
    next[chId] = portalMap;
    this.state.portalsByChannel = next;
    return normalized;
  }

  _deleteChannelPortal(channelId, portalId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const pid = String(portalId ?? "").trim();
    if (!chId || !pid || UNSAFE_MAP_KEYS.has(pid)) return;
    const prevContainer = this.state.portalsByChannel;
    if (!prevContainer || typeof prevContainer !== "object" || !Object.hasOwn(prevContainer, chId)) {
      return;
    }
    const portalMap = toNullProtoMap(prevContainer[chId]);
    if (Object.hasOwn(portalMap, pid)) {
      delete portalMap[pid];
      const next = toNullProtoMap(prevContainer);
      next[chId] = portalMap;
      this.state.portalsByChannel = next;
    }
  }

  _getSelectedPortalId(channelId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return "";
    const container = this.state.selectedPortalByChannel;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, chId)) {
      return "";
    }
    const pid = String(container[chId] ?? "").trim();
    return pid && !UNSAFE_MAP_KEYS.has(pid) ? pid : "";
  }

  _setSelectedPortalId(channelId, portalId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return "";
    const pid = String(portalId ?? "").trim();
    const next = toNullProtoMap(this.state.selectedPortalByChannel);
    if (!pid || UNSAFE_MAP_KEYS.has(pid)) {
      if (Object.hasOwn(next, chId)) delete next[chId];
      this.state.selectedPortalByChannel = next;
      return "";
    }
    next[chId] = pid;
    this.state.selectedPortalByChannel = next;
    return pid;
  }

  _getChannelParty(channelId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return null;
    const container = this.state.partiesByChannel;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, chId)) {
      return null;
    }
    return container[chId] ?? null;
  }

  _setChannelParty(channelId, rawParty) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return null;
    const next = toNullProtoMap(this.state.partiesByChannel);
    if (!rawParty) {
      if (Object.hasOwn(next, chId)) delete next[chId];
      this.state.partiesByChannel = next;
      return null;
    }
    const normalized = normalizePartySummary(rawParty);
    if (!normalized || normalized.member_ids.length === 0) {
      if (Object.hasOwn(next, chId)) delete next[chId];
      this.state.partiesByChannel = next;
      return null;
    }
    next[chId] = normalized;
    this.state.partiesByChannel = next;
    return normalized;
  }

  async loadChannelPortals(channelId = this.state.activeChannelId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId || this.state.demoMode || typeof this.api.getChannelPortals !== "function") return [];
    try {
      const portals = await this.api.getChannelPortals(chId);
      this._setChannelPortals(chId, Array.isArray(portals) ? portals : []);
      this.render(RENDER_REGIONS.HEADER);
      return this._getChannelPortals(chId);
    } catch {
      return this._getChannelPortals(chId);
    }
  }

  async gatherChannelParty(channelId = this.state.activeChannelId, portal = null) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return null;
    if (this.state.demoMode || typeof this.api.gatherParty !== "function") {
      const myUid = String(this.state.user?.id ?? "me").trim().toLowerCase();
      const p = this._setChannelParty(chId, {
        party_id: "demo-party",
        channel_id: chId,
        leader_user_id: myUid,
        member_ids: [myUid],
        target_domain: portal?.target_domain ?? "",
        target_channel_id: portal?.target_channel_id ?? null,
        status: "gathering",
        party_epoch: 1,
      });
      this.render(RENDER_REGIONS.HEADER);
      return p;
    }
    try {
      const res = await this.api.gatherParty(chId, {
        target_domain: portal?.target_domain ?? "",
        target_channel_id: portal?.target_channel_id ?? null,
      });
      const p = this._setChannelParty(chId, res?.party ?? res);
      this.setNotice("success", "Party gathered — invite friends to depart together.");
      this.render(RENDER_REGIONS.HEADER);
      return p;
    } catch (err) {
      this.setNotice("danger", err?.message || "Failed to gather party.");
      return null;
    }
  }

  async joinChannelParty(channelId = this.state.activeChannelId, partyId = null) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const party = this._getChannelParty(chId);
    const targetPartyId = String(partyId ?? party?.party_id ?? "").trim();
    if (!chId || !targetPartyId) return null;
    const myUid = String(this.state.user?.id ?? "me").trim().toLowerCase();
    if (this.state.demoMode || typeof this.api.joinParty !== "function") {
      if (!party) return null;
      const memberIds = party.member_ids.includes(myUid)
        ? party.member_ids
        : [...party.member_ids, myUid];
      const p = this._setChannelParty(chId, { ...party, member_ids: memberIds });
      this.render(RENDER_REGIONS.HEADER);
      return p;
    }
    try {
      const res = await this.api.joinParty(chId, { party_id: targetPartyId });
      const p = this._setChannelParty(chId, res?.party ?? res);
      this.setNotice("success", "Joined travel party.");
      this.render(RENDER_REGIONS.HEADER);
      return p;
    } catch (err) {
      this.setNotice("danger", err?.message || "Failed to join party.");
      return null;
    }
  }

  async leaveChannelParty(channelId = this.state.activeChannelId, partyId = null) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const party = this._getChannelParty(chId);
    const targetPartyId = String(partyId ?? party?.party_id ?? "").trim();
    if (!chId || !targetPartyId) return false;
    const myUid = String(this.state.user?.id ?? "me").trim().toLowerCase();
    if (this.state.demoMode || typeof this.api.leaveParty !== "function") {
      if (!party) return false;
      const remaining = party.member_ids.filter((id) => id !== myUid);
      this._setChannelParty(chId, remaining.length > 0 ? { ...party, member_ids: remaining } : null);
      this.render(RENDER_REGIONS.HEADER);
      return true;
    }
    try {
      const res = await this.api.leaveParty(chId, { party_id: targetPartyId });
      const nextParty = res && Object.hasOwn(res, "party") ? res.party : null;
      this._setChannelParty(chId, nextParty);
      this.setNotice("success", "Left travel party.");
      this.render(RENDER_REGIONS.HEADER);
      return true;
    } catch (err) {
      this.setNotice("danger", err?.message || "Failed to leave party.");
      return false;
    }
  }

  async departChannelParty(channelId = this.state.activeChannelId, portal = null) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const party = this._getChannelParty(chId);
    const portals = this._getChannelPortals(chId);
    const target =
      portal ??
      portals.find((p) => p.warmth_status === "warm") ??
      portals[0] ??
      null;
    if (!chId || !party || !target || !target.target_channel_id) {
      this.setNotice("warning", "Gather a party and select a warm portal first.");
      return null;
    }
    if (this.state.demoMode || typeof this.api.departParty !== "function") {
      const p = this._setChannelParty(chId, { ...party, status: "departed", target_domain: target.target_domain });
      this.render(RENDER_REGIONS.HEADER);
      return p;
    }
    try {
      const res = await this.api.departParty(chId, {
        party_id: party.party_id,
        target_domain: target.target_domain,
        target_channel_id: target.target_channel_id,
      });
      const p = this._setChannelParty(chId, res?.party ?? { ...party, status: "departed" });
      this.setNotice("success", `Party departing together to ${target.display_label}.`);
      this.render(RENDER_REGIONS.HEADER);
      return p;
    } catch (err) {
      this.setNotice("danger", err?.message || "Failed to depart with party.");
      return null;
    }
  }

  async returnHomeChannelParty(channelId = this.state.activeChannelId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const party = this._getChannelParty(chId);
    if (!chId) return false;
    if (!this.state.demoMode && typeof this.api.returnHomeParty === "function") {
      try {
        await this.api.returnHomeParty(chId, { party_id: party?.party_id ?? null });
      } catch (err) {
        this.setNotice("danger", err?.message || "Failed to return party home.");
        return false;
      }
    }
    this._setChannelParty(chId, null);
    this.setNotice("success", "Returned home together.");
    this.render(RENDER_REGIONS.HEADER);
    return true;
  }

  async updateInboundReachability(mode) {
    const normalized = normalizeReachabilityMode(mode);
    const prev = this.state.inboundReachability;
    this.state.inboundReachability = normalized;
    this.render(RENDER_REGIONS.MODAL);
    if (this.state.demoMode || typeof this.api.updateMyReachability !== "function") {
      return normalized;
    }
    try {
      await this.api.updateMyReachability(normalized);
      this.setNotice("success", `Inbound reachability set to ${normalized.replace(/_/g, " ")}.`);
      return normalized;
    } catch (err) {
      this.state.inboundReachability = prev;
      this.setNotice("danger", err?.message || "Failed to update reachability.");
      this.render(RENDER_REGIONS.MODAL);
      return prev;
    }
  }

  async loadMyContactCards() {
    if (this.state.demoMode || typeof this.api.listMyContactCards !== "function") return [];
    try {
      const cards = await this.api.listMyContactCards();
      this.state.contactCards = Array.isArray(cards) ? cards : [];
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return this.state.contactCards;
    } catch (err) {
      this.state.contactCardError = err?.message || "Failed to load contact cards.";
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return [];
    }
  }

  async copyContactCardUri(uri = this.state.contactCardLastUri) {
    const safeUri = sanitizeContactCardUri(uri);
    if (!safeUri) return false;
    const clip = globalThis.navigator?.clipboard;
    let copied = false;
    if (clip && typeof clip.writeText === "function") {
      try {
        await clip.writeText(safeUri);
        copied = true;
      } catch {
        copied = false;
      }
    }
    this.state.contactCardCopied = copied;
    if (copied) {
      if (this._contactCardCopiedTimer) {
        clearTimeout(this._contactCardCopiedTimer);
      }
      this._contactCardCopiedTimer = setTimeout(() => {
        this._contactCardCopiedTimer = null;
        if (this.state.contactCardCopied) {
          this.state.contactCardCopied = false;
          if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
        }
      }, 2000);
      if (typeof this._contactCardCopiedTimer?.unref === "function") {
        this._contactCardCopiedTimer.unref();
      }
      this.setNotice("info", "PQ Contact Card URI copied to clipboard.");
    } else {
      this.setNotice("warning", "Clipboard unavailable — copy the contact card URI manually.");
    }
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    return copied;
  }

  async createMyContactCard({ label = "", maxUses = 10 } = {}) {
    this.state.contactCardBusy = true;
    this.state.contactCardError = "";
    this.state.contactCardCopied = false;
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    try {
      if (this.state.demoMode || typeof this.api.createContactCard !== "function") {
        const demoUser =
          String(this.state.user?.username || "demo")
            .trim()
            .toLowerCase()
            .replace(/[^a-z0-9._-]/g, "")
            .slice(0, 32) || "demo";
        const demoFp = "0".repeat(96);
        const demoIntro = `demo_${Date.now().toString(36)}_card`;
        const safeUri = sanitizeContactCardUri(
          `campfire://contact/${demoUser}@demo.example?fp=${demoFp}&intro=${demoIntro}`,
        );
        this.state.contactCardLastUri = safeUri;
        this.state.contactCardLastId = "demo-card";
        return { id: "demo-card", contact_uri: safeUri };
      }
      const created = await this.api.createContactCard({
        label: String(label ?? "").trim().slice(0, 64),
        max_uses: Number.parseInt(String(maxUses ?? 10), 10) || 10,
      });
      const safeUri = sanitizeContactCardUri(created?.contact_uri ?? "");
      if (created?.contact_uri && !safeUri) {
        this.state.contactCardError = "Server returned an invalid contact card URI.";
        this.state.contactCardLastUri = "";
        this.state.contactCardLastId = "";
      } else {
        this.state.contactCardLastUri = safeUri;
        this.state.contactCardLastId = String(created?.id ?? created?.card?.id ?? "").trim();
      }
      this.state.contactCardDraftLabel = "";
      await this.loadMyContactCards();
      return created;
    } catch (err) {
      this.state.contactCardError = err?.message || "Failed to generate contact card.";
      return null;
    } finally {
      this.state.contactCardBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  }

  async deleteMyContactCard(cardId) {
    if (!cardId) return false;
    this.state.contactCardBusy = true;
    this.state.contactCardError = "";
    this.state.contactCardConfirmRevokeId = "";
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    try {
      if (!this.state.demoMode && typeof this.api.deleteContactCard === "function") {
        await this.api.deleteContactCard(cardId);
      }
      const prevCards = Array.isArray(this.state.contactCards) ? this.state.contactCards : [];
      const removedCard = prevCards.find((c) => String(c?.id ?? "") === String(cardId));
      const matchesLastId =
        Boolean(this.state.contactCardLastId) &&
        String(this.state.contactCardLastId) === String(cardId);
      const matchesLastUri =
        Boolean(this.state.contactCardLastUri && removedCard?.contact_uri) &&
        String(removedCard.contact_uri).trim() === String(this.state.contactCardLastUri).trim();
      if (matchesLastId || matchesLastUri) {
        this.state.contactCardLastUri = "";
        this.state.contactCardLastId = "";
        this.state.contactCardCopied = false;
      }
      this.state.contactCards = prevCards.filter(
        (c) => String(c?.id ?? "") !== String(cardId),
      );
      return true;
    } catch (err) {
      this.state.contactCardError = err?.message || "Failed to revoke contact card.";
      return false;
    } finally {
      this.state.contactCardBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  }

  // --- Phase 13: Tabletop OS State & Controller Methods ---
  _getChannelTables(channelId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return [];
    const container = this.state.tablesByChannel;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, chId)) {
      return [];
    }
    const tableMap = container[chId];
    if (!tableMap || typeof tableMap !== "object") return [];
    const list = [];
    for (const key of Object.keys(tableMap)) {
      const entry = tableMap[key];
      if (entry && entry.open !== false) list.push(entry);
    }
    return list.sort((a, b) => (a.table_id < b.table_id ? -1 : a.table_id > b.table_id ? 1 : 0));
  }

  _getTableSession(channelId, tableId = this.state.tabletopActiveTableId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const tid = String(tableId ?? "").trim();
    if (!chId || !tid) return null;
    const container = this.state.tablesByChannel;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, chId)) {
      return null;
    }
    const tableMap = container[chId];
    if (!tableMap || typeof tableMap !== "object" || !Object.hasOwn(tableMap, tid)) {
      return null;
    }
    return tableMap[tid] ?? null;
  }

  _setChannelTables(channelId, rawTables) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return;
    const tableMap = Object.create(null);
    if (Array.isArray(rawTables)) {
      for (const raw of rawTables) {
        const normalized = normalizeTableSession(raw);
        if (normalized && normalized.open) {
          tableMap[normalized.table_id] = normalized;
        }
      }
    }
    const next = toNullProtoMap(this.state.tablesByChannel);
    next[chId] = tableMap;
    this.state.tablesByChannel = next;
  }

  _upsertTableSession(channelId, rawTable) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const normalized = normalizeTableSession(rawTable);
    if (!chId || !normalized) return null;
    const prevContainer = this.state.tablesByChannel;
    const existingMap =
      prevContainer && typeof prevContainer === "object" && Object.hasOwn(prevContainer, chId)
        ? prevContainer[chId]
        : null;
    const nextMap = toNullProtoMap(existingMap);
    if (!normalized.open) {
      if (Object.hasOwn(nextMap, normalized.table_id)) {
        delete nextMap[normalized.table_id];
      }
      this._clearTabletopPrivateSlice(chId, normalized.table_id);
      if (this.state.tabletopActiveTableId === normalized.table_id) {
        this.state.tabletopSecretPeek = false;
        this.state.tabletopRngStatus = "idle";
      }
    } else {
      const prev = Object.hasOwn(nextMap, normalized.table_id) ? nextMap[normalized.table_id] : null;
      if (prev) {
        if (!normalized.latest_envelope && prev.latest_envelope && normalized.table_epoch === prev.table_epoch) {
          normalized.latest_envelope = prev.latest_envelope;
        }
        if (normalized.rng_status === "idle" && prev.rng_status && normalized.table_epoch === prev.table_epoch) {
          normalized.rng_status = prev.rng_status;
        }
      }
      nextMap[normalized.table_id] = normalized;
    }
    const next = toNullProtoMap(prevContainer);
    next[chId] = nextMap;
    this.state.tablesByChannel = next;
    return normalized;
  }

  _applyTableStateUpdate(channelId, tableId, payload) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const tid = String(tableId ?? "").trim();
    if (!chId || !tid || !payload || typeof payload !== "object") return;
    const prev = this._getTableSession(chId, tid);
    const kind = String(payload.envelope_kind ?? "").trim().toLowerCase();
    let nextRngStatus = prev?.rng_status ?? "idle";
    if (kind === "rng_commit" || kind === "commit") {
      nextRngStatus = "commit_pending";
    } else if (kind === "rng_reveal" || kind === "reveal") {
      nextRngStatus = "revealed";
    } else if (kind === "rng_verified" || kind === "verified") {
      nextRngStatus = "verified";
    } else if (kind === "rng_tamper" || kind === "tamper") {
      nextRngStatus = "tamper";
    }
    const seqVal =
      payload.seq === null || payload.seq === undefined || payload.seq === ""
        ? NaN
        : Number(payload.seq);
    const epochVal = Number(payload.table_epoch);
    const updated = normalizeTableSession({
      ...(prev ?? {
        table_id: tid,
        table_epoch: Number.isInteger(epochVal) && epochVal >= 0 ? epochVal : 0,
        cartridge_id: this.state.tabletopActiveCartridgeId ?? "",
        max_seats: TABLE_MAX_SEATS,
        seats: Object.create(null),
        open: true,
      }),
      table_id: tid,
      table_epoch: Number.isInteger(epochVal) && epochVal >= 0 ? epochVal : (prev?.table_epoch ?? 0),
      seq: Number.isInteger(seqVal) && seqVal >= -1 ? seqVal : (prev?.seq ?? -1),
      latest_envelope: { ...payload },
      rng_status: nextRngStatus,
      open: true,
    });
    if (updated) {
      this._upsertTableSession(chId, updated);
      if (this.state.tabletopActiveTableId === tid) {
        this.state.tabletopRngStatus = updated.rng_status;
      }
    }
  }

  _applyTablePrivateSlice(channelId, tableId, payload) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const tid = String(tableId ?? "").trim();
    if (!chId || !tid || !payload || typeof payload !== "object") return;

    const mySeat = this._getMyTableSeat(chId, tid);
    const seatIdx = Number.isInteger(Number(payload.seat_index)) ? Number(payload.seat_index) : -1;
    // Ignore slices addressed to a different seat when local seat is known.
    if (mySeat !== null && seatIdx >= 0 && seatIdx !== mySeat) {
      return;
    }
    const currentDeviceId = String(this._e2ee?.deviceId ?? "").trim().toLowerCase();
    const recipientDeviceId = String(payload.recipient_device_id ?? "").trim().toLowerCase();
    // Ignore slices addressed to a different device when local device ID is known.
    if (currentDeviceId && recipientDeviceId && recipientDeviceId !== currentDeviceId) {
      return;
    }

    const key = tableSliceKey(chId, tid);
    const nextSlices = toNullProtoMap(this.state.tabletopPrivateSliceByTable);
    const entry = {
      channel_id: chId,
      table_id: tid,
      table_epoch: Number(payload.table_epoch ?? 0),
      seat_index: seatIdx >= 0 ? seatIdx : (mySeat ?? 0),
      sender_device_id: String(payload.sender_device_id ?? ""),
      sender_ik_sig_pub_b64: String(payload.sender_ik_sig_pub_b64 ?? ""),
      recipient_device_id: recipientDeviceId,
      wrapped_slice_b64: String(payload.wrapped_slice_b64 ?? ""),
      kem_ciphertext_b64: String(payload.kem_ciphertext_b64 ?? ""),
      sender_sig_b64: String(payload.sender_sig_b64 ?? ""),
      received_at: String(payload.created_at ?? new Date().toISOString()),
    };
    nextSlices[key] = entry;
    this.state.tabletopPrivateSliceByTable = nextSlices;

    if (this.state.tabletopSecretPeek && this.state.tabletopActiveTableId === tid) {
      // Fail closed: NEVER UTF-8-encode raw wrapped_slice_b64 ciphertext into WASM.
      this.state.tabletopSliceStatus = "Encrypted slice awaiting local decryption";
      void this._decryptAndLoadTabletopSlice(chId, tid, entry);
    }
  }

  async _decryptAndLoadTabletopSlice(channelId, tableId, entry) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const tid = String(tableId ?? "").trim();
    const mySeat = this._getMyTableSeat(chId, tid);
    const clearHostPlaintext = () => {
      if (this.state.tabletopPrivateSliceBytes instanceof Uint8Array) {
        this.state.tabletopPrivateSliceBytes.fill(0);
      }
      this.state.tabletopPrivateSliceBytes = null;
      if (this._tabletopHost && typeof this._tabletopHost.setPrivateSlice === "function") {
        try {
          this._tabletopHost.setPrivateSlice(null);
        } catch (err) {
          this.state.tabletopError = err instanceof Error ? err.message : String(err);
        }
      }
    };

    if (mySeat === null || !this._tabletopHost?.loaded) {
      clearHostPlaintext();
      this.state.tabletopSliceStatus = mySeat === null
        ? "Join a seat to peek private slices."
        : "Load a cartridge to view private slices.";
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return false;
    }

    const dkKemPriv = this._e2ee?.dkKemPriv;
    const dkKemPub = this._e2ee?.dkKemPub;
    const deviceId = String(this._e2ee?.deviceId ?? "").trim().toLowerCase();
    if (
      !isPqAvailable() ||
      !deviceId ||
      !(dkKemPriv instanceof Uint8Array) ||
      !(dkKemPub instanceof Uint8Array) ||
      !entry?.kem_ciphertext_b64 ||
      !entry?.wrapped_slice_b64 ||
      !entry?.sender_sig_b64 ||
      !entry?.sender_ik_sig_pub_b64
    ) {
      clearHostPlaintext();
      this.state.tabletopSliceStatus = "Encrypted slice awaiting local decryption";
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return false;
    }

    if (entry.recipient_device_id && entry.recipient_device_id.toLowerCase() !== deviceId) {
      clearHostPlaintext();
      this.state.tabletopSliceStatus = "Encrypted slice addressed to another device.";
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return false;
    }

    let sharedSecret = null;
    let sliceKey = null;
    try {
      const aad = buildTableSliceAad(
        entry.channel_id,
        entry.table_id,
        entry.table_epoch,
        entry.seat_index,
        entry.sender_device_id,
        entry.recipient_device_id || deviceId,
      );
      const kemCt = fromBase64(entry.kem_ciphertext_b64);
      const wrappedSlice = fromBase64(entry.wrapped_slice_b64);
      const senderSig = fromBase64(entry.sender_sig_b64);
      const senderIkSigPub = fromBase64(entry.sender_ik_sig_pub_b64);
      if (wrappedSlice.byteLength < 12 + 16) {
        throw new Error("Wrapped private slice payload is too short.");
      }
      const sigInput = concatUint8Arrays(
        utf8Encode(TABLE_SLICE_SIG_DOMAIN),
        aad,
        Uint8Array.of(0x7c),
        kemCt,
        wrappedSlice,
      );
      const sigOk = await pqSigVerify(sigInput, senderSig, senderIkSigPub);
      if (!sigOk) {
        throw new Error("Private slice PQ signature verification failed.");
      }
      sharedSecret = await pqKemDecapsulate(kemCt, dkKemPriv, dkKemPub);
      sliceKey = await hkdfSha384(sharedSecret, kemCt, aad, 32);
      const nonce = wrappedSlice.subarray(0, 12);
      const ct = wrappedSlice.subarray(12);
      const plaintext = await aesGcmDecrypt(sliceKey, nonce, ct, aad);
      // Guard against async race if user turned off Secret Hand Peek or switched tables.
      if (
        !this.state.tabletopSecretPeek ||
        this.state.tabletopActiveTableId !== tid ||
        String(this.state.activeChannelId ?? "").trim().toLowerCase() !== chId
      ) {
        zeroBytes(plaintext);
        return false;
      }
      clearHostPlaintext();
      this.state.tabletopPrivateSliceBytes = plaintext;
      this.state.tabletopSliceStatus = "Verified & decrypted";
      if (this._tabletopHost && typeof this._tabletopHost.setPrivateSlice === "function") {
        this._tabletopHost.setPrivateSlice(plaintext);
        const renderTick = this._tabletopHost.render();
        if (renderTick && renderTick.ok === false) {
          this.state.tabletopError = renderTick.message || renderTick.error || "Cartridge render failed.";
        }
        this._renderTabletopCanvas();
      }
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return true;
    } catch (err) {
      clearHostPlaintext();
      this.state.tabletopSliceStatus = "Encrypted slice awaiting local decryption";
      this.state.tabletopError = err instanceof Error ? err.message : String(err);
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return false;
    } finally {
      if (sharedSecret instanceof Uint8Array) zeroBytes(sharedSecret);
      if (sliceKey instanceof Uint8Array) zeroBytes(sliceKey);
    }
  }

  _clearTabletopPrivateSlice(channelId = null, tableId = null) {
    if (this.state.tabletopPrivateSliceBytes instanceof Uint8Array) {
      this.state.tabletopPrivateSliceBytes.fill(0);
    }
    this.state.tabletopPrivateSliceBytes = null;
    this.state.tabletopSliceStatus = "";
    if (channelId !== null && tableId !== null) {
      const key = tableSliceKey(channelId, tableId);
      const next = toNullProtoMap(this.state.tabletopPrivateSliceByTable);
      if (Object.hasOwn(next, key)) {
        delete next[key];
      }
      this.state.tabletopPrivateSliceByTable = next;
    } else {
      this.state.tabletopPrivateSliceByTable = Object.create(null);
    }
    if (this._tabletopHost && typeof this._tabletopHost.setPrivateSlice === "function") {
      try {
        this._tabletopHost.setPrivateSlice(null);
        if (this._tabletopHost.loaded) {
          const renderTick = this._tabletopHost.render();
          if (renderTick && renderTick.ok === false) {
            this.state.tabletopError = renderTick.message || renderTick.error || "Cartridge render failed.";
          }
          this._renderTabletopCanvas();
        }
      } catch (err) {
        this.state.tabletopError = err instanceof Error ? err.message : String(err);
      }
    }
  }

  _resetTabletopRuntime() {
    this._clearTabletopPrivateSlice();
    this._tabletopHost = null;
    this._tabletopCanvas = null;
    this.state.tabletopActiveCartridgeId = null;
    this.state.tabletopLoadedReport = null;
    this.state.tabletopLoading = false;
    this.state.tabletopError = "";
    this.state.tabletopNotice = "";
    this.state.tabletopSecretPeek = false;
    this.state.tabletopSliceStatus = "";
    this.state.tabletopRngStatus = "idle";
    this.state.tabletopSfxCount = 0;
    this.state.tabletopLastExportUrl = "";
    this.state.tabletopLastEmittedState = null;
  }

  _getMyTableSeat(channelId, tableId = this.state.tabletopActiveTableId) {
    const session = this._getTableSession(channelId, tableId);
    const myUid = String(this.state.user?.id ?? "").trim().toLowerCase();
    if (!session || !myUid || !session.seats) return null;
    for (const k of Object.keys(session.seats)) {
      if (Object.hasOwn(session.seats, k) && session.seats[k] === myUid) {
        const idx = Number.parseInt(k, 10);
        return Number.isInteger(idx) ? idx : null;
      }
    }
    return null;
  }

  async openTabletopModal(channelId = this.state.activeChannelId, tableId = null) {
    const chId = String(channelId ?? this.state.activeChannelId ?? "").trim().toLowerCase();
    if (!chId) return;
    if (tableId) {
      this.state.tabletopActiveTableId = String(tableId).trim() || DEFAULT_TABLE_ID;
    } else {
      const existing = this._getChannelTables(chId);
      if (existing.length > 0 && !this._getTableSession(chId, this.state.tabletopActiveTableId)) {
        this.state.tabletopActiveTableId = existing[0].table_id;
      } else if (!this.state.tabletopActiveTableId) {
        this.state.tabletopActiveTableId = DEFAULT_TABLE_ID;
      }
    }
    this.state.tabletopError = "";
    this.state.tabletopNotice = "";
    this.state.modal = "tabletop";
    this.render(RENDER_REGIONS.MODAL | RENDER_REGIONS.HEADER);
    if (!this.state.demoMode && typeof this.api?.listTables === "function") {
      await this.refreshChannelTables(chId);
    }
  }

  closeTabletopModal() {
    if (this.state.modal === "tabletop") {
      this._closeActiveModal({ restoreFocus: true });
      return;
    }
    this._clearTabletopPrivateSlice();
    this.state.tabletopSecretPeek = false;
    this.state.tabletopError = "";
    this.state.tabletopNotice = "";
    this._tabletopCanvas = null;
  }

  async refreshChannelTables(channelId = this.state.activeChannelId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId || this.state.demoMode || typeof this.api?.listTables !== "function") return [];
    try {
      const res = await this.api.listTables(chId);
      const tables = Array.isArray(res) ? res : Array.isArray(res?.tables) ? res.tables : [];
      this._setChannelTables(chId, tables);
      const active = this._getTableSession(chId, this.state.tabletopActiveTableId);
      if (active) {
        this.state.tabletopRngStatus = active.rng_status ?? "idle";
      }
      this.render(
        RENDER_REGIONS.HEADER | (this.state.modal === "tabletop" ? RENDER_REGIONS.MODAL : 0),
      );
      return this._getChannelTables(chId);
    } catch (err) {
      this.state.tabletopError = formatFederationError(err, "Failed to load open tables.");
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return [];
    }
  }

  async launchTabletopCartridge(
    cartridgeId,
    {
      channelId = this.state.activeChannelId,
      tableId = this.state.tabletopActiveTableId || DEFAULT_TABLE_ID,
      fetchImpl = null,
      verifyOptions = {},
    } = {},
  ) {
    const meta = getCartridgeMeta(cartridgeId);
    if (!meta) {
      this.state.tabletopError = `Unknown cartridge: ${String(cartridgeId ?? "")}`;
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return false;
    }
    const chId = String(channelId ?? "").trim().toLowerCase();
    const tid = String(tableId || DEFAULT_TABLE_ID).trim();
    this.state.tabletopActiveTableId = tid;
    this.state.tabletopLoading = true;
    this.state.tabletopError = "";
    this.state.tabletopNotice = "";
    this._clearTabletopPrivateSlice();
    this.state.tabletopSecretPeek = false;
    if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);

    try {
      const doFetch = fetchImpl ?? globalThis.fetch;
      if (typeof doFetch !== "function") {
        throw new Error("Fetch API unavailable to load cartridge bundle.");
      }
      const res = await doFetch(meta.url);
      if (!res || !res.ok) {
        throw new Error(`Failed to fetch ${meta.id}.cfcart (${res?.status ?? "network"})`);
      }
      const buf = await res.arrayBuffer();
      const verified = await verifyCfcartBytes(new Uint8Array(buf), {
        trustedSignerFpSha384: FIRST_PARTY_CARTRIDGE_SIGNER_FP_SHA384,
        ...verifyOptions,
      });

      // Enforce SHA-384 archive & WASM pins from FIRST_PARTY_CARTRIDGES unless tests override trusted signer.
      const overridesTrustedSigner =
        verifyOptions &&
        typeof verifyOptions === "object" &&
        (Object.hasOwn(verifyOptions, "trustedSignerFpSha384") ||
          Object.hasOwn(verifyOptions, "trustedFingerprints"));
      if (!overridesTrustedSigner) {
        if (verified.archiveSha384 !== meta.archive_sha384) {
          throw new Error(`Cartridge archive SHA-384 pin mismatch for ${meta.id}.`);
        }
        if (verified.wasmSha384 !== meta.wasm_sha384) {
          throw new Error(`Cartridge WASM SHA-384 pin mismatch for ${meta.id}.`);
        }
      }

      const host = new WasmCartridgeHost({
        canvasWidth: meta.canvas_width,
        canvasHeight: meta.canvas_height,
      });
      await host.load(verified.wasmBytes);

      const mySeat = this._getMyTableSeat(chId, tid);
      const localSeat = mySeat !== null && mySeat < meta.max_seats ? mySeat : 0;
      const seatCount = Math.max(meta.min_seats, Math.min(meta.max_seats, meta.max_seats));
      const initTick = host.init(seatCount, localSeat);
      if (initTick && initTick.ok === false) {
        throw new Error(initTick.message || initTick.error || "Cartridge init failed.");
      }
      const tick = host.render();
      if (tick && tick.ok === false) {
        throw new Error(tick.message || tick.error || "Cartridge render failed.");
      }
      this._tabletopHost = host;
      this.state.tabletopActiveCartridgeId = meta.id;
      this.state.tabletopLoadedReport = verified;
      this.state.tabletopSfxCount = tick?.sfxQueue?.length ?? 0;

      if (chId && !this.state.demoMode && typeof this.api?.openTable === "function") {
        try {
          const opened = await this.api.openTable(chId, tid, {
            cartridge_id: meta.id,
            cartridge_sha384: verified.archiveSha384,
            max_seats: meta.max_seats,
          });
          if (opened?.table) {
            this._upsertTableSession(chId, opened.table);
          }
        } catch (openErr) {
          if (openErr?.status === 409) {
            await this.refreshChannelTables(chId);
          } else {
            this.state.tabletopError = formatFederationError(
              openErr,
              "Cartridge loaded locally; failed to open server table session.",
            );
          }
        }
      } else if (chId) {
        this._upsertTableSession(chId, {
          table_id: tid,
          table_epoch: 1,
          cartridge_id: meta.id,
          cartridge_sha384: verified.archiveSha384,
          max_seats: meta.max_seats,
          host_user_id: this.state.user?.id ?? null,
          seats: Object.create(null),
          seq: -1,
          open: true,
        });
      }

      this.state.tabletopLoading = false;
      this.render(
        RENDER_REGIONS.HEADER | (this.state.modal === "tabletop" ? RENDER_REGIONS.MODAL : 0),
      );
      this._renderTabletopCanvas();
      return true;
    } catch (err) {
      this.state.tabletopLoading = false;
      this.state.tabletopError = err instanceof Error ? err.message : String(err);
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return false;
    }
  }

  async seatTableAction(
    channelId,
    tableId,
    action,
    seatIndex = null,
  ) {
    const chId = String(channelId ?? this.state.activeChannelId ?? "").trim().toLowerCase();
    const tid = String(tableId ?? this.state.tabletopActiveTableId ?? DEFAULT_TABLE_ID).trim();
    const normalizedAction = String(action ?? "").trim().toLowerCase();
    if (!chId || !tid || (normalizedAction !== "join" && normalizedAction !== "leave")) {
      return false;
    }
    this.state.tabletopError = "";
    if (!this.state.demoMode && typeof this.api?.seatTable === "function") {
      try {
        const res = await this.api.seatTable(chId, tid, {
          action: normalizedAction,
          seat_index: seatIndex,
        });
        if (res?.table) {
          this._upsertTableSession(chId, res.table);
        }
      } catch (err) {
        this.state.tabletopError = formatFederationError(err, `Failed to ${normalizedAction} seat.`);
        if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
        return false;
      }
    } else {
      const existing = this._getTableSession(chId, tid);
      if (existing) {
        const nextSeats = toNullProtoMap(existing.seats);
        const myUid = String(this.state.user?.id ?? "local-user").trim().toLowerCase();
        if (normalizedAction === "join" && Number.isInteger(seatIndex)) {
          for (const k of Object.keys(nextSeats)) {
            if (nextSeats[k] === myUid) delete nextSeats[k];
          }
          nextSeats[String(seatIndex)] = myUid;
        } else if (normalizedAction === "leave") {
          for (const k of Object.keys(nextSeats)) {
            if (nextSeats[k] === myUid || (Number.isInteger(seatIndex) && k === String(seatIndex))) {
              delete nextSeats[k];
            }
          }
        }
        this._upsertTableSession(chId, { ...existing, seats: nextSeats });
      }
    }
    if (normalizedAction === "leave") {
      this._clearTabletopPrivateSlice(chId, tid);
      this.state.tabletopSecretPeek = false;
    }
    this.render(
      RENDER_REGIONS.HEADER | (this.state.modal === "tabletop" ? RENDER_REGIONS.MODAL : 0),
    );
    return true;
  }

  async closeActiveTable(
    channelId = this.state.activeChannelId,
    tableId = this.state.tabletopActiveTableId,
  ) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const tid = String(tableId ?? "").trim();
    if (!chId || !tid) return false;
    if (!this.state.demoMode && typeof this.api?.closeTable === "function") {
      try {
        const res = await this.api.closeTable(chId, tid);
        if (res?.table) {
          this._upsertTableSession(chId, res.table);
        } else {
          this._upsertTableSession(chId, { table_id: tid, open: false });
        }
      } catch (err) {
        this.state.tabletopError = formatFederationError(err, "Failed to close table.");
        if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
        return false;
      }
    } else {
      this._upsertTableSession(chId, { table_id: tid, open: false });
    }
    this._resetTabletopRuntime();
    this.render(
      RENDER_REGIONS.HEADER | (this.state.modal === "tabletop" ? RENDER_REGIONS.MODAL : 0),
    );
    return true;
  }

  toggleTabletopSecretPeek(nextValue = null) {
    const chId = String(this.state.activeChannelId ?? "").trim().toLowerCase();
    const tid = String(this.state.tabletopActiveTableId ?? "").trim();
    const mySeat = this._getMyTableSeat(chId, tid);
    const target = nextValue === null ? !this.state.tabletopSecretPeek : Boolean(nextValue);

    if (!target) {
      // Strictly clear private slice bytes when Secret Hand Peek is toggled off.
      this.state.tabletopSecretPeek = false;
      this._clearTabletopPrivateSlice();
    } else if (mySeat === null || !this._tabletopHost?.loaded) {
      // Spectators and unloaded hosts cannot peek private seat slices.
      this.state.tabletopSecretPeek = false;
      this.state.tabletopSliceStatus = mySeat === null
        ? "Join a seat to peek private slices."
        : "Load a cartridge to view private slices.";
    } else {
      this.state.tabletopSecretPeek = true;
      const key = tableSliceKey(chId, tid);
      const cached =
        this.state.tabletopPrivateSliceByTable &&
        Object.hasOwn(this.state.tabletopPrivateSliceByTable, key)
          ? this.state.tabletopPrivateSliceByTable[key]
          : null;
      if (cached) {
        // Fail closed: never encode raw wrapped_slice_b64 ciphertext into host.setPrivateSlice().
        this.state.tabletopSliceStatus = "Encrypted slice awaiting local decryption";
        void this._decryptAndLoadTabletopSlice(chId, tid, cached);
      } else {
        this.state.tabletopSliceStatus = "No private slice received yet for this seat.";
      }
    }
    if (this.state.modal === "tabletop") {
      this.render(RENDER_REGIONS.MODAL);
    }
    return this.state.tabletopSecretPeek;
  }

  bridgeBattlemapRollDice(channelId = this.state.activeChannelId) {
    const chId = String(channelId ?? this.state.activeChannelId ?? "").trim();
    if (!chId) return null;
    try {
      const event = rollDice({ count: 1, sides: 20, modifier: 0 });
      this.state.tabletopError = "";
      return this.applyChannelToyEvent(chId, event, { appendMessage: true });
    } catch (err) {
      const msg = err?.message || "Failed to roll battlemap dice.";
      this.state.tabletopError = msg;
      this.setNotice("warning", msg);
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return null;
    }
  }

  bridgeBattlemapNextTurn(channelId = this.state.activeChannelId) {
    const chId = String(channelId ?? this.state.activeChannelId ?? "").trim();
    if (!chId) return null;
    try {
      const tracker = this.getChannelToys(chId).turnTracker;
      const event = buildAdvanceTurnEvent(tracker);
      this.state.tabletopError = "";
      return this.applyChannelToyEvent(chId, event, { appendMessage: true });
    } catch (err) {
      const msg = err?.message || "Failed to advance battlemap turn.";
      this.state.tabletopError = msg;
      this.setNotice("warning", msg);
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return null;
    }
  }

  exportTabletopCanvasPng(canvas = this._tabletopCanvas) {
    if (!canvas || typeof canvas.toDataURL !== "function") {
      const msg = "No active canvas to export.";
      this.state.tabletopError = msg;
      this.state.tabletopNotice = "";
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return { ok: false, error: msg };
    }
    try {
      const dataUrl = canvas.toDataURL("image/png");
      const filename = `${this.state.tabletopActiveCartridgeId || "pixel_coaster"}.png`;
      this.state.tabletopLastExportUrl = dataUrl;
      this.state.tabletopError = "";
      this.state.tabletopNotice = `Exported ${filename}`;
      if (typeof document !== "undefined" && typeof document.createElement === "function") {
        const link = el("a", { href: dataUrl, download: filename });
        if (typeof link.click === "function") {
          link.click();
        }
      }
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return { ok: true, dataUrl, filename };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.state.tabletopError = msg || "Failed to export PNG.";
      this.state.tabletopNotice = "";
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return { ok: false, error: this.state.tabletopError };
    }
  }

  _renderTabletopCanvas() {
    const canvas = this._tabletopCanvas;
    const host = this._tabletopHost;
    if (!canvas || !host || !host.loaded || typeof canvas.getContext !== "function") return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const palette = resolveThemePalette();
    host.renderToCanvas2d(ctx, palette, canvas.width, canvas.height);
  }

  handleTabletopCanvasPointerDown(event) {
    const canvas = this._tabletopCanvas;
    const host = this._tabletopHost;
    if (!canvas || !host || !host.loaded) return null;
    const rect = canvas.getBoundingClientRect?.() ?? { left: 0, top: 0, width: canvas.width, height: canvas.height };
    const relX = Number(event?.clientX ?? 0) - rect.left;
    const relY = Number(event?.clientY ?? 0) - rect.top;
    const scaleX = rect.width > 0 ? canvas.width / rect.width : 1;
    const scaleY = rect.height > 0 ? canvas.height / rect.height : 1;
    const x = Math.max(0, Math.min(canvas.width - 1, Math.floor(relX * scaleX)));
    const y = Math.max(0, Math.min(canvas.height - 1, Math.floor(relY * scaleY)));
    const mySeat = this._getMyTableSeat(this.state.activeChannelId, this.state.tabletopActiveTableId);
    const localSeat = mySeat ?? 0;
    let tick;
    try {
      tick = host.onInput({ action: "click", type: "click", x, y, seat: localSeat });
    } catch (err) {
      this.state.tabletopError = err instanceof Error ? err.message : String(err);
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return null;
    }
    if (!tick?.ok) {
      this.state.tabletopError = tick?.message || tick?.error || "Cartridge input failed.";
      if (this.state.modal === "tabletop") this.render(RENDER_REGIONS.MODAL);
      return tick ?? null;
    }
    this.state.tabletopError = "";
    this.state.tabletopSfxCount = tick.sfxQueue?.length ?? 0;
    if (tick.emittedState instanceof Uint8Array) {
      this.state.tabletopLastEmittedState = tick.emittedState;
      if (typeof this.onTabletopStateEmitted === "function") {
        try {
          this.onTabletopStateEmitted(tick.emittedState, {
            channelId: this.state.activeChannelId,
            tableId: this.state.tabletopActiveTableId,
            cartridgeId: this.state.tabletopActiveCartridgeId,
          });
        } catch (err) {
          this.state.tabletopError = err instanceof Error ? err.message : String(err);
        }
      }
    }
    try {
      const renderTick = host.render();
      if (renderTick && renderTick.ok === false) {
        this.state.tabletopError = renderTick.message || renderTick.error || "Cartridge render failed.";
      }
      this._renderTabletopCanvas();
    } catch (err) {
      this.state.tabletopError = err instanceof Error ? err.message : String(err);
    }
    if (this.state.tabletopError && this.state.modal === "tabletop") {
      this.render(RENDER_REGIONS.MODAL);
    }
    return tick;
  }

  renderTabletopModal(close) {
    const chId = String(this.state.activeChannelId ?? "").trim().toLowerCase();
    const tableId = this.state.tabletopActiveTableId || DEFAULT_TABLE_ID;
    const openTables = this._getChannelTables(chId);
    const session = this._getTableSession(chId, tableId);
    const mySeat = this._getMyTableSeat(chId, tableId);
    const isSpectator = mySeat === null;
    const activeCartId = this.state.tabletopActiveCartridgeId || session?.cartridge_id || null;
    const activeMeta = getCartridgeMeta(activeCartId) ?? FIRST_PARTY_CARTRIDGES[0];
    const rngStatus = session?.rng_status ?? this.state.tabletopRngStatus ?? "idle";
    const maxSeats = session?.max_seats ?? TABLE_MAX_SEATS;
    const hostLoaded = Boolean(this._tabletopHost?.loaded);
    const signerVerified1p =
      this.state.tabletopLoadedReport?.signature?.signer_fp_sha384 ===
      FIRST_PARTY_CARTRIDGE_SIGNER_FP_SHA384;
    const seqLabel = session && session.seq >= 0 ? `Seq ${session.seq}` : "Seq —";
    const sliceKey = tableSliceKey(chId, tableId);
    const cachedSlice =
      this.state.tabletopPrivateSliceByTable &&
      Object.hasOwn(this.state.tabletopPrivateSliceByTable, sliceKey)
        ? this.state.tabletopPrivateSliceByTable[sliceKey]
        : null;

    const canvas = el("canvas", {
      className: "tabletop-canvas",
      width: String(activeMeta.canvas_width),
      height: String(activeMeta.canvas_height),
      "aria-label": `${activeMeta.name} canvas`,
      onPointerDown: (e) => this.handleTabletopCanvasPointerDown(e),
    });
    this._tabletopCanvas = canvas;

    const seatButtons = [];
    for (let i = 0; i < TABLE_MAX_SEATS; i += 1) {
      const seatKey = String(i);
      const occupantUid =
        session?.seats && Object.hasOwn(session.seats, seatKey) ? session.seats[seatKey] : null;
      const isMine = mySeat === i;
      const withinLimit = i < maxSeats;
      const statusText = isMine
        ? "You (leave)"
        : occupantUid
          ? this._resolveDisplayName(occupantUid)
          : withinLimit
            ? "Join"
            : "Closed";
      seatButtons.push(
        el(
          "button",
          {
            type: "button",
            className: isMine
              ? "tabletop-seat-btn mine"
              : occupantUid
                ? "tabletop-seat-btn occupied"
                : "tabletop-seat-btn",
            disabled: !session || !withinLimit || (Boolean(occupantUid) && !isMine),
            onClick: () => {
              void this.seatTableAction(chId, tableId, isMine ? "leave" : "join", i);
            },
          },
          [
            el("span", {}, [`Seat ${i + 1}`]),
            el("span", { className: "tabletop-seat-sub" }, [statusText]),
          ],
        ),
      );
    }

    const peekDisabled = isSpectator || !hostLoaded;
    const isBattlemapActive = activeCartId === "hearth_battlemap";
    const secretBoxText = this.state.tabletopPrivateSliceBytes
      ? `Private slice loaded (${this.state.tabletopPrivateSliceBytes.byteLength} B · seat ${cachedSlice?.seat_index ?? mySeat ?? 0}).`
      : this.state.tabletopSliceStatus ||
        (cachedSlice
          ? "Encrypted slice awaiting local decryption"
          : "No private slice received yet for this seat.");

    return [
      el("div", { className: "tabletop-status-bar" }, [
        el("div", { className: "tabletop-badge-group" }, [
          el("span", { className: "badge" }, [`Table: ${tableId}`]),
          session
            ? el("span", { className: "badge" }, [`Epoch ${session.table_epoch} · ${seqLabel}`])
            : el("span", { className: "badge" }, ["No table open"]),
          isSpectator
            ? el("span", { className: "badge tabletop-spectator" }, ["Spectator"])
            : el("span", { className: "badge tabletop-seated" }, [`Seated: Seat ${mySeat + 1}`]),
          el("span", { className: `badge tabletop-rng tabletop-rng-${rngStatus}` }, [
            formatRngStatusLabel(rngStatus),
          ]),
          signerVerified1p
            ? el("span", { className: "badge tabletop-signer-verified" }, ["Signer: Verified 1P"])
            : null,
        ]),
        el("div", { className: "row-inline" }, [
          openTables.length > 1
            ? el(
                "select",
                {
                  "aria-label": "Select open table",
                  onChange: (e) => {
                    this.state.tabletopActiveTableId = e.target.value;
                    this._clearTabletopPrivateSlice();
                    this.state.tabletopSecretPeek = false;
                    this.render(RENDER_REGIONS.MODAL);
                  },
                },
                openTables.map((t) =>
                  el(
                    "option",
                    { value: t.table_id, selected: t.table_id === tableId },
                    [t.table_id],
                  ),
                ),
              )
            : null,
          session
            ? el(
                "button",
                {
                  type: "button",
                  className: "danger compact-btn",
                  onClick: () => void this.closeActiveTable(chId, tableId),
                },
                ["Close Table"],
              )
            : null,
        ]),
      ]),
      this.state.tabletopError
        ? el("div", { className: "banner warning", role: "alert" }, [this.state.tabletopError])
        : null,
      this.state.tabletopNotice
        ? el("div", { className: "banner success", role: "status" }, [this.state.tabletopNotice])
        : null,
      el("div", { className: "section-label" }, ["Tavern Table Games (Signed First-Party WASM)"]),
      el(
        "div",
        { className: "tabletop-launcher-grid" },
        FIRST_PARTY_CARTRIDGES.map((cart) =>
          el(
            "button",
            {
              type: "button",
              className:
                this.state.tabletopActiveCartridgeId === cart.id
                  ? "tabletop-cartridge-btn active"
                  : "tabletop-cartridge-btn",
              disabled: this.state.tabletopLoading,
              onClick: () => {
                void this.launchTabletopCartridge(cart.id, { channelId: chId, tableId });
              },
            },
            [
              el("span", { className: "tabletop-cartridge-title" }, [cart.name]),
              el("span", { className: "tabletop-cartridge-meta" }, [
                `${cart.min_seats}–${cart.max_seats} seats · ${cart.canvas_width}×${cart.canvas_height}`,
              ]),
            ],
          ),
        ),
      ),
      el("div", { className: "tabletop-stage" }, [
        this.state.tabletopLoading
          ? el("div", { className: "muted" }, ["Verifying PQ signature & loading cartridge..."])
          : null,
        canvas,
        el("div", { className: "tabletop-controls-row" }, [
          el("div", { className: "row-inline" }, [
            el(
              "button",
              {
                type: "button",
                className: this.state.tabletopSecretPeek ? "primary compact-btn" : "ghost compact-btn",
                "aria-pressed": String(this.state.tabletopSecretPeek),
                disabled: peekDisabled,
                title: "Hidden by default to protect against shoulder-surfing and screen shares. Clears decrypted bytes immediately when hidden.",
                onClick: () => this.toggleTabletopSecretPeek(),
              },
              [this.state.tabletopSecretPeek ? "Hide Secret Hand" : "Secret Hand Peek"],
            ),
            isBattlemapActive
              ? el(
                  "button",
                  {
                    type: "button",
                    className: "ghost compact-btn",
                    onClick: () => this.bridgeBattlemapRollDice(chId),
                  },
                  ["Roll Dice"],
                )
              : null,
            isBattlemapActive
              ? el(
                  "button",
                  {
                    type: "button",
                    className: "ghost compact-btn",
                    onClick: () => this.bridgeBattlemapNextTurn(chId),
                  },
                  ["Next Turn"],
                )
              : null,
          ]),
          el("div", { className: "row-inline" }, [
            el(
              "button",
              {
                type: "button",
                className: "ghost compact-btn",
                disabled: !hostLoaded,
                onClick: () => this.exportTabletopCanvasPng(canvas),
              },
              ["Export PNG"],
            ),
            el("button", { type: "button", className: "ghost compact-btn", onClick: close }, ["Close"]),
          ]),
        ]),
        this.state.tabletopSecretPeek
          ? el("div", { className: "tabletop-secret-box", role: "region", "aria-label": "Secret Hand" }, [
              secretBoxText,
            ])
          : null,
      ]),
      el("div", { className: "section-label" }, ["Seats (1–8)"]),
      el("div", { className: "tabletop-seats-grid" }, seatButtons),
    ];
  }

  _getUserActivity(userId) {
    const uid = String(userId ?? "").trim().toLowerCase();
    if (!uid) return null;
    const container = this.state.activitiesByUser;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, uid)) {
      return null;
    }
    return container[uid] ?? null;
  }

  _setUserActivity(userId, rawActivity) {
    const uid = String(userId ?? "").trim().toLowerCase();
    if (!uid) return;
    const next = toNullProtoMap(this.state.activitiesByUser);
    const normalized = normalizeActivity(rawActivity);
    if (normalized) {
      next[uid] = normalized;
    } else if (Object.hasOwn(next, uid)) {
      delete next[uid];
    }
    this.state.activitiesByUser = next;
  }

  _resolveDisplayName(userId) {
    const uid = String(userId ?? "").trim().toLowerCase();
    if (!uid) return "Someone";
    const me = this.state.user;
    if (me && String(me.id ?? "").trim().toLowerCase() === uid) {
      return sanitizeRemoteDisplay(me.display_name || me.username || "You", 64) || "You";
    }
    const friend = (Array.isArray(this.state.friends) ? this.state.friends : []).find(
      (f) => String(f?.id ?? f?.user_id ?? "").trim().toLowerCase() === uid,
    );
    if (friend) {
      return (
        sanitizeRemoteDisplay(friend.display_name || friend.username || friend.handle || "", 64) ||
        uid.slice(0, 8)
      );
    }
    const usersById = this.state.usersById;
    if (usersById && typeof usersById === "object" && Object.hasOwn(usersById, uid)) {
      const u = usersById[uid];
      const name = sanitizeRemoteDisplay(u?.display_name || u?.username || "", 64);
      if (name) return name;
    }
    const membersMap = this.state.channelMembersByChannel;
    if (membersMap && typeof membersMap === "object") {
      for (const chKey of Object.keys(membersMap)) {
        if (!Object.hasOwn(membersMap, chKey)) continue;
        const list = Array.isArray(membersMap[chKey]) ? membersMap[chKey] : [];
        const match = list.find(
          (m) => String(m?.id ?? m?.user_id ?? "").trim().toLowerCase() === uid,
        );
        if (match) {
          const name = sanitizeRemoteDisplay(match.display_name || match.username || "", 64);
          if (name) return name;
        }
      }
    }
    return sanitizeRemoteDisplay(uid.slice(0, 8), 16) || "Someone";
  }

  setBardListenMode(mode) {
    const nextMode = normalizeBardListenMode(mode);
    if (this.state.bardListenMode === nextMode) return nextMode;
    this.state.bardListenMode = nextMode;
    this.render(RENDER_REGIONS.HEADER);
    return nextMode;
  }

  async loadChannelMediaSync(channelId) {
    if (!channelId || this.state.demoMode || typeof this.api?.getMediaSync !== "function") {
      return null;
    }
    try {
      const res = await this.api.getMediaSync(channelId);
      const chId = String(res?.channel_id ?? channelId).trim().toLowerCase();
      if (chId) {
        if (res && Object.hasOwn(res, "bard")) this._setBardState(chId, res.bard);
        if (res && Object.hasOwn(res, "cowatch")) this._setCowatchState(chId, res.cowatch);
        this.render(RENDER_REGIONS.HEADER);
      }
      return res;
    } catch {
      return null;
    }
  }

  async respondCowatchHandoff(channelId, action) {
    const normAction = String(action ?? "").trim().toLowerCase();
    if (normAction !== "accept" && normAction !== "decline" && normAction !== "cancel") {
      return false;
    }
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return false;
    if (this.state.demoMode || typeof this.api?.cowatchHandoff !== "function") {
      const current = this._getCowatchState(chId);
      if (current) {
        const myUid = String(this.state.user?.id ?? "").trim().toLowerCase();
        const nextCw = {
          ...current,
          presenter_user_id: normAction === "accept" && myUid ? myUid : current.presenter_user_id,
          pending_handoff_to_user_id: null,
        };
        this._setCowatchState(chId, nextCw);
        this.render(RENDER_REGIONS.HEADER);
      }
      return true;
    }
    try {
      const res = await this.api.cowatchHandoff(channelId, {
        action: normAction,
        target_user_id: null,
      });
      if (res && Object.hasOwn(res, "cowatch")) {
        this._setCowatchState(chId, res.cowatch);
        this.render(RENDER_REGIONS.HEADER);
      }
      return true;
    } catch (err) {
      this.setNotice(
        "warning",
        formatFederationError(err, `Failed to ${normAction} Co-Watch remote handoff.`),
      );
      return false;
    }
  }

  applyRoomSnapshot(channelId, snapshot) {
    const chId = String(channelId ?? snapshot?.channel_id ?? "").trim().toLowerCase();
    if (!chId || !snapshot || typeof snapshot !== "object") return;
    const boothMap = Object.create(null);
    if (Array.isArray(snapshot.booths)) {
      for (const rawBooth of snapshot.booths) {
        const summary = normalizeBoothSummary(rawBooth);
        if (summary && summary.occupant_ids.length > 0) {
          boothMap[summary.booth_id] = summary;
        }
      }
    }
    const postureMap = Object.create(null);
    let activitiesChanged = false;
    const nextActivities = toNullProtoMap(this.state.activitiesByUser);
    if (Array.isArray(snapshot.occupants)) {
      for (const occ of snapshot.occupants) {
        if (!occ || typeof occ !== "object") continue;
        const uid = String(occ.user_id ?? occ.id ?? "").trim().toLowerCase();
        if (!uid) continue;
        postureMap[uid] = normalizePosture(occ.posture);
        if (Object.hasOwn(occ, "activity")) {
          const normAct = normalizeActivity(occ.activity);
          if (normAct) {
            nextActivities[uid] = normAct;
          } else if (Object.hasOwn(nextActivities, uid)) {
            delete nextActivities[uid];
          }
          activitiesChanged = true;
        }
        const occBoothId = sanitizeRemoteDisplay(occ.booth_id ?? occ.boothId ?? "", 64);
        if (occBoothId) {
          const existing = Object.hasOwn(boothMap, occBoothId)
            ? boothMap[occBoothId]
            : {
                booth_id: occBoothId,
                epoch: 0,
                occupant_ids: [],
                key_leader_user_id: null,
              };
          if (!existing.occupant_ids.includes(uid)) {
            existing.occupant_ids = [...existing.occupant_ids, uid].sort();
            if (!existing.key_leader_user_id) {
              existing.key_leader_user_id = existing.occupant_ids[0] ?? null;
            }
            boothMap[occBoothId] = existing;
          }
        }
      }
    }
    const nextBooths = toNullProtoMap(this.state.boothsByChannel);
    nextBooths[chId] = boothMap;
    this.state.boothsByChannel = nextBooths;
    const nextPostures = toNullProtoMap(this.state.occupantPosturesByChannel);
    nextPostures[chId] = postureMap;
    this.state.occupantPosturesByChannel = nextPostures;
    if (activitiesChanged) {
      this.state.activitiesByUser = nextActivities;
    }
    if (Object.hasOwn(snapshot, "bard")) {
      this._setBardState(chId, snapshot.bard);
    }
    if (Object.hasOwn(snapshot, "cowatch")) {
      this._setCowatchState(chId, snapshot.cowatch);
    }
    if (Object.hasOwn(snapshot, "tables")) {
      this._setChannelTables(chId, snapshot.tables);
    }
    if (Object.hasOwn(snapshot, "portals")) {
      this._setChannelPortals(chId, snapshot.portals);
    }
    if (Object.hasOwn(snapshot, "parties")) {
      const partiesList = Array.isArray(snapshot.parties) ? snapshot.parties : [];
      const myUid = String(this.state.user?.id ?? "").trim().toLowerCase();
      let selectedParty = null;
      if (myUid) {
        selectedParty =
          partiesList.find((raw) => {
            const norm = normalizePartySummary(raw);
            return norm && norm.member_ids.includes(myUid);
          }) ?? null;
      }
      if (!selectedParty && partiesList.length > 0) {
        selectedParty = partiesList[0];
      }
      this._setChannelParty(chId, selectedParty);
    }
    if (snapshot.visit_epoch !== undefined && snapshot.visit_epoch !== null) {
      const visitEpochNum = Number.parseInt(String(snapshot.visit_epoch), 10);
      if (Number.isFinite(visitEpochNum) && visitEpochNum >= 0) {
        const nextVisit = toNullProtoMap(this.state.visitKeysByChannel);
        const existing = Object.hasOwn(nextVisit, chId) ? nextVisit[chId] : null;
        nextVisit[chId] = {
          ...(existing && typeof existing === "object" ? existing : {}),
          visit_epoch: visitEpochNum,
          available: existing?.available === true,
        };
        this.state.visitKeysByChannel = nextVisit;
      }
    }
    this.render(RENDER_REGIONS.HEADER | RENDER_REGIONS.RIGHT_RAIL);
  }

  async setRoomPosture(channelId, posture) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const rawPosture = String(posture ?? "").trim().toLowerCase();
    if (!chId || !VALID_POSTURES.includes(rawPosture)) return false;
    const myUid = String(this.state.user?.id ?? "").trim().toLowerCase();
    const prevContainer = this.state.occupantPosturesByChannel;
    const existingMap =
      prevContainer && typeof prevContainer === "object" && Object.hasOwn(prevContainer, chId)
        ? prevContainer[chId]
        : null;
    const prevPostures = toNullProtoMap(existingMap);
    const prevVal = myUid && Object.hasOwn(prevPostures, myUid) ? prevPostures[myUid] : undefined;
    if (myUid) {
      prevPostures[myUid] = rawPosture;
      const nextPostures = toNullProtoMap(prevContainer);
      nextPostures[chId] = prevPostures;
      this.state.occupantPosturesByChannel = nextPostures;
      this.render(RENDER_REGIONS.HEADER | RENDER_REGIONS.RIGHT_RAIL);
    }
    const sentViaWs =
      typeof this.ws?.sendPosture === "function"
        ? this.ws.sendPosture(channelId, rawPosture)
        : false;
    if (sentViaWs) {
      if (myUid) {
        this._pendingWsPosture = {
          channelId: chId,
          userId: myUid,
          prevValue: prevVal,
          nextValue: rawPosture,
          sentAt: Date.now(),
        };
      }
      return true;
    }
    if (
      this._pendingWsPosture &&
      this._pendingWsPosture.channelId === chId &&
      this._pendingWsPosture.userId === myUid
    ) {
      this._pendingWsPosture = null;
    }
    if (this.state.demoMode || !this.api?.getAccessToken?.()) return true;
    if (typeof this.api?.setRoomPosture !== "function") return false;
    try {
      await this.api.setRoomPosture(channelId, rawPosture);
      return true;
    } catch (err) {
      if (myUid) {
        this._rollbackPosture(chId, myUid, prevVal);
      }
      this.setNotice("warning", formatFederationError(err, "Failed to update presence posture."));
      return false;
    }
  }

  _getChannelAiAgents(ch) {
    if (!ch || ch.kind !== "text") return [];
    const list = Array.isArray(ch.aiAgents)
      ? ch.aiAgents
      : Array.isArray(ch.ai_agents)
        ? ch.ai_agents
        : [];
    return list.map(normalizeAiAgentBadge).filter(Boolean);
  }

  _getChannelActiveBridges(ch) {
    if (!ch) return [];
    return normalizeChannelBridges(ch.active_bridges);
  }

  _getKnownCampfireHandles() {
    const handles = new Set();
    const fallbackDomain = sanitizePeerDomain(this.state.homeDomain);
    const addEntry = (entry) => {
      if (!entry || typeof entry !== "object") return;
      const direct = typeof entry.handle === "string" ? entry.handle.trim().toLowerCase() : "";
      if (direct && direct.includes("@")) {
        handles.add(direct);
      }
      const user = entry.peer_handle || entry.username || "";
      const domain = sanitizePeerDomain(entry.home_domain || entry.peer_domain || fallbackDomain);
      if (user && domain) {
        const canonical = formatCanonicalHandle(user, domain);
        if (canonical && canonical.includes("@")) {
          handles.add(canonical);
        }
      }
    };
    addEntry(this.state.user);
    for (const u of Object.values(this.state.usersById || {})) {
      addEntry(u);
    }
    for (const f of Array.isArray(this.state.friends) ? this.state.friends : []) {
      addEntry(f);
    }
    for (const members of Object.values(this.state.channelMembersByChannel || {})) {
      if (!Array.isArray(members)) continue;
      for (const m of members) {
        addEntry(m);
      }
    }
    return handles;
  }

  _resolveAiAgentForMessage(message, ch) {
    if (!message || typeof message !== "object") return null;
    const agents = this._getChannelAiAgents(ch);
    if (!agents.length) return null;
    const senderId = message.sender_user_id ?? message.senderId ?? null;
    if (!senderId) return null;
    return agents.find((a) => a.bot_user_id === String(senderId)) ?? null;
  }

  openAiAgentsModal(agent = null) {
    if (this.state.guestMode) {
      this.setNotice("warning", "AI agent controls are disabled in guest mode.");
      return;
    }
    this.state.aiMemoryModalAgent = agent ? normalizeAiAgentBadge(agent) : null;
    this.state.modal = "ai_agents";
    this.render(RENDER_REGIONS.MODAL);
  }

  async requestViewAiMemories(botId, { refresh = false } = {}) {
    const id = String(botId || "").trim();
    if (!id) return null;
    this.state.aiMemoryLoading = { ...this.state.aiMemoryLoading, [id]: true };
    this.render(RENDER_REGIONS.MODAL);
    try {
      const res = await this.api.viewMyAiMemories(id, { refresh });
      const status = res?.status === "fulfilled" ? "fulfilled" : "pending";
      const responseJson =
        res && typeof res.response_json === "object" && res.response_json !== null
          ? res.response_json
          : null;
      const text =
        status === "fulfilled"
          ? responseJson
            ? "Agent returned your stored memory snapshot."
            : "No stored memories reported by this agent."
          : "View request queued — waiting for AI agent to respond.";
      this.state.aiMemoryStatus = {
        ...this.state.aiMemoryStatus,
        [id]: {
          kind: status === "fulfilled" ? "success" : "warning",
          action: "view",
          status,
          responseJson,
          text,
          updatedAt: new Date().toISOString(),
        },
      };
      return res;
    } catch (err) {
      this.state.aiMemoryStatus = {
        ...this.state.aiMemoryStatus,
        [id]: {
          kind: "danger",
          action: "view",
          status: "error",
          responseJson: null,
          text: err?.message || "Failed to request AI agent memories.",
          updatedAt: new Date().toISOString(),
        },
      };
      return null;
    } finally {
      this.state.aiMemoryLoading = { ...this.state.aiMemoryLoading, [id]: false };
      this.render(RENDER_REGIONS.MODAL);
    }
  }

  async requestForgetAiMemories(botId) {
    const id = String(botId || "").trim();
    if (!id) return null;
    this.state.aiMemoryLoading = { ...this.state.aiMemoryLoading, [id]: true };
    this.render(RENDER_REGIONS.MODAL);
    try {
      const res = await this.api.forgetMyAiMemories(id);
      const status = res?.status === "fulfilled" ? "fulfilled" : "pending";
      const text =
        status === "fulfilled"
          ? "AI agent confirmed deletion of your stored memories."
          : "Forget request queued — AI agent instructed to delete your memories.";
      this.state.aiMemoryStatus = {
        ...this.state.aiMemoryStatus,
        [id]: {
          kind: "success",
          action: "forget",
          status,
          responseJson: null,
          text,
          updatedAt: new Date().toISOString(),
        },
      };
      return res;
    } catch (err) {
      this.state.aiMemoryStatus = {
        ...this.state.aiMemoryStatus,
        [id]: {
          kind: "danger",
          action: "forget",
          status: "error",
          responseJson: null,
          text: err?.message || "Failed to request AI agent memory deletion.",
          updatedAt: new Date().toISOString(),
        },
      };
      return null;
    } finally {
      this.state.aiMemoryLoading = { ...this.state.aiMemoryLoading, [id]: false };
      this.render(RENDER_REGIONS.MODAL);
    }
  }

  async createGroupDmFromDraft() {
    const uniqueIds = Array.from(new Set(this.state.groupDraftMemberIds));
    if (uniqueIds.length < MIN_GROUP_DM_PICK || uniqueIds.length > MAX_GROUP_DM_PICK) {
      this.setNotice("warning", `Select between ${MIN_GROUP_DM_PICK} and ${MAX_GROUP_DM_PICK} friends for a group DM.`);
      return;
    }
    if (this.state.demoMode) {
      const selfId = this.state.user?.id || "demo-user";
      const selfName = this.state.user?.username || "wanderer";
      const picked = this.state.friends.filter((f) => uniqueIds.includes(f.id));
      if (picked.some((f) => f.isRemote || f.is_remote || isRemoteHandle(f.handle, this.state.homeDomain))) {
        this.setNotice("warning", FEDERATION_ERROR_MESSAGES.federated_group_dms_not_supported);
        return;
      }
      const id = `dm-group-${Date.now()}`;
      const newDm = normalizeDmThread(
        {
          dm_id: id,
          channel_id: id,
          is_group: true,
          owner_id: selfId,
          participants: [
            { id: selfId, username: selfName, presence: "online" },
            ...picked.map((f) => ({ id: f.id, username: f.username, handle: f.handle, presence: f.presence })),
          ],
          unread_count: 0,
        },
        selfId,
      );
      this.state.dms = [...this.state.dms, newDm];
      this.state.activeChannelId = newDm.channelId;
      this.state.groupDraftMemberIds = [];
      this.state.modal = null;
      this.state.notice = { kind: "success", text: `Created group DM (${newDm.memberCount} members).` };
      this.render(
        RENDER_REGIONS.BANNERS |
          RENDER_REGIONS.SIDEBAR |
          RENDER_REGIONS.HEADER |
          RENDER_REGIONS.MESSAGES |
          RENDER_REGIONS.TOYS |
          RENDER_REGIONS.RIGHT_RAIL |
          RENDER_REGIONS.COMPOSER |
          RENDER_REGIONS.MODAL,
      );
      return;
    }
    try {
      const created = await this.api.createGroupDm(uniqueIds, null);
      const normalized = normalizeDmThread(created, this.state.user?.id);
      if (normalized) {
        this._upsertDmThread(created);
        this.state.activeChannelId = normalized.channelId;
      }
      this.state.groupDraftMemberIds = [];
      this.state.modal = null;
      this.state.notice = { kind: "success", text: "Group DM created." };
      this.render(
        RENDER_REGIONS.BANNERS |
          RENDER_REGIONS.SIDEBAR |
          RENDER_REGIONS.HEADER |
          RENDER_REGIONS.MESSAGES |
          RENDER_REGIONS.TOYS |
          RENDER_REGIONS.RIGHT_RAIL |
          RENDER_REGIONS.COMPOSER |
          RENDER_REGIONS.MODAL,
      );
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Failed to create group DM."));
    }
  }

  async sendFriendRequest(rawHandle) {
    if (this.state.guestMode) {
      this.setNotice("warning", "Friends are disabled while visiting a federated server.");
      return null;
    }
    const handle = String(rawHandle ?? "").replace(CONTROL_CHARS_RE, "").trim().toLowerCase();
    if (!handle) return null;
    if (this.state.demoMode) {
      const canonical = formatCanonicalHandle(handle, this.state.homeDomain || "campfire.local");
      const domain = extractHandleDomain(canonical);
      const isRemote = isRemoteHandle(canonical, this.state.homeDomain || "campfire.local");
      const displayUser = canonical.split("@")[0];
      const friend = {
        id: `u-req-${Date.now()}`,
        username: displayUser,
        handle: canonical,
        home_domain: domain || this.state.homeDomain || "campfire.local",
        is_remote: isRemote,
        isRemote,
        status: "pending_out",
        presence: "offline",
        isBot: false,
      };
      this.state.friends = [...this.state.friends, friend];
      this.state.friendHandleInput = "";
      this.state.notice = { kind: "success", text: `Friend request sent to ${canonical}.` };
      this.render(RENDER_REGIONS.RIGHT_RAIL | RENDER_REGIONS.BANNERS);
      return friend;
    }
    try {
      const res = await this.api.sendFriendRequest(handle);
      const canonical = formatCanonicalHandle(
        res?.peer_handle || handle,
        res?.peer_domain || this.state.homeDomain,
      );
      const domain = sanitizePeerDomain(res?.peer_domain || extractHandleDomain(canonical));
      const isRemote = isRemoteHandle(canonical, this.state.homeDomain);
      const entry = {
        id: res?.peer_user_id || res?.id || canonical,
        username: sanitizeRemoteDisplay(res?.display_name || res?.username || canonical.split("@")[0], 64),
        handle: canonical,
        home_domain: domain,
        is_remote: isRemote,
        isRemote,
        status: res?.status || "pending_out",
        presence: res?.presence || "offline",
        isBot: Boolean(res?.is_bot),
      };
      const exists = this.state.friends.some((f) => f.id === entry.id || f.handle === entry.handle);
      this.state.friends = exists
        ? this.state.friends.map((f) => (f.id === entry.id || f.handle === entry.handle ? entry : f))
        : [...this.state.friends, entry];
      this.state.friendHandleInput = "";
      this.state.notice = { kind: "success", text: `Friend request sent to ${canonical}.` };
      this.render(RENDER_REGIONS.RIGHT_RAIL | RENDER_REGIONS.BANNERS);
      return res;
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Failed to send friend request."));
      return null;
    }
  }

  async startDmWithFriend(friend) {
    if (this.state.guestMode) {
      this.setNotice("warning", "Direct messages are disabled while visiting a federated server.");
      return null;
    }
    if (!friend) return null;
    if (this.state.demoMode) {
      const existing = this.state.dms.find((d) => !d.is_group && d.handle === friend.handle);
      if (existing) {
        this.state.activeChannelId = existing.channelId;
        this.render(
          RENDER_REGIONS.SIDEBAR |
            RENDER_REGIONS.HEADER |
            RENDER_REGIONS.MESSAGES |
            RENDER_REGIONS.TOYS |
            RENDER_REGIONS.RIGHT_RAIL |
            RENDER_REGIONS.COMPOSER,
        );
        return existing;
      }
      const dm = normalizeDmThread(
        {
          dm_id: `dm-${Date.now()}`,
          channel_id: `ch-dm-${Date.now()}`,
          is_group: false,
          peer: friend.username,
          handle: friend.handle,
          presence: friend.presence,
          participants: [
            {
              id: friend.id,
              username: friend.username,
              handle: friend.handle,
              presence: friend.presence,
            },
          ],
        },
        this.state.user?.id,
      );
      this.state.dms = [...this.state.dms, dm];
      this.state.activeChannelId = dm.channelId;
      this.render(
        RENDER_REGIONS.SIDEBAR |
          RENDER_REGIONS.HEADER |
          RENDER_REGIONS.MESSAGES |
          RENDER_REGIONS.TOYS |
          RENDER_REGIONS.RIGHT_RAIL |
          RENDER_REGIONS.COMPOSER,
      );
      return dm;
    }
    try {
      const created = await this.api.createDm(
        friend.handle ? { peerHandle: friend.handle } : { peerUserId: friend.id },
      );
      const normalized = normalizeDmThread(created, this.state.user?.id);
      if (normalized) {
        this._upsertDmThread(created);
        this.state.activeChannelId = normalized.channelId;
      }
      this.render(
        RENDER_REGIONS.SIDEBAR |
          RENDER_REGIONS.HEADER |
          RENDER_REGIONS.MESSAGES |
          RENDER_REGIONS.TOYS |
          RENDER_REGIONS.RIGHT_RAIL |
          RENDER_REGIONS.COMPOSER,
      );
      return created;
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Failed to open direct message."));
      return null;
    }
  }

  async selectChannel(channelId) {
    if (!channelId) return;
    const prevChannelId = this.state.activeChannelId;
    if (
      this.state.guestMode &&
      prevChannelId &&
      prevChannelId !== channelId &&
      this.state.guestEnteredChannelIds.includes(prevChannelId)
    ) {
      await this.api.guestLeaveChannel(prevChannelId).catch(() => {});
      this.state.guestEnteredChannelIds = this.state.guestEnteredChannelIds.filter(
        (id) => id !== prevChannelId,
      );
      const nextMinEpochs = { ...this.state.guestMinEpochByChannel };
      delete nextMinEpochs[prevChannelId];
      this.state.guestMinEpochByChannel = nextMinEpochs;
    }
    this.state.activeChannelId = channelId;
    this.state.sidebarOpen = false;
    if (typeof this._syncDrawerClasses === "function") {
      this._syncDrawerClasses();
    }
    if (this.ws && typeof this.ws.subscribeChannel === "function") {
      try {
        this.ws.subscribeChannel(channelId);
      } catch {
        // Best-effort channel subscription; never block switching channels.
      }
    }
    const ch = this.state.channels.find((c) => c.id === channelId);
    if (ch) ch.unread = 0;
    const dm = this.state.dms.find((d) => d.channelId === channelId);
    if (dm) dm.unread = 0;
    if (this.state.guestMode && ch) {
      await this.enterGuestChannel(channelId);
    } else if (
      !this.state.demoMode &&
      !this.state.guestMode &&
      (this.state.accessToken || this.api.getAccessToken?.())
    ) {
      void this._refreshChannelEnvelopesAndMessages(channelId);
    }
    this._syncToyTimerTick();
    this.render(
      RENDER_REGIONS.SIDEBAR |
        RENDER_REGIONS.HEADER |
        RENDER_REGIONS.MESSAGES |
        RENDER_REGIONS.TOYS |
        RENDER_REGIONS.RIGHT_RAIL |
        RENDER_REGIONS.COMPOSER,
    );
  }

  _resolveAuthorInfo(rawMessage) {
    const authorId = rawMessage?.author_id ? String(rawMessage.author_id) : "";
    const senderDeviceId = rawMessage?.sender_device_id ? String(rawMessage.sender_device_id) : "";
    const userObj = authorId ? this.state.usersById?.[authorId] : null;
    const keyEntry = senderDeviceId ? this._e2ee.peerKeysByDeviceId.get(senderDeviceId) : null;
    const fallbackName = rawMessage?.author_username || rawMessage?.author || "member";
    return {
      authorId,
      author: sanitizeRemoteDisplay(
        userObj?.username || userObj?.display_name || keyEntry?.username || fallbackName,
        64,
      ),
      isBot: Boolean(userObj?.is_bot ?? keyEntry?.isBot ?? rawMessage?.is_bot),
      home_domain: sanitizePeerDomain(
        userObj?.home_domain || keyEntry?.homeDomain || rawMessage?.home_domain || rawMessage?.author_home_domain,
      ),
      is_remote: Boolean(userObj?.is_remote ?? rawMessage?.is_remote),
      is_guest: Boolean(keyEntry?.isGuest ?? rawMessage?.is_guest),
    };
  }

  async _hydrateChannelKeysAndCek(channelId, { force = false } = {}) {
    if (!channelId || !this.api || typeof this.api.listAllChannelKeys !== "function") return;
    if (!this._e2ee.deviceId || !this._e2ee.dkKemPriv) return;
    const chId = String(channelId);
    const existingInflight = this._hydrateInflight.get(chId);
    if (existingInflight) return existingInflight;
    const lastTs = this._hydrateLastTs.get(chId) ?? 0;
    if (!force && lastTs > 0 && Date.now() - lastTs < HYDRATE_COOLDOWN_MS) {
      return;
    }

    const sessionEpoch = this._sessionEpoch;
    const promise = (async () => {
      const rawKeys = await this.api.listAllChannelKeys(chId);
      if (sessionEpoch !== this._sessionEpoch) return;
      const nextByDevice = new Map();
      const nextByUser = new Map();
      let tofuMismatchDetected = false;

      for (const item of Array.isArray(rawKeys) ? rawKeys : []) {
        if (!item || !item.device_id || !item.ik_sig_pub || !item.dk_kem_pub || !item.device_self_sig) {
          continue;
        }
        const devId = String(item.device_id);
        const userId = String(item.user_id || "");
        let ikSigPub;
        let dkKemPub;
        let selfSig;
        try {
          ikSigPub = fromBase64(item.ik_sig_pub);
          dkKemPub = fromBase64(item.dk_kem_pub);
          selfSig = fromBase64(item.device_self_sig);
        } catch {
          continue;
        }
        const sigOk = await verifyDeviceSelfSig(devId, ikSigPub, dkKemPub, selfSig);
        if (sessionEpoch !== this._sessionEpoch) return;
        if (!sigOk) continue;

        const fp = await sha384Hex(ikSigPub);
        if (sessionEpoch !== this._sessionEpoch) return;
        const pinned = this._e2ee.tofuFingerprints.get(devId);
        if (pinned && pinned !== fp) {
          tofuMismatchDetected = true;
          this._recordPinMismatch({
            pinKey: devId,
            kind: "peer",
            userId,
            label: item.username || devId.slice(0, 12),
            oldFingerprint: pinned,
            newFingerprint: fp,
          });
          continue;
        }
        if (!pinned) {
          this._setTofuPin(devId, fp);
        }

        const entry = {
          userId,
          username: sanitizeRemoteDisplay(item.username || "member", 64),
          deviceId: devId,
          ikSigPub,
          dkKemPub,
          homeDomain: sanitizePeerDomain(item.home_domain || ""),
          isBot: Boolean(item.is_bot),
          isGuest: Boolean(item.is_guest),
          fingerprint: fp,
        };
        nextByDevice.set(devId, entry);
        if (userId) {
          const list = nextByUser.get(userId) ?? [];
          list.push(entry);
          nextByUser.set(userId, list);
        }
      }

      // Ensure our own active device stays resolvable locally even before server list refresh.
      if (this._e2ee.deviceId && this._e2ee.ikSigPub && this._e2ee.dkKemPub && !nextByDevice.has(this._e2ee.deviceId)) {
        const ownFp = await sha384Hex(this._e2ee.ikSigPub);
        if (sessionEpoch !== this._sessionEpoch) return;
        const selfEntry = {
          userId: String(this.state.user?.id || ""),
          username: sanitizeRemoteDisplay(this.state.user?.username || "you", 64),
          deviceId: this._e2ee.deviceId,
          ikSigPub: this._e2ee.ikSigPub,
          dkKemPub: this._e2ee.dkKemPub,
          homeDomain: sanitizePeerDomain(this.state.homeDomain || ""),
          isBot: false,
          isGuest: Boolean(this.state.guestMode),
          fingerprint: ownFp,
        };
        nextByDevice.set(this._e2ee.deviceId, selfEntry);
        if (selfEntry.userId) {
          const list = nextByUser.get(selfEntry.userId) ?? [];
          list.push(selfEntry);
          nextByUser.set(selfEntry.userId, list);
        }
      }

      if (sessionEpoch !== this._sessionEpoch) return;
      this._e2ee.peerKeysByDeviceId = nextByDevice;
      this._e2ee.peerKeysByUserId = nextByUser;
      if (tofuMismatchDetected) {
        this.setNotice(
          "warning",
          "Warning: A contact's device safety key changed and was blocked until you review and confirm it.",
        );
      }

      if (typeof this.api.getMyEnvelopes !== "function") return;
      const deviceTargets = [
        {
          deviceId: this._e2ee.deviceId,
          privKey: this._e2ee.dkKemPriv,
          pubKey: this._e2ee.dkKemPub,
        },
      ];
      if (
        this._e2ee.vaultDeviceId &&
        this._e2ee.vaultDeviceId !== this._e2ee.deviceId &&
        this._e2ee.vaultDkKemPriv
      ) {
        deviceTargets.push({
          deviceId: this._e2ee.vaultDeviceId,
          privKey: this._e2ee.vaultDkKemPriv,
          pubKey: null,
        });
      }

      for (const target of deviceTargets) {
        const envs = await this.api
          .getMyEnvelopes(chId, { deviceId: target.deviceId })
          .catch(() => []);
        if (sessionEpoch !== this._sessionEpoch) return;
        if (!Array.isArray(envs)) continue;
        for (const env of envs) {
          if (!env || !env.sender_device_id || !env.epoch) continue;
          const senderEntry = this._e2ee.peerKeysByDeviceId.get(String(env.sender_device_id));
          if (!senderEntry?.ikSigPub) continue;
          let cek = null;
          try {
            cek = await unwrapCekEnvelope({
              envelope: env,
              channelId: chId,
              recipientDeviceId: target.deviceId,
              recipientDkKemPriv: target.privKey,
              recipientDkKemPub: target.pubKey,
              senderIkSigPub: senderEntry.ikSigPub,
            });
            if (sessionEpoch !== this._sessionEpoch) {
              zeroBytes(cek);
              return;
            }
            if (cek instanceof Uint8Array && cek.byteLength === 32) {
              this._setCek(chId, Number(env.epoch), cek);
            }
          } catch {
            // Fail closed on invalid envelope signature, KEM failure, or invalid CEK length.
          } finally {
            zeroBytes(cek);
          }
        }
      }
    })();

    this._hydrateInflight.set(chId, promise);
    try {
      return await promise;
    } finally {
      if (this._hydrateInflight.get(chId) === promise) {
        this._hydrateInflight.delete(chId);
      }
      if (sessionEpoch === this._sessionEpoch) {
        this._hydrateLastTs.set(chId, Date.now());
      }
    }
  }

  async wrapAndUploadCekForChannel(
    channelId,
    epoch,
    cek,
    { excludedUserId = null, excludedDeviceId = null } = {},
  ) {
    if (!channelId || !this._e2ee.deviceId || !this._e2ee.ikSigPriv) {
      throw new Error("Active post-quantum device identity is required to wrap CEK envelopes.");
    }
    const keys = await this.api.listAllChannelKeys(channelId);
    const exclUser = excludedUserId ? String(excludedUserId) : null;
    const exclDevice = excludedDeviceId ? String(excludedDeviceId) : null;
    const wrapped = [];
    let tofuMismatchDetected = false;

    for (const item of Array.isArray(keys) ? keys : []) {
      if (!item?.device_id || !item.ik_sig_pub || !item.dk_kem_pub || !item.device_self_sig) {
        continue;
      }
      if (item.revoked_at || item.is_revoked) continue;
      const devId = String(item.device_id);
      const userId = String(item.user_id || "");
      if (exclUser && userId === exclUser) continue;
      if (exclDevice && devId === exclDevice) continue;
      let ikSigPub;
      let dkKemPub;
      let selfSig;
      try {
        ikSigPub = fromBase64(item.ik_sig_pub);
        dkKemPub = fromBase64(item.dk_kem_pub);
        selfSig = fromBase64(item.device_self_sig);
      } catch {
        continue;
      }
      const ok = await verifyDeviceSelfSig(devId, ikSigPub, dkKemPub, selfSig);
      if (!ok) continue;

      const fp = await sha384Hex(ikSigPub);
      const pinned = this._e2ee.tofuFingerprints.get(devId);
      if (pinned && pinned !== fp) {
        tofuMismatchDetected = true;
        this._recordPinMismatch({
          pinKey: devId,
          kind: "peer",
          userId,
          label: item.username || devId.slice(0, 12),
          oldFingerprint: pinned,
          newFingerprint: fp,
        });
        continue;
      }
      if (!pinned) {
        this._setTofuPin(devId, fp);
      }

      const env = await wrapCekEnvelope({
        channelId,
        epoch,
        cek,
        senderDeviceId: this._e2ee.deviceId,
        senderIkSigPriv: this._e2ee.ikSigPriv,
        recipientDeviceId: devId,
        recipientDkKemPub: dkKemPub,
      });
      wrapped.push(env);
    }

    if (tofuMismatchDetected) {
      this.setNotice(
        "warning",
        "Warning: A contact's device safety key changed and was skipped when sharing new keys until you review and confirm it.",
      );
    }

    const batchSize = 200;
    let totalStored = 0;
    try {
      for (let i = 0; i < wrapped.length; i += batchSize) {
        const batch = wrapped.slice(i, i + batchSize);
        const res = await this.api.uploadEnvelopes(channelId, {
          epoch,
          sender_device_id: this._e2ee.deviceId,
          envelopes: batch,
        });
        totalStored += Number(res?.stored_count ?? batch.length);
      }
    } catch (err) {
      if (err?.status === 409) {
        this.setNotice(
          "warning",
          "Channel key epoch conflict (409) — refresh channel keys before retrying CEK envelope upload.",
        );
      } else if (err?.status === 429) {
        this.setNotice(
          "warning",
          "Rate limited (429) while uploading CEK envelopes — please wait briefly and retry.",
        );
      } else {
        this.setNotice("danger", err?.message || "Failed to upload CEK envelopes.");
      }
      throw err;
    }
    return { totalWrapped: wrapped.length, totalStored };
  }

  async _decryptRawMessage(channelId, rawMessage) {
    const info = this._resolveAuthorInfo(rawMessage);
    const baseMsg = {
      id: rawMessage.id,
      channel_id: channelId,
      author_id: info.authorId,
      sender_device_id: rawMessage.sender_device_id ? String(rawMessage.sender_device_id) : "",
      epoch: Number(rawMessage.epoch ?? 0),
      author: info.author,
      home_domain: info.home_domain,
      is_remote: info.is_remote,
      is_guest: info.is_guest,
      isBot: info.isBot,
      time: formatMessageTime(rawMessage.created_at),
      edited_at: rawMessage.edited_at ?? null,
      deleted_at: rawMessage.deleted_at ?? null,
      reactions: Array.isArray(rawMessage.reactions) ? rawMessage.reactions : [],
      attachments: Array.isArray(rawMessage.attachments)
        ? rawMessage.attachments.map(normalizeAttachmentSummary).filter(Boolean)
        : [],
    };
    if (rawMessage.deleted_at) {
      return {
        ...baseMsg,
        deleted: true,
        verified: false,
        text: "[Message deleted]",
      };
    }
    const normChId = String(channelId ?? "").trim().toLowerCase();
    const isDirect1to1Dm = this._isDirect1to1Dm(normChId);
    const rawSig = rawMessage.sender_sig;
    const hasSig =
      rawSig !== null && rawSig !== undefined && typeof rawSig === "string" && rawSig.length > 0;
    const cek = this._getCek(channelId, Number(rawMessage.epoch));
    const dmRatchet = isDirect1to1Dm ? this.getDmRatchet(normChId) : null;
    const hasRatchetEnvelope =
      (rawMessage.chain_index !== null && rawMessage.chain_index !== undefined) ||
      (rawMessage.ratchet_header !== null && rawMessage.ratchet_header !== undefined);
    const canTryRatchet = Boolean(isDirect1to1Dm && dmRatchet && hasRatchetEnvelope);
    const senderEntry = baseMsg.sender_device_id
      ? this._e2ee.peerKeysByDeviceId.get(baseMsg.sender_device_id)
      : null;
    if (
      (!canTryRatchet && !cek) ||
      (hasSig && !senderEntry?.ikSigPub) ||
      (!canTryRatchet && !hasSig && isDirect1to1Dm && !senderEntry?.ikSigPub)
    ) {
      return {
        ...baseMsg,
        ok: false,
        verified: false,
        decryptError: "missing_key",
        text: "[Encrypted message — PQ key envelope pending]",
      };
    }
    if (senderEntry && (!senderEntry.userId || !info.authorId || senderEntry.userId !== info.authorId)) {
      return {
        ...baseMsg,
        ok: false,
        verified: false,
        decryptError: "sender_identity_mismatch",
        text: "[Sender identity mismatch — message rejected]",
      };
    }

    let res;
    try {
      res = await decryptAndVerifyMessage({
        rawMessage,
        channelId,
        cek,
        senderIkSigPub: senderEntry?.ikSigPub ?? null,
        allowDeniable1to1: isDirect1to1Dm,
        dmRatchet: canTryRatchet ? dmRatchet : null,
      });
    } catch {
      return {
        ...baseMsg,
        ok: false,
        verified: false,
        decryptError: "decrypt_failed",
        text: "[Encrypted message — decryption failed]",
      };
    }
    if (res?.ok && res.ratcheted) {
      void this._persistDmRatchets();
    }
    if (
      res?.ok &&
      !res.deleted &&
      isDirect1to1Dm &&
      (Boolean(rawMessage.requires_delivery_ack) ||
        this.getChannelRetentionMode(normChId) === "delete_on_delivery") &&
      this._e2ee.deviceId &&
      typeof this.api?.ackDmMessages === "function"
    ) {
      this._queueDmDeliveryAck(channelId, String(rawMessage.id));
    }

    if (res?.deleted) {
      return {
        ...baseMsg,
        ok: true,
        deleted: true,
        verified: Boolean(res.verified),
        text: "[Message deleted]",
      };
    }
    if (!res?.ok) {
      const errCode = res?.error || "decrypt_failed";
      const isSigFail =
        errCode.includes("sig") || errCode === "invalid_signature" || errCode === "signature_invalid";
      return {
        ...baseMsg,
        ok: false,
        verified: false,
        decryptError: errCode,
        text: isSigFail
          ? "[Signature verification failed — message rejected]"
          : "[Encrypted message — decryption failed]",
      };
    }

    const payloadObj = res.payload && typeof res.payload === "object" ? res.payload : {};
    const kind = res.kind || payloadObj.kind || "text";
    const msg = {
      ...baseMsg,
      ok: true,
      verified: Boolean(res.verified),
      kind,
      text: typeof res.text === "string" ? res.text : (payloadObj.body ?? payloadObj.text ?? ""),
    };
    if (res.edited && !msg.edited_at) {
      msg.edited_at = rawMessage.edited_at || "edited";
    }
    if (kind === "toy_event" && payloadObj.toy_event) {
      msg.toyEvent = payloadObj.toy_event;
    } else if (kind === "toy_event" && payloadObj.event) {
      msg.toyEvent = payloadObj.event;
    }
    const archivedOrigin = parseArchivedOrigin(res.archived_origin ?? payloadObj.archived_origin);
    if (archivedOrigin) {
      msg.archived_origin = archivedOrigin;
    }
    const bridgedAuthor = parseBridgedAuthor(res.bridged_author ?? payloadObj.bridged_author);
    if (bridgedAuthor) {
      msg.bridged_author = bridgedAuthor;
    }
    if (payloadObj.embed && typeof payloadObj.embed === "object") {
      msg.embed = payloadObj.embed;
    }
    if (payloadObj.poll && typeof payloadObj.poll === "object") {
      msg.poll = payloadObj.poll;
    }
    if (Array.isArray(payloadObj.attachments) && payloadObj.attachments.length > 0) {
      msg.attachments = payloadObj.attachments.map((att, idx) => {
        const outer = Array.isArray(baseMsg.attachments) ? baseMsg.attachments[idx] : null;
        return outer && typeof outer === "object"
          ? { ...outer, ...att }
          : { ...att };
      });
    }
    return msg;
  }

  _mergeChannelMessages(existingList, incomingList) {
    const existing = Array.isArray(existingList) ? existingList : [];
    const incoming = Array.isArray(incomingList) ? incomingList : [];
    if (existing.length === 0) return incoming;
    const byId = new Map();
    for (const m of existing) {
      if (m && m.id !== undefined && m.id !== null) {
        byId.set(String(m.id), m);
      }
    }
    const merged = [];
    const seen = new Set();
    for (const inc of incoming) {
      if (!inc || inc.id === undefined || inc.id === null) continue;
      const id = String(inc.id);
      seen.add(id);
      const prev = byId.get(id);
      if (!prev) {
        merged.push(inc);
        continue;
      }
      if (prev.deleted || prev.deleted_at) {
        merged.push(inc.deleted || inc.deleted_at ? inc : prev);
        continue;
      }
      if (inc.deleted || inc.deleted_at) {
        merged.push(inc);
        continue;
      }
      const prevEdit = prev.edited_at ? Date.parse(String(prev.edited_at)) : NaN;
      const incEdit = inc.edited_at ? Date.parse(String(inc.edited_at)) : NaN;
      if (Number.isFinite(prevEdit) && (!Number.isFinite(incEdit) || prevEdit > incEdit)) {
        merged.push(prev);
        continue;
      }
      if (prev.edited_at && !inc.edited_at) {
        merged.push(prev);
        continue;
      }
      if (prev.verified && !inc.verified && inc.decryptError) {
        merged.push(prev);
        continue;
      }
      merged.push(inc);
    }
    for (const prev of existing) {
      if (!prev || prev.id === undefined || prev.id === null) continue;
      const id = String(prev.id);
      if (!seen.has(id)) {
        merged.push(prev);
      }
    }
    return merged;
  }

  async _handleIncomingWsMessageCreated(channelId, payload) {
    if (!payload?.id) return;
    if (!this._e2ee.ikSigPriv) return;
    const sessionEpoch = this._sessionEpoch;
    let decrypted = await this._decryptRawMessage(channelId, payload);
    if (sessionEpoch !== this._sessionEpoch) return;
    if (decrypted.decryptError === "missing_key") {
      await this._hydrateChannelKeysAndCek(channelId, { force: false }).catch(() => {});
      if (sessionEpoch !== this._sessionEpoch) return;
      decrypted = await this._decryptRawMessage(channelId, payload);
      if (sessionEpoch !== this._sessionEpoch) return;
    }
    const existing = this.state.messagesByChannel[channelId] ?? [];
    if (existing.some((m) => m && String(m.id) === String(decrypted.id))) {
      return;
    }
    this.state.messagesByChannel = {
      ...this.state.messagesByChannel,
      [channelId]: [...existing, decrypted],
    };
    if (channelId === this.state.activeChannelId) {
      this.render(RENDER_REGIONS.MESSAGES);
    } else {
      this.state.channels = this.state.channels.map((c) =>
        c.id === channelId ? { ...c, unread: (c.unread || 0) + 1 } : c,
      );
      this.render(RENDER_REGIONS.SIDEBAR);
    }
  }

  async _handleIncomingWsMessageUpdated(channelId, payload) {
    if (!payload?.id || !this._e2ee.ikSigPriv) return;
    const sessionEpoch = this._sessionEpoch;
    const raw = { ...payload, edited_at: payload.edited_at || new Date().toISOString() };
    let decrypted = await this._decryptRawMessage(channelId, raw);
    if (sessionEpoch !== this._sessionEpoch) return;
    if (decrypted.decryptError === "missing_key") {
      await this._hydrateChannelKeysAndCek(channelId, { force: false }).catch(() => {});
      if (sessionEpoch !== this._sessionEpoch) return;
      decrypted = await this._decryptRawMessage(channelId, raw);
      if (sessionEpoch !== this._sessionEpoch) return;
    }
    const existing = this.state.messagesByChannel[channelId] ?? [];
    const idx = existing.findIndex((m) => m && String(m.id) === String(decrypted.id));
    if (idx >= 0) {
      const prev = existing[idx];
      if (!decrypted.ok || !prev.author_id || prev.author_id !== decrypted.author_id) {
        this.setNotice(
          "warning",
          "Rejected tampered or unverified message edit; preserved original message text.",
        );
        return;
      }
      const next = existing.map((m, i) =>
        i === idx
          ? {
              ...prev,
              ...decrypted,
              time: prev.time || decrypted.time,
              edited_at: raw.edited_at,
            }
          : m,
      );
      this.state.messagesByChannel = { ...this.state.messagesByChannel, [channelId]: next };
      if (channelId === this.state.activeChannelId) {
        this.render(RENDER_REGIONS.MESSAGES);
      }
    }
  }

  async _refreshChannelEnvelopesAndMessages(channelId, { forceHydrate = true } = {}) {
    if (!channelId || !this.api || typeof this.api.getMyEnvelopes !== "function") return;
    const chId = String(channelId);
    const sessionEpoch = this._sessionEpoch;
    const seq = (this._channelRefreshSeq.get(chId) ?? 0) + 1;
    this._channelRefreshSeq.set(chId, seq);
    const isStale = () =>
      sessionEpoch !== this._sessionEpoch || this._channelRefreshSeq.get(chId) !== seq;

    try {
      if (!this.state.demoMode && this._e2ee.ikSigPriv) {
        await this._hydrateChannelKeysAndCek(chId, { force: forceHydrate }).catch(() => {});
        if (isStale()) return;
        const messagesRes = await this.api.listMessages(chId).catch(() => null);
        if (isStale()) return;
        const rawList = Array.isArray(messagesRes)
          ? messagesRes
          : Array.isArray(messagesRes?.messages)
            ? messagesRes.messages
            : null;
        if (rawList) {
          // Server returns newest-first; reverse to chronological order.
          const ordered = [...rawList].reverse();
          const decryptedList = [];
          for (const rawMsg of ordered) {
            decryptedList.push(await this._decryptRawMessage(chId, rawMsg));
            if (isStale()) return;
          }
          const merged = this._mergeChannelMessages(
            this.state.messagesByChannel[chId],
            decryptedList,
          );
          this.state.messagesByChannel = {
            ...this.state.messagesByChannel,
            [chId]: merged,
          };
          this.render(RENDER_REGIONS.MESSAGES);
        }
        return;
      }
      await this.api.getMyEnvelopes(chId).catch(() => null);
      if (isStale()) return;
      const messagesRes = await this.api.listMessages(chId).catch(() => null);
      if (isStale()) return;
      if (Array.isArray(messagesRes)) {
        const mapped = messagesRes.map((m) => ({
          id: m.id,
          author: sanitizeRemoteDisplay(m.author_username || m.author || "member", 64),
          home_domain: sanitizePeerDomain(m.home_domain || m.author_home_domain),
          is_remote: Boolean(m.is_remote),
          is_guest: Boolean(m.is_guest),
          isBot: Boolean(m.is_bot),
          time: m.created_at ? String(m.created_at).slice(11, 16) : "",
          text:
            this.state.demoMode && typeof m.text === "string"
              ? m.text
              : "[Encrypted message — PQ key envelope pending]",
          reactions: [],
        }));
        const merged = this._mergeChannelMessages(this.state.messagesByChannel[chId], mapped);
        this.state.messagesByChannel = {
          ...this.state.messagesByChannel,
          [chId]: merged,
        };
        this.render(RENDER_REGIONS.MESSAGES);
      }
    } catch {
      // Ignore transient refresh failures.
    }
  }

  async enterGuestChannel(channelId) {
    if (!this.state.guestMode || !channelId) return null;
    try {
      const enterRes = await this.api.guestEnterChannel(channelId);
      const enteredSet = new Set(this.state.guestEnteredChannelIds);
      enteredSet.add(channelId);
      this.state.guestEnteredChannelIds = Array.from(enteredSet);
      this.state.guestMinEpochByChannel = {
        ...this.state.guestMinEpochByChannel,
        [channelId]: Number(enterRes?.min_epoch ?? enterRes?.current_key_epoch ?? 1),
      };
      // Only fetch envelopes/messages AFTER guest/enter succeeds (zero-history floor).
      await this._refreshChannelEnvelopesAndMessages(channelId);
      if (enterRes?.cek_rotation_required) {
        this.setNotice(
          "warning",
          `Waiting for room members to rotate channel key to epoch ${Number(enterRes.current_key_epoch ?? 0) + 1} for zero-history access.`,
        );
      }
      this.render(RENDER_REGIONS.MESSAGES | RENDER_REGIONS.RIGHT_RAIL);
      return enterRes;
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Unable to enter federated channel."));
      return null;
    }
  }

  async openCampsiteModal() {
    if (this.state.guestMode) {
      this.setNotice("warning", "Return home to explore The Campsite discovery directory.");
      return;
    }
    this.state.modal = "campsite";
    this.render(RENDER_REGIONS.MODAL);
    if (this.state.campsiteCards.length === 0 && !this.state.campsiteLoading && !this.state.demoMode) {
      await this.refreshCampsiteDirectory();
    }
  }

  async refreshCampsiteDirectory({ verifierFn = null } = {}) {
    this.state.campsiteLoading = true;
    this.state.campsiteError = "";
    this.render(
      this.state.modal === "campsite" && this._shell?.campsiteRefs
        ? RENDER_REGIONS.CAMPSITE_BODY
        : RENDER_REGIONS.MODAL,
    );
    try {
      const source = this.state.campsiteSource;
      const rawEntries = [];
      let total = 0;

      if (source === "nexus") {
        const relayUrl = String(this.state.campsiteRelayUrl || "").trim();
        if (!relayUrl) {
          throw new ApiError("Enter an https:// Nexus relay URL first.", {
            code: "invalid_peer_url",
          });
        }
        const payload = await this.api.fetchNexusDirectory(relayUrl, {
          q: this.state.campsiteQuery,
          tag: this.state.campsiteTag,
          theme: this.state.campsiteTheme,
          minOpenSeats: this.state.campsiteMinOpenSeats,
          limit: this.state.campsiteLimit,
          offset: this.state.campsiteOffset,
        });
        const list = Array.isArray(payload?.cards) ? payload.cards : [];
        for (const item of list) {
          rawEntries.push({ envelope: item, hopDistance: 2, isLocal: false });
        }
        total = Number.isFinite(Number(payload?.total)) ? Number(payload.total) : list.length;
        if (payload?.limit !== undefined && payload?.limit !== null) {
          const retLimit = Number.parseInt(String(payload.limit), 10);
          if (Number.isFinite(retLimit) && retLimit > 0) {
            this.state.campsiteLimit = Math.min(500, retLimit);
          }
        }
        if (payload?.offset !== undefined && payload?.offset !== null) {
          const retOffset = Number.parseInt(String(payload.offset), 10);
          if (Number.isFinite(retOffset) && retOffset >= 0) {
            this.state.campsiteOffset = retOffset;
          }
        }
      } else {
        const payload = await this.api.getFederationDirectory();
        if (payload?.local_card) {
          rawEntries.push({ envelope: payload.local_card, hopDistance: 0, isLocal: true });
        }
        const list = Array.isArray(payload?.cards) ? payload.cards : [];
        for (const item of list) {
          rawEntries.push({
            envelope: item,
            hopDistance: Number(item?.hop_distance) === 2 ? 2 : 1,
            isLocal: false,
          });
        }
        total = rawEntries.length;
      }

      const effectiveVerifier =
        typeof verifierFn === "function"
          ? verifierFn
          : isPqAvailable()
            ? (pubKeyBytes, messageBytes, sigBytes) =>
                pqSigVerify(messageBytes, sigBytes, pubKeyBytes)
            : null;

      const verifiedCards = [];
      const seenDomains = new Set();
      let rejectedCount = 0;
      for (const raw of rawEntries) {
        const res = await validateAndVerifyServerCardEnvelope(raw.envelope, {
          verifierFn: effectiveVerifier,
        });
        if (!res.ok) {
          rejectedCount += 1;
          continue;
        }
        // Fail closed: never accept or display unverified third-party Nexus cards.
        if (source === "nexus" && !raw.isLocal && !res.signatureVerified) {
          rejectedCount += 1;
          continue;
        }
        if (seenDomains.has(res.domain)) continue;
        seenDomains.add(res.domain);
        const unverifiedGossip =
          source === "neighborhood" && !raw.isLocal && !res.signatureVerified;
        verifiedCards.push({
          card: res.card,
          signature: res.signature,
          domain: res.domain,
          hop_distance: raw.hopDistance,
          isLocal: raw.isLocal,
          signatureVerified: res.signatureVerified,
          source,
          unverifiedGossip,
        });
      }

      this.state.campsiteCards = verifiedCards;
      this.state.campsiteEdges = buildMutualEdges(verifiedCards);
      this.state.campsiteTotal = total || verifiedCards.length;
      if (
        !this.state.campsiteSelectedDomain ||
        !seenDomains.has(this.state.campsiteSelectedDomain)
      ) {
        this.state.campsiteSelectedDomain = verifiedCards[0]?.domain || "";
      }
      if (verifiedCards.length === 0 && rejectedCount > 0) {
        this.state.campsiteError =
          source === "nexus" && !effectiveVerifier
            ? `Post-quantum verifier unavailable: rejected ${rejectedCount} unverified Nexus server card(s).`
            : `${rejectedCount} server card(s) failed verification and were hidden.`;
      }
    } catch (err) {
      this.state.campsiteCards = [];
      this.state.campsiteEdges = [];
      this.state.campsiteSelectedDomain = "";
      this.state.campsiteTotal = 0;
      this.state.campsiteError =
        err?.message || "Failed to load Campfire discovery directory.";
    } finally {
      this.state.campsiteLoading = false;
      this.render(
        this.state.modal === "campsite" && this._shell?.campsiteRefs
          ? RENDER_REGIONS.CAMPSITE_BODY
          : RENDER_REGIONS.MODAL,
      );
    }
  }

  async visitCampsiteCard(entry) {
    if (!entry?.card) return false;
    const card = entry.card;
    const domain = String(card.domain || "").trim().toLowerCase();
    const existing = this.state.federationPeers.find(
      (p) =>
        p?.status === "peered" &&
        String(p.rawDomain || p.domain || "").trim().toLowerCase() === domain,
    );
    if (!existing) {
      this.setNotice(
        "warning",
        "This server is not an active peered portal. Copy its URL to connect directly.",
      );
      return false;
    }
    const ok = await this.visitPortal(existing);
    if (ok && this.state.modal === "campsite") {
      this.state.modal = null;
      this.render(RENDER_REGIONS.MODAL);
    }
    return ok;
  }

  _drawCampsiteCanvas() {
    if (this.state.modal !== "campsite" || this.state.campsiteView !== "map") {
      this._lastCampsiteNodes = [];
      return;
    }
    const canvas = this._campsiteCanvas;
    if (!canvas) return;
    const filtered = filterDirectoryCards(this.state.campsiteCards, {
      query: this.state.campsiteQuery,
      tag: this.state.campsiteTag,
      theme: this.state.campsiteTheme,
      minOpenSeats: this.state.campsiteMinOpenSeats,
    });
    const rendered = renderConstellationCanvas(
      canvas,
      filtered,
      this.state.campsiteEdges,
      this.state.campsiteSelectedDomain,
      null,
      {
        hoveredDomain: this.state.campsiteHoveredDomain,
        viewport: this.state.campsiteViewport,
        applyDpr: true,
        cssWidth: 640,
        cssHeight: 300,
      },
    );
    this._lastCampsiteNodes = rendered.nodes || [];
  }

  _mountCampsiteModal(close) {
    const applyFilters = () => {
      this.render(RENDER_REGIONS.CAMPSITE_BODY);
    };
    const handleFilterKey = (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        applyFilters();
      }
    };
    const relayInput = el("input", {
      type: "url",
      placeholder: "https://nexus.campfire.example",
      value: this.state.campsiteRelayUrl,
      "aria-label": "Nexus relay URL",
      onInput: (e) => {
        this.state.campsiteRelayUrl = e.target.value;
      },
      onKeyDown: (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          void this.refreshCampsiteDirectory();
        }
      },
    });
    const queryInput = el("input", {
      type: "search",
      placeholder: "Search communities or rooms...",
      value: this.state.campsiteQuery,
      "aria-label": "Search communities",
      onInput: (e) => {
        this.state.campsiteQuery = e.target.value;
      },
      onChange: applyFilters,
      onKeyDown: handleFilterKey,
    });
    const tagInput = el("input", {
      type: "text",
      placeholder: "tag (e.g. cozy)",
      value: this.state.campsiteTag,
      "aria-label": "Filter by tag",
      onInput: (e) => {
        this.state.campsiteTag = e.target.value;
      },
      onChange: applyFilters,
      onKeyDown: handleFilterKey,
    });
    const themeInput = el("input", {
      type: "text",
      placeholder: "theme (e.g. forest)",
      value: this.state.campsiteTheme,
      "aria-label": "Filter by theme",
      onInput: (e) => {
        this.state.campsiteTheme = e.target.value;
      },
      onChange: applyFilters,
      onKeyDown: handleFilterKey,
    });
    const seatsInput = el("input", {
      type: "number",
      min: "0",
      max: "16",
      placeholder: "min seats",
      value: this.state.campsiteMinOpenSeats,
      "aria-label": "Minimum open seats",
      onInput: (e) => {
        this.state.campsiteMinOpenSeats = e.target.value;
      },
      onChange: applyFilters,
      onKeyDown: handleFilterKey,
    });

    const srcNeighborhoodBtn = el(
      "button",
      {
        type: "button",
        className: this.state.campsiteSource === "neighborhood" ? "primary" : "",
        onClick: () => {
          this.state.campsiteSource = "neighborhood";
          void this.refreshCampsiteDirectory();
        },
      },
      ["Neighborhood (1–2 hops)"],
    );
    const srcNexusBtn = el(
      "button",
      {
        type: "button",
        className: this.state.campsiteSource === "nexus" ? "primary" : "",
        onClick: () => {
          this.state.campsiteSource = "nexus";
          this.render(RENDER_REGIONS.CAMPSITE_BODY);
        },
      },
      ["Nexus / Campsite Relay"],
    );
    const viewMapBtn = el(
      "button",
      {
        type: "button",
        className: this.state.campsiteView === "map" ? "primary" : "",
        onClick: () => {
          this.state.campsiteView = "map";
          this.render(RENDER_REGIONS.CAMPSITE_BODY);
        },
      },
      ["2D Constellation Map"],
    );
    const viewListBtn = el(
      "button",
      {
        type: "button",
        className: this.state.campsiteView !== "map" ? "primary" : "",
        onClick: () => {
          this.state.campsiteView = "list";
          this.render(RENDER_REGIONS.CAMPSITE_BODY);
        },
      },
      ["Searchable List"],
    );

    const nexusRow = el("div", { className: "campsite-relay-row hidden" }, [
      relayInput,
      el(
        "button",
        {
          type: "button",
          className: "primary",
          onClick: () => {
            this.state.campsiteOffset = 0;
            void this.refreshCampsiteDirectory();
          },
        },
        ["Load"],
      ),
    ]);
    const paginationSpan = el("span", { className: "muted campsite-page-info" }, [""]);
    const prevPageBtn = el(
      "button",
      {
        type: "button",
        className: "compact-btn",
        onClick: () => {
          const pg = getNexusPaginationState({
            limit: this.state.campsiteLimit,
            offset: this.state.campsiteOffset,
            total: this.state.campsiteTotal,
          });
          if (!pg.hasPrev) return;
          this.state.campsiteOffset = pg.prevOffset;
          void this.refreshCampsiteDirectory();
        },
      },
      ["Prev"],
    );
    const nextPageBtn = el(
      "button",
      {
        type: "button",
        className: "compact-btn",
        onClick: () => {
          const pg = getNexusPaginationState({
            limit: this.state.campsiteLimit,
            offset: this.state.campsiteOffset,
            total: this.state.campsiteTotal,
          });
          if (!pg.hasNext) return;
          this.state.campsiteOffset = pg.nextOffset;
          void this.refreshCampsiteDirectory();
        },
      },
      ["Next"],
    );
    const paginationRow = el("div", { className: "campsite-pagination hidden" }, [
      prevPageBtn,
      paginationSpan,
      nextPageBtn,
    ]);
    const neighborhoodStatsSpan = el("span", { className: "muted" }, [""]);
    const neighborhoodRow = el("div", { className: "row-inline" }, [
      el(
        "button",
        {
          type: "button",
          onClick: () => {
            void this.refreshCampsiteDirectory();
          },
        },
        ["Refresh Neighborhood"],
      ),
      neighborhoodStatsSpan,
    ]);

    const errorHost = el("div", { className: "campsite-error-host" });
    const resultsHost = el("div", { className: "campsite-results-host" });
    const previewHost = el("div", { className: "campsite-preview-host" });

    this._shell.campsiteRefs = {
      srcNeighborhoodBtn,
      srcNexusBtn,
      viewMapBtn,
      viewListBtn,
      nexusRow,
      neighborhoodRow,
      neighborhoodStatsSpan,
      paginationRow,
      paginationSpan,
      prevPageBtn,
      nextPageBtn,
      relayInput,
      queryInput,
      tagInput,
      themeInput,
      seatsInput,
      errorHost,
      resultsHost,
      paginationRow,
      previewHost,
      canvasActive: false,
      close,
    };

    this._patchCampsiteBody();

    return [
      el("div", { className: "campsite-toolbar" }, [
        el("div", { className: "row-inline" }, [srcNeighborhoodBtn, srcNexusBtn]),
        el("div", { className: "row-inline" }, [viewMapBtn, viewListBtn]),
      ]),
      nexusRow,
      neighborhoodRow,
      el("div", { className: "campsite-filters" }, [
        queryInput,
        tagInput,
        themeInput,
        seatsInput,
        el("button", { type: "button", onClick: applyFilters }, ["Filter"]),
      ]),
      errorHost,
      resultsHost,
      paginationRow,
      previewHost,
    ];
  }

  _patchCampsiteBody() {
    const refs = this._shell?.campsiteRefs;
    if (!refs) return;
    const filtered = filterDirectoryCards(this.state.campsiteCards, {
      query: this.state.campsiteQuery,
      tag: this.state.campsiteTag,
      theme: this.state.campsiteTheme,
      minOpenSeats: this.state.campsiteMinOpenSeats,
    });
    const selectedEntry =
      filtered.find((e) => e.domain === this.state.campsiteSelectedDomain) || filtered[0] || null;
    if (selectedEntry && selectedEntry.domain !== this.state.campsiteSelectedDomain) {
      this.state.campsiteSelectedDomain = selectedEntry.domain;
    }

    const isMap = this.state.campsiteView === "map";
    const isNexus = this.state.campsiteSource === "nexus";

    refs.srcNeighborhoodBtn.className = !isNexus ? "primary" : "";
    refs.srcNexusBtn.className = isNexus ? "primary" : "";
    refs.viewMapBtn.className = isMap ? "primary" : "";
    refs.viewListBtn.className = !isMap ? "primary" : "";
    refs.nexusRow.className = isNexus ? "campsite-relay-row" : "campsite-relay-row hidden";
    refs.neighborhoodRow.className = !isNexus ? "row-inline" : "row-inline hidden";
    refs.neighborhoodStatsSpan.textContent = `${filtered.length} shown · ${this.state.campsiteEdges.length} mutual portals`;
    if (refs.paginationRow) {
      const pg = getNexusPaginationState({
        limit: this.state.campsiteLimit,
        offset: this.state.campsiteOffset,
        total: this.state.campsiteTotal,
      });
      const showPagination = isNexus && pg.total > pg.limit;
      refs.paginationRow.className = showPagination
        ? "campsite-pagination"
        : "campsite-pagination hidden";
      refs.paginationSpan.textContent = `Page ${pg.page} / ${pg.totalPages} (${pg.total} total)`;
      refs.prevPageBtn.disabled = !pg.hasPrev;
      refs.nextPageBtn.disabled = !pg.hasNext;
    }

    syncInputValue(refs.relayInput, this.state.campsiteRelayUrl);
    syncInputValue(refs.queryInput, this.state.campsiteQuery);
    syncInputValue(refs.tagInput, this.state.campsiteTag);
    syncInputValue(refs.themeInput, this.state.campsiteTheme);
    syncInputValue(refs.seatsInput, this.state.campsiteMinOpenSeats);

    replaceChildrenSafe(
      refs.errorHost,
      this.state.campsiteError
        ? [el("div", { className: "banner danger" }, [this.state.campsiteError])]
        : [],
    );

    if (this.state.campsiteLoading) {
      this._campsiteCanvas = null;
      refs.canvasActive = false;
      replaceChildrenSafe(refs.resultsHost, [
        el("div", { className: "campsite-empty muted" }, ["Loading verified server cards..."]),
      ]);
    } else if (filtered.length === 0) {
      this._campsiteCanvas = null;
      refs.canvasActive = false;
      replaceChildrenSafe(refs.resultsHost, [
        el("div", { className: "campsite-empty muted" }, [
          this.state.campsiteCards.length === 0
            ? "No listed communities loaded yet. Click Load to query the selected source."
            : "No communities match the active filters.",
        ]),
      ]);
    } else if (isMap) {
      if (!refs.canvasActive || !this._campsiteCanvas) {
        const hitTestNode = (e) => {
          const rect = canvas.getBoundingClientRect?.();
          if (!rect || rect.width <= 0 || rect.height <= 0) return null;
          const sx = ((e.clientX - rect.left) / rect.width) * 640;
          const sy = ((e.clientY - rect.top) / rect.height) * 300;
          const world = screenToWorldConstellation(sx, sy, this.state.campsiteViewport, 640, 300);
          let hit = null;
          let bestDist = Infinity;
          for (const node of this._lastCampsiteNodes || []) {
            const dx = world.x - node.x;
            const dy = world.y - node.y;
            const d = Math.hypot(dx, dy);
            const hitRadius = node.radius + Math.max(6, 10 / (this.state.campsiteViewport?.zoom || 1));
            if (d <= hitRadius && d < bestDist) {
              bestDist = d;
              hit = node;
            }
          }
          return hit;
        };
        let dragState = null;
        let suppressNextClick = false;
        const onPointerDown = (e) => {
          if (e.button !== undefined && e.button !== 0) return;
          const startX = Number(e.clientX) || 0;
          const startY = Number(e.clientY) || 0;
          dragState = {
            pointerId: e.pointerId ?? null,
            startX,
            startY,
            lastX: startX,
            lastY: startY,
            moved: 0,
          };
          suppressNextClick = false;
          if (typeof canvas.setPointerCapture === "function" && e.pointerId !== undefined) {
            try {
              canvas.setPointerCapture(e.pointerId);
            } catch {
              // Ignore pointer capture errors.
            }
          }
        };
        const onPointerMove = (e) => {
          if (!dragState) return;
          if (
            dragState.pointerId !== null &&
            e.pointerId !== undefined &&
            e.pointerId !== dragState.pointerId
          ) {
            return;
          }
          const rect = canvas.getBoundingClientRect?.();
          const scaleX = rect && rect.width > 0 ? 640 / rect.width : 1;
          const scaleY = rect && rect.height > 0 ? 300 / rect.height : 1;
          const curX = Number(e.clientX) || 0;
          const curY = Number(e.clientY) || 0;
          const dx = curX - dragState.lastX;
          const dy = curY - dragState.lastY;
          dragState.lastX = curX;
          dragState.lastY = curY;
          dragState.moved = Math.max(
            dragState.moved,
            Math.hypot(curX - dragState.startX, curY - dragState.startY),
          );
          if (dragState.moved > 4) {
            suppressNextClick = true;
            this.state.campsiteViewport = panConstellationBy(
              this.state.campsiteViewport,
              dx * scaleX,
              dy * scaleY,
            );
            this._drawCampsiteCanvas();
          }
        };
        const onPointerUp = (e) => {
          if (!dragState) return;
          if (
            dragState.pointerId !== null &&
            e.pointerId !== undefined &&
            e.pointerId !== dragState.pointerId
          ) {
            return;
          }
          if (dragState.moved > 4) {
            suppressNextClick = true;
          }
          if (typeof canvas.releasePointerCapture === "function" && e.pointerId !== undefined) {
            try {
              canvas.releasePointerCapture(e.pointerId);
            } catch {
              // Ignore pointer capture release errors.
            }
          }
          dragState = null;
        };
        const canvas = el("canvas", {
          className: "campsite-canvas",
          width: "640",
          height: "300",
          role: "img",
          "aria-label": "2D Campsite Constellation Map",
          onPointerDown,
          onPointerMove,
          onPointerUp,
          onPointerCancel: onPointerUp,
          onClick: (e) => {
            if (suppressNextClick) {
              suppressNextClick = false;
              return;
            }
            const hit = hitTestNode(e);
            if (hit) {
              this.state.campsiteSelectedDomain = hit.domain;
              this.render(RENDER_REGIONS.CAMPSITE_BODY);
            }
          },
          onMouseMove: (e) => {
            if (dragState && dragState.moved > 4) return;
            const hit = hitTestNode(e);
            const nextHover = hit ? hit.domain : "";
            if (nextHover !== this.state.campsiteHoveredDomain) {
              this.state.campsiteHoveredDomain = nextHover;
              this._drawCampsiteCanvas();
            }
          },
          onMouseLeave: () => {
            if (this.state.campsiteHoveredDomain) {
              this.state.campsiteHoveredDomain = "";
              this._drawCampsiteCanvas();
            }
          },
          onWheel: (e) => {
            e.preventDefault?.();
            const rect = canvas.getBoundingClientRect?.();
            const ax = rect && rect.width > 0 ? ((e.clientX - rect.left) / rect.width) * 640 : 320;
            const ay = rect && rect.height > 0 ? ((e.clientY - rect.top) / rect.height) * 300 : 150;
            const factor = e.deltaY < 0 ? 1.18 : 0.85;
            this.state.campsiteViewport = zoomConstellationAt(
              this.state.campsiteViewport,
              factor,
              ax,
              ay,
              640,
              300,
            );
            this._drawCampsiteCanvas();
          },
        });
        const mapControls = el("div", { className: "campsite-map-controls" }, [
          el(
            "button",
            {
              type: "button",
              className: "compact-btn",
              onClick: () => {
                this.state.campsiteViewport = zoomConstellationAt(
                  this.state.campsiteViewport,
                  1.25,
                  320,
                  150,
                  640,
                  300,
                );
                this._drawCampsiteCanvas();
              },
            },
            ["+"],
          ),
          el(
            "button",
            {
              type: "button",
              className: "compact-btn",
              onClick: () => {
                this.state.campsiteViewport = zoomConstellationAt(
                  this.state.campsiteViewport,
                  0.8,
                  320,
                  150,
                  640,
                  300,
                );
                this._drawCampsiteCanvas();
              },
            },
            ["−"],
          ),
          el(
            "button",
            {
              type: "button",
              className: "compact-btn",
              onClick: () => {
                this.state.campsiteViewport = createConstellationViewport();
                this._drawCampsiteCanvas();
              },
            },
            ["Reset View"],
          ),
        ]);
        this._campsiteCanvas = canvas;
        refs.canvasActive = true;
        replaceChildrenSafe(refs.resultsHost, [
          el("div", { className: "campsite-map-wrap" }, [canvas, mapControls]),
        ]);
      }
    } else {
      this._campsiteCanvas = null;
      refs.canvasActive = false;
      replaceChildrenSafe(refs.resultsHost, [
        el(
          "div",
          { className: "campsite-list" },
          filtered.map((entry) => {
            const c = entry.card;
            const stats = summarizeCardRooms(c);
            const safeDomain = sanitizePeerDomain(c.domain) || "unknown";
            const safeName = sanitizeRemoteDisplay(c.community_name || safeDomain, 120);
            const safeDesc = sanitizeRemoteDisplay(c.description || "", 200);
            const active = selectedEntry && entry.domain === selectedEntry.domain;
            const hopLabel = entry.isLocal ? "Home" : `Hop ${entry.hop_distance || 1}`;
            const isUnverifiedGossip = Boolean(
              entry.unverifiedGossip ||
                (!entry.isLocal && entry.source === "neighborhood" && !entry.signatureVerified),
            );
            return el(
              "button",
              {
                type: "button",
                className: active ? "campsite-list-item active" : "campsite-list-item",
                onClick: () => {
                  this.state.campsiteSelectedDomain = entry.domain;
                  this.render(RENDER_REGIONS.CAMPSITE_BODY);
                },
              },
              [
                el("div", { className: "campsite-list-head" }, [
                  el("span", { className: "campsite-list-name" }, [safeName]),
                  el("span", { className: "badge" }, [hopLabel]),
                  !entry.signatureVerified
                    ? el(
                        "span",
                        {
                          className: "badge warning",
                          title:
                            "Browser JS does not run native ML-DSA-65 verification unless a PQ verifier hook is configured.",
                        },
                        ["Unverified in browser"],
                      )
                    : el("span", { className: "badge live" }, ["Signature verified"]),
                  isUnverifiedGossip
                    ? el(
                        "span",
                        {
                          className: "badge warning",
                          title:
                            "Non-local neighborhood gossip card was not PQ-signature verified in this browser.",
                        },
                        ["Unverified gossip"],
                      )
                    : null,
                  el("span", { className: stats.openSeats > 0 ? "badge live" : "badge" }, [
                    `${stats.totalOccupants}/${stats.totalCapacity} seated`,
                  ]),
                ]),
                el("div", { className: "muted campsite-list-domain" }, [safeDomain]),
                safeDesc ? el("div", { className: "campsite-list-desc" }, [safeDesc]) : null,
              ],
            );
          }),
        ),
      ]);
    }

    let previewPanel = null;
    if (selectedEntry) {
      const c = selectedEntry.card;
      const safeDomain = sanitizePeerDomain(c.domain) || "unknown";
      const safeName = sanitizeRemoteDisplay(c.community_name || safeDomain, 120);
      const safeDesc = sanitizeRemoteDisplay(c.description || "No description provided.", 500);
      const safeTags = Array.isArray(c.tags)
        ? c.tags.slice(0, 12).map((t) => sanitizeRemoteDisplay(t, 24)).filter(Boolean)
        : [];
      const safeRooms = Array.isArray(c.listed_rooms) ? c.listed_rooms.slice(0, 32) : [];
      const rawLink = typeof c.public_link === "string" ? sanitizeUrl(c.public_link) : null;
      const safePublicLink = rawLink && rawLink.startsWith("https://") ? rawLink : null;
      const rawApiBase = typeof c.api_base_url === "string" ? sanitizeUrl(c.api_base_url) : null;
      const safeCopyUrl =
        safePublicLink ||
        (rawApiBase && (rawApiBase.startsWith("https://") || rawApiBase.startsWith("http://"))
          ? rawApiBase
          : `https://${safeDomain}`);
      const hopLabel = selectedEntry.isLocal ? "Home Server" : `Hop ${selectedEntry.hop_distance || 1}`;
      const isSelectedUnverifiedGossip = Boolean(
        selectedEntry.unverifiedGossip ||
          (!selectedEntry.isLocal &&
            selectedEntry.source === "neighborhood" &&
            !selectedEntry.signatureVerified),
      );
      const isPeeredLocal = this.state.federationPeers.some(
        (p) =>
          p.status === "peered" &&
          String(p.rawDomain || p.domain || "").trim().toLowerCase() === selectedEntry.domain,
      );

      previewPanel = el("div", { className: "campsite-preview" }, [
        el("div", { className: "campsite-preview-head" }, [
          el("div", {}, [
            el("h3", { className: "campsite-preview-title" }, [safeName]),
            el("div", { className: "muted" }, [safeDomain]),
          ]),
          el("div", { className: "row-inline" }, [
            el("span", { className: "badge" }, [hopLabel]),
            el("span", { className: "badge" }, [c.require_invite ? "Invite Only" : "Open"]),
            !selectedEntry.signatureVerified
              ? el(
                  "span",
                  {
                    className: "badge warning",
                    title:
                      "Browser JS does not run native ML-DSA-65 verification unless a PQ verifier hook is configured.",
                  },
                  ["Unverified in browser"],
                )
              : el("span", { className: "badge live" }, ["Signature verified"]),
            isSelectedUnverifiedGossip
              ? el(
                  "span",
                  {
                    className: "badge warning",
                    title:
                      "Non-local neighborhood gossip card was not PQ-signature verified in this browser.",
                  },
                  ["Unverified gossip"],
                )
              : null,
            isPeeredLocal ? el("span", { className: "badge live" }, ["Peered"]) : null,
          ]),
        ]),
        el("div", { className: "campsite-preview-desc" }, [safeDesc]),
        safeTags.length > 0
          ? el(
              "div",
              { className: "row-inline" },
              safeTags.map((t) => el("span", { className: "badge" }, [`#${t}`])),
            )
          : null,
        safePublicLink
          ? el("div", {}, [
              el(
                "a",
                { href: safePublicLink, target: "_blank", rel: "noopener noreferrer" },
                [safePublicLink],
              ),
            ])
          : null,
        el("div", { className: "section-label" }, [
          `Listed Public Rooms (${safeRooms.length})`,
        ]),
        safeRooms.length > 0
          ? el(
              "div",
              { className: "campsite-rooms" },
              safeRooms.map((r) => {
                const occ = Math.max(0, Number(r?.occupant_count) || 0);
                const maxOcc = Math.max(0, Number(r?.max_occupants) || 0);
                const roomName = sanitizeRemoteDisplay(r?.name || "room", 100);
                const roomType = sanitizeRemoteDisplay(r?.type || "campfire", 24);
                const roomTheme = r?.theme_tag ? sanitizeRemoteDisplay(r.theme_tag, 40) : "";
                return el("div", { className: "campsite-room-row" }, [
                  el("span", { className: "campsite-room-name" }, [
                    `# ${roomName}`,
                  ]),
                  el("span", { className: "row-inline" }, [
                    roomTheme ? el("span", { className: "badge" }, [roomTheme]) : null,
                    el("span", { className: "badge" }, [roomType]),
                    el("span", { className: occ > 0 ? "badge live" : "badge" }, [
                      `${occ}/${maxOcc}`,
                    ]),
                  ]),
                ]);
              }),
            )
          : el("div", { className: "muted" }, ["No public rooms listed."]),
        el("div", { className: "row-inline" }, [
          !selectedEntry.isLocal && isPeeredLocal
            ? el(
                "button",
                {
                  type: "button",
                  className: "primary",
                  onClick: () => {
                    void this.visitCampsiteCard(selectedEntry);
                  },
                },
                ["Visit via Portal"],
              )
            : !selectedEntry.isLocal
              ? el("div", { className: "row-inline" }, [
                  el("span", { className: "badge warning" }, ["Not peered"]),
                  el(
                    "button",
                    {
                      type: "button",
                      onClick: async () => {
                        const clip = globalThis.navigator?.clipboard;
                        if (clip && typeof clip.writeText === "function") {
                          try {
                            await clip.writeText(safeCopyUrl);
                            this.setNotice("info", `Copied URL: ${safeCopyUrl}`);
                            return;
                          } catch {
                            // Fall through to manual copy notice.
                          }
                        }
                        this.setNotice("info", `Server URL: ${safeCopyUrl}`);
                      },
                    },
                    ["Copy URL"],
                  ),
                ])
              : null,
          el("button", { type: "button", onClick: refs.close }, ["Close"]),
        ]),
      ]);
    }
    replaceChildrenSafe(refs.previewHost, previewPanel ? [previewPanel] : []);
    this._drawCampsiteCanvas();
  }

  renderCampsiteModal(close) {
    return this._mountCampsiteModal(close);
  }

  async visitPortal(peerInput) {
    if (this.state.guestMode) {
      this.setNotice("warning", "Return home before visiting another federated server.");
      return false;
    }
    const peer = normalizeFederationPeer(peerInput);
    if (!peer || peer.status !== "peered") {
      this.setNotice("danger", "Selected server is not an active peered portal.");
      return false;
    }
    const homeApi = this.api;
    const homeWs = this.ws;
    const portalStartEpoch = this._sessionEpoch;
    const candidateBase = peer.base_url || `https://${peer.rawDomain}`;
    try {
      const safeCandidateBase = enforceSecurePeerUrl(candidateBase, {
        label: "Peer discovery URL",
      });
      const allowedHosts = new Set();
      try {
        allowedHosts.add(new URL(`https://${peer.rawDomain}`).hostname.toLowerCase());
      } catch {
        allowedHosts.add(peer.rawDomain.toLowerCase());
      }
      if (peer.base_url) {
        try {
          allowedHosts.add(new URL(peer.base_url).hostname.toLowerCase());
        } catch {
          // Ignore unparseable pinned base_url; candidate validation above handles it.
        }
      }

      // 1. Discover /.well-known/campfire-server without sending home auth/cookies.
      const wellKnown = await homeApi.discoverWellKnown(safeCandidateBase);
      if (wellKnown?.federation_enabled === false) {
        throw new ApiError("federation_disabled", { code: "federation_disabled" });
      }
      const pinnedFp = String(peer.fingerprint_sha384 ?? "").trim().toLowerCase();
      const wkFp = String(wellKnown?.server_sig_fingerprint_sha384 ?? "").trim().toLowerCase();
      if (!pinnedFp || !wkFp) {
        throw new ApiError("Peer server PQ key fingerprint missing — connection refused.", {
          code: "peer_fingerprint_missing",
        });
      }
      if (!constantTimeEqual(wkFp, pinnedFp)) {
        throw new ApiError("Peer server PQ key fingerprint mismatch — connection refused.", {
          code: "peer_fingerprint_mismatch",
        });
      }
      const peerBaseUrl = enforceSecurePeerUrl(wellKnown?.api_base_url || safeCandidateBase, {
        label: "Peer api_base_url",
      });
      const peerApiHost = new URL(peerBaseUrl).hostname.toLowerCase();
      if (!allowedHosts.has(peerApiHost)) {
        throw new ApiError(
          "Peer api_base_url hostname does not match peer domain — connection refused.",
          { code: "peer_origin_mismatch" },
        );
      }

      // 2. Verify /api/v1/info on the isolated peer client (domain + pinned PQ fingerprint).
      const peerApi = homeApi.createPeerClient(peerBaseUrl);
      const peerInfo = await peerApi.getServerInfo();
      const infoDomain = sanitizePeerDomain(peerInfo?.home_domain);
      if (!infoDomain || infoDomain !== peer.rawDomain) {
        throw new ApiError(
          "Peer server home_domain mismatch on /api/v1/info — connection refused.",
          { code: "peer_domain_mismatch" },
        );
      }
      const infoFp = String(peerInfo?.server_sig_fingerprint_sha384 ?? "").trim().toLowerCase();
      if (!infoFp) {
        throw new ApiError("Peer server /api/v1/info PQ key fingerprint missing — connection refused.", {
          code: "peer_fingerprint_missing",
        });
      }
      if (!constantTimeEqual(infoFp, pinnedFp)) {
        throw new ApiError("Peer server /api/v1/info PQ key fingerprint mismatch — connection refused.", {
          code: "peer_fingerprint_mismatch",
        });
      }

      // 3. Mint short-lived PQ Guest Passport on HOME server.
      const minted = await homeApi.mintGuestPassport({
        targetDomain: peer.rawDomain,
        ttlSeconds: 300,
      });

      // 4. Exchange passport on PEER server using isolated client (zero home token leak).
      const exchanged = await peerApi.exchangeGuestPassport(minted.passport);
      peerApi.setTokens({ accessToken: exchanged.access_token, refreshToken: null });

      // 5. Snapshot home state for clean Return Home restoration.
      this._homeSession = {
        api: homeApi,
        ws: homeWs,
        user: this.state.user,
        homeDomain: this.state.homeDomain,
        channels: this.state.channels,
        activeChannelId: this.state.activeChannelId,
        friends: this.state.friends,
        dms: this.state.dms,
        federationPeers: this.state.federationPeers,
        messagesByChannel: this.state.messagesByChannel,
        toysByChannel: this.state.toysByChannel,
        channelMembersByChannel: this.state.channelMembersByChannel,
        boothsByChannel: this.state.boothsByChannel,
        occupantPosturesByChannel: this.state.occupantPosturesByChannel,
        bardStateByChannel: this.state.bardStateByChannel,
        cowatchStateByChannel: this.state.cowatchStateByChannel,
        activitiesByUser: this.state.activitiesByUser,
        bardListenMode: this.state.bardListenMode,
        tablesByChannel: this.state.tablesByChannel,
        portalsByChannel: this.state.portalsByChannel,
        partiesByChannel: this.state.partiesByChannel,
        partyWhisperStatusByChannel: this.state.partyWhisperStatusByChannel,
        visitKeysByChannel: this.state.visitKeysByChannel,
        retentionTtlByChannel: this.state.retentionTtlByChannel,
        retentionModeByChannel: this.state.retentionModeByChannel,
        aiAgentsEnabled: this.state.aiAgentsEnabled,
        federationEnabled: this.state.federationEnabled,
        dmFederationPolicy: this.state.dmFederationPolicy,
        avatarDataUrl: this.state.avatarDataUrl,
        demoMode: this.state.demoMode,
      };

      // 6. Disconnect home WS while visiting peer; isolate home E2EE state; switch to guest session.
      if (portalStartEpoch !== this._sessionEpoch) {
        peerApi.clearTokens();
        this._homeSession = null;
        return false;
      }
      this._bumpSessionEpoch();
      this._cancelAllP2pTransfers();
      if (this.state.activeDmCall && typeof homeApi.endDmCall === "function") {
        void homeApi.endDmCall(this.state.activeDmCall.dm_id, this.state.activeDmCall.call_id).catch(() => {});
      }
      this._clearDmCallState();
      await this.livekit.leave().catch(() => {});
      this._homeE2ee = this._e2ee;
      this._e2ee = createEmptyE2eeState();
      this._shell?.virtualList?.resetAll();
      clearMarkdownCache();
      homeWs.disconnect();
      this.api = peerApi;
      this.ws = new CampfireWsClient({
        url: buildPeerWsUrl(peerBaseUrl),
        getToken: () => peerApi.getAccessToken(),
        onEvent: (frame) => this.handleWsEvent(frame),
        onStatus: (status) => {
          this.state.wsStatus = status;
          this.render(RENDER_REGIONS.PROFILE_FOOTER);
        },
        onClose: (event) => {
          if (event?.code === 4403) {
            this.handleGuestEvicted(event?.reason || "forbidden");
          }
        },
      });

      const guestHomeDomain = sanitizePeerDomain(
        exchanged?.user?.home_domain || this.state.homeDomain || extractHandleDomain(this.state.user?.handle),
      ) || "home";
      const accessible = Array.isArray(exchanged?.accessible_channels) ? exchanged.accessible_channels : [];

      this.state.guestMode = true;
      this.state.guestPeer = {
        domain: peer.domain,
        communityName: peer.community_name,
        baseUrl: peerBaseUrl,
        homeDomain: guestHomeDomain,
        peerDomain: peer.domain,
        allow_stream_broadcast: Boolean(exchanged?.allow_stream_broadcast),
      };
      this.state.guestEnteredChannelIds = [];
      this.state.guestMinEpochByChannel = {};
      this.state.user = exchanged.user;
      this.state.homeDomain = peer.domain;
      this.state.friends = [];
      this.state.dms = [];
      this.state.federationPeers = [];
      this.state.messagesByChannel = {};
      this.state.toysByChannel = {};
      this.state.channelMembersByChannel = {};
      this.state.boothsByChannel = Object.create(null);
      this.state.occupantPosturesByChannel = Object.create(null);
      this.state.bardStateByChannel = Object.create(null);
      this.state.cowatchStateByChannel = Object.create(null);
      this.state.activitiesByUser = Object.create(null);
      this.state.bardListenMode = "room_aux";
      this.state.tablesByChannel = Object.create(null);
      this.state.portalsByChannel = Object.create(null);
      this.state.partiesByChannel = Object.create(null);
      this.state.partyWhisperStatusByChannel = Object.create(null);
      this.state.visitKeysByChannel = Object.create(null);
      this.state.retentionTtlByChannel = Object.create(null);
      this.state.retentionModeByChannel = Object.create(null);
      this._clearPendingDmAcks();
    this.state.rekeyInFlight = false;
    this.state.rekeyChannelId = null;
    this.state.replyToId = null;
      this._resetTabletopRuntime();
      this._pendingWsPosture = null;
      this.state.modal = null;
      this.state.toysOpen = false;
      this._stopToyTimerTick();
      this.state.channels = accessible.map((c) => ({
        id: c.id,
        name: sanitizeRemoteDisplay(c.name, 64) || "channel",
        kind: c.type || c.channel_type || "text",
        hasBots: false,
        botCount: 0,
        botNames: [],
        aiAgents: [],
        active_bridges: normalizeChannelBridges(c.active_bridges),
        is_archived: c.is_archived === true,
        unread: 0,
        epoch: Number(c.current_key_epoch ?? 1),
      }));
      this.state.activeChannelId = this.state.channels[0]?.id ?? null;

      // Connect guest WS BEFORE entering channel so cek_envelope_available is not missed.
      this.ws.connect();
      if (this.state.activeChannelId) {
        await this.enterGuestChannel(this.state.activeChannelId);
      }
      this.state.notice = {
        kind: "success",
        text: `Visiting ${peer.community_name} (${peer.domain}) as ${formatVisitorBadge(guestHomeDomain)}.`,
      };
      this.render(RENDER_REGIONS.ALL);
      return true;
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Failed to visit federated portal."));
      return false;
    }
  }

  async returnHome({ noticeText = "Returned home.", noticeKind = "success" } = {}) {
    if (!this.state.guestMode) return;
    this._bumpSessionEpoch();
    const peerApi = this.api;
    const peerWs = this.ws;
    const enteredIds = [...this.state.guestEnteredChannelIds];

    for (const chId of enteredIds) {
      await peerApi.guestLeaveChannel(chId).catch(() => {});
    }
    peerWs.disconnect();
    await this.livekit.leave().catch(() => {});
    peerApi.clearTokens();

    const saved = this._homeSession;
    this._homeSession = null;

    this._zeroE2eeState(this._e2ee);
    this._e2ee = this._homeE2ee ?? createEmptyE2eeState();
    this._homeE2ee = null;

    this._shell?.virtualList?.resetAll();
    clearMarkdownCache();
    this.state.guestMode = false;
    this.state.guestPeer = null;
    this.state.guestEnteredChannelIds = [];
    this.state.guestMinEpochByChannel = {};
    this.state.modal = null;
    this.state.toysOpen = false;
    this._stopToyTimerTick();

    if (saved) {
      this.api = saved.api;
      this.ws = saved.ws;
      this.state.user = saved.user;
      this.state.homeDomain = saved.homeDomain;
      this.state.channels = saved.channels;
      this.state.activeChannelId = saved.activeChannelId;
      this.state.friends = saved.friends;
      this.state.dms = saved.dms;
      this.state.federationPeers = saved.federationPeers;
      this.state.messagesByChannel = saved.messagesByChannel;
      this.state.toysByChannel = saved.toysByChannel;
      this.state.channelMembersByChannel = saved.channelMembersByChannel;
      this.state.boothsByChannel = cloneNestedNullProtoMap(saved.boothsByChannel);
      this.state.occupantPosturesByChannel = cloneNestedNullProtoMap(saved.occupantPosturesByChannel);
      this.state.bardStateByChannel = toNullProtoMap(saved.bardStateByChannel);
      this.state.cowatchStateByChannel = toNullProtoMap(saved.cowatchStateByChannel);
      this.state.activitiesByUser = toNullProtoMap(saved.activitiesByUser);
      this.state.bardListenMode = normalizeBardListenMode(saved.bardListenMode);
      this.state.tablesByChannel = cloneNestedNullProtoMap(saved.tablesByChannel);
      this.state.portalsByChannel = cloneNestedNullProtoMap(saved.portalsByChannel);
      this.state.partiesByChannel = toNullProtoMap(saved.partiesByChannel);
      this.state.partyWhisperStatusByChannel = toNullProtoMap(saved.partyWhisperStatusByChannel);
      this.state.visitKeysByChannel = toNullProtoMap(saved.visitKeysByChannel);
      this.state.retentionTtlByChannel = toNullProtoMap(saved.retentionTtlByChannel);
      this.state.retentionModeByChannel = toNullProtoMap(saved.retentionModeByChannel);
      this._resetTabletopRuntime();
      this.state.aiAgentsEnabled = saved.aiAgentsEnabled;
      this.state.federationEnabled = saved.federationEnabled;
      this.state.dmFederationPolicy = saved.dmFederationPolicy;
      this.state.avatarDataUrl = saved.avatarDataUrl;
      this.state.demoMode = saved.demoMode;
      if (!saved.demoMode && this.api.getAccessToken()) {
        this.ws.connect();
      }
    }
    this.state.notice = noticeText ? { kind: noticeKind, text: noticeText } : null;
    this.render(RENDER_REGIONS.ALL);
  }

  handleGuestEvicted(reason = "forbidden") {
    if (this.state.guestMode) {
      const msg =
        reason === "peer_suspended"
          ? "Peer connection was suspended by the host server. Returned home."
          : reason === "banned"
            ? "Your guest access was banned by the host server. Returned home."
            : "Guest session ended (4403 forbidden). Returned home.";
      void this.returnHome({ noticeKind: "danger", noticeText: msg });
      return;
    }
    this.setNotice("danger", `Connection closed by server (4403: ${sanitizeRemoteDisplay(reason, 64) || "forbidden"}).`);
  }

  async addMemberToGroupDm(dm, userId) {
    if (!dm?.is_group || !userId) return;
    if (this.state.demoMode) {
      const friend = this.state.friends.find((f) => f.id === userId);
      if (!friend) return;
      if (dm.participants.some((p) => p.id === userId)) return;
      if (dm.participants.length >= 16) {
        this.setNotice("warning", "Group DM is full (max 16 members).");
        return;
      }
      const nextParticipants = [
        ...dm.participants,
        { id: friend.id, username: friend.username, handle: friend.handle, presence: friend.presence },
      ];
      this._upsertDmThread({ ...dm, dm_id: dm.id, channel_id: dm.channelId, participants: nextParticipants });
      this.state.notice = { kind: "success", text: `Added ${friend.username} to group DM.` };
      this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.SIDEBAR | RENDER_REGIONS.HEADER | RENDER_REGIONS.MODAL);
      return;
    }
    try {
      const updated = await this.api.addGroupDmMember(dm.id, userId);
      this._upsertDmThread(updated);
      this.state.notice = { kind: "success", text: "Added member (CEK rotation triggered)." };
      this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.SIDEBAR | RENDER_REGIONS.HEADER | RENDER_REGIONS.MODAL);
    } catch (err) {
      this.setNotice("danger", err?.message || "Failed to add member.");
    }
  }

  async removeMemberOrLeaveGroupDm(dm, targetUserId = this.state.user?.id) {
    if (!dm?.is_group || !targetUserId) return;
    const isSelf = targetUserId === this.state.user?.id;
    const wipeLocalDm = () => {
      const removedIds = new Set([dm.id, dm.channelId].filter(Boolean));
      const matched = this.state.dms.filter(
        (d) => removedIds.has(d.id) || removedIds.has(d.channelId),
      );
      for (const d of matched) {
        if (d.id) removedIds.add(d.id);
        if (d.channelId) removedIds.add(d.channelId);
      }
      this.state.dms = this.state.dms.filter(
        (d) => !removedIds.has(d.id) && !removedIds.has(d.channelId),
      );
      for (const id of removedIds) {
        delete this.state.messagesByChannel[id];
        delete this.state.toysByChannel[id];
        this._shell?.virtualList?.clearChannel(id);
      }
      clearMarkdownCache();
      const activeChanged = removedIds.has(this.state.activeChannelId);
      if (activeChanged) {
        this.state.activeChannelId = this.state.channels[0]?.id ?? this.state.dms[0]?.channelId ?? null;
        this._syncToyTimerTick();
      }
      this.state.modal = null;
      this.state.notice = { kind: "success", text: "Left group DM." };
      this.render(
        RENDER_REGIONS.BANNERS |
          RENDER_REGIONS.SIDEBAR |
          RENDER_REGIONS.HEADER |
          RENDER_REGIONS.MESSAGES |
          RENDER_REGIONS.TOYS |
          (activeChanged ? RENDER_REGIONS.COMPOSER : 0) |
          RENDER_REGIONS.RIGHT_RAIL |
          RENDER_REGIONS.MODAL,
      );
    };
    if (this.state.demoMode) {
      if (isSelf) {
        wipeLocalDm();
        return;
      }
      const nextParticipants = dm.participants.filter((p) => p.id !== targetUserId);
      this._upsertDmThread({ ...dm, dm_id: dm.id, channel_id: dm.channelId, participants: nextParticipants });
      this.state.notice = { kind: "success", text: "Removed member from group DM." };
      this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.SIDEBAR | RENDER_REGIONS.HEADER | RENDER_REGIONS.MODAL);
      return;
    }
    try {
      await this.api.removeGroupDmMember(dm.id, targetUserId);
      if (isSelf) {
        wipeLocalDm();
      } else {
        this.state.notice = { kind: "success", text: "Removed member (CEK rotation triggered)." };
        this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.SIDEBAR | RENDER_REGIONS.HEADER | RENDER_REGIONS.MODAL);
      }
    } catch (err) {
      this.setNotice("danger", err?.message || "Failed to update group DM members.");
    }
  }

  async loginWithPassword({ username, password, totpCode = null, backupCode = null } = {}) {
    const cleanUser = String(username ?? "").trim().toLowerCase();
    const passStr = String(password ?? "");
    if (!cleanUser || !passStr) {
      this.setNotice("warning", "Username and passphrase are required.");
      return { ok: false, error: "missing_credentials" };
    }
    if (!isPqAvailable()) {
      this.setNotice(
        "danger",
        "Cannot establish E2EE session: ML-KEM-768 / ML-DSA-65 browser WASM provider is required. Use Preview UI to inspect the client safely.",
      );
      return { ok: false, error: "pq_unavailable" };
    }

    const loginEpoch = this._bumpSessionEpoch();
    let derived = null;
    let kemKp = null;
    let sigKp = null;
    try {
      const challenge = await this.api.loginChallenge(cleanUser);
      if (loginEpoch !== this._sessionEpoch) return { ok: false, error: "session_changed" };
      const saltBytes = fromBase64(challenge.auth_salt);
      derived = await derivePasswordKeys(passStr, saltBytes, challenge.kdf_params_json);
      if (loginEpoch !== this._sessionEpoch) return { ok: false, error: "session_changed" };
      zeroBytes(derived.master);
      derived.master = null;

      const deviceId = generateClientUuid();
      kemKp = await pqKemKeypair();
      sigKp = await pqSigKeypair();
      const selfSig = await signDeviceSelfSig(
        deviceId,
        sigKp.publicKey,
        kemKp.publicKey,
        sigKp.secretKey,
      );
      const labelCt = await encryptDeviceLabel("Campfire Web", deviceId, derived.vaultKey);
      if (loginEpoch !== this._sessionEpoch) return { ok: false, error: "session_changed" };

      const loginPayload = {
        username: cleanUser,
        auth_secret_b64: toBase64(derived.authSecret),
        device_id: deviceId,
        ik_sig_pub: toBase64(sigKp.publicKey),
        dk_kem_pub: toBase64(kemKp.publicKey),
        device_self_sig: toBase64(selfSig),
        device_label_ciphertext: labelCt,
      };
      if (totpCode && String(totpCode).trim()) {
        loginPayload.totp_code = String(totpCode).trim();
      }
      if (backupCode && String(backupCode).trim()) {
        loginPayload.backup_code = String(backupCode).trim();
      }

      let session;
      try {
        session = await this.api.login(loginPayload);
      } finally {
        zeroBytes(derived.authSecret);
        derived.authSecret = null;
      }
      if (loginEpoch !== this._sessionEpoch) return { ok: false, error: "session_changed" };

      this.state.mfaRequired = false;
      this.state.authUsername = "";
      if (this._shell?.authRefs?.passInput) this._shell.authRefs.passInput.value = "";
      if (this._shell?.authRefs?.mfaInput) this._shell.authRefs.mfaInput.value = "";
      this.api.setTokens({
        accessToken: session.access_token,
        refreshToken: session.refresh_token ?? null,
      });

      this._zeroE2eeState(this._e2ee);
      this._e2ee.deviceId = String(session.device_id || deviceId);
      this._e2ee.ikSigPub = new Uint8Array(sigKp.publicKey);
      this._e2ee.ikSigPriv = new Uint8Array(sigKp.secretKey);
      this._e2ee.dkKemPub = new Uint8Array(kemKp.publicKey);
      this._e2ee.dkKemPriv = new Uint8Array(kemKp.secretKey);
      this._e2ee.vaultKey = new Uint8Array(derived.vaultKey);

      // Seed own device identity fingerprint for TOFU pinning.
      const ownFp = await sha384Hex(this._e2ee.ikSigPub);
      if (loginEpoch !== this._sessionEpoch) {
        this._zeroE2eeState(this._e2ee);
        return { ok: false, error: "session_changed" };
      }
      this._e2ee.tofuFingerprints.set(this._e2ee.deviceId, ownFp);

      const wrappedVaultB64 = session?.key_backup?.password_wrapped_vault;
      const cacheScope = `${this.state.serverUrl || this.api?.getBaseUrl?.() || ""}|${session?.user?.id || ""}`;
      let cacheCryptoKey = null;
      try {
        cacheCryptoKey = await deriveCacheCryptoKey(this._e2ee.vaultKey, cacheScope);
        if (wrappedVaultB64) {
          try {
            const vault = await unwrapVault(wrappedVaultB64, this._e2ee.vaultKey, VAULT_AAD_PASSWORD);
            if (loginEpoch !== this._sessionEpoch) {
              this._zeroE2eeState(this._e2ee);
              return { ok: false, error: "session_changed" };
            }
            if (vault && typeof vault === "object") {
              const vDevId = vault.device_id ? String(vault.device_id) : null;
              if (vDevId && vDevId === this._e2ee.deviceId) {
                let rawIkPriv = null;
                let rawDkPriv = null;
                let rawIkPub = null;
                let rawDkPub = null;
                try {
                  if (vault.ik_sig_priv_b64) rawIkPriv = fromBase64(vault.ik_sig_priv_b64);
                  if (vault.dk_kem_priv_b64) rawDkPriv = fromBase64(vault.dk_kem_priv_b64);
                  if (vault.ik_sig_pub_b64) rawIkPub = fromBase64(vault.ik_sig_pub_b64);
                  if (vault.dk_kem_pub_b64) rawDkPub = fromBase64(vault.dk_kem_pub_b64);
                  const ikPrivValid =
                    rawIkPriv instanceof Uint8Array && rawIkPriv.byteLength === HYBRID_SIG_PRIV_LEN;
                  const dkPrivValid =
                    rawDkPriv instanceof Uint8Array && rawDkPriv.byteLength === HYBRID_KEM_PRIV_LEN;
                  const ikPubValid =
                    !rawIkPub || rawIkPub.byteLength === HYBRID_SIG_PUB_LEN;
                  const dkPubValid =
                    !rawDkPub || rawDkPub.byteLength === HYBRID_KEM_PUB_LEN;
                  if (ikPrivValid && dkPrivValid && ikPubValid && dkPubValid) {
                    const nextIkPub = rawIkPub || this._e2ee.ikSigPub;
                    const nextDkPub = rawDkPub || this._e2ee.dkKemPub;
                    const nextFp = await sha384Hex(nextIkPub);
                    if (loginEpoch !== this._sessionEpoch) {
                      zeroBytes(rawIkPriv);
                      zeroBytes(rawDkPriv);
                      this._zeroE2eeState(this._e2ee);
                      return { ok: false, error: "session_changed" };
                    }
                    zeroBytes(this._e2ee.ikSigPriv);
                    zeroBytes(this._e2ee.dkKemPriv);
                    this._e2ee.ikSigPriv = rawIkPriv;
                    this._e2ee.dkKemPriv = rawDkPriv;
                    this._e2ee.ikSigPub = nextIkPub;
                    this._e2ee.dkKemPub = nextDkPub;
                    this._e2ee.tofuFingerprints.set(this._e2ee.deviceId, nextFp);
                    rawIkPriv = null;
                    rawDkPriv = null;
                  } else if (rawIkPriv || rawDkPriv || rawIkPub || rawDkPub) {
                    this.setNotice(
                      "warning",
                      "Key vault backup contained invalid PQ key lengths and was ignored.",
                    );
                  }
                } finally {
                  if (rawIkPriv) zeroBytes(rawIkPriv);
                  if (rawDkPriv) zeroBytes(rawDkPriv);
                }
              } else if (vDevId) {
                this._e2ee.vaultDeviceId = vDevId;
                if (vault.ik_sig_pub_b64) {
                  try {
                    const vIkPub = fromBase64(vault.ik_sig_pub_b64);
                    if (vIkPub.byteLength === HYBRID_SIG_PUB_LEN) {
                      const vFp = await sha384Hex(vIkPub);
                      if (loginEpoch !== this._sessionEpoch) {
                        this._zeroE2eeState(this._e2ee);
                        return { ok: false, error: "session_changed" };
                      }
                      this._e2ee.tofuFingerprints.set(vDevId, vFp);
                    }
                  } catch {
                    // Ignore malformed vault public key.
                  }
                }
                if (vault.dk_kem_priv_b64) {
                  const rawVDkPriv = fromBase64(vault.dk_kem_priv_b64);
                  if (rawVDkPriv.byteLength === HYBRID_KEM_PRIV_LEN) {
                    zeroBytes(this._e2ee.vaultDkKemPriv);
                    this._e2ee.vaultDkKemPriv = rawVDkPriv;
                  } else {
                    zeroBytes(rawVDkPriv);
                    this.setNotice(
                      "warning",
                      "Vault KEM private key failed length validation and was ignored.",
                    );
                  }
                }
              }
              if (vault.cek_keyring && typeof vault.cek_keyring === "object") {
                for (const [chId, epochsObj] of Object.entries(vault.cek_keyring)) {
                  if (!epochsObj || typeof epochsObj !== "object") continue;
                  for (const [epStr, cekB64] of Object.entries(epochsObj)) {
                    const epNum = Number(epStr);
                    if (!Number.isInteger(epNum) || epNum < 1 || typeof cekB64 !== "string") continue;
                    let rawCek = null;
                    try {
                      rawCek = fromBase64(cekB64);
                      this._setCek(chId, epNum, rawCek);
                    } catch {
                      // Ignore malformed keyring entry.
                    } finally {
                      zeroBytes(rawCek);
                    }
                  }
                }
              }
            }
          } catch {
            this.setNotice(
              "warning",
              "Signed in, but could not decrypt password-wrapped key vault backup.",
            );
          }
        }
      } finally {
        zeroBytes(this._e2ee.vaultKey);
      }

      if (cacheCryptoKey) {
        await this.initEncryptedCache({ cryptoKey: cacheCryptoKey });
        await this._persistTofuPins();
      }
      await this.enterWorkspace({
        user: session.user,
        demoMode: false,
        accessToken: session.access_token,
      });
      return { ok: true, session };
    } catch (err) {
      if (err?.status === 401 && (err?.mfaRequired || err?.detail?.mfa_required === true)) {
        this.state.authUsername = cleanUser;
        this.state.mfaRequired = true;
        if (this._shell?.authRefs?.mfaInput) {
          this._shell.authRefs.mfaInput.value = "";
        }
        this.setNotice(
          "warning",
          "MFA code required — enter your 6-digit authenticator or backup code.",
        );
        this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.ALL);
        return { ok: false, mfaRequired: true };
      }
      this.setNotice("danger", err?.message || "Sign in failed.");
      return { ok: false, error: err?.code || "login_failed", message: err?.message };
    } finally {
      if (derived) {
        zeroBytes(derived.master);
        zeroBytes(derived.authSecret);
        zeroBytes(derived.vaultKey);
      }
      if (sigKp?.secretKey) zeroBytes(sigKp.secretKey);
      if (kemKp?.secretKey) zeroBytes(kemKp.secretKey);
    }
  }

  async enterWorkspace({ user, demoMode = false, accessToken = null }) {
    this.state.user = user;
    this.state.demoMode = demoMode;
    this.state.accessToken = accessToken || this.api.getAccessToken?.() || null;
    this.state.view = "workspace";
    if (!this.cache) {
      await this.initEncryptedCache();
    }
    if (demoMode) {
      if (!this.state.channels.length) {
        this.state.channels = DEMO_CHANNELS.map((c) => ({ ...c, botNames: [...c.botNames] }));
        this.state.activeChannelId = this.state.channels[0].id;
        this.state.friends = DEMO_FRIENDS.map((f) => ({ ...f }));
        this.state.dms = DEMO_DMS.map((d) => ({ ...d, participants: [...d.participants] }));
        this.state.messagesByChannel = createInitialMessages();
      }
    } else {
      // Clear demo/preview seed state so live sessions never display fake friends, DMs, channels, or messages.
      this.state.channels = [];
      this.state.activeChannelId = null;
      this.state.friends = [];
      this.state.dms = [];
      this.state.messagesByChannel = {};
      try {
        const info = await this.api.getServerInfo();
        this.state.aiAgentsEnabled = Boolean(info?.ai_agents_enabled);
        const capNum = Number(info?.max_upload_bytes);
        if (Number.isFinite(capNum) && capNum > 0) {
          this.state.maxUploadBytes = capNum;
        }
        this.state.homeDomain = sanitizePeerDomain(info?.home_domain || user?.home_domain);
        this.state.federationEnabled = Boolean(info?.federation_enabled);
        const phase16Caps = detectPhase16Capabilities(info);
        this.state.merkleBatchV1Enabled = phase16Caps.merkleBatchV1;
        this.state.treekemV2Enabled = phase16Caps.treekemV2;
        const phase165Caps = detectPhase165Capabilities(info);
        this.state.deniableDmV1Enabled = phase165Caps.deniableDmV1;
        this.state.dmDeleteOnDeliveryEnabled = phase165Caps.dmDeleteOnDelivery;
        this.state.dmFederationPolicy =
          typeof info?.dm_federation_policy === "string" ? info.dm_federation_policy : "peered_only";
      } catch {
        // Fail closed when server info cannot be loaded.
        this.state.aiAgentsEnabled = false;
        this.state.federationEnabled = false;
        this.state.merkleBatchV1Enabled = false;
        this.state.treekemV2Enabled = false;
        this.state.deniableDmV1Enabled = false;
        this.state.dmDeleteOnDeliveryEnabled = false;
      }
      void this.loadCommunityRoot();
      if (typeof this.api.listUsers === "function") {
        try {
          const usersRes = await this.api.listUsers({ paginated: true, limit: 200 });
          const usersList = Array.isArray(usersRes)
            ? usersRes
            : Array.isArray(usersRes?.items)
              ? usersRes.items
              : [];
          const nextMap = { ...this.state.usersById };
          for (const u of usersList) {
            if (u?.id) nextMap[String(u.id)] = u;
          }
          if (user?.id) nextMap[String(user.id)] = user;
          this.state.usersById = nextMap;
        } catch {
          // Non-fatal if user directory cannot be loaded.
        }
      }
      try {
        const channels = await this.api.listChannels();
        if (Array.isArray(channels) && channels.length) {
          this.state.channels = channels.map((c) => {
            const botNames = Array.isArray(c.bot_names) ? c.bot_names : [];
            const botCount = Number(c.bot_count ?? botNames.length ?? 0);
            const hasBots = Boolean(c.has_bots ?? botCount > 0);
            const aiAgents = Array.isArray(c.ai_agents)
              ? c.ai_agents.map(normalizeAiAgentBadge).filter(Boolean)
              : [];
            return {
              id: c.id,
              name: c.name,
              kind: c.channel_type || c.kind || "text",
              hasBots,
              botCount,
              botNames,
              aiAgents,
              active_bridges: normalizeChannelBridges(c.active_bridges),
              is_archived: c.is_archived === true,
              unread: Number(c.unread_count || 0),
              epoch: Number(c.current_key_epoch || 1),
              disappearing_ttl_seconds: c.disappearing_ttl_seconds ?? null,
            };
          });
          const nextRetention = toNullProtoMap(this.state.retentionTtlByChannel);
          for (const ch of this.state.channels) {
            const normId = String(ch.id ?? "").trim().toLowerCase();
            if (!normId) continue;
            try {
              nextRetention[normId] = normalizeDisappearingTtl(ch.disappearing_ttl_seconds);
            } catch {
              nextRetention[normId] = null;
            }
          }
          this.state.retentionTtlByChannel = nextRetention;
          this.state.activeChannelId = this.state.channels[0].id;
        }
      } catch {
        // Non-fatal if channel list is unavailable.
      }
      if (typeof this.api.listFriends === "function") {
        try {
          const friends = await this.api.listFriends();
          if (Array.isArray(friends)) {
            const nextActivities = toNullProtoMap(this.state.activitiesByUser);
            let sawActivity = false;
            this.state.friends = friends.map((res) => {
              const canonical = formatCanonicalHandle(
                res?.peer_handle || res?.handle || res?.username || "",
                res?.peer_domain || this.state.homeDomain,
              );
              const domain = sanitizePeerDomain(res?.peer_domain || extractHandleDomain(canonical));
              const isRemote = isRemoteHandle(canonical, this.state.homeDomain);
              const fid = res?.peer_user_id || res?.id || canonical;
              if (res && typeof res === "object" && Object.hasOwn(res, "activity")) {
                const uid = String(fid ?? "").trim().toLowerCase();
                if (uid) {
                  const normAct = normalizeActivity(res.activity);
                  if (normAct) {
                    nextActivities[uid] = normAct;
                  } else if (Object.hasOwn(nextActivities, uid)) {
                    delete nextActivities[uid];
                  }
                  sawActivity = true;
                }
              }
              return {
                id: fid,
                username: sanitizeRemoteDisplay(
                  res?.display_name || res?.username || canonical.split("@")[0],
                  64,
                ),
                handle: canonical,
                home_domain: domain,
                is_remote: isRemote,
                isRemote,
                status: res?.status || "accepted",
                presence: res?.presence || "offline",
                isBot: Boolean(res?.is_bot),
              };
            });
            if (sawActivity) {
              this.state.activitiesByUser = nextActivities;
            }
          }
        } catch {
          // Non-fatal if friends list is unavailable.
        }
      }
      try {
        const dms = await this.api.listDms();
        if (Array.isArray(dms)) {
          this.state.dms = dms
            .map((d) => normalizeDmThread(d, user?.id))
            .filter(Boolean);
          const nextRetention = toNullProtoMap(this.state.retentionTtlByChannel);
          const nextModes = toNullProtoMap(this.state.retentionModeByChannel);
          for (let i = 0; i < dms.length; i += 1) {
            const raw = dms[i];
            const normId = String(raw?.channel_id ?? raw?.id ?? "").trim().toLowerCase();
            if (!normId) continue;
            if (Object.hasOwn(raw, "disappearing_ttl_seconds")) {
              try {
                nextRetention[normId] = normalizeDisappearingTtl(raw.disappearing_ttl_seconds);
              } catch {
                nextRetention[normId] = null;
              }
            }
            if (typeof raw?.retention_mode === "string" && raw.retention_mode) {
              nextModes[normId] = raw.retention_mode;
            }
          }
          this.state.retentionTtlByChannel = nextRetention;
          this.state.retentionModeByChannel = nextModes;
        }
      } catch {
        // Non-fatal if DMs list is unavailable.
      }
      if (this.state.federationEnabled) {
        try {
          const peers = await this.api.listFederationPeers();
          if (Array.isArray(peers)) {
            this.state.federationPeers = peers.map(normalizeFederationPeer).filter(Boolean);
          }
        } catch {
          // Non-fatal if peer list is unavailable.
        }
      }
      this.ws.connect();
      await this.refreshHearthStatus();
      if (this._e2ee.ikSigPriv && this.state.activeChannelId) {
        await this._refreshChannelEnvelopesAndMessages(this.state.activeChannelId);
      }
    }
    this.render(RENDER_REGIONS.ALL);
  }

  async logout() {
    this._bumpSessionEpoch();
    const activeCall = this.state.activeDmCall;
    try {
      if (!this.state.demoMode && this.api.getAccessToken()) {
        if (activeCall?.dm_id && typeof this.api.endDmCall === "function") {
          await this.api.endDmCall(activeCall.dm_id, activeCall.call_id).catch(() => {});
        }
        await this.api.logout();
      }
    } catch {
      // Proceed with local wipe regardless of server reachability.
    }
    this._cancelAllP2pTransfers();
    this._clearDmCallState();
    this._stopToyTimerTick();
    this._shell?.virtualList?.resetAll();
    clearMarkdownCache();
    this.ws.disconnect();
    await this.livekit.leave();
    this.api.clearTokens();
    this._zeroE2eeState(this._e2ee);
    if (this._homeE2ee) {
      this._zeroE2eeState(this._homeE2ee);
      this._homeE2ee = null;
    }
    if (this.cache) {
      await this.cache.wipe();
      this.cache = null;
    }
    this.state.user = null;
    this.state.accessToken = null;
    this.state.mfaRequired = false;
    this.state.authUsername = "";
    this.state.avatarDataUrl = null;
    this.state.avatarsByUserId = {};
    this.state.usersById = {};
    this.state.channels = [];
    this.state.activeChannelId = null;
    this.state.friends = [];
    this.state.dms = [];
    this.state.commandsByChannel = {};
    this.state.messagesByChannel = {};
    this.state.toysByChannel = {};
    this.state.toysOpen = false;
    this.state.activeToyTab = "dice_tray";
    this.state.diceDraft = { count: "2", sides: "6", modifier: "0" };
    this.state.turnDraft = { label: "", score: "10" };
    this.state.timerDraftSeconds = "300";
    this.state.groupDraftMemberIds = [];
    this.state.customRooms = [];
    this.state.jukeboxTracksByChannel = {};
    this.state.composerText = "";
    this.state.commandMatches = [];
    this.state.verifyFingerprint = "";
    this.state.verifyError = "";
    this.state.themeImportError = "";
    this.state.sidebarOpen = false;
    this.state.railOpen = false;
    this.state.aiAgentsEnabled = false;
    this.state.aiMemoryModalAgent = null;
    this.state.aiMemoryStatus = {};
    this.state.aiMemoryLoading = {};
    this.state.aiMemoryEvents = [];
    this.state.homeDomain = "";
    this.state.federationEnabled = false;
    this.state.merkleBatchV1Enabled = false;
    this.state.treekemV2Enabled = false;
    this.state.dmFederationPolicy = "peered_only";
    this.state.federationPeers = [];
    this.state.guestMode = false;
    this.state.guestPeer = null;
    this.state.guestEnteredChannelIds = [];
    this.state.guestMinEpochByChannel = {};
    this.state.channelMembersByChannel = {};
    this.state.friendHandleInput = "";
    this._homeSession = null;
    this.state.wsStatus = "closed";
    this.state.campsiteSource = "neighborhood";
    this.state.campsiteView = "map";
    this.state.campsiteRelayUrl = "";
    this.state.campsiteQuery = "";
    this.state.campsiteTag = "";
    this.state.campsiteTheme = "";
    this.state.campsiteMinOpenSeats = "";
    this.state.campsiteCards = [];
    this.state.campsiteEdges = [];
    this.state.campsiteSelectedDomain = "";
    this.state.campsiteLoading = false;
    this.state.campsiteError = "";
    this.state.campsiteTotal = 0;
    this._campsiteCanvas = null;
    this._lastCampsiteNodes = [];
    this.state.call = this.livekit.getState();
    this.state.incomingDmCall = null;
    this.state.activeDmCall = null;
    this.state.dmCallsByDmId = {};
    this.state.p2pTransfers = [];
    this.state.hearthStatus = createEmptyHearthState();
    this.state.sparkDraftNote = "";
    this.state.sparkDraftTtlMinutes = "20";
    this.state.sparkDraftChannelId = "";
    this.state.sparkBusy = false;
    this.state.notificationPrefs = sanitizeNotificationPrefs(DEFAULT_NOTIFICATION_PREFS);
    this.state.pushSubscriptions = [];
    this.state.pushStatus = "idle";
    this.state.pushError = "";
    this.state.unifiedPushDraftUrl = "";
    this.state.vapidPublicKey = "";
    this.state.pushBusy = false;
    this._revokeAllTraceObjectUrls();
    this._revokeAllPreviewObjectUrls();
    if (this.state.verifiedPeerIds instanceof Set) {
      this.state.verifiedPeerIds.clear();
    }
    this.state.lightbox = null;
    this.state.verifyPeerUserId = "";
    this.state.tracesByChannel = {};
    this.state.emberByChannel = {};
    this.state.tracesModalChannelId = "";
    this.state.tracesLoading = false;
    this.state.tracesBusy = false;
    this.state.tracesError = "";
    this.state.traceDraftTitle = "";
    this.state.traceDraftBody = "";
    this.state.traceDraftTtlHours = "168";
    this.state.traceDraftSurfaceId = "default";
    this.state.boothsByChannel = Object.create(null);
    this.state.occupantPosturesByChannel = Object.create(null);
    this.state.bardStateByChannel = Object.create(null);
    this.state.cowatchStateByChannel = Object.create(null);
    this.state.activitiesByUser = Object.create(null);
    this.state.bardListenMode = "room_aux";
    this.state.tablesByChannel = Object.create(null);
    this.state.portalsByChannel = Object.create(null);
    this.state.selectedPortalByChannel = Object.create(null);
    this.state.partiesByChannel = Object.create(null);
    this.state.partyWhisperStatusByChannel = Object.create(null);
    this.state.visitKeysByChannel = Object.create(null);
    this.state.retentionTtlByChannel = Object.create(null);
    this.state.retentionModeByChannel = Object.create(null);
    this._clearPendingDmAcks();
    this.state.rekeyInFlight = false;
    this.state.rekeyChannelId = null;
    this.state.replyToId = null;
    this.state.inboundReachability = "friends_only";
    this.state.contactCards = [];
    this.state.contactCardDraftLabel = "";
    this.state.contactCardDraftMaxUses = "10";
    this.state.contactCardLastUri = "";
    this.state.contactCardLastId = "";
    this.state.contactCardCopied = false;
    this.state.contactCardConfirmRevokeId = "";
    this.state.contactCardError = "";
    this.state.contactCardBusy = false;
    if (this._contactCardCopiedTimer) {
      clearTimeout(this._contactCardCopiedTimer);
      this._contactCardCopiedTimer = null;
    }
    this.state.communityRootError = "";
    this.state.communityIdCopied = false;
    this.state.pinMismatches = [];
    if (this._communityIdCopiedTimer) {
      clearTimeout(this._communityIdCopiedTimer);
      this._communityIdCopiedTimer = null;
    }
    this._resetTabletopRuntime();
    this._pendingWsPosture = null;
    this.state.view = "auth";
    this.state.modal = null;
    this.state.demoMode = false;
    this.state.notice = { kind: "success", text: "Signed out and wiped encrypted local cache." };
    this.render(RENDER_REGIONS.ALL);
  }

  async openVerifyModal(peerUserId = null) {
    this.state.verifyFingerprint = "";
    this.state.verifyError = "";

    const failClosed = (message) => {
      this.state.verifyFingerprint = "";
      this.state.verifyError = message;
      this.state.modal = "verify";
      this.state.notice = { kind: "warning", text: message };
      this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.MODAL);
    };

    const selfId = this.state.user?.id ? String(this.state.user.id) : "";
    let targetPeerId = peerUserId ? String(peerUserId).trim() : "";
    if (!targetPeerId) {
      const activeDm = this.state.dms.find((d) => d.channelId === this.state.activeChannelId);
      if (activeDm && Array.isArray(activeDm.participants)) {
        const peer = activeDm.participants.find((p) => p?.id && String(p.id) !== selfId);
        if (peer?.id) targetPeerId = String(peer.id);
      }
    }
    if (!targetPeerId) {
      const members = this.state.channelMembersByChannel?.[this.state.activeChannelId];
      if (Array.isArray(members)) {
        const peer = members.find((m) => {
          const mid = m?.user_id ?? m?.id;
          return mid && String(mid) !== selfId;
        });
        if (peer) targetPeerId = String(peer.user_id ?? peer.id);
      }
    }

    this.state.verifyPeerUserId = targetPeerId;
    if (this.state.demoMode || !selfId || !targetPeerId || targetPeerId === selfId) {
      failClosed(
        "Safety fingerprint unavailable: select a peer DM or load real post-quantum identity keys first.",
      );
      return;
    }

    const extractActiveIkSigPubBytes = (keysList) => {
      if (!Array.isArray(keysList)) return null;
      const active = keysList.find(
        (k) => k && !k.revoked_at && typeof k.ik_sig_pub === "string" && k.ik_sig_pub.trim().length > 0,
      );
      if (!active) return null;
      try {
        const bytes = fromBase64(active.ik_sig_pub.trim());
        return bytes.byteLength === HYBRID_SIG_PUB_LEN ? bytes : null;
      } catch {
        return null;
      }
    };

    try {
      const [localKeys, peerKeys] = await Promise.all([
        this.api.listUserKeys(selfId),
        this.api.listUserKeys(targetPeerId),
      ]);
      const isValidActiveKey = (k) => {
        if (!k || k.revoked_at || typeof k.ik_sig_pub !== "string" || !k.ik_sig_pub.trim()) return false;
        try {
          return fromBase64(k.ik_sig_pub.trim()).byteLength === HYBRID_SIG_PUB_LEN;
        } catch {
          return false;
        }
      };
      const localActive = Array.isArray(localKeys) ? localKeys.filter(isValidActiveKey) : [];
      const peerActive = Array.isArray(peerKeys) ? peerKeys.filter(isValidActiveKey) : [];
      if (localActive.length === 0 || peerActive.length === 0) {
        failClosed(
          "Safety code unavailable: active identity key missing for you or your peer.",
        );
        return;
      }
      const computeDeviceCode = async (k) => {
        const rawFp = typeof k.fingerprint_sha384 === "string" && k.fingerprint_sha384.trim().length >= 96
          ? k.fingerprint_sha384.trim()
          : await sha384Hex(fromBase64(k.ik_sig_pub.trim()));
        return {
          deviceId: String(k.device_id ?? ""),
          code: formatFingerprint(rawFp, 4, 24),
        };
      };
      const localDevices = await Promise.all(localActive.map(computeDeviceCode));
      const peerDevices = await Promise.all(peerActive.map(computeDeviceCode));
      this.state.verifyFingerprint = peerDevices[0].code;
      this.state.verifyDevices = { peer: peerDevices, local: localDevices };
      this.state.verifyError = "";
      this.state.modal = "verify";
      this.render(RENDER_REGIONS.MODAL);
    } catch (err) {
      failClosed(
        `Safety code unavailable: failed to load peer identity keys (${err?.message || "network error"}).`,
      );
    }
  }

  updateCommandAutocomplete(text) {
    if (text.startsWith("/") && !text.includes(" ")) {
      const prefix = text.toLowerCase();
      this.state.commandMatches = SLASH_COMMANDS.filter((c) => c.name.startsWith(prefix));
    } else {
      this.state.commandMatches = [];
    }
  }

  async submitComposer() {
    const activeChannel = this.state.channels.find((c) => c.id === this.state.activeChannelId) ?? null;
    if (activeChannel?.is_archived === true) {
      this.setNotice("warning", "This channel is archived and read-only.");
      return;
    }
    const raw = this.state.composerText.trim();
    if (!raw) return;

    // Slash commands
    if (raw === "/verify") {
      this.state.composerText = "";
      this.state.commandMatches = [];
      this.render(RENDER_REGIONS.COMPOSER);
      await this.openVerifyModal();
      return;
    }
    if (raw === "/theme") {
      this.state.composerText = "";
      this.state.commandMatches = [];
      this.state.modal = "themes";
      this.render(RENDER_REGIONS.COMPOSER | RENDER_REGIONS.MODAL);
      return;
    }
    if (raw === "/status") {
      const pq = getPqStatus();
      this.state.composerText = "";
      this.state.commandMatches = [];
      this.appendLocalMessage(
        "system",
        true,
        `PQ Provider: **${pq.available ? "ACTIVE" : "UNAVAILABLE (fail-closed)"}** | WSS: \`${this.state.wsStatus}\``,
      );
      this.render(RENDER_REGIONS.COMPOSER);
      return;
    }
    if (raw.startsWith("/poll ")) {
      if (this.state.guestMode) {
        this.setNotice("warning", "Poll creation is disabled while visiting as a guest.");
        return;
      }
      const parts = raw.slice(6).split("|").map((s) => s.trim()).filter(Boolean);
      if (parts.length >= 3) {
        const [question, ...labels] = parts;
        this.state.composerText = "";
        this.state.commandMatches = [];
        this.appendLocalMessage(this.state.user?.username || "you", false, "", {
          poll: {
            id: `poll-${Date.now()}`,
            question,
            options: labels.map((label, idx) => ({ id: `opt-${idx}`, label, votes: 0 })),
            votedOptionId: null,
          },
        });
        this.render(RENDER_REGIONS.COMPOSER);
        return;
      }
    }
    if (raw === "/help") {
      this.state.composerText = "";
      this.state.commandMatches = [];
      this.appendLocalMessage(
        "hearthbot",
        true,
        "Commands: `/help`, `/poll Question | A | B`, `/verify`, `/theme`, `/status`, `/me <action>`",
      );
      this.render(RENDER_REGIONS.COMPOSER);
      return;
    }

    // Refuse plaintext message send to server when PQ provider is absent (fail-closed).
    if (!this.state.demoMode && !isPqAvailable()) {
      this.setNotice(
        "danger",
        "Refusing to send message: ML-KEM-768 / ML-DSA-65 WASM provider is not loaded (fail-closed).",
      );
      return;
    }

    const displayText = raw.startsWith("/me ") ? `*${this.state.user?.username || "you"} ${raw.slice(4)}*` : raw;

    if (!this.state.demoMode && isPqAvailable() && (!this._e2ee.ikSigPriv || !this._e2ee.deviceId)) {
      this.setNotice(
        "danger",
        "Refusing to send message: active post-quantum device identity is not initialized (fail-closed).",
      );
      return;
    }

    if (!this.state.demoMode && this._e2ee.ikSigPriv && this._e2ee.deviceId) {
      const chId = this.state.activeChannelId;
      const isDirect1to1 = this._isDirect1to1Dm(chId);
      const hasActiveRatchet = isDirect1to1 && this._hasActiveDmRatchet(chId);
      const dmRatchet = hasActiveRatchet ? this.getDmRatchet(chId) : null;
      const latest = this._getLatestCek(chId);
      if (!latest && !hasActiveRatchet) {
        this.setNotice(
          "warning",
          "No channel encryption key (CEK) available yet — waiting for PQ key envelope.",
        );
        return;
      }
      try {
        const messageId = generateClientUuid();
        const epochToUse = latest?.epoch ?? 1;
        const isDeniable = Boolean(
          this.state.deniableDmV1Enabled && isDirect1to1 && hasActiveRatchet,
        );
        const envelope = await encryptChannelMessage({
          channelId: chId,
          messageId,
          authorId: this.state.user?.id,
          senderDeviceId: this._e2ee.deviceId,
          epoch: epochToUse,
          replyToId: null,
          payloadObj: { v: 1, kind: "text", body: displayText },
          cek: latest?.cek ?? null,
          ikSigPriv: this._e2ee.ikSigPriv,
          messageType: "default",
          attachmentIds: [],
          deniable: isDeniable,
          pad: true,
          dmRatchet,
        });
        if (hasActiveRatchet) {
          await this._persistDmRatchets();
        }
        const sent = await this.api.sendMessage(chId, envelope);
        const list = this.state.messagesByChannel[chId] ?? [];
        const sentId = String(sent?.id || messageId);
        if (!list.some((m) => m && String(m.id) === sentId)) {
          const now = new Date();
          const hh = String(now.getHours()).padStart(2, "0");
          const mm = String(now.getMinutes()).padStart(2, "0");
          this.state.messagesByChannel = {
            ...this.state.messagesByChannel,
            [chId]: [
              ...list,
              {
                id: sentId,
                channel_id: chId,
                author_id: String(this.state.user?.id || ""),
                sender_device_id: this._e2ee.deviceId,
                epoch: epochToUse,
                author: this.state.user?.username || "you",
                isBot: false,
                time: formatMessageTime(sent?.created_at) || `${hh}:${mm}`,
                text: displayText,
                verified: !isDeniable,
                reactions: [],
              },
            ],
          };
          this.render(RENDER_REGIONS.MESSAGES);
        }
        this.state.composerText = "";
        this.state.commandMatches = [];
        this.render(RENDER_REGIONS.COMPOSER);
      } catch (err) {
        this.setNotice("danger", err?.message || "Failed to send encrypted message.");
      }
      return;
    }

    this.appendLocalMessage(this.state.user?.username || "you", false, displayText);
    if (this.cache) {
      await this.cache.setJson(`msg:${this.state.activeChannelId}:latest`, {
        text: displayText,
        ts: new Date().toISOString(),
      });
    }
    this.state.composerText = "";
    this.state.commandMatches = [];
    this.render(RENDER_REGIONS.COMPOSER);
  }

  async editLiveMessage(channelId, messageId, newBody) {
    const chId = String(channelId || "");
    const msgId = String(messageId || "");
    const body = String(newBody ?? "").trim();
    if (!chId || !msgId) return null;
    const targetChannel = this.state.channels.find((c) => c.id === chId) ?? null;
    if (targetChannel?.is_archived === true) {
      this.setNotice("warning", "Cannot edit message: this channel is archived and read-only.");
      return null;
    }
    if (!body) {
      this.setNotice("warning", "Edited message cannot be empty.");
      return null;
    }
    if (!this._e2ee.ikSigPriv || !this._e2ee.deviceId) {
      this.setNotice("danger", "Cannot edit message: PQ device identity unavailable.");
      return null;
    }
    const existingList = this.state.messagesByChannel[chId] ?? [];
    const existing = existingList.find((m) => m && String(m.id) === msgId);
    const epoch = Number(existing?.epoch ?? this._getLatestCek(chId)?.epoch ?? 0);
    const cek = this._getCek(chId, epoch);
    if (!cek) {
      this.setNotice("warning", "Cannot edit message: CEK for original epoch is unavailable.");
      return null;
    }
    try {
      // Static-CEK edits must stay signed unless routed through an active ratchet.
      const payload = await encryptMessageEdit({
        channelId: chId,
        messageId: msgId,
        authorId: this.state.user?.id,
        senderDeviceId: this._e2ee.deviceId,
        epoch,
        payloadObj: { v: 1, kind: "text", body },
        cek,
        ikSigPriv: this._e2ee.ikSigPriv,
        deniable: false,
        pad: true,
      });
      const updated = await this.api.editMessage(chId, msgId, payload);
      const editedAt = updated?.edited_at || new Date().toISOString();
      if (existing) {
        this.state.messagesByChannel = {
          ...this.state.messagesByChannel,
          [chId]: existingList.map((m) =>
            m && String(m.id) === msgId ? { ...m, text: body, edited_at: editedAt, verified: true } : m,
          ),
        };
        if (chId === this.state.activeChannelId) {
          this.render(RENDER_REGIONS.MESSAGES);
        }
      }
      return updated;
    } catch (err) {
      this.setNotice("danger", err?.message || "Failed to edit encrypted message.");
      return null;
    }
  }

  async deleteLiveMessage(channelId, messageId) {
    const chId = String(channelId || "");
    const msgId = String(messageId || "");
    if (!chId || !msgId) return false;
    await this.api.deleteMessage(chId, msgId);
    const existingList = this.state.messagesByChannel[chId] ?? [];
    if (existingList.some((m) => m && String(m.id) === msgId)) {
      this.state.messagesByChannel = {
        ...this.state.messagesByChannel,
        [chId]: existingList.map((m) =>
          m && String(m.id) === msgId
            ? {
                ...m,
                deleted: true,
                deleted_at: new Date().toISOString(),
                text: "[Message deleted]",
                embed: null,
                poll: null,
                toyEvent: null,
              }
            : m,
        ),
      };
      if (chId === this.state.activeChannelId) {
        this.render(RENDER_REGIONS.MESSAGES);
      }
    }
    return true;
  }

  appendLocalMessage(author, isBot, text, extra = {}) {
    const chId = this.state.activeChannelId;
    const list = this.state.messagesByChannel[chId] ?? [];
    const now = new Date();
    const hh = String(now.getHours()).padStart(2, "0");
    const mm = String(now.getMinutes()).padStart(2, "0");
    list.push({
      id: `m-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      author,
      isBot,
      time: `${hh}:${mm}`,
      text,
      reactions: [],
      ...extra,
    });
    this.state.messagesByChannel[chId] = list;
    this.render(RENDER_REGIONS.MESSAGES);
  }

  async handleAvatarFile(file) {
    if (this.state.guestMode) {
      this.setNotice("warning", "Avatar upload is disabled while visiting a federated server.");
      return;
    }
    try {
      const result = await cropAvatarToCircularData(file);
      const dataUrl = `data:${result.mime};base64,${result.base64}`;
      this.state.avatarDataUrl = dataUrl;
      if (!this.state.demoMode && this.api.getAccessToken()) {
        await this.api.uploadMyAvatar(result.base64);
      }
      this.state.notice = {
        kind: "success",
        text: `Avatar cropped to ${result.width}×${result.height} ${result.mime} (${Math.round(result.sizeBytes / 1024)} KiB, EXIF stripped).`,
      };
      this.render(
        RENDER_REGIONS.BANNERS |
          RENDER_REGIONS.PROFILE_FOOTER |
          RENDER_REGIONS.MESSAGES |
          (this.state.modal === "profile" ? RENDER_REGIONS.MODAL : 0),
      );
    } catch (err) {
      this.setNotice("danger", err?.message || "Avatar processing failed.");
    }
  }

  async joinActiveCall(mode) {
    if (!isPqAvailable()) {
      this.setNotice(
        "warning",
        "PQ provider unavailable — cannot derive SFrame MEK for an E2EE call (fail-closed).",
      );
      return;
    }
    const channelId = this.state.activeChannelId;
    try {
      let joinRes = null;
      if (
        channelId &&
        !this.state.demoMode &&
        this.api?.getAccessToken?.() &&
        typeof this.api?.joinRoom === "function"
      ) {
        joinRes = await this.api.joinRoom(channelId);
        if (joinRes?.room_snapshot) {
          this.applyRoomSnapshot(channelId, joinRes.room_snapshot);
        }
      }
      const res = await this.livekit.join({
        channelId,
        livekitUrl: joinRes?.livekit_url || "",
        token: joinRes?.token || "",
        roomName: joinRes?.room_name || channelId,
        mode,
      });
      if (!res.ok) {
        this.setNotice("warning", formatFederationError(res.message || res));
      }
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Failed to join call."));
    }
  }

  // --- Phase 9.8: DM Calling (1:1 Local, Group DM & Federated 1:1) ---
  _findDmByAnyId(id) {
    if (!id) return null;
    const key = String(id);
    return this.state.dms.find((d) => String(d.id) === key || String(d.channelId) === key) ?? null;
  }

  _isDmMuted(dmId) {
    const dm = this._findDmByAnyId(dmId);
    return Boolean(dm && (dm.muted || dm.is_muted));
  }

  _getLatestDmCekAndEpoch(dmOrChannelId) {
    const dm = this._findDmByAnyId(dmOrChannelId);
    const candidates = new Set([String(dmOrChannelId)]);
    if (dm?.id) candidates.add(String(dm.id));
    if (dm?.channelId) candidates.add(String(dm.channelId));
    for (const id of candidates) {
      const epochMap = this._e2ee.cekKeyring.get(id);
      if (epochMap instanceof Map && epochMap.size > 0) {
        let bestEpoch = 0;
        let bestCek = null;
        for (const [ep, cek] of epochMap.entries()) {
          if (ep > bestEpoch && cek instanceof Uint8Array && cek.byteLength === 32) {
            bestEpoch = ep;
            bestCek = cek;
          }
        }
        if (bestCek) {
          return { channelId: id, epoch: bestEpoch, cek: bestCek };
        }
      }
    }
    return null;
  }

  _clearDmCallState({ dmIds = null } = {}) {
    let removed = false;
    if (!dmIds) {
      if (this.state.incomingDmCall || this.state.activeDmCall || Object.keys(this.state.dmCallsByDmId).length) {
        removed = true;
      }
      this.state.incomingDmCall = null;
      this.state.activeDmCall = null;
      this.state.dmCallsByDmId = {};
      return removed;
    }
    const idSet = dmIds instanceof Set ? dmIds : new Set([String(dmIds)]);
    const nextMap = { ...this.state.dmCallsByDmId };
    for (const k of Object.keys(nextMap)) {
      if (idSet.has(k)) {
        delete nextMap[k];
        removed = true;
      }
    }
    this.state.dmCallsByDmId = nextMap;
    if (this.state.incomingDmCall && idSet.has(String(this.state.incomingDmCall.dm_id))) {
      this.state.incomingDmCall = null;
      removed = true;
    }
    if (this.state.activeDmCall && idSet.has(String(this.state.activeDmCall.dm_id))) {
      this.state.activeDmCall = null;
      removed = true;
    }
    return removed;
  }

  _handleDmCallRingEvent(payload) {
    if (!payload?.dm_id || !payload?.call_id) return;
    const dmId = String(payload.dm_id);
    this.state.dmCallsByDmId = { ...this.state.dmCallsByDmId, [dmId]: payload };
    const selfId = this.state.user?.id ? String(this.state.user.id) : "";
    const isInitiator = Boolean(selfId && String(payload.initiator_id) === selfId);
    if (isInitiator) {
      this.state.activeDmCall = { ...payload, localMode: payload.call_type || "audio" };
      this.render(RENDER_REGIONS.CALL_BAR | RENDER_REGIONS.HEADER);
      return;
    }
    // Respect muted DMs: suppress incoming ring banner while tracking call state.
    if (this._isDmMuted(dmId)) {
      return;
    }
    this.state.incomingDmCall = { ...payload };
    this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.HEADER | RENDER_REGIONS.CALL_BAR);
  }

  _handleDmCallAcceptEvent(payload) {
    if (!payload?.dm_id || !payload?.call_id) return;
    const dmId = String(payload.dm_id);
    this.state.dmCallsByDmId = { ...this.state.dmCallsByDmId, [dmId]: payload };
    const selfId = this.state.user?.id ? String(this.state.user.id) : "";
    const acceptedList = Array.isArray(payload.accepted_user_ids)
      ? payload.accepted_user_ids.map(String)
      : [];
    if (
      this.state.incomingDmCall &&
      String(this.state.incomingDmCall.call_id) === String(payload.call_id) &&
      selfId &&
      acceptedList.includes(selfId)
    ) {
      this.state.incomingDmCall = null;
    }
    if (
      this.state.activeDmCall &&
      String(this.state.activeDmCall.call_id) === String(payload.call_id)
    ) {
      this.state.activeDmCall = { ...this.state.activeDmCall, ...payload, status: "active" };
    }
    this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.CALL_BAR | RENDER_REGIONS.HEADER);
  }

  _handleDmCallDeclineEvent(payload) {
    if (!payload?.dm_id) return;
    const dmId = String(payload.dm_id);
    if (payload.ended !== false) {
      const next = { ...this.state.dmCallsByDmId };
      delete next[dmId];
      this.state.dmCallsByDmId = next;
      if (this.state.incomingDmCall && String(this.state.incomingDmCall.dm_id) === dmId) {
        this.state.incomingDmCall = null;
      }
      if (this.state.activeDmCall && String(this.state.activeDmCall.dm_id) === dmId) {
        this.state.activeDmCall = null;
        if (this.state.call?.connected && String(this.state.call.channelId) === dmId) {
          void this.livekit.leave().catch(() => {});
        }
      }
    } else {
      this.state.dmCallsByDmId = { ...this.state.dmCallsByDmId, [dmId]: payload };
    }
    this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.CALL_BAR | RENDER_REGIONS.HEADER);
  }

  _handleDmCallEndEvent(payload, { isTimeout = false } = {}) {
    if (!payload?.dm_id) return;
    const dmId = String(payload.dm_id);
    if (payload.ended !== false || isTimeout) {
      const next = { ...this.state.dmCallsByDmId };
      delete next[dmId];
      this.state.dmCallsByDmId = next;
      if (this.state.incomingDmCall && String(this.state.incomingDmCall.dm_id) === dmId) {
        this.state.incomingDmCall = null;
      }
      if (this.state.activeDmCall && String(this.state.activeDmCall.dm_id) === dmId) {
        this.state.activeDmCall = null;
        if (this.state.call?.connected && String(this.state.call.channelId) === dmId) {
          void this.livekit.leave().catch(() => {});
        }
      }
      if (isTimeout) {
        this.state.notice = { kind: "warning", text: "DM call timed out (no answer)." };
      }
    } else {
      this.state.dmCallsByDmId = { ...this.state.dmCallsByDmId, [dmId]: payload };
    }
    this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.CALL_BAR | RENDER_REGIONS.HEADER);
  }

  async _joinDmCallMedia(call, mode = "audio", federatedJoin = null) {
    if (!call?.dm_id) return { ok: false, reason: "invalid_call" };
    if (!isPqAvailable()) {
      this.setNotice(
        "warning",
        "PQ provider unavailable — cannot derive SFrame MEK for an E2EE DM call (fail-closed).",
      );
      return { ok: false, reason: "pq_unavailable" };
    }
    const dmId = String(call.dm_id);
    const keyInfo = this._getLatestDmCekAndEpoch(dmId);
    if (!keyInfo) {
      this.setNotice("warning", "DM encryption key (CEK) not loaded yet — cannot start E2EE call.");
      return { ok: false, reason: "missing_cek" };
    }
    let mek = null;
    try {
      mek = await deriveMek(keyInfo.cek, keyInfo.channelId, keyInfo.epoch);
      let joinRes;
      if (federatedJoin?.passport && federatedJoin?.host_api_base_url) {
        const hostBaseUrl = validateFederatedCallHostUrl(
          federatedJoin.host_api_base_url,
          federatedJoin.host_domain,
        );
        const exchanged = await this.api.exchangeGuestPassport(federatedJoin.passport, hostBaseUrl);
        if (!exchanged?.access_token) {
          throw new Error("Remote call passport exchange did not return a guest access token.");
        }
        joinRes = await this.api.joinChannelAtHost(
          hostBaseUrl,
          federatedJoin.dm_id || dmId,
          exchanged.access_token,
          {},
        );
      } else {
        joinRes = await this.api.joinRoom(dmId);
      }
      if (joinRes?.room_snapshot) {
        this.applyRoomSnapshot(dmId, joinRes.room_snapshot);
      }
      const lkRes = await this.livekit.join({
        channelId: dmId,
        livekitUrl: joinRes?.livekit_url || "",
        token: joinRes?.token || "",
        roomName: joinRes?.room_name || dmId,
        mode: mode === "video" ? "video" : "audio",
        sframeKeyBytes: mek,
      });
      if (!lkRes?.ok) {
        this.setNotice("warning", formatFederationError(lkRes?.message || lkRes, "Unable to join DM call media."));
      }
      return lkRes;
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Failed to join DM call media."));
      return { ok: false, reason: "join_failed" };
    } finally {
      if (mek) zeroBytes(mek);
    }
  }

  async startDmCall(dm, callType = "audio") {
    if (!dm?.id || this.state.demoMode || this.state.guestMode) return null;
    const mode = callType === "video" ? "video" : "audio";
    try {
      const call = await this.api.ringDmCall(dm.id, mode);
      if (call?.dm_id) {
        this.state.dmCallsByDmId = { ...this.state.dmCallsByDmId, [String(call.dm_id)]: call };
        this.state.activeDmCall = { ...call, localMode: mode };
        this.render(RENDER_REGIONS.CALL_BAR | RENDER_REGIONS.HEADER);
        await this._joinDmCallMedia(call, mode, null);
      }
      return call;
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Failed to start DM call."));
      return null;
    }
  }

  async acceptDmCall(call = this.state.incomingDmCall, chosenMode = null) {
    if (!call?.dm_id || !call?.call_id) return null;
    const mode = chosenMode === "video" ? "video" : chosenMode === "audio" ? "audio" : (call.call_type === "video" ? "video" : "audio");
    try {
      const res = await this.api.acceptDmCall(call.dm_id, call.call_id);
      const nextCall = res?.call ?? { ...call, status: "active" };
      const fedJoin = res?.federated_join ?? null;
      this.state.incomingDmCall = null;
      this.state.dmCallsByDmId = { ...this.state.dmCallsByDmId, [String(nextCall.dm_id)]: nextCall };
      this.state.activeDmCall = { ...nextCall, localMode: mode, isFederatedJoin: Boolean(fedJoin) };
      this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.CALL_BAR | RENDER_REGIONS.HEADER);
      await this._joinDmCallMedia(nextCall, mode, fedJoin);
      return res;
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Failed to accept DM call."));
      return null;
    }
  }

  async declineDmCall(call = this.state.incomingDmCall, reason = "declined") {
    if (!call?.dm_id || !call?.call_id) return null;
    try {
      const res = await this.api.declineDmCall(call.dm_id, call.call_id, reason);
      const dmId = String(call.dm_id);
      this.state.incomingDmCall = null;
      if (res?.ended !== false) {
        this._clearDmCallState({ dmIds: new Set([dmId]) });
      }
      this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.CALL_BAR | RENDER_REGIONS.HEADER);
      return res;
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Failed to decline DM call."));
      return null;
    }
  }

  async endDmCall(call = this.state.activeDmCall) {
    const target = call ?? this.state.activeDmCall;
    await this.livekit.leave().catch(() => {});
    if (target?.dm_id) {
      const dmId = String(target.dm_id);
      try {
        if (!this.state.demoMode && this.api.getAccessToken()) {
          await this.api.endDmCall(dmId, target.call_id ?? null);
        }
      } catch {
        // Always clean up local call UI even if remote end fails.
      }
      this._clearDmCallState({ dmIds: new Set([dmId]) });
    } else {
      this._clearDmCallState();
    }
    this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.CALL_BAR | RENDER_REGIONS.HEADER);
  }

  // --- Phase 9.8: E2EE WebRTC P2P File Transfers (`campfire-p2p-file-v1`) ---
  _revokeTransferUrl(url) {
    if (url && typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") {
      try {
        URL.revokeObjectURL(url);
      } catch {
        // Ignore revoke errors.
      }
    }
  }

  _upsertP2pTransfer(entry) {
    const idx = this.state.p2pTransfers.findIndex((t) => t.transferId === entry.transferId);
    if (idx >= 0) {
      const prev = this.state.p2pTransfers[idx];
      if (prev.downloadUrl && prev.downloadUrl !== entry.downloadUrl) {
        this._revokeTransferUrl(prev.downloadUrl);
      }
      this.state.p2pTransfers = this.state.p2pTransfers.map((t, i) => (i === idx ? { ...t, ...entry } : t));
    } else {
      this.state.p2pTransfers = [...this.state.p2pTransfers, entry];
    }
    this.render(RENDER_REGIONS.CALL_BAR);
  }

  _updateP2pTransfer(transferId, patch) {
    const id = String(transferId).toLowerCase();
    const idx = this.state.p2pTransfers.findIndex((t) => t.transferId === id);
    if (idx < 0) return;
    const prev = this.state.p2pTransfers[idx];
    if (patch.downloadUrl && prev.downloadUrl && prev.downloadUrl !== patch.downloadUrl) {
      this._revokeTransferUrl(prev.downloadUrl);
    }
    this.state.p2pTransfers = this.state.p2pTransfers.map((t, i) => (i === idx ? { ...t, ...patch } : t));
    this.render(RENDER_REGIONS.CALL_BAR);
  }

  _cancelAllP2pTransfers({ dmIds = null } = {}) {
    const idSet = dmIds ? (dmIds instanceof Set ? dmIds : new Set([String(dmIds)])) : null;
    for (const [txId, ctx] of [...this._p2pSessions.entries()]) {
      if (idSet && !idSet.has(String(ctx.dmId)) && !idSet.has(String(ctx.channelId || ""))) {
        continue;
      }
      try {
        ctx.session?.cancel?.();
      } catch {
        // Ignore cancel errors.
      }
      if (ctx.fileKey) zeroBytes(ctx.fileKey);
      if (ctx.sourceBytes) zeroBytes(ctx.sourceBytes);
      if (ctx.objectUrl) this._revokeTransferUrl(ctx.objectUrl);
      this._p2pSessions.delete(txId);
    }
    if (idSet) {
      this.state.p2pTransfers = this.state.p2pTransfers.filter((t) => {
        const drop = idSet.has(String(t.dmId)) || idSet.has(String(t.channelId || ""));
        if (drop && t.downloadUrl) this._revokeTransferUrl(t.downloadUrl);
        return !drop;
      });
    } else {
      for (const t of this.state.p2pTransfers) {
        if (t.downloadUrl) this._revokeTransferUrl(t.downloadUrl);
      }
      this.state.p2pTransfers = [];
    }
  }

  _findPeerUserIdForDm(dm) {
    if (!dm || dm.is_group) return null;
    const selfId = this.state.user?.id ? String(this.state.user.id) : "";
    const participants = Array.isArray(dm.participants) ? dm.participants : [];
    const peer = participants.find((p) => p?.id && (!selfId || String(p.id) !== selfId));
    return peer?.id ? String(peer.id) : null;
  }

  async _fetchIceServersSafe() {
    if (!this.api || typeof this.api.getIceServers !== "function") return [];
    try {
      const res = await this.api.getIceServers();
      return Array.isArray(res?.ice_servers) ? res.ice_servers : [];
    } catch {
      return [];
    }
  }

  async _sendEncryptedP2pSignal({
    dmId,
    channelId,
    transferId,
    targetUserId,
    targetDeviceId = null,
    signalType,
    epoch,
    payloadObj,
  }) {
    if (!this._e2ee.ikSigPriv || !this._e2ee.deviceId) {
      throw new Error("Local PQ identity key is required to send P2P signals.");
    }
    const selfId = this.state.user?.id ? String(this.state.user.id) : "";
    if (!selfId) throw new Error("Authenticated user identity is required for P2P signaling.");
    const cek = this._getCek(channelId || dmId, epoch) ?? this._getCek(dmId, epoch);
    if (!cek) {
      throw new Error("Missing DM CEK for P2P signaling.");
    }
    const plaintext = utf8Encode(JSON.stringify(payloadObj ?? {}));
    let enc;
    try {
      enc = await encryptP2pSignal({
        cek,
        dmId,
        transferId,
        senderUserId: selfId,
        epoch,
        plaintext,
        senderIkSigPriv: this._e2ee.ikSigPriv,
      });
    } finally {
      zeroBytes(plaintext);
    }
    const body = {
      transfer_id: transferId,
      target_user_id: targetUserId,
      signal_type: signalType,
      epoch,
      sender_device_id: this._e2ee.deviceId,
      nonce: toBase64(enc.nonce),
      ciphertext: toBase64(enc.ciphertext),
      sender_sig: toBase64(enc.senderSig),
    };
    if (targetDeviceId) body.target_device_id = targetDeviceId;
    return this.api.sendP2pSignal(dmId, body);
  }

  async initiateP2pFileTransfer(dm, fileOrMeta) {
    if (!dm?.id || dm.is_group) {
      this.setNotice("warning", "Direct P2P file transfers are only supported in 1:1 DMs.");
      return null;
    }
    const peerUserId = this._findPeerUserIdForDm(dm);
    if (!peerUserId) {
      this.setNotice("warning", "Could not resolve friend peer for direct P2P transfer.");
      return null;
    }
    const keyInfo = this._getLatestDmCekAndEpoch(dm.id);
    if (!keyInfo || !this._e2ee.ikSigPriv || !this._e2ee.deviceId) {
      this.setNotice("warning", "PQ keys / DM CEK not ready for direct P2P transfer.");
      return null;
    }
    let bytes;
    let filename;
    let mime;
    if (fileOrMeta?.bytes instanceof Uint8Array) {
      bytes = fileOrMeta.bytes.slice();
      filename = sanitizeFilename(fileOrMeta.name);
      mime = String(fileOrMeta.type || "application/octet-stream");
    } else if (typeof fileOrMeta?.arrayBuffer === "function") {
      bytes = new Uint8Array(await fileOrMeta.arrayBuffer());
      filename = sanitizeFilename(fileOrMeta.name);
      mime = String(fileOrMeta.type || "application/octet-stream");
    } else {
      throw new Error("Invalid file input for P2P transfer.");
    }
    const transferId = generateClientUuid().toLowerCase();
    const fileKey = await generateAesKeyBytes();
    const expectedSha = await sha384Hex(bytes);
    const iceServers = await this._fetchIceServersSafe();
    const ctx = {
      transferId,
      dmId: String(dm.id),
      channelId: keyInfo.channelId,
      epoch: keyInfo.epoch,
      peerUserId,
      peerDeviceId: null,
      fileKey,
      sourceBytes: bytes,
      sizeBytes: bytes.byteLength,
      filename,
      mime,
      chunkSize: P2P_DEFAULT_CHUNK_SIZE,
      expectedSha384: expectedSha,
      iceServers,
      session: null,
      objectUrl: null,
    };
    ctx.session = new WebRtcP2pSession({
      role: "sender",
      transferId,
      fileKey,
      sizeBytes: bytes.byteLength,
      chunkSize: P2P_DEFAULT_CHUNK_SIZE,
      iceServers,
      RTCPeerConnectionImpl: this._rtcPeerConnectionImpl,
      onIceCandidate: (candidate) => {
        void this._sendEncryptedP2pSignal({
          dmId: ctx.dmId,
          channelId: ctx.channelId,
          transferId,
          targetUserId: ctx.peerUserId,
          targetDeviceId: ctx.peerDeviceId,
          signalType: "ice_candidate",
          epoch: ctx.epoch,
          payloadObj: { candidate },
        }).catch(() => {});
      },
      onProgress: ({ bytesTransferred, totalBytes }) => {
        const pct = totalBytes > 0 ? Math.min(100, Math.round((bytesTransferred / totalBytes) * 100)) : 100;
        this._updateP2pTransfer(transferId, { bytesTransferred, progress: pct });
      },
      onComplete: ({ sha384 }) => {
        if (ctx.fileKey) zeroBytes(ctx.fileKey);
        if (ctx.sourceBytes) zeroBytes(ctx.sourceBytes);
        ctx.sourceBytes = null;
        this._updateP2pTransfer(transferId, { status: "completed", progress: 100, sha384 });
      },
      onError: (err) => {
        if (ctx.fileKey) zeroBytes(ctx.fileKey);
        if (ctx.sourceBytes) zeroBytes(ctx.sourceBytes);
        ctx.sourceBytes = null;
        this._updateP2pTransfer(transferId, {
          status: "error",
          error: err?.message || "Direct P2P transfer failed.",
        });
      },
    });
    this._p2pSessions.set(transferId, ctx);
    this._upsertP2pTransfer({
      transferId,
      dmId: ctx.dmId,
      channelId: ctx.channelId,
      direction: "outgoing",
      filename,
      sizeBytes: bytes.byteLength,
      mime,
      status: "offered",
      bytesTransferred: 0,
      progress: 0,
      privacyNotice: P2P_IP_DISCLOSURE_NOTICE,
      downloadUrl: null,
      error: null,
    });
    try {
      await this._sendEncryptedP2pSignal({
        dmId: ctx.dmId,
        channelId: ctx.channelId,
        transferId,
        targetUserId: ctx.peerUserId,
        signalType: "offer",
        epoch: ctx.epoch,
        payloadObj: {
          transfer_id: transferId,
          filename,
          size_bytes: bytes.byteLength,
          sha384: expectedSha,
          file_key_b64: toBase64(fileKey),
          mime,
          chunk_size: P2P_DEFAULT_CHUNK_SIZE,
        },
      });
    } catch (err) {
      ctx.session.cancel();
      zeroBytes(ctx.fileKey);
      zeroBytes(ctx.sourceBytes);
      ctx.sourceBytes = null;
      this._updateP2pTransfer(transferId, {
        status: "error",
        error: formatFederationError(err, "Failed sending P2P offer."),
      });
    }
    return transferId;
  }

  async acceptP2pTransfer(transferId) {
    const id = String(transferId).toLowerCase();
    const ctx = this._p2pSessions.get(id);
    if (!ctx) return;
    try {
      await this._sendEncryptedP2pSignal({
        dmId: ctx.dmId,
        channelId: ctx.channelId,
        transferId: id,
        targetUserId: ctx.peerUserId,
        targetDeviceId: ctx.peerDeviceId,
        signalType: "accept",
        epoch: ctx.epoch,
        payloadObj: { transfer_id: id },
      });
      this._updateP2pTransfer(id, { status: "connecting" });
    } catch (err) {
      this.cancelP2pTransfer(id, { notifyPeer: false });
      this._updateP2pTransfer(id, {
        status: "error",
        error: formatFederationError(err, "Failed accepting P2P transfer."),
      });
    }
  }

  async declineP2pTransfer(transferId) {
    const id = String(transferId).toLowerCase();
    const ctx = this._p2pSessions.get(id);
    if (ctx) {
      try {
        await this._sendEncryptedP2pSignal({
          dmId: ctx.dmId,
          channelId: ctx.channelId,
          transferId: id,
          targetUserId: ctx.peerUserId,
          targetDeviceId: ctx.peerDeviceId,
          signalType: "decline",
          epoch: ctx.epoch,
          payloadObj: { transfer_id: id },
        });
      } catch {
        // Proceed with local zeroing regardless.
      }
      ctx.session?.cancel?.();
      if (ctx.fileKey) zeroBytes(ctx.fileKey);
      if (ctx.sourceBytes) zeroBytes(ctx.sourceBytes);
      this._p2pSessions.delete(id);
    }
    this._updateP2pTransfer(id, { status: "declined" });
  }

  async cancelP2pTransfer(transferId, { notifyPeer = true } = {}) {
    const id = String(transferId).toLowerCase();
    const ctx = this._p2pSessions.get(id);
    if (ctx) {
      if (notifyPeer && this.api?.getAccessToken?.()) {
        void this._sendEncryptedP2pSignal({
          dmId: ctx.dmId,
          channelId: ctx.channelId,
          transferId: id,
          targetUserId: ctx.peerUserId,
          targetDeviceId: ctx.peerDeviceId,
          signalType: "cancel",
          epoch: ctx.epoch,
          payloadObj: { transfer_id: id },
        }).catch(() => {});
      }
      ctx.session?.cancel?.();
      if (ctx.fileKey) zeroBytes(ctx.fileKey);
      if (ctx.sourceBytes) zeroBytes(ctx.sourceBytes);
      if (ctx.objectUrl) this._revokeTransferUrl(ctx.objectUrl);
      this._p2pSessions.delete(id);
    }
    this._updateP2pTransfer(id, { status: "cancelled" });
  }

  dismissP2pTransfer(transferId) {
    const id = String(transferId).toLowerCase();
    const ctx = this._p2pSessions.get(id);
    if (ctx) {
      ctx.session?.cancel?.();
      if (ctx.fileKey) zeroBytes(ctx.fileKey);
      if (ctx.sourceBytes) zeroBytes(ctx.sourceBytes);
      if (ctx.objectUrl) this._revokeTransferUrl(ctx.objectUrl);
      this._p2pSessions.delete(id);
    }
    const existing = this.state.p2pTransfers.find((t) => t.transferId === id);
    if (existing?.downloadUrl) this._revokeTransferUrl(existing.downloadUrl);
    this.state.p2pTransfers = this.state.p2pTransfers.filter((t) => t.transferId !== id);
    this.render(RENDER_REGIONS.CALL_BAR);
  }

  async _handleIncomingP2pSignal(event) {
    if (!event || typeof event !== "object") return;
    const dmId = event.dm_id ? String(event.dm_id) : "";
    const transferId = event.transfer_id ? String(event.transfer_id).toLowerCase() : "";
    const senderUserId = event.sender_user_id ? String(event.sender_user_id) : "";
    const senderDeviceId = event.sender_device_id ? String(event.sender_device_id) : "";
    const signalType = event.signal_type ? String(event.signal_type) : "";
    const epoch = Number(event.epoch);
    if (!dmId || !transferId || !senderUserId || !senderDeviceId || !signalType || !Number.isInteger(epoch) || epoch < 1) {
      return;
    }
    const selfId = this.state.user?.id ? String(this.state.user.id) : "";
    if (selfId && senderUserId === selfId) return;

    const dm = this._findDmByAnyId(dmId);
    const channelId = dm?.channelId || dmId;
    const cek = this._getCek(channelId, epoch) ?? this._getCek(dmId, epoch);
    const senderEntry = this._e2ee.peerKeysByDeviceId.get(senderDeviceId);
    if (!cek || !senderEntry?.ikSigPub) return;
    if (senderEntry.userId && String(senderEntry.userId) !== senderUserId) return;

    // Fail-closed: decryptP2pSignal verifies Hybrid PQ sender_sig BEFORE AES-256-GCM decrypt.
    let decryptedObj;
    let ptBytes = null;
    try {
      ptBytes = await decryptP2pSignal({
        cek,
        dmId,
        transferId,
        senderUserId,
        epoch,
        nonce: fromBase64(event.nonce || ""),
        ciphertext: fromBase64(event.ciphertext || ""),
        senderSig: fromBase64(event.sender_sig || ""),
        senderIkSigPub: senderEntry.ikSigPub,
      });
      decryptedObj = JSON.parse(utf8Decode(ptBytes));
    } catch {
      this.setNotice("warning", "Rejected invalid or unverified P2P file signaling frame.");
      return;
    } finally {
      if (ptBytes) zeroBytes(ptBytes);
    }

    if (signalType === "offer") {
      if (this._p2pSessions.has(transferId)) {
        return;
      }
      if (
        typeof decryptedObj?.filename !== "string" ||
        !decryptedObj.filename ||
        typeof decryptedObj?.file_key_b64 !== "string" ||
        !decryptedObj.file_key_b64 ||
        typeof decryptedObj?.sha384 !== "string" ||
        !P2P_HEX_SHA384_RE.test(decryptedObj.sha384) ||
        !Number.isInteger(decryptedObj?.size_bytes) ||
        decryptedObj.size_bytes < 0 ||
        decryptedObj.size_bytes > P2P_MAX_INCOMING_SIZE_BYTES
      ) {
        return;
      }
      const rawChunkSize = decryptedObj.chunk_size === undefined ? P2P_DEFAULT_CHUNK_SIZE : decryptedObj.chunk_size;
      if (
        typeof rawChunkSize !== "number" ||
        !Number.isInteger(rawChunkSize) ||
        rawChunkSize < 1 ||
        rawChunkSize > P2P_MAX_CHUNK_SIZE
      ) {
        return;
      }
      let fileKey;
      try {
        fileKey = fromBase64(decryptedObj.file_key_b64);
      } catch {
        return;
      }
      if (fileKey.byteLength !== 32) {
        zeroBytes(fileKey);
        return;
      }
      const iceServers = await this._fetchIceServersSafe();
      if (this._p2pSessions.has(transferId)) {
        zeroBytes(fileKey);
        return;
      }
      const ctx = {
        transferId,
        dmId,
        channelId,
        epoch,
        peerUserId: senderUserId,
        peerDeviceId: senderDeviceId,
        fileKey,
        sourceBytes: null,
        sizeBytes: decryptedObj.size_bytes,
        filename: sanitizeFilename(decryptedObj.filename),
        mime: String(decryptedObj.mime || "application/octet-stream"),
        chunkSize: rawChunkSize,
        expectedSha384: decryptedObj.sha384,
        iceServers,
        session: null,
        objectUrl: null,
      };
      this._p2pSessions.set(transferId, ctx);
      this._upsertP2pTransfer({
        transferId,
        dmId,
        channelId,
        direction: "incoming",
        filename: ctx.filename,
        sizeBytes: ctx.sizeBytes,
        mime: ctx.mime,
        status: "offered",
        bytesTransferred: 0,
        progress: 0,
        privacyNotice: P2P_IP_DISCLOSURE_NOTICE,
        downloadUrl: null,
        error: null,
      });
      return;
    }

    const ctx = this._p2pSessions.get(transferId);
    if (!ctx) return;
    if (ctx.peerUserId !== senderUserId) return;
    if (ctx.peerDeviceId && ctx.peerDeviceId !== senderDeviceId) return;
    if (!ctx.peerDeviceId) ctx.peerDeviceId = senderDeviceId;

    if (signalType === "accept" && ctx.session?.role === "sender") {
      try {
        const sdpOffer = await ctx.session.createOffer();
        await this._sendEncryptedP2pSignal({
          dmId: ctx.dmId,
          channelId: ctx.channelId,
          transferId,
          targetUserId: ctx.peerUserId,
          targetDeviceId: ctx.peerDeviceId,
          signalType: "sdp_offer",
          epoch: ctx.epoch,
          payloadObj: { sdp: sdpOffer },
        });
        this._updateP2pTransfer(transferId, { status: "connecting" });
      } catch (err) {
        await this.cancelP2pTransfer(transferId, { notifyPeer: true });
        this._updateP2pTransfer(transferId, {
          status: "error",
          error: err?.message || "Failed negotiating P2P offer.",
        });
      }
    } else if (signalType === "sdp_offer" && !ctx.session && decryptedObj?.sdp) {
      if (
        !Number.isInteger(ctx.chunkSize) ||
        ctx.chunkSize < 1 ||
        ctx.chunkSize > P2P_MAX_CHUNK_SIZE ||
        !P2P_HEX_SHA384_RE.test(String(ctx.expectedSha384 ?? "")) ||
        !Number.isInteger(ctx.sizeBytes) ||
        ctx.sizeBytes < 0 ||
        ctx.sizeBytes > P2P_MAX_INCOMING_SIZE_BYTES
      ) {
        await this.cancelP2pTransfer(transferId, { notifyPeer: true });
        return;
      }
      ctx.session = new WebRtcP2pSession({
        role: "receiver",
        transferId,
        fileKey: ctx.fileKey,
        sizeBytes: ctx.sizeBytes,
        expectedSha384: ctx.expectedSha384,
        chunkSize: ctx.chunkSize,
        iceServers: ctx.iceServers,
        RTCPeerConnectionImpl: this._rtcPeerConnectionImpl,
        onIceCandidate: (candidate) => {
          void this._sendEncryptedP2pSignal({
            dmId: ctx.dmId,
            channelId: ctx.channelId,
            transferId,
            targetUserId: ctx.peerUserId,
            targetDeviceId: ctx.peerDeviceId,
            signalType: "ice_candidate",
            epoch: ctx.epoch,
            payloadObj: { candidate },
          }).catch(() => {});
        },
        onProgress: ({ bytesTransferred, totalBytes }) => {
          const pct = totalBytes > 0 ? Math.min(100, Math.round((bytesTransferred / totalBytes) * 100)) : 100;
          this._updateP2pTransfer(transferId, {
            status: "transferring",
            bytesTransferred,
            progress: pct,
          });
        },
        onComplete: ({ bytes, sha384 }) => {
          if (ctx.fileKey) zeroBytes(ctx.fileKey);
          let downloadUrl = null;
          if (typeof Blob !== "undefined" && typeof URL !== "undefined" && typeof URL.createObjectURL === "function") {
            const blob = new Blob([bytes], { type: "application/octet-stream" });
            downloadUrl = URL.createObjectURL(blob);
            ctx.objectUrl = downloadUrl;
          }
          this._updateP2pTransfer(transferId, {
            status: "completed",
            progress: 100,
            bytesTransferred: ctx.sizeBytes,
            sha384,
            downloadUrl,
          });
        },
        onError: (err) => {
          if (ctx.fileKey) zeroBytes(ctx.fileKey);
          this._updateP2pTransfer(transferId, {
            status: "error",
            error: err?.message || "Direct P2P receive failed.",
          });
        },
      });
      try {
        const sdpAnswer = await ctx.session.handleOffer(decryptedObj.sdp);
        await this._sendEncryptedP2pSignal({
          dmId: ctx.dmId,
          channelId: ctx.channelId,
          transferId,
          targetUserId: ctx.peerUserId,
          targetDeviceId: ctx.peerDeviceId,
          signalType: "sdp_answer",
          epoch: ctx.epoch,
          payloadObj: { sdp: sdpAnswer },
        });
      } catch (err) {
        await this.cancelP2pTransfer(transferId, { notifyPeer: true });
        this._updateP2pTransfer(transferId, {
          status: "error",
          error: err?.message || "Failed negotiating P2P answer.",
        });
      }
    } else if (signalType === "sdp_answer" && ctx.session?.role === "sender" && decryptedObj?.sdp) {
      try {
        await ctx.session.handleAnswer(decryptedObj.sdp);
        if (ctx.sourceBytes) {
          this._updateP2pTransfer(transferId, { status: "transferring" });
          void ctx.session.sendData(ctx.sourceBytes);
        }
      } catch (err) {
        await this.cancelP2pTransfer(transferId, { notifyPeer: true });
        this._updateP2pTransfer(transferId, {
          status: "error",
          error: err?.message || "Failed applying P2P answer.",
        });
      }
    } else if (signalType === "ice_candidate" && ctx.session && decryptedObj?.candidate) {
      await ctx.session.addIceCandidate(decryptedObj.candidate).catch(() => {});
    } else if (signalType === "decline") {
      ctx.session?.cancel?.();
      if (ctx.fileKey) zeroBytes(ctx.fileKey);
      if (ctx.sourceBytes) zeroBytes(ctx.sourceBytes);
      this._p2pSessions.delete(transferId);
      this._updateP2pTransfer(transferId, { status: "declined" });
    } else if (signalType === "cancel") {
      ctx.session?.cancel?.();
      if (ctx.fileKey) zeroBytes(ctx.fileKey);
      if (ctx.sourceBytes) zeroBytes(ctx.sourceBytes);
      if (ctx.objectUrl) this._revokeTransferUrl(ctx.objectUrl);
      this._p2pSessions.delete(transferId);
      this._updateP2pTransfer(transferId, { status: "cancelled" });
    }
  }

  _revokeAllPreviewObjectUrls() {
    if (this._previewUrlCache && this._previewUrlCache.size > 0) {
      for (const url of this._previewUrlCache.values()) {
        if (typeof url === "string" && url.startsWith("blob:")) {
          this._revokeTransferUrl(url);
        }
      }
      this._previewUrlCache.clear();
    }
    if (this._previewInflight) {
      this._previewInflight.clear();
    }
    if (this._previewFailedIds) {
      this._previewFailedIds.clear();
    }
  }

  _markPreviewFailed(cacheKey) {
    if (!cacheKey || this._destroyed) return;
    if (!(this._previewFailedIds instanceof Set)) {
      this._previewFailedIds = new Set();
    }
    if (this._previewFailedIds.has(cacheKey)) {
      this._previewFailedIds.delete(cacheKey);
    } else if (this._previewFailedIds.size >= PREVIEW_FAILED_CACHE_MAX) {
      const oldest = this._previewFailedIds.values().next().value;
      if (oldest !== undefined) this._previewFailedIds.delete(oldest);
    }
    this._previewFailedIds.add(cacheKey);
  }

  _isPeerVerified(peerUserId) {
    if (!peerUserId || !(this.state.verifiedPeerIds instanceof Set)) return false;
    return this.state.verifiedPeerIds.has(String(peerUserId));
  }

  togglePeerVerified(peerUserId) {
    const pid = String(peerUserId || "").trim();
    if (!pid) return false;
    if (!(this.state.verifiedPeerIds instanceof Set)) {
      this.state.verifiedPeerIds = new Set();
    }
    let next = false;
    if (this.state.verifiedPeerIds.has(pid)) {
      this.state.verifiedPeerIds.delete(pid);
      next = false;
    } else {
      this.state.verifiedPeerIds.add(pid);
      next = true;
    }
    this.render(RENDER_REGIONS.HEADER | RENDER_REGIONS.RIGHT_RAIL | RENDER_REGIONS.MODAL);
    return next;
  }

  openLightbox({ src, alt = "Image preview", filename = "" } = {}) {
    const safeSrc = typeof src === "string" ? src.trim() : "";
    if (!safeSrc || !LIGHTBOX_SRC_ALLOWLIST_RE.test(safeSrc)) return;
    const safeFilename = sanitizeLightboxLabel(filename, 128);
    const safeAlt = sanitizeLightboxLabel(alt, 128) || "Image preview";
    this.state.lightbox = { src: safeSrc, alt: safeAlt, filename: safeFilename };
    this.render(RENDER_REGIONS.MODAL);
  }

  closeLightbox() {
    if (!this.state.lightbox) return;
    this.state.lightbox = null;
    this.render(RENDER_REGIONS.MODAL);
  }

  async loadAttachmentPreview(channelId, attachment) {
    const previewId = attachment?.preview_attachment_id;
    const keyB64 = attachment?.file_key_b64 || attachment?.file_key;
    const nonceB64 = attachment?.preview_nonce_b64;
    const cacheKey = String(attachment?.attachment_id || previewId || "");
    if (!previewId || !keyB64 || !nonceB64 || !cacheKey) return null;
    if (this._previewUrlCache?.has(cacheKey)) {
      return this._previewUrlCache.get(cacheKey);
    }
    if (this._previewFailedIds?.has(cacheKey)) return null;
    if (this._previewInflight?.has(cacheKey)) return null;
    if (typeof this.api?.downloadAttachmentPreview !== "function") return null;
    this._previewInflight.add(cacheKey);
    try {
      const encBuf = await this.api.downloadAttachmentPreview(previewId);
      const encBytes = encBuf instanceof Uint8Array ? encBuf : new Uint8Array(encBuf);
      const fileKey = fromBase64(String(keyB64));
      let raw;
      try {
        const nonce = fromBase64(String(nonceB64));
        const aad = utf8Encode(
          `campfire-att-v1|${String(channelId).trim().toLowerCase()}|${String(previewId).trim().toLowerCase()}|preview`,
        );
        raw = await aesGcmDecrypt(fileKey, nonce, encBytes, aad);
      } finally {
        zeroBytes(fileKey);
      }
      const padV = Number(attachment.preview_pad_v ?? 0);
      if (padV === 1) {
        raw = unpadAttachmentPayload(raw);
      } else if (padV !== 0) {
        throw new Error("Unsupported preview padding version.");
      }
      const expectedSha = String(attachment.preview_sha384_hex ?? "").trim().toLowerCase();
      if (expectedSha) {
        const gotSha = await sha384Hex(raw);
        if (gotSha.toLowerCase() !== expectedSha) {
          throw new Error("Preview integrity verification failed.");
        }
      }
      const mime = detectAllowedImageMime(raw);
      if (!mime || !isSafeAttachmentImage(raw)) {
        this._markPreviewFailed(cacheKey);
        return null;
      }
      let url = null;
      if (
        typeof Blob !== "undefined" &&
        typeof URL !== "undefined" &&
        typeof URL.createObjectURL === "function"
      ) {
        url = URL.createObjectURL(new Blob([raw], { type: mime }));
      } else {
        url = `data:${mime};base64,${toBase64(raw)}`;
      }
      if (this._destroyed) {
        if (url.startsWith("blob:")) this._revokeTransferUrl(url);
        return null;
      }
      this._previewFailedIds?.delete(cacheKey);
      this._previewUrlCache.set(cacheKey, url);
      this.render(RENDER_REGIONS.MESSAGES);
      return url;
    } catch {
      this._markPreviewFailed(cacheKey);
      return null;
    } finally {
      this._previewInflight.delete(cacheKey);
    }
  }

  async uploadAndSendAttachment(file, captionOverride = null) {
    if (!file) return null;
    const chId = this.state.activeChannelId;
    const activeChannel = this.state.channels.find((c) => c.id === chId) ?? null;
    if (activeChannel?.is_archived === true) {
      this.setNotice("warning", "This channel is archived and read-only.");
      return null;
    }
    const maxBytes =
      Number.isFinite(Number(this.state.maxUploadBytes)) && Number(this.state.maxUploadBytes) > 0
        ? Number(this.state.maxUploadBytes)
        : DEFAULT_MAX_UPLOAD_BYTES;
    const fileSize = Number(file.size ?? 0);
    if (fileSize > maxBytes) {
      this.setNotice(
        "warning",
        `File is too large to upload (${formatByteSize(fileSize)} exceeds the ${formatByteSize(maxBytes)} server limit). Try a smaller file or direct P2P transfer.`,
      );
      return null;
    }
    if (!this.state.demoMode && !isPqAvailable()) {
      this.setNotice(
        "danger",
        "Refusing to upload attachment: ML-KEM-768 / ML-DSA-65 WASM provider is not loaded (fail-closed).",
      );
      return null;
    }
    if (!this.state.demoMode && isPqAvailable() && (!this._e2ee.ikSigPriv || !this._e2ee.deviceId)) {
      this.setNotice(
        "danger",
        "Refusing to upload attachment: active post-quantum device identity is not initialized (fail-closed).",
      );
      return null;
    }
    const isDirect1to1 = this._isDirect1to1Dm(chId);
    const hasActiveRatchet = isDirect1to1 && this._hasActiveDmRatchet(chId);
    const dmRatchet = hasActiveRatchet ? this.getDmRatchet(chId) : null;
    const latest = this._getLatestCek(chId);
    if (!latest && !hasActiveRatchet) {
      this.setNotice(
        "warning",
        "No channel encryption key (CEK) available yet — waiting for PQ key envelope.",
      );
      return null;
    }

    const fileKey = await generateAesKeyBytes();
    try {
      const rawBuf = await file.arrayBuffer();
      const rawOrig = rawBuf instanceof Uint8Array ? rawBuf : new Uint8Array(rawBuf);
      const raw = await stripAttachmentImageExif(rawOrig);
      const rawSha = await sha384Hex(raw);
      const padded = padAttachmentPayload(raw);
      const attachmentId = generateClientUuid();
      const nonce = getRandomBytes(12);
      const aad = utf8Encode(
        `campfire-att-v1|${String(chId).trim().toLowerCase()}|${String(attachmentId).trim().toLowerCase()}|file`,
      );
      const enc = await aesGcmEncrypt(fileKey, padded, aad, nonce);
      const uploadFn =
        typeof this.api.uploadAttachment === "function"
          ? (cId, bytes, attId) => this.api.uploadAttachment(cId, bytes, attId)
          : (cId, bytes, attId) => this.api.uploadEncryptedAttachment(cId, bytes, attId);
      const uploaded = await uploadFn(chId, enc.ciphertext, attachmentId);
      const resolvedAttachmentId = normalizeAttachmentUploadId(uploaded, attachmentId);

      let previewId = null;
      let previewNonceB64 = null;
      let previewSha = null;
      let previewPadV = undefined;
      const previewRaw = await createAttachmentPreviewWebp(raw);
      if (previewRaw && typeof this.api.uploadAttachmentPreview === "function") {
        try {
          const pSha = await sha384Hex(previewRaw);
          const pPadded = padAttachmentPayload(previewRaw);
          const pNonce = getRandomBytes(12);
          const pAad = utf8Encode(
            `campfire-att-v1|${String(chId).trim().toLowerCase()}|${String(resolvedAttachmentId).trim().toLowerCase()}|preview`,
          );
          const pEnc = await aesGcmEncrypt(fileKey, pPadded, pAad, pNonce);
          await this.api.uploadAttachmentPreview(resolvedAttachmentId, pEnc.ciphertext);
          previewId = resolvedAttachmentId;
          previewNonceB64 = toBase64(pNonce);
          previewSha = pSha;
          previewPadV = 1;
        } catch (previewErr) {
          console.warn(
            "Attachment preview upload failed; sending attachment without preview.",
            previewErr,
          );
          previewId = null;
          previewNonceB64 = null;
          previewSha = null;
          previewPadV = undefined;
        }
      }

      const safeName =
        String(file.name || "attachment")
          .replace(/[\\/\x00-\x1f\x7f<>:"|?*]+/g, "_")
          .replace(/^\.+/, "")
          .slice(0, 128) || "attachment";

      const attachmentMeta = {
        attachment_id: resolvedAttachmentId,
        filename: safeName,
        mime_type: String(file.type || "application/octet-stream"),
        size_bytes: raw.byteLength,
        ciphertext_byte_size: enc.ciphertext.byteLength,
        file_key_b64: toBase64(fileKey),
        nonce_b64: toBase64(nonce),
        sha384_hex: rawSha,
        pad_v: 1,
        preview_attachment_id: previewId,
        preview_nonce_b64: previewNonceB64,
        preview_sha384_hex: previewSha,
        ...(previewPadV !== undefined ? { preview_pad_v: previewPadV } : {}),
      };

      const caption =
        captionOverride !== null && captionOverride !== undefined
          ? String(captionOverride).trim()
          : this.state.composerText.trim();
      const messageId = generateClientUuid();
      const epochToUse = latest?.epoch ?? 1;
      const isDeniable = Boolean(
        this.state.deniableDmV1Enabled && isDirect1to1 && hasActiveRatchet,
      );
      const envelope = await encryptChannelMessage({
        channelId: chId,
        messageId,
        authorId: this.state.user?.id,
        senderDeviceId: this._e2ee.deviceId,
        epoch: epochToUse,
        replyToId: null,
        payloadObj: {
          v: 1,
          kind: "text",
          body: caption,
          attachments: [attachmentMeta],
        },
        cek: latest?.cek ?? null,
        ikSigPriv: this._e2ee.ikSigPriv,
        messageType: "default",
        attachmentIds: [resolvedAttachmentId],
        deniable: isDeniable,
        pad: true,
        dmRatchet,
      });
      if (hasActiveRatchet) {
        await this._persistDmRatchets();
      }
      const sent = await this.api.sendMessage(chId, envelope);
      const list = this.state.messagesByChannel[chId] ?? [];
      const sentId = String(sent?.id || messageId);
      if (!list.some((m) => m && String(m.id) === sentId)) {
        const now = new Date();
        const hh = String(now.getHours()).padStart(2, "0");
        const mm = String(now.getMinutes()).padStart(2, "0");
        this.state.messagesByChannel = {
          ...this.state.messagesByChannel,
          [chId]: [
            ...list,
            {
              id: sentId,
              channel_id: chId,
              author_id: String(this.state.user?.id || ""),
              sender_device_id: this._e2ee.deviceId,
              epoch: epochToUse,
              author: this.state.user?.username || "you",
              isBot: false,
              time: formatMessageTime(sent?.created_at) || `${hh}:${mm}`,
              text: caption,
              verified: !isDeniable,
              attachments: [attachmentMeta],
              reactions: [],
            },
          ],
        };
        this.render(RENDER_REGIONS.MESSAGES);
      }
      if (captionOverride === null && caption) {
        this.state.composerText = "";
        this.state.commandMatches = [];
        this.render(RENDER_REGIONS.COMPOSER);
      }
      return attachmentMeta;
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Failed to encrypt and upload attachment."));
      return null;
    } finally {
      zeroBytes(fileKey);
    }
  }

  async downloadDmAttachment(channelId, attachment) {
    if (!attachment?.attachment_id) return null;
    try {
      const encBuf = await this.api.downloadAttachment(attachment.attachment_id);
      const encBytes = encBuf instanceof Uint8Array ? encBuf : new Uint8Array(encBuf);
      const keyB64 = attachment.file_key_b64 || attachment.file_key;
      const nonceB64 = attachment.nonce_b64 || attachment.nonce;
      if (!keyB64 || !nonceB64) {
        this.setNotice(
          "warning",
          "Cannot decrypt this attachment here because its key metadata is missing. Open it in Desktop or Pager.",
        );
        return null;
      }
      const fileKey = fromBase64(String(keyB64));
      let raw;
      try {
        const nonce = fromBase64(String(nonceB64));
        const aad = utf8Encode(
          `campfire-att-v1|${String(channelId).trim().toLowerCase()}|${String(attachment.attachment_id).trim().toLowerCase()}|file`,
        );
        raw = await aesGcmDecrypt(fileKey, nonce, encBytes, aad);
      } finally {
        zeroBytes(fileKey);
      }
      const padV = Number(attachment.pad_v ?? 0);
      if (padV === 1) {
        raw = unpadAttachmentPayload(raw);
      } else if (padV !== 0) {
        throw new Error("Unsupported attachment padding version.");
      }
      const expectedSha = String(attachment.sha384_hex ?? attachment.sha384 ?? "").trim().toLowerCase();
      if (expectedSha) {
        const gotSha = await sha384Hex(raw);
        if (gotSha.toLowerCase() !== expectedSha) {
          throw new Error("Attachment integrity verification failed.");
        }
      }
      const safeName = String(attachment.filename || "attachment")
        .replace(/[\\/\x00-\x1f\x7f<>:"|?*]+/g, "_")
        .replace(/^\.+/, "")
        .slice(0, 128) || "attachment";
      if (
        typeof Blob !== "undefined" &&
        typeof URL !== "undefined" &&
        typeof URL.createObjectURL === "function" &&
        typeof document !== "undefined"
      ) {
        const blob = new Blob([raw], { type: "application/octet-stream" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = safeName;
        a.click();
        const revokeTimer = setTimeout(() => this._revokeTransferUrl(url), 1000);
        if (typeof revokeTimer?.unref === "function") revokeTimer.unref();
      }
      return raw;
    } catch (err) {
      this.setNotice("danger", formatFederationError(err, "Failed to decrypt and download attachment."));
      return null;
    }
  }

  setThemePreset(presetId) {
    this.themeState.preset = presetId;
    applyThemeToDocument(presetId, this.themeState);
    saveThemeState(this.themeState);
    this.render(RENDER_REGIONS.MODAL);
  }

  setUiScale(scale) {
    const clamped = Math.min(MAX_UI_SCALE, Math.max(MIN_UI_SCALE, Number(scale) || 1.0));
    this.themeState.uiScale = clamped;
    applyThemeToDocument(this.themeState.preset, this.themeState);
    saveThemeState(this.themeState);
    this.render(RENDER_REGIONS.MODAL);
  }

  importCustomTheme(rawJson) {
    const res = parseCustomThemeJson(rawJson);
    if (!res.ok) {
      this.state.themeImportError = `Invalid theme JSON: ${res.error}`;
      this.render(RENDER_REGIONS.MODAL);
      return;
    }
    const id = `${CUSTOM_PREFIX}${res.slug}`;
    this.themeState.customThemes[id] = { id, slug: res.slug, name: res.name, tokens: res.tokens };
    this.themeState.preset = id;
    this.state.themeImportError = "";
    applyThemeToDocument(id, this.themeState);
    saveThemeState(this.themeState);
    this.render(RENDER_REGIONS.MODAL);
  }

  exportCurrentTheme() {
    const palette = getPalette(this.themeState.preset, this.themeState.customThemes);
    const label =
      this.themeState.customThemes[this.themeState.preset]?.name ||
      PRESET_LABELS[this.themeState.preset] ||
      this.themeState.preset;
    const json = exportThemeJson(label, palette);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${label.toLowerCase().replace(/\s+/g, "_")}.json`;
    a.click();
    const revokeTimer = setTimeout(() => this._revokeTransferUrl(url), 1000);
    if (typeof revokeTimer?.unref === "function") revokeTimer.unref();
  }

  renderGuestBanner() {
    if (!this.state.guestMode || !this.state.guestPeer) return null;
    const homeDomain = sanitizePeerDomain(this.state.guestPeer.homeDomain) || "home";
    const peerDomain = sanitizePeerDomain(this.state.guestPeer.domain) || "remote";
    const community = sanitizeRemoteDisplay(this.state.guestPeer.communityName || peerDomain, 80);
    return el("div", { className: "banner guest", role: "status" }, [
      el("div", { className: "guest-banner-main" }, [
        el("span", { className: "badge visitor" }, [formatVisitorBadge(homeDomain)]),
        el("span", {}, [`Visiting ${community} (${peerDomain})`]),
      ]),
      el(
        "button",
        {
          type: "button",
          className: "primary compact-btn",
          onClick: () => this.returnHome(),
        },
        ["Return Home"],
      ),
    ]);
  }

  renderIncomingDmCallBanner() {
    const call = this.state.incomingDmCall;
    if (!call || this._isDmMuted(call.dm_id)) return null;
    const caller = sanitizeRemoteDisplay(call.initiator_handle || "Friend", 64);
    const kindLabel = call.call_type === "video" ? "Video" : "Voice";
    return el("div", { className: "banner dm-call-ring", role: "alert" }, [
      el("div", { className: "guest-banner-main" }, [
        el("span", { className: "badge live" }, [`Incoming ${kindLabel} Call`]),
        el("span", {}, [`${caller}${call.is_federated ? " (Federated)" : ""}`]),
      ]),
      el("div", { className: "call-bar-actions" }, [
        el(
          "button",
          {
            type: "button",
            className: "primary compact-btn",
            onClick: () => void this.acceptDmCall(call, "audio"),
          },
          ["Accept (Audio)"],
        ),
        el(
          "button",
          {
            type: "button",
            className: "compact-btn",
            onClick: () => void this.acceptDmCall(call, "video"),
          },
          ["Accept (Video)"],
        ),
        el(
          "button",
          {
            type: "button",
            className: "danger compact-btn",
            onClick: () => void this.declineDmCall(call),
          },
          ["Decline"],
        ),
      ]),
    ]);
  }

  _buildPinRecoveryCard(entry) {
    const actionRow =
      entry.step === 1
        ? el("div", { className: "row-inline" }, [
            el(
              "button",
              {
                type: "button",
                className: "primary danger",
                onClick: () => {
                  void this.confirmPinRecovery(entry.pinKey);
                },
              },
              ["Confirm: Replace Saved Key"],
            ),
            el(
              "button",
              {
                type: "button",
                className: "ghost",
                onClick: () => this.cancelPinRecovery(entry.pinKey),
              },
              ["Cancel"],
            ),
          ])
        : el("div", { className: "row-inline" }, [
            el(
              "button",
              {
                type: "button",
                className: "ghost",
                onClick: () => this.beginPinRecovery(entry.pinKey),
              },
              ["Forget Old Pin & Trust New Key"],
            ),
          ]);
    return el("div", { className: "field pin-recovery-card" }, [
      el("div", { className: "muted" }, [
        "New messages and shared keys stay paused until you review both Safety Codes and confirm the two-step replacement.",
      ]),
      el("div", { className: "field" }, [
        el("span", { className: "muted" }, ["Previous Safety Code"]),
        el("div", { className: "fingerprint-box" }, [entry.oldSafetyCode]),
      ]),
      el("div", { className: "field" }, [
        el("span", { className: "muted" }, ["New Safety Code"]),
        el("div", { className: "fingerprint-box" }, [entry.newSafetyCode]),
      ]),
      actionRow,
    ]);
  }

  renderPinMismatchBanner() {
    const list = Array.isArray(this.state.pinMismatches) ? this.state.pinMismatches : [];
    if (list.length === 0) return null;
    const entry = list[0];
    const who =
      entry.kind === "server"
        ? `server ${entry.label}`
        : `${entry.label}'s device`;
    return el("div", { className: "banner danger pin-mismatch-banner", role: "alert" }, [
      el("div", { className: "field" }, [
        el("strong", {}, [
          `Safety key changed for ${who}`,
        ]),
        this._buildPinRecoveryCard(entry),
      ]),
    ]);
  }

  renderNoticeBanner() {
    if (!this.state.notice) return null;
    return el("div", { className: `banner ${this.state.notice.kind}`, role: "status" }, [
      el("span", {}, [this.state.notice.text]),
      el("button", { className: "ghost", onClick: () => this.setNotice(null, "") }, ["Dismiss"]),
    ]);
  }

  renderPqBanner() {
    const pq = getPqStatus();
    if (pq.available) return null;
    return el("div", { className: "banner warning", role: "alert" }, [
      el("span", {}, [
        "PQ Crypto Module Required: ML-KEM-768 / ML-DSA-65 WASM provider is not loaded. Real server E2EE sends fail closed — no classical downgrade.",
      ]),
    ]);
  }

  renderAuthView() {
    const pq = getPqStatus();
    const userInput = el("input", {
      id: "auth-username",
      type: "text",
      placeholder: "username",
      autocomplete: "username",
      value: this.state.authUsername || "",
      required: true,
      onInput: (e) => {
        this.state.authUsername = e.target.value;
      },
    });
    const passInput = el("input", {
      id: "auth-password",
      type: "password",
      placeholder: "passphrase",
      autocomplete: this.state.authMode === "login" ? "current-password" : "new-password",
      required: true,
    });
    const mfaInput = el("input", {
      id: "auth-mfa-code",
      type: "text",
      placeholder: "6-digit TOTP or backup code",
      autocomplete: "one-time-code",
    });
    const mfaField = el("div", { className: this.state.mfaRequired ? "field" : "field hidden" }, [
      el("label", { for: "auth-mfa-code" }, ["MFA Code"]),
      mfaInput,
    ]);
    if (this._shell) {
      this._shell.authRefs = { userInput, passInput, mfaInput, mfaField };
    }

    const form = el(
      "form",
      {
        className: "field",
        onSubmit: async (e) => {
          e.preventDefault();
          const username = userInput.value.trim();
          const password = passInput.value;
          const mfaRaw = mfaInput.value.trim();
          if (!username) return;
          if (!isPqAvailable()) {
            this.setNotice(
              "danger",
              "Cannot establish E2EE session: ML-KEM-768 / ML-DSA-65 browser WASM provider is required. Use Preview UI to inspect the client safely.",
            );
            return;
          }
          if (this.state.authMode === "login") {
            const mfaCompact = mfaRaw.replace(/\s+/g, "");
            const totpCode = /^\d{6}$/.test(mfaCompact) ? mfaCompact : null;
            const backupCode = mfaRaw && !totpCode ? mfaRaw : null;
            await this.loginWithPassword({ username, password, totpCode, backupCode });
            return;
          }
          this.setNotice(
            "warning",
            "Live account registration via web client is not enabled yet. Sign in with an existing account or open Offline Preview.",
          );
        },
      },
      [
        el("div", { className: "field" }, [el("label", { for: "auth-username" }, ["Username"]), userInput]),
        el("div", { className: "field" }, [el("label", { for: "auth-password" }, ["Passphrase"]), passInput]),
        mfaField,
        el("button", { type: "submit", className: "primary" }, [
          this.state.authMode === "login" ? "Sign In (PQ-E2EE)" : "Create Account (PQ-E2EE)",
        ]),
      ],
    );

    return el("div", { className: "auth-screen" }, [
      el("div", { className: "auth-card" }, [
        el("div", { className: "auth-brand" }, [
          el("img", { src: "/icon.svg", alt: "Campfire logo" }),
          el("div", {}, [
            el("h1", {}, ["Campfire Lite"]),
            el("div", { className: "muted" }, ["Fast, private browser chat"]),
          ]),
        ]),
        el("div", { className: pq.available ? "pq-notice ok" : "pq-notice" }, [
          el("strong", {}, [pq.available ? "PQ Provider Ready: " : "Fail-Closed PQ Check: "]),
          pq.available
            ? "ML-KEM-768 + ML-DSA-65 active."
            : "No ML-KEM-768 / ML-DSA-65 WASM module loaded. Live E2EE authentication refuses to downgrade to classical-only cryptography.",
        ]),
        el("div", { className: "auth-tabs" }, [
          el(
            "button",
            {
              type: "button",
              className: this.state.authMode === "login" ? "active" : "",
              onClick: () => {
                this.state.authMode = "login";
                this.render(RENDER_REGIONS.ALL);
              },
            },
            ["Sign In"],
          ),
          el(
            "button",
            {
              type: "button",
              className: this.state.authMode === "register" ? "active" : "",
              onClick: () => {
                this.state.authMode = "register";
                this.render(RENDER_REGIONS.ALL);
              },
            },
            ["Register"],
          ),
        ]),
        form,
        el("div", { className: "row-inline" }, [
          el(
            "button",
            {
              type: "button",
              onClick: () =>
                this.enterWorkspace({
                  user: { id: "demo-user", username: "wanderer", handle: "wanderer@campfire.local" },
                  demoMode: true,
                }),
            },
            ["Open Offline Preview"],
          ),
          el(
            "button",
            {
              type: "button",
              onClick: () => {
                this.state.modal = "themes";
                this.render(RENDER_REGIONS.MODAL);
              },
            },
            ["Themes"],
          ),
        ]),
      ]),
    ]);
  }

  _buildSidebarNavItems() {
    const channelPrefix = (kind) => (kind === "campfire" ? "🔥" : kind === "video" ? "🎥" : "#");
    const isGuest = Boolean(this.state.guestMode);
    const hearth = this.state.hearthStatus ?? createEmptyHearthState();
    const litChannelIds = new Set(
      (Array.isArray(hearth.litChannels) ? hearth.litChannels : []).map((c) => c.channel_id),
    );
    const hasMySpark = Boolean(hearth.mySparkId);
    const hearthCard = !isGuest
      ? el("div", { className: hearth.campfireLit ? "hearth-card lit" : "hearth-card" }, [
          el("div", { className: "hearth-card-head" }, [
            hearth.campfireLit
              ? el("span", { className: "badge hearth-lit" }, ["🔥 Campfire Lit"])
              : el("span", { className: "section-label hearth-label" }, ["Hearth"]),
            hasMySpark
              ? el(
                  "button",
                  {
                    type: "button",
                    className: "compact-btn danger",
                    onClick: () => {
                      void this.extinguishSpark();
                    },
                  },
                  ["Extinguish"],
                )
              : el(
                  "button",
                  {
                    type: "button",
                    className: "compact-btn",
                    onClick: () => this.openSparkModal(),
                  },
                  ["Light a Spark"],
                ),
          ]),
          hearth.activeSparks.length
            ? el(
                "div",
                { className: "hearth-spark-list" },
                hearth.activeSparks.map((s) =>
                  el("div", { className: "hearth-spark-row" }, [
                    el("div", { className: "hearth-spark-title" }, [
                      el("strong", {}, [`✨ ${s.username}`]),
                      el("span", { className: "muted" }, [`${s.eta_minutes ?? s.ttl_minutes}m`]),
                    ]),
                    s.noteVerified && s.decryptedNote
                      ? el("div", { className: "hearth-spark-note" }, [s.decryptedNote])
                      : s.hasEncryptedNote
                        ? el("div", { className: "hearth-spark-note muted" }, ["🔒 Encrypted note"])
                        : null,
                  ]),
                ),
              )
            : el("div", { className: "muted hearth-empty" }, ["No active sparks right now."]),
        ])
      : null;
    return [
      hearthCard,
      el("div", { className: "section-label" }, ["Channels"]),
      ...this.state.channels.map((ch) =>
        el(
          "button",
          {
            className: ch.id === this.state.activeChannelId ? "nav-item active" : "nav-item",
            onClick: () => {
              void this.selectChannel(ch.id);
            },
          },
          [
            el("span", { className: "nav-item-main" }, [
              `${channelPrefix(ch.kind)} ${ch.name}`,
            ]),
            el("span", { className: "row-inline" }, [
              !isGuest && litChannelIds.has(String(ch.id).toLowerCase())
                ? el("span", { className: "badge hearth-lit" }, ["Lit"])
                : null,
              (() => {
                if (isGuest || ch.kind !== "campfire") return null;
                const ember = this._getEmberInfo(ch.id);
                const tier = normalizeEmberTier(ember?.ember_tier);
                if (!tier) return null;
                return el(
                  "span",
                  {
                    className: `badge ember-warmth ember-${tier}`,
                    title: `Ember warmth: ${formatEmberTierLabel(tier)}`,
                  },
                  [formatEmberTierLabel(tier)],
                );
              })(),
              !isGuest && ch.hasBots ? el("span", { className: "badge present" }, ["Bot Present"]) : null,
              ch.is_archived === true ? el("span", { className: "badge archived" }, ["[Archived]"]) : null,
              ch.unread > 0 ? el("span", { className: "badge unread" }, [String(ch.unread)]) : null,
            ]),
          ],
        ),
      ),
      !isGuest
        ? el("div", { className: "section-header" }, [
            el("span", { className: "section-label" }, ["Direct Messages"]),
            el(
              "button",
              {
                type: "button",
                className: "compact-btn",
                onClick: () => {
                  this.state.groupDraftMemberIds = [];
                  this.state.modal = "new_group";
                  this.render(RENDER_REGIONS.MODAL);
                },
              },
              ["New Group"],
            ),
          ])
        : null,
      ...(!isGuest
        ? this.state.dms.map((dm) => {
            const dmDomain = extractHandleDomain(dm.handle);
            const dmIsRemote = !dm.is_group && isRemoteHandle(dm.handle, this.state.homeDomain);
            return el(
              "button",
              {
                className: dm.channelId === this.state.activeChannelId ? "nav-item active" : "nav-item",
                onClick: () => {
                  void this.selectChannel(dm.channelId);
                },
              },
              [
                el("span", { className: "nav-item-main" }, [
                  makeAvatarNode(dm.is_group ? "G" : dm.peer, null, "sm"),
                  sanitizeRemoteDisplay(dm.peer, 64),
                  dmIsRemote ? el("span", { className: "badge visitor" }, [formatVisitorBadge(dmDomain)]) : null,
                ]),
                el("span", { className: "row-inline" }, [
                  dm.is_group
                    ? el("span", { className: "badge" }, [String(dm.memberCount || dm.participants?.length || 0)])
                    : null,
                  dm.unread > 0 ? el("span", { className: "badge unread" }, [String(dm.unread)]) : null,
                ]),
              ],
            );
          })
        : []),
      !isGuest && this.state.federationPeers.length > 0
        ? el("div", { className: "section-label" }, ["Portals"])
        : null,
      ...(!isGuest
        ? this.state.federationPeers.map((peer) => {
            const safeDomain = sanitizePeerDomain(peer.domain);
            const safeCommunity = sanitizeRemoteDisplay(peer.community_name || safeDomain, 80);
            const isPeered = peer.status === "peered";
            return el(
              "button",
              {
                type: "button",
                className: "portal-item",
                disabled: !isPeered,
                onClick: () => {
                  void this.visitPortal(peer);
                },
              },
              [
                el("span", { className: "portal-item-title" }, [
                  el("span", {}, [`🌐 ${safeCommunity}`]),
                  el("span", { className: isPeered ? "badge live" : "badge" }, [
                    isPeered ? "Visit" : "Suspended",
                  ]),
                ]),
                el("span", { className: "portal-item-domain" }, [safeDomain]),
              ],
            );
          })
        : []),
    ];
  }

  _buildProfileFooter() {
    const isGuest = Boolean(this.state.guestMode);
    return el("div", { className: "profile-footer" }, [
      el("div", { className: "profile-info" }, [
        makeAvatarNode(this.state.user?.username, isGuest ? null : this.state.avatarDataUrl),
        el("div", {}, [
          el("div", { className: "profile-name" }, [
            sanitizeRemoteDisplay(this.state.user?.username || "guest", 64),
          ]),
          isGuest && this.state.guestPeer
            ? el("span", { className: "badge visitor" }, [
                formatVisitorBadge(this.state.guestPeer.homeDomain),
              ])
            : el("div", { className: "muted" }, [this.state.demoMode ? "Preview" : this.state.wsStatus]),
        ]),
      ]),
      el("div", { className: "row-inline" }, [
        !isGuest
          ? el(
              "button",
              {
                className: "ghost",
                title: "Profile & Avatar",
                "aria-label": "Profile & Avatar",
                onClick: () => {
                  this.state.modal = "profile";
                  this.render(RENDER_REGIONS.MODAL);
                  void this.refreshNotificationSettings();
                  void this.refreshMfaStatus();
                  void this.loadMyContactCards();
                  void this.loadCommunityRoot();
                },
              },
              ["⚙"],
            )
          : null,
        isGuest
          ? el(
              "button",
              {
                className: "ghost",
                title: "Return Home",
                onClick: () => this.returnHome(),
              },
              ["↩"],
            )
          : el("button", { className: "ghost", title: "Sign out & wipe cache", onClick: () => this.logout() }, ["⎋"]),
      ]),
    ]);
  }

  renderP2pTransferCard(tx) {
    const isTerminal = tx.status === "completed" || tx.status === "error" || tx.status === "declined" || tx.status === "cancelled";
    const pct = Math.min(100, Math.max(0, Number(tx.progress ?? 0)));
    const safeFilename = sanitizeFilename(tx.filename);
    return el("div", { className: `p2p-card ${tx.status}` }, [
      el("div", { className: "p2p-card-head" }, [
        el("span", { className: "p2p-card-title" }, [
          `${tx.direction === "incoming" ? "Incoming" : "Sending"}: ${sanitizeRemoteDisplay(safeFilename, 120)} (${formatByteSize(tx.sizeBytes)})`,
        ]),
        el("span", { className: "badge" }, [tx.status]),
      ]),
      el("div", { className: "p2p-privacy-notice" }, [
        tx.privacyNotice || P2P_IP_DISCLOSURE_NOTICE,
      ]),
      tx.status === "transferring" || tx.status === "connecting" || tx.status === "completed"
        ? el("progress", {
            className: "p2p-progress",
            value: String(pct),
            max: "100",
            "aria-label": `${safeFilename} transfer progress`,
          })
        : null,
      tx.error ? el("div", { className: "muted" }, [String(tx.error)]) : null,
      el("div", { className: "call-bar-actions" }, [
        tx.direction === "incoming" && tx.status === "offered"
          ? el(
              "button",
              {
                type: "button",
                className: "primary compact-btn",
                onClick: () => void this.acceptP2pTransfer(tx.transferId),
              },
              ["Accept"],
            )
          : null,
        tx.direction === "incoming" && tx.status === "offered"
          ? el(
              "button",
              {
                type: "button",
                className: "danger compact-btn",
                onClick: () => void this.declineP2pTransfer(tx.transferId),
              },
              ["Decline"],
            )
          : null,
        !isTerminal
          ? el(
              "button",
              {
                type: "button",
                className: "danger compact-btn",
                onClick: () => void this.cancelP2pTransfer(tx.transferId),
              },
              ["Cancel"],
            )
          : null,
        tx.status === "completed" && tx.downloadUrl
          ? el(
              "a",
              {
                href: tx.downloadUrl,
                download: safeFilename,
                className: "badge live",
              },
              ["Download Verified File"],
            )
          : null,
        isTerminal
          ? el(
              "button",
              {
                type: "button",
                className: "ghost compact-btn",
                onClick: () => this.dismissP2pTransfer(tx.transferId),
              },
              ["Dismiss"],
            )
          : null,
      ]),
    ]);
  }

  renderCallBar() {
    const activeDmCall = this.state.activeDmCall;
    const isConnected = Boolean(this.state.call?.connected);
    const callBar =
      isConnected || activeDmCall
        ? el("div", { className: "call-bar" }, [
            el("span", {}, [
              activeDmCall
                ? `${activeDmCall.status === "ringing" ? "Ringing" : "Active"} DM ${
                    (activeDmCall.localMode || activeDmCall.call_type) === "video" ? "Video" : "Voice"
                  } Call${activeDmCall.isFederatedJoin ? " (Federated)" : ""} · SFrame E2EE`
                : `Active ${this.state.call.mode === "video" ? "2D Video" : "Audio Campfire"} · SFrame E2EE`,
            ]),
            el("div", { className: "call-bar-actions" }, [
              isConnected
                ? el("button", { onClick: () => this.livekit.toggleMute() }, [
                    this.state.call.muted ? "Unmute" : "Mute",
                  ])
                : null,
              isConnected && this.state.call.mode === "video"
                ? el("button", { onClick: () => this.livekit.toggleCamera() }, [
                    this.state.call.cameraEnabled ? "Camera Off" : "Camera On",
                  ])
                : null,
              el(
                "button",
                {
                  className: "danger",
                  onClick: () => (activeDmCall ? void this.endDmCall(activeDmCall) : this.livekit.leave()),
                },
                [activeDmCall ? (activeDmCall.status === "ringing" ? "Cancel Call" : "End Call") : "Leave Call"],
              ),
            ]),
          ])
        : null;

    const transfers = Array.isArray(this.state.p2pTransfers) ? this.state.p2pTransfers : [];
    const transfersNode =
      transfers.length > 0
        ? el(
            "div",
            { className: "p2p-transfers-stack" },
            transfers.map((tx) => this.renderP2pTransferCard(tx)),
          )
        : null;

    if (!callBar && !transfersNode) return null;
    if (callBar && !transfersNode) return callBar;
    if (!callBar && transfersNode) return transfersNode;
    return el("div", {}, [callBar, transfersNode]);
  }

  renderEmbed(embed) {
    const title = embed.title ? clampText(embed.title, MAX_EMBED_TITLE_LEN) : "";
    const description = embed.description ? clampText(embed.description, MAX_EMBED_DESCRIPTION_LEN) : "";
    const fields = Array.isArray(embed.fields) ? embed.fields.slice(0, MAX_EMBED_FIELDS) : [];
    const footerRaw = typeof embed.footer === "string" ? embed.footer : embed.footer?.text;
    const footerText = footerRaw ? clampText(footerRaw, MAX_EMBED_FOOTER_LEN) : "";
    const buttons = Array.isArray(embed.buttons) ? embed.buttons.slice(0, MAX_EMBED_BUTTONS) : [];

    return el("div", { className: "embed-card" }, [
      title ? el("div", { className: "embed-title" }, [title]) : null,
      description ? el("div", {}, [renderMarkdownToFragment(description)]) : null,
      fields.length
        ? el(
            "div",
            { className: "embed-fields" },
            fields.map((f) =>
              el("div", {}, [
                el("div", { className: "embed-field-name" }, [clampText(f?.name, MAX_EMBED_FIELD_NAME_LEN)]),
                el("div", {}, [clampText(f?.value, MAX_EMBED_FIELD_VALUE_LEN)]),
              ]),
            ),
          )
        : null,
      footerText ? el("div", { className: "embed-footer muted" }, [footerText]) : null,
      buttons.length
        ? el(
            "div",
            { className: "embed-buttons" },
            buttons.map((btn) => {
              const label = clampText(btn?.label, MAX_EMBED_BUTTON_LABEL_LEN);
              const buttonId = btn?.id ?? btn?.custom_id ?? "";
              if (btn?.url) {
                const safeHref = sanitizeUrl(btn.url);
                if (!safeHref) return null;
                return el(
                  "a",
                  {
                    href: safeHref,
                    target: "_blank",
                    rel: "noopener noreferrer nofollow",
                    className: "badge",
                    "data-button-id": buttonId || undefined,
                  },
                  [label],
                );
              }
              return el(
                "button",
                {
                  type: "button",
                  "data-button-id": buttonId || undefined,
                  onClick: () => {
                    if (btn?.action === "open_verify") this.openVerifyModal();
                  },
                },
                [label],
              );
            }),
          )
        : null,
    ]);
  }

  renderPoll(poll, channelId = null, messageId = null) {
    const total = poll.options.reduce((acc, o) => acc + o.votes, 0);
    return el("div", { className: "poll-card" }, [
      el("div", { className: "poll-question" }, [poll.question]),
      ...poll.options.map((opt) => {
        const pct = total > 0 ? Math.round((opt.votes / total) * 100) : 0;
        const voted = poll.votedOptionId === opt.id;
        return el(
          "button",
          {
            type: "button",
            className: voted ? "poll-option voted" : "poll-option",
            onClick: () => {
              let livePoll = poll;
              if (channelId && messageId !== null && messageId !== undefined) {
                const liveList = this.state.messagesByChannel[channelId];
                const liveMsg = Array.isArray(liveList)
                  ? liveList.find((item) => item && item.id === messageId)
                  : null;
                if (!liveMsg?.poll) return;
                livePoll = liveMsg.poll;
              }
              const liveOpt = livePoll.options.find((o) => o.id === opt.id);
              if (!liveOpt || livePoll.votedOptionId === liveOpt.id) return;
              if (livePoll.votedOptionId) {
                const prev = livePoll.options.find((o) => o.id === livePoll.votedOptionId);
                if (prev && prev.votes > 0) prev.votes -= 1;
              }
              livePoll.votedOptionId = liveOpt.id;
              liveOpt.votes += 1;
              this.render(RENDER_REGIONS.MESSAGES);
            },
          },
          [
            el("span", {}, [opt.label]),
            el("span", { className: "muted" }, [`${opt.votes} (${pct}%)`]),
          ],
        );
      }),
      el("div", { className: "muted" }, [`${total} vote${total === 1 ? "" : "s"}`]),
    ]);
  }

  _messageRowSig(m, activeChannel) {
    if (!m || typeof m !== "object") return "null";
    const selfName = this.state.user?.username || "";
    const selfMention = selfName ? `@${selfName}` : "";
    const isMention = Boolean(selfMention && m.text?.includes(selfMention));
    const isVisitor = Boolean(m.isGuest || m.is_guest || m.isRemote || m.is_remote);
    const isSelfAuthor = Boolean(!this.state.guestMode && !isVisitor && selfName && m.author === selfName);
    const selfAvatar = isSelfAuthor ? (this.state.avatarDataUrl || "") : "";
    const homeDomain = isVisitor
      ? (m.homeDomain || m.home_domain || extractHandleDomain(m.handle) || "")
      : "";
    const aiAgent = this._resolveAiAgentForMessage(m, activeChannel);
    const aiKey = aiAgent
      ? `${aiAgent.bot_user_id}|${aiAgent.provider_type}|${aiAgent.provider_label}|${aiAgent.display_name}|${aiAgent.username}`
      : "";
    const isToyEvent = m.kind === "toy_event";
    const toySig = isToyEvent && m.toyEvent ? safeSigJson(m.toyEvent) : "";
    const embedSig = m.embed ? safeSigJson(m.embed) : "";
    const pollSig = m.poll
      ? safeSigJson({
          id: m.poll.id,
          q: m.poll.question,
          v: m.poll.votedOptionId,
          o: m.poll.options,
        })
      : "";
    const reactionsSig =
      Array.isArray(m.reactions) && m.reactions.length
        ? m.reactions.map((r) => `${r.emoji}:${r.count}`).join(",")
        : "";
    const attachmentsSig =
      Array.isArray(m.attachments) && m.attachments.length
        ? m.attachments
            .map(
              (a) =>
                `${a.attachment_id}:${a.ciphertext_byte_size}:${a.origin_domain || ""}:${this._previewUrlCache?.get(String(a.attachment_id || a.preview_attachment_id || "")) || ""}`,
            )
            .join(",")
        : "";
    const archivedOrigin = resolveDisplayedArchivedOrigin(m, activeChannel);
    const archivedSig = archivedOrigin
      ? `${archivedOrigin.source}|${archivedOrigin.original_author}|${archivedOrigin.original_author_name}|${archivedOrigin.original_timestamp}|${archivedOrigin.original_message_id}`
      : "";
    const activeBridges = this._getChannelActiveBridges(activeChannel);
    const bridgedAuthor = resolveDisplayedBridgedAuthor(m, activeBridges, {
      knownCampfireHandles: this._getKnownCampfireHandles(),
      localHomeDomain: this.state.homeDomain,
    });
    const bridgeBotId =
      typeof m.author_id === "string" ? m.author_id.trim().toLowerCase() : "";
    const matchedBridge = bridgedAuthor
      ? activeBridges.find((b) => b.bot_user_id.trim().toLowerCase() === bridgeBotId) ?? null
      : null;
    const bridgedSig = bridgedAuthor
      ? `${bridgedAuthor.external_network}|${bridgedAuthor.external_handle}|${bridgedAuthor.display_name}|${bridgedAuthor.external_message_id}|${matchedBridge?.network_label ?? ""}|${matchedBridge?.display_name ?? ""}|${matchedBridge?.username ?? ""}`
      : "";
    const bridgesListSig = activeBridges
      .map((b) => `${b.bot_user_id}:${b.network}:${b.network_label}`)
      .join(",");
    return JSON.stringify([
      m.id ?? "",
      m.author_id ?? "",
      m.edited_at ?? "",
      Boolean(m.deleted),
      m.ok === false,
      m.decryptError ?? "",
      Boolean(m.verified),
      m.text ?? "",
      m.author ?? "",
      m.time ?? "",
      m.kind ?? "",
      Boolean(m.isBot),
      isVisitor,
      homeDomain,
      selfAvatar,
      isMention,
      Boolean(this.state.guestMode),
      aiKey,
      toySig,
      embedSig,
      pollSig,
      reactionsSig,
      attachmentsSig,
      activeChannel?.is_archived === true,
      archivedSig,
      bridgesListSig,
      bridgedSig,
    ]);
  }

  _buildMessageRow(m, activeChannel) {
    const channelId = activeChannel?.id ?? this.state.activeChannelId;
    const msgId = m?.id ?? null;
    const selfMention = this.state.user?.username ? `@${this.state.user.username}` : "";
    const isMention = selfMention && m.text?.includes(selfMention);
    const isVisitor = Boolean(m.isGuest || m.is_guest || m.isRemote || m.is_remote);
    const selfAvatar =
      !this.state.guestMode && !isVisitor && m.author === this.state.user?.username
        ? this.state.avatarDataUrl
        : null;
    const isToyEvent = m.kind === "toy_event";
    const toyValidation = isToyEvent && m.toyEvent ? validateToyEvent(m.toyEvent) : null;
    const aiAgent = this._resolveAiAgentForMessage(m, activeChannel);
    const archivedOrigin = resolveDisplayedArchivedOrigin(m, activeChannel);
    const activeBridges = this._getChannelActiveBridges(activeChannel);
    const bridgedAuthor = resolveDisplayedBridgedAuthor(m, activeBridges, {
      knownCampfireHandles: this._getKnownCampfireHandles(),
      localHomeDomain: this.state.homeDomain,
    });
    const bridgeBotId =
      typeof m.author_id === "string" ? m.author_id.trim().toLowerCase() : "";
    const matchedBridge = bridgedAuthor
      ? activeBridges.find((b) => b.bot_user_id.trim().toLowerCase() === bridgeBotId) ?? null
      : null;
    const bridgedAuthorEl = bridgedAuthor
      ? (() => {
          const networkLabel =
            matchedBridge?.network_label ||
            bridgedAuthor.external_network.charAt(0).toUpperCase() +
              bridgedAuthor.external_network.slice(1);
          const extDisplay = sanitizeRemoteDisplay(bridgedAuthor.display_name, 64);
          const extHandle = sanitizeRemoteDisplay(bridgedAuthor.external_handle, 128);
          const bridgeBotName = matchedBridge
            ? sanitizeRemoteDisplay(
                matchedBridge.display_name || matchedBridge.username || matchedBridge.bot_user_id,
                64,
              )
            : "";
          const tooltipParts = [`Bridged from ${networkLabel}`];
          if (extHandle) {
            tooltipParts.push(extHandle);
          }
          if (bridgeBotName) {
            tooltipParts.push(`via verified bridge bot ${bridgeBotName}`);
          }
          tooltipParts.push("Leaves PQ E2EE boundary");
          const authorLabel =
            extHandle && extHandle !== extDisplay
              ? `${extDisplay} (${extHandle})`
              : extDisplay;
          return [
            el(
              "span",
              {
                className: `badge bridged-author bridged-author-${bridgedAuthor.external_network}`,
                title: tooltipParts.join(" · "),
              },
              [`[Bridged · ${networkLabel}]`],
            ),
            el(
              "span",
              {
                className: "bridged-author-name",
                title: tooltipParts.join(" · "),
              },
              [authorLabel],
            ),
          ];
        })()
      : null;
    const archivedOriginEl = archivedOrigin
      ? (() => {
          const sourceLabel = archivedOrigin.source === "matrix" ? "Matrix" : "Discord";
          const originAuthor = sanitizeRemoteDisplay(
            archivedOrigin.original_author_name || archivedOrigin.original_author || "",
            64,
          );
          const originHandle = sanitizeRemoteDisplay(archivedOrigin.original_author || "", 64);
          const pillLabel = originAuthor
            ? `[Archived · ${sourceLabel}] ${originAuthor}`
            : `[Archived · ${sourceLabel}]`;
          const tooltipParts = [`Imported from ${sourceLabel}`];
          if (originHandle && originHandle !== originAuthor) {
            tooltipParts.push(originHandle);
          }
          if (archivedOrigin.original_timestamp) {
            tooltipParts.push(archivedOrigin.original_timestamp);
          }
          return el(
            "span",
            {
              className: `badge archived-origin archived-origin-${archivedOrigin.source}`,
              title: tooltipParts.join(" · "),
            },
            [pillLabel],
          );
        })()
      : null;
    return el("div", { className: isMention ? "message-row mention" : "message-row" }, [
      makeAvatarNode(m.author, selfAvatar),
      el("div", { className: "message-body" }, [
        el("div", { className: "message-meta" }, [
          el("span", { className: "message-author" }, [sanitizeRemoteDisplay(m.author, 64)]),
          archivedOriginEl,
          ...(bridgedAuthorEl ?? []),
          isVisitor
            ? el("span", { className: "badge visitor" }, [
                formatVisitorBadge(m.homeDomain || m.home_domain || extractHandleDomain(m.handle)),
              ])
            : null,
          aiAgent && !this.state.guestMode
            ? el(
                "span",
                {
                  className: aiAgent.provider_type === "local" ? "badge ai-agent local" : "badge ai-agent",
                  title: formatAiBoundaryTooltip(aiAgent),
                },
                [formatAiMessageBadge(aiAgent)],
              )
            : m.isBot
              ? el("span", { className: "badge bot" }, ["BOT"])
              : null,
          isToyEvent ? el("span", { className: "badge toy" }, ["[Toy]"]) : null,
          m.ok === false || Boolean(m.decryptError)
            ? el(
                "span",
                {
                  className: "badge warning trust-warning",
                  title: "Message verification or decryption failed",
                },
                ["⚠ Unverified"],
              )
            : null,
          el("span", { className: "message-time" }, [m.time]),
        ]),
        m.text ? el("div", { className: "message-text" }, [renderMarkdownToFragment(m.text)]) : null,
        isToyEvent
          ? el("div", { className: "toy-event-card" }, [
              toyValidation?.ok ? summarizeToyEvent(toyValidation.event) : "Unsupported or invalid toy event",
            ])
          : null,
        m.embed ? this.renderEmbed(m.embed) : null,
        m.poll ? this.renderPoll(m.poll, channelId, msgId) : null,
        Array.isArray(m.attachments) && m.attachments.length
          ? el(
              "div",
              { className: "attachments-row" },
              m.attachments.map((att) => {
                const previewCacheKey = String(att.attachment_id || att.preview_attachment_id || "");
                const previewUrl = previewCacheKey ? this._previewUrlCache?.get(previewCacheKey) : null;
                if (
                  !previewUrl &&
                  previewCacheKey &&
                  !this._previewFailedIds?.has(previewCacheKey) &&
                  !this._previewInflight?.has(previewCacheKey) &&
                  att.preview_attachment_id &&
                  att.preview_nonce_b64 &&
                  typeof this.api?.downloadAttachmentPreview === "function"
                ) {
                  void this.loadAttachmentPreview(channelId, att);
                }
                const safePreviewLabel =
                  sanitizeLightboxLabel(att.filename || "image attachment", 128) ||
                  "image attachment";
                const attLabel = att.filename
                  ? `📎 ${sanitizeRemoteDisplay(att.filename, 64)}`
                  : `📎 ${formatByteSize(att.ciphertext_byte_size ?? att.size_bytes ?? 0)}`;
                return el("div", { className: "attachment-chip" }, [
                  previewUrl
                    ? el(
                        "button",
                        {
                          type: "button",
                          className: "attachment-preview-btn",
                          "aria-label": `Open preview of ${safePreviewLabel}`,
                          onClick: () =>
                            this.openLightbox({
                              src: previewUrl,
                              alt: safePreviewLabel,
                              filename: att.filename || "",
                            }),
                        },
                        [
                          el("img", {
                            className: "attachment-preview-img",
                            src: previewUrl,
                            alt: safePreviewLabel,
                          }),
                        ],
                      )
                    : null,
                  el("span", {}, [attLabel]),
                  att.origin_domain
                    ? el("span", { className: "badge visitor" }, [att.origin_domain])
                    : null,
                  el(
                    "button",
                    {
                      type: "button",
                      className: "compact-btn",
                      onClick: () => void this.downloadDmAttachment(channelId, att),
                    },
                    ["Download"],
                  ),
                ]);
              }),
            )
          : null,
        Array.isArray(m.reactions) && m.reactions.length
          ? el(
              "div",
              { className: "reactions-row" },
              m.reactions.map((r) => {
                const emoji = r.emoji;
                return el(
                  "button",
                  {
                    type: "button",
                    className: "reaction-chip",
                    onClick: () => {
                      if (!channelId || msgId === null || msgId === undefined) return;
                      const liveList = this.state.messagesByChannel[channelId];
                      const liveMsg = Array.isArray(liveList)
                        ? liveList.find((item) => item && item.id === msgId)
                        : null;
                      const liveReaction = liveMsg?.reactions?.find(
                        (item) => item && item.emoji === emoji,
                      );
                      if (!liveReaction) return;
                      liveReaction.count += 1;
                      this.render(RENDER_REGIONS.MESSAGES);
                    },
                  },
                  [`${r.emoji} ${r.count}`],
                );
              }),
            )
          : null,
      ]),
    ]);
  }

  renderToysPanel() {
    if (!this.state.toysOpen) {
      if (this._shell) this._shell.toyTimerRefs = null;
      return null;
    }
    const chId = this.state.activeChannelId;
    const toys = this.getChannelToys(chId);
    const activeTab = this.state.activeToyTab;
    if (activeTab !== "timer" && this._shell) {
      this._shell.toyTimerRefs = null;
    }

    const tabs = el("div", { className: "toys-tabs" }, [
      el(
        "button",
        {
          type: "button",
          className: activeTab === "dice_tray" ? "active" : "",
          onClick: () => {
            this.state.activeToyTab = "dice_tray";
            this.render(RENDER_REGIONS.TOYS);
          },
        },
        ["Dice Tray"],
      ),
      el(
        "button",
        {
          type: "button",
          className: activeTab === "turn_tracker" ? "active" : "",
          onClick: () => {
            this.state.activeToyTab = "turn_tracker";
            this.render(RENDER_REGIONS.TOYS);
          },
        },
        ["Turn Tracker"],
      ),
      el(
        "button",
        {
          type: "button",
          className: activeTab === "timer" ? "active" : "",
          onClick: () => {
            this.state.activeToyTab = "timer";
            this.render(RENDER_REGIONS.TOYS);
          },
        },
        ["Timer"],
      ),
    ]);

    let body = null;
    if (activeTab === "dice_tray") {
      const countInput = el("input", {
        type: "number",
        className: "toys-num-input",
        min: String(MIN_DICE_COUNT),
        max: String(MAX_DICE_COUNT),
        value: this.state.diceDraft.count,
        onInput: (e) => {
          this.state.diceDraft.count = e.target.value;
        },
      });
      const sidesInput = el("input", {
        type: "number",
        className: "toys-num-input",
        min: String(MIN_DICE_SIDES),
        max: String(MAX_DICE_SIDES),
        value: this.state.diceDraft.sides,
        onInput: (e) => {
          this.state.diceDraft.sides = e.target.value;
        },
      });
      const modInput = el("input", {
        type: "number",
        className: "toys-num-input",
        min: String(-MAX_DICE_MODIFIER),
        max: String(MAX_DICE_MODIFIER),
        value: this.state.diceDraft.modifier,
        onInput: (e) => {
          this.state.diceDraft.modifier = e.target.value;
        },
      });
      const historyRows = [...toys.diceHistory].reverse();
      body = el("div", { className: "field" }, [
        el(
          "form",
          {
            className: "toys-form-row",
            onSubmit: (e) => {
              e.preventDefault();
              try {
                const event = rollDice({
                  count: Number.parseInt(this.state.diceDraft.count, 10),
                  sides: Number.parseInt(this.state.diceDraft.sides, 10),
                  modifier: Number.parseInt(this.state.diceDraft.modifier || "0", 10),
                });
                this.applyChannelToyEvent(chId, event, { appendMessage: true });
              } catch (err) {
                this.setNotice("warning", err?.message || "Invalid dice parameters.");
              }
            },
          },
          [
            el("div", { className: "field" }, [el("label", {}, [`Dice (${MIN_DICE_COUNT}–${MAX_DICE_COUNT})`]), countInput]),
            el("div", { className: "field" }, [el("label", {}, [`Sides (${MIN_DICE_SIDES}–${MAX_DICE_SIDES})`]), sidesInput]),
            el("div", { className: "field" }, [el("label", {}, ["Modifier"]), modInput]),
            el("button", { type: "submit", className: "primary" }, ["Roll"]),
          ],
        ),
        el("div", { className: "muted" }, [`History (${historyRows.length}/${DICE_HISTORY_CAP}, CSPRNG)`]),
        historyRows.length
          ? el(
              "div",
              { className: "toys-history" },
              historyRows.map((ev) =>
                el("div", { className: "toys-history-row" }, [summarizeToyEvent(ev)]),
              ),
            )
          : el("div", { className: "muted" }, ["No rolls yet."]),
      ]);
    } else if (activeTab === "turn_tracker") {
      const tracker = toys.turnTracker;
      const labelInput = el("input", {
        type: "text",
        className: "toys-label-input",
        maxlength: "64",
        placeholder: "Participant name",
        value: this.state.turnDraft.label,
        onInput: (e) => {
          this.state.turnDraft.label = e.target.value;
        },
      });
      const scoreInput = el("input", {
        type: "number",
        className: "toys-num-input",
        value: this.state.turnDraft.score,
        onInput: (e) => {
          this.state.turnDraft.score = e.target.value;
        },
      });
      body = el("div", { className: "field" }, [
        el(
          "form",
          {
            className: "toys-form-row",
            onSubmit: (e) => {
              e.preventDefault();
              try {
                const ev = buildAddTurnEvent(tracker, {
                  label: this.state.turnDraft.label,
                  score: Number(this.state.turnDraft.score),
                });
                this.state.turnDraft.label = "";
                this.applyChannelToyEvent(chId, ev, { appendMessage: true });
              } catch (err) {
                this.setNotice("warning", err?.message || "Could not add turn entry.");
              }
            },
          },
          [
            el("div", { className: "field" }, [el("label", {}, ["Name"]), labelInput]),
            el("div", { className: "field" }, [el("label", {}, ["Initiative"]), scoreInput]),
            el("button", { type: "submit", className: "primary" }, ["Add"]),
            el(
              "button",
              {
                type: "button",
                disabled: tracker.entries.length === 0,
                onClick: () => {
                  const ev = buildAdvanceTurnEvent(tracker);
                  this.applyChannelToyEvent(chId, ev, { appendMessage: true });
                },
              },
              ["Next Turn"],
            ),
            el(
              "button",
              {
                type: "button",
                className: "danger",
                disabled: tracker.entries.length === 0,
                onClick: () => {
                  const ev = buildClearTurnEvent(tracker);
                  this.applyChannelToyEvent(chId, ev, { appendMessage: true });
                },
              },
              ["Clear"],
            ),
          ],
        ),
        el("div", { className: "muted" }, [
          `Round ${tracker.round} · ${tracker.entries.length}/${TURN_TRACKER_CAP} entries (sorted desc)`,
        ]),
        tracker.entries.length
          ? el(
              "div",
              { className: "turn-list" },
              tracker.entries.map((entry, idx) =>
                el(
                  "div",
                  { className: idx === tracker.activeIndex ? "turn-row active" : "turn-row" },
                  [
                    el("span", {}, [idx === tracker.activeIndex ? `▸ ${entry.label}` : entry.label]),
                    el("span", { className: "badge" }, [String(entry.score)]),
                  ],
                ),
              ),
            )
          : el("div", { className: "muted" }, ["No entries yet."]),
      ]);
    } else {
      const timer = toys.timer;
      const remaining = computeTimerRemainingMs(timer, Date.now());
      const durationInput = el("input", {
        type: "number",
        className: "toys-num-input",
        min: String(TIMER_MIN_MS / 1000),
        max: String(TIMER_MAX_MS / 1000),
        value: this.state.timerDraftSeconds,
        onInput: (e) => {
          this.state.timerDraftSeconds = e.target.value;
        },
      });
      const displayEl = el("span", { className: "timer-display" }, [formatTimerMs(remaining)]);
      const statusBadgeEl = el("span", { className: "badge" }, [timer.status]);
      if (this._shell) {
        this._shell.toyTimerRefs = {
          displayEl,
          statusBadgeEl,
          renderedStatus: timer.status,
          channelId: chId,
        };
      }
      body = el("div", { className: "field" }, [
        el("div", { className: "row-inline" }, [displayEl, statusBadgeEl]),
        el("div", { className: "toys-form-row" }, [
          el("div", { className: "field" }, [el("label", {}, ["Seconds (10–10800)"]), durationInput]),
          el(
            "button",
            {
              type: "button",
              className: "primary",
              onClick: () => {
                try {
                  const sec = Number.parseInt(this.state.timerDraftSeconds, 10);
                  const ev = buildTimerEvent({
                    action: "start",
                    durationMs: sec * 1000,
                    nowMs: Date.now(),
                  });
                  this.applyChannelToyEvent(chId, ev, { appendMessage: true });
                } catch (err) {
                  this.setNotice("warning", err?.message || "Invalid timer duration.");
                }
              },
            },
            ["Start"],
          ),
          timer.status === "running"
            ? el(
                "button",
                {
                  type: "button",
                  onClick: () => {
                    const rem = computeTimerRemainingMs(timer, Date.now());
                    const ev = buildTimerEvent({
                      action: "pause",
                      durationMs: timer.durationMs,
                      remainingMs: rem,
                    });
                    this.applyChannelToyEvent(chId, ev, { appendMessage: false });
                  },
                },
                ["Pause"],
              )
            : timer.status === "paused"
              ? el(
                  "button",
                  {
                    type: "button",
                    onClick: () => {
                      const ev = buildTimerEvent({
                        action: "start",
                        durationMs: timer.durationMs,
                        remainingMs: timer.remainingMs,
                        nowMs: Date.now(),
                      });
                      this.applyChannelToyEvent(chId, ev, { appendMessage: false });
                    },
                  },
                  ["Resume"],
                )
              : null,
          el(
            "button",
            {
              type: "button",
              onClick: () => {
                const ev = buildTimerEvent({
                  action: "reset",
                  durationMs: timer.durationMs,
                });
                this.applyChannelToyEvent(chId, ev, { appendMessage: false });
              },
            },
            ["Reset"],
          ),
        ]),
      ]);
    }

    return el("section", { className: "toys-panel", "aria-label": "Room Toys" }, [
      el("div", { className: "toys-header" }, [
        el("div", { className: "row-inline" }, [
          el("span", { className: "pane-title" }, ["Room Toys"]),
          tabs,
        ]),
        el(
          "button",
          {
            type: "button",
            className: "ghost compact-btn",
            onClick: () => {
              this.state.toysOpen = false;
              this._syncToyTimerTick();
              this.render(RENDER_REGIONS.TOYS | RENDER_REGIONS.HEADER);
            },
          },
          ["✕"],
        ),
      ]),
      body,
    ]);
  }

  renderCommandPopupOnly(host) {
    while (host.firstChild) host.removeChild(host.firstChild);
    if (!this.state.commandMatches.length) return;
    host.appendChild(
      el(
        "div",
        { className: "command-popup", role: "listbox" },
        this.state.commandMatches.map((cmd) =>
          el(
            "button",
            {
              type: "button",
              className: "command-option",
              onClick: () => {
                this.state.composerText = `${cmd.name} `;
                this.state.commandMatches = [];
                this.render(RENDER_REGIONS.COMPOSER);
              },
            },
            [el("strong", {}, [cmd.name]), el("span", { className: "muted" }, [cmd.description])],
          ),
        ),
      ),
    );
  }

  _buildOccupantBadges(channelId, userId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    const uid = String(userId ?? "").trim().toLowerCase();
    if (!uid) return [];
    const badges = [];
    if (chId) {
      const activeBooth = this._getUserActiveBooth(chId, uid);
      if (activeBooth) {
        const boothTooltip = `In PQ E2EE booth: ${activeBooth.booth_id} (epoch ${activeBooth.epoch}) — ${WEB_BOOTH_LIMITATION_NOTE}`;
        badges.push(
          el(
            "span",
            {
              className: "badge booth",
              tabindex: "0",
              role: "note",
              title: boothTooltip,
              "aria-label": boothTooltip,
            },
            ["[PQ E2EE Booth]"],
          ),
        );
      }
      const posture = this._getOccupantPosture(chId, uid);
      if (posture === "listening" || posture === "heads_down") {
        badges.push(
          el(
            "span",
            {
              className: `badge posture-${posture}`,
              title: formatPostureLabel(posture),
            },
            [POSTURE_PILL_LABELS[posture]],
          ),
        );
      }
    }
    const activityBadge = this._buildActivityBadge(uid);
    if (activityBadge) {
      badges.push(activityBadge);
    }
    return badges;
  }

  _buildActivityBadge(userId) {
    const label = formatActivityBadgeText(this._getUserActivity(userId));
    if (!label) return null;
    return el(
      "span",
      {
        className: "badge activity",
        title: label,
      },
      [label],
    );
  }

  _clearPendingDmAcks() {
    if (this._dmAckFlushTimer) {
      clearTimeout(this._dmAckFlushTimer);
      this._dmAckFlushTimer = null;
    }
    if (this._pendingDmAcks instanceof Map) {
      this._pendingDmAcks.clear();
    }
  }

  _queueDmDeliveryAck(channelId, messageId) {
    const chId = String(channelId ?? "").trim();
    const msgId = String(messageId ?? "").trim().toLowerCase();
    if (!chId || !msgId) return;
    if (!(this._pendingDmAcks instanceof Map)) {
      this._pendingDmAcks = new Map();
    }
    let idSet = this._pendingDmAcks.get(chId);
    if (!idSet) {
      idSet = new Set();
      this._pendingDmAcks.set(chId, idSet);
    }
    idSet.add(msgId);
    if (!this._dmAckFlushTimer) {
      this._dmAckFlushTimer = setTimeout(() => {
        void this._flushDmDeliveryAcks();
      }, 50);
    }
  }

  async _flushDmDeliveryAcks() {
    if (this._dmAckFlushTimer) {
      clearTimeout(this._dmAckFlushTimer);
      this._dmAckFlushTimer = null;
    }
    if (!(this._pendingDmAcks instanceof Map) || this._pendingDmAcks.size === 0) {
      return;
    }
    const deviceId = this._e2ee?.deviceId;
    if (!deviceId || typeof this.api?.ackDmMessages !== "function") {
      this._pendingDmAcks.clear();
      return;
    }
    const entries = [...this._pendingDmAcks.entries()];
    this._pendingDmAcks.clear();
    for (const [chId, idSet] of entries) {
      const ids = [...idSet];
      for (let i = 0; i < ids.length; i += 100) {
        const chunk = ids.slice(i, i + 100);
        await this.api.ackDmMessages(chId, chunk, deviceId).catch(() => {});
      }
    }
  }

  _isDirect1to1Dm(channelId) {
    const norm = String(channelId ?? "").trim().toLowerCase();
    if (!norm) return false;
    const dm = (this.state.dms ?? []).find(
      (d) =>
        String(d.channelId ?? d.id ?? "").trim().toLowerCase() === norm ||
        String(d.id ?? "").trim().toLowerCase() === norm,
    );
    return Boolean(dm && !dm.is_group);
  }

  getChannelRetentionMode(channelId) {
    const normChId = String(channelId ?? "").trim().toLowerCase();
    if (!normChId) return "archive";
    const map = this.state.retentionModeByChannel;
    if (map && Object.hasOwn(map, normChId) && typeof map[normChId] === "string") {
      return map[normChId];
    }
    const ttl = this.getChannelRetentionTtl(normChId);
    return ttl !== null ? "disappearing" : "archive";
  }

  getChannelRetentionTtl(channelId) {
    const normChId = String(channelId ?? "").trim().toLowerCase();
    if (!normChId) return null;
    const map = this.state.retentionTtlByChannel;
    if (map && Object.hasOwn(map, normChId)) {
      const val = map[normChId];
      return typeof val === "number" && Number.isInteger(val) ? val : null;
    }
    return null;
  }

  async setRetentionTtl(channelId, rawTtlValue, { isDm = false, retentionMode = null } = {}) {
    const chId = String(channelId ?? "").trim();
    const normChId = chId.toLowerCase();
    if (!normChId || this.state.guestMode) return null;
    const targetMode =
      retentionMode === "delete_on_delivery"
        ? "delete_on_delivery"
        : rawTtlValue === null || rawTtlValue === ""
          ? "archive"
          : "disappearing";
    let ttl = null;
    if (targetMode === "disappearing") {
      try {
        ttl = normalizeDisappearingTtl(rawTtlValue);
      } catch (err) {
        this.setNotice("warning", err?.message || "Invalid disappearing message TTL.");
        return null;
      }
    }
    if (this.state.demoMode) {
      const nextRetention = toNullProtoMap(this.state.retentionTtlByChannel);
      nextRetention[normChId] = ttl;
      this.state.retentionTtlByChannel = nextRetention;
      const nextModes = toNullProtoMap(this.state.retentionModeByChannel);
      nextModes[normChId] = targetMode;
      this.state.retentionModeByChannel = nextModes;
      this.setNotice(
        "success",
        targetMode === "delete_on_delivery"
          ? "Messages will clear from the server after delivery (demo mode)."
          : ttl === null
            ? "History timer turned off (demo mode)."
            : `Messages expire after ${formatDisappearingTtlLabel(ttl)} (demo mode).`,
      );
      this.render(RENDER_REGIONS.HEADER);
      return { channel_id: chId, disappearing_ttl_seconds: ttl, retention_mode: targetMode };
    }
    try {
      const res = isDm
        ? await this.api.setDmRetention(chId, ttl, targetMode)
        : await this.api.setChannelRetention(chId, ttl);
      const resolvedMode =
        typeof res?.retention_mode === "string" && res.retention_mode
          ? res.retention_mode
          : targetMode;
      const resolvedTtl =
        resolvedMode === "disappearing"
          ? (res && Object.hasOwn(res, "disappearing_ttl_seconds")
              ? normalizeDisappearingTtl(res.disappearing_ttl_seconds)
              : ttl)
          : null;
      const nextRetention = toNullProtoMap(this.state.retentionTtlByChannel);
      nextRetention[normChId] = resolvedTtl;
      this.state.retentionTtlByChannel = nextRetention;
      const nextModes = toNullProtoMap(this.state.retentionModeByChannel);
      nextModes[normChId] = resolvedMode;
      this.state.retentionModeByChannel = nextModes;
      this.state.dms = this.state.dms.map((d) =>
        String(d.channelId ?? d.id ?? "").toLowerCase() === normChId
          ? { ...d, disappearing_ttl_seconds: resolvedTtl, retention_mode: resolvedMode }
          : d,
      );
      this.setNotice(
        "success",
        resolvedMode === "delete_on_delivery"
          ? "Messages are now cleared from the server as soon as your devices receive them."
          : resolvedTtl === null
            ? "History timer turned off."
            : `Messages expire after ${formatDisappearingTtlLabel(resolvedTtl)}.`,
      );
      this.render(RENDER_REGIONS.HEADER);
      return res ?? { channel_id: chId, disappearing_ttl_seconds: resolvedTtl, retention_mode: resolvedMode };
    } catch (err) {
      if (err?.status === 403) {
        this.setNotice(
          "warning",
          isDm
            ? "Only DM participants can change disappearing message settings."
            : "Only server staff can change disappearing message settings.",
        );
      } else {
        this.setNotice("warning", err?.message || "Failed to update message history settings.");
      }
      this.render(RENDER_REGIONS.HEADER);
      return null;
    }
  }

  async purgeExpiredMessagesFromCache(channelId, messageIds = []) {
    if (!this.cache) return { removedKeys: 0, updatedKeys: 0 };
    const rawChId = String(channelId ?? "").trim();
    const normChId = rawChId.toLowerCase();
    const ids = (Array.isArray(messageIds) ? messageIds : [])
      .map((id) => String(id ?? "").trim())
      .filter(Boolean);
    if (!normChId || ids.length === 0) return { removedKeys: 0, updatedKeys: 0 };
    const expiredSet = new Set(ids.map((id) => id.toLowerCase()));
    let removedKeys = 0;
    let updatedKeys = 0;
    const handledKeys = new Set();

    const safeDelete = async (key) => {
      if (handledKeys.has(key)) return;
      handledKeys.add(key);
      try {
        await this.cache.delete(key);
        removedKeys += 1;
      } catch {
        // Cache may already be wiped or entry absent.
      }
    };

    const scrubEntry = async (key) => {
      if (handledKeys.has(key)) return;
      handledKeys.add(key);
      try {
        const value = await this.cache.getJson(key);
        if (value === null || value === undefined) return;
        if (Array.isArray(value)) {
          const filtered = value.filter((item) => {
            if (!item || typeof item !== "object") return true;
            const itemId = String(item.id ?? item.message_id ?? "").trim().toLowerCase();
            return !itemId || !expiredSet.has(itemId);
          });
          if (filtered.length === 0) {
            await this.cache.delete(key);
            removedKeys += 1;
          } else if (filtered.length !== value.length) {
            await this.cache.setJson(key, filtered);
            updatedKeys += 1;
          }
          return;
        }
        if (typeof value === "object") {
          const entryMsgId = String(value.id ?? value.message_id ?? "").trim().toLowerCase();
          if (entryMsgId && expiredSet.has(entryMsgId)) {
            await this.cache.delete(key);
            removedKeys += 1;
            return;
          }
          if (key.endsWith(":latest") && !entryMsgId) {
            await this.cache.delete(key);
            removedKeys += 1;
            return;
          }
          if (Object.hasOwn(value, "entries") && Array.isArray(value.entries)) {
            const filteredEntries = value.entries.filter((item) => {
              if (!item || typeof item !== "object") return true;
              const itemId = String(item.id ?? item.message_id ?? "").trim().toLowerCase();
              return !itemId || !expiredSet.has(itemId);
            });
            if (filteredEntries.length !== value.entries.length) {
              await this.cache.setJson(key, { ...value, entries: filteredEntries });
              updatedKeys += 1;
            }
          }
        }
      } catch {
        // Ignore individual unreadable/wiped cache entries during shredding.
      }
    };

    const candidateChIds = rawChId === normChId ? [rawChId] : [rawChId, normChId];
    for (const cId of candidateChIds) {
      for (const mId of ids) {
        await safeDelete(`msg:${cId}:${mId}`);
        const normMId = mId.toLowerCase();
        if (normMId !== mId) {
          await safeDelete(`msg:${cId}:${normMId}`);
        }
      }
      await scrubEntry(`msg:${cId}:latest`);
      await scrubEntry(`messages:${cId}`);
      await scrubEntry(`search:${cId}`);
    }

    if (typeof this.cache.listKeys === "function") {
      try {
        const allKeys = await this.cache.listKeys();
        for (const key of allKeys) {
          const keyLower = key.toLowerCase();
          if (
            keyLower.startsWith(`msg:${normChId}:`) ||
            keyLower.startsWith(`messages:${normChId}`) ||
            keyLower.startsWith(`search:${normChId}`)
          ) {
            const suffix = keyLower.startsWith(`msg:${normChId}:`)
              ? keyLower.slice(`msg:${normChId}:`.length)
              : "";
            if (suffix && expiredSet.has(suffix)) {
              await safeDelete(key);
            } else {
              await scrubEntry(key);
            }
          }
        }
      } catch {
        // Cache may already be wiped.
      }
    }

    return { removedKeys, updatedKeys };
  }

  async rekeyActiveSession(channelId) {
    const chId = String(channelId ?? "").trim();
    if (!chId || this.state.guestMode) return null;
    if (this.state.rekeyInFlight) return null;
    if (this.state.demoMode) {
      this.setNotice("success", "Session re-key requested (demo mode).");
      return { ok: true, demo: true };
    }
    if (!this._e2ee?.deviceId || !this._e2ee?.ikSigPriv) {
      this.setNotice("warning", "Cannot re-key session: active post-quantum device identity unavailable.");
      return null;
    }
    const ch = this.state.channels.find((c) => c.id === chId) ?? null;
    const dm = this.state.dms.find((d) => d.channelId === chId) ?? null;
    const currentEpoch = Number(ch?.epoch ?? dm?.epoch ?? 1);
    const nextEpoch = Number.isFinite(currentEpoch) && currentEpoch >= 1 ? currentEpoch + 1 : 2;
    this.state.rekeyInFlight = true;
    this.state.rekeyChannelId = chId;
    this.render(RENDER_REGIONS.HEADER);
    let cek = null;
    try {
      cek = await generateAesKeyBytes();
      await this.api.createChannelEpoch(chId, {
        epoch: nextEpoch,
        sender_device_id: this._e2ee.deviceId,
        rotation_reason: "manual",
      });
      await this.wrapAndUploadCekForChannel(chId, nextEpoch, cek);
      this._setCek(chId, nextEpoch, cek);
      this.state.channels = this.state.channels.map((c) =>
        c.id === chId ? { ...c, epoch: nextEpoch } : c,
      );
      this.state.dms = this.state.dms.map((d) =>
        d.channelId === chId ? { ...d, epoch: nextEpoch } : d,
      );
      this.setNotice("success", `Session re-keyed to epoch ${nextEpoch}.`);
      return { ok: true, epoch: nextEpoch };
    } catch (err) {
      if (err?.status === 403) {
        this.setNotice("warning", "Only staff or DM participants can trigger a manual session re-key.");
      } else if (err?.status === 409) {
        this.setNotice("warning", "Session epoch already rotated — refresh to fetch the latest key.");
      } else {
        this.setNotice("danger", err?.message || "Failed to re-key session.");
      }
      return null;
    } finally {
      if (cek) zeroBytes(cek);
      this.state.rekeyInFlight = false;
      this.state.rekeyChannelId = null;
      this.render(RENDER_REGIONS.HEADER);
    }
  }

  _buildRetentionControl(channelId, isDm) {
    const isDirect1to1Dm = isDm && this._isDirect1to1Dm(channelId);
    const currentTtl = this.getChannelRetentionTtl(channelId);
    const currentMode = this.getChannelRetentionMode(channelId);
    const canDeleteOnDelivery =
      isDirect1to1Dm &&
      (Boolean(this.state.dmDeleteOnDeliveryEnabled) || currentMode === "delete_on_delivery");
    const selectValue =
      isDirect1to1Dm && currentMode === "delete_on_delivery"
        ? "delete_on_delivery"
        : currentTtl === null
          ? ""
          : String(currentTtl);
    const tooltip = isDirect1to1Dm
      ? canDeleteOnDelivery
        ? "Choose how long new messages stay on the server. After delivery removes server copies once delivered to your devices and theirs; your device keeps its local copy."
        : "Choose how long new messages stay on the server."
      : "New messages expire after the timer. Existing history stays. Recipients can still screenshot or save before expiry.";
    const options = isDirect1to1Dm
      ? [
          { value: "", label: "Keep" },
          ...(canDeleteOnDelivery ? [{ value: "delete_on_delivery", label: "After delivery" }] : []),
          ...DISAPPEARING_TTL_OPTIONS.filter((opt) => opt.value !== null).map((opt) => ({
            value: String(opt.value),
            label: opt.label,
          })),
        ]
      : DISAPPEARING_TTL_OPTIONS.map((opt) => ({
          value: opt.value === null ? "" : String(opt.value),
          label: opt.label,
        }));
    const selectEl = el(
      "select",
      {
        className: "retention-select",
        title: tooltip,
        "aria-label": isDirect1to1Dm ? "Message history" : "Disappearing message timer",
        value: selectValue,
        onChange: (e) => {
          const raw = e?.target?.value ?? "";
          if (raw === "delete_on_delivery") {
            void this.setRetentionTtl(channelId, null, {
              isDm,
              retentionMode: "delete_on_delivery",
            });
          } else {
            void this.setRetentionTtl(channelId, raw === "" ? null : Number(raw), {
              isDm,
              retentionMode: raw === "" ? "archive" : "disappearing",
            });
          }
        },
      },
      options.map((opt) =>
        el(
          "option",
          {
            value: opt.value,
            selected: opt.value === selectValue,
          },
          [opt.label],
        ),
      ),
    );
    selectEl.value = selectValue;
    const isActive = currentTtl !== null || (isDirect1to1Dm && currentMode === "delete_on_delivery");
    return el("label", { className: "retention-control", title: tooltip }, [
      el(
        "span",
        {
          className: isActive ? "retention-label active" : "retention-label",
        },
        [isDirect1to1Dm ? "History" : "Timer"],
      ),
      selectEl,
    ]);
  }

  _buildPostureSelector(channelId) {
    const normChId = String(channelId ?? "").trim().toLowerCase();
    const myUid = String(this.state.user?.id ?? "").trim().toLowerCase();
    const currentPosture = this._getOccupantPosture(normChId, myUid);
    const options = [
      { value: "open", label: "Open to Chat" },
      { value: "listening", label: "Listening" },
      { value: "heads_down", label: "Heads-Down" },
    ];
    return el(
      "div",
      {
        className: "posture-selector",
        role: "group",
        "aria-label": "Presence posture",
      },
      options.map((opt) => {
        const active = currentPosture === opt.value;
        return el(
          "button",
          {
            type: "button",
            className: active
              ? `posture-btn active posture-${opt.value}`
              : `posture-btn posture-${opt.value}`,
            "aria-pressed": active ? "true" : "false",
            title: formatPostureLabel(opt.value),
            onClick: () => void this.setRoomPosture(channelId, opt.value),
          },
          [opt.label],
        );
      }),
    );
  }

  _buildRightRailListItems() {
    const isGuest = Boolean(this.state.guestMode);
    const activeChId = String(this.state.activeChannelId ?? "").trim().toLowerCase();
    const activeMembers = Array.isArray(this.state.channelMembersByChannel[this.state.activeChannelId])
      ? this.state.channelMembersByChannel[this.state.activeChannelId]
      : [];
    return [
      ...(!isGuest
        ? this.state.friends.map((f) => {
            const handle = formatCanonicalHandle(
              f.handle || f.username,
              f.home_domain || this.state.homeDomain,
            );
            const fDomain = sanitizePeerDomain(f.home_domain || extractHandleDomain(handle));
            const fIsRemote = Boolean(f.is_remote || f.isRemote || isRemoteHandle(handle, this.state.homeDomain));
            const occBadges = this._buildOccupantBadges(activeChId, f.id || f.user_id);
            return el("div", { className: "nav-item" }, [
              el("span", { className: "nav-item-main" }, [
                makeAvatarNode(f.username, null, "sm"),
                el("span", { className: "member-item-meta" }, [
                  el("span", { className: "row-inline" }, [
                    sanitizeRemoteDisplay(f.username, 64),
                    fIsRemote && fDomain
                      ? el("span", { className: "badge visitor" }, [formatVisitorBadge(fDomain)])
                      : null,
                    this._isPeerVerified(f.id || f.user_id)
                      ? el("span", { className: "badge live trust-verified", title: "Safety code verified" }, ["✓ Verified"])
                      : null,
                    f.isBot ? el("span", { className: "badge bot" }, ["BOT"]) : null,
                    ...occBadges,
                  ]),
                  fIsRemote ? el("span", { className: "member-handle" }, [handle]) : null,
                ]),
              ]),
              el("span", { className: "row-inline" }, [
                !f.isBot && f.status === "accepted"
                  ? el(
                      "button",
                      {
                        type: "button",
                        className: "compact-btn",
                        title: `Message ${handle}`,
                        onClick: () => void this.startDmWithFriend(f),
                      },
                      ["DM"],
                    )
                  : null,
                el(
                  "span",
                  { className: f.presence === "online" ? "badge live" : "badge" },
                  [
                    f.status === "pending_in"
                      ? "Pending"
                      : f.status === "pending_out"
                        ? "Sent"
                        : f.presence,
                  ],
                ),
              ]),
            ]);
          })
        : []),
      activeMembers.length > 0
        ? el("div", { className: "section-label" }, ["Visitors in Channel"])
        : null,
      ...activeMembers.map((m) => {
        const mDomain = sanitizePeerDomain(m.home_domain || extractHandleDomain(m.handle));
        const occBadges = this._buildOccupantBadges(activeChId, m.id || m.user_id);
        return el("div", { className: "nav-item" }, [
          el("span", { className: "nav-item-main" }, [
            makeAvatarNode(m.display_name || m.username, null, "sm"),
            el("span", { className: "member-item-meta" }, [
              el("span", { className: "row-inline" }, [
                sanitizeRemoteDisplay(m.display_name || m.username, 64),
                el("span", { className: "badge visitor" }, [formatVisitorBadge(mDomain)]),
                ...occBadges,
              ]),
            ]),
          ]),
        ]);
      }),
      el("div", { className: "section-label" }, ["Security & Appearance"]),
      el("button", { className: "nav-item", onClick: () => this.openVerifyModal() }, [
        "Verify Safety Code",
      ]),
      el(
        "button",
        {
          className: "nav-item",
          onClick: () => {
            this.state.modal = "themes";
            this.render(RENDER_REGIONS.MODAL);
          },
        },
        ["Theme Settings"],
      ),
    ];
  }

  renderModal() {
    if (!this.state.modal) return null;
    if (
      this.state.guestMode &&
      (this.state.modal === "profile" ||
        this.state.modal === "new_group" ||
        this.state.modal === "group_members" ||
        this.state.modal === "ai_agents" ||
        this.state.modal === "campsite" ||
        this.state.modal === "spark" ||
        this.state.modal === "traces")
    ) {
      return null;
    }
    const close = () => this._closeActiveModal({ restoreFocus: true });

    let body;
    let title = "";
    let cardClass = "modal-card";
    if (this.state.modal === "verify") {
      title = "Verify Safety Code";
      if (this.state.verifyError || !this.state.verifyFingerprint) {
        body = [
          el("div", { className: "notice warning", role: "alert" }, [
            this.state.verifyError ||
              "Safety code unavailable: peer identity keys could not be loaded.",
          ]),
          el("div", { className: "muted" }, [
            "Verification pauses until both devices' identity keys can be loaded from the server.",
          ]),
          el("div", { className: "row-inline" }, [
            el("button", { className: "primary", onClick: close }, ["Close"]),
          ]),
        ];
      } else {
        const devSets = this.state.verifyDevices;
        const copyCode = (txt) => {
          if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
            void navigator.clipboard.writeText(txt).then(() =>
              this.setNotice("info", "Safety code copied."),
            ).catch(() => {});
          }
        };
        body = [
          el("div", { className: "muted" }, [
            "Compare these 96-character safety codes directly (in person, by phone, or on another app) with your peer to confirm no one is intercepting your chat.",
          ]),
          ...(devSets?.peer?.length
            ? devSets.peer.map((d) =>
                el("div", { className: "field" }, [
                  el("div", { className: "row-inline" }, [
                    el("span", { className: "muted" }, [`Peer device ${d.deviceId.slice(0, 12)}…`]),
                    el(
                      "button",
                      {
                        type: "button",
                        className: "ghost",
                        "aria-label": `Copy safety code for peer device ${d.deviceId.slice(0, 12)}`,
                        onClick: () => copyCode(d.code),
                      },
                      ["Copy"],
                    ),
                  ]),
                  el("div", { className: "fingerprint-box" }, [d.code]),
                ]),
              )
            : [
                el("div", { className: "field" }, [
                  el("div", { className: "row-inline" }, [
                    el("span", { className: "muted" }, ["Safety Code"]),
                    el(
                      "button",
                      {
                        type: "button",
                        className: "ghost",
                        "aria-label": "Copy safety code for this chat",
                        onClick: () => copyCode(this.state.verifyFingerprint),
                      },
                      ["Copy"],
                    ),
                  ]),
                  el("div", { className: "fingerprint-box" }, [this.state.verifyFingerprint]),
                ]),
              ]),
          ...(devSets?.local?.length
            ? devSets.local.map((d) =>
                el("div", { className: "field" }, [
                  el("div", { className: "row-inline" }, [
                    el("span", { className: "muted" }, [`Your device ${d.deviceId.slice(0, 12)}…`]),
                    el(
                      "button",
                      {
                        type: "button",
                        className: "ghost",
                        "aria-label": `Copy safety code for your device ${d.deviceId.slice(0, 12)}`,
                        onClick: () => copyCode(d.code),
                      },
                      ["Copy"],
                    ),
                  ]),
                  el("div", { className: "fingerprint-box" }, [d.code]),
                ]),
              )
            : []),
          el("div", { className: "row-inline" }, [
            this.state.verifyPeerUserId
              ? el(
                  "button",
                  {
                    type: "button",
                    className: this._isPeerVerified(this.state.verifyPeerUserId) ? "ghost" : "primary",
                    onClick: () => this.togglePeerVerified(this.state.verifyPeerUserId),
                  },
                  [
                    this._isPeerVerified(this.state.verifyPeerUserId)
                      ? "Remove Verified Mark"
                      : "Mark Verified",
                  ],
                )
              : null,
            el("button", { className: this.state.verifyPeerUserId ? "ghost" : "primary", onClick: close }, ["Done"]),
          ]),
        ];
      }
    } else if (this.state.modal === "pin_recovery") {
      title = "Safety Key Changed";
      const list = Array.isArray(this.state.pinMismatches) ? this.state.pinMismatches : [];
      body = list.length > 0
        ? [
            ...list.map((entry) => this._buildPinRecoveryCard(entry)),
            el("div", { className: "row-inline" }, [
              el("button", { className: "ghost", onClick: close }, ["Close"]),
            ]),
          ]
        : [
            el("div", { className: "muted" }, ["All saved safety keys are up to date."]),
            el("div", { className: "row-inline" }, [
              el("button", { className: "primary", onClick: close }, ["Done"]),
            ]),
          ];
    } else if (this.state.modal === "profile") {
      title = "Profile & Avatar";
      const fileInput = el("input", {
        type: "file",
        accept: "image/png,image/webp,image/jpeg",
        onChange: (e) => {
          const file = e.target.files?.[0];
          if (file) this.handleAvatarFile(file);
        },
      });
      const prefs = this.state.notificationPrefs ?? DEFAULT_NOTIFICATION_PREFS;
      const thresholdInput = el("input", {
        type: "number",
        min: "2",
        max: "16",
        value: String(prefs.campfire_lit_threshold ?? 2),
      });
      const quietStartInput = el("input", {
        type: "time",
        value: String(prefs.quiet_hours_start || "22:00"),
      });
      const quietEndInput = el("input", {
        type: "time",
        value: String(prefs.quiet_hours_end || "07:00"),
      });
      const quietToggle = el("input", {
        type: "checkbox",
        checked: Boolean(prefs.quiet_hours_enabled),
      });
      const enabledToggle = el("input", {
        type: "checkbox",
        checked: Boolean(prefs.enabled),
      });
      const sparkToggle = el("input", {
        type: "checkbox",
        checked: Boolean(prefs.spark_alerts),
      });
      const litToggle = el("input", {
        type: "checkbox",
        checked: Boolean(prefs.campfire_lit_alerts),
      });
      const dmMessagesToggle = el("input", {
        type: "checkbox",
        checked: Boolean(prefs.notify_dm_messages ?? true),
      });
      const dmCallsToggle = el("input", {
        type: "checkbox",
        checked: Boolean(prefs.notify_dm_calls ?? true),
      });
      const unifiedInput = el("input", {
        type: "url",
        placeholder: "https://ntfy.example/topic",
        value: String(this.state.unifiedPushDraftUrl || ""),
        onInput: (e) => {
          this.state.unifiedPushDraftUrl = e.target.value;
        },
      });
      const subs = Array.isArray(this.state.pushSubscriptions) ? this.state.pushSubscriptions : [];
      body = [
        el("div", { className: "row-inline" }, [
          makeAvatarNode(this.state.user?.username, this.state.avatarDataUrl, "lg"),
          el("div", {}, [
            el("div", { className: "message-author" }, [this.state.user?.username || "guest"]),
            el("div", { className: "muted" }, ["Cropped client-side to 256×256 circle (EXIF/GPS stripped)."]),
          ]),
        ]),
        el("div", { className: "field" }, [el("label", {}, ["Upload Avatar Image"]), fileInput]),
        el("div", { className: "row-inline" }, [
          el(
            "button",
            {
              className: "danger",
              onClick: async () => {
                this.state.avatarDataUrl = null;
                if (!this.state.demoMode && this.api.getAccessToken()) {
                  await this.api.deleteMyAvatar().catch(() => {});
                }
                this.render(RENDER_REGIONS.PROFILE_FOOTER | RENDER_REGIONS.MESSAGES | RENDER_REGIONS.MODAL);
              },
            },
            ["Remove Avatar"],
          ),
        ]),
        el("div", { className: "settings-section" }, [
          el("div", { className: "section-label" }, ["Notifications & Zero-Metadata Push"]),
          el("div", { className: "pq-notice ok" }, [ZERO_METADATA_PUSH_COPY]),
          el("label", { className: "pref-row" }, [enabledToggle, el("span", {}, ["Enable push wakeups"])]),
          el("label", { className: "pref-row" }, [sparkToggle, el("span", {}, ["Spark alerts"])]),
          el("label", { className: "pref-row" }, [litToggle, el("span", {}, ["Campfire Lit alerts"])]),
          el("label", { className: "pref-row" }, [dmMessagesToggle, el("span", {}, ["DM message alerts"])]),
          el("label", { className: "pref-row" }, [dmCallsToggle, el("span", {}, ["DM call alerts"])]),
          el("div", { className: "field" }, [
            el("label", {}, ["Campfire Lit threshold (people gathered)"]),
            thresholdInput,
          ]),
          el("label", { className: "pref-row" }, [quietToggle, el("span", {}, ["Enable quiet hours (UTC)"])]),
          el("div", { className: "row-inline" }, [
            el("div", { className: "field" }, [el("label", {}, ["Start (UTC)"]), quietStartInput]),
            el("div", { className: "field" }, [el("label", {}, ["End (UTC)"]), quietEndInput]),
          ]),
          el("div", { className: "row-inline" }, [
            el(
              "button",
              {
                type: "button",
                className: "primary",
                disabled: this.state.pushBusy,
                onClick: () => {
                  void this.saveNotificationPreferences({
                    enabled: Boolean(enabledToggle.checked),
                    spark_alerts: Boolean(sparkToggle.checked),
                    campfire_lit_alerts: Boolean(litToggle.checked),
                    notify_dm_messages: Boolean(dmMessagesToggle.checked),
                    notify_dm_calls: Boolean(dmCallsToggle.checked),
                    campfire_lit_threshold: Number(thresholdInput.value || 2),
                    quiet_hours_enabled: Boolean(quietToggle.checked),
                    quiet_hours_start: quietStartInput.value || "22:00",
                    quiet_hours_end: quietEndInput.value || "07:00",
                  });
                },
              },
              ["Save Preferences"],
            ),
          ]),
          el("div", { className: "section-label" }, ["Browser WebPush (VAPID)"]),
          el("div", { className: "row-inline" }, [
            el(
              "button",
              {
                type: "button",
                disabled: this.state.pushBusy,
                onClick: () => {
                  void this.enableBrowserWebPush();
                },
              },
              ["Enable WebPush"],
            ),
            el(
              "button",
              {
                type: "button",
                className: "danger",
                disabled: this.state.pushBusy,
                onClick: () => {
                  void this.disableBrowserWebPush();
                },
              },
              ["Unsubscribe WebPush"],
            ),
          ]),
          el("div", { className: "field" }, [
            el("label", {}, ["Optional UnifiedPush endpoint (https:// only)"]),
            el("div", { className: "row-inline" }, [
              unifiedInput,
              el(
                "button",
                {
                  type: "button",
                  disabled: this.state.pushBusy,
                  onClick: () => {
                    void this.addUnifiedPushEndpoint(unifiedInput.value);
                  },
                },
                ["Add Endpoint"],
              ),
            ]),
          ]),
          subs.length > 0 && !prefs.enabled
            ? el("div", { className: "pq-notice", role: "status" }, [
                'Push endpoint registered, but wakeups remain paused until "Enable push wakeups" is checked and saved.',
              ])
            : null,
          this.state.pushError
            ? el("div", { className: "muted push-error", role: "alert" }, [this.state.pushError])
            : null,
          subs.length
            ? el(
                "div",
                { className: "push-sub-list" },
                subs.map((sub) =>
                  el("div", { className: "push-sub-row" }, [
                    el("span", { className: "muted" }, [
                      `${String(sub.kind || "webpush").toUpperCase()} · ${String(sub.id || "").slice(0, 8)}`,
                    ]),
                    el(
                      "button",
                      {
                        type: "button",
                        className: "compact-btn danger",
                        onClick: () => {
                          void this.removePushSubscription(sub.id);
                        },
                      },
                      ["Remove"],
                    ),
                  ]),
                ),
              )
            : el("div", { className: "muted" }, ["No push subscriptions registered."]),
        ]),
        el("div", { className: "settings-section reachability-section" }, [
          el("div", { className: "section-label" }, ["Inbound Reachability & PQ Contact Cards"]),
          el("div", { className: "field" }, [
            el("label", {}, ["Who can start a DM or reach you"]),
            el(
              "select",
              {
                className: "reachability-select",
                "aria-label": "Inbound reachability",
                value: normalizeReachabilityMode(this.state.inboundReachability),
                onChange: (e) => {
                  void this.updateInboundReachability(e.target.value);
                },
              },
              [
                el("option", { value: "friends_only", selected: this.state.inboundReachability === "friends_only" }, [
                  "Friends only",
                ]),
                el("option", { value: "peered_servers", selected: this.state.inboundReachability === "peered_servers" }, [
                  "Peered servers",
                ]),
                el("option", { value: "message_requests", selected: this.state.inboundReachability === "message_requests" }, [
                  "Message requests",
                ]),
                el("option", { value: "contact_card_only", selected: this.state.inboundReachability === "contact_card_only" }, [
                  "PQ Contact Card only",
                ]),
              ],
            ),
            el("div", { className: "muted reachability-help" }, [
              "Friends only: accepted friends can DM you. Peered servers: members of peered communities can reach you. Message requests: others wait in your request inbox. PQ Contact Card only: requires a valid campfire://contact URI.",
            ]),
          ]),
          el("div", { className: "field" }, [
            el("label", {}, ["Generate PQ Contact Card (campfire://contact/...)"]),
            el("div", { className: "row-inline" }, [
              el("input", {
                type: "text",
                className: "contact-card-label-input",
                maxlength: "64",
                placeholder: "Label (e.g. Game Night)",
                value: String(this.state.contactCardDraftLabel || ""),
                onInput: (e) => {
                  this.state.contactCardDraftLabel = e.target.value;
                },
              }),
              el("input", {
                type: "number",
                className: "contact-card-uses-input",
                min: "1",
                max: "1000",
                value: String(this.state.contactCardDraftMaxUses || "10"),
                onInput: (e) => {
                  this.state.contactCardDraftMaxUses = e.target.value;
                },
              }),
              el(
                "button",
                {
                  type: "button",
                  className: "primary compact-btn contact-card-create-btn",
                  disabled: this.state.contactCardBusy,
                  onClick: () => {
                    void this.createMyContactCard({
                      label: this.state.contactCardDraftLabel,
                      maxUses: this.state.contactCardDraftMaxUses,
                    });
                  },
                },
                ["Create Card"],
              ),
            ]),
          ]),
          this.state.contactCardLastUri && sanitizeContactCardUri(this.state.contactCardLastUri)
            ? el("div", { className: "contact-card-uri-box", role: "status" }, [
                el("div", { className: "muted" }, ["Shareable PQ Contact Card URI (shown once):"]),
                el("code", { className: "contact-card-uri" }, [
                  sanitizeContactCardUri(this.state.contactCardLastUri),
                ]),
                el("div", { className: "row-inline" }, [
                  el(
                    "button",
                    {
                      type: "button",
                      className: "compact-btn contact-card-copy-btn",
                      onClick: () => {
                        void this.copyContactCardUri(this.state.contactCardLastUri);
                      },
                    },
                    ["Copy URI"],
                  ),
                  this.state.contactCardCopied
                    ? el("span", { className: "contact-card-copied-label" }, ["Copied!"])
                    : null,
                ]),
              ])
            : null,
          this.state.contactCardError
            ? el("div", { className: "muted push-error", role: "alert" }, [this.state.contactCardError])
            : null,
          Array.isArray(this.state.contactCards) && this.state.contactCards.length > 0
            ? el(
                "div",
                { className: "contact-card-list" },
                this.state.contactCards.map((card) => {
                  const isConfirming =
                    String(this.state.contactCardConfirmRevokeId || "") === String(card.id);
                  return el("div", { className: "contact-card-row" }, [
                    el("span", { className: "muted" }, [
                      `${sanitizeRemoteDisplay(card.label || "Contact Card", 64)} · ${Number(card.uses_count) || 0}/${Number(card.max_uses) || 1} uses`,
                    ]),
                    isConfirming
                      ? el("div", { className: "row-inline" }, [
                          el(
                            "button",
                            {
                              type: "button",
                              className: "compact-btn danger contact-card-confirm-revoke-btn",
                              disabled: this.state.contactCardBusy,
                              onClick: () => {
                                void this.deleteMyContactCard(card.id);
                              },
                            },
                            ["Confirm Revoke"],
                          ),
                          el(
                            "button",
                            {
                              type: "button",
                              className: "compact-btn ghost contact-card-cancel-revoke-btn",
                              disabled: this.state.contactCardBusy,
                              onClick: () => {
                                this.state.contactCardConfirmRevokeId = "";
                                if (this.state.modal === "profile") {
                                  this.render(RENDER_REGIONS.MODAL);
                                }
                              },
                            },
                            ["Cancel"],
                          ),
                        ])
                      : el(
                          "button",
                          {
                            type: "button",
                            className: "compact-btn danger contact-card-revoke-btn",
                            disabled: this.state.contactCardBusy,
                            onClick: () => {
                              this.state.contactCardConfirmRevokeId = String(card.id ?? "");
                              if (this.state.modal === "profile") {
                                this.render(RENDER_REGIONS.MODAL);
                              }
                            },
                          },
                          ["Revoke"],
                        ),
                  ]);
                }),
              )
            : el("div", { className: "muted" }, ["No active PQ contact cards."]),
        ]),
        this._renderMfaSection(),
        el("div", { className: "settings-section community-root-section" }, [
          el("div", { className: "section-label" }, ["Community Root Quorum"]),
          el("div", { className: "muted community-root-desc" }, [
            "Your permanent community ID stays the same across server moves; M-of-N stewards must co-sign any domain migration.",
          ]),
          (() => {
            const cid = this.state.activeCommunityId;
            const pinned = cid && this.state.communityRoots ? this.state.communityRoots[cid] : null;
            if (!pinned) {
              if (this.state.communityRootLoading) {
                return el("div", { className: "muted" }, [
                  "Loading immutable community root…",
                ]);
              }
              if (this.state.communityRootError) {
                return el("div", { className: "muted", role: "alert" }, [
                  `Could not load community root: ${this.state.communityRootError}`,
                ]);
              }
              return el("div", { className: "muted" }, [
                "No community root configured yet — stewards can initialize a quorum.",
              ]);
            }
            const stewardCount = Array.isArray(pinned.stewards) ? pinned.stewards.length : 0;
            const migrationSeq = Number(pinned.last_migration_seq) || 0;
            return el("div", { className: "community-root-card", role: "status" }, [
              el("div", { className: "community-root-row" }, [
                el("span", { className: "community-root-key" }, ["Community ID"]),
                el("span", { className: "community-root-val-group" }, [
                  el("span", { className: "community-root-val", title: pinned.community_id }, [
                    formatShortCommunityId(pinned.community_id),
                  ]),
                  el(
                    "button",
                    {
                      type: "button",
                      className: "compact-btn community-root-copy-btn",
                      "aria-label": "Copy permanent community ID",
                      onClick: () => {
                        void this.copyCommunityId(pinned.community_id);
                      },
                    },
                    [this.state.communityIdCopied ? "Copied" : "Copy ID"],
                  ),
                ]),
              ]),
              el("div", { className: "community-root-row" }, [
                el("span", { className: "community-root-key" }, ["Quorum Threshold"]),
                el("span", { className: "community-root-val" }, [
                  `${Number(pinned.quorum_threshold) || 0}-of-${stewardCount}`,
                ]),
              ]),
              el("div", { className: "community-root-row" }, [
                el("span", { className: "community-root-key" }, ["Quorum Seq"]),
                el("span", { className: "community-root-val" }, [
                  `#${Number(pinned.quorum_seq) || 0}`,
                ]),
              ]),
              migrationSeq > 0
                ? el("div", { className: "community-root-row" }, [
                    el("span", { className: "community-root-key" }, ["Migration Seq"]),
                    el("span", { className: "community-root-val" }, [`#${migrationSeq}`]),
                  ])
                : null,
              pinned.active_domain
                ? el("div", { className: "community-root-row" }, [
                    el("span", { className: "community-root-key" }, ["Active Domain"]),
                    el("span", { className: "community-root-val" }, [pinned.active_domain]),
                  ])
                : null,
            ]);
          })(),
        ]),
        el("div", { className: "row-inline" }, [
          el("button", { onClick: close }, ["Close"]),
        ]),
      ];
    } else if (this.state.modal === "spark") {
      title = "Light a Spark";
      const channelSelect = el(
        "select",
        {
          value: String(this.state.sparkDraftChannelId || this.state.activeChannelId || ""),
          onChange: (e) => {
            this.state.sparkDraftChannelId = e.target.value;
          },
        },
        this.state.channels.map((ch) =>
          el("option", { value: ch.id, selected: ch.id === this.state.sparkDraftChannelId }, [
            `#${ch.name}`,
          ]),
        ),
      );
      const ttlSelect = el(
        "select",
        {
          value: String(this.state.sparkDraftTtlMinutes || "20"),
          onChange: (e) => {
            this.state.sparkDraftTtlMinutes = e.target.value;
          },
        },
        ["10", "20", "30", "60"].map((m) =>
          el("option", { value: m, selected: String(this.state.sparkDraftTtlMinutes) === m }, [
            `${m} minutes`,
          ]),
        ),
      );
      const noteInput = el("input", {
        type: "text",
        maxlength: "140",
        placeholder: "Optional E2EE note (e.g. Down to hang in ~20m)",
        value: String(this.state.sparkDraftNote || ""),
        onInput: (e) => {
          this.state.sparkDraftNote = e.target.value;
        },
      });
      body = [
        el("div", { className: "pq-notice ok" }, [
          "Optional status notes are end-to-end encrypted — the server never sees your note.",
        ]),
        el("div", { className: "field" }, [el("label", {}, ["Channel"]), channelSelect]),
        el("div", { className: "field" }, [el("label", {}, ["Duration"]), ttlSelect]),
        el("div", { className: "field" }, [el("label", {}, ["Encrypted Note (optional)"]), noteInput]),
        el("div", { className: "row-inline" }, [
          el(
            "button",
            {
              type: "button",
              className: "primary",
              disabled: this.state.sparkBusy,
              onClick: () => {
                void this.lightSpark({
                  channelId: channelSelect.value,
                  noteText: noteInput.value,
                  ttlMinutes: Number(ttlSelect.value || 20),
                });
              },
            },
            ["Light a Spark"],
          ),
          this.state.hearthStatus?.mySparkId
            ? el(
                "button",
                {
                  type: "button",
                  className: "danger",
                  disabled: this.state.sparkBusy,
                  onClick: () => {
                    void this.extinguishSpark();
                  },
                },
                ["Extinguish"],
              )
            : null,
          el("button", { type: "button", onClick: close }, ["Cancel"]),
        ]),
      ];
    } else if (this.state.modal === "traces") {
      cardClass = "modal-card modal-card-wide";
      const chId = String(this.state.tracesModalChannelId || this.state.activeChannelId || "").trim().toLowerCase();
      const chObj = this.state.channels.find((c) => String(c.id).toLowerCase() === chId);
      const ember = this._getEmberInfo(chId);
      const emberTier = normalizeEmberTier(ember?.ember_tier);
      title = chObj ? `Hearth Traces · #${chObj.name}` : "Hearth Traces";
      const traces = Array.isArray(this.state.tracesByChannel?.[chId]) ? this.state.tracesByChannel[chId] : [];
      const selfId = String(this.state.user?.id ?? "").trim().toLowerCase();
      const role = String(this.state.user?.role ?? "").toLowerCase();
      const isModOrAdmin = Boolean(
        this.state.user?.is_admin ||
          this.state.user?.is_moderator ||
          this.state.user?.is_mod ||
          role === "owner" ||
          role === "admin" ||
          role === "mod" ||
          role === "moderator",
      );
      const titleInput = el("input", {
        type: "text",
        maxlength: "120",
        placeholder: "Note title (encrypted)",
        value: String(this.state.traceDraftTitle || ""),
        onInput: (e) => {
          this.state.traceDraftTitle = e.target.value;
        },
      });
      const bodyInput = el("textarea", {
        rows: "2",
        maxlength: "1500",
        placeholder: "Write an encrypted note to pin by the campfire…",
        value: String(this.state.traceDraftBody || ""),
        onInput: (e) => {
          this.state.traceDraftBody = e.target.value;
        },
      });
      const ttlSelect = el(
        "select",
        {
          value: String(this.state.traceDraftTtlHours || "168"),
          onChange: (e) => {
            this.state.traceDraftTtlHours = e.target.value;
          },
        },
        [
          el("option", { value: "24", selected: String(this.state.traceDraftTtlHours) === "24" }, ["24 hours"]),
          el("option", { value: "72", selected: String(this.state.traceDraftTtlHours) === "72" }, ["3 days"]),
          el("option", { value: "168", selected: String(this.state.traceDraftTtlHours) === "168" }, ["7 days"]),
        ],
      );
      body = [
        el("div", { className: "row-inline" }, [
          emberTier
            ? el("span", { className: `badge ember-warmth ember-${emberTier}` }, [
                `Ember: ${formatEmberTierLabel(emberTier)}`,
              ])
            : el("span", { className: "badge" }, ["Ember: Quiet"]),
          el("span", { className: "muted" }, [
            "Pin encrypted text notes, or view EXIF-stripped image pins & 15s audio postcards (media creation available on desktop).",
          ]),
        ]),
        this.state.tracesError
          ? el("div", { className: "notice danger trace-error", role: "alert" }, [this.state.tracesError])
          : null,
        el("div", { className: "trace-form" }, [
          el("div", { className: "field" }, [el("label", {}, ["Pin Note Title"]), titleInput]),
          el("div", { className: "field" }, [el("label", {}, ["Note Body"]), bodyInput]),
          el("div", { className: "row-inline" }, [
            ttlSelect,
            el(
              "button",
              {
                type: "button",
                className: "primary",
                disabled: this.state.tracesBusy,
                onClick: () => {
                  void this.postTraceNote({
                    channelId: chId,
                    title: titleInput.value,
                    body: bodyInput.value,
                    ttlHours: Number(ttlSelect.value || 168),
                  });
                },
              },
              ["Pin Note"],
            ),
            el(
              "button",
              {
                type: "button",
                className: "ghost",
                disabled: this.state.tracesLoading,
                onClick: () => {
                  void this.refreshChannelTraces(chId);
                },
              },
              ["Refresh"],
            ),
          ]),
        ]),
        this.state.tracesLoading
          ? el("div", { className: "muted" }, ["Loading encrypted traces…"])
          : traces.length
            ? el(
                "div",
                { className: "trace-list" },
                traces.map((t) => {
                  const canDelete =
                    isModOrAdmin || (selfId && t.author_id && t.author_id.toLowerCase() === selfId);
                  const kindLabel =
                    t.trace_kind === "pin_image"
                      ? "Image Pin"
                      : t.trace_kind === "audio_postcard"
                        ? "Audio Postcard"
                        : "Note";
                  let contentNode;
                  if (!t.verified || !t.meta) {
                    contentNode = el("div", { className: "muted" }, [
                      t.decryptError === "missing_cek" || t.decryptError === "missing_sender_key"
                        ? "🔒 Locked — channel key or sender key unavailable."
                        : "⚠ Signature/decryption verification failed (fail-closed).",
                    ]);
                  } else if (t.trace_kind === "pin_note") {
                    contentNode = el("div", { className: "trace-note-body" }, [
                      t.meta.title ? el("strong", {}, [t.meta.title]) : null,
                      t.meta.body ? el("div", {}, [t.meta.body]) : null,
                    ]);
                  } else if (t.trace_kind === "pin_image") {
                    contentNode = el("div", { className: "trace-media-wrap" }, [
                      t.meta.caption ? el("div", {}, [t.meta.caption]) : null,
                      el("div", { className: "muted" }, [
                        `${t.meta.width}×${t.meta.height} · EXIF-stripped`,
                      ]),
                      t.mediaBlobUrl
                        ? el("img", {
                            src: t.mediaBlobUrl,
                            alt: t.meta.caption || "Encrypted image pin",
                            className: "trace-media-preview",
                          })
                        : t.has_blob === false
                          ? el("div", { className: "muted" }, ["Upload pending…"])
                          : el(
                              "button",
                              {
                                type: "button",
                                className: "compact-btn",
                                disabled: t.mediaLoading,
                                onClick: () => {
                                  void this.loadTraceMedia(chId, t);
                                },
                              },
                              [t.mediaLoading ? "Decrypting…" : "Load Image"],
                            ),
                      t.mediaError
                        ? el("div", { className: "trace-error" }, [t.mediaError])
                        : null,
                    ]);
                  } else {
                    const sec = (Number(t.meta.duration_ms || 0) / 1000).toFixed(1);
                    contentNode = el("div", { className: "trace-media-wrap" }, [
                      t.meta.caption ? el("div", {}, [t.meta.caption]) : null,
                      el("div", { className: "muted" }, [`${sec}s · ${t.meta.codec}`]),
                      t.mediaBlobUrl
                        ? el("audio", {
                            src: t.mediaBlobUrl,
                            controls: true,
                            className: "trace-audio-player",
                          })
                        : t.has_blob === false
                          ? el("div", { className: "muted" }, ["Upload pending…"])
                          : el(
                              "button",
                              {
                                type: "button",
                                className: "compact-btn",
                                disabled: t.mediaLoading,
                                onClick: () => {
                                  void this.loadTraceMedia(chId, t);
                                },
                              },
                              [t.mediaLoading ? "Decrypting…" : "Load Audio"],
                            ),
                      t.mediaError
                        ? el("div", { className: "trace-error" }, [t.mediaError])
                        : null,
                    ]);
                  }
                  return el("div", { className: "trace-card" }, [
                    el("div", { className: "trace-card-head" }, [
                      el("span", { className: "row-inline" }, [
                        el("span", { className: "badge" }, [kindLabel]),
                        el("strong", {}, [t.author_username || "camper"]),
                        t.verified
                          ? el("span", { className: "badge live" }, ["Verified"])
                          : el("span", { className: "badge warning" }, ["Unverified"]),
                      ]),
                      canDelete
                        ? el(
                            "button",
                            {
                              type: "button",
                              className: "compact-btn danger",
                              onClick: () => {
                                void this.deleteTrace(chId, t.id);
                              },
                            },
                            ["Delete"],
                          )
                        : null,
                    ]),
                    contentNode,
                  ]);
                }),
              )
            : el("div", { className: "muted" }, ["No hearth traces pinned in this channel yet."]),
        el("div", { className: "row-inline" }, [
          el("button", { type: "button", onClick: close }, ["Close"]),
        ]),
      ];
    } else if (this.state.modal === "new_group") {
      title = "New Group DM";
      const eligibleFriends = this.state.friends.filter(
        (f) => f.status === "accepted" && !f.isBot && f.id !== this.state.user?.id,
      );
      const selected = new Set(this.state.groupDraftMemberIds);
      const canSubmit = selected.size >= MIN_GROUP_DM_PICK && selected.size <= MAX_GROUP_DM_PICK;
      body = [
        el("div", { className: "muted" }, [
          `Pick ${MIN_GROUP_DM_PICK}–${MAX_GROUP_DM_PICK} friends to start an end-to-end encrypted group DM (${selected.size} selected).`,
        ]),
        eligibleFriends.length
          ? el(
              "div",
              { className: "group-picker-list" },
              eligibleFriends.map((f) => {
                const checked = selected.has(f.id);
                return el("label", { className: "group-picker-row" }, [
                  el("span", { className: "row-inline" }, [
                    el("input", {
                      type: "checkbox",
                      checked,
                      onChange: () => {
                        const next = new Set(this.state.groupDraftMemberIds);
                        if (next.has(f.id)) {
                          next.delete(f.id);
                        } else if (next.size < MAX_GROUP_DM_PICK) {
                          next.add(f.id);
                        }
                        this.state.groupDraftMemberIds = Array.from(next);
                        this.render(RENDER_REGIONS.MODAL);
                      },
                    }),
                    makeAvatarNode(f.username, null, "sm"),
                    el("span", {}, [f.username]),
                  ]),
                  el("span", { className: "badge" }, [f.presence || "offline"]),
                ]);
              }),
            )
          : el("div", { className: "muted" }, ["No eligible accepted friends available."]),
        el("div", { className: "row-inline" }, [
          el(
            "button",
            {
              type: "button",
              className: "primary",
              disabled: !canSubmit,
              onClick: () => this.createGroupDmFromDraft(),
            },
            ["Create Group"],
          ),
          el("button", { type: "button", onClick: close }, ["Cancel"]),
        ]),
      ];
    } else if (this.state.modal === "group_members") {
      const dm = this.state.dms.find((d) => d.channelId === this.state.activeChannelId && d.is_group);
      title = dm ? `Group Members (${dm.memberCount || dm.participants.length})` : "Group Members";
      if (!dm) {
        body = [
          el("div", { className: "muted" }, ["Group DM is no longer active."]),
          el("button", { type: "button", onClick: close }, ["Close"]),
        ];
      } else {
        const selfId = this.state.user?.id;
        const isOwner = Boolean(dm.owner_id && selfId && dm.owner_id === selfId);
        const existingIds = new Set(dm.participants.map((p) => p.id));
        const addable = this.state.friends.filter(
          (f) => f.status === "accepted" && !f.isBot && !existingIds.has(f.id),
        );
        body = [
          el("div", { className: "section-label" }, ["Members"]),
          el(
            "div",
            { className: "group-member-list" },
            dm.participants.map((p) =>
              el("div", { className: "group-member-row" }, [
                el("span", { className: "row-inline" }, [
                  makeAvatarNode(p.username, null, "sm"),
                  el("span", {}, [p.username]),
                  dm.owner_id === p.id ? el("span", { className: "badge" }, ["Owner"]) : null,
                ]),
                isOwner && p.id !== selfId
                  ? el(
                      "button",
                      {
                        type: "button",
                        className: "danger compact-btn",
                        onClick: () => this.removeMemberOrLeaveGroupDm(dm, p.id),
                      },
                      ["Remove"],
                    )
                  : null,
              ]),
            ),
          ),
          isOwner && addable.length
            ? el("div", { className: "field" }, [
                el("div", { className: "section-label" }, ["Add Member"]),
                el(
                  "div",
                  { className: "group-member-list" },
                  addable.map((f) =>
                    el("div", { className: "group-member-row" }, [
                      el("span", { className: "row-inline" }, [
                        makeAvatarNode(f.username, null, "sm"),
                        el("span", {}, [f.username]),
                      ]),
                      el(
                        "button",
                        {
                          type: "button",
                          className: "compact-btn",
                          onClick: () => this.addMemberToGroupDm(dm, f.id),
                        },
                        ["Add"],
                      ),
                    ]),
                  ),
                ),
              ])
            : null,
          el("div", { className: "row-inline" }, [
            el(
              "button",
              {
                type: "button",
                className: "danger",
                onClick: () => this.removeMemberOrLeaveGroupDm(dm, selfId),
              },
              ["Leave Group"],
            ),
            el("button", { type: "button", onClick: close }, ["Close"]),
          ]),
        ];
      }
    } else if (this.state.modal === "ai_agents") {
      const ch = this.state.channels.find((c) => c.id === this.state.activeChannelId);
      const agents = this._getChannelAiAgents(ch);
      title = "AI Agents & Memory Privacy";
      body = [
        el("div", { className: "pq-notice" }, [
          el("strong", {}, ["Zero-Knowledge Boundary: "]),
          AI_AGENT_BOUNDARY_TOOLTIP,
        ]),
        !this.state.aiAgentsEnabled && !this.state.demoMode
          ? el("div", { className: "muted" }, [
              "AI agents are currently disabled server-wide. You can still view or forget any previously stored memories.",
            ])
          : null,
        agents.length
          ? el(
              "div",
              { className: "ai-agent-list" },
              agents.map((agent) => {
                const statusEntry = this.state.aiMemoryStatus[agent.bot_user_id] ?? null;
                const isLoading = Boolean(this.state.aiMemoryLoading[agent.bot_user_id]);
                const jsonText = statusEntry?.responseJson
                  ? clampText(JSON.stringify(statusEntry.responseJson, null, 2), MAX_AI_MEMORY_JSON_CHARS)
                  : "";
                return el("div", { className: "ai-agent-card" }, [
                  el("div", { className: "ai-agent-card-header" }, [
                    el("span", { className: "row-inline" }, [
                      el("strong", {}, [agent.display_name]),
                      el("span", { className: "muted" }, [`@${agent.username}`]),
                    ]),
                    el(
                      "span",
                      {
                        className: agent.provider_type === "local" ? "badge ai-agent local" : "badge ai-agent",
                        title: formatAiBoundaryTooltip(agent),
                      },
                      [formatAiChannelBadge(agent)],
                    ),
                  ]),
                  el("div", { className: "row-inline" }, [
                    el(
                      "button",
                      {
                        type: "button",
                        disabled: isLoading,
                        onClick: () => this.requestViewAiMemories(agent.bot_user_id),
                      },
                      ["View My AI Memories"],
                    ),
                    el(
                      "button",
                      {
                        type: "button",
                        className: "danger",
                        disabled: isLoading,
                        onClick: () => this.requestForgetAiMemories(agent.bot_user_id),
                      },
                      ["Forget My AI Memories"],
                    ),
                  ]),
                  isLoading
                    ? el("div", { className: "ai-memory-status" }, ["Contacting server…"])
                    : statusEntry
                      ? el(
                          "div",
                          {
                            className: `ai-memory-status ${statusEntry.kind || ""}`.trim(),
                            role: "status",
                          },
                          [
                            el("div", {}, [statusEntry.text]),
                            jsonText
                              ? el("pre", { className: "fingerprint-box ai-memory-json" }, [jsonText])
                              : null,
                          ],
                        )
                      : null,
                ]);
              }),
            )
          : el("div", { className: "muted" }, ["No AI agents are invited to this text channel."]),
        el("div", { className: "row-inline" }, [
          el("button", { type: "button", onClick: close }, ["Close"]),
        ]),
      ];
    } else if (this.state.modal === "campsite") {
      title = "Explore Campsite";
      cardClass = "modal-card modal-card-wide";
      body = this.renderCampsiteModal(close);
    } else if (this.state.modal === "tabletop") {
      title = "Tabletop OS";
      cardClass = "modal-card modal-card-wide tabletop-modal";
      body = this.renderTabletopModal(close);
    } else if (this.state.modal === "themes") {
      title = "Theme Settings (13-Token Parity)";
      const allCustomIds = Object.keys(this.themeState.customThemes).sort();
      const jsonInput = el("textarea", {
        rows: 5,
        placeholder: '{"name": "My Theme", "tokens": { ... exact 13 tokens ... }}',
      });
      body = [
        el("div", { className: "section-label" }, ["Built-in Presets"]),
        el(
          "div",
          { className: "theme-grid" },
          [
            el(
              "button",
              {
                type: "button",
                className: this.themeState.preset === SYSTEM_PRESET ? "theme-btn active" : "theme-btn",
                onClick: () => this.setThemePreset(SYSTEM_PRESET),
              },
              [PRESET_LABELS[SYSTEM_PRESET]],
            ),
            ...PRESET_ORDER.map((id) =>
              el(
                "button",
                {
                  type: "button",
                  className: this.themeState.preset === id ? "theme-btn active" : "theme-btn",
                  onClick: () => this.setThemePreset(id),
                },
                [PRESET_LABELS[id]],
              ),
            ),
          ],
        ),
        allCustomIds.length ? el("div", { className: "section-label" }, ["Custom Themes"]) : null,
        allCustomIds.length
          ? el(
              "div",
              { className: "theme-grid" },
              allCustomIds.map((id) =>
                el(
                  "button",
                  {
                    type: "button",
                    className: this.themeState.preset === id ? "theme-btn active" : "theme-btn",
                    onClick: () => this.setThemePreset(id),
                  },
                  [this.themeState.customThemes[id].name],
                ),
              ),
            )
          : null,
        el("div", { className: "field" }, [
          el("label", {}, [`UI Scale: ${Math.round(this.themeState.uiScale * 100)}%`]),
          el("input", {
            type: "range",
            min: String(MIN_UI_SCALE),
            max: String(MAX_UI_SCALE),
            step: "0.05",
            value: String(this.themeState.uiScale),
            onInput: (e) => this.setUiScale(e.target.value),
          }),
        ]),
        el("div", { className: "field" }, [
          el("label", {}, ["Import Custom Theme JSON"]),
          jsonInput,
          this.state.themeImportError
            ? el("div", { className: "muted" }, [this.state.themeImportError])
            : null,
        ]),
        el("div", { className: "row-inline" }, [
          el(
            "button",
            { className: "primary", onClick: () => this.importCustomTheme(jsonInput.value) },
            ["Import Theme"],
          ),
          el("button", { onClick: () => this.exportCurrentTheme() }, ["Export Current JSON"]),
          el("button", { onClick: close }, ["Close"]),
        ]),
      ];
    }

    return el("div", { className: "modal-backdrop", onClick: (e) => e.target === e.currentTarget && close() }, [
      el("div", { className: cardClass, role: "dialog", "aria-modal": "true", "aria-label": title }, [
        el("div", { className: "modal-header" }, [
          el("h2", {}, [title]),
          el("button", { className: "ghost", "aria-label": "Close dialog", onClick: close }, ["✕"]),
        ]),
        ...body,
      ]),
    ]);
  }

  _buildHeaderContent() {
    const ch = this.state.channels.find((c) => c.id === this.state.activeChannelId);
    const dm = this.state.dms.find((d) => d.channelId === this.state.activeChannelId);
    const activeBooths = ch ? this._getActiveBooths(ch.id) : [];
    const headerTitle = ch ? `# ${ch.name}` : dm ? (dm.is_group ? dm.peer : `@ ${dm.peer}`) : "Campfire";
    const isAudioOrVideo = ch && (ch.kind === "campfire" || ch.kind === "video");
    const isCampfireRoom = Boolean(ch && ch.kind === "campfire");
    const channelAiAgents = this._getChannelAiAgents(ch);
    const activeBridges = this._getChannelActiveBridges(ch);
    const bridgeBadgeText = formatBridgeHeaderBadgeText(activeBridges);
    const bridgeTooltip = activeBridges.length
      ? `${formatBridgeBoundaryBannerText(activeBridges)} · Bots: ${activeBridges.map((b) => sanitizeRemoteDisplay(b.display_name || b.username, 64)).join(", ")}`
      : "";

    return el("div", { className: "pane-header" }, [
      el("div", { className: "row-inline" }, [
        el(
          "button",
          {
            className: "ghost mobile-only",
            "aria-label": "Toggle navigation menu",
            onClick: () => {
              this.state.sidebarOpen = !this.state.sidebarOpen;
              this._syncDrawerClasses();
            },
          },
          ["☰"],
        ),
        el("span", { className: "pane-title" }, [headerTitle]),
        (() => {
          if (!dm || dm.is_group) return null;
          const selfId = this.state.user?.id ? String(this.state.user.id) : "";
          const peer = Array.isArray(dm.participants)
            ? dm.participants.find((p) => p?.id && String(p.id) !== selfId)
            : null;
          if (!peer?.id || !this._isPeerVerified(peer.id)) return null;
          return el(
            "span",
            {
              className: "badge live trust-verified",
              title: "Peer safety code verified",
            },
            ["✓ Verified"],
          );
        })(),
        ch?.is_archived === true ? el("span", { className: "badge archived" }, ["[Archived]"]) : null,
        bridgeBadgeText
          ? el("span", { className: "badge bridge", title: bridgeTooltip }, [bridgeBadgeText])
          : null,
        ...(!this.state.guestMode
          ? channelAiAgents.map((agent) =>
              el(
                "button",
                {
                  type: "button",
                  className: agent.provider_type === "local" ? "badge ai-agent local" : "badge ai-agent",
                  title: formatAiBoundaryTooltip(agent),
                  "aria-label": `${formatAiChannelBadge(agent)} — open AI agent memory controls`,
                  onClick: () => this.openAiAgentsModal(agent),
                },
                [formatAiChannelBadge(agent)],
              ),
            )
          : []),
        !this.state.guestMode && ch?.hasBots ? el("span", { className: "badge present" }, ["Bot Present"]) : null,
        !this.state.guestMode && this.state.hearthStatus?.campfireLit
          ? el("span", { className: "badge hearth-lit" }, ["🔥 Campfire Lit"])
          : null,
        (() => {
          if (this.state.guestMode || !ch) return null;
          const ember = this._getEmberInfo(ch.id);
          const tier = normalizeEmberTier(ember?.ember_tier);
          if (!tier) return null;
          return el(
            "span",
            {
              className: `badge ember-warmth ember-${tier}`,
              title: `Ember warmth: ${formatEmberTierLabel(tier)}`,
            },
            [`Ember: ${formatEmberTierLabel(tier)}`],
          );
        })(),
        activeBooths.length > 0
          ? (() => {
              const boothTooltip =
                activeBooths.length === 1
                  ? `Active PQ E2EE booth: ${activeBooths[0].booth_id} (epoch ${activeBooths[0].epoch}, ${activeBooths[0].occupant_ids.length} occupant${activeBooths[0].occupant_ids.length === 1 ? "" : "s"}) — ${WEB_BOOTH_LIMITATION_NOTE}`
                  : `${activeBooths.length} active PQ E2EE booths — ${WEB_BOOTH_LIMITATION_NOTE}`;
              return el(
                "span",
                {
                  className: "badge booth",
                  tabindex: "0",
                  role: "note",
                  title: boothTooltip,
                  "aria-label": boothTooltip,
                },
                ["[PQ E2EE Booth]"],
              );
            })()
          : null,
        dm?.is_group
          ? el("span", { className: "badge" }, [`${dm.memberCount || dm.participants?.length || 0} members`])
          : null,
        !this.state.guestMode && (ch || dm)
          ? this._buildRetentionControl(ch ? ch.id : dm.channelId, Boolean(dm && !ch))
          : null,
      ]),
      el("div", { className: "header-actions" }, [
        !this.state.guestMode && (ch || dm)
          ? (() => {
              const targetChId = ch ? ch.id : dm.channelId;
              const isRekeyingThis = Boolean(
                this.state.rekeyInFlight && this.state.rekeyChannelId === targetChId,
              );
              return el(
                "button",
                {
                  type: "button",
                  className: "ghost rekey-btn",
                  disabled: Boolean(this.state.rekeyInFlight),
                  "aria-label": isRekeyingThis ? "Re-Keying..." : "Re-Key Session",
                  "aria-busy": isRekeyingThis ? "true" : "false",
                  title: "Rotate post-quantum session key epoch",
                  onClick: () => {
                    void this.rekeyActiveSession(targetChId);
                  },
                },
                [isRekeyingThis ? "Re-Keying..." : "Re-Key Session"],
              );
            })()
          : null,
        dm && !this.state.guestMode && !this.state.demoMode
          ? el(
              "button",
              {
                type: "button",
                className: "ghost",
                title: "Start E2EE Voice Call",
                onClick: () => void this.startDmCall(dm, "audio"),
              },
              ["Voice Call"],
            )
          : null,
        dm && !this.state.guestMode && !this.state.demoMode
          ? el(
              "button",
              {
                type: "button",
                className: "ghost",
                title: "Start E2EE Video Call",
                onClick: () => void this.startDmCall(dm, "video"),
              },
              ["Video Call"],
            )
          : null,
        dm && !this.state.guestMode && !this.state.demoMode
          ? el(
              "button",
              {
                type: "button",
                className: "ghost",
                disabled: Boolean(dm.is_group),
                title: dm.is_group
                  ? "Direct P2P file transfer is available in 1:1 DMs"
                  : P2P_IP_DISCLOSURE_NOTICE,
                onClick: () => {
                  if (dm.is_group || typeof document === "undefined") return;
                  const input = el("input", {
                    type: "file",
                    className: "p2p-file-input-hidden",
                    onChange: (e) => {
                      const file = e?.target?.files?.[0];
                      if (file) {
                        void this.initiateP2pFileTransfer(dm, file);
                      }
                    },
                  });
                  input.click?.();
                },
              },
              ["Send File Direct"],
            )
          : null,
        dm?.is_group
          ? el(
              "button",
              {
                type: "button",
                className: "ghost",
                onClick: () => {
                  this.state.modal = "group_members";
                  this.render(RENDER_REGIONS.MODAL);
                },
              },
              ["Members"],
            )
          : null,
        dm?.is_group
          ? el(
              "button",
              {
                type: "button",
                className: "danger",
                onClick: () => this.removeMemberOrLeaveGroupDm(dm, this.state.user?.id),
              },
              ["Leave"],
            )
          : null,
        isCampfireRoom ? this._buildPostureSelector(ch.id) : null,
        isCampfireRoom
          ? el(
              "button",
              {
                type: "button",
                className: this.state.modal === "tabletop" ? "primary" : "ghost",
                "aria-label": "Tabletop OS",
                title: "Open Tabletop OS (signed WASM table games)",
                onClick: () => {
                  void this.openTabletopModal(ch.id);
                },
              },
              [
                (() => {
                  const openTables = this._getChannelTables(ch.id);
                  return openTables.length > 0 ? `Tabletop (${openTables.length})` : "Tabletop";
                })(),
              ],
            )
          : null,
        isAudioOrVideo
          ? el(
              "button",
              { onClick: () => this.joinActiveCall(ch.kind === "video" ? "video" : "audio") },
              [ch.kind === "video" ? "Join 2D Video" : "Join Audio"],
            )
          : null,
        el(
          "button",
          {
            type: "button",
            className: this.state.toysOpen ? "primary" : "ghost",
            onClick: () => {
              this.state.toysOpen = !this.state.toysOpen;
              this._syncToyTimerTick();
              this.render(RENDER_REGIONS.TOYS | RENDER_REGIONS.HEADER);
            },
          },
          ["Toys"],
        ),
        !this.state.guestMode && ch
          ? el(
              "button",
              {
                type: "button",
                className: "ghost",
                title: "View & pin encrypted Hearth Traces",
                onClick: () => this.openTracesModal(ch.id),
              },
              ["Traces"],
            )
          : null,
        !this.state.guestMode
          ? this.state.hearthStatus?.mySparkId
            ? el(
                "button",
                {
                  type: "button",
                  className: "ghost",
                  title: "Extinguish your active Spark",
                  onClick: () => {
                    void this.extinguishSpark();
                  },
                },
                ["Extinguish"],
              )
            : el(
                "button",
                {
                  type: "button",
                  className: "ghost",
                  title: "Light a Spark (low-pressure gathering signal)",
                  onClick: () => this.openSparkModal(),
                },
                ["Light a Spark"],
              )
          : null,
        !this.state.guestMode
          ? el(
              "button",
              {
                type: "button",
                className: "ghost",
                "aria-label": "Explore Campsite",
                onClick: () => {
                  void this.openCampsiteModal();
                },
              },
              ["Explore"],
            )
          : null,
        el("button", { className: "ghost", onClick: () => this.openVerifyModal() }, ["Verify"]),
        el(
          "button",
          {
            className: "ghost",
            onClick: () => {
              this.state.modal = "themes";
              this.render(RENDER_REGIONS.MODAL);
            },
          },
          ["Theme"],
        ),
        el(
          "button",
          {
            className: "ghost mobile-only",
            onClick: () => {
              this.state.railOpen = !this.state.railOpen;
              this._syncDrawerClasses();
            },
          },
          [this.state.guestMode ? "Visitors" : "Friends"],
        ),
      ]),
    ]);
  }

  _ensureWorkspaceShell() {
    if (this._shell.mountedView === "workspace" && this._shell.workspace) {
      return false;
    }
    if (this._shell.virtualList) {
      this._shell.virtualList.destroy();
      this._shell.virtualList = null;
    }

    const sidebarTitleEl = el("span", { className: "pane-title" }, ["Campfire Server"]);
    const sidebarScrollEl = el("div", { className: "sidebar-scroll" });
    const profileFooterHost = el("div", { className: "profile-footer-host" });
    const sidebarEl = el("aside", { className: this.state.sidebarOpen ? "sidebar open" : "sidebar" }, [
      el("div", { className: "pane-header" }, [
        sidebarTitleEl,
        el(
          "button",
          {
            className: "ghost mobile-only",
            "aria-label": "Close navigation menu",
            onClick: () => {
              this.state.sidebarOpen = false;
              this._syncDrawerClasses();
            },
          },
          ["✕"],
        ),
      ]),
      sidebarScrollEl,
      profileFooterHost,
    ]);

    const headerHost = el("div", { className: "header-host" });
    const bridgeBannerHost = el("div", { className: "bridge-banner-host" });
    const archivedBannerHost = el("div", { className: "archived-banner-host" });
    const mediaStripHost = el("div", { className: "media-strip-host" });
    const portalPartyStripHost = el("div", { className: "portal-party-strip-host" });
    const callBarHost = el("div", { className: "call-bar-host" });
    const messageListEl = el("div", { className: "message-list" });
    const toysHost = el("div", { className: "toys-host" });

    const composerPopupHost = el("div", {});
    const composerFileInput = el("input", {
      type: "file",
      className: "composer-file-input-hidden",
      "aria-label": "Upload encrypted attachment",
      onChange: (e) => {
        const file = e.target?.files?.[0] ?? null;
        if (e.target) {
          try {
            e.target.value = "";
          } catch {
            // Ignore reset errors on mock inputs.
          }
        }
        if (file) {
          void this.uploadAndSendAttachment(file);
        }
      },
    });
    const composerAttachBtn = el(
      "button",
      {
        type: "button",
        className: "ghost composer-attach-btn",
        "aria-label": "Attach file",
        title: "Attach encrypted file",
        onClick: () => {
          if (composerFileInput.disabled) return;
          if (typeof composerFileInput.click === "function") composerFileInput.click();
        },
      },
      ["📎"],
    );
    const composerInput = el("textarea", {
      rows: "1",
      className: "composer-input",
      "aria-label": "Message composer",
      title: "Enter to send · Shift+Enter for new line",
      placeholder: "Message (supports /commands, **bold**, `code`, links)…",
      value: this.state.composerText,
      onInput: (e) => {
        this.state.composerText = e.target.value;
        autoGrowTextarea(e.target, COMPOSER_MAX_HEIGHT_PX);
        this.updateCommandAutocomplete(this.state.composerText);
        this.renderCommandPopupOnly(composerPopupHost);
      },
      onKeyDown: (e) => {
        if (!e || e.isComposing) return;
        const key = String(e.key || "");
        if (key === "Enter" && !e.shiftKey) {
          if (typeof e.preventDefault === "function") e.preventDefault();
          void this.submitComposer();
          return;
        }
        if ((e.ctrlKey || e.metaKey) && !e.altKey) {
          const lower = key.toLowerCase();
          let wrap = null;
          if (lower === "b") wrap = "**";
          else if (lower === "i") wrap = "*";
          else if (lower === "u") wrap = "__";
          if (wrap) {
            if (typeof e.preventDefault === "function") e.preventDefault();
            const res = wrapComposerSelection(composerInput, wrap, wrap);
            this.state.composerText = res.value;
            autoGrowTextarea(composerInput, COMPOSER_MAX_HEIGHT_PX);
            this.updateCommandAutocomplete(this.state.composerText);
            this.renderCommandPopupOnly(composerPopupHost);
          }
        }
      },
    });
    const composerSendBtn = el(
      "button",
      {
        type: "submit",
        className: "primary",
        title: "Enter to send · Shift+Enter for new line",
      },
      ["Send"],
    );
    const composerWrap = el("div", { className: "composer-wrap" }, [
      composerPopupHost,
      el(
        "form",
        {
          className: "composer-form",
          onSubmit: (e) => {
            e.preventDefault();
            this.submitComposer();
          },
        },
        [composerFileInput, composerAttachBtn, composerInput, composerSendBtn],
      ),
    ]);

    const chatMainEl = el("main", { className: "chat-main" }, [
      headerHost,
      bridgeBannerHost,
      archivedBannerHost,
      mediaStripHost,
      portalPartyStripHost,
      callBarHost,
      messageListEl,
      toysHost,
      composerWrap,
    ]);

    const railTitleEl = el("span", { className: "pane-title" }, ["Home · Friends"]);
    const railScrollEl = el("div", { className: "rail-scroll" });
    const friendsLabelEl = el("div", { className: "section-label" }, ["Friends"]);
    const friendAddInput = el("input", {
      type: "text",
      className: "friend-add-input",
      "aria-label": "Add friend by handle",
      placeholder: "username@domain",
      value: this.state.friendHandleInput,
      onInput: (e) => {
        this.state.friendHandleInput = e.target.value;
      },
    });
    const friendAddForm = el(
      "form",
      {
        className: "friend-add-form",
        onSubmit: (e) => {
          e.preventDefault();
          void this.sendFriendRequest(this.state.friendHandleInput);
        },
      },
      [friendAddInput, el("button", { type: "submit", className: "compact-btn" }, ["Add"])],
    );
    const railListHost = el("div", { className: "rail-list-host" });
    railScrollEl.appendChild(friendsLabelEl);
    railScrollEl.appendChild(friendAddForm);
    railScrollEl.appendChild(railListHost);

    const rightRailEl = el("aside", { className: this.state.railOpen ? "right-rail open" : "right-rail" }, [
      el("div", { className: "pane-header" }, [
        railTitleEl,
        el(
          "button",
          {
            className: "ghost mobile-only",
            "aria-label": "Close friends panel",
            onClick: () => {
              this.state.railOpen = false;
              this._syncDrawerClasses();
            },
          },
          ["✕"],
        ),
      ]),
      railScrollEl,
    ]);

    const workspaceEl = el("div", { className: "workspace" }, [
      sidebarEl,
      chatMainEl,
      rightRailEl,
    ]);

    replaceChildrenSafe(this._shell.viewHost, [workspaceEl]);
    this._shell.mountedView = "workspace";
    this._shell.authView = null;
    this._shell.authRefs = null;
    this._shell.authMode = null;
    this._shell.virtualList = new VirtualMessageList(messageListEl, document);
    this._shell.workspace = {
      workspaceEl,
      sidebarEl,
      sidebarTitleEl,
      sidebarScrollEl,
      profileFooterHost,
      headerHost,
      bridgeBannerHost,
      archivedBannerHost,
      mediaStripHost,
      portalPartyStripHost,
      callBarHost,
      messageListEl,
      toysHost,
      composerPopupHost,
      composerWrap,
      composerFileInput,
      composerAttachBtn,
      composerInput,
      composerSendBtn,
      rightRailEl,
      railTitleEl,
      railScrollEl,
      friendsLabelEl,
      friendAddForm,
      friendAddInput,
      railListHost,
    };
    return true;
  }

  _teardownWorkspaceShell() {
    this._stopToyTimerTick();
    if (this._shell.virtualList) {
      this._shell.virtualList.destroy();
      this._shell.virtualList = null;
    }
    this._shell.workspace = null;
    this._shell.campsiteRefs = null;
    this._campsiteCanvas = null;
    this._lastCampsiteNodes = [];
    this._shell.toyTimerRefs = null;
    this._shell.mountedView = null;
  }

  _syncDrawerClasses() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    const nextSidebar = this.state.sidebarOpen ? "sidebar open" : "sidebar";
    if (ws.sidebarEl.className !== nextSidebar) {
      ws.sidebarEl.className = nextSidebar;
    }
    const nextRail = this.state.railOpen ? "right-rail open" : "right-rail";
    if (ws.rightRailEl.className !== nextRail) {
      ws.rightRailEl.className = nextRail;
    }
  }

  _patchBanners() {
    const pqBanner = this.renderPqBanner();
    const guestBanner = this.renderGuestBanner();
    const dmCallBanner = this.renderIncomingDmCallBanner();
    const pinBanner = this.renderPinMismatchBanner();
    const noticeBanner = this.renderNoticeBanner();
    replaceChildrenSafe(this._shell.bannersHost, [pqBanner, guestBanner, dmCallBanner, pinBanner, noticeBanner]);
  }

  _patchSidebar() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    const isGuest = Boolean(this.state.guestMode);
    ws.sidebarTitleEl.textContent = isGuest && this.state.guestPeer
      ? sanitizeRemoteDisplay(this.state.guestPeer.communityName || this.state.guestPeer.domain, 64)
      : "Campfire Server";
    const saved = saveScrollTop(ws.sidebarScrollEl);
    replaceChildrenSafe(ws.sidebarScrollEl, this._buildSidebarNavItems());
    restoreScrollTop(ws.sidebarScrollEl, saved);
  }

  _patchProfileFooter() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    replaceChildrenSafe(ws.profileFooterHost, [this._buildProfileFooter()]);
  }

  _buildBridgeBoundaryBanner() {
    const ch = this.state.channels.find((c) => c.id === this.state.activeChannelId);
    const activeBridges = this._getChannelActiveBridges(ch);
    const bannerText = formatBridgeBoundaryBannerText(activeBridges);
    if (!bannerText) return null;
    const botNames = activeBridges
      .map((b) => sanitizeRemoteDisplay(b.display_name || b.username, 64))
      .join(", ");
    return el(
      "div",
      {
        className: "bridge-boundary-banner",
        role: "status",
        title: `Verified bridge bot(s): ${botNames}`,
      },
      [el("span", {}, [bannerText])],
    );
  }

  _buildArchivedChannelBanner() {
    const ch = this.state.channels.find((c) => c.id === this.state.activeChannelId);
    if (!ch || ch.is_archived !== true) return null;
    return el(
      "div",
      {
        className: "archived-readonly-banner",
        role: "status",
      },
      [
        el("span", { className: "badge archived" }, ["[Archived]"]),
        el("span", {}, ["Read-only archive — new messages cannot be posted in this channel."]),
      ],
    );
  }

  _buildMediaSyncStrip() {
    const chId = String(this.state.activeChannelId ?? "").trim().toLowerCase();
    if (!chId) return null;
    const bard = this._getBardState(chId);
    const cowatch = this._getCowatchState(chId);
    const showBard = Boolean(bard && bard.enabled);
    const showCowatch = Boolean(cowatch && cowatch.active);
    if (!showBard && !showCowatch) return null;

    const myUid = String(this.state.user?.id ?? "").trim().toLowerCase();
    const sections = [];

    if (showBard) {
      const mode = normalizeBardListenMode(this.state.bardListenMode);
      const isSolo = mode === "solo_jukebox";
      const queueLen = Array.isArray(bard.queue) ? bard.queue.length : 0;
      const currentItem = queueLen > 0 ? bard.queue[bard.current_index] ?? bard.queue[0] : null;
      const sourceLabel = currentItem
        ? currentItem.source_kind === "local_stream"
          ? "Local Stream"
          : "Jukebox"
        : "";
      const trackLabel = currentItem
        ? `Track ${bard.current_index + 1}/${queueLen} · ${sourceLabel}`
        : "Queue empty";
      const statusText = isSolo
        ? "Solo Jukebox (Room Aux muted)"
        : bard.playing
          ? "Playing"
          : "Paused";
      const posText = currentItem
        ? currentItem.duration_ms > 0
          ? `${formatDurationMs(bard.position_ms)} / ${formatDurationMs(currentItem.duration_ms)}`
          : formatDurationMs(bard.position_ms)
        : "";

      sections.push(
        el("div", { className: "bard-ticker-bar", role: "region", "aria-label": "Bard Mode" }, [
          el("div", { className: "bard-ticker-info" }, [
            el("span", { className: "badge bard" }, ["Bard Mode"]),
            el(
              "span",
              { className: bard.playing && !isSolo ? "badge live" : "badge" },
              [statusText],
            ),
            el("span", { className: "bard-track-label" }, [trackLabel]),
            posText ? el("span", { className: "muted" }, [posText]) : null,
          ]),
          el(
            "div",
            {
              className: "bard-mode-toggle",
              role: "group",
              "aria-label": "Bard audio mode",
            },
            [
              el(
                "button",
                {
                  type: "button",
                  className: !isSolo
                    ? "bard-mode-btn bard-mode-room_aux active"
                    : "bard-mode-btn bard-mode-room_aux",
                  "aria-pressed": !isSolo ? "true" : "false",
                  title: "Listen to the shared, room-synced Bard Mode audio stream.",
                  onClick: () => this.setBardListenMode("room_aux"),
                },
                ["Room Aux"],
              ),
              el(
                "button",
                {
                  type: "button",
                  className: isSolo
                    ? "bard-mode-btn bard-mode-solo_jukebox active"
                    : "bard-mode-btn bard-mode-solo_jukebox",
                  "aria-pressed": isSolo ? "true" : "false",
                  title: "Opt out locally: mute Room Aux and listen to your personal jukebox instead.",
                  onClick: () => this.setBardListenMode("solo_jukebox"),
                },
                ["Solo Jukebox"],
              ),
            ],
          ),
        ]),
      );
    }

    if (showCowatch) {
      const presenterName = this._resolveDisplayName(cowatch.presenter_user_id);
      const statusLabel = cowatch.playing ? "Playing" : "Paused";
      const posLabel = formatDurationMs(cowatch.position_ms);
      const rateSuffix = cowatch.playback_rate !== 1 ? ` · ${cowatch.playback_rate}x` : "";
      const bitrateSuffix =
        cowatch.max_bitrate_kbps > 0 ? ` · ${cowatch.max_bitrate_kbps} kbps` : "";
      const surfaceLabel = cowatch.surface_id || "Screen_main";

      sections.push(
        el("div", { className: "cowatch-strip", role: "region", "aria-label": "Co-Watch" }, [
          el("div", { className: "row-inline" }, [
            el(
              "span",
              { className: cowatch.playing ? "badge cowatch-playing" : "badge cowatch-paused" },
              [`Co-Watch: ${statusLabel}`],
            ),
            el("span", { className: "cowatch-presenter" }, [`Presenter: ${presenterName}`]),
            el("span", { className: "muted" }, [
              `${surfaceLabel} · ${posLabel}${rateSuffix}${bitrateSuffix}`,
            ]),
          ]),
        ]),
      );

      const isHandoffTarget =
        Boolean(myUid) &&
        Boolean(cowatch.pending_handoff_to_user_id) &&
        cowatch.pending_handoff_to_user_id === myUid;
      const isPresenterPendingHandoff =
        Boolean(myUid) &&
        Boolean(cowatch.presenter_user_id) &&
        cowatch.presenter_user_id === myUid &&
        Boolean(cowatch.pending_handoff_to_user_id) &&
        cowatch.pending_handoff_to_user_id !== myUid;
      if (isHandoffTarget) {
        sections.push(
          el(
            "div",
            {
              className: "cowatch-handoff-banner",
              role: "alert",
              "aria-label": "Pass the Remote handoff request",
            },
            [
              el("span", { className: "cowatch-handoff-text" }, [
                `Pass the Remote — ${presenterName} wants to hand you Co-Watch control.`,
              ]),
              el("div", { className: "row-inline" }, [
                el(
                  "button",
                  {
                    type: "button",
                    className: "primary compact-btn cowatch-handoff-accept",
                    onClick: () => void this.respondCowatchHandoff(chId, "accept"),
                  },
                  ["Accept"],
                ),
                el(
                  "button",
                  {
                    type: "button",
                    className: "danger compact-btn cowatch-handoff-decline",
                    onClick: () => void this.respondCowatchHandoff(chId, "decline"),
                  },
                  ["Decline"],
                ),
              ]),
            ],
          ),
        );
      } else if (isPresenterPendingHandoff) {
        const targetName = this._resolveDisplayName(cowatch.pending_handoff_to_user_id);
        sections.push(
          el(
            "div",
            {
              className: "cowatch-handoff-banner",
              role: "status",
              "aria-label": "Pending Pass the Remote handoff",
            },
            [
              el("span", { className: "cowatch-handoff-text" }, [
                `Waiting for ${targetName}...`,
              ]),
              el("div", { className: "row-inline" }, [
                el(
                  "button",
                  {
                    type: "button",
                    className: "ghost compact-btn cowatch-handoff-cancel",
                    onClick: () => void this.respondCowatchHandoff(chId, "cancel"),
                  },
                  ["Cancel"],
                ),
              ]),
            ],
          ),
        );
      }
    }

    return el("div", { className: "media-sync-strip" }, sections);
  }

  _buildPortalPartyStrip() {
    const chId = String(this.state.activeChannelId ?? "").trim().toLowerCase();
    if (!chId) return null;
    const portals = this._getChannelPortals(chId);
    const party = this._getChannelParty(chId);
    const whisperContainer = this.state.partyWhisperStatusByChannel;
    const whisper =
      whisperContainer && typeof whisperContainer === "object" && Object.hasOwn(whisperContainer, chId)
        ? whisperContainer[chId]
        : null;
    const visitContainer = this.state.visitKeysByChannel;
    const visitKey =
      visitContainer && typeof visitContainer === "object" && Object.hasOwn(visitContainer, chId)
        ? visitContainer[chId]
        : null;
    if (portals.length === 0 && !party && !whisper?.available && !visitKey?.available) {
      return null;
    }

    const selectedPortalId = this._getSelectedPortalId(chId);
    const selectedPortal =
      (selectedPortalId ? portals.find((p) => p.portal_id === selectedPortalId) : null) ??
      portals.find((p) => p.warmth_status === "warm") ??
      portals[0] ??
      null;

    const portalBadges = portals.map((portal) => {
      const isSelected = Boolean(selectedPortal && selectedPortal.portal_id === portal.portal_id);
      const baseWarmthClass =
        portal.warmth_status === "warm"
          ? "portal-badge portal-warm"
          : portal.warmth_status === "full"
            ? "portal-badge portal-full"
            : "portal-badge portal-offline";
      const warmthClass = isSelected ? `${baseWarmthClass} selected` : baseWarmthClass;
      const warmthLabel =
        portal.warmth_status === "warm"
          ? "Warm (open)"
          : portal.warmth_status === "full"
            ? "Full"
            : "Offline";
      const seatWord = portal.open_seats === 1 ? "seat" : "seats";
      const seatsText =
        portal.max_occupants > 0
          ? ` · ${portal.open_seats} ${seatWord} open (${portal.occupant_count}/${portal.max_occupants})`
          : portal.open_seats > 0
            ? ` · ${portal.open_seats} ${seatWord} open`
            : "";
      return el(
        "button",
        {
          type: "button",
          className: warmthClass,
          title: `${portal.target_domain} · ${warmthLabel} · Click to select for party travel`,
          "data-portal-id": portal.portal_id,
          "aria-pressed": isSelected ? "true" : "false",
          onClick: () => {
            this._setSelectedPortalId(chId, portal.portal_id);
            this.render(RENDER_REGIONS.HEADER);
          },
        },
        [`${portal.display_label} · ${warmthLabel}${seatsText}`],
      );
    });

    const myUid = String(this.state.user?.id ?? "").trim().toLowerCase();
    const inParty = Boolean(party && myUid && party.member_ids.includes(myUid));
    const isGathering = Boolean(party && party.status === "gathering");

    const controls = [];
    if (!party) {
      controls.push(
        el(
          "button",
          {
            type: "button",
            className: "compact-btn party-gather-btn",
            onClick: () => void this.gatherChannelParty(chId, selectedPortal),
          },
          ["Gather Party"],
        ),
      );
    } else {
      controls.push(
        el("span", { className: "badge live party-count-badge" }, [
          `Party (${party.member_ids.length})`,
        ]),
      );
      if (!inParty && isGathering) {
        controls.push(
          el(
            "button",
            {
              type: "button",
              className: "primary compact-btn party-join-btn",
              onClick: () => void this.joinChannelParty(chId, party.party_id),
            },
            ["Join"],
          ),
        );
      }
      if (inParty && isGathering) {
        controls.push(
          el(
            "button",
            {
              type: "button",
              className: "compact-btn party-leave-btn",
              onClick: () => void this.leaveChannelParty(chId, party.party_id),
            },
            ["Leave"],
          ),
        );
      }
      if (portals.length > 0 && party.status !== "departed") {
        controls.push(
          el(
            "button",
            {
              type: "button",
              className: "primary compact-btn party-depart-btn",
              onClick: () => void this.departChannelParty(chId, selectedPortal),
            },
            ["Depart Together"],
          ),
        );
      }
      controls.push(
        el(
          "button",
          {
            type: "button",
            className: "compact-btn party-return-btn",
            onClick: () => void this.returnHomeChannelParty(chId),
          },
          ["Return Home Together"],
        ),
      );
    }

    if (whisper?.available) {
      controls.push(
        el(
          "span",
          {
            className: "badge party-whisper-badge",
            title:
              "Private end-to-end encrypted audio/text channel shared only with your current travel party (rotates each party epoch).",
          },
          [`Squad Whisper (MEK_party · e${whisper.party_epoch})`],
        ),
      );
    }
    if (visitKey?.available) {
      controls.push(
        el(
          "span",
          {
            className: "badge visit-key-badge",
            title:
              "Temporary end-to-end encrypted room key for visiting guests; automatically rotates when a party leaves or returns home.",
          },
          [`CEK_visit ready · e${visitKey.visit_epoch}`],
        ),
      );
    }

    return el(
      "div",
      {
        className: "portal-party-strip",
        role: "region",
        "aria-label": "Portal Warmth & Party Travel",
      },
      [
        portalBadges.length > 0
          ? el("div", { className: "portal-warmth-badges" }, portalBadges)
          : null,
        el("div", { className: "party-travel-controls" }, controls),
      ],
    );
  }

  _patchHeader() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    replaceChildrenSafe(ws.headerHost, [this._buildHeaderContent()]);
    if (ws.bridgeBannerHost) {
      const banner = this._buildBridgeBoundaryBanner();
      replaceChildrenSafe(ws.bridgeBannerHost, banner ? [banner] : []);
    }
    if (ws.archivedBannerHost) {
      const archivedBanner = this._buildArchivedChannelBanner();
      replaceChildrenSafe(ws.archivedBannerHost, archivedBanner ? [archivedBanner] : []);
    }
    if (ws.mediaStripHost) {
      const mediaStrip = this._buildMediaSyncStrip();
      replaceChildrenSafe(ws.mediaStripHost, mediaStrip ? [mediaStrip] : []);
    }
    if (ws.portalPartyStripHost) {
      const portalPartyStrip = this._buildPortalPartyStrip();
      replaceChildrenSafe(ws.portalPartyStripHost, portalPartyStrip ? [portalPartyStrip] : []);
    }
  }

  _patchCallBar() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    const bar = this.renderCallBar();
    replaceChildrenSafe(ws.callBarHost, bar ? [bar] : []);
  }

  _patchMessages() {
    const ws = this._shell?.workspace;
    const vl = this._shell?.virtualList;
    if (!ws || !vl) return;
    const chId = this.state.activeChannelId;
    const activeChannel = this.state.channels.find((c) => c.id === chId) ?? null;
    const messages = this.state.messagesByChannel[chId] ?? [];
    const emptyEl = el("div", { className: "muted" }, ["No messages yet. Say hello or type /help."]);
    vl.update({
      channelId: chId || "",
      items: messages,
      getKey: (m, i) => (m && m.id !== undefined && m.id !== null && m.id !== "" ? String(m.id) : `idx:${i}`),
      getSig: (m) => this._messageRowSig(m, activeChannel),
      renderRow: (m) => this._buildMessageRow(m, activeChannel),
      emptyEl,
    });
  }

  _patchToys() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    const panel = this.renderToysPanel();
    replaceChildrenSafe(ws.toysHost, panel ? [panel] : []);
  }

  _patchToysTimer() {
    const refs = this._shell?.toyTimerRefs;
    if (!this.state.toysOpen || !refs || refs.channelId !== this.state.activeChannelId) {
      return;
    }
    const toys = this.getChannelToys(this.state.activeChannelId);
    const timer = toys.timer;
    const remaining = computeTimerRemainingMs(timer, Date.now());
    if (timer.status !== refs.renderedStatus) {
      this._patchToys();
      return;
    }
    refs.displayEl.textContent = formatTimerMs(remaining);
  }

  _patchComposer() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    const activeChannel = this.state.channels.find((c) => c.id === this.state.activeChannelId) ?? null;
    const isArchived = activeChannel?.is_archived === true;
    syncInputValue(ws.composerInput, this.state.composerText);
    ws.composerInput.setAttribute(
      "placeholder",
      isArchived
        ? "Archived channel (read-only)"
        : "Message (supports /commands, **bold**, `code`, links)…",
    );
    ws.composerInput.disabled = isArchived;
    autoGrowTextarea(ws.composerInput, COMPOSER_MAX_HEIGHT_PX);
    if (ws.composerAttachBtn) {
      ws.composerAttachBtn.disabled = isArchived;
    }
    if (ws.composerFileInput) {
      ws.composerFileInput.disabled = isArchived;
    }
    if (ws.composerSendBtn) {
      ws.composerSendBtn.disabled = isArchived;
    }
    if (ws.composerWrap) {
      ws.composerWrap.className = isArchived ? "composer-wrap archived-readonly" : "composer-wrap";
    }
    if (isArchived) {
      this.state.commandMatches = [];
    }
    this.renderCommandPopupOnly(ws.composerPopupHost);
  }

  _patchRightRail() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    const isGuest = Boolean(this.state.guestMode);
    ws.railTitleEl.textContent = isGuest ? "Channel Visitors" : "Home · Friends";
    ws.friendsLabelEl.className = isGuest ? "section-label hidden" : "section-label";
    ws.friendAddForm.className = isGuest ? "friend-add-form hidden" : "friend-add-form";
    syncInputValue(ws.friendAddInput, this.state.friendHandleInput);
    const saved = saveScrollTop(ws.railScrollEl);
    replaceChildrenSafe(ws.railListHost, this._buildRightRailListItems());
    restoreScrollTop(ws.railScrollEl, saved);
  }

  _renderLightbox() {
    const lb = this.state.lightbox;
    const safeSrc = typeof lb?.src === "string" ? lb.src.trim() : "";
    if (!safeSrc || !LIGHTBOX_SRC_ALLOWLIST_RE.test(safeSrc)) return null;
    const safeFilename = sanitizeLightboxLabel(lb.filename, 128);
    const safeAlt = sanitizeLightboxLabel(lb.alt, 128) || "Image preview";
    const close = () => this.closeLightbox();
    return el(
      "div",
      {
        className: "lightbox-backdrop",
        onClick: (e) => {
          if (e.target === e.currentTarget) close();
        },
      },
      [
        el(
          "div",
          {
            className: "lightbox-dialog",
            role: "dialog",
            "aria-modal": "true",
            "aria-label": safeFilename || safeAlt || "Image preview",
          },
          [
            el(
              "button",
              {
                type: "button",
                className: "ghost lightbox-close",
                "aria-label": "Close image preview",
                onClick: close,
              },
              ["✕"],
            ),
            el("img", {
              className: "lightbox-img",
              src: safeSrc,
              alt: safeAlt,
            }),
            safeFilename
              ? el("div", { className: "lightbox-caption" }, [safeFilename])
              : null,
          ],
        ),
      ],
    );
  }

  _patchModal() {
    if (this.state.modal !== "campsite" || this.state.guestMode) {
      this._shell.campsiteRefs = null;
      this._campsiteCanvas = null;
      this._lastCampsiteNodes = [];
    }
    const prevModalName = this._shell.modalName;
    const modal = this.renderModal();
    const lightbox = this._renderLightbox();
    if (!modal && !lightbox) {
      this._shell.modalName = null;
      this._shell.campsiteRefs = null;
      this._campsiteCanvas = null;
      this._lastCampsiteNodes = [];
      replaceChildrenSafe(this._shell.modalHost, []);
      if (prevModalName && this._modalPrevFocus && typeof this._modalPrevFocus.focus === "function") {
        const target = this._modalPrevFocus;
        this._modalPrevFocus = null;
        try {
          target.focus();
        } catch {
          // Ignore focus errors on detached elements.
        }
      }
      return;
    }
    if (!prevModalName && typeof document !== "undefined" && document.activeElement) {
      this._modalPrevFocus = document.activeElement;
    }
    this._shell.modalName = this.state.modal || (lightbox ? "lightbox" : null);
    const overlays = [];
    if (modal) overlays.push(modal);
    if (lightbox) overlays.push(lightbox);
    replaceChildrenSafe(this._shell.modalHost, overlays);
    if (this.state.modal === "tabletop") {
      this._renderTabletopCanvas();
    }
  }

  render(mask = RENDER_REGIONS.ALL) {
    const effectiveMask = typeof mask === "number" ? mask : RENDER_REGIONS.ALL;
    if (this.root.getAttribute?.("data-view") !== this.state.view) {
      this.root.setAttribute("data-view", this.state.view);
    }

    if (effectiveMask & RENDER_REGIONS.BANNERS) {
      this._patchBanners();
    }

    if (this.state.view === "workspace") {
      const justMounted = this._ensureWorkspaceShell();
      const wsMask = justMounted ? RENDER_REGIONS.ALL : effectiveMask;
      this._syncDrawerClasses();
      if (wsMask & RENDER_REGIONS.SIDEBAR) this._patchSidebar();
      if (wsMask & RENDER_REGIONS.PROFILE_FOOTER) this._patchProfileFooter();
      if (wsMask & RENDER_REGIONS.HEADER) this._patchHeader();
      if (wsMask & RENDER_REGIONS.CALL_BAR) this._patchCallBar();
      if (wsMask & RENDER_REGIONS.MESSAGES) this._patchMessages();
      if (wsMask & RENDER_REGIONS.TOYS) {
        this._patchToys();
      } else if (wsMask & RENDER_REGIONS.TOYS_TIMER) {
        this._patchToysTimer();
      }
      if (wsMask & RENDER_REGIONS.COMPOSER) this._patchComposer();
      if (wsMask & RENDER_REGIONS.RIGHT_RAIL) this._patchRightRail();
    } else {
      if (this._shell.mountedView === "workspace") {
        this._teardownWorkspaceShell();
      }
      const pqNow = isPqAvailable();
      const canToggleMfaInPlace =
        this._shell.mountedView === "auth" &&
        this._shell.authMode === this.state.authMode &&
        this._shell.authPqAvailable === pqNow &&
        Boolean(this._shell.authRefs?.mfaField);
      const shouldRebuildAuth =
        this._shell.mountedView !== "auth" ||
        this._shell.authMode !== this.state.authMode ||
        this._shell.authPqAvailable !== pqNow ||
        (!canToggleMfaInPlace && effectiveMask === RENDER_REGIONS.ALL) ||
        (!this._shell.authRefs?.mfaField && this._shell.authMfaRequired !== Boolean(this.state.mfaRequired));
      if (shouldRebuildAuth) {
        const authNode = this.renderAuthView();
        replaceChildrenSafe(this._shell.viewHost, [authNode]);
        this._shell.mountedView = "auth";
        this._shell.authView = authNode;
        this._shell.authMode = this.state.authMode;
        this._shell.authPqAvailable = pqNow;
        this._shell.authMfaRequired = Boolean(this.state.mfaRequired);
      } else if (this._shell.authRefs?.mfaField) {
        this._shell.authRefs.mfaField.className = this.state.mfaRequired ? "field" : "field hidden";
        this._shell.authMfaRequired = Boolean(this.state.mfaRequired);
      }
    }

    if (effectiveMask & RENDER_REGIONS.MODAL) {
      this._patchModal();
    } else if (effectiveMask & RENDER_REGIONS.CAMPSITE_BODY) {
      if (this.state.modal === "campsite" && !this.state.guestMode) {
        if (this._shell.modalName === "campsite" && this._shell.campsiteRefs) {
          this._patchCampsiteBody();
        } else {
          this._patchModal();
        }
      }
    }
  }
}

if (typeof document !== "undefined") {
  const root = document.getElementById("app");
  if (root) {
    new CampfireApp(root);
  }
}
