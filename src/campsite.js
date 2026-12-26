/**
 * Phase 9 — "The Campsite" Discovery Graph & Constellation Explorer (`0%` 3D GPU).
 *
 * Pure JS + 2D Canvas API implementation aligned with PROTOCOL.md v0.11.
 *
 * SECURITY INVARIANTS:
 * - Zero hardcoded hex colors: canvas styling reads CSS custom properties from
 *   `getComputedStyle(canvas)` (or caller-supplied themeColors object).
 * - Strict canonical ASCII JSON serialization matching Python:
 *   `json.dumps(card, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
 * - Strict validation of Server Card schema, origin match, HTTPS enforcement,
 *   TTL/skew bounds, key/signature byte lengths, SHA-384 key fingerprint, and
 *   optional Hybrid Ed25519+ML-DSA-65 verifier hook.
 */

import { constantTimeEqual, isLoopbackHost } from "./api.js";
import { toHex, utf8Encode } from "./crypto.js";

export const SERVER_CARD_SIG_DOMAIN = "campfire-server-card-v1|";
export const SERVER_CARD_SCHEMA_VERSION = 1;
export const SERVER_CARD_MAX_TTL_SECONDS = 86400;
export const SERVER_CARD_MAX_CLOCK_SKEW_SECONDS = 300;
export const SERVER_CARD_MAX_COMMUNITY_NAME_LEN = 120;
export const SERVER_CARD_MAX_DESCRIPTION_LEN = 500;
export const SERVER_CARD_MAX_TAGS = 12;
export const SERVER_CARD_MAX_ROOMS = 32;
export const SERVER_CARD_MAX_PORTALS = 64;
export const SERVER_CARD_MAX_PUBLIC_LINK_LEN = 512;
export const HYBRID_SIG_PUB_LEN = 1984;
export const HYBRID_SIG_LEN = 3373;

const DOMAIN_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TAG_RE = /^[a-z0-9-]{1,24}$/;
const HEX_SHA384_LOWER_RE = /^[0-9a-f]{96}$/;
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
const ALLOWED_ROOM_TYPES = new Set(["text", "video", "campfire"]);
const ALLOWED_FED_ACCESS = new Set(["federated_public", "federated_allowlist"]);
const REQUIRED_ROOM_KEYS = [
  "channel_id",
  "name",
  "type",
  "scene_id",
  "theme_tag",
  "federation_access",
  "occupant_count",
  "max_occupants",
];

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function hasControlOrWhitespace(value) {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || /\s/.test(value[i])) {
      return true;
    }
  }
  return false;
}

function compareUnicodeCodePoints(a, b) {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const ca = a.codePointAt(i);
    const cb = b.codePointAt(j);
    if (ca !== cb) return ca < cb ? -1 : 1;
    i += ca > 0xffff ? 2 : 1;
    j += cb > 0xffff ? 2 : 1;
  }
  if (i < a.length) return 1;
  if (j < b.length) return -1;
  return 0;
}

function escapeJsonStringAscii(str) {
  let out = '"';
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code === 0x22) {
      out += '\\"';
    } else if (code === 0x5c) {
      out += "\\\\";
    } else if (code === 0x08) {
      out += "\\b";
    } else if (code === 0x0c) {
      out += "\\f";
    } else if (code === 0x0a) {
      out += "\\n";
    } else if (code === 0x0d) {
      out += "\\r";
    } else if (code === 0x09) {
      out += "\\t";
    } else if (code < 0x20 || code >= 0x7f) {
      // Iterating UTF-16 code units emits lowercase \uXXXX escapes and proper
      // surrogate pairs (e.g. U+1F525 -> \ud83d\udd25) and escapes DEL (0x7f ->
      // \u007f), matching Python 3 `json.dumps(..., ensure_ascii=True)` byte-for-byte.
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    } else {
      out += str[i];
    }
  }
  out += '"';
  return out;
}

/**
 * Serialize a JSON value to compact ASCII-escaped JSON with sorted keys,
 * matching Python `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
 */
export function canonicalJsonCompact(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("Non-finite numbers are not valid in canonical JSON.");
    }
    if (Object.is(value, -0)) return "0";
    return JSON.stringify(value);
  }
  if (t === "string") {
    return escapeJsonStringAscii(value);
  }
  if (Array.isArray(value)) {
    let out = "[";
    for (let i = 0; i < value.length; i += 1) {
      if (i > 0) out += ",";
      out += canonicalJsonCompact(value[i]);
    }
    out += "]";
    return out;
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort(compareUnicodeCodePoints);
    let out = "{";
    for (let i = 0; i < keys.length; i += 1) {
      if (i > 0) out += ",";
      const k = keys[i];
      out += `${escapeJsonStringAscii(k)}:${canonicalJsonCompact(value[k])}`;
    }
    out += "}";
    return out;
  }
  throw new TypeError(`Unsupported value type in canonical JSON: ${t}`);
}

function normalizeHost(raw) {
  let cleaned = String(raw ?? "").trim().toLowerCase();
  if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
    cleaned = cleaned.slice(1, -1);
  }
  return cleaned.replace(/\.+$/, "");
}

function parseStrictUtcIso(raw) {
  if (typeof raw !== "string" || !raw.trim()) return null;
  const text = raw.trim();
  if (!text.endsWith("Z") && !text.endsWith("+00:00")) {
    return null;
  }
  const isoMatch =
    /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|\+00:00)$/.exec(text);
  if (!isoMatch) return null;
  const ms = Date.parse(text);
  if (!Number.isFinite(ms)) return null;
  return new Date(ms);
}

function decodeBase64Strict(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length % 4 !== 0 || !BASE64_RE.test(trimmed)) {
    return null;
  }
  try {
    let bytes;
    if (typeof globalThis.atob === "function") {
      const bin = globalThis.atob(trimmed);
      bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) {
        bytes[i] = bin.charCodeAt(i);
      }
    } else if (typeof globalThis.Buffer === "function") {
      bytes = new Uint8Array(globalThis.Buffer.from(trimmed, "base64"));
    } else {
      return null;
    }
    return bytes;
  } catch {
    return null;
  }
}

function validatePublicLink(rawLink) {
  if (rawLink === null || rawLink === undefined) return { ok: true, value: null };
  if (typeof rawLink !== "string") {
    return { ok: false, code: "invalid_public_link", error: "public_link must be a string or null." };
  }
  const cleaned = rawLink.trim();
  if (!cleaned) return { ok: true, value: null };
  if (cleaned.length > SERVER_CARD_MAX_PUBLIC_LINK_LEN) {
    return {
      ok: false,
      code: "invalid_public_link",
      error: `public_link exceeds ${SERVER_CARD_MAX_PUBLIC_LINK_LEN} characters.`,
    };
  }
  if (hasControlOrWhitespace(cleaned)) {
    return {
      ok: false,
      code: "invalid_public_link",
      error: "public_link must not contain whitespace or control characters.",
    };
  }
  if (cleaned.includes("#")) {
    return {
      ok: false,
      code: "invalid_public_link",
      error: "public_link must not contain fragments.",
    };
  }
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    return { ok: false, code: "invalid_public_link", error: "public_link is malformed." };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, code: "insecure_public_link", error: "public_link must use https://." };
  }
  if (parsed.username || parsed.password || parsed.hostname.length === 0) {
    return {
      ok: false,
      code: "invalid_public_link",
      error: "public_link must not include credentials and must have a hostname.",
    };
  }
  return { ok: true, value: cleaned };
}

function validateListedRooms(rawRooms) {
  if (!Array.isArray(rawRooms)) {
    return { ok: false, code: "invalid_listed_rooms", error: "listed_rooms must be an array." };
  }
  if (rawRooms.length > SERVER_CARD_MAX_ROOMS) {
    return {
      ok: false,
      code: "invalid_listed_rooms",
      error: `listed_rooms exceeds max ${SERVER_CARD_MAX_ROOMS}.`,
    };
  }
  for (const room of rawRooms) {
    if (!isPlainObject(room)) {
      return {
        ok: false,
        code: "invalid_listed_rooms",
        error: "Each listed_rooms entry must be an object.",
      };
    }
    for (const key of REQUIRED_ROOM_KEYS) {
      if (!(key in room)) {
        return {
          ok: false,
          code: "invalid_listed_rooms",
          error: `listed_rooms entry missing field '${key}'.`,
        };
      }
    }
    if (typeof room.channel_id !== "string" || !room.channel_id) {
      return {
        ok: false,
        code: "invalid_listed_rooms",
        error: "listed_rooms.channel_id must be a non-empty string.",
      };
    }
    if (typeof room.name !== "string" || room.name.length < 1 || room.name.length > 100) {
      return {
        ok: false,
        code: "invalid_listed_rooms",
        error: "listed_rooms.name must be 1..100 characters.",
      };
    }
    if (!ALLOWED_ROOM_TYPES.has(room.type)) {
      return {
        ok: false,
        code: "invalid_listed_rooms",
        error: "listed_rooms.type must be text, video, or campfire.",
      };
    }
    if (room.scene_id !== null && typeof room.scene_id !== "string") {
      return {
        ok: false,
        code: "invalid_listed_rooms",
        error: "listed_rooms.scene_id must be a string or null.",
      };
    }
    if (room.theme_tag !== null && typeof room.theme_tag !== "string") {
      return {
        ok: false,
        code: "invalid_listed_rooms",
        error: "listed_rooms.theme_tag must be a string or null.",
      };
    }
    if (!ALLOWED_FED_ACCESS.has(room.federation_access)) {
      return {
        ok: false,
        code: "invalid_listed_rooms",
        error: "listed_rooms.federation_access must be federated_public or federated_allowlist.",
      };
    }
    if (!Number.isInteger(room.occupant_count) || room.occupant_count < 0) {
      return {
        ok: false,
        code: "invalid_listed_rooms",
        error: "listed_rooms.occupant_count must be a non-negative integer.",
      };
    }
    if (!Number.isInteger(room.max_occupants) || room.max_occupants < 2 || room.max_occupants > 16) {
      return {
        ok: false,
        code: "invalid_listed_rooms",
        error: "listed_rooms.max_occupants must be an integer in 2..16.",
      };
    }
  }
  return { ok: true };
}

function validateLinkedPortals(rawPortals) {
  if (!Array.isArray(rawPortals)) {
    return { ok: false, code: "invalid_linked_portals", error: "linked_portals must be an array." };
  }
  if (rawPortals.length > SERVER_CARD_MAX_PORTALS) {
    return {
      ok: false,
      code: "invalid_linked_portals",
      error: `linked_portals exceeds max ${SERVER_CARD_MAX_PORTALS}.`,
    };
  }
  for (const entry of rawPortals) {
    if (typeof entry !== "string" || entry !== entry.toLowerCase() || !DOMAIN_RE.test(entry)) {
      return {
        ok: false,
        code: "invalid_linked_portals",
        error: `Invalid linked_portals domain: ${String(entry)}`,
      };
    }
  }
  return { ok: true };
}

function validateTags(rawTags) {
  if (!Array.isArray(rawTags)) {
    return { ok: false, code: "invalid_tags", error: "tags must be an array." };
  }
  if (rawTags.length > SERVER_CARD_MAX_TAGS) {
    return {
      ok: false,
      code: "invalid_tags",
      error: `tags may contain at most ${SERVER_CARD_MAX_TAGS} entries.`,
    };
  }
  for (const tag of rawTags) {
    if (typeof tag !== "string" || !TAG_RE.test(tag)) {
      return {
        ok: false,
        code: "invalid_tags",
        error: `Invalid tag: ${String(tag)} (must match ^[a-z0-9-]{1,24}$).`,
      };
    }
  }
  return { ok: true };
}

async function computeSha384Hex(bytes) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return null;
  const digest = await subtle.digest("SHA-384", bytes);
  return toHex(new Uint8Array(digest)).toLowerCase();
}

/**
 * Strictly validate a Server Card envelope and optionally invoke a PQ verifier
 * over `SERVER_CARD_SIG_DOMAIN + canonicalJsonCompact(card)`.
 *
 * `verifierFn`, when provided, is called as:
 *   `verifierFn(pubKeyBytes, messageBytes, sigBytes)` -> boolean | Promise<boolean>
 */
export async function validateAndVerifyServerCardEnvelope(
  envelope,
  {
    verifierFn = null,
    expectedDomain = null,
    expectedFingerprint = null,
    now = new Date(),
    allowMissingSubtle = false,
  } = {},
) {
  if (!isPlainObject(envelope)) {
    return { ok: false, code: "invalid_envelope", error: "Server card envelope must be an object." };
  }
  const card = envelope.card;
  const sigB64 = envelope.signature;
  if (!isPlainObject(card)) {
    return { ok: false, code: "missing_card", error: "Server card envelope missing 'card' object." };
  }
  if (typeof sigB64 !== "string" || !sigB64.trim()) {
    return {
      ok: false,
      code: "missing_signature",
      error: "Server card envelope missing 'signature' string.",
    };
  }

  if (card.schema_version !== SERVER_CARD_SCHEMA_VERSION) {
    return {
      ok: false,
      code: "unsupported_schema_version",
      error: "Unsupported server card schema_version.",
    };
  }

  const domain = card.domain;
  if (typeof domain !== "string" || domain !== domain.toLowerCase() || !DOMAIN_RE.test(domain)) {
    return { ok: false, code: "invalid_domain", error: "Invalid server card domain." };
  }
  if (expectedDomain !== null && domain !== String(expectedDomain).trim().toLowerCase()) {
    return {
      ok: false,
      code: "domain_mismatch",
      error: `Server card domain mismatch: got '${domain}', expected '${expectedDomain}'.`,
    };
  }

  const rawApiBase = card.api_base_url;
  if (typeof rawApiBase !== "string" || !rawApiBase.trim() || hasControlOrWhitespace(rawApiBase.trim())) {
    return { ok: false, code: "invalid_api_base_url", error: "Server card missing valid api_base_url." };
  }
  let parsedBase;
  try {
    parsedBase = new URL(rawApiBase.trim());
  } catch {
    return { ok: false, code: "invalid_api_base_url", error: "Server card api_base_url is malformed." };
  }
  if (parsedBase.username || parsedBase.password || parsedBase.hash) {
    return {
      ok: false,
      code: "invalid_api_base_url",
      error: "api_base_url must not contain credentials or fragments.",
    };
  }
  const baseHost = normalizeHost(parsedBase.hostname);
  const isLoopback = isLoopbackHost(baseHost);
  if (parsedBase.protocol !== "https:" && !(parsedBase.protocol === "http:" && isLoopback)) {
    return {
      ok: false,
      code: "insecure_api_base_url",
      error: "api_base_url must use https:// (http:// is only allowed for loopback hosts).",
    };
  }
  if (baseHost !== domain) {
    return {
      ok: false,
      code: "api_base_host_mismatch",
      error: `api_base_url host '${baseHost}' does not match domain '${domain}'.`,
    };
  }

  if (
    typeof card.community_name !== "string" ||
    card.community_name.length < 1 ||
    card.community_name.length > SERVER_CARD_MAX_COMMUNITY_NAME_LEN
  ) {
    return {
      ok: false,
      code: "invalid_community_name",
      error: `community_name must be 1..${SERVER_CARD_MAX_COMMUNITY_NAME_LEN} characters.`,
    };
  }
  if (
    typeof card.description !== "string" ||
    card.description.length > SERVER_CARD_MAX_DESCRIPTION_LEN
  ) {
    return {
      ok: false,
      code: "invalid_description",
      error: `description must be 0..${SERVER_CARD_MAX_DESCRIPTION_LEN} characters.`,
    };
  }

  const tagsCheck = validateTags(card.tags);
  if (!tagsCheck.ok) return tagsCheck;

  const linkCheck = validatePublicLink(card.public_link);
  if (!linkCheck.ok) return linkCheck;

  if (typeof card.require_invite !== "boolean") {
    return {
      ok: false,
      code: "invalid_require_invite",
      error: "require_invite must be a boolean.",
    };
  }

  const roomsCheck = validateListedRooms(card.listed_rooms);
  if (!roomsCheck.ok) return roomsCheck;

  const portalsCheck = validateLinkedPortals(card.linked_portals);
  if (!portalsCheck.ok) return portalsCheck;

  const pubKeyBytes = decodeBase64Strict(card.server_sig_public_key);
  if (!pubKeyBytes || pubKeyBytes.length !== HYBRID_SIG_PUB_LEN) {
    return {
      ok: false,
      code: "invalid_public_key",
      error: `server_sig_public_key must decode to exactly ${HYBRID_SIG_PUB_LEN} bytes.`,
    };
  }

  const fpHex = card.server_sig_fingerprint_sha384;
  if (typeof fpHex !== "string" || !HEX_SHA384_LOWER_RE.test(fpHex)) {
    return {
      ok: false,
      code: "invalid_fingerprint",
      error: "server_sig_fingerprint_sha384 must be 96 lowercase hex characters.",
    };
  }

  const computedFp = await computeSha384Hex(pubKeyBytes);
  if (computedFp === null) {
    if (!allowMissingSubtle) {
      return {
        ok: false,
        code: "crypto_subtle_unavailable",
        reason: "crypto_subtle_unavailable",
        error: "crypto.subtle is unavailable; cannot verify server_sig_fingerprint_sha384.",
      };
    }
  } else if (!constantTimeEqual(computedFp, fpHex)) {
    return {
      ok: false,
      code: "fingerprint_mismatch",
      error: "server_sig_fingerprint_sha384 does not match server_sig_public_key.",
    };
  }
  if (
    expectedFingerprint !== null &&
    !constantTimeEqual(fpHex, String(expectedFingerprint).trim().toLowerCase())
  ) {
    return {
      ok: false,
      code: "pinned_fingerprint_mismatch",
      error: "Server card signing key does not match pinned peer fingerprint.",
    };
  }

  const issuedAt = parseStrictUtcIso(card.issued_at);
  const expiresAt = parseStrictUtcIso(card.expires_at);
  if (!issuedAt || !expiresAt) {
    return {
      ok: false,
      code: "invalid_timestamps",
      error: "issued_at and expires_at must be valid UTC ISO-8601 timestamps.",
    };
  }
  const refNowMs = now instanceof Date ? now.getTime() : Number(now);
  if (!Number.isFinite(refNowMs)) {
    return { ok: false, code: "invalid_now", error: "Invalid reference timestamp." };
  }
  const ttlSeconds = (expiresAt.getTime() - issuedAt.getTime()) / 1000;
  if (ttlSeconds <= 0 || ttlSeconds > SERVER_CARD_MAX_TTL_SECONDS) {
    return {
      ok: false,
      code: "invalid_ttl",
      error: `Server card TTL must be in (0, ${SERVER_CARD_MAX_TTL_SECONDS}] seconds.`,
    };
  }
  if (issuedAt.getTime() > refNowMs + SERVER_CARD_MAX_CLOCK_SKEW_SECONDS * 1000) {
    return {
      ok: false,
      code: "issued_in_future",
      error: "Server card issued_at is too far in the future.",
    };
  }
  if (expiresAt.getTime() <= refNowMs) {
    return { ok: false, code: "expired_card", error: "Server card has expired." };
  }

  const sigBytes = decodeBase64Strict(sigB64);
  if (!sigBytes || sigBytes.length !== HYBRID_SIG_LEN) {
    return {
      ok: false,
      code: "invalid_signature_length",
      error: `signature must decode to exactly ${HYBRID_SIG_LEN} bytes.`,
    };
  }

  let canonicalJson;
  try {
    canonicalJson = canonicalJsonCompact(card);
  } catch (err) {
    return {
      ok: false,
      code: "canonical_json_error",
      error: err?.message || "Failed to canonicalize server card.",
    };
  }
  const canonicalMessage = `${SERVER_CARD_SIG_DOMAIN}${canonicalJson}`;
  const messageBytes = utf8Encode(canonicalMessage);

  let signatureVerified = false;
  if (typeof verifierFn === "function") {
    let ok = false;
    try {
      ok = Boolean(await verifierFn(pubKeyBytes, messageBytes, sigBytes));
    } catch {
      ok = false;
    }
    if (!ok) {
      return {
        ok: false,
        code: "invalid_signature",
        error: "Server card hybrid PQ signature verification failed.",
      };
    }
    signatureVerified = true;
  }

  return {
    ok: true,
    domain,
    card,
    signature: sigB64.trim(),
    fingerprintSha384: fpHex,
    issuedAt,
    expiresAt,
    canonicalMessage,
    messageBytes,
    pubKeyBytes,
    sigBytes,
    signatureVerified,
  };
}

function unwrapCardEntry(entry) {
  if (!entry || typeof entry !== "object") return null;
  if (isPlainObject(entry.card)) return entry.card;
  if (typeof entry.domain === "string") return entry;
  return null;
}

/**
 * Compute undirected mutual Portal edges between listed servers.
 * An edge `{ source, target }` (`source < target`) exists only when BOTH
 * servers appear in `cards` and list each other in `linked_portals`.
 */
export function buildMutualEdges(cards) {
  if (!Array.isArray(cards)) return [];
  const portalMap = new Map();
  for (const entry of cards) {
    const card = unwrapCardEntry(entry);
    if (!card || typeof card.domain !== "string") continue;
    const domain = card.domain.trim().toLowerCase();
    const portals = new Set();
    if (Array.isArray(card.linked_portals)) {
      for (const p of card.linked_portals) {
        if (typeof p === "string") {
          const clean = p.trim().toLowerCase();
          if (clean && clean !== domain) portals.add(clean);
        }
      }
    }
    portalMap.set(domain, portals);
  }

  const seen = new Set();
  const edges = [];
  for (const [domain, portals] of portalMap.entries()) {
    for (const peer of portals) {
      const peerPortals = portalMap.get(peer);
      if (!peerPortals || !peerPortals.has(domain)) continue;
      const source = domain < peer ? domain : peer;
      const target = domain < peer ? peer : domain;
      const key = `${source}|${target}`;
      if (seen.has(key)) continue;
      seen.add(key);
      edges.push({ source, target });
    }
  }
  edges.sort((a, b) =>
    a.source === b.source ? a.target.localeCompare(b.target) : a.source.localeCompare(b.source),
  );
  return edges;
}

/**
 * Summarize listed rooms' occupancy and available seats for a card.
 */
export function summarizeCardRooms(cardOrEntry) {
  const card = unwrapCardEntry(cardOrEntry);
  const rooms = Array.isArray(card?.listed_rooms) ? card.listed_rooms : [];
  let totalOccupants = 0;
  let totalCapacity = 0;
  let maxOpenSeatsInRoom = 0;
  for (const room of rooms) {
    const occ = Math.max(0, Number(room?.occupant_count) || 0);
    const maxOcc = Math.max(0, Number(room?.max_occupants) || 0);
    const open = Math.max(0, maxOcc - occ);
    totalOccupants += occ;
    totalCapacity += maxOcc;
    if (open > maxOpenSeatsInRoom) maxOpenSeatsInRoom = open;
  }
  return {
    roomCount: rooms.length,
    totalOccupants,
    totalCapacity,
    openSeats: Math.max(0, totalCapacity - totalOccupants),
    maxOpenSeatsInRoom,
  };
}

/**
 * Filter directory entries/cards by search query, tag, room theme, and min open seats.
 */
export function filterDirectoryCards(
  cards,
  { query = "", tag = "", theme = "", minOpenSeats = 0 } = {},
) {
  if (!Array.isArray(cards)) return [];
  const q = String(query ?? "").trim().toLowerCase();
  const t = String(tag ?? "").trim().toLowerCase();
  const th = String(theme ?? "").trim().toLowerCase();
  const minSeats = Math.max(0, Number.parseInt(String(minOpenSeats ?? 0), 10) || 0);

  return cards.filter((entry) => {
    const card = unwrapCardEntry(entry);
    if (!card) return false;
    const tags = Array.isArray(card.tags)
      ? card.tags.map((x) => String(x ?? "").trim().toLowerCase())
      : [];
    const rooms = Array.isArray(card.listed_rooms) ? card.listed_rooms : [];

    if (t && !tags.includes(t)) return false;

    if (th) {
      const hasTheme = rooms.some((r) => {
        const roomTheme = String(r?.theme_tag ?? "").trim().toLowerCase();
        const sceneId = String(r?.scene_id ?? "").trim().toLowerCase();
        return roomTheme === th || sceneId === th;
      });
      if (!hasTheme) return false;
    }

    if (minSeats > 0) {
      const hasRoomWithSeats = rooms.some((r) => {
        const open = (Number(r?.max_occupants) || 0) - (Number(r?.occupant_count) || 0);
        return open >= minSeats;
      });
      if (!hasRoomWithSeats) return false;
    }

    if (q) {
      const haystack = [
        card.domain,
        card.community_name,
        card.description,
        ...tags,
        ...rooms.flatMap((r) => [r?.name, r?.theme_tag, r?.scene_id]),
      ]
        .filter((s) => typeof s === "string" && s)
        .join(" ")
        .toLowerCase();
      if (!haystack.includes(q)) return false;
    }

    return true;
  });
}

function deterministicHash(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i += 1) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

/**
 * Deterministic radial 2D layout (`0%` 3D GPU) for Constellation Map nodes.
 * Places hop-0/local card at the center, hop-1 on inner ring, hop-2/other on outer ring.
 */
export function layoutConstellationNodes(cards, width = 640, height = 360) {
  const w = Math.max(120, Number(width) || 640);
  const h = Math.max(120, Number(height) || 360);
  if (!Array.isArray(cards) || cards.length === 0) return [];

  const entries = [];
  const seen = new Set();
  for (const raw of cards) {
    const card = unwrapCardEntry(raw);
    if (!card || typeof card.domain !== "string") continue;
    const domain = card.domain.trim().toLowerCase();
    if (!domain || seen.has(domain)) continue;
    seen.add(domain);
    const hopDistance =
      raw?.isLocal === true || raw?.hop_distance === 0
        ? 0
        : raw?.hop_distance === 1
          ? 1
          : raw?.hop_distance === 2
            ? 2
            : 1;
    entries.push({ domain, card, envelope: raw, hopDistance });
  }
  entries.sort((a, b) => a.domain.localeCompare(b.domain));

  const cx = w / 2;
  const cy = h / 2;
  const maxR = Math.max(36, Math.min(w, h) / 2 - 46);
  const innerR = entries.some((e) => e.hopDistance === 2) ? maxR * 0.52 : maxR * 0.78;
  const outerR = maxR * 0.94;

  const hop0 = entries.filter((e) => e.hopDistance === 0);
  const hop1 = entries.filter((e) => e.hopDistance === 1);
  const hop2 = entries.filter((e) => e.hopDistance === 2);

  const makeNode = (entry, x, y) => {
    const stats = summarizeCardRooms(entry.card);
    const radius = Math.min(20, Math.max(9, 10 + Math.sqrt(stats.roomCount) * 3));
    return {
      domain: entry.domain,
      x: Math.round(x * 100) / 100,
      y: Math.round(y * 100) / 100,
      radius,
      hopDistance: entry.hopDistance,
      ...stats,
      card: entry.card,
      envelope: entry.envelope,
    };
  };

  const nodes = [];
  if (entries.length === 1) {
    return [makeNode(entries[0], cx, cy)];
  }

  hop0.forEach((entry, idx) => {
    const offset = hop0.length === 1 ? 0 : (idx - (hop0.length - 1) / 2) * 34;
    nodes.push(makeNode(entry, cx + offset, cy));
  });

  hop1.forEach((entry, idx) => {
    const baseAngle = -Math.PI / 2 + (idx / hop1.length) * Math.PI * 2;
    const jitter = ((deterministicHash(entry.domain) % 100) / 100 - 0.5) * (hop1.length > 1 ? 0.14 : 0);
    const ringFactor = hop0.length === 0 && hop2.length === 0 ? 0.72 : 1;
    const r = innerR * ringFactor;
    nodes.push(makeNode(entry, cx + Math.cos(baseAngle + jitter) * r, cy + Math.sin(baseAngle + jitter) * r));
  });

  hop2.forEach((entry, idx) => {
    const baseAngle = -Math.PI / 4 + (idx / hop2.length) * Math.PI * 2;
    const jitter = ((deterministicHash(entry.domain) % 100) / 100 - 0.5) * (hop2.length > 1 ? 0.1 : 0);
    nodes.push(makeNode(entry, cx + Math.cos(baseAngle + jitter) * outerR, cy + Math.sin(baseAngle + jitter) * outerR));
  });

  return nodes;
}

function readCanvasThemeColors(canvas, themeColors = null) {
  let cs = null;
  if (!themeColors && canvas && typeof globalThis.getComputedStyle === "function") {
    try {
      cs = globalThis.getComputedStyle(canvas);
    } catch {
      cs = null;
    }
  }
  const pick = (key, cssVar) => {
    if (themeColors && typeof themeColors[key] === "string" && themeColors[key].trim()) {
      return themeColors[key].trim();
    }
    const val = cs?.getPropertyValue?.(cssVar)?.trim();
    return val || "currentColor";
  };
  return {
    bgBase: pick("bg_base", "--cf-bg-base"),
    bgSurface: pick("bg_surface", "--cf-bg-surface"),
    bgElevated: pick("bg_elevated", "--cf-bg-elevated"),
    border: pick("border", "--cf-border"),
    textPrimary: pick("text_primary", "--cf-text-primary"),
    textMuted: pick("text_muted", "--cf-text-muted"),
    accent: pick("accent", "--cf-accent"),
    accentHover: pick("accent_hover", "--cf-accent-hover"),
    success: pick("success", "--cf-success"),
    warning: pick("warning", "--cf-warning"),
  };
}

/**
 * Render the 2D Constellation Map on a `<canvas>` using pure Canvas 2D API.
 * Strictly reads theme colors from CSS custom properties (or `themeColors`).
 */
export function renderConstellationCanvas(
  canvas,
  cards,
  edges = null,
  selectedDomain = "",
  themeColors = null,
) {
  if (!canvas || typeof canvas.getContext !== "function") {
    return { nodes: [], edges: [] };
  }
  const ctx = canvas.getContext("2d");
  if (!ctx) return { nodes: [], edges: [] };

  const width = Number(canvas.width) || 640;
  const height = Number(canvas.height) || 360;
  const colors = readCanvasThemeColors(canvas, themeColors);
  const resolvedEdges = Array.isArray(edges) ? edges : buildMutualEdges(cards);
  const nodes = layoutConstellationNodes(cards, width, height);
  const byDomain = new Map(nodes.map((n) => [n.domain, n]));
  const selected = String(selectedDomain ?? "").trim().toLowerCase();

  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = colors.bgBase;
  ctx.fillRect(0, 0, width, height);

  // Subtle concentric constellation orbit rings.
  const cx = width / 2;
  const cy = height / 2;
  const maxR = Math.max(36, Math.min(width, height) / 2 - 46);
  ctx.save();
  ctx.strokeStyle = colors.border;
  ctx.globalAlpha = 0.4;
  ctx.lineWidth = 1;
  ctx.setLineDash([4, 6]);
  for (const factor of [0.52, 0.94]) {
    ctx.beginPath();
    ctx.arc(cx, cy, maxR * factor, 0, Math.PI * 2);
    ctx.stroke();
  }
  ctx.restore();

  // Mutual Portal edges.
  for (const edge of resolvedEdges) {
    const a = byDomain.get(edge.source);
    const b = byDomain.get(edge.target);
    if (!a || !b) continue;
    const isHighlighted = selected && (edge.source === selected || edge.target === selected);
    ctx.save();
    ctx.strokeStyle = isHighlighted ? colors.accent : colors.border;
    ctx.lineWidth = isHighlighted ? 2.5 : 1.5;
    ctx.globalAlpha = isHighlighted ? 0.95 : 0.7;
    ctx.beginPath();
    ctx.moveTo(a.x, a.y);
    ctx.lineTo(b.x, b.y);
    ctx.stroke();
    ctx.restore();
  }

  // Server nodes.
  for (const node of nodes) {
    const isSelected = Boolean(selected && node.domain === selected);
    const hasOpenSeats = node.openSeats > 0;
    const isActive = node.totalOccupants > 0;

    if (isSelected) {
      ctx.save();
      ctx.strokeStyle = colors.accentHover;
      ctx.lineWidth = 2.5;
      ctx.beginPath();
      ctx.arc(node.x, node.y, node.radius + 6, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();
    }

    ctx.save();
    ctx.fillStyle = isSelected ? colors.accent : isActive ? colors.bgElevated : colors.bgSurface;
    ctx.strokeStyle = isSelected
      ? colors.accentHover
      : isActive
        ? colors.success
        : hasOpenSeats
          ? colors.accent
          : colors.border;
    ctx.lineWidth = node.hopDistance === 0 ? 2.5 : 1.75;
    ctx.beginPath();
    ctx.arc(node.x, node.y, node.radius, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
    ctx.restore();

    // Inner occupancy pip for live rooms.
    if (isActive) {
      ctx.save();
      ctx.fillStyle = isSelected ? colors.bgBase : colors.success;
      ctx.beginPath();
      ctx.arc(node.x, node.y, Math.max(2.5, node.radius * 0.28), 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }

    // Label below node.
    const label = String(node.card?.community_name || node.domain).slice(0, 22);
    ctx.save();
    ctx.font = isSelected ? "600 12px system-ui, sans-serif" : "11px system-ui, sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "top";
    ctx.fillStyle = isSelected ? colors.textPrimary : colors.textMuted;
    ctx.fillText(label, node.x, node.y + node.radius + 6);
    ctx.restore();
  }

  return { nodes, edges: resolvedEdges };
}
