/**
 * Campfire Web domain normalizers, formatters, and validators.
 * Layer 1 — pure helpers for hearth, push, federation, AI, booths, media, tabletop, portals, and DMs.
 * Zero external dependencies — pure ES module extracted from app.js.
 */

import { ApiError, enforceSecurePeerUrl } from "./api.js";
import {
  CONTROL_CHARS_RE,
  HH_MM_RE,
  hhmmToMinutes,
  minutesToHhmm,
} from "./app_dom.js";
import { HYBRID_SIG_PUB_LEN } from "./campsite.js";
import { fromBase64, toBase64 } from "./crypto.js";
import { normalizeBridgeBadge } from "./e2ee_protocol.js";
import { sanitizeUrl } from "./sanitize.js";

export const ZERO_METADATA_PUSH_COPY =
  "Zero-metadata privacy: push relays only receive an opaque wakeup tickle — zero sender handles, channel names, or message text ever leave your server.";

export const COMMUNITY_ROOTS_STORAGE_KEY = "campfire_community_roots_v1";

export const HEX_SHA384_LOWER_RE = /^[0-9a-f]{96}$/;

export const FORBIDDEN_ROOT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export const MIGRATION_REASON_COPY = Object.freeze({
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

export function decodeStrictHybridSigPub(pubB64) {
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

export const EMBER_TIER_SLUG_RE = /^[a-z0-9_-]{1,24}$/;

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

export function sanitizeNotificationPrefs(raw, fallback = DEFAULT_NOTIFICATION_PREFS) {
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

export function toServerNotificationPrefs(prefs) {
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

export const POSTURE_LABELS = Object.freeze({
  open: "Open to Chat",
  listening: "Listening by the Fire",
  heads_down: "Heads-Down / Coding",
});

export const POSTURE_PILL_LABELS = Object.freeze({
  open: "Open to Chat",
  listening: "Listening",
  heads_down: "Heads-Down",
});

export const WEB_BOOTH_LIMITATION_NOTE =
  "Web displays booth state only — desktop client required for MEK_booth spatial audio decryption.";

export const POSTURE_WS_ERROR_CODES = new Set([
  "not_in_room",
  "invalid_posture",
  "invalid_channel_id",
  "forbidden",
]);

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

export function getCartridgeMeta(cartridgeId) {
  const id = String(cartridgeId ?? "").trim();
  return FIRST_PARTY_CARTRIDGES.find((c) => c.id === id) ?? null;
}

export function tableSliceKey(channelId, tableId) {
  return `${String(channelId ?? "").trim().toLowerCase()}|${String(tableId ?? "").trim()}`;
}

export function formatRngStatusLabel(status) {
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
  "constellation_servers",
  "message_requests",
  "contact_card_only",
]);

export const VALID_CHANNEL_FED_ACCESS = Object.freeze([
  "local_only",
  "peered_only",
  "open_guests",
]);

export const UNSAFE_MAP_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export const CONTACT_CARD_MAX_URI_LEN = 512;

export const CONTACT_CARD_URI_RE = /^campfire:\/\/contact\/([^/?#\s]+)\?([^#\s]+)$/;

export const CONTACT_CARD_LOCAL_RE = /^[a-z0-9._-]{1,64}$/;

export const CONTACT_CARD_DOMAIN_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export const CONTACT_CARD_FP_RE = /^[0-9a-f]{96}$/;

export const CONTACT_CARD_INTRO_RE = /^[A-Za-z0-9_-]{8,256}$/;

export const CONTACT_CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\s]/;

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

export function normalizeDmThread(raw, selfUserId = null) {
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
    peer_trust_tier: typeof raw.peer_trust_tier === "string" ? raw.peer_trust_tier : undefined,
    is_peered_domain: typeof raw.is_peered_domain === "boolean" ? raw.is_peered_domain : undefined,
    disappearing_ttl_seconds: raw.disappearing_ttl_seconds ?? null,
    retention_mode:
      typeof raw.retention_mode === "string" && raw.retention_mode
        ? raw.retention_mode
        : raw.disappearing_ttl_seconds
          ? "disappearing"
          : "archive",
  };
}
