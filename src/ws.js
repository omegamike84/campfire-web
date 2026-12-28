/**
 * Same-origin WebSocket client for /api/v1/ws.
 *
 * SECURITY INVARIANT:
 * - Tokens are NEVER placed in the WebSocket URL query string.
 * - First frame sent after open is strictly: {"type":"auth","token":"<jwt>"}.
 */

import { isLoopbackHost } from "./api.js";

export const PHASE6_WS_EVENTS = Object.freeze([
  "dm_members_updated",
  "dm_removed",
  "jukebox_updated",
  "custom_room_updated",
]);

export const PHASE7_WS_EVENTS = Object.freeze([
  "ai_memory_request",
  "ai_memory_forget",
  "ai_memory_purge",
]);

export const PHASE8_WS_EVENTS = Object.freeze([
  "guest_entered",
  "guest_left",
  "peer_suspended",
]);

export const PHASE98_WS_EVENTS = Object.freeze([
  "dm_call_ring",
  "dm_call_accept",
  "dm_call_decline",
  "dm_call_end",
  "dm_call_timeout",
  "dm_p2p_signal",
]);

export const PHASE10_WAVE3_WS_EVENTS = Object.freeze([
  "trace_created",
  "trace_deleted",
  "ember_warmth_updated",
]);

export const PHASE11_WAVE2_WS_EVENTS = Object.freeze([
  "booth_state_changed",
  "posture_updated",
]);

export const PHASE12_WS_EVENTS = Object.freeze([
  "bard_state_updated",
  "cowatch_state_updated",
  "activity_updated",
]);

export const PHASE13_WS_EVENTS = Object.freeze([
  "table_session_updated",
  "table_state_updated",
  "table_private_slice",
]);

export const PHASE14_WS_EVENTS = Object.freeze([
  "portal_updated",
  "party_updated",
  "party_whisper_envelope",
  "visit_key_available",
]);

export const PHASE145_WS_EVENTS = Object.freeze([
  "retention_updated",
  "messages_expired",
]);

export const PHASE15_WS_EVENTS = Object.freeze([
  "community_migration_announced",
]);

export const PHASE16_WS_EVENTS = Object.freeze([
  "treekem_commit",
]);

export const PHASE165_WS_EVENTS = Object.freeze([
  "dm_server_purged",
]);

const VALID_ROOM_POSTURES = new Set(["open", "listening", "heads_down"]);
const VALID_ACTIVITY_VISIBILITIES = new Set(["friends_only", "all_communities"]);
const ACTIVITY_CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f]/g;
const MAX_ACTIVITY_TITLE_LEN = 128;
const MAX_ACTIVITY_APP_ID = 2147483647;

export const KNOWN_WS_EVENTS = Object.freeze(
  new Set([
    "auth_ok",
    "pong",
    "room_snapshot",
    "presence_update",
    "occupancy_update",
    "channel_updated",
    "server_settings_updated",
    "message_created",
    "message_updated",
    "message_deleted",
    "read_state_updated",
    "cek_rotation_required",
    "cek_envelope_available",
    "dm_thread_created",
    ...PHASE165_WS_EVENTS,
    ...PHASE6_WS_EVENTS,
    ...PHASE7_WS_EVENTS,
    ...PHASE8_WS_EVENTS,
    ...PHASE98_WS_EVENTS,
    ...PHASE10_WAVE3_WS_EVENTS,
    ...PHASE11_WAVE2_WS_EVENTS,
    ...PHASE12_WS_EVENTS,
    ...PHASE13_WS_EVENTS,
    ...PHASE14_WS_EVENTS,
    ...PHASE145_WS_EVENTS,
    ...PHASE15_WS_EVENTS,
    ...PHASE16_WS_EVENTS,
  ]),
);

/**
 * Extract the payload object from either a server envelope
 * ``{ type, ts, payload: { ... } }`` or a flat event object ``{ type, ... }``.
 */
export function extractWsPayload(frame) {
  if (!frame || typeof frame !== "object") return {};
  if (frame.payload && typeof frame.payload === "object" && !Array.isArray(frame.payload)) {
    return frame.payload;
  }
  return frame;
}

export function buildWsUrl(locationLike = globalThis.location, path = "/api/v1/ws") {
  const proto = locationLike?.protocol === "https:" ? "wss:" : "ws:";
  const host = locationLike?.host || "localhost";
  const url = new URL(path, `${proto}//${host}`);
  // Strip any accidental query string to guarantee zero query tokens.
  url.search = "";
  url.hash = "";
  return url.toString();
}

export function buildPeerWsUrl(peerBaseUrl, path = "/api/v1/ws") {
  const parsed = new URL(String(peerBaseUrl || ""));
  if (
    parsed.protocol !== "https:" &&
    !(parsed.protocol === "http:" && isLoopbackHost(parsed.hostname))
  ) {
    throw new Error(
      "Peer WebSocket URL must use https: (http: is only allowed for loopback hosts: 127.0.0.1, ::1, localhost).",
    );
  }
  const proto = parsed.protocol === "https:" ? "wss:" : "ws:";
  const url = new URL(path, `${proto}//${parsed.host}`);
  url.search = "";
  url.hash = "";
  return url.toString();
}

export class CampfireWsClient {
  constructor({
    url = null,
    getToken,
    onEvent = () => {},
    onStatus = () => {},
    onClose = () => {},
    onUnauthorized = null,
    WebSocketImpl = null,
    heartbeatMs = 25000,
    maxReconnectDelayMs = 15000,
  } = {}) {
    this._url = url;
    this._getToken = getToken;
    this._onEvent = onEvent;
    this._onStatus = onStatus;
    this._onClose = onClose;
    this._onUnauthorized = typeof onUnauthorized === "function" ? onUnauthorized : null;
    this._WebSocket = WebSocketImpl ?? globalThis.WebSocket;
    this._heartbeatMs = heartbeatMs;
    this._maxReconnectDelayMs = maxReconnectDelayMs;
    this._ws = null;
    this._heartbeatTimer = null;
    this._reconnectTimer = null;
    this._attempt = 0;
    this._manualClose = false;
    this._authenticated = false;
    this._refreshAttempted = false;
    this._pendingToken = null;
    this._connEpoch = 0;
  }

  connect() {
    this._connEpoch += 1;
    const epoch = this._connEpoch;
    if (!this._WebSocket) {
      this._onStatus("unavailable");
      return;
    }
    const token =
      this._pendingToken ?? (typeof this._getToken === "function" ? this._getToken() : null);
    if (!token) {
      this._onStatus("signed_out");
      return;
    }
    this._manualClose = false;
    this._clearTimers();
    const targetUrl = this._url || buildWsUrl();
    if (targetUrl.includes("?")) {
      throw new Error("Refusing to open WebSocket with query string (first-frame auth only).");
    }

    this._onStatus("connecting");
    const ws = new this._WebSocket(targetUrl);
    this._ws = ws;

    ws.addEventListener("open", () => {
      if (epoch !== this._connEpoch) return;
      this._attempt = 0;
      const authToken =
        this._pendingToken ?? (typeof this._getToken === "function" ? this._getToken() : null);
      this._pendingToken = null;
      // Strict first-frame authentication.
      ws.send(JSON.stringify({ type: "auth", token: authToken }));
    });

    ws.addEventListener("message", (event) => {
      if (epoch !== this._connEpoch) return;
      let frame;
      try {
        frame = JSON.parse(String(event.data));
      } catch {
        return;
      }
      if (!frame || typeof frame !== "object") return;
      if (frame.type === "auth_ok") {
        this._authenticated = true;
        this._refreshAttempted = false;
        this._onStatus("connected");
        this._startHeartbeat();
      }
      // Forward all server events cleanly, including Phase 6 events:
      // dm_members_updated, dm_removed, jukebox_updated, custom_room_updated.
      this._onEvent(frame);
    });

    ws.addEventListener("close", (event) => {
      if (epoch !== this._connEpoch) return;
      this._authenticated = false;
      this._clearTimers();
      this._ws = null;
      if (this._manualClose) {
        this._onStatus("closed");
        return;
      }
      if (event?.code === 4401) {
        if (typeof this._onUnauthorized === "function" && !this._refreshAttempted) {
          this._refreshAttempted = true;
          Promise.resolve(this._onUnauthorized())
            .then((nextToken) => {
              if (this._manualClose || epoch !== this._connEpoch) return;
              if (typeof nextToken === "string" && nextToken) {
                this._pendingToken = nextToken;
                this.connect();
              } else {
                this._onStatus("unauthorized");
                this._onClose(event);
              }
            })
            .catch(() => {
              if (this._manualClose || epoch !== this._connEpoch) return;
              this._onStatus("unauthorized");
              this._onClose(event);
            });
          return;
        }
        this._onStatus("unauthorized");
        this._onClose(event);
        return;
      }
      if (event?.code === 4403) {
        this._onStatus("forbidden");
        this._onClose(event);
        return;
      }
      this._onStatus("reconnecting");
      this._scheduleReconnect();
    });

    ws.addEventListener("error", () => {
      if (epoch !== this._connEpoch) return;
      this._onStatus("error");
    });
  }

  _startHeartbeat() {
    if (this._heartbeatTimer) clearInterval(this._heartbeatTimer);
    this._heartbeatTimer = setInterval(() => {
      if (this._ws && this._ws.readyState === 1 && this._authenticated) {
        this._ws.send(JSON.stringify({ type: "ping" }));
      }
    }, this._heartbeatMs);
  }

  _scheduleReconnect() {
    const delay = Math.min(this._maxReconnectDelayMs, 500 * 2 ** this._attempt);
    this._attempt += 1;
    this._reconnectTimer = setTimeout(() => {
      if (!this._manualClose) this.connect();
    }, delay);
  }

  _clearTimers() {
    if (this._heartbeatTimer) {
      clearInterval(this._heartbeatTimer);
      this._heartbeatTimer = null;
    }
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
  }

  sendPresence(status) {
    if (this._ws && this._ws.readyState === 1 && this._authenticated) {
      this._ws.send(JSON.stringify({ type: "presence", status }));
    }
  }

  sendPosture(channelId, posture) {
    if (!channelId) return false;
    const normalizedPosture = String(posture ?? "").trim().toLowerCase();
    if (!VALID_ROOM_POSTURES.has(normalizedPosture)) return false;
    if (this._ws && this._ws.readyState === 1 && this._authenticated) {
      this._ws.send(
        JSON.stringify({
          type: "set_posture",
          channel_id: String(channelId),
          posture: normalizedPosture,
        }),
      );
      return true;
    }
    return false;
  }

  sendActivity(activity, visibility = "friends_only") {
    const normalizedVisibility = String(visibility ?? "friends_only").trim().toLowerCase();
    if (!VALID_ACTIVITY_VISIBILITIES.has(normalizedVisibility)) return false;
    if (!this._ws || this._ws.readyState !== 1 || !this._authenticated) return false;
    if (activity === null || activity === undefined) {
      this._ws.send(
        JSON.stringify({
          type: "set_activity",
          activity: null,
          visibility: normalizedVisibility,
        }),
      );
      return true;
    }
    if (typeof activity !== "object" || Array.isArray(activity)) return false;
    if (typeof activity.title !== "string") return false;
    const cleanTitle = activity.title
      .replace(ACTIVITY_CONTROL_CHARS_RE, "")
      .trim()
      .slice(0, MAX_ACTIVITY_TITLE_LEN);
    if (!cleanTitle) return false;
    const rawAppId = activity.app_id;
    if (
      typeof rawAppId !== "number" ||
      !Number.isInteger(rawAppId) ||
      rawAppId < 1 ||
      rawAppId > MAX_ACTIVITY_APP_ID
    ) {
      return false;
    }
    let startedAt = null;
    if (activity.started_at !== null && activity.started_at !== undefined) {
      if (typeof activity.started_at !== "string") return false;
      const trimmedStarted = activity.started_at.replace(ACTIVITY_CONTROL_CHARS_RE, "").trim();
      startedAt = trimmedStarted || null;
    }
    this._ws.send(
      JSON.stringify({
        type: "set_activity",
        activity: {
          title: cleanTitle,
          app_id: rawAppId,
          started_at: startedAt,
        },
        visibility: normalizedVisibility,
      }),
    );
    return true;
  }

  clearActivity(visibility = "friends_only") {
    return this.sendActivity(null, visibility);
  }

  subscribeChannel(channelId) {
    if (!channelId) return false;
    if (this._ws && this._ws.readyState === 1 && this._authenticated) {
      this._ws.send(
        JSON.stringify({ type: "subscribe_channel", channel_id: String(channelId) }),
      );
      return true;
    }
    return false;
  }

  reauth(newToken) {
    if (!this._authenticated) return false;
    if (this._ws && this._ws.readyState === 1) {
      this._ws.send(JSON.stringify({ type: "reauth", token: newToken }));
      return true;
    }
    return false;
  }

  disconnect() {
    this._connEpoch += 1;
    this._manualClose = true;
    this._authenticated = false;
    this._refreshAttempted = false;
    this._pendingToken = null;
    this._clearTimers();
    if (this._ws) {
      try {
        this._ws.close(1000, "client_logout");
      } catch {
        // Ignore close errors.
      }
      this._ws = null;
    }
    this._onStatus("closed");
  }
}
