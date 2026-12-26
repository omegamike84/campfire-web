/**
 * Same-origin WebSocket client for /api/v1/ws.
 *
 * SECURITY INVARIANT:
 * - Tokens are NEVER placed in the WebSocket URL query string.
 * - First frame sent after open is strictly: {"type":"auth","token":"<jwt>"}.
 */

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

export const KNOWN_WS_EVENTS = Object.freeze(
  new Set([
    "auth_ok",
    "pong",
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
    ...PHASE6_WS_EVENTS,
    ...PHASE7_WS_EVENTS,
    ...PHASE8_WS_EVENTS,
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
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Peer WebSocket URL must use http: or https: base URL.");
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
    WebSocketImpl = null,
    heartbeatMs = 25000,
    maxReconnectDelayMs = 15000,
  } = {}) {
    this._url = url;
    this._getToken = getToken;
    this._onEvent = onEvent;
    this._onStatus = onStatus;
    this._onClose = onClose;
    this._WebSocket = WebSocketImpl ?? globalThis.WebSocket;
    this._heartbeatMs = heartbeatMs;
    this._maxReconnectDelayMs = maxReconnectDelayMs;
    this._ws = null;
    this._heartbeatTimer = null;
    this._reconnectTimer = null;
    this._attempt = 0;
    this._manualClose = false;
    this._authenticated = false;
  }

  connect() {
    if (!this._WebSocket) {
      this._onStatus("unavailable");
      return;
    }
    const token = typeof this._getToken === "function" ? this._getToken() : null;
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
      this._attempt = 0;
      // Strict first-frame authentication.
      ws.send(JSON.stringify({ type: "auth", token: this._getToken() }));
    });

    ws.addEventListener("message", (event) => {
      let frame;
      try {
        frame = JSON.parse(String(event.data));
      } catch {
        return;
      }
      if (!frame || typeof frame !== "object") return;
      if (frame.type === "auth_ok") {
        this._authenticated = true;
        this._onStatus("connected");
        this._startHeartbeat();
      }
      // Forward all server events cleanly, including Phase 6 events:
      // dm_members_updated, dm_removed, jukebox_updated, custom_room_updated.
      this._onEvent(frame);
    });

    ws.addEventListener("close", (event) => {
      this._authenticated = false;
      this._clearTimers();
      this._ws = null;
      if (this._manualClose) {
        this._onStatus("closed");
        return;
      }
      if (event?.code === 4401) {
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

  reauth(newToken) {
    if (this._ws && this._ws.readyState === 1) {
      this._ws.send(JSON.stringify({ type: "reauth", token: newToken }));
    }
  }

  disconnect() {
    this._manualClose = true;
    this._authenticated = false;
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
