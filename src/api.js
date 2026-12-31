/**
 * Same-origin REST client matching Campfire server protocol v0.11 (Phase 9 Discovery Graph & Nexus).
 * Never logs or appends auth tokens to URLs / query strings.
 * Enforces strict origin token isolation so home Bearer tokens/cookies are NEVER
 * sent to peered servers during discovery or guest passport exchange.
 */

import { fromBase64, toBase64 } from "./crypto.js";
import { sanitizeUrl } from "./sanitize.js";

const MERKLE_ROOT_BYTES = 48;
const MERKLE_ROOT_HEX_RE = /^[0-9a-fA-F]{96}$/;

function bytesFromHex(hexStr) {
  const out = new Uint8Array(hexStr.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hexStr.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function normalizeMerkleRootB64(value) {
  if (value instanceof Uint8Array) {
    if (value.byteLength !== MERKLE_ROOT_BYTES) {
      throw new ApiError(`merkle_root must be exactly ${MERKLE_ROOT_BYTES} bytes.`, {
        code: "invalid_merkle_root",
      });
    }
    return toBase64(value);
  }
  if (typeof value !== "string") {
    throw new ApiError("merkle_root must be a 48-byte base64 or 96-char hex string.", {
      code: "invalid_merkle_root",
    });
  }
  const trimmed = value.trim();
  if (MERKLE_ROOT_HEX_RE.test(trimmed)) {
    return toBase64(bytesFromHex(trimmed));
  }
  let decoded;
  try {
    decoded = fromBase64(trimmed);
  } catch {
    throw new ApiError("merkle_root must be valid 48-byte base64 or 96-char hex.", {
      code: "invalid_merkle_root",
    });
  }
  if (decoded.byteLength !== MERKLE_ROOT_BYTES) {
    throw new ApiError(`merkle_root must decode to exactly ${MERKLE_ROOT_BYTES} bytes.`, {
      code: "invalid_merkle_root",
    });
  }
  return toBase64(decoded);
}

function normalizeWireB64Field(value, fieldName, { required = true } = {}) {
  if (value === undefined || value === null) {
    if (required) {
      throw new ApiError(`${fieldName} is required.`, { code: `invalid_${fieldName}` });
    }
    return undefined;
  }
  if (value instanceof Uint8Array) {
    if (required && value.byteLength === 0) {
      throw new ApiError(`${fieldName} must not be empty.`, { code: `invalid_${fieldName}` });
    }
    return toBase64(value);
  }
  if (typeof value !== "string") {
    throw new ApiError(`${fieldName} must be a base64 string or Uint8Array.`, {
      code: `invalid_${fieldName}`,
    });
  }
  const trimmed = value.trim();
  if (required && trimmed.length === 0) {
    throw new ApiError(`${fieldName} must not be empty.`, { code: `invalid_${fieldName}` });
  }
  return trimmed;
}

const ERROR_SLUG_RE = /^[a-z][a-z0-9_]+$/;

export function isLoopbackHost(hostname) {
  const h = String(hostname ?? "").trim().toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1";
}

export function normalizeBaseUrl(rawUrl) {
  if (!rawUrl) return "";
  const safe = sanitizeUrl(String(rawUrl));
  if (!safe) {
    throw new ApiError("Invalid server base URL (must be http:// or https://).", {
      code: "invalid_peer_url",
    });
  }
  return safe.replace(/\/+$/, "");
}

export function enforceSecurePeerUrl(rawUrl, { label = "Peer server URL" } = {}) {
  const normalized = normalizeBaseUrl(rawUrl);
  if (!normalized) {
    throw new ApiError(`${label} is required.`, { code: "invalid_peer_url" });
  }
  const parsed = new URL(normalized);
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopbackHost(parsed.hostname))) {
    throw new ApiError(`${label} must use https:// (http:// is only allowed for loopback hosts).`, {
      code: "insecure_peer_url",
    });
  }
  return normalized;
}

export function constantTimeEqual(a, b) {
  const sa = String(a ?? "");
  const sb = String(b ?? "");
  const len = Math.max(sa.length, sb.length);
  let diff = sa.length ^ sb.length;
  for (let i = 0; i < len; i += 1) {
    const ca = i < sa.length ? sa.charCodeAt(i) : 0;
    const cb = i < sb.length ? sb.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0;
}

export class ApiError extends Error {
  constructor(message, { status = 0, code = "api_error", detail = null, mfaRequired = false } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.detail = detail;
    this.mfaRequired = Boolean(mfaRequired);
  }
}

export class CampfireApiClient {
  constructor({
    baseUrl = "",
    fetchImpl = null,
    credentials = "same-origin",
    onTokensRefreshed = null,
  } = {}) {
    this._baseUrl = baseUrl ? baseUrl.replace(/\/+$/, "") : "";
    this._fetch = fetchImpl ?? ((url, init) => globalThis.fetch(url, init));
    this._credentials = credentials;
    this._accessToken = null;
    this._refreshToken = null;
    this._refreshInFlight = null;
    this._tokenEpoch = 0;
    this.onTokensRefreshed = typeof onTokensRefreshed === "function" ? onTokensRefreshed : null;
  }

  get accessToken() {
    return this._accessToken;
  }

  set accessToken(value) {
    this._accessToken = value ?? null;
  }

  get refreshToken() {
    return this._refreshToken;
  }

  set refreshToken(value) {
    this._refreshToken = value ?? null;
  }

  getBaseUrl() {
    return this._baseUrl;
  }

  /**
   * Create a separate API client bound to a federated peer server.
   * Starts with NO auth tokens and defaults to credentials: "omit" so home
   * cookies and Bearer tokens can never leak to the peer origin.
   */
  createPeerClient(peerBaseUrl) {
    const clean = enforceSecurePeerUrl(peerBaseUrl, { label: "Peer server URL" });
    return new CampfireApiClient({
      baseUrl: clean,
      fetchImpl: this._fetch,
      credentials: "omit",
    });
  }

  setTokens({ accessToken = null, refreshToken = null } = {}) {
    this._accessToken = accessToken;
    this._refreshToken = refreshToken;
  }

  getAccessToken() {
    return this._accessToken;
  }

  getRefreshToken() {
    return this._refreshToken;
  }

  clearTokens() {
    this._tokenEpoch += 1;
    this._accessToken = null;
    this._refreshToken = null;
    this._refreshInFlight = null;
  }

  _shouldSkipAutoRefresh(path) {
    const cleanPath = String(path || "").split("?")[0];
    return (
      cleanPath.startsWith("/api/v1/auth/login") ||
      cleanPath === "/api/v1/auth/register" ||
      cleanPath === "/api/v1/auth/refresh"
    );
  }

  async refreshAccessToken() {
    if (this._refreshInFlight) return this._refreshInFlight;
    const rt = this._refreshToken;
    if (!rt) {
      throw new ApiError("No refresh token available.", {
        status: 401,
        code: "no_refresh_token",
      });
    }
    const epoch = this._tokenEpoch;
    const promise = (async () => {
      const data = await this.request("/api/v1/auth/refresh", {
        method: "POST",
        body: { refresh_token: rt },
        auth: false,
        _retry: true,
      });
      if (epoch !== this._tokenEpoch) {
        return null;
      }
      const nextAccess = data?.access_token ?? null;
      const nextRefresh = data?.refresh_token ?? rt;
      if (!nextAccess) {
        throw new ApiError("Token refresh did not return an access token.", {
          status: 401,
          code: "refresh_failed",
        });
      }
      this.setTokens({ accessToken: nextAccess, refreshToken: nextRefresh });
      if (typeof this.onTokensRefreshed === "function") {
        this.onTokensRefreshed({ accessToken: nextAccess, refreshToken: nextRefresh });
      }
      return data;
    })();
    this._refreshInFlight = promise;
    try {
      return await promise;
    } finally {
      if (this._refreshInFlight === promise) {
        this._refreshInFlight = null;
      }
    }
  }

  _url(path, baseUrlOverride = null) {
    const clean = path.startsWith("/") ? path : `/${path}`;
    const base = baseUrlOverride !== null ? baseUrlOverride.replace(/\/+$/, "") : this._baseUrl;
    return `${base}${clean}`;
  }

  _isCrossOriginOverride(baseUrlOverride) {
    if (baseUrlOverride === null || baseUrlOverride === undefined || baseUrlOverride === "") {
      return false;
    }
    return baseUrlOverride.replace(/\/+$/, "") !== this._baseUrl;
  }

  async request(
    path,
    {
      method = "GET",
      body = undefined,
      headers = {},
      auth = true,
      rawBody = undefined,
      responseType = "json",
      baseUrl = null,
      credentials = null,
      accessToken = undefined,
      _retry = false,
    } = {},
  ) {
    const hasOverride = baseUrl !== null && baseUrl !== undefined && String(baseUrl).trim() !== "";
    const resolvedBase = hasOverride ? normalizeBaseUrl(baseUrl) : null;
    const isPeerOverride = hasOverride && this._isCrossOriginOverride(resolvedBase);

    const reqHeaders = { Accept: "application/json", ...headers };
    if (auth) {
      if (isPeerOverride && accessToken === undefined) {
        throw new ApiError("Refusing to send home auth token to a different server origin.", {
          code: "cross_origin_token_blocked",
        });
      }
      const tokenToUse = accessToken !== undefined ? accessToken : this._accessToken;
      if (tokenToUse) {
        reqHeaders.Authorization = `Bearer ${tokenToUse}`;
      }
    }
    const init = {
      method,
      headers: reqHeaders,
      credentials: credentials ?? (isPeerOverride ? "omit" : this._credentials),
    };
    if (rawBody !== undefined) {
      init.body = rawBody;
    } else if (body !== undefined) {
      reqHeaders["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }

    const res = await this._fetch(this._url(path, resolvedBase), init);
    if (res.status === 204) return null;

    if (!res.ok) {
      let errJson = null;
      let detail = null;
      let code = "api_error";
      let msg = `Request failed (${res.status})`;
      let mfaRequired = false;
      try {
        errJson = await res.json();
        if (errJson && typeof errJson === "object") {
          mfaRequired = Boolean(errJson.mfa_required);
          detail = errJson.mfa_required ? errJson : (errJson.detail ?? errJson);
          const rawMsg = errJson.detail;
          if (typeof rawMsg === "string") {
            msg = rawMsg;
            if (ERROR_SLUG_RE.test(rawMsg)) {
              code = rawMsg;
            }
          }
        }
      } catch {
        // Ignore non-JSON error body.
      }
      const canAutoRefresh =
        res.status === 401 &&
        !_retry &&
        auth &&
        accessToken === undefined &&
        !isPeerOverride &&
        Boolean(this._refreshToken) &&
        !mfaRequired &&
        !this._shouldSkipAutoRefresh(path);
      if (canAutoRefresh) {
        const epoch = this._tokenEpoch;
        let refreshData;
        try {
          refreshData = await this.refreshAccessToken();
        } catch (refreshErr) {
          throw new ApiError(msg, {
            status: res.status,
            code,
            detail: detail ?? refreshErr?.detail ?? null,
            mfaRequired,
          });
        }
        if (!refreshData || epoch !== this._tokenEpoch) {
          throw new ApiError(msg, { status: res.status, code, detail, mfaRequired });
        }
        return this.request(path, {
          method,
          body,
          headers,
          auth,
          rawBody,
          responseType,
          baseUrl,
          credentials,
          accessToken: undefined,
          _retry: true,
        });
      }
      throw new ApiError(msg, { status: res.status, code, detail, mfaRequired });
    }

    if (responseType === "blob") return res.blob();
    if (responseType === "arrayBuffer") return res.arrayBuffer();
    if (responseType === "text") return res.text();
    return res.json();
  }

  // --- Discovery & Health ---
  getServerInfo() {
    return this.request("/api/v1/info", { auth: false });
  }

  getHealth() {
    return this.request("/healthz", { auth: false });
  }

  // --- Phase 8 Federation ("Campfire Portals" & Guest Passports) ---
  discoverWellKnown(baseUrl = "") {
    const hasBase = typeof baseUrl === "string" && baseUrl.trim() !== "";
    const safeBase = hasBase ? enforceSecurePeerUrl(baseUrl, { label: "Peer discovery URL" }) : null;
    return this.request("/.well-known/campfire-server", {
      auth: false,
      baseUrl: safeBase,
      credentials: "omit",
    });
  }

  listFederationPeers() {
    return this.request("/api/v1/federation/peers");
  }

  mintGuestPassport({ targetDomain, channelId = null, ttlSeconds = 300 } = {}) {
    const body = {
      target_domain: String(targetDomain || "").trim().toLowerCase(),
      ttl_seconds: Math.min(300, Math.max(30, Number(ttlSeconds) || 300)),
    };
    if (channelId) {
      body.channel_id = channelId;
    }
    return this.request("/api/v1/federation/passports", {
      method: "POST",
      body,
    });
  }

  exchangeGuestPassport(passport, peerBaseUrl = "") {
    const hasBase = typeof peerBaseUrl === "string" && peerBaseUrl.trim() !== "";
    const safeBase = hasBase ? enforceSecurePeerUrl(peerBaseUrl, { label: "Peer server URL" }) : null;
    return this.request("/api/v1/federation/guest/exchange", {
      method: "POST",
      body: { passport },
      auth: false,
      baseUrl: safeBase,
      credentials: "omit",
    });
  }

  guestEnterChannel(channelId) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/guest/enter`, {
      method: "POST",
      body: {},
    });
  }

  guestLeaveChannel(channelId) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/guest/leave`, {
      method: "POST",
      body: {},
    });
  }

  // --- Phase 9 "The Campsite" Discovery Graph & Nexus Directory ---
  getServerCard() {
    return this.request("/api/v1/federation/card", { auth: false });
  }

  getFederationDirectory() {
    return this.request("/api/v1/federation/directory");
  }

  fetchNexusDirectory(
    relayUrl,
    { q = "", tag = "", theme = "", minOpenSeats = "", limit = "", offset = "" } = {},
  ) {
    const safeBase = enforceSecurePeerUrl(relayUrl, { label: "Nexus relay URL" });
    const parsed = new URL(safeBase);
    if (parsed.username || parsed.password || parsed.hash) {
      throw new ApiError("Nexus relay URL must not contain credentials or fragments.", {
        code: "invalid_peer_url",
      });
    }
    const params = new URLSearchParams();
    if (q !== undefined && q !== null && String(q).trim() !== "") {
      params.set("q", String(q).trim());
    }
    if (tag !== undefined && tag !== null && String(tag).trim() !== "") {
      params.set("tag", String(tag).trim().toLowerCase());
    }
    if (theme !== undefined && theme !== null && String(theme).trim() !== "") {
      params.set("theme", String(theme).trim().toLowerCase());
    }
    if (
      minOpenSeats !== undefined &&
      minOpenSeats !== null &&
      String(minOpenSeats).trim() !== ""
    ) {
      const n = Number.parseInt(String(minOpenSeats), 10);
      if (Number.isFinite(n) && n > 0) params.set("min_open_seats", String(n));
    }
    if (limit !== undefined && limit !== null && String(limit).trim() !== "") {
      const n = Number.parseInt(String(limit), 10);
      if (Number.isFinite(n) && n > 0) params.set("limit", String(n));
    }
    if (offset !== undefined && offset !== null && String(offset).trim() !== "") {
      const n = Number.parseInt(String(offset), 10);
      if (Number.isFinite(n) && n >= 0) params.set("offset", String(n));
    }
    const qs = params.toString();
    const path = qs ? `/api/v1/nexus/directory?${qs}` : "/api/v1/nexus/directory";
    return this.request(path, {
      auth: false,
      accessToken: null,
      baseUrl: safeBase,
      credentials: "omit",
      headers: { Accept: "application/json" },
    });
  }

  // --- Auth ---
  loginChallenge(username) {
    return this.request("/api/v1/auth/login-challenge", { method: "POST", body: { username }, auth: false });
  }

  register(payload) {
    return this.request("/api/v1/auth/register", { method: "POST", body: payload, auth: false });
  }

  login(payload) {
    return this.request("/api/v1/auth/login", { method: "POST", body: payload, auth: false });
  }

  refresh(refreshToken = this._refreshToken) {
    return this.request("/api/v1/auth/refresh", {
      method: "POST",
      body: { refresh_token: refreshToken },
      auth: false,
    });
  }

  logout() {
    return this.request("/api/v1/auth/logout", {
      method: "POST",
      body: this._refreshToken ? { refresh_token: this._refreshToken } : {},
    });
  }

  getMe() {
    return this.request("/api/v1/auth/me");
  }

  // --- TOTP MFA ---
  getMfaStatus() {
    return this.request("/api/v1/auth/mfa/status");
  }

  enrollMfa() {
    return this.request("/api/v1/auth/mfa/enroll", { method: "POST" });
  }

  confirmMfa(pendingEnrollmentToken, totpCode) {
    return this.request("/api/v1/auth/mfa/confirm", {
      method: "POST",
      body: {
        pending_enrollment_token: String(pendingEnrollmentToken ?? ""),
        totp_code: String(totpCode ?? "").trim(),
      },
    });
  }

  regenerateMfaBackupCodes(totpCode) {
    return this.request("/api/v1/auth/mfa/backup-codes/regenerate", {
      method: "POST",
      body: { totp_code: String(totpCode ?? "").trim() },
    });
  }

  disableMfa({ auth_secret_b64, totp_code = undefined, backup_code = undefined } = {}) {
    const body = { auth_secret_b64 };
    if (totp_code) body.totp_code = String(totp_code).trim();
    if (backup_code) body.backup_code = String(backup_code).trim();
    return this.request("/api/v1/auth/mfa/disable", {
      method: "POST",
      body,
    });
  }

  // --- Keys / Devices ---
  registerDevice(payload) {
    return this.request("/api/v1/keys/devices", { method: "POST", body: payload });
  }

  listMyDevices() {
    return this.request("/api/v1/keys/devices/me");
  }

  listUserKeys(userId) {
    return this.request(`/api/v1/users/${encodeURIComponent(userId)}/keys`);
  }

  listChannelKeys(channelId, { paginated = true, limit = 200, afterDeviceId = null } = {}) {
    const params = new URLSearchParams();
    if (paginated) params.set("paginated", "true");
    if (limit !== null && limit !== undefined) {
      params.set("limit", String(Math.min(200, Math.max(1, Number(limit) || 200))));
    }
    if (afterDeviceId) params.set("after_device_id", String(afterDeviceId));
    const qs = params.toString();
    const base = `/api/v1/channels/${encodeURIComponent(channelId)}/keys`;
    return this.request(qs ? `${base}?${qs}` : base);
  }

  async listAllChannelKeys(channelId, { limit = 200, maxPages = 50 } = {}) {
    const allItems = [];
    let afterDeviceId = null;
    for (let page = 0; page < maxPages; page += 1) {
      const res = await this.listChannelKeys(channelId, {
        paginated: true,
        limit,
        afterDeviceId,
      });
      if (Array.isArray(res)) {
        allItems.push(...res);
        return allItems;
      }
      const items = Array.isArray(res?.items) ? res.items : [];
      allItems.push(...items);
      if (res?.has_more !== true || !res?.next_cursor || items.length === 0) {
        if (res?.has_more === true && page === maxPages - 1) {
          throw new Error(
            `Channel key listing exceeded maxPages (${maxPages}) with has_more=true; refusing to truncate devices.`,
          );
        }
        return allItems;
      }
      if (page === maxPages - 1) {
        throw new Error(
          `Channel key listing exceeded maxPages (${maxPages}) with has_more=true; refusing to truncate devices.`,
        );
      }
      afterDeviceId = res.next_cursor;
    }
    return allItems;
  }

  listChannelEpochs(channelId) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/epochs`);
  }

  createChannelEpoch(channelId, payload) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/epochs`, {
      method: "POST",
      body: payload,
    });
  }

  uploadEnvelopes(channelId, payload) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/envelopes`, {
      method: "POST",
      body: payload,
    });
  }

  uploadEnvelopesMerkle(channelId, payload = {}) {
    if (!payload || typeof payload !== "object") {
      throw new ApiError("Merkle batch payload must be an object.", {
        code: "invalid_merkle_batch",
      });
    }
    const rawEnvelopes = payload.envelopes;
    if (!Array.isArray(rawEnvelopes)) {
      throw new ApiError("envelopes must be an array.", { code: "invalid_envelopes" });
    }
    const rawRoot =
      payload.merkle_root ??
      payload.merkle_root_hex ??
      payload.merkleRoot ??
      payload.merkleRootHex;
    const rawBatchSig =
      payload.batch_sig ?? payload.batch_sig_b64 ?? payload.batchSig ?? payload.batchSigB64;

    const normalizedEnvelopes = rawEnvelopes.map((env) => {
      if (!env || typeof env !== "object") {
        throw new ApiError("Each envelope entry must be an object.", {
          code: "invalid_envelopes",
        });
      }
      const recipientDeviceId = String(
        env.recipient_device_id ?? env.recipientDeviceId ?? "",
      ).trim();
      const item = {
        recipient_device_id: recipientDeviceId,
        kem_ciphertext: normalizeWireB64Field(
          env.kem_ciphertext ??
            env.kem_ciphertext_b64 ??
            env.kemCiphertext ??
            env.kemCiphertextB64,
          "kem_ciphertext",
        ),
        wrapped_cek: normalizeWireB64Field(
          env.wrapped_cek ?? env.wrapped_cek_b64 ?? env.wrappedCek ?? env.wrappedCekB64,
          "wrapped_cek",
        ),
      };
      const rawSenderSig = env.sender_sig ?? env.senderSig;
      if (rawSenderSig !== undefined && rawSenderSig !== null && rawSenderSig !== "") {
        item.sender_sig = normalizeWireB64Field(rawSenderSig, "sender_sig");
      }
      const rawProof = env.merkle_proof ?? env.merkleProof;
      if (Array.isArray(rawProof)) {
        item.merkle_proof = rawProof.map((step) => ({
          hash: step.hash,
          side: step.side,
        }));
      }
      return item;
    });

    const body = {
      epoch: payload.epoch,
      sender_device_id: String(payload.sender_device_id ?? payload.senderDeviceId ?? "").trim(),
      envelopes: normalizedEnvelopes,
      mode: "merkle_batch",
      merkle_root: normalizeMerkleRootB64(rawRoot),
      batch_sig: normalizeWireB64Field(rawBatchSig, "batch_sig"),
      leaf_count: payload.leaf_count ?? payload.leafCount ?? normalizedEnvelopes.length,
    };
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/envelopes`, {
      method: "POST",
      body,
    });
  }

  getChannelTreekemState(channelId) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/keys/tree`);
  }

  commitChannelTreekem(channelId, payload = {}) {
    if (!payload || typeof payload !== "object") {
      throw new ApiError("TreeKEM commit payload must be an object.", {
        code: "invalid_treekem_commit",
      });
    }
    const rawUpdated = payload.updated_nodes ?? payload.updatedNodes ?? [];
    const rawCopath = payload.copath_ciphertexts ?? payload.copathCiphertexts ?? [];
    const rawRemoved = payload.removed_leaf_indices ?? payload.removedLeafIndices ?? [];
    if (!Array.isArray(rawUpdated) || !Array.isArray(rawCopath) || !Array.isArray(rawRemoved)) {
      throw new ApiError(
        "TreeKEM commit removed_leaf_indices, updated_nodes, and copath_ciphertexts must be arrays.",
        { code: "invalid_treekem_commit" },
      );
    }

    const updatedNodes = rawUpdated.map((n) => {
      const nodeItem = {
        node_idx: Number(n.node_idx ?? n.nodeIdx),
        node_pub_b64: normalizeWireB64Field(
          n.node_pub_b64 ?? n.node_pub ?? n.nodePubB64 ?? n.kem_pub,
          "node_pub_b64",
        ),
        encrypted_node_priv_b64: normalizeWireB64Field(
          n.encrypted_node_priv_b64 ?? n.encrypted_node_priv ?? n.encryptedNodePrivB64,
          "encrypted_node_priv_b64",
        ),
      };
      const devId = n.device_id ?? n.deviceId;
      if (devId !== undefined && devId !== null && String(devId).trim() !== "") {
        nodeItem.device_id = String(devId).trim();
      }
      return nodeItem;
    });

    const copathCiphertexts = rawCopath.map((c) => ({
      node_idx: Number(c.node_idx ?? c.nodeIdx),
      target_node_idx: Number(c.target_node_idx ?? c.targetNodeIdx),
      kem_ciphertext_b64: normalizeWireB64Field(
        c.kem_ciphertext_b64 ?? c.kem_ciphertext ?? c.kemCiphertextB64,
        "kem_ciphertext_b64",
      ),
      wrapped_path_secret_b64: normalizeWireB64Field(
        c.wrapped_path_secret_b64 ??
          c.wrapped_path_secret ??
          c.wrappedPathSecretB64 ??
          c.wrapped_secret,
        "wrapped_path_secret_b64",
      ),
    }));

    const body = {
      epoch: Number(payload.epoch),
      sender_device_id: String(payload.sender_device_id ?? payload.senderDeviceId ?? "").trim(),
      leaf_count: Number(payload.leaf_count ?? payload.leafCount),
      removed_leaf_indices: rawRemoved.map((idx) => Number(idx)),
      updated_nodes: updatedNodes,
      copath_ciphertexts: copathCiphertexts,
      sender_sig_b64: normalizeWireB64Field(
        payload.sender_sig_b64 ?? payload.senderSigB64 ?? payload.commit_sig ?? payload.commitSig,
        "sender_sig_b64",
      ),
    };
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/keys/tree/commit`, {
      method: "POST",
      body,
    });
  }

  listChannelTreekemCommits(channelId, { sinceEpoch = 1, since_epoch = undefined, limit = 200 } = {}) {
    const params = new URLSearchParams();
    const resolvedSince = since_epoch !== undefined ? since_epoch : sinceEpoch;
    const cleanSince = Math.max(1, Number.parseInt(String(resolvedSince ?? 1), 10) || 1);
    const cleanLimit = Math.min(500, Math.max(1, Number.parseInt(String(limit ?? 200), 10) || 200));
    params.set("since_epoch", String(cleanSince));
    params.set("limit", String(cleanLimit));
    return this.request(
      `/api/v1/channels/${encodeURIComponent(channelId)}/keys/tree/commits?${params.toString()}`,
    );
  }

  // --- Users & Avatars ---
  listUsers({ paginated = true, limit = 200, afterId = null } = {}) {
    const params = new URLSearchParams();
    if (paginated) params.set("paginated", "true");
    if (limit !== null && limit !== undefined) {
      params.set("limit", String(Math.min(200, Math.max(1, Number(limit) || 200))));
    }
    if (afterId) params.set("after_id", String(afterId));
    const qs = params.toString();
    return this.request(qs ? `/api/v1/users?${qs}` : "/api/v1/users");
  }

  uploadMyAvatar(imageBase64) {
    return this.request("/api/v1/users/me/avatar", {
      method: "PUT",
      body: { image_b64: imageBase64 },
    });
  }

  deleteMyAvatar() {
    return this.request("/api/v1/users/me/avatar", { method: "DELETE" });
  }

  getUserAvatarUrl(userId, sha = "") {
    const base = this._url(`/api/v1/users/${encodeURIComponent(userId)}/avatar`);
    return sha ? `${base}?v=${encodeURIComponent(sha)}` : base;
  }

  // --- Friends ---
  listFriends() {
    return this.request("/api/v1/friends");
  }

  sendFriendRequest(handle, introToken = null) {
    const body = { handle };
    if (typeof introToken === "string" && introToken.trim()) {
      body.intro_token = introToken.trim();
    }
    return this.request("/api/v1/friends/request", {
      method: "POST",
      body,
    });
  }

  acceptFriendRequest(peerUserId) {
    return this.request(`/api/v1/friends/${encodeURIComponent(peerUserId)}/accept`, {
      method: "POST",
    });
  }

  removeFriend(peerUserId) {
    return this.request(`/api/v1/friends/${encodeURIComponent(peerUserId)}`, {
      method: "DELETE",
    });
  }

  blockUser(peerUserId, opts = {}) {
    const reqOpts = { method: "POST" };
    if (opts && opts.reportSpam) {
      reqOpts.body = { report_spam: true };
    }
    return this.request(`/api/v1/friends/${encodeURIComponent(peerUserId)}/block`, reqOpts);
  }

  unblockUser(peerUserId) {
    return this.request(`/api/v1/friends/${encodeURIComponent(peerUserId)}/block`, {
      method: "DELETE",
    });
  }

  // --- DMs ---
  listDms() {
    return this.request("/api/v1/dms");
  }

  createDm({ peerUserId = undefined, peerHandle = undefined }) {
    const body = {};
    if (peerUserId) body.peer_user_id = peerUserId;
    if (peerHandle) body.peer_handle = peerHandle;
    return this.request("/api/v1/dms", { method: "POST", body });
  }

  createGroupDm(memberUserIds, encryptedName = null) {
    const body = { member_user_ids: Array.isArray(memberUserIds) ? memberUserIds : [] };
    if (encryptedName && typeof encryptedName === "object") {
      const ct = encryptedName.name_ciphertext_b64 ?? encryptedName.nameCiphertextB64 ?? null;
      const nonce = encryptedName.name_nonce_b64 ?? encryptedName.nameNonceB64 ?? null;
      if (ct !== null && nonce !== null) {
        body.name_ciphertext_b64 = ct;
        body.name_nonce_b64 = nonce;
      }
    }
    return this.request("/api/v1/dms/group", { method: "POST", body });
  }

  addGroupDmMember(dmId, userId) {
    return this.request(`/api/v1/dms/${encodeURIComponent(dmId)}/members`, {
      method: "POST",
      body: { user_id: userId },
    });
  }

  removeGroupDmMember(dmId, userId) {
    return this.request(
      `/api/v1/dms/${encodeURIComponent(dmId)}/members/${encodeURIComponent(userId)}`,
      { method: "DELETE" },
    );
  }

  updateGroupDmName(dmId, nameCiphertextB64, nameNonceB64) {
    return this.request(`/api/v1/dms/${encodeURIComponent(dmId)}`, {
      method: "PATCH",
      body: {
        name_ciphertext_b64: nameCiphertextB64 ?? null,
        name_nonce_b64: nameNonceB64 ?? null,
      },
    });
  }

  getDmKeys(dmId) {
    return this.request(`/api/v1/dms/${encodeURIComponent(dmId)}/keys`);
  }

  // --- Phase 9.8 DM Calling & E2EE P2P File Signaling ---
  getDmCall(dmId) {
    return this.request(`/api/v1/dms/${encodeURIComponent(dmId)}/call`);
  }

  ringDmCall(dmId, callType = "audio") {
    const normalized = callType === "video" ? "video" : "audio";
    return this.request(`/api/v1/dms/${encodeURIComponent(dmId)}/call/ring`, {
      method: "POST",
      body: { call_type: normalized },
    });
  }

  acceptDmCall(dmId, callId) {
    return this.request(`/api/v1/dms/${encodeURIComponent(dmId)}/call/accept`, {
      method: "POST",
      body: { call_id: String(callId) },
    });
  }

  declineDmCall(dmId, callId, reason = null) {
    const body = { call_id: String(callId) };
    if (reason !== null && reason !== undefined && String(reason).trim() !== "") {
      body.reason = String(reason).trim().slice(0, 64);
    }
    return this.request(`/api/v1/dms/${encodeURIComponent(dmId)}/call/decline`, {
      method: "POST",
      body,
    });
  }

  endDmCall(dmId, callId = null) {
    const body = {};
    if (callId !== null && callId !== undefined && String(callId).trim() !== "") {
      body.call_id = String(callId);
    }
    return this.request(`/api/v1/dms/${encodeURIComponent(dmId)}/call/end`, {
      method: "POST",
      body,
    });
  }

  getIceServers() {
    return this.request("/api/v1/p2p/ice-servers");
  }

  sendP2pSignal(dmId, payload) {
    return this.request(`/api/v1/dms/${encodeURIComponent(dmId)}/p2p-signal`, {
      method: "POST",
      body: payload,
    });
  }

  // --- Custom Rooms & Jukebox (Zero-Plaintext Encrypted Assets) ---
  listCustomRooms() {
    return this.request("/api/v1/custom-rooms");
  }

  listJukeboxTracks(channelId = null) {
    if (channelId) {
      const params = new URLSearchParams({ channel_id: String(channelId) });
      return this.request(`/api/v1/jukebox/tracks?${params.toString()}`);
    }
    return this.request("/api/v1/jukebox/tracks");
  }

  // --- Channels & Read States ---
  listChannels() {
    return this.request("/api/v1/channels");
  }

  listChannelMembers(channelId) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/members`);
  }

  async getChannelCommands(channelId) {
    const res = await this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/commands`);
    return {
      channel_id: res?.channel_id ?? channelId,
      bots: Array.isArray(res?.bots) ? res.bots : [],
    };
  }

  getMyEnvelopes(channelId, { deviceId = null, epoch = null, sinceEpoch = null, limit = null } = {}) {
    const params = new URLSearchParams();
    if (deviceId) params.set("device_id", String(deviceId));
    if (epoch !== null && epoch !== undefined) params.set("epoch", String(epoch));
    if (sinceEpoch !== null && sinceEpoch !== undefined) params.set("since_epoch", String(sinceEpoch));
    if (limit !== null && limit !== undefined) params.set("limit", String(limit));
    const qs = params.toString();
    const base = `/api/v1/channels/${encodeURIComponent(channelId)}/envelopes/me`;
    return this.request(qs ? `${base}?${qs}` : base);
  }

  listReadStates() {
    return this.request("/api/v1/read-states");
  }

  markChannelRead(channelId, lastReadMessageId) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/read`, {
      method: "POST",
      body: { last_read_message_id: lastReadMessageId },
    });
  }

  // --- Messages & Reactions ---
  listMessages(channelId, { limit = 50, before = "" } = {}) {
    const params = new URLSearchParams({ limit: String(limit) });
    if (before) params.set("before", before);
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/messages?${params.toString()}`);
  }

  sendMessage(channelId, envelope) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/messages`, {
      method: "POST",
      body: envelope,
    });
  }

  editMessage(channelId, messageId, payload) {
    return this.request(
      `/api/v1/channels/${encodeURIComponent(channelId)}/messages/${encodeURIComponent(messageId)}`,
      { method: "PATCH", body: payload },
    );
  }

  deleteMessage(channelId, messageId) {
    return this.request(
      `/api/v1/channels/${encodeURIComponent(channelId)}/messages/${encodeURIComponent(messageId)}`,
      { method: "DELETE" },
    );
  }

  addReaction(channelId, messageId, reactionEnvelope) {
    return this.request(
      `/api/v1/channels/${encodeURIComponent(channelId)}/messages/${encodeURIComponent(messageId)}/reactions`,
      { method: "POST", body: reactionEnvelope },
    );
  }

  // --- Commands (dispatched as ciphertext message envelopes when channel E2EE is active) ---
  sendCommandEnvelope(channelId, envelope) {
    return this.sendMessage(channelId, { ...envelope, message_type: envelope.message_type ?? "default" });
  }

  // --- Polls ---
  createPoll(channelId, pollEnvelope) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/polls`, {
      method: "POST",
      body: pollEnvelope,
    });
  }

  votePoll(pollId, optionId) {
    return this.request(`/api/v1/polls/${encodeURIComponent(pollId)}/vote`, {
      method: "POST",
      body: { option_id: optionId },
    });
  }

  closePoll(pollId) {
    return this.request(`/api/v1/polls/${encodeURIComponent(pollId)}/close`, {
      method: "POST",
    });
  }

  // --- Encrypted Attachments ---
  uploadEncryptedAttachment(channelId, encryptedBytes, attachmentId = null) {
    const headers = { "Content-Type": "application/octet-stream" };
    if (attachmentId) headers["X-Attachment-Id"] = attachmentId;
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/attachments`, {
      method: "POST",
      rawBody: encryptedBytes,
      headers,
    });
  }

  uploadAttachment(channelId, ciphertextBytes, attachmentId = null) {
    const headers = { "Content-Type": "application/octet-stream" };
    if (attachmentId) headers["x-attachment-id"] = String(attachmentId);
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/attachments`, {
      method: "POST",
      rawBody: ciphertextBytes,
      headers,
    });
  }

  uploadAttachmentPreview(attachmentId, ciphertextBytes) {
    return this.request(`/api/v1/attachments/${encodeURIComponent(attachmentId)}/preview`, {
      method: "POST",
      rawBody: ciphertextBytes,
      headers: { "Content-Type": "application/octet-stream" },
    });
  }

  downloadEncryptedAttachment(attachmentId) {
    return this.request(`/api/v1/attachments/${encodeURIComponent(attachmentId)}`, {
      responseType: "arrayBuffer",
    });
  }

  downloadAttachment(attachmentId) {
    return this.downloadEncryptedAttachment(attachmentId);
  }

  downloadAttachmentPreview(attachmentId) {
    return this.request(`/api/v1/attachments/${encodeURIComponent(attachmentId)}/preview`, {
      responseType: "arrayBuffer",
    });
  }

  // --- Opt-In AI Agents (User Privacy Controls) ---
  viewMyAiMemories(botId, { refresh = false } = {}) {
    const base = `/api/v1/ai-agents/${encodeURIComponent(botId)}/memories/me`;
    return this.request(refresh ? `${base}?refresh=true` : base);
  }

  forgetMyAiMemories(botId) {
    return this.request(`/api/v1/ai-agents/${encodeURIComponent(botId)}/memories/me`, {
      method: "DELETE",
    });
  }

  // --- Rooms / Campfire Audio-Only & 2D Video ---
  joinRoom(channelId) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/join`, {
      method: "POST",
      body: {},
    });
  }

  /**
   * Join a channel/DM call hosted on a federated remote server using ONLY an
   * explicitly provided guest access token. Strictly enforces HTTPS (or loopback
   * HTTP) and credentials: "omit" so home tokens/cookies never leave origin.
   */
  joinChannelAtHost(hostBaseUrl, channelId, guestAccessToken, body = {}) {
    const safeBase = enforceSecurePeerUrl(hostBaseUrl, { label: "Remote call host URL" });
    if (typeof guestAccessToken !== "string" || !guestAccessToken.trim()) {
      throw new ApiError("A scoped guest access token is required to join a remote host call.", {
        code: "guest_token_required",
      });
    }
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/join`, {
      method: "POST",
      body: body ?? {},
      baseUrl: safeBase,
      credentials: "omit",
      accessToken: guestAccessToken.trim(),
    });
  }

  leaveRoom(channelId) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/leave`, {
      method: "POST",
      body: {},
    });
  }

  setRoomPosture(channelId, posture) {
    const normalized = String(posture ?? "").trim().toLowerCase();
    if (normalized !== "open" && normalized !== "listening" && normalized !== "heads_down") {
      throw new ApiError("Invalid posture (must be one of: open, listening, heads_down).", {
        code: "invalid_posture",
      });
    }
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/posture`, {
      method: "PUT",
      body: { posture: normalized },
    });
  }

  // --- Phase 12 Wave 2: Bard Mode & Co-Watch Media Sync ---
  getMediaSync(channelId) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/media-sync`);
  }

  bardEnqueue(channelId, body) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/bard/queue`, {
      method: "POST",
      body: body ?? {},
    });
  }

  bardRemove(channelId, itemId) {
    return this.request(
      `/api/v1/channels/${encodeURIComponent(channelId)}/bard/queue/${encodeURIComponent(itemId)}`,
      {
        method: "DELETE",
      },
    );
  }

  bardTransport(channelId, body) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/bard/transport`, {
      method: "PUT",
      body: body ?? {},
    });
  }

  cowatchTransport(channelId, body) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/cowatch/transport`, {
      method: "PUT",
      body: body ?? {},
    });
  }

  cowatchHandoff(channelId, body) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/cowatch/handoff`, {
      method: "POST",
      body: body ?? {},
    });
  }

  // --- Phase 13: Tabletop OS (Ephemeral WASM Cartridges & Private Slices) ---
  // Note: `tableId` MUST preserve exact case (e.g. "Table_hearth_01").
  listTables(channelId) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/tables`);
  }

  openTable(channelId, tableId, payload = {}) {
    const body = {
      cartridge_id: payload?.cartridge_id ?? payload?.cartridgeId ?? "",
      cartridge_sha384: payload?.cartridge_sha384 ?? payload?.cartridgeSha384 ?? "",
      max_seats: payload?.max_seats ?? payload?.maxSeats ?? 4,
    };
    return this.request(
      `/api/v1/channels/${encodeURIComponent(channelId)}/tables/${encodeURIComponent(tableId)}/open`,
      {
        method: "POST",
        body,
      },
    );
  }

  seatTable(channelId, tableId, payload = {}) {
    const action = String(payload?.action ?? "").trim().toLowerCase();
    if (action !== "join" && action !== "leave") {
      throw new ApiError("Invalid table seat action (must be 'join' or 'leave').", {
        code: "invalid_seat_action",
      });
    }
    const body = {
      action,
      seat_index: payload?.seat_index ?? payload?.seatIndex ?? null,
    };
    return this.request(
      `/api/v1/channels/${encodeURIComponent(channelId)}/tables/${encodeURIComponent(tableId)}/seat`,
      {
        method: "POST",
        body,
      },
    );
  }

  closeTable(channelId, tableId) {
    return this.request(
      `/api/v1/channels/${encodeURIComponent(channelId)}/tables/${encodeURIComponent(tableId)}/close`,
      {
        method: "POST",
      },
    );
  }

  postTableEnvelope(channelId, tableId, payload = {}) {
    return this.request(
      `/api/v1/channels/${encodeURIComponent(channelId)}/tables/${encodeURIComponent(tableId)}/envelope`,
      {
        method: "POST",
        body: payload ?? {},
      },
    );
  }

  postTableSlices(channelId, tableId, payload = {}) {
    return this.request(
      `/api/v1/channels/${encodeURIComponent(channelId)}/tables/${encodeURIComponent(tableId)}/slices`,
      {
        method: "POST",
        body: payload ?? {},
      },
    );
  }

  getTableSlices(channelId, tableId, { epoch = null, deviceId = null, device_id = null } = {}) {
    const params = new URLSearchParams();
    if (epoch !== null && epoch !== undefined && String(epoch).trim() !== "") {
      params.set("epoch", String(epoch));
    }
    const resolvedDeviceId = device_id ?? deviceId;
    if (resolvedDeviceId !== null && resolvedDeviceId !== undefined && String(resolvedDeviceId).trim() !== "") {
      params.set("device_id", String(resolvedDeviceId));
    }
    const qs = params.toString();
    const base = `/api/v1/channels/${encodeURIComponent(channelId)}/tables/${encodeURIComponent(tableId)}/slices`;
    return this.request(qs ? `${base}?${qs}` : base);
  }

  // --- Phase 14: Diegetic Portals, Party Travel, Squad Whisper, Reachability & Contact Cards ---
  // Note: `portalId` MUST preserve exact case (e.g. "Portal_hearth_01").
  getChannelPortals(channelId) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/portals`);
  }

  upsertChannelPortal(channelId, portalId, payload = {}) {
    const body = {
      target_domain: String(payload?.target_domain ?? payload?.targetDomain ?? "").trim(),
      target_channel_id: payload?.target_channel_id ?? payload?.targetChannelId ?? null,
      display_label: String(payload?.display_label ?? payload?.displayLabel ?? "").slice(0, 80),
    };
    return this.request(
      `/api/v1/admin/channels/${encodeURIComponent(channelId)}/portals/${encodeURIComponent(portalId)}`,
      {
        method: "PUT",
        body,
      },
    );
  }

  deleteChannelPortal(channelId, portalId) {
    return this.request(
      `/api/v1/admin/channels/${encodeURIComponent(channelId)}/portals/${encodeURIComponent(portalId)}`,
      {
        method: "DELETE",
      },
    );
  }

  gatherParty(channelId, payload = {}) {
    const body = {
      target_domain: String(payload?.target_domain ?? payload?.targetDomain ?? "").trim(),
      target_channel_id: payload?.target_channel_id ?? payload?.targetChannelId ?? null,
    };
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/party/gather`, {
      method: "POST",
      body,
    });
  }

  joinParty(channelId, payload = {}) {
    const partyId = payload?.party_id ?? payload?.partyId ?? "";
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/party/join`, {
      method: "POST",
      body: { party_id: String(partyId) },
    });
  }

  leaveParty(channelId, payload = {}) {
    const partyId = payload?.party_id ?? payload?.partyId ?? "";
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/party/leave`, {
      method: "POST",
      body: { party_id: String(partyId) },
    });
  }

  departParty(channelId, payload = {}) {
    const body = {
      party_id: String(payload?.party_id ?? payload?.partyId ?? ""),
      target_domain: String(payload?.target_domain ?? payload?.targetDomain ?? "").trim(),
      target_channel_id: String(payload?.target_channel_id ?? payload?.targetChannelId ?? ""),
      ttl_seconds: Math.min(
        300,
        Math.max(30, Number(payload?.ttl_seconds ?? payload?.ttlSeconds) || 300),
      ),
    };
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/party/depart`, {
      method: "POST",
      body,
    });
  }

  returnHomeParty(channelId, payload = {}) {
    const partyId = payload?.party_id ?? payload?.partyId ?? null;
    const body = partyId ? { party_id: String(partyId) } : { party_id: null };
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/party/return-home`, {
      method: "POST",
      body,
    });
  }

  postPartyWhisperEnvelopes(channelId, payload = {}) {
    return this.request(
      `/api/v1/channels/${encodeURIComponent(channelId)}/party/whisper-envelopes`,
      {
        method: "POST",
        body: payload ?? {},
      },
    );
  }

  getPartyWhisperEnvelopes(
    channelId,
    { partyId = null, party_id = null, epoch = null, deviceId = null, device_id = null } = {},
  ) {
    const params = new URLSearchParams();
    const resolvedPartyId = party_id ?? partyId;
    if (resolvedPartyId !== null && resolvedPartyId !== undefined && String(resolvedPartyId).trim() !== "") {
      params.set("party_id", String(resolvedPartyId));
    }
    if (epoch !== null && epoch !== undefined && String(epoch).trim() !== "") {
      params.set("epoch", String(epoch));
    }
    const resolvedDeviceId = device_id ?? deviceId;
    if (resolvedDeviceId !== null && resolvedDeviceId !== undefined && String(resolvedDeviceId).trim() !== "") {
      params.set("device_id", String(resolvedDeviceId));
    }
    const qs = params.toString();
    const base = `/api/v1/channels/${encodeURIComponent(channelId)}/party/whisper-envelopes`;
    return this.request(qs ? `${base}?${qs}` : base);
  }

  updateMyReachability(inboundReachability, opts = null) {
    const mode = String(inboundReachability ?? "").trim().toLowerCase();
    const allowed = new Set([
      "friends_only",
      "peered_servers",
      "constellation_servers",
      "message_requests",
      "contact_card_only",
    ]);
    if (!allowed.has(mode)) {
      throw new ApiError(
        "Invalid reachability mode (must be friends_only, peered_servers, constellation_servers, message_requests, or contact_card_only).",
        { code: "invalid_reachability" },
      );
    }
    const body = { inbound_reachability: mode };
    if (opts && typeof opts === "object") {
      if (opts.quarantine_unpeered_requests !== undefined) {
        body.quarantine_unpeered_requests = Boolean(opts.quarantine_unpeered_requests);
      } else if (opts.quarantineUnpeeredRequests !== undefined) {
        body.quarantine_unpeered_requests = Boolean(opts.quarantineUnpeeredRequests);
      }
    }
    return this.request("/api/v1/users/me/reachability", {
      method: "PUT",
      body,
    });
  }

  listMyContactCards() {
    return this.request("/api/v1/users/me/contact-cards");
  }

  createContactCard(payload = {}) {
    const body = {
      label: String(payload?.label ?? "").trim().slice(0, 64),
      max_uses: Math.min(
        1000,
        Math.max(1, Number.parseInt(String(payload?.max_uses ?? payload?.maxUses ?? 10), 10) || 10),
      ),
    };
    const expires = payload?.expires_in_hours ?? payload?.expiresInHours ?? null;
    if (expires !== null && expires !== undefined && String(expires).trim() !== "") {
      const h = Number.parseInt(String(expires), 10);
      if (Number.isFinite(h) && h >= 1 && h <= 8760) {
        body.expires_in_hours = h;
      }
    }
    return this.request("/api/v1/users/me/contact-cards", {
      method: "POST",
      body,
    });
  }

  deleteContactCard(cardId) {
    return this.request(`/api/v1/users/me/contact-cards/${encodeURIComponent(cardId)}`, {
      method: "DELETE",
    });
  }

  updateChannelFederationAccess(channelId, federationAccess) {
    const mode = String(federationAccess ?? "").trim().toLowerCase();
    const allowed = new Set(["local_only", "peered_only", "open_guests"]);
    if (!allowed.has(mode)) {
      throw new ApiError(
        "Invalid channel federation access (must be local_only, peered_only, or open_guests).",
        { code: "invalid_federation_access" },
      );
    }
    return this.request(
      `/api/v1/admin/channels/${encodeURIComponent(channelId)}/federation-access`,
      {
        method: "PUT",
        body: { federation_access: mode },
      },
    );
  }

  postVisitKeys(channelId, payload = {}) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/visit-keys`, {
      method: "POST",
      body: payload ?? {},
    });
  }

  getVisitKeys(channelId, { epoch = null, deviceId = null, device_id = null } = {}) {
    const params = new URLSearchParams();
    if (epoch !== null && epoch !== undefined && String(epoch).trim() !== "") {
      params.set("epoch", String(epoch));
    }
    const resolvedDeviceId = device_id ?? deviceId;
    if (resolvedDeviceId !== null && resolvedDeviceId !== undefined && String(resolvedDeviceId).trim() !== "") {
      params.set("device_id", String(resolvedDeviceId));
    }
    const qs = params.toString();
    const base = `/api/v1/channels/${encodeURIComponent(channelId)}/visit-keys`;
    return this.request(qs ? `${base}?${qs}` : base);
  }

  // --- Phase 10 Wave 2: "Campfire Lit" Gathering Rituals & Zero-Metadata WebPush ---
  getHearthStatus() {
    return this.request("/api/v1/hearth/status");
  }

  lightSpark(payload = {}) {
    return this.request("/api/v1/sparks", {
      method: "POST",
      body: payload ?? {},
    });
  }

  extinguishSpark() {
    return this.request("/api/v1/sparks/me", {
      method: "DELETE",
    });
  }

  getVapidPublicKey() {
    return this.request("/api/v1/push/vapid-public-key");
  }

  getNotificationPreferences() {
    return this.request("/api/v1/push/preferences");
  }

  updateNotificationPreferences(payload = {}) {
    return this.request("/api/v1/push/preferences", {
      method: "PUT",
      body: payload ?? {},
    });
  }

  listPushSubscriptions() {
    return this.request("/api/v1/push/subscriptions");
  }

  registerPushSubscription(payload = {}) {
    return this.request("/api/v1/push/subscriptions", {
      method: "POST",
      body: payload ?? {},
    });
  }

  deletePushSubscription(subId) {
    return this.request(`/api/v1/push/subscriptions/${encodeURIComponent(subId)}`, {
      method: "DELETE",
    });
  }

  // --- Phase 10 Wave 3: Async Hearth Traces & Living Ember Warmth ---
  getChannelTraces(channelId) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/traces`);
  }

  createChannelTrace(channelId, payload = {}) {
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/traces`, {
      method: "POST",
      body: payload ?? {},
    });
  }

  uploadTraceBlob(channelId, traceId, bytes) {
    return this.request(
      `/api/v1/channels/${encodeURIComponent(channelId)}/traces/${encodeURIComponent(traceId)}/blob`,
      {
        method: "PUT",
        rawBody: bytes,
        headers: { "Content-Type": "application/octet-stream" },
      },
    );
  }

  downloadTraceBlob(channelId, traceId) {
    return this.request(
      `/api/v1/channels/${encodeURIComponent(channelId)}/traces/${encodeURIComponent(traceId)}/blob`,
      {
        responseType: "arrayBuffer",
      },
    );
  }

  deleteChannelTrace(channelId, traceId) {
    return this.request(
      `/api/v1/channels/${encodeURIComponent(channelId)}/traces/${encodeURIComponent(traceId)}`,
      {
        method: "DELETE",
      },
    );
  }

  // --- Phase 14.5: PQC Ratchet Prekeys & Disappearing Message Retention ---
  uploadPrekeys(payload = {}) {
    return this.request("/api/v1/keys/prekeys", {
      method: "POST",
      body: payload ?? {},
    });
  }

  getMyPrekeyCount() {
    return this.request("/api/v1/keys/prekeys/me/count");
  }

  claimUserPrekeys(userId) {
    return this.request(`/api/v1/keys/prekeys/${encodeURIComponent(userId)}`);
  }

  setChannelRetention(channelId, disappearingTtlSeconds) {
    const ttl = disappearingTtlSeconds === null || disappearingTtlSeconds === undefined
      ? null
      : Number(disappearingTtlSeconds);
    if (ttl !== null && (!Number.isInteger(ttl) || ttl < 300 || ttl > 2592000)) {
      throw new ApiError(
        "Disappearing TTL must be null or an integer between 300 and 2592000 seconds.",
        { code: "invalid_retention_ttl" },
      );
    }
    return this.request(`/api/v1/channels/${encodeURIComponent(channelId)}/retention`, {
      method: "PUT",
      body: { disappearing_ttl_seconds: ttl },
    });
  }

  setDmRetention(dmId, disappearingTtlSeconds, retentionMode = null) {
    const ttl = disappearingTtlSeconds === null || disappearingTtlSeconds === undefined
      ? null
      : Number(disappearingTtlSeconds);
    if (ttl !== null && (!Number.isInteger(ttl) || ttl < 300 || ttl > 2592000)) {
      throw new ApiError(
        "Disappearing TTL must be null or an integer between 300 and 2592000 seconds.",
        { code: "invalid_retention_ttl" },
      );
    }
    if (
      retentionMode !== null &&
      retentionMode !== undefined &&
      retentionMode !== "archive" &&
      retentionMode !== "disappearing" &&
      retentionMode !== "delete_on_delivery"
    ) {
      throw new ApiError(`Invalid retention_mode: ${String(retentionMode)}`, {
        code: "invalid_retention_mode",
      });
    }
    const body = { disappearing_ttl_seconds: ttl };
    if (retentionMode !== null && retentionMode !== undefined) {
      body.retention_mode = retentionMode;
    }
    return this.request(`/api/v1/dms/${encodeURIComponent(dmId)}/retention`, {
      method: "PUT",
      body,
    });
  }

  ackDmMessages(dmId, messageIds, deviceId) {
    const ids = Array.isArray(messageIds)
      ? messageIds.map((m) => String(m ?? "").trim().toLowerCase()).filter(Boolean)
      : [];
    const dev = String(deviceId ?? "").trim().toLowerCase();
    if (!dev || ids.length === 0 || ids.length > 100) {
      throw new ApiError("ackDmMessages requires a deviceId and 1..100 messageIds.", {
        code: "invalid_ack_request",
      });
    }
    return this.request(`/api/v1/dms/${encodeURIComponent(dmId)}/acks`, {
      method: "POST",
      body: { device_id: dev, message_ids: ids },
    });
  }

  // --- Phase 15: Immortal Communities M-of-N Quorum & Hearth Keeper ---
  getCommunityRoot() {
    return this.request("/api/v1/community/root", { auth: false });
  }

  setCommunityQuorum(payload = {}) {
    return this.request("/api/v1/admin/community/quorum", {
      method: "PUT",
      body: payload ?? {},
    });
  }

  publishMigrationCert(cert) {
    const body =
      cert && typeof cert === "object" && !Array.isArray(cert) && Object.prototype.hasOwnProperty.call(cert, "cert")
        ? cert
        : { cert };
    return this.request("/api/v1/admin/community/migration-cert", {
      method: "POST",
      body,
    });
  }

  registerKeeper(quotaBytes) {
    const rawQuota =
      quotaBytes && typeof quotaBytes === "object"
        ? (quotaBytes.quota_bytes ?? quotaBytes.quotaBytes)
        : quotaBytes;
    const quota = Number(rawQuota);
    if (!Number.isSafeInteger(quota) || quota < 1_073_741_824 || quota > 53_687_091_200) {
      throw new ApiError(
        "Keeper quota_bytes must be an integer between 1 GiB (1073741824) and 50 GiB (53687091200).",
        { code: "invalid_keeper_quota" },
      );
    }
    return this.request("/api/v1/keeper/register", {
      method: "POST",
      body: { quota_bytes: quota },
    });
  }

  getKeeperStatus() {
    return this.request("/api/v1/keeper/status");
  }

  unregisterKeeper() {
    return this.request("/api/v1/keeper/register", {
      method: "DELETE",
    });
  }

  triggerKeeperSnapshot() {
    return this.request("/api/v1/keeper/snapshot", {
      method: "POST",
      body: {},
    });
  }

  getKeeperLog({ sinceSeq = 0, since_seq = undefined, limit = 500 } = {}) {
    const params = new URLSearchParams();
    const resolvedSince = since_seq !== undefined ? since_seq : sinceSeq;
    const cleanSince = Math.max(0, Number.parseInt(String(resolvedSince ?? 0), 10) || 0);
    const cleanLimit = Math.min(500, Math.max(1, Number.parseInt(String(limit ?? 500), 10) || 500));
    params.set("since_seq", String(cleanSince));
    params.set("limit", String(cleanLimit));
    return this.request(`/api/v1/keeper/log?${params.toString()}`);
  }

  downloadKeeperBlob(blobId) {
    return this.request(`/api/v1/keeper/blobs/${encodeURIComponent(blobId)}`, {
      responseType: "arrayBuffer",
    });
  }

  repitchCommunity(payload = {}) {
    return this.request("/api/v1/admin/community/repitch", {
      method: "POST",
      body: payload ?? {},
    });
  }

  // --- Phase 19/20: Multi-Nexus Constellation Hubs & Federation Settings ---
  getAdminFederationSettings() {
    return this.request("/api/v1/admin/federation/settings");
  }

  updateAdminFederationSettings(payload = {}) {
    return this.request("/api/v1/admin/federation/settings", {
      method: "PATCH",
      body: payload ?? {},
    });
  }

  listConstellationHubs() {
    return this.request("/api/v1/admin/constellations");
  }

  addConstellationHub(payload = {}) {
    const body = {
      nexus_url: String(payload?.nexus_url ?? "").trim(),
      send_telemetry: Boolean(payload?.send_telemetry),
      list_publicly: Boolean(payload?.list_publicly),
      enable_constellation_dms: Boolean(payload?.enable_constellation_dms),
      bootstrap: payload?.bootstrap !== false,
    };
    const inviteTok = String(payload?.invite_token ?? "").trim();
    if (inviteTok) {
      body.invite_token = inviteTok;
    }
    return this.request("/api/v1/admin/constellations", {
      method: "POST",
      body,
    });
  }

  updateConstellationHub(hubId, payload = {}) {
    return this.request(`/api/v1/admin/constellations/${encodeURIComponent(String(hubId))}`, {
      method: "PATCH",
      body: payload ?? {},
    });
  }

  deleteConstellationHub(hubId) {
    return this.request(`/api/v1/admin/constellations/${encodeURIComponent(String(hubId))}`, {
      method: "DELETE",
    });
  }

  syncConstellationHubs() {
    return this.request("/api/v1/admin/constellations/sync", { method: "POST" });
  }

  listFederationSpamSignals() {
    return this.request("/api/v1/admin/federation/spam-signals");
  }

  reportSpamDomainToNexus(domain, payload = {}) {
    const body = {
      reason: String(payload?.reason ?? "spam").trim() || "spam",
      details: String(payload?.details ?? "").trim(),
    };
    if (payload?.nexus_url) {
      body.nexus_url = String(payload.nexus_url).trim();
    }
    return this.request(
      `/api/v1/admin/federation/spam-signals/${encodeURIComponent(String(domain))}/report-nexus`,
      { method: "POST", body },
    );
  }
}
