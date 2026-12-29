/**
 * CampfireApp WebSocket dispatch, channels, DMs, E2EE message crypto, hearth, sparks, traces, and composer controller methods.
 * Layer 2 — mixed onto CampfireApp.prototype in app.js.
 * Zero external dependencies — pure ES module extracted from app.js.
 */

import {
  CONTROL_CHARS_RE,
  formatMessageTime,
  generateClientUuid,
  generateUuidV4,
  HYDRATE_COOLDOWN_MS,
  MAX_AI_MEMORY_EVENTS,
  MAX_GROUP_DM_PICK,
  MIN_GROUP_DM_PICK,
  RENDER_REGIONS,
  SLASH_COMMANDS,
  toNullProtoMap,
} from "./app_dom.js";
import {
  extractHandleDomain,
  FEDERATION_ERROR_MESSAGES,
  formatCanonicalHandle,
  formatFederationError,
  formatVisitorBadge,
  isRemoteHandle,
  normalizeAiAgentBadge,
  normalizeBoothSummary,
  normalizeChannelBridges,
  normalizeDmThread,
  normalizeEmberTier,
  normalizeHearthStatus,
  normalizePosture,
  normalizeSpark,
  normalizeTrace,
  POSTURE_WS_ERROR_CODES,
  sanitizePeerDomain,
  sanitizeRemoteDisplay,
} from "./app_domain_models.js";
import { normalizeAttachmentSummary, resolveTraceAudioMime, TRACE_SAFE_IMAGE_MIMES } from "./app_media_helpers.js";
import { DM_RATCHETS_CACHE_KEY } from "./cache.js";
import {
  fromBase64,
  getPqStatus,
  isPqAvailable,
  sha384Hex,
  zeroBytes,
} from "./crypto.js";
import {
  decryptAndVerifyMessage,
  decryptTraceBlob,
  encryptAndSignSparkNote,
  encryptAndSignTrace,
  encryptChannelMessage,
  encryptMessageEdit,
  parseArchivedOrigin,
  parseBridgedAuthor,
  TRACE_AUDIO_MAX_DURATION_MS,
  unwrapCekEnvelope,
  verifyAndDecryptSparkNote,
  verifyAndDecryptTraceMeta,
  verifyDeviceSelfSig,
  wrapCekEnvelope,
} from "./e2ee_protocol.js";
import { formatDisappearingTtlLabel, normalizeDisappearingTtl, SpqrDoubleRatchet } from "./ratchet.js";
import { clearMarkdownCache } from "./sanitize.js";
import { extractWsPayload } from "./ws.js";

export const messagingMethods = {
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
  },

  _getCek(channelId, epoch) {
    const chId = String(channelId || "");
    const ep = Number(epoch);
    if (!chId || !Number.isInteger(ep) || ep < 1) return null;
    return this._e2ee.cekKeyring.get(chId)?.get(ep) ?? null;
  },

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
  },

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
  },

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
  },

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
  },

  openSparkModal() {
    const defaultCh =
      this.state.channels.find((c) => c.id === this.state.activeChannelId)?.id ||
      this.state.channels[0]?.id ||
      "";
    this.state.sparkDraftChannelId = defaultCh;
    this.state.modal = "spark";
    this.render(RENDER_REGIONS.MODAL);
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

  _getEmberInfo(channelId) {
    const norm = String(channelId ?? "").trim().toLowerCase();
    if (!norm) return null;
    return this.state.emberByChannel?.[norm] ?? null;
  },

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
  },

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
  },

  closeTracesModal() {
    if (this.state.modal === "traces") {
      this._closeActiveModal({ restoreFocus: true });
      return;
    }
    this._revokeAllTraceObjectUrls();
    this.state.tracesModalChannelId = "";
    this.state.tracesError = "";
  },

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
  },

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
  },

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
  },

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
  },

  _hasActiveDmRatchet(channelId) {
    const normChId = String(channelId ?? "").trim().toLowerCase();
    if (!normChId || !(this._dmRatchets instanceof Map)) return false;
    const ratchet = this._dmRatchets.get(normChId);
    return Boolean(ratchet && !ratchet._wiped && ratchet.canEncrypt);
  },

  getDmRatchet(channelId) {
    const normChId = String(channelId ?? "").trim().toLowerCase();
    if (!normChId || !(this._dmRatchets instanceof Map)) return null;
    const ratchet = this._dmRatchets.get(normChId);
    return ratchet && !ratchet._wiped ? ratchet : null;
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

  _getChannelAiAgents(ch) {
    if (!ch || ch.kind !== "text") return [];
    const list = Array.isArray(ch.aiAgents)
      ? ch.aiAgents
      : Array.isArray(ch.ai_agents)
        ? ch.ai_agents
        : [];
    return list.map(normalizeAiAgentBadge).filter(Boolean);
  },

  _getChannelActiveBridges(ch) {
    if (!ch) return [];
    return normalizeChannelBridges(ch.active_bridges);
  },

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
  },

  _resolveAiAgentForMessage(message, ch) {
    if (!message || typeof message !== "object") return null;
    const agents = this._getChannelAiAgents(ch);
    if (!agents.length) return null;
    const senderId = message.sender_user_id ?? message.senderId ?? null;
    if (!senderId) return null;
    return agents.find((a) => a.bot_user_id === String(senderId)) ?? null;
  },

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
  },

  async sendFriendRequest(rawHandle) {
    if (this.state.guestMode) {
      this.setNotice("warning", "Friends are disabled while visiting a federated server.");
      return null;
    }
    const cleanedRaw = String(rawHandle ?? "").replace(CONTROL_CHARS_RE, "").trim();
    if (!cleanedRaw) return null;
    let handle = cleanedRaw.toLowerCase();
    let introToken = null;
    if (/^campfire:\/\/contact\//i.test(cleanedRaw)) {
      const rest = cleanedRaw.slice("campfire://contact/".length);
      const qIdx = rest.indexOf("?");
      const rawCardHandle = (qIdx >= 0 ? rest.slice(0, qIdx) : rest).trim();
      try {
        handle = decodeURIComponent(rawCardHandle).trim().toLowerCase();
      } catch {
        this.setNotice("danger", "Invalid percent-encoding in PQ Contact Card URI.");
        return null;
      }
      if (!handle || !handle.includes("@")) {
        this.setNotice("danger", "PQ Contact Card URI must include a user@server handle.");
        return null;
      }
      const params = new URLSearchParams(qIdx >= 0 ? rest.slice(qIdx + 1) : "");
      const introParam = (params.get("intro") || "").trim();
      if (introParam) introToken = introParam;
    }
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
      const res = await this.api.sendFriendRequest(handle, introToken);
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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

  updateCommandAutocomplete(text) {
    if (text.startsWith("/") && !text.includes(" ")) {
      const prefix = text.toLowerCase();
      this.state.commandMatches = SLASH_COMMANDS.filter((c) => c.name.startsWith(prefix));
    } else {
      this.state.commandMatches = [];
    }
  },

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
  },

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
  },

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
  },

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
  },

  _clearPendingDmAcks() {
    if (this._dmAckFlushTimer) {
      clearTimeout(this._dmAckFlushTimer);
      this._dmAckFlushTimer = null;
    }
    if (this._pendingDmAcks instanceof Map) {
      this._pendingDmAcks.clear();
    }
  },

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
  },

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
  },

  _isDirect1to1Dm(channelId) {
    const norm = String(channelId ?? "").trim().toLowerCase();
    if (!norm) return false;
    const dm = (this.state.dms ?? []).find(
      (d) =>
        String(d.channelId ?? d.id ?? "").trim().toLowerCase() === norm ||
        String(d.id ?? "").trim().toLowerCase() === norm,
    );
    return Boolean(dm && !dm.is_group);
  },

  getChannelRetentionMode(channelId) {
    const normChId = String(channelId ?? "").trim().toLowerCase();
    if (!normChId) return "archive";
    const map = this.state.retentionModeByChannel;
    if (map && Object.hasOwn(map, normChId) && typeof map[normChId] === "string") {
      return map[normChId];
    }
    const ttl = this.getChannelRetentionTtl(normChId);
    return ttl !== null ? "disappearing" : "archive";
  },

  getChannelRetentionTtl(channelId) {
    const normChId = String(channelId ?? "").trim().toLowerCase();
    if (!normChId) return null;
    const map = this.state.retentionTtlByChannel;
    if (map && Object.hasOwn(map, normChId)) {
      const val = map[normChId];
      return typeof val === "number" && Number.isInteger(val) ? val : null;
    }
    return null;
  },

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
  },
};
