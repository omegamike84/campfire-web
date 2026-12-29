/**
 * CampfireApp calls, DM calling, P2P file transfers, attachments, lightbox, media sync, booths, and postures controller methods.
 * Layer 2 — mixed onto CampfireApp.prototype in app.js.
 * Zero external dependencies — pure ES module extracted from app.js.
 */

import {
  formatMessageTime,
  generateClientUuid,
  LIGHTBOX_SRC_ALLOWLIST_RE,
  PREVIEW_FAILED_CACHE_MAX,
  RENDER_REGIONS,
  sanitizeLightboxLabel,
  toNullProtoMap,
} from "./app_dom.js";
import {
  formatFederationError,
  normalizeActivity,
  normalizeBardListenMode,
  normalizeBardState,
  normalizeBoothSummary,
  normalizeCowatchState,
  normalizePartySummary,
  normalizePosture,
  sanitizeRemoteDisplay,
  VALID_POSTURES,
  validateFederatedCallHostUrl,
} from "./app_domain_models.js";
import {
  createAttachmentPreviewWebp,
  DEFAULT_MAX_UPLOAD_BYTES,
  detectAllowedImageMime,
  isSafeAttachmentImage,
  normalizeAttachmentUploadId,
  P2P_IP_DISCLOSURE_NOTICE,
  stripAttachmentImageExif,
} from "./app_media_helpers.js";
import { cropAvatarToCircularData } from "./avatar_crop.js";
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  fromBase64,
  generateAesKeyBytes,
  getRandomBytes,
  isPqAvailable,
  sha384Hex,
  toBase64,
  utf8Decode,
  utf8Encode,
  zeroBytes,
} from "./crypto.js";
import {
  deriveMek,
  encryptChannelMessage,
  padAttachmentPayload,
  unpadAttachmentPayload,
} from "./e2ee_protocol.js";
import {
  decryptP2pSignal,
  encryptP2pSignal,
  formatByteSize,
  P2P_DEFAULT_CHUNK_SIZE,
  P2P_HEX_SHA384_RE,
  P2P_MAX_CHUNK_SIZE,
  P2P_MAX_INCOMING_SIZE_BYTES,
  selectSafeIceConfig,
  sanitizeFilename,
  WebRtcP2pSession,
} from "./p2p_file_transfer.js";

export const callsMediaMethods = {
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
  },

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
  },

  _getUserActiveBooth(channelId, userId) {
    const uid = String(userId ?? "").trim().toLowerCase();
    if (!uid) return null;
    for (const booth of this._getActiveBooths(channelId)) {
      if (booth.occupant_ids.includes(uid)) return booth;
    }
    return null;
  },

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
  },

  _getBardState(channelId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return null;
    const container = this.state.bardStateByChannel;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, chId)) {
      return null;
    }
    return container[chId] ?? null;
  },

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
  },

  _getCowatchState(channelId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return null;
    const container = this.state.cowatchStateByChannel;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, chId)) {
      return null;
    }
    return container[chId] ?? null;
  },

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
  },

  _getUserActivity(userId) {
    const uid = String(userId ?? "").trim().toLowerCase();
    if (!uid) return null;
    const container = this.state.activitiesByUser;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, uid)) {
      return null;
    }
    return container[uid] ?? null;
  },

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
  },

  setBardListenMode(mode) {
    const nextMode = normalizeBardListenMode(mode);
    if (this.state.bardListenMode === nextMode) return nextMode;
    this.state.bardListenMode = nextMode;
    this.render(RENDER_REGIONS.HEADER);
    return nextMode;
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

  // --- Phase 9.8: DM Calling (1:1 Local, Group DM & Federated 1:1) ---
  _findDmByAnyId(id) {
    if (!id) return null;
    const key = String(id);
    return this.state.dms.find((d) => String(d.id) === key || String(d.channelId) === key) ?? null;
  },

  _isDmMuted(dmId) {
    const dm = this._findDmByAnyId(dmId);
    return Boolean(dm && (dm.muted || dm.is_muted));
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
      let livekitUrl = "";
      let relayOnly = false;
      let relayIceServers = [];
      if (federatedJoin?.relay_only || federatedJoin?.proxied_join) {
        joinRes = { ...(federatedJoin.proxied_join ?? {}) };
        const wsPath = String(federatedJoin.proxied_ws_path ?? joinRes.proxied_ws_path ?? "").trim();
        if (!wsPath.startsWith("/api/v1/dms/") || wsPath.split("/").includes("..")) {
          throw new Error("Relayed federated DM call is missing a valid home WebSocket relay path.");
        }
        const rawBase = String(this.api?._baseUrl || globalThis.location?.origin || "").replace(/\/+$/, "");
        if (rawBase.startsWith("https://")) {
          livekitUrl = `wss://${rawBase.slice("https://".length)}${wsPath}`;
        } else if (rawBase.startsWith("http://")) {
          livekitUrl = `ws://${rawBase.slice("http://".length)}${wsPath}`;
        } else {
          throw new Error("Unable to resolve home server WebSocket relay URL.");
        }
        relayOnly = true;
        const rawIce = federatedJoin.relay_ice_servers ?? joinRes.relay_ice_servers;
        relayIceServers = Array.isArray(rawIce) ? rawIce : [];
      } else if (federatedJoin?.passport && federatedJoin?.host_api_base_url) {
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
        livekitUrl = joinRes?.livekit_url || "";
      } else {
        joinRes = await this.api.joinRoom(dmId);
        livekitUrl = joinRes?.livekit_url || "";
        relayOnly = Boolean(joinRes?.relay_only);
        relayIceServers = Array.isArray(joinRes?.relay_ice_servers) ? joinRes.relay_ice_servers : [];
      }
      if (joinRes?.room_snapshot) {
        this.applyRoomSnapshot(dmId, joinRes.room_snapshot);
      }
      const lkRes = await this.livekit.join({
        channelId: dmId,
        livekitUrl,
        token: joinRes?.token || "",
        roomName: joinRes?.room_name || dmId,
        mode: mode === "video" ? "video" : "audio",
        sframeKeyBytes: mek,
        relayOnly,
        relayIceServers,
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
  },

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
  },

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
  },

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
  },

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
  },

  // --- Phase 9.8: E2EE WebRTC P2P File Transfers (`campfire-p2p-file-v1`) ---
  _revokeTransferUrl(url) {
    if (url && typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") {
      try {
        URL.revokeObjectURL(url);
      } catch {
        // Ignore revoke errors.
      }
    }
  },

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
  },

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
  },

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
  },

  _findPeerUserIdForDm(dm) {
    if (!dm || dm.is_group) return null;
    const selfId = this.state.user?.id ? String(this.state.user.id) : "";
    const participants = Array.isArray(dm.participants) ? dm.participants : [];
    const peer = participants.find((p) => p?.id && (!selfId || String(p.id) !== selfId));
    return peer?.id ? String(peer.id) : null;
  },

  async _fetchIceServersSafe() {
    if (!this.api || typeof this.api.getIceServers !== "function") return [];
    try {
      const res = await this.api.getIceServers();
      return Array.isArray(res?.ice_servers) ? res.ice_servers : [];
    } catch {
      return [];
    }
  },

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
  },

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
    const iceSel = selectSafeIceConfig(iceServers, dm);
    if (iceSel.mode === "blocked_no_turn" || !iceSel.rtcConfig) {
      zeroBytes(fileKey);
      throw new Error(
        "Direct P2P file transfer is disabled on non-peered DMs without a TURN relay to protect your IP. Send as an encrypted attachment instead.",
      );
    }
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
      iceServers: iceSel.rtcConfig.iceServers,
      iceTransportPolicy: iceSel.rtcConfig.iceTransportPolicy,
      session: null,
      objectUrl: null,
    };
    ctx.session = new WebRtcP2pSession({
      role: "sender",
      transferId,
      fileKey,
      sizeBytes: bytes.byteLength,
      chunkSize: P2P_DEFAULT_CHUNK_SIZE,
      iceServers: iceSel.rtcConfig.iceServers,
      iceTransportPolicy: iceSel.rtcConfig.iceTransportPolicy,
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
  },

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
  },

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
  },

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
  },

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
  },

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
      const dmMeta = (this.state?.dms ?? []).find(
        (d) => String(d?.id ?? d?.dm_id ?? "") === String(dmId),
      );
      const iceSel = selectSafeIceConfig(iceServers, dmMeta);
      if (iceSel.mode === "blocked_no_turn" || !iceSel.rtcConfig) {
        zeroBytes(fileKey);
        this.setNotice?.(
          "warning",
          "Blocked incoming direct P2P file on a non-peered DM (no TURN relay configured to protect your IP). Ask the sender for an encrypted attachment or link.",
        );
        return;
      }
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
        iceServers: iceSel.rtcConfig.iceServers,
        iceTransportPolicy: iceSel.rtcConfig.iceTransportPolicy,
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
        iceTransportPolicy: ctx.iceTransportPolicy ?? null,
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
  },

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
  },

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
  },

  openLightbox({ src, alt = "Image preview", filename = "" } = {}) {
    const safeSrc = typeof src === "string" ? src.trim() : "";
    if (!safeSrc || !LIGHTBOX_SRC_ALLOWLIST_RE.test(safeSrc)) return;
    const safeFilename = sanitizeLightboxLabel(filename, 128);
    const safeAlt = sanitizeLightboxLabel(alt, 128) || "Image preview";
    this.state.lightbox = { src: safeSrc, alt: safeAlt, filename: safeFilename };
    this.render(RENDER_REGIONS.MODAL);
  },

  closeLightbox() {
    if (!this.state.lightbox) return;
    this.state.lightbox = null;
    this.render(RENDER_REGIONS.MODAL);
  },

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
  },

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
  },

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
  },
};
