/**
 * CampfireApp portals, parties, reachability, contact cards, campsite discovery, and AI agent modal controller methods.
 * Layer 2 — mixed onto CampfireApp.prototype in app.js.
 * Zero external dependencies — pure ES module extracted from app.js.
 */

import { ApiError, constantTimeEqual, enforceSecurePeerUrl } from "./api.js";
import {
  cloneNestedNullProtoMap,
  createEmptyE2eeState,
  el,
  RENDER_REGIONS,
  replaceChildrenSafe,
  syncInputValue,
  toNullProtoMap,
} from "./app_dom.js";
import {
  extractHandleDomain,
  formatFederationError,
  formatVisitorBadge,
  normalizeAiAgentBadge,
  normalizeBardListenMode,
  normalizeChannelBridges,
  normalizeFederationPeer,
  normalizePartySummary,
  normalizePortalSummary,
  normalizeReachabilityMode,
  sanitizeContactCardUri,
  sanitizePeerDomain,
  sanitizeRemoteDisplay,
  UNSAFE_MAP_KEYS,
} from "./app_domain_models.js";
import {
  buildMutualEdges,
  createConstellationViewport,
  filterDirectoryCards,
  getNexusPaginationState,
  panConstellationBy,
  renderConstellationCanvas,
  screenToWorldConstellation,
  summarizeCardRooms,
  validateAndVerifyServerCardEnvelope,
  zoomConstellationAt,
} from "./campsite.js";
import { isPqAvailable, pqSigVerify } from "./crypto.js";
import { clearMarkdownCache, sanitizeUrl } from "./sanitize.js";
import { buildPeerWsUrl, CampfireWsClient } from "./ws.js";

export const FEDERATION_POSTURES = Object.freeze([
  Object.freeze({
    id: "isolated",
    label: "Isolated Hearth",
    badge: "",
    description: "Local members only. Disables all cross-server federation, DMs, and lookups.",
    patch: Object.freeze({
      federation_enabled: false,
      dm_federation_policy: "local_only",
      allow_contact_card_dms: false,
      default_federation_discoverability: "leases_only",
    }),
  }),
  Object.freeze({
    id: "peered_cards",
    label: "Peered + Contact Cards",
    badge: "Recommended",
    description: "Explicitly peered servers plus single-use PQ Contact Cards. Mutual friends keep persistent leases.",
    patch: Object.freeze({
      federation_enabled: true,
      dm_federation_policy: "peered_only",
      allow_contact_card_dms: true,
      default_federation_discoverability: "leases_only",
    }),
  }),
  Object.freeze({
    id: "constellation",
    label: "Constellation Vouched",
    badge: "",
    description: "Peered servers, Contact Cards, and shared Constellation hubs. Existing friendships survive hub outages.",
    patch: Object.freeze({
      federation_enabled: true,
      dm_federation_policy: "constellation",
      allow_contact_card_dms: true,
      default_federation_discoverability: "constellation",
    }),
  }),
  Object.freeze({
    id: "open",
    label: "Open Federation",
    badge: "",
    description: "Any verified non-blocked Campfire server, plus peered servers and Contact Cards.",
    patch: Object.freeze({
      federation_enabled: true,
      dm_federation_policy: "open",
      allow_contact_card_dms: true,
      default_federation_discoverability: "anyone",
    }),
  }),
]);

export function deriveFederationPosture(settings = {}, fallback = {}) {
  const enabled = settings?.federation_enabled ?? fallback?.federation_enabled ?? true;
  if (!enabled) return "isolated";
  const policy = String(settings?.dm_federation_policy ?? fallback?.dm_federation_policy ?? "peered_only").toLowerCase();
  if (policy === "local_only") return "isolated";
  if (policy === "constellation") return "constellation";
  if (policy === "open") return "open";
  return "peered_cards";
}

export function federationPosturePatch(postureId) {
  const found = FEDERATION_POSTURES.find((p) => p.id === postureId) ?? FEDERATION_POSTURES[1];
  return { ...found.patch };
}

export const federationDiscoveryMethods = {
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
  },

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
  },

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
  },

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
  },

  _getSelectedPortalId(channelId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return "";
    const container = this.state.selectedPortalByChannel;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, chId)) {
      return "";
    }
    const pid = String(container[chId] ?? "").trim();
    return pid && !UNSAFE_MAP_KEYS.has(pid) ? pid : "";
  },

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
  },

  _getChannelParty(channelId) {
    const chId = String(channelId ?? "").trim().toLowerCase();
    if (!chId) return null;
    const container = this.state.partiesByChannel;
    if (!container || typeof container !== "object" || !Object.hasOwn(container, chId)) {
      return null;
    }
    return container[chId] ?? null;
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

  async updateInboundReachability(mode, opts = {}) {
    const normalized = normalizeReachabilityMode(mode);
    const prev = this.state.inboundReachability;
    const prevQ = this.state.quarantineUnpeeredRequests !== false;
    const hasQ =
      opts &&
      typeof opts === "object" &&
      (opts.quarantineUnpeeredRequests !== undefined ||
        opts.quarantine_unpeered_requests !== undefined);
    const nextQ = hasQ
      ? Boolean(
          opts.quarantine_unpeered_requests !== undefined
            ? opts.quarantine_unpeered_requests
            : opts.quarantineUnpeeredRequests,
        )
      : prevQ;
    this.state.inboundReachability = normalized;
    this.state.quarantineUnpeeredRequests = nextQ;
    this.render(RENDER_REGIONS.MODAL);
    if (this.state.demoMode || typeof this.api.updateMyReachability !== "function") {
      return normalized;
    }
    try {
      await this.api.updateMyReachability(
        normalized,
        hasQ ? { quarantine_unpeered_requests: nextQ } : undefined,
      );
      this.setNotice("success", `Inbound reachability set to ${normalized.replace(/_/g, " ")}.`);
      return normalized;
    } catch (err) {
      this.state.inboundReachability = prev;
      this.state.quarantineUnpeeredRequests = prevQ;
      this.setNotice("danger", err?.message || "Failed to update reachability.");
      this.render(RENDER_REGIONS.MODAL);
      return prev;
    }
  },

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
  },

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
  },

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
  },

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
  },

  openAiAgentsModal(agent = null) {
    if (this.state.guestMode) {
      this.setNotice("warning", "AI agent controls are disabled in guest mode.");
      return;
    }
    this.state.aiMemoryModalAgent = agent ? normalizeAiAgentBadge(agent) : null;
    this.state.modal = "ai_agents";
    this.render(RENDER_REGIONS.MODAL);
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

  renderCampsiteModal(close) {
    return this._mountCampsiteModal(close);
  },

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
  },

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
  },

  // --- Phase 20 R4: Owner/Admin Federation & Multi-Nexus Constellation Hubs Modal ---
  isFederationAdmin() {
    if (this.state.guestMode || this.state.demoMode) return false;
    const role = String(this.state.user?.role ?? "").trim().toLowerCase();
    return Boolean(this.state.user?.is_admin || role === "owner" || role === "admin");
  },

  async openFederationAdminModal() {
    if (!this.isFederationAdmin()) {
      this.setNotice("warning", "Owner or Admin privileges are required to manage Federation & Constellation hubs.");
      return;
    }
    this.state.modal = "federation_admin";
    this.state.fedAdminError = "";
    this.render(RENDER_REGIONS.MODAL);
    await this.refreshFederationAdminData();
  },

  async refreshFederationAdminData() {
    if (!this.isFederationAdmin()) return;
    this.state.fedAdminBusy = true;
    this.state.fedAdminError = "";
    this.render(RENDER_REGIONS.MODAL);
    try {
      const [settings, hubs, spamSignals] = await Promise.all([
        this.api.getAdminFederationSettings(),
        this.api.listConstellationHubs(),
        typeof this.api.listFederationSpamSignals === "function"
          ? this.api.listFederationSpamSignals().catch(() => [])
          : Promise.resolve([]),
      ]);
      this.state.fedAdminSettings = settings && typeof settings === "object" ? settings : null;
      this.state.fedAdminHubs = Array.isArray(hubs) ? hubs : [];
      this.state.fedAdminSpamSignals = Array.isArray(spamSignals) ? spamSignals : [];
    } catch (err) {
      this.state.fedAdminError = formatFederationError(err, "Failed loading Federation & Constellation settings.");
    } finally {
      this.state.fedAdminBusy = false;
      this.render(RENDER_REGIONS.MODAL);
    }
  },

  async saveFederationAdminSettings(patch) {
    if (!this.isFederationAdmin()) return;
    this.state.fedAdminBusy = true;
    this.state.fedAdminError = "";
    this.render(RENDER_REGIONS.MODAL);
    try {
      const updated = await this.api.updateAdminFederationSettings(patch);
      this.state.fedAdminSettings = updated && typeof updated === "object" ? updated : this.state.fedAdminSettings;
      if (updated && typeof updated === "object") {
        this.state.federationEnabled = Boolean(updated.federation_enabled);
        if (updated.dm_federation_policy) {
          this.state.dmFederationPolicy = String(updated.dm_federation_policy);
        }
      }
      this.setNotice("success", "Federation settings saved.");
    } catch (err) {
      this.state.fedAdminError = formatFederationError(err, "Failed saving Federation settings.");
    } finally {
      this.state.fedAdminBusy = false;
      this.render(RENDER_REGIONS.MODAL);
    }
  },

  async addFederationConstellationHub() {
    if (!this.isFederationAdmin()) return;
    const nexusUrl = String(this.state.fedAdminDraftUrl ?? "").trim();
    if (!nexusUrl) {
      this.state.fedAdminError = "Enter a valid Constellation Nexus URL.";
      this.render(RENDER_REGIONS.MODAL);
      return;
    }
    this.state.fedAdminBusy = true;
    this.state.fedAdminError = "";
    this.render(RENDER_REGIONS.MODAL);
    try {
      await this.api.addConstellationHub({
        nexus_url: nexusUrl,
        send_telemetry: Boolean(this.state.fedAdminDraftTelemetry),
        list_publicly: Boolean(this.state.fedAdminDraftList),
        enable_constellation_dms: Boolean(this.state.fedAdminDraftDms),
        bootstrap: true,
        ...(String(this.state.fedAdminDraftInvite ?? "").trim()
          ? { invite_token: String(this.state.fedAdminDraftInvite).trim() }
          : {}),
      });
      this.state.fedAdminDraftUrl = "";
      this.state.fedAdminDraftInvite = "";
      this.setNotice("success", "Constellation hub added.");
      await this.refreshFederationAdminData();
    } catch (err) {
      this.state.fedAdminError = formatFederationError(err, "Failed adding Constellation hub.");
      this.state.fedAdminBusy = false;
      this.render(RENDER_REGIONS.MODAL);
    }
  },

  async updateFederationConstellationHub(hubId, patch) {
    if (!this.isFederationAdmin() || !hubId) return;
    this.state.fedAdminBusy = true;
    this.state.fedAdminError = "";
    this.render(RENDER_REGIONS.MODAL);
    try {
      await this.api.updateConstellationHub(hubId, patch);
      await this.refreshFederationAdminData();
    } catch (err) {
      this.state.fedAdminError = formatFederationError(err, "Failed updating Constellation hub.");
      this.state.fedAdminBusy = false;
      this.render(RENDER_REGIONS.MODAL);
    }
  },

  async deleteFederationConstellationHub(hubId) {
    if (!this.isFederationAdmin() || !hubId) return;
    this.state.fedAdminBusy = true;
    this.state.fedAdminError = "";
    this.render(RENDER_REGIONS.MODAL);
    try {
      await this.api.deleteConstellationHub(hubId);
      await this.refreshFederationAdminData();
    } catch (err) {
      this.state.fedAdminError = formatFederationError(err, "Failed removing Constellation hub.");
      this.state.fedAdminBusy = false;
      this.render(RENDER_REGIONS.MODAL);
    }
  },

  async syncFederationConstellationHubs() {
    if (!this.isFederationAdmin()) return;
    this.state.fedAdminBusy = true;
    this.state.fedAdminError = "";
    this.render(RENDER_REGIONS.MODAL);
    try {
      const res = await this.api.syncConstellationHubs();
      this.setNotice(
        "success",
        `Hub sync complete: synced=${Number(res?.synced ?? 0)}, failed_over=${Number(res?.failed_over ?? 0)}, failed_back=${Number(res?.failed_back ?? 0)}.`,
      );
      await this.refreshFederationAdminData();
    } catch (err) {
      this.state.fedAdminError = formatFederationError(err, "Failed syncing Constellation hubs.");
      this.state.fedAdminBusy = false;
      this.render(RENDER_REGIONS.MODAL);
    }
  },

  renderFederationAdminModal(close) {
    const s = this.state.fedAdminSettings ?? {};
    const hubs = Array.isArray(this.state.fedAdminHubs) ? this.state.fedAdminHubs : [];
    const busy = Boolean(this.state.fedAdminBusy);
    const currentPosture = deriveFederationPosture(s, {
      federation_enabled: this.state.federationEnabled,
      dm_federation_policy: this.state.dmFederationPolicy,
    });
    const fedEnabledCheck = el("input", {
      type: "checkbox",
      checked: Boolean(s.federation_enabled ?? this.state.federationEnabled),
      disabled: busy,
    });
    const policySelect = el(
      "select",
      { disabled: busy },
      [
        ["local_only", "Local Only"],
        ["peered_only", "Peered Servers Only"],
        ["constellation", "Constellation Mesh & Peered"],
        ["open", "Open (Non-Blocked)"],
      ].map(([val, label]) =>
        el("option", { value: val, selected: String(s.dm_federation_policy ?? this.state.dmFederationPolicy) === val }, [label]),
      ),
    );
    const discSelect = el(
      "select",
      { disabled: busy },
      [
        ["leases_only", "Leases & Peers Only"],
        ["constellation", "Constellation Hubs"],
        ["anyone", "Anyone (Open)"],
      ].map(([val, label]) =>
        el("option", { value: val, selected: String(s.default_federation_discoverability ?? "leases_only") === val }, [label]),
      ),
    );
    const contactCardCheck = el("input", {
      type: "checkbox",
      checked: Boolean(s.allow_contact_card_dms),
      disabled: busy,
    });
    const nexusFallbackCheck = el("input", {
      type: "checkbox",
      checked: Boolean(s.allow_nexus_domain_fallback),
      disabled: busy,
    });
    const minAgeInput = el("input", {
      type: "number",
      min: "0",
      max: "720",
      value: String(s.min_constellation_domain_age_hours ?? 0),
      disabled: busy,
    });
    const powBitsInput = el("input", {
      type: "number",
      min: "0",
      max: "24",
      value: String(s.s2s_intro_pow_difficulty_bits ?? 0),
      disabled: busy,
    });
    const powModeSelect = el(
      "select",
      { disabled: busy },
      [
        ["fixed", "Fixed"],
        ["auto", "Auto (High Load)"],
      ].map(([val, label]) =>
        el("option", { value: val, selected: String(s.s2s_intro_pow_mode ?? "fixed") === val }, [label]),
      ),
    );
    const breakerInput = el("input", {
      type: "number",
      min: "0",
      max: "100",
      value: String(s.spam_circuit_breaker_unique_users ?? 3),
      disabled: busy,
    });
    const inviteInput = el("input", {
      type: "password",
      placeholder: "Optional invite token (cfnx_...)",
      value: String(this.state.fedAdminDraftInvite ?? ""),
      disabled: busy,
      onInput: (e) => {
        this.state.fedAdminDraftInvite = e.target.value;
      },
    });
    const spamSignals = Array.isArray(this.state.fedAdminSpamSignals)
      ? this.state.fedAdminSpamSignals
      : [];
    const urlInput = el("input", {
      type: "url",
      placeholder: "https://constellation.example",
      value: String(this.state.fedAdminDraftUrl ?? ""),
      disabled: busy,
      onInput: (e) => {
        this.state.fedAdminDraftUrl = e.target.value;
      },
    });
    const telCheck = el("input", {
      type: "checkbox",
      checked: Boolean(this.state.fedAdminDraftTelemetry),
      onChange: (e) => {
        this.state.fedAdminDraftTelemetry = Boolean(e.target.checked);
      },
    });
    const listCheck = el("input", {
      type: "checkbox",
      checked: Boolean(this.state.fedAdminDraftList),
      onChange: (e) => {
        this.state.fedAdminDraftList = Boolean(e.target.checked);
      },
    });
    const dmsCheck = el("input", {
      type: "checkbox",
      checked: Boolean(this.state.fedAdminDraftDms),
      onChange: (e) => {
        this.state.fedAdminDraftDms = Boolean(e.target.checked);
      },
    });

    return [
      this.state.fedAdminError
        ? el("div", { className: "notice danger", role: "alert" }, [this.state.fedAdminError])
        : null,
      el("div", { className: "stack" }, [
        el("strong", {}, ["Federation Posture"]),
        el(
          "div",
          { className: "fed-posture-grid", role: "radiogroup", "aria-label": "Server federation posture" },
          FEDERATION_POSTURES.map((opt) => {
            const active = currentPosture === opt.id;
            return el(
              "label",
              { className: active ? "fed-posture-card is-active" : "fed-posture-card" },
              [
                el("div", { className: "row-inline" }, [
                  el("input", {
                    type: "radio",
                    name: "web-fed-posture",
                    value: opt.id,
                    checked: active,
                    disabled: busy,
                    onChange: () => {
                      const patch = federationPosturePatch(opt.id);
                      this.state.fedAdminSettings = { ...s, ...patch };
                      fedEnabledCheck.checked = patch.federation_enabled;
                      policySelect.value = patch.dm_federation_policy;
                      contactCardCheck.checked = patch.allow_contact_card_dms;
                      discSelect.value = patch.default_federation_discoverability;
                      this.render(RENDER_REGIONS.MODAL);
                    },
                  }),
                  el("strong", {}, [opt.label]),
                  opt.badge ? el("span", { className: "pill" }, [opt.badge]) : null,
                ]),
                el("div", { className: "muted" }, [opt.description]),
              ],
            );
          }),
        ),
        el("details", { className: "fed-advanced-overrides" }, [
          el("summary", {}, ["Advanced Policy Overrides"]),
          el("div", { className: "stack" }, [
            el("label", { className: "row-inline" }, [fedEnabledCheck, "Enable server federation"]),
            el("label", { className: "row-inline" }, ["DM Policy", policySelect]),
            el("label", { className: "row-inline" }, ["Discoverability Ceiling", discSelect]),
            el("label", { className: "row-inline" }, [contactCardCheck, "Allow PQ Contact Card introductions"]),
            el("label", { className: "row-inline" }, [nexusFallbackCheck, "Allow Nexus /resolve fallback for DNS domains"]),
            el("label", { className: "row-inline" }, ["Min domain age (hours)", minAgeInput]),
            el("label", { className: "row-inline" }, ["Intro PoW bits (0 or 16–24)", powBitsInput]),
            el("label", { className: "row-inline" }, ["Intro PoW mode", powModeSelect]),
            el("label", { className: "row-inline" }, ["Spam circuit breaker (users / 24h)", breakerInput]),
          ]),
        ]),
        el("div", { className: "row-inline" }, [
          el(
            "button",
            {
              type: "button",
              className: "primary",
              disabled: busy,
              onClick: () => {
                const rawBits = Number(powBitsInput.value) || 0;
                void this.saveFederationAdminSettings({
                  federation_enabled: Boolean(fedEnabledCheck.checked),
                  dm_federation_policy: policySelect.value,
                  allow_contact_card_dms: Boolean(contactCardCheck.checked),
                  default_federation_discoverability: discSelect.value,
                  allow_nexus_domain_fallback: Boolean(nexusFallbackCheck.checked),
                  min_constellation_domain_age_hours: Math.max(0, Math.min(720, Number(minAgeInput.value) || 0)),
                  s2s_intro_pow_difficulty_bits: rawBits === 0 ? 0 : Math.max(16, Math.min(24, rawBits)),
                  s2s_intro_pow_mode: powModeSelect.value === "auto" ? "auto" : "fixed",
                  spam_circuit_breaker_unique_users: Math.max(0, Math.min(100, Number(breakerInput.value) || 0)),
                });
              },
            },
            ["Save Settings"],
          ),
        ]),
      ]),
      el("div", { className: "stack" }, [
        el("strong", {}, [`Constellation Supernode Hubs (${hubs.length}/5)`]),
        el("div", { className: "row-inline" }, [
          urlInput,
          inviteInput,
          el(
            "button",
            {
              type: "button",
              className: "primary",
              disabled: busy || hubs.length >= 5,
              onClick: () => {
                void this.addFederationConstellationHub();
              },
            },
            ["Add Hub"],
          ),
          el(
            "button",
            {
              type: "button",
              className: "ghost",
              disabled: busy,
              onClick: () => {
                void this.syncFederationConstellationHubs();
              },
            },
            ["Sync All"],
          ),
        ]),
        el("div", { className: "row-inline" }, [
          el("label", { className: "row-inline" }, [telCheck, "Telemetry"]),
          el("label", { className: "row-inline" }, [listCheck, "List Publicly"]),
          el("label", { className: "row-inline" }, [dmsCheck, "Constellation DMs"]),
        ]),
        hubs.length
          ? el(
              "div",
              { className: "stack" },
              hubs.map((hub) => {
                const hubId = String(hub?.id ?? "");
                const nid = String(hub?.nexus_id ?? "").slice(0, 12) || "unbootstrapped";
                const dmsOn = Boolean(hub?.enable_constellation_dms);
                const telOn = Boolean(hub?.send_telemetry);
                const listOn = Boolean(hub?.list_publicly);
                return el("div", { className: "card" }, [
                  el("div", {}, [
                    el("strong", {}, [String(hub?.nexus_url ?? "")]),
                    el("div", { className: "muted" }, [
                      `ID: ${nid} · mesh peers: ${Number(hub?.endorsed_mesh_peers_count ?? 0)}${hub?.active_failover_url ? ` · failover: ${String(hub.active_failover_url)}` : ""}${hub?.last_error ? ` · err: ${String(hub.last_error)}` : ""}`,
                    ]),
                  ]),
                  el("div", { className: "row-inline" }, [
                    el(
                      "button",
                      {
                        type: "button",
                        className: "ghost",
                        disabled: busy,
                        onClick: () => {
                          void this.updateFederationConstellationHub(hubId, { enable_constellation_dms: !dmsOn });
                        },
                      },
                      [dmsOn ? "Disable DMs" : "Enable DMs"],
                    ),
                    el(
                      "button",
                      {
                        type: "button",
                        className: "ghost",
                        disabled: busy,
                        onClick: () => {
                          void this.updateFederationConstellationHub(hubId, { send_telemetry: !telOn });
                        },
                      },
                      [telOn ? "Disable Telemetry" : "Enable Telemetry"],
                    ),
                    el(
                      "button",
                      {
                        type: "button",
                        className: "ghost",
                        disabled: busy,
                        onClick: () => {
                          void this.updateFederationConstellationHub(hubId, { list_publicly: !listOn });
                        },
                      },
                      [listOn ? "Unlist" : "List Publicly"],
                    ),
                    el(
                      "button",
                      {
                        type: "button",
                        className: "danger",
                        disabled: busy,
                        onClick: () => {
                          void this.deleteFederationConstellationHub(hubId);
                        },
                      },
                      ["Remove"],
                    ),
                  ]),
                ]);
              }),
            )
          : el("div", { className: "muted" }, ["No Constellation hubs configured."]),
      ]),
      el("div", { className: "stack" }, [
        el("strong", {}, ["Flagged Spam Domains"]),
        spamSignals.length
          ? el(
              "div",
              { className: "stack" },
              spamSignals.map((sig) =>
                el("div", { className: "card" }, [
                  el("div", {}, [
                    el("strong", {}, [String(sig?.origin_domain ?? "")]),
                    el("div", { className: "muted" }, [
                      `${Number(sig?.unique_reporters_24h ?? 0)} flags (24h) · ${sig?.is_blocked ? "Auto-blocked" : "Active"}`,
                    ]),
                  ]),
                  el("div", { className: "row-inline" }, [
                    el(
                      "button",
                      {
                        type: "button",
                        className: "danger",
                        disabled: busy,
                        onClick: async () => {
                          if (typeof this.api.reportSpamDomainToNexus !== "function") return;
                          this.state.fedAdminBusy = true;
                          this.render(RENDER_REGIONS.MODAL);
                          try {
                            await this.api.reportSpamDomainToNexus(String(sig?.origin_domain ?? ""), {
                              reason: "spam",
                              ...(sig?.issuer_nexus_url ? { nexus_url: String(sig.issuer_nexus_url) } : {}),
                            });
                            this.setNotice("success", `Submitted abuse report for ${String(sig?.origin_domain ?? "")}.`);
                          } catch (err) {
                            this.state.fedAdminError = formatFederationError(err, "Failed submitting abuse report to Nexus.");
                          } finally {
                            this.state.fedAdminBusy = false;
                            this.render(RENDER_REGIONS.MODAL);
                          }
                        },
                      },
                      ["Submit Abuse Report to Issuing Nexus"],
                    ),
                  ]),
                ]),
              ),
            )
          : el("div", { className: "muted" }, ["No domains have been flagged for spam."]),
      ]),
      el("div", { className: "row-inline" }, [
        el("button", { type: "button", onClick: close }, ["Close"]),
      ]),
    ];
  },
};
