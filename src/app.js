/**
 * Campfire zero-3D Web/PWA Lite Client UI controller.
 *
 * SECURITY INVARIANTS:
 * - ZERO raw HTML string interpolation — strictly DOM builders + textContent + sanitize.js.
 * - ZERO hardcoded hex colors — all styling uses ThemeManager CSS custom properties.
 * - Fail-closed PQ cryptography: never downgrades when ML-KEM-768 / ML-DSA-65 WASM is absent.
 * - Encrypted IndexedDB cache wiped completely on logout.
 */

import { CampfireApiClient } from "./api.js";
import {
  createEmptyE2eeState,
  createInitialMessages,
  DEMO_CHANNELS,
  DEMO_DMS,
  DEMO_FRIENDS,
  el,
  RENDER_REGIONS,
} from "./app_dom.js";
import {
  createEmptyHearthState,
  DEFAULT_NOTIFICATION_PREFS,
  DEFAULT_TABLE_ID,
  loadPinnedCommunityRoots,
  sanitizeNotificationPrefs,
} from "./app_domain_models.js";
import { DEFAULT_MAX_UPLOAD_BYTES } from "./app_media_helpers.js";
import { createConstellationViewport } from "./campsite.js";
import { isPqAvailable, registerPqProvider, zeroBytes } from "./crypto.js";
import { LiveKitAdapter } from "./livekit_adapter.js";
import { createWorkerPqProvider } from "./pq_wasm_loader.js";
import { clearMarkdownCache } from "./sanitize.js";
import { applyThemeToDocument, loadThemeState, SYSTEM_PRESET } from "./themes.js";
import { CampfireWsClient } from "./ws.js";
import { authSessionMethods } from "./app_auth_session.js";
import { messagingMethods } from "./app_messaging.js";
import { callsMediaMethods } from "./app_calls_media.js";
import { federationDiscoveryMethods } from "./app_federation_discovery.js";
import { tabletopToysMethods } from "./app_tabletop_toys.js";
import { viewMethods } from "./app_views.js";

export {
  COMPOSER_MAX_HEIGHT_PX,
  RENDER_REGIONS,
  autoGrowTextarea,
  wrapComposerSelection,
} from "./app_dom.js";
export {
  ATTACHMENT_MAX_DECODE_DIM,
  ATTACHMENT_MAX_IMAGE_PIXELS,
  ATTACHMENT_MAX_PREVIEW_DIM,
  DEFAULT_MAX_UPLOAD_BYTES,
  P2P_IP_DISCLOSURE_NOTICE,
  createAttachmentPreviewWebp,
  detectAllowedImageMime,
  isSafeAttachmentImage,
  normalizeAttachmentSummary,
  readAttachmentImageDimensions,
  resolveTraceAudioMime,
  stripAttachmentImageExif,
  stripImageExifToBytes,
} from "./app_media_helpers.js";
export {
  AI_AGENT_BOUNDARY_TOOLTIP,
  COMMUNITY_ROOTS_STORAGE_KEY,
  DEFAULT_NOTIFICATION_PREFS,
  DEFAULT_TABLE_ID,
  EMBER_TIER_LABELS,
  FEDERATION_ERROR_MESSAGES,
  FIRST_PARTY_CARTRIDGES,
  FIRST_PARTY_CARTRIDGE_SIGNER_FP_SHA384,
  TABLE_MAX_SEATS,
  TABLE_MIN_SEATS,
  VALID_BARD_LISTEN_MODES,
  VALID_CHANNEL_FED_ACCESS,
  VALID_PORTAL_WARMTH,
  VALID_POSTURES,
  VALID_REACHABILITY_MODES,
  WEB_BOOTH_LIMITATION_NOTE,
  ZERO_METADATA_PUSH_COPY,
  createEmptyHearthState,
  extractHandleDomain,
  formatActivityBadgeText,
  formatAiBoundaryTooltip,
  formatAiChannelBadge,
  formatAiMessageBadge,
  formatBridgeBoundaryBannerText,
  formatBridgeHeaderBadgeText,
  formatBridgeNetworkLabels,
  formatCanonicalHandle,
  formatDurationMs,
  formatEmberTierLabel,
  formatFederationError,
  formatPostureLabel,
  formatShortCommunityId,
  formatVisitorBadge,
  isRemoteHandle,
  loadPinnedCommunityRoots,
  normalizeActivity,
  normalizeAiAgentBadge,
  normalizeBardListenMode,
  normalizeBardQueueItem,
  normalizeBardState,
  normalizeBoothSummary,
  normalizeChannelBridges,
  normalizeCowatchState,
  normalizeEmberTier,
  normalizeFederationPeer,
  normalizeHearthStatus,
  normalizePartySummary,
  normalizePortalSummary,
  normalizePosture,
  normalizeReachabilityMode,
  normalizeSpark,
  normalizeTableSession,
  normalizeTrace,
  sanitizeContactCardUri,
  sanitizePeerDomain,
  sanitizeRemoteDisplay,
  savePinnedCommunityRoots,
  subscribeWebPushWithVapid,
  unsubscribeWebPush,
  urlBase64ToUint8Array,
  validateFederatedCallHostUrl,
  validateUnifiedPushEndpoint,
} from "./app_domain_models.js";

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
      fedAdminSettings: null,
      fedAdminHubs: [],
      fedAdminBusy: false,
      fedAdminError: "",
      fedAdminDraftUrl: "",
      fedAdminDraftTelemetry: false,
      fedAdminDraftList: false,
      fedAdminDraftDms: false,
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
      quarantineUnpeeredRequests: true,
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

  setNotice(kind, text) {
    this.state.notice = text ? { kind, text } : null;
    this.render(RENDER_REGIONS.BANNERS);
  }
}

Object.assign(
  CampfireApp.prototype,
  authSessionMethods,
  messagingMethods,
  callsMediaMethods,
  federationDiscoveryMethods,
  tabletopToysMethods,
  viewMethods,
);

if (typeof document !== "undefined") {
  const root = document.getElementById("app");
  if (root) {
    new CampfireApp(root);
  }
}
