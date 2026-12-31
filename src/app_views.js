/**
 * CampfireApp DOM rendering, surgical region patching, shell management, and modal controller methods.
 * Layer 2 — mixed onto CampfireApp.prototype in app.js.
 * Zero external dependencies — pure ES module extracted from app.js.
 */

import {
  autoGrowTextarea,
  clampText,
  COMPOSER_MAX_HEIGHT_PX,
  el,
  LIGHTBOX_SRC_ALLOWLIST_RE,
  makeAvatarNode,
  MAX_AI_MEMORY_JSON_CHARS,
  MAX_EMBED_BUTTON_LABEL_LEN,
  MAX_EMBED_BUTTONS,
  MAX_EMBED_DESCRIPTION_LEN,
  MAX_EMBED_FIELD_NAME_LEN,
  MAX_EMBED_FIELD_VALUE_LEN,
  MAX_EMBED_FIELDS,
  MAX_EMBED_FOOTER_LEN,
  MAX_EMBED_TITLE_LEN,
  MAX_GROUP_DM_PICK,
  MIN_GROUP_DM_PICK,
  RENDER_REGIONS,
  replaceChildrenSafe,
  restoreScrollTop,
  safeSigJson,
  sanitizeLightboxLabel,
  saveScrollTop,
  syncInputValue,
  wrapComposerSelection,
} from "./app_dom.js";
import {
  AI_AGENT_BOUNDARY_TOOLTIP,
  createEmptyHearthState,
  DEFAULT_NOTIFICATION_PREFS,
  extractHandleDomain,
  formatActivityBadgeText,
  formatAiBoundaryTooltip,
  formatAiChannelBadge,
  formatAiMessageBadge,
  formatBridgeBoundaryBannerText,
  formatBridgeHeaderBadgeText,
  formatCanonicalHandle,
  formatDurationMs,
  formatEmberTierLabel,
  formatPostureLabel,
  formatShortCommunityId,
  formatVisitorBadge,
  isRemoteHandle,
  normalizeBardListenMode,
  normalizeEmberTier,
  normalizeReachabilityMode,
  POSTURE_PILL_LABELS,
  sanitizeContactCardUri,
  sanitizePeerDomain,
  sanitizeRemoteDisplay,
  WEB_BOOTH_LIMITATION_NOTE,
  ZERO_METADATA_PUSH_COPY,
} from "./app_domain_models.js";
import { P2P_IP_DISCLOSURE_NOTICE } from "./app_media_helpers.js";
import { getPqStatus, isPqAvailable } from "./crypto.js";
import { resolveDisplayedArchivedOrigin, resolveDisplayedBridgedAuthor } from "./e2ee_protocol.js";
import { formatByteSize, sanitizeFilename } from "./p2p_file_transfer.js";
import { DISAPPEARING_TTL_OPTIONS } from "./ratchet.js";
import { renderMarkdownToFragment, sanitizeUrl } from "./sanitize.js";
import {
  MAX_UI_SCALE,
  MIN_UI_SCALE,
  PRESET_LABELS,
  SYSTEM_PRESET,
} from "./themes.js";
import {
  buildAddTurnEvent,
  buildAdvanceTurnEvent,
  buildClearTurnEvent,
  buildTimerEvent,
  computeTimerRemainingMs,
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

export const viewMethods = {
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
      if (typeof this._clearMfaState === "function") {
        this._clearMfaState();
      } else {
        this.state.mfaEnrollData = null;
        this.state.mfaBackupCodes = null;
        this.state.mfaDisablePassword = "";
        this.state.mfaDisableCode = "";
        this.state.mfaEnrollCode = "";
      }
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
  },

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
  },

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
  },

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
  },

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
  },

  renderNoticeBanner() {
    if (!this.state.notice) return null;
    return el("div", { className: `banner ${this.state.notice.kind}`, role: "status" }, [
      el("span", {}, [this.state.notice.text]),
      el("button", { className: "ghost", onClick: () => this.setNotice(null, "") }, ["Dismiss"]),
    ]);
  },

  renderPqBanner() {
    const pq = getPqStatus();
    if (pq.available) return null;
    return el("div", { className: "banner warning", role: "alert" }, [
      el("span", {}, [
        "PQ Crypto Module Required: ML-KEM-768 / ML-DSA-65 WASM provider is not loaded. Real server E2EE sends fail closed — no classical downgrade.",
      ]),
    ]);
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },

  _buildRightRailListItems() {
    const isGuest = Boolean(this.state.guestMode);
    const activeChId = String(this.state.activeChannelId ?? "").trim().toLowerCase();
    const activeMembers = Array.isArray(this.state.channelMembersByChannel[this.state.activeChannelId])
      ? this.state.channelMembersByChannel[this.state.activeChannelId]
      : [];
    const allFriends = !isGuest && Array.isArray(this.state.friends) ? this.state.friends : [];
    const mainFriends = allFriends.filter(
      (f) => !(f.status === "pending_in" && f.is_quarantined),
    );
    const filteredFriends = allFriends.filter(
      (f) => f.status === "pending_in" && f.is_quarantined,
    );
    return [
      ...mainFriends.map((f) => {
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
          }),
      filteredFriends.length > 0
        ? el("details", { className: "filtered-requests-box" }, [
            el("summary", { className: "section-label filtered-requests-summary" }, [
              `Filtered Requests (${filteredFriends.length})`,
            ]),
            el("div", { className: "muted filtered-requests-hint" }, [
              "Muted cold requests from unpeered servers (no remote avatar fetches).",
            ]),
            ...filteredFriends.map((f) => {
              const handle = formatCanonicalHandle(
                f.handle || f.username,
                f.home_domain || this.state.homeDomain,
              );
              const uid = f.id || f.user_id;
              return el("div", { className: "filtered-request-item" }, [
                el("div", { className: "member-item-meta" }, [
                  el("span", { className: "member-handle" }, [handle]),
                  el("span", { className: "badge" }, [String(f.intro_trust_tier || "unpeered")]),
                ]),
                el("div", { className: "row-inline" }, [
                  el(
                    "button",
                    {
                      type: "button",
                      className: "compact-btn",
                      onClick: async () => {
                        await this.api.acceptFriendRequest(uid);
                        f.status = "accepted";
                        f.is_quarantined = false;
                        this.render(RENDER_REGIONS.RIGHT_RAIL);
                      },
                    },
                    ["Accept"],
                  ),
                  el(
                    "button",
                    {
                      type: "button",
                      className: "compact-btn",
                      onClick: async () => {
                        await this.api.removeFriend(uid);
                        this.state.friends = this.state.friends.filter((item) => item !== f);
                        this.render(RENDER_REGIONS.RIGHT_RAIL);
                      },
                    },
                    ["Decline"],
                  ),
                  el(
                    "button",
                    {
                      type: "button",
                      className: "compact-btn danger",
                      onClick: async () => {
                        await this.api.blockUser(uid, { reportSpam: true });
                        this.state.friends = this.state.friends.filter((item) => item !== f);
                        this.setNotice("success", "Blocked sender and flagged domain as spam.");
                        this.render(RENDER_REGIONS.RIGHT_RAIL);
                      },
                    },
                    ["Block & Flag Spam"],
                  ),
                ]),
              ]);
            }),
          ])
        : null,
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
  },

  renderModal() {
    if (!this.state.modal) return null;
    if (
      this.state.guestMode &&
      (this.state.modal === "profile" ||
        this.state.modal === "new_group" ||
        this.state.modal === "group_members" ||
        this.state.modal === "ai_agents" ||
        this.state.modal === "campsite" ||
        this.state.modal === "federation_admin" ||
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
                el("option", { value: "constellation_servers", selected: this.state.inboundReachability === "constellation_servers" }, [
                  "Constellation & peered servers",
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
              "This single control sets both who can start a DM or friend request with you and who can look up your PQ device keys, avatar, and WebFinger profile. Existing mutual friends retain persistent pair leases across policy changes. Friends only / PQ Contact Card only: hidden from unleased servers. Peered servers: visible to explicitly peered communities. Constellation & peered servers: visible to peered and shared Constellation communities. Message requests: visible openly when your server allows it.",
            ]),
            el("label", { className: "row-inline" }, [
              el("input", {
                type: "checkbox",
                className: "quarantine-unpeered-checkbox",
                checked: this.state.quarantineUnpeeredRequests !== false,
                onChange: (e) => {
                  void this.updateInboundReachability(this.state.inboundReachability, {
                    quarantineUnpeeredRequests: Boolean(e.target.checked),
                  });
                },
              }),
              "Quarantine cold requests from unpeered servers (suppresses notifications & remote avatar fetches)",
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
    } else if (this.state.modal === "federation_admin") {
      if (!this.isFederationAdmin()) return null;
      title = "Federation & Constellation Hubs";
      cardClass = "modal-card modal-card-wide";
      body = this.renderFederationAdminModal(close);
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
  },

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
        this.isFederationAdmin()
          ? el(
              "button",
              {
                type: "button",
                className: "ghost",
                "aria-label": "Federation and Constellation Hubs",
                onClick: () => {
                  void this.openFederationAdminModal();
                },
              },
              ["Fed / Hubs"],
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
  },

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
  },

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
  },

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
  },

  _patchBanners() {
    const pqBanner = this.renderPqBanner();
    const guestBanner = this.renderGuestBanner();
    const dmCallBanner = this.renderIncomingDmCallBanner();
    const pinBanner = this.renderPinMismatchBanner();
    const noticeBanner = this.renderNoticeBanner();
    replaceChildrenSafe(this._shell.bannersHost, [pqBanner, guestBanner, dmCallBanner, pinBanner, noticeBanner]);
  },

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
  },

  _patchProfileFooter() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    replaceChildrenSafe(ws.profileFooterHost, [this._buildProfileFooter()]);
  },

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
  },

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
  },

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
  },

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
  },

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
  },

  _patchCallBar() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    const bar = this.renderCallBar();
    replaceChildrenSafe(ws.callBarHost, bar ? [bar] : []);
  },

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
  },

  _patchToys() {
    const ws = this._shell?.workspace;
    if (!ws) return;
    const panel = this.renderToysPanel();
    replaceChildrenSafe(ws.toysHost, panel ? [panel] : []);
  },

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
  },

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
  },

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
  },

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
  },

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
  },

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
  },
};
