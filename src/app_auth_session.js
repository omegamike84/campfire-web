/**
 * CampfireApp authentication, session, MFA, cache, TOFU pins, community root, push, and theme controller methods.
 * Layer 2 — mixed onto CampfireApp.prototype in app.js.
 * Zero external dependencies — pure ES module extracted from app.js.
 */

import { constantTimeEqual } from "./api.js";
import {
  createInitialMessages,
  DEMO_CHANNELS,
  DEMO_DMS,
  DEMO_FRIENDS,
  el,
  generateClientUuid,
  HYBRID_KEM_PRIV_LEN,
  HYBRID_KEM_PUB_LEN,
  HYBRID_SIG_PRIV_LEN,
  RENDER_REGIONS,
  toNullProtoMap,
} from "./app_dom.js";
import {
  createEmptyHearthState,
  decodeStrictHybridSigPub,
  DEFAULT_NOTIFICATION_PREFS,
  extractHandleDomain,
  formatCanonicalHandle,
  HEX_SHA384_LOWER_RE,
  isRemoteHandle,
  MIGRATION_REASON_COPY,
  normalizeActivity,
  normalizeAiAgentBadge,
  normalizeChannelBridges,
  normalizeDmThread,
  normalizeFederationPeer,
  sanitizeNotificationPrefs,
  sanitizePeerDomain,
  sanitizeRemoteDisplay,
  savePinnedCommunityRoots,
  subscribeWebPushWithVapid,
  toServerNotificationPrefs,
  unsubscribeWebPush,
  validateUnifiedPushEndpoint,
} from "./app_domain_models.js";
import { EncryptedCache } from "./cache.js";
import { HYBRID_SIG_PUB_LEN } from "./campsite.js";
import {
  deriveCacheCryptoKey,
  formatFingerprint,
  fromBase64,
  generateAesKeyBytes,
  isPqAvailable,
  pqKemDecapsulate,
  pqKemKeypair,
  pqSigKeypair,
  pqSigVerify,
  sha384Hex,
  toBase64,
  zeroBytes,
} from "./crypto.js";
import {
  computeCommunityId,
  derivePasswordKeys,
  detectPhase165Capabilities,
  detectPhase16Capabilities,
  encryptDeviceLabel,
  signDeviceSelfSig,
  unwrapVault,
  VAULT_AAD_PASSWORD,
  verifyDomainMigrationCert,
} from "./e2ee_protocol.js";
import { qrToSvgPath } from "./qr_svg.js";
import { normalizeDisappearingTtl } from "./ratchet.js";
import { clearMarkdownCache } from "./sanitize.js";
import {
  applyThemeToDocument,
  CUSTOM_PREFIX,
  exportThemeJson,
  getPalette,
  MAX_UI_SCALE,
  MIN_UI_SCALE,
  parseCustomThemeJson,
  PRESET_LABELS,
  saveThemeState,
} from "./themes.js";
import { applyTreeKemCommit, verifyTreekemCommitSig } from "./treekem.js";

export const authSessionMethods = {
  registerServiceWorker() {
    if (typeof navigator !== "undefined" && "serviceWorker" in navigator) {
      if (typeof navigator.serviceWorker.addEventListener === "function" && this._onSwMessage) {
        navigator.serviceWorker.addEventListener("message", this._onSwMessage);
      }
      navigator.serviceWorker
        .register("/sw.js", { type: "module" })
        .catch(() => {
          // Non-fatal in dev or unsupported contexts.
        });
    }
  },

  async handlePushWakeupMessage(_data) {
    if (this._destroyed || this.state.demoMode || this.state.guestMode) return;
    if (!this.api?.getAccessToken?.()) return;
    await Promise.allSettled([this.refreshHearthStatus(), this.refreshReadStates()]);
  },

  async refreshMfaStatus() {
    if (this.state.demoMode || !this.api.getAccessToken()) return;
    this.state.mfaError = "";
    try {
      const st = await this.api.getMfaStatus();
      this.state.mfaStatus = st ?? null;
    } catch (err) {
      this.state.mfaError = err?.message || "Could not load two-step sign-in status.";
    } finally {
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  },

  async startMfaEnrollment() {
    if (this.state.demoMode) {
      this.state.mfaError = "Two-step sign-in requires a live Campfire server connection.";
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return;
    }
    this.state.mfaBusy = true;
    this.state.mfaError = "";
    this.state.mfaBackupCodes = null;
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    try {
      const res = await this.api.enrollMfa();
      this.state.mfaEnrollData = res ?? null;
      this.state.mfaEnrollCode = "";
    } catch (err) {
      this.state.mfaError = err?.message || "Could not start two-step sign-in setup.";
    } finally {
      this.state.mfaBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  },

  async confirmMfaEnrollment() {
    const enroll = this.state.mfaEnrollData;
    const code = String(this.state.mfaEnrollCode || "").trim();
    if (!enroll || !/^\d{6}$/.test(code)) {
      this.state.mfaError = "Enter the 6-digit code from your authenticator app.";
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return;
    }
    this.state.mfaBusy = true;
    this.state.mfaError = "";
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    try {
      const res = await this.api.confirmMfa(enroll.pending_enrollment_token, code);
      this.state.mfaBackupCodes = Array.isArray(res?.backup_codes) ? res.backup_codes : null;
      this.state.mfaEnrollData = null;
      this.state.mfaEnrollCode = "";
      this.state.mfaStatus = await this.api.getMfaStatus().catch(() => ({
        ...(this.state.mfaStatus ?? {}),
        mfa_enabled: true,
      }));
      this.setNotice("success", "Two-step sign-in enabled. Save your backup codes now.");
    } catch (err) {
      this.state.mfaError = err?.message || "Could not verify your authenticator code.";
    } finally {
      this.state.mfaBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  },

  async disableMfaAccount() {
    const password = String(this.state.mfaDisablePassword || "");
    const code = String(this.state.mfaDisableCode || "").trim();
    const username = String(this.state.user?.username || "").trim();
    if (!password || !code || !username) {
      this.state.mfaError = "Enter your account password and a current 6-digit or backup code.";
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return;
    }
    this.state.mfaBusy = true;
    this.state.mfaError = "";
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    let derived = null;
    try {
      const challenge = await this.api.loginChallenge(username);
      const saltBytes = fromBase64(challenge.auth_salt);
      derived = await derivePasswordKeys(password, saltBytes, challenge.kdf_params_json);
      if (derived.master) zeroBytes(derived.master);
      if (derived.vaultKey) zeroBytes(derived.vaultKey);
      const isTotp = /^\d{6}$/.test(code);
      await this.api.disableMfa({
        auth_secret_b64: toBase64(derived.authSecret),
        totp_code: isTotp ? code : undefined,
        backup_code: isTotp ? undefined : code,
      });
      this.state.mfaDisablePassword = "";
      this.state.mfaDisableCode = "";
      this.state.mfaDisableOpen = false;
      this.state.mfaBackupCodes = null;
      this.state.mfaStatus = await this.api.getMfaStatus().catch(() => ({
        ...(this.state.mfaStatus ?? {}),
        mfa_enabled: false,
        backup_codes_remaining: 0,
      }));
      this.setNotice("success", "Two-step sign-in disabled.");
    } catch (err) {
      this.state.mfaError = err?.message || "Could not disable two-step sign-in.";
    } finally {
      if (derived?.authSecret) zeroBytes(derived.authSecret);
      this.state.mfaDisablePassword = "";
      this.state.mfaDisableCode = "";
      this.state.mfaBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  },

  _clearMfaState() {
    this.state.mfaStatus = null;
    this.state.mfaEnrollData = null;
    this.state.mfaEnrollCode = "";
    this.state.mfaBackupCodes = null;
    this.state.mfaDisableOpen = false;
    this.state.mfaDisablePassword = "";
    this.state.mfaDisableCode = "";
    this.state.mfaError = "";
    this.state.mfaBusy = false;
  },

  _buildQrCodeNode(otpauthUri) {
    let qr;
    try {
      qr = qrToSvgPath(String(otpauthUri || ""), 4);
    } catch (err) {
      return el("div", { className: "muted" }, [
        `QR code unavailable (${err?.message || "URI too long"}). Use the manual setup secret below instead.`,
      ]);
    }
    const SVG_NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", "qr-code-svg");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Authenticator QR code");
    svg.setAttribute("viewBox", `0 0 ${qr.viewBoxSize} ${qr.viewBoxSize}`);
    const pathEl = document.createElementNS(SVG_NS, "path");
    pathEl.setAttribute("d", qr.pathData);
    svg.appendChild(pathEl);
    return el("div", { className: "qr-code-frame" }, [svg]);
  },

  _renderMfaSection() {
    const mfa = this.state.mfaStatus;
    const enroll = this.state.mfaEnrollData;
    const backupCodes = this.state.mfaBackupCodes;
    const statusLabel = mfa?.mfa_enabled
      ? `Enabled (${Number(mfa.backup_codes_remaining) || 0} backup left)`
      : mfa?.mfa_enrollment_required
        ? "Required by server"
        : "Off";
    const children = [
      el("div", { className: "row-inline" }, [
        el("div", { className: "section-label" }, ["Two-Step Sign-In (TOTP)"]),
        el("span", { className: "muted" }, [statusLabel]),
      ]),
    ];
    if (this.state.mfaError) {
      children.push(el("div", { className: "muted push-error", role: "alert" }, [this.state.mfaError]));
    }
    if (!mfa?.mfa_enabled && !enroll) {
      children.push(
        el("div", { className: "row-inline" }, [
          el(
            "button",
            {
              type: "button",
              className: "primary",
              disabled: this.state.mfaBusy,
              onClick: () => {
                void this.startMfaEnrollment();
              },
            },
            ["Set Up Two-Step Sign-In"],
          ),
        ]),
      );
    }
    if (enroll) {
      const codeInput = el("input", {
        type: "text",
        maxlength: "6",
        placeholder: "123456",
        "aria-label": "6-digit authenticator code",
        value: String(this.state.mfaEnrollCode || ""),
        onInput: (e) => {
          this.state.mfaEnrollCode = e.target.value;
        },
      });
      children.push(
        el("div", { className: "mfa-stack" }, [
          el("div", { className: "muted" }, [
            "Scan this QR code or add the setup secret to your authenticator app, then enter the 6-digit code it displays.",
          ]),
          this._buildQrCodeNode(enroll.otpauth_uri),
          el("div", { className: "field" }, [
            el("label", {}, ["Manual Setup Secret"]),
            el("code", { className: "mfa-secret-code" }, [String(enroll.secret_b32 || "")]),
          ]),
          el("div", { className: "row-inline" }, [
            codeInput,
            el(
              "button",
              {
                type: "button",
                className: "primary",
                disabled: this.state.mfaBusy,
                onClick: () => {
                  void this.confirmMfaEnrollment();
                },
              },
              ["Verify & Enable"],
            ),
            el(
              "button",
              {
                type: "button",
                className: "ghost",
                onClick: () => {
                  this.state.mfaEnrollData = null;
                  this.state.mfaEnrollCode = "";
                  this.state.mfaError = "";
                  if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
                },
              },
              ["Cancel"],
            ),
          ]),
        ]),
      );
    }
    if (Array.isArray(backupCodes) && backupCodes.length > 0) {
      children.push(
        el("div", { className: "mfa-stack" }, [
          el("div", { className: "muted" }, ["Single-Use Backup Codes (save these now):"]),
          el(
            "div",
            { className: "backup-codes-grid" },
            backupCodes.map((code) => el("code", { className: "backup-code-item" }, [String(code)])),
          ),
        ]),
      );
    }
    if (mfa?.mfa_enabled) {
      children.push(
        el("div", { className: "row-inline" }, [
          el(
            "button",
            {
              type: "button",
              className: "danger",
              disabled: this.state.mfaBusy || Boolean(mfa.mfa_enrollment_required),
              onClick: () => {
                this.state.mfaDisableOpen = !this.state.mfaDisableOpen;
                this.state.mfaDisablePassword = "";
                this.state.mfaDisableCode = "";
                this.state.mfaError = "";
                if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
              },
            },
            ["Disable Two-Step Sign-In"],
          ),
        ]),
      );
      if (this.state.mfaDisableOpen) {
        const passInput = el("input", {
          type: "password",
          placeholder: "Account password",
          "aria-label": "Account password",
          value: String(this.state.mfaDisablePassword || ""),
          onInput: (e) => {
            this.state.mfaDisablePassword = e.target.value;
          },
        });
        const codeInput = el("input", {
          type: "text",
          placeholder: "6-digit or backup code",
          "aria-label": "Current authenticator or backup code",
          value: String(this.state.mfaDisableCode || ""),
          onInput: (e) => {
            this.state.mfaDisableCode = e.target.value;
          },
        });
        children.push(
          el("div", { className: "mfa-stack" }, [
            passInput,
            codeInput,
            el("div", { className: "row-inline" }, [
              el(
                "button",
                {
                  type: "button",
                  className: "danger",
                  disabled: this.state.mfaBusy,
                  onClick: () => {
                    void this.disableMfaAccount();
                  },
                },
                ["Confirm Disable"],
              ),
              el(
                "button",
                {
                  type: "button",
                  className: "ghost",
                  onClick: () => {
                    this.state.mfaDisableOpen = false;
                    this.state.mfaDisablePassword = "";
                    this.state.mfaDisableCode = "";
                    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
                  },
                },
                ["Cancel"],
              ),
            ]),
          ]),
        );
      }
    }
    return el("div", { className: "settings-section mfa-section" }, children);
  },

  async refreshNotificationSettings() {
    if (this._destroyed || this.state.demoMode || this.state.guestMode) return;
    if (!this.api?.getAccessToken?.()) return;
    this.state.pushBusy = true;
    this.state.pushError = "";
    try {
      const [prefsRes, subsRes, vapidRes] = await Promise.allSettled([
        this.api.getNotificationPreferences(),
        this.api.listPushSubscriptions(),
        this.api.getVapidPublicKey(),
      ]);
      if (this._destroyed) return;
      if (prefsRes.status === "fulfilled" && prefsRes.value) {
        this.state.notificationPrefs = sanitizeNotificationPrefs(prefsRes.value, this.state.notificationPrefs);
      }
      if (subsRes.status === "fulfilled") {
        const list = Array.isArray(subsRes.value)
          ? subsRes.value
          : Array.isArray(subsRes.value?.items)
            ? subsRes.value.items
            : [];
        this.state.pushSubscriptions = list;
        this.state.pushStatus = list.length > 0 ? "subscribed" : "idle";
      }
      if (vapidRes.status === "fulfilled" && vapidRes.value) {
        this.state.vapidPublicKey = String(
          vapidRes.value.public_key_b64url ??
            vapidRes.value.vapid_public_key ??
            vapidRes.value.public_key ??
            "",
        ).trim();
      }
    } catch (err) {
      this.state.pushError = err?.message || "Failed to load notification settings.";
    } finally {
      this.state.pushBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  },

  async saveNotificationPreferences(patch = {}) {
    const nextPrefs = sanitizeNotificationPrefs(
      { ...this.state.notificationPrefs, ...patch },
      this.state.notificationPrefs,
    );
    this.state.pushError = "";
    if (this.state.demoMode) {
      this.state.notificationPrefs = nextPrefs;
      this.setNotice("success", "Notification preferences updated (preview).");
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return true;
    }
    this.state.pushBusy = true;
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    try {
      const saved = await this.api.updateNotificationPreferences(toServerNotificationPrefs(nextPrefs));
      this.state.notificationPrefs = sanitizeNotificationPrefs(saved ?? nextPrefs, nextPrefs);
      this.setNotice("success", "Notification preferences saved.");
      return true;
    } catch (err) {
      this.state.pushError = err?.message || "Failed to save notification preferences.";
      this.setNotice("danger", this.state.pushError);
      return false;
    } finally {
      this.state.pushBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  },

  async enableBrowserWebPush() {
    this.state.pushError = "";
    if (this.state.demoMode) {
      this.state.pushError = "WebPush requires a live Campfire server connection.";
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return false;
    }
    if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) {
      this.state.pushStatus = "unsupported";
      this.state.pushError = "Service Worker / PushManager is not supported in this browser.";
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return false;
    }
    this.state.pushBusy = true;
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    try {
      const registration = await navigator.serviceWorker.ready;
      const { vapidPublicKey, saved } = await subscribeWebPushWithVapid({
        api: this.api,
        registration,
        vapidPublicKey: this.state.vapidPublicKey || null,
      });
      this.state.vapidPublicKey = vapidPublicKey;
      if (saved && saved.id) {
        this.state.pushSubscriptions = [
          ...this.state.pushSubscriptions.filter((s) => s.id !== saved.id),
          saved,
        ];
      } else {
        await this.refreshNotificationSettings();
      }
      this.state.pushStatus = "subscribed";
      const pausedSuffix = !this.state.notificationPrefs?.enabled
        ? ' Wakeups remain paused until "Enable push wakeups" is checked and saved.'
        : "";
      this.setNotice("success", `Zero-metadata WebPush enabled on this device.${pausedSuffix}`);
      return true;
    } catch (err) {
      this.state.pushStatus = "error";
      this.state.pushError = err?.message || "Failed to enable WebPush.";
      this.setNotice("danger", this.state.pushError);
      return false;
    } finally {
      this.state.pushBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  },

  async disableBrowserWebPush(subscriptionId = null) {
    this.state.pushError = "";
    this.state.pushBusy = true;
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    try {
      let registration = null;
      if (typeof navigator !== "undefined" && "serviceWorker" in navigator && navigator.serviceWorker.ready) {
        registration = await navigator.serviceWorker.ready.catch(() => null);
      }
      const targetId =
        subscriptionId ??
        this.state.pushSubscriptions.find((s) => s.kind === "webpush" || !s.kind)?.id ??
        null;
      await unsubscribeWebPush({ api: this.api, registration, subscriptionId: targetId });
      if (targetId) {
        this.state.pushSubscriptions = this.state.pushSubscriptions.filter((s) => s.id !== targetId);
      }
      this.state.pushStatus = this.state.pushSubscriptions.length > 0 ? "subscribed" : "idle";
      this.setNotice("success", "WebPush unsubscribed.");
      return true;
    } catch (err) {
      this.state.pushError = err?.message || "Failed to disable WebPush.";
      return false;
    } finally {
      this.state.pushBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  },

  async addUnifiedPushEndpoint(rawUrl) {
    this.state.pushError = "";
    let endpoint;
    try {
      endpoint = validateUnifiedPushEndpoint(rawUrl);
    } catch (err) {
      this.state.pushError = err.message;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return false;
    }
    this.state.pushBusy = true;
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    try {
      const saved = await this.api.registerPushSubscription({
        kind: "unifiedpush",
        endpoint_url: endpoint,
      });
      if (saved && saved.id) {
        this.state.pushSubscriptions = [
          ...this.state.pushSubscriptions.filter((s) => s.id !== saved.id),
          saved,
        ];
      }
      this.state.unifiedPushDraftUrl = "";
      this.state.pushStatus = "subscribed";
      const pausedSuffix = !this.state.notificationPrefs?.enabled
        ? ' Wakeups remain paused until "Enable push wakeups" is checked and saved.'
        : "";
      this.setNotice("success", `UnifiedPush endpoint registered (zero metadata).${pausedSuffix}`);
      return true;
    } catch (err) {
      this.state.pushError = err?.message || "Failed to register UnifiedPush endpoint.";
      return false;
    } finally {
      this.state.pushBusy = false;
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    }
  },

  async removePushSubscription(subId) {
    if (!subId) return false;
    this.state.pushError = "";
    try {
      await this.api.deletePushSubscription(subId);
      this.state.pushSubscriptions = this.state.pushSubscriptions.filter((s) => s.id !== subId);
      this.state.pushStatus = this.state.pushSubscriptions.length > 0 ? "subscribed" : "idle";
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return true;
    } catch (err) {
      this.state.pushError = err?.message || "Failed to remove push subscription.";
      if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
      return false;
    }
  },

  async initEncryptedCache(options = {}) {
    let cryptoKey = options.cryptoKey ?? null;
    let keyBytes = options.keyBytes ?? null;
    if (!cryptoKey && !keyBytes) {
      if (this._e2ee?.vaultKey instanceof Uint8Array && this._e2ee.vaultKey.byteLength === 32) {
        const scope = `${this.state.serverUrl || this.api?.getBaseUrl?.() || ""}|${this.state.user?.id || ""}`;
        cryptoKey = await deriveCacheCryptoKey(this._e2ee.vaultKey, scope);
      } else {
        keyBytes = await generateAesKeyBytes();
      }
    }
    this.cache = new EncryptedCache({
      cryptoKey,
      keyBytes,
      adapter: options.adapter ?? null,
      ...(options.dbName !== undefined ? { dbName: options.dbName } : {}),
      ...(options.maxEntries !== undefined ? { maxEntries: options.maxEntries } : {}),
      ...(options.maxBytes !== undefined ? { maxBytes: options.maxBytes } : {}),
    });
    await this.cache.purgeUnreadable();
    await this._restoreTofuPinsFromCache();
    await this._restoreDmRatchetsFromCache();
  },

  _setTofuPin(pinKey, fingerprintHex) {
    const key = String(pinKey ?? "").trim();
    const fp = String(fingerprintHex ?? "").trim().toLowerCase();
    if (!key || !HEX_SHA384_LOWER_RE.test(fp)) return false;
    this._e2ee.tofuFingerprints.set(key, fp);
    if (Array.isArray(this.state.pinMismatches) && this.state.pinMismatches.length > 0) {
      this.state.pinMismatches = this.state.pinMismatches.filter((m) => m.pinKey !== key);
    }
    void this._persistTofuPins();
    return true;
  },

  async _persistTofuPins() {
    if (!this.cache || this.cache._wiped || this._destroyed) return false;
    try {
      await this.cache.saveTofuPins(this._e2ee.tofuFingerprints);
      return true;
    } catch {
      return false;
    }
  },

  async _restoreTofuPinsFromCache() {
    if (!this.cache || this.cache._wiped || this._destroyed) return 0;
    try {
      const pins = await this.cache.loadTofuPins();
      let restored = 0;
      for (const [key, fp] of pins.entries()) {
        if (!this._e2ee.tofuFingerprints.has(key)) {
          this._e2ee.tofuFingerprints.set(key, fp);
          restored += 1;
        }
      }
      return restored;
    } catch {
      return 0;
    }
  },

  _recordPinMismatch({
    pinKey,
    kind = "peer",
    userId = "",
    label = "",
    oldFingerprint,
    newFingerprint,
  }) {
    const key = String(pinKey ?? "").trim();
    const oldFp = String(oldFingerprint ?? "").trim().toLowerCase();
    const newFp = String(newFingerprint ?? "").trim().toLowerCase();
    if (!key || !HEX_SHA384_LOWER_RE.test(oldFp) || !HEX_SHA384_LOWER_RE.test(newFp)) return null;
    if (oldFp === newFp) return null;

    const normalizedKind = kind === "server" ? "server" : "peer";
    const list = Array.isArray(this.state.pinMismatches) ? [...this.state.pinMismatches] : [];
    const existingIdx = list.findIndex((m) => m.pinKey === key);
    const prev = existingIdx >= 0 ? list[existingIdx] : null;
    const resolvedUserId =
      normalizedKind === "peer"
        ? String(
            userId || prev?.userId || this._e2ee.peerKeysByDeviceId?.get(key)?.userId || "",
          ).trim()
        : "";
    const preserveStep =
      prev && prev.oldFingerprint === oldFp && prev.newFingerprint === newFp ? prev.step : 0;
    const cleanLabel = sanitizeRemoteDisplay(
      label || (normalizedKind === "server" ? key.replace(/^server:/, "") : key.slice(0, 12)),
      64,
    );
    const entry = {
      pinKey: key,
      kind: normalizedKind,
      ...(resolvedUserId ? { userId: resolvedUserId } : {}),
      label: cleanLabel,
      oldFingerprint: oldFp,
      newFingerprint: newFp,
      oldSafetyCode: formatFingerprint(oldFp, 4, 24),
      newSafetyCode: formatFingerprint(newFp, 4, 24),
      step: preserveStep,
    };
    if (existingIdx >= 0) {
      list[existingIdx] = entry;
    } else {
      list.push(entry);
    }
    this.state.pinMismatches = list;
    let clearedVerified = false;
    if (resolvedUserId && this.state.verifiedPeerIds instanceof Set) {
      clearedVerified = this.state.verifiedPeerIds.delete(resolvedUserId);
    }
    this.render(
      RENDER_REGIONS.BANNERS |
        (this.state.modal === "pin_recovery" ? RENDER_REGIONS.MODAL : 0) |
        (clearedVerified
          ? RENDER_REGIONS.HEADER | RENDER_REGIONS.RIGHT_RAIL | RENDER_REGIONS.MODAL
          : 0),
    );
    return entry;
  },

  verifyOrPinServerKey(domain, fingerprintHex) {
    const cleanDomain = sanitizePeerDomain(domain || "");
    const fp = String(fingerprintHex ?? "").trim().toLowerCase();
    if (!cleanDomain || !HEX_SHA384_LOWER_RE.test(fp)) {
      return { ok: false, mismatch: false, reason: "invalid_server_key" };
    }
    const pinKey = `server:${cleanDomain}`;
    const pinned = this._e2ee.tofuFingerprints.get(pinKey);
    if (pinned && pinned !== fp) {
      this._recordPinMismatch({
        pinKey,
        kind: "server",
        label: cleanDomain,
        oldFingerprint: pinned,
        newFingerprint: fp,
      });
      this.setNotice(
        "danger",
        `Safety key changed for server ${cleanDomain}. Connections are paused until you review and confirm it.`,
      );
      return { ok: false, mismatch: true, pinKey };
    }
    if (!pinned) {
      this._setTofuPin(pinKey, fp);
    }
    return { ok: true, mismatch: false, pinKey };
  },

  beginPinRecovery(pinKey) {
    const key = String(pinKey ?? "").trim();
    if (!key || !Array.isArray(this.state.pinMismatches)) return false;
    let found = false;
    this.state.pinMismatches = this.state.pinMismatches.map((m) => {
      if (m.pinKey === key) {
        found = true;
        return { ...m, step: 1 };
      }
      return m;
    });
    if (found) {
      this.render(
        RENDER_REGIONS.BANNERS | (this.state.modal === "pin_recovery" ? RENDER_REGIONS.MODAL : 0),
      );
    }
    return found;
  },

  cancelPinRecovery(pinKey = null) {
    if (!Array.isArray(this.state.pinMismatches)) return false;
    const key = pinKey !== null && pinKey !== undefined ? String(pinKey).trim() : null;
    this.state.pinMismatches = this.state.pinMismatches.map((m) =>
      !key || m.pinKey === key ? { ...m, step: 0 } : m,
    );
    this.render(
      RENDER_REGIONS.BANNERS | (this.state.modal === "pin_recovery" ? RENDER_REGIONS.MODAL : 0),
    );
    return true;
  },

  async confirmPinRecovery(pinKey) {
    const key = String(pinKey ?? "").trim();
    const list = Array.isArray(this.state.pinMismatches) ? this.state.pinMismatches : [];
    const entry = list.find((m) => m.pinKey === key);
    if (!entry) {
      return { ok: false, error: "not_found" };
    }
    if (entry.step !== 1) {
      return { ok: false, error: "confirmation_required" };
    }
    this._e2ee.tofuFingerprints.set(entry.pinKey, entry.newFingerprint);
    let clearedVerified = false;
    if (entry.userId && this.state.verifiedPeerIds instanceof Set) {
      clearedVerified = this.state.verifiedPeerIds.delete(String(entry.userId));
    }
    this.state.pinMismatches = list.filter((m) => m.pinKey !== key);
    await this._persistTofuPins();
    if (this.state.pinMismatches.length === 0 && this.state.modal === "pin_recovery") {
      this.state.modal = null;
    }
    this.setNotice(
      "success",
      entry.kind === "server"
        ? `Saved safety key updated for server ${entry.label}.`
        : `Saved safety key updated for ${entry.label}. New messages can now be checked.`,
    );
    this.render(
      RENDER_REGIONS.BANNERS |
        RENDER_REGIONS.MODAL |
        (clearedVerified ? RENDER_REGIONS.HEADER | RENDER_REGIONS.RIGHT_RAIL : 0),
    );
    return { ok: true, pinKey: entry.pinKey, fingerprint: entry.newFingerprint };
  },

  openPinRecoveryModal() {
    this.state.modal = "pin_recovery";
    this.render(RENDER_REGIONS.MODAL);
  },

  async loadCommunityRoot() {
    if (this._destroyed || this.state.demoMode || typeof this.api?.getCommunityRoot !== "function") {
      return null;
    }
    this.state.communityRootLoading = true;
    this.state.communityRootError = "";
    try {
      const root = await this.api.getCommunityRoot();
      if (!root || typeof root !== "object") return null;
      const cid = String(root.community_id ?? "").trim().toLowerCase();
      if (!HEX_SHA384_LOWER_RE.test(cid)) return null;
      const threshold = Number(root.quorum_threshold);
      const quorumSeq = Number(root.quorum_seq ?? 0);
      const rawStewards = Array.isArray(root.stewards) ? root.stewards : [];
      if (!Number.isSafeInteger(threshold) || threshold < 1 || threshold > 16) return null;
      if (!Number.isSafeInteger(quorumSeq) || quorumSeq < 0) return null;
      if (rawStewards.length < threshold || rawStewards.length > 16) return null;

      const stewardFps = [];
      const seenStewardFps = new Set();
      const verifiedStewards = [];
      for (const s of rawStewards) {
        if (!s || typeof s !== "object" || Array.isArray(s)) {
          this.setNotice(
            "danger",
            "Rejected inconsistent community root: invalid steward entry.",
          );
          return null;
        }
        const fp = String(s.steward_sig_fp ?? "").trim().toLowerCase();
        if (!HEX_SHA384_LOWER_RE.test(fp) || seenStewardFps.has(fp)) {
          this.setNotice(
            "danger",
            "Rejected inconsistent community root: steward fingerprint is invalid or duplicated.",
          );
          return null;
        }
        const pubB64 = s.steward_sig_pub ?? s.steward_sig_pub_b64;
        const pubBytes = decodeStrictHybridSigPub(pubB64);
        if (!pubBytes) {
          this.setNotice(
            "danger",
            "Rejected inconsistent community root: steward public key is missing or malformed.",
          );
          return null;
        }
        const actualFp = await sha384Hex(pubBytes);
        if (!constantTimeEqual(actualFp, fp)) {
          this.setNotice(
            "danger",
            "Rejected inconsistent community root: steward public key does not match its fingerprint.",
          );
          return null;
        }
        seenStewardFps.add(fp);
        stewardFps.push(fp);
        verifiedStewards.push({ ...s, steward_sig_fp: fp });
      }

      let derivedCid;
      try {
        derivedCid = await computeCommunityId(threshold, stewardFps);
      } catch {
        this.setNotice(
          "danger",
          "Rejected inconsistent community root: steward quorum could not be verified.",
        );
        return null;
      }
      if (!constantTimeEqual(derivedCid, cid)) {
        this.setNotice(
          "danger",
          "Rejected inconsistent community root: steward quorum does not match community ID.",
        );
        return null;
      }

      const nextRoots = toNullProtoMap(this.state.communityRoots);
      const existing = nextRoots[cid];
      if (!existing) {
        nextRoots[cid] = {
          community_id: cid,
          quorum_threshold: threshold,
          quorum_seq: quorumSeq,
          stewards: verifiedStewards,
          last_migration_seq: 0,
          active_domain: this.state.homeDomain || "",
          active_api_base_url: this.api?.getBaseUrl?.() || "",
          active_server_sig_fp: "",
        };
      } else if (quorumSeq > existing.quorum_seq) {
        nextRoots[cid] = {
          ...existing,
          quorum_threshold: threshold,
          quorum_seq: quorumSeq,
          stewards: verifiedStewards,
        };
      }

      let entry = nextRoots[cid];
      if (
        root.latest_migration_cert &&
        typeof root.latest_migration_cert === "object" &&
        !Array.isArray(root.latest_migration_cert)
      ) {
        try {
          const certResult = await verifyDomainMigrationCert(
            root.latest_migration_cert,
            entry.stewards,
            {
              requiredThreshold: entry.quorum_threshold,
              expectedCommunityId: cid,
              lastSeq: Number(entry.last_migration_seq ?? 0),
              verifySigFn: pqSigVerify,
            },
          );
          if (certResult?.ok) {
            entry = {
              ...entry,
              last_migration_seq: certResult.monotonicSeq,
              active_domain: certResult.newDomain,
              active_api_base_url: certResult.newApiBaseUrl,
              active_server_sig_fp: certResult.newServerSigFp,
            };
            nextRoots[cid] = entry;
            this.state.activeCommunityOrigin = certResult.newOrigin;
            this.state.homeDomain = certResult.newDomain;
          } else {
            const certSeq = Number(root.latest_migration_cert.monotonic_seq);
            const alreadyApplied =
              certResult?.reason === "stale_monotonic_seq" &&
              Number.isSafeInteger(certSeq) &&
              certSeq <= Number(entry.last_migration_seq ?? 0);
            if (!alreadyApplied) {
              this.setNotice(
                "warning",
                "Ignored an unverified migration record returned with the community root.",
              );
            }
          }
        } catch {
          this.setNotice(
            "warning",
            "Ignored an unverified migration record returned with the community root.",
          );
        }
      }

      this.state.communityRoots = nextRoots;
      this.state.activeCommunityId = cid;
      savePinnedCommunityRoots(nextRoots);
      return nextRoots[cid];
    } catch (err) {
      const status = Number(err?.status ?? 0);
      if (status === 404) {
        this.state.communityRootError = "";
        return null;
      }
      const msg =
        err instanceof Error && err.message
          ? err.message
          : "Unable to load community root.";
      this.state.communityRootError = msg;
      console.warn("[campfire] Failed to load community root:", err);
      this.setNotice("warning", `Could not load community root: ${msg}`);
      return null;
    } finally {
      this.state.communityRootLoading = false;
      if (this.state.modal === "profile") {
        this.render(RENDER_REGIONS.MODAL);
      }
    }
  },

  async copyCommunityId(communityId = this.state.activeCommunityId) {
    const cid = String(communityId ?? "").trim().toLowerCase();
    if (!HEX_SHA384_LOWER_RE.test(cid)) return false;
    const clip = globalThis.navigator?.clipboard;
    let copied = false;
    if (clip && typeof clip.writeText === "function") {
      try {
        await clip.writeText(cid);
        copied = true;
      } catch {
        copied = false;
      }
    }
    this.state.communityIdCopied = copied;
    if (copied) {
      if (this._communityIdCopiedTimer) {
        clearTimeout(this._communityIdCopiedTimer);
      }
      this._communityIdCopiedTimer = setTimeout(() => {
        this._communityIdCopiedTimer = null;
        if (this.state.communityIdCopied) {
          this.state.communityIdCopied = false;
          if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
        }
      }, 2000);
      if (typeof this._communityIdCopiedTimer?.unref === "function") {
        this._communityIdCopiedTimer.unref();
      }
      this.setNotice("info", "Permanent community ID copied to clipboard.");
    } else {
      this.setNotice("warning", "Clipboard unavailable — copy the community ID manually.");
    }
    if (this.state.modal === "profile") this.render(RENDER_REGIONS.MODAL);
    return copied;
  },

  async handleCommunityMigrationAnnounced(payload) {
    const cert =
      payload && typeof payload === "object" && payload.cert && typeof payload.cert === "object"
        ? payload.cert
        : payload;
    if (!cert || typeof cert !== "object") {
      this.setNotice("danger", "Rejected malformed domain migration announcement.");
      return { ok: false, reason: "invalid_payload" };
    }
    const cid = String(cert.community_id ?? payload?.community_id ?? "").trim().toLowerCase();
    const pinned =
      this.state.communityRoots && HEX_SHA384_LOWER_RE.test(cid)
        ? this.state.communityRoots[cid]
        : null;
    if (!pinned) {
      this.setNotice(
        "warning",
        "Ignored migration announcement: this community root is not pinned on your device yet.",
      );
      return { ok: false, reason: "community_not_pinned" };
    }

    let result;
    try {
      result = await verifyDomainMigrationCert(cert, pinned.stewards, {
        requiredThreshold: pinned.quorum_threshold,
        expectedCommunityId: cid,
        lastSeq: Number(pinned.last_migration_seq ?? 0),
        verifySigFn: pqSigVerify,
      });
    } catch {
      result = { ok: false, reason: "verification_error" };
    }
    if (!result?.ok) {
      const reasonCode = result?.reason || "verification_failed";
      const plainReason = Object.hasOwn(MIGRATION_REASON_COPY, reasonCode)
        ? MIGRATION_REASON_COPY[reasonCode]
        : "the steward signatures or migration details could not be verified";
      this.setNotice(
        "danger",
        `Rejected domain migration announcement because ${plainReason}.`,
      );
      return { ok: false, reason: reasonCode };
    }

    const nextRoots = toNullProtoMap(this.state.communityRoots);
    nextRoots[cid] = {
      ...pinned,
      last_migration_seq: result.monotonicSeq,
      active_domain: result.newDomain,
      active_api_base_url: result.newApiBaseUrl,
      active_server_sig_fp: result.newServerSigFp,
    };
    this.state.communityRoots = nextRoots;
    this.state.activeCommunityId = cid;
    this.state.activeCommunityOrigin = result.newOrigin;
    this.state.homeDomain = result.newDomain;
    savePinnedCommunityRoots(nextRoots);

    // Notify service worker to purge stale shell caches for the old origin.
    let cachePurgeRequested = false;
    try {
      const swController =
        typeof navigator !== "undefined" ? navigator.serviceWorker?.controller : null;
      if (swController && typeof swController.postMessage === "function") {
        swController.postMessage({
          type: "campfire_domain_migration",
          newOrigin: result.newOrigin,
        });
        cachePurgeRequested = true;
      }
    } catch {
      cachePurgeRequested = false;
    }

    const cacheStatusText = cachePurgeRequested
      ? "Offline cache purge requested."
      : "No active service worker — offline cache was not purged automatically.";
    this.setNotice(
      "success",
      `Community moved from ${result.oldDomain} -> ${result.newDomain} (update #${result.monotonicSeq}). ${cacheStatusText}`,
    );
    this.render(
      RENDER_REGIONS.HEADER |
        (this.state.modal === "profile" ? RENDER_REGIONS.MODAL : 0),
    );
    return {
      ok: true,
      communityId: cid,
      oldDomain: result.oldDomain,
      newDomain: result.newDomain,
      newOrigin: result.newOrigin,
      newApiBaseUrl: result.newApiBaseUrl,
      monotonicSeq: result.monotonicSeq,
      cachePurgeRequested,
    };
  },

  async handleTreekemCommit(payload) {
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return { ok: false, reason: "invalid_payload" };
    }
    const commitPayload =
      payload.commit && typeof payload.commit === "object" && !Array.isArray(payload.commit)
        ? payload.commit
        : payload;
    const chId = String(commitPayload.channel_id ?? payload.channel_id ?? "").trim();
    const senderDevId = String(commitPayload.sender_device_id ?? "").trim();
    const epoch = Number(commitPayload.epoch);
    if (!chId) {
      return { ok: false, reason: "invalid_commit_fields" };
    }
    const isNotificationOnly =
      typeof commitPayload.sender_sig_b64 !== "string" ||
      !commitPayload.sender_sig_b64 ||
      !Array.isArray(commitPayload.updated_nodes);
    if (isNotificationOnly) {
      return this._fallbackSyncTreekemChannel(chId, commitPayload);
    }
    if (!senderDevId || !Number.isSafeInteger(epoch) || epoch < 1) {
      return { ok: false, reason: "invalid_commit_fields" };
    }

    const sessionEpoch = this._sessionEpoch;
    const senderEntry = this._e2ee.peerKeysByDeviceId.get(senderDevId);
    const pinnedFp = this._e2ee.tofuFingerprints.get(senderDevId);

    // Fail closed if the sender key is pinned to a different fingerprint.
    if (senderEntry?.ikSigPub && pinnedFp) {
      const actualFp = await sha384Hex(senderEntry.ikSigPub);
      if (sessionEpoch !== this._sessionEpoch) return { ok: false, reason: "session_changed" };
      if (actualFp !== pinnedFp) {
        this._recordPinMismatch({
          pinKey: senderDevId,
          kind: "peer",
          userId: senderEntry.userId || "",
          label: senderEntry.username || senderDevId.slice(0, 12),
          oldFingerprint: pinnedFp,
          newFingerprint: actualFp,
        });
        return { ok: false, reason: "pinned_key_mismatch" };
      }
      const sigOk = await verifyTreekemCommitSig(commitPayload, senderEntry.ikSigPub, {
        verifySigFn: pqSigVerify,
      });
      if (sessionEpoch !== this._sessionEpoch) return { ok: false, reason: "session_changed" };
      if (!sigOk) {
        return { ok: false, reason: "invalid_signature" };
      }
    } else {
      // Unknown or unpinned sender key: do NOT apply live commit; fall back cleanly.
      return this._fallbackSyncTreekemChannel(chId, commitPayload);
    }

    const leafState = this._e2ee.treekemLeafStates?.get(chId) ?? null;
    if (leafState && typeof leafState === "object") {
      let applied = null;
      try {
        applied = await applyTreeKemCommit({
          commitPayload,
          leafState,
          senderIkSigPub: senderEntry.ikSigPub,
          channelId: chId,
          verifySigFn: pqSigVerify,
          kemDecapFn: pqKemDecapsulate,
        });
        if (sessionEpoch !== this._sessionEpoch) {
          zeroBytes(applied.cek);
          return { ok: false, reason: "session_changed" };
        }
        this._setCek(chId, epoch, applied.cek);
        this._e2ee.treekemLeafStates.set(chId, applied.nextLeafState);
        this.state.channels = this.state.channels.map((c) =>
          c.id === chId && epoch > (c.epoch ?? 0) ? { ...c, epoch } : c,
        );
        this.state.dms = this.state.dms.map((d) =>
          d.channelId === chId && epoch > (d.epoch ?? 0) ? { ...d, epoch } : d,
        );
        return { ok: true, mode: "treekem_applied", channelId: chId, epoch };
      } catch {
        // Local leaf state may be behind or missing copath material; fall back cleanly.
        return this._fallbackSyncTreekemChannel(chId, commitPayload);
      } finally {
        if (applied?.cek) zeroBytes(applied.cek);
      }
    }

    return this._fallbackSyncTreekemChannel(chId, commitPayload);
  },

  async _fallbackSyncTreekemChannel(channelId, commitPayload = null) {
    const chId = String(channelId ?? "").trim();
    const sessionEpoch = this._sessionEpoch;
    let syncedCommits = 0;

    if (typeof this.api?.listChannelTreekemCommits === "function") {
      try {
        const currentLeaf = this._e2ee.treekemLeafStates?.get(chId) ?? null;
        const localEpoch =
          currentLeaf && Number.isSafeInteger(currentLeaf.epoch) && currentLeaf.epoch >= 0
            ? currentLeaf.epoch
            : 0;
        const sinceEpoch = localEpoch + 1;
        const res = await this.api.listChannelTreekemCommits(chId, { sinceEpoch });
        if (sessionEpoch !== this._sessionEpoch) {
          return { ok: false, reason: "session_changed" };
        }
        const rawCommits = Array.isArray(res)
          ? res
          : Array.isArray(res?.commits)
            ? res.commits
            : Array.isArray(res?.items)
              ? res.items
              : [];
        const commits = rawCommits
          .filter((c) => c && typeof c === "object")
          .map((c) => {
            const unwrapped =
              c.commit_json && typeof c.commit_json === "object" && !Array.isArray(c.commit_json)
                ? { ...c.commit_json }
                : { ...c };
            if (
              (typeof unwrapped.sender_sig_b64 !== "string" || !unwrapped.sender_sig_b64) &&
              typeof c.commit_sig === "string" &&
              c.commit_sig
            ) {
              unwrapped.sender_sig_b64 = c.commit_sig;
            }
            if (!unwrapped.channel_id && c.channel_id) {
              unwrapped.channel_id = c.channel_id;
            }
            if (!unwrapped.sender_device_id && c.sender_device_id) {
              unwrapped.sender_device_id = c.sender_device_id;
            }
            if (
              (unwrapped.epoch === undefined || unwrapped.epoch === null) &&
              c.epoch !== undefined
            ) {
              unwrapped.epoch = c.epoch;
            }
            if (
              (unwrapped.leaf_count === undefined || unwrapped.leaf_count === null) &&
              c.leaf_count !== undefined
            ) {
              unwrapped.leaf_count = c.leaf_count;
            }
            return unwrapped;
          })
          .sort((a, b) => Number(a.epoch ?? 0) - Number(b.epoch ?? 0));
        syncedCommits = commits.length;
        if (currentLeaf && commits.length > 0) {
          let activeLeaf = currentLeaf;
          for (const c of commits) {
            const cEpoch = Number(c.epoch ?? 0);
            if (Number.isSafeInteger(activeLeaf.epoch) && cEpoch <= activeLeaf.epoch) {
              continue;
            }
            const sDev = String(c.sender_device_id ?? "").trim();
            const sEntry = this._e2ee.peerKeysByDeviceId.get(sDev);
            const sPin = this._e2ee.tofuFingerprints.get(sDev);
            if (!sEntry?.ikSigPub || !sPin) {
              // Never skip an intermediate commit; fall back to pairwise envelope sync.
              break;
            }
            const sFp = await sha384Hex(sEntry.ikSigPub);
            if (sessionEpoch !== this._sessionEpoch) {
              return { ok: false, reason: "session_changed" };
            }
            if (sFp !== sPin) {
              // Never skip an intermediate commit on pin mismatch.
              break;
            }
            let applied = null;
            try {
              applied = await applyTreeKemCommit({
                commitPayload: c,
                leafState: activeLeaf,
                senderIkSigPub: sEntry.ikSigPub,
                channelId: chId,
                verifySigFn: pqSigVerify,
                kemDecapFn: pqKemDecapsulate,
              });
              if (sessionEpoch !== this._sessionEpoch) {
                zeroBytes(applied.cek);
                return { ok: false, reason: "session_changed" };
              }
              this._setCek(chId, cEpoch, applied.cek);
              activeLeaf = applied.nextLeafState;
              this._e2ee.treekemLeafStates.set(chId, activeLeaf);
            } catch {
              // Stop sequential replay and rely on pairwise envelope fallback below.
              break;
            } finally {
              if (applied?.cek) zeroBytes(applied.cek);
            }
          }
        }
      } catch {
        // Fall through to pairwise envelope sync.
      }
    }

    const targetEpoch = Number(commitPayload?.epoch ?? 0);
    const hasTargetCek = targetEpoch >= 1 ? Boolean(this._getCek(chId, targetEpoch)) : false;
    if (!hasTargetCek) {
      if (typeof this._refreshChannelEnvelopesAndMessages === "function") {
        await this._refreshChannelEnvelopesAndMessages(chId).catch(() => {});
      } else if (typeof this._hydrateChannelKeysAndCek === "function") {
        await this._hydrateChannelKeysAndCek(chId, { force: true }).catch(() => {});
      }
    }
    return {
      ok: true,
      mode: "fallback_sync",
      channelId: chId,
      epoch: targetEpoch >= 1 ? targetEpoch : null,
      syncedCommits,
    };
  },

  handleGuestEvicted(reason = "forbidden") {
    if (this.state.guestMode) {
      const msg =
        reason === "peer_suspended"
          ? "Peer connection was suspended by the host server. Returned home."
          : reason === "banned"
            ? "Your guest access was banned by the host server. Returned home."
            : "Guest session ended (4403 forbidden). Returned home.";
      void this.returnHome({ noticeKind: "danger", noticeText: msg });
      return;
    }
    this.setNotice("danger", `Connection closed by server (4403: ${sanitizeRemoteDisplay(reason, 64) || "forbidden"}).`);
  },

  async loginWithPassword({ username, password, totpCode = null, backupCode = null } = {}) {
    const cleanUser = String(username ?? "").trim().toLowerCase();
    const passStr = String(password ?? "");
    if (!cleanUser || !passStr) {
      this.setNotice("warning", "Username and passphrase are required.");
      return { ok: false, error: "missing_credentials" };
    }
    if (!isPqAvailable()) {
      this.setNotice(
        "danger",
        "Cannot establish E2EE session: ML-KEM-768 / ML-DSA-65 browser WASM provider is required. Use Preview UI to inspect the client safely.",
      );
      return { ok: false, error: "pq_unavailable" };
    }

    const loginEpoch = this._bumpSessionEpoch();
    let derived = null;
    let kemKp = null;
    let sigKp = null;
    try {
      const challenge = await this.api.loginChallenge(cleanUser);
      if (loginEpoch !== this._sessionEpoch) return { ok: false, error: "session_changed" };
      const saltBytes = fromBase64(challenge.auth_salt);
      derived = await derivePasswordKeys(passStr, saltBytes, challenge.kdf_params_json);
      if (loginEpoch !== this._sessionEpoch) return { ok: false, error: "session_changed" };
      zeroBytes(derived.master);
      derived.master = null;

      const deviceId = generateClientUuid();
      kemKp = await pqKemKeypair();
      sigKp = await pqSigKeypair();
      const selfSig = await signDeviceSelfSig(
        deviceId,
        sigKp.publicKey,
        kemKp.publicKey,
        sigKp.secretKey,
      );
      const labelCt = await encryptDeviceLabel("Campfire Web", deviceId, derived.vaultKey);
      if (loginEpoch !== this._sessionEpoch) return { ok: false, error: "session_changed" };

      const loginPayload = {
        username: cleanUser,
        auth_secret_b64: toBase64(derived.authSecret),
        device_id: deviceId,
        ik_sig_pub: toBase64(sigKp.publicKey),
        dk_kem_pub: toBase64(kemKp.publicKey),
        device_self_sig: toBase64(selfSig),
        device_label_ciphertext: labelCt,
      };
      if (totpCode && String(totpCode).trim()) {
        loginPayload.totp_code = String(totpCode).trim();
      }
      if (backupCode && String(backupCode).trim()) {
        loginPayload.backup_code = String(backupCode).trim();
      }

      let session;
      try {
        session = await this.api.login(loginPayload);
      } finally {
        zeroBytes(derived.authSecret);
        derived.authSecret = null;
      }
      if (loginEpoch !== this._sessionEpoch) return { ok: false, error: "session_changed" };

      this.state.mfaRequired = false;
      this.state.authUsername = "";
      if (this._shell?.authRefs?.passInput) this._shell.authRefs.passInput.value = "";
      if (this._shell?.authRefs?.mfaInput) this._shell.authRefs.mfaInput.value = "";
      this.api.setTokens({
        accessToken: session.access_token,
        refreshToken: session.refresh_token ?? null,
      });

      this._zeroE2eeState(this._e2ee);
      this._e2ee.deviceId = String(session.device_id || deviceId);
      this._e2ee.ikSigPub = new Uint8Array(sigKp.publicKey);
      this._e2ee.ikSigPriv = new Uint8Array(sigKp.secretKey);
      this._e2ee.dkKemPub = new Uint8Array(kemKp.publicKey);
      this._e2ee.dkKemPriv = new Uint8Array(kemKp.secretKey);
      this._e2ee.vaultKey = new Uint8Array(derived.vaultKey);

      // Seed own device identity fingerprint for TOFU pinning.
      const ownFp = await sha384Hex(this._e2ee.ikSigPub);
      if (loginEpoch !== this._sessionEpoch) {
        this._zeroE2eeState(this._e2ee);
        return { ok: false, error: "session_changed" };
      }
      this._e2ee.tofuFingerprints.set(this._e2ee.deviceId, ownFp);

      const wrappedVaultB64 = session?.key_backup?.password_wrapped_vault;
      const cacheScope = `${this.state.serverUrl || this.api?.getBaseUrl?.() || ""}|${session?.user?.id || ""}`;
      let cacheCryptoKey = null;
      try {
        cacheCryptoKey = await deriveCacheCryptoKey(this._e2ee.vaultKey, cacheScope);
        if (wrappedVaultB64) {
          try {
            const vault = await unwrapVault(wrappedVaultB64, this._e2ee.vaultKey, VAULT_AAD_PASSWORD);
            if (loginEpoch !== this._sessionEpoch) {
              this._zeroE2eeState(this._e2ee);
              return { ok: false, error: "session_changed" };
            }
            if (vault && typeof vault === "object") {
              const vDevId = vault.device_id ? String(vault.device_id) : null;
              if (vDevId && vDevId === this._e2ee.deviceId) {
                let rawIkPriv = null;
                let rawDkPriv = null;
                let rawIkPub = null;
                let rawDkPub = null;
                try {
                  if (vault.ik_sig_priv_b64) rawIkPriv = fromBase64(vault.ik_sig_priv_b64);
                  if (vault.dk_kem_priv_b64) rawDkPriv = fromBase64(vault.dk_kem_priv_b64);
                  if (vault.ik_sig_pub_b64) rawIkPub = fromBase64(vault.ik_sig_pub_b64);
                  if (vault.dk_kem_pub_b64) rawDkPub = fromBase64(vault.dk_kem_pub_b64);
                  const ikPrivValid =
                    rawIkPriv instanceof Uint8Array && rawIkPriv.byteLength === HYBRID_SIG_PRIV_LEN;
                  const dkPrivValid =
                    rawDkPriv instanceof Uint8Array && rawDkPriv.byteLength === HYBRID_KEM_PRIV_LEN;
                  const ikPubValid =
                    !rawIkPub || rawIkPub.byteLength === HYBRID_SIG_PUB_LEN;
                  const dkPubValid =
                    !rawDkPub || rawDkPub.byteLength === HYBRID_KEM_PUB_LEN;
                  if (ikPrivValid && dkPrivValid && ikPubValid && dkPubValid) {
                    const nextIkPub = rawIkPub || this._e2ee.ikSigPub;
                    const nextDkPub = rawDkPub || this._e2ee.dkKemPub;
                    const nextFp = await sha384Hex(nextIkPub);
                    if (loginEpoch !== this._sessionEpoch) {
                      zeroBytes(rawIkPriv);
                      zeroBytes(rawDkPriv);
                      this._zeroE2eeState(this._e2ee);
                      return { ok: false, error: "session_changed" };
                    }
                    zeroBytes(this._e2ee.ikSigPriv);
                    zeroBytes(this._e2ee.dkKemPriv);
                    this._e2ee.ikSigPriv = rawIkPriv;
                    this._e2ee.dkKemPriv = rawDkPriv;
                    this._e2ee.ikSigPub = nextIkPub;
                    this._e2ee.dkKemPub = nextDkPub;
                    this._e2ee.tofuFingerprints.set(this._e2ee.deviceId, nextFp);
                    rawIkPriv = null;
                    rawDkPriv = null;
                  } else if (rawIkPriv || rawDkPriv || rawIkPub || rawDkPub) {
                    this.setNotice(
                      "warning",
                      "Key vault backup contained invalid PQ key lengths and was ignored.",
                    );
                  }
                } finally {
                  if (rawIkPriv) zeroBytes(rawIkPriv);
                  if (rawDkPriv) zeroBytes(rawDkPriv);
                }
              } else if (vDevId) {
                this._e2ee.vaultDeviceId = vDevId;
                if (vault.ik_sig_pub_b64) {
                  try {
                    const vIkPub = fromBase64(vault.ik_sig_pub_b64);
                    if (vIkPub.byteLength === HYBRID_SIG_PUB_LEN) {
                      const vFp = await sha384Hex(vIkPub);
                      if (loginEpoch !== this._sessionEpoch) {
                        this._zeroE2eeState(this._e2ee);
                        return { ok: false, error: "session_changed" };
                      }
                      this._e2ee.tofuFingerprints.set(vDevId, vFp);
                    }
                  } catch {
                    // Ignore malformed vault public key.
                  }
                }
                if (vault.dk_kem_priv_b64) {
                  const rawVDkPriv = fromBase64(vault.dk_kem_priv_b64);
                  if (rawVDkPriv.byteLength === HYBRID_KEM_PRIV_LEN) {
                    zeroBytes(this._e2ee.vaultDkKemPriv);
                    this._e2ee.vaultDkKemPriv = rawVDkPriv;
                  } else {
                    zeroBytes(rawVDkPriv);
                    this.setNotice(
                      "warning",
                      "Vault KEM private key failed length validation and was ignored.",
                    );
                  }
                }
              }
              if (vault.cek_keyring && typeof vault.cek_keyring === "object") {
                for (const [chId, epochsObj] of Object.entries(vault.cek_keyring)) {
                  if (!epochsObj || typeof epochsObj !== "object") continue;
                  for (const [epStr, cekB64] of Object.entries(epochsObj)) {
                    const epNum = Number(epStr);
                    if (!Number.isInteger(epNum) || epNum < 1 || typeof cekB64 !== "string") continue;
                    let rawCek = null;
                    try {
                      rawCek = fromBase64(cekB64);
                      this._setCek(chId, epNum, rawCek);
                    } catch {
                      // Ignore malformed keyring entry.
                    } finally {
                      zeroBytes(rawCek);
                    }
                  }
                }
              }
            }
          } catch {
            this.setNotice(
              "warning",
              "Signed in, but could not decrypt password-wrapped key vault backup.",
            );
          }
        }
      } finally {
        zeroBytes(this._e2ee.vaultKey);
      }

      if (cacheCryptoKey) {
        await this.initEncryptedCache({ cryptoKey: cacheCryptoKey });
        await this._persistTofuPins();
      }
      await this.enterWorkspace({
        user: session.user,
        demoMode: false,
        accessToken: session.access_token,
      });
      return { ok: true, session };
    } catch (err) {
      if (err?.status === 401 && (err?.mfaRequired || err?.detail?.mfa_required === true)) {
        this.state.authUsername = cleanUser;
        this.state.mfaRequired = true;
        if (this._shell?.authRefs?.mfaInput) {
          this._shell.authRefs.mfaInput.value = "";
        }
        this.setNotice(
          "warning",
          "MFA code required — enter your 6-digit authenticator or backup code.",
        );
        this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.ALL);
        return { ok: false, mfaRequired: true };
      }
      this.setNotice("danger", err?.message || "Sign in failed.");
      return { ok: false, error: err?.code || "login_failed", message: err?.message };
    } finally {
      if (derived) {
        zeroBytes(derived.master);
        zeroBytes(derived.authSecret);
        zeroBytes(derived.vaultKey);
      }
      if (sigKp?.secretKey) zeroBytes(sigKp.secretKey);
      if (kemKp?.secretKey) zeroBytes(kemKp.secretKey);
    }
  },

  async enterWorkspace({ user, demoMode = false, accessToken = null }) {
    this.state.user = user;
    this.state.demoMode = demoMode;
    this.state.accessToken = accessToken || this.api.getAccessToken?.() || null;
    this.state.view = "workspace";
    if (!this.cache) {
      await this.initEncryptedCache();
    }
    if (demoMode) {
      if (!this.state.channels.length) {
        this.state.channels = DEMO_CHANNELS.map((c) => ({ ...c, botNames: [...c.botNames] }));
        this.state.activeChannelId = this.state.channels[0].id;
        this.state.friends = DEMO_FRIENDS.map((f) => ({ ...f }));
        this.state.dms = DEMO_DMS.map((d) => ({ ...d, participants: [...d.participants] }));
        this.state.messagesByChannel = createInitialMessages();
      }
    } else {
      // Clear demo/preview seed state so live sessions never display fake friends, DMs, channels, or messages.
      this.state.channels = [];
      this.state.activeChannelId = null;
      this.state.friends = [];
      this.state.dms = [];
      this.state.messagesByChannel = {};
      try {
        const info = await this.api.getServerInfo();
        this.state.aiAgentsEnabled = Boolean(info?.ai_agents_enabled);
        const capNum = Number(info?.max_upload_bytes);
        if (Number.isFinite(capNum) && capNum > 0) {
          this.state.maxUploadBytes = capNum;
        }
        this.state.homeDomain = sanitizePeerDomain(info?.home_domain || user?.home_domain);
        this.state.federationEnabled = Boolean(info?.federation_enabled);
        const phase16Caps = detectPhase16Capabilities(info);
        this.state.merkleBatchV1Enabled = phase16Caps.merkleBatchV1;
        this.state.treekemV2Enabled = phase16Caps.treekemV2;
        const phase165Caps = detectPhase165Capabilities(info);
        this.state.deniableDmV1Enabled = phase165Caps.deniableDmV1;
        this.state.dmDeleteOnDeliveryEnabled = phase165Caps.dmDeleteOnDelivery;
        this.state.dmFederationPolicy =
          typeof info?.dm_federation_policy === "string" ? info.dm_federation_policy : "peered_only";
      } catch {
        // Fail closed when server info cannot be loaded.
        this.state.aiAgentsEnabled = false;
        this.state.federationEnabled = false;
        this.state.merkleBatchV1Enabled = false;
        this.state.treekemV2Enabled = false;
        this.state.deniableDmV1Enabled = false;
        this.state.dmDeleteOnDeliveryEnabled = false;
      }
      void this.loadCommunityRoot();
      if (typeof this.api.listUsers === "function") {
        try {
          const usersRes = await this.api.listUsers({ paginated: true, limit: 200 });
          const usersList = Array.isArray(usersRes)
            ? usersRes
            : Array.isArray(usersRes?.items)
              ? usersRes.items
              : [];
          const nextMap = { ...this.state.usersById };
          for (const u of usersList) {
            if (u?.id) nextMap[String(u.id)] = u;
          }
          if (user?.id) nextMap[String(user.id)] = user;
          this.state.usersById = nextMap;
        } catch {
          // Non-fatal if user directory cannot be loaded.
        }
      }
      try {
        const channels = await this.api.listChannels();
        if (Array.isArray(channels) && channels.length) {
          this.state.channels = channels.map((c) => {
            const botNames = Array.isArray(c.bot_names) ? c.bot_names : [];
            const botCount = Number(c.bot_count ?? botNames.length ?? 0);
            const hasBots = Boolean(c.has_bots ?? botCount > 0);
            const aiAgents = Array.isArray(c.ai_agents)
              ? c.ai_agents.map(normalizeAiAgentBadge).filter(Boolean)
              : [];
            return {
              id: c.id,
              name: c.name,
              kind: c.channel_type || c.kind || "text",
              hasBots,
              botCount,
              botNames,
              aiAgents,
              active_bridges: normalizeChannelBridges(c.active_bridges),
              is_archived: c.is_archived === true,
              unread: Number(c.unread_count || 0),
              epoch: Number(c.current_key_epoch || 1),
              disappearing_ttl_seconds: c.disappearing_ttl_seconds ?? null,
            };
          });
          const nextRetention = toNullProtoMap(this.state.retentionTtlByChannel);
          for (const ch of this.state.channels) {
            const normId = String(ch.id ?? "").trim().toLowerCase();
            if (!normId) continue;
            try {
              nextRetention[normId] = normalizeDisappearingTtl(ch.disappearing_ttl_seconds);
            } catch {
              nextRetention[normId] = null;
            }
          }
          this.state.retentionTtlByChannel = nextRetention;
          this.state.activeChannelId = this.state.channels[0].id;
        }
      } catch {
        // Non-fatal if channel list is unavailable.
      }
      if (typeof this.api.listFriends === "function") {
        try {
          const friends = await this.api.listFriends();
          if (Array.isArray(friends)) {
            const nextActivities = toNullProtoMap(this.state.activitiesByUser);
            let sawActivity = false;
            this.state.friends = friends.map((res) => {
              const canonical = formatCanonicalHandle(
                res?.peer_handle || res?.handle || res?.username || "",
                res?.peer_domain || this.state.homeDomain,
              );
              const domain = sanitizePeerDomain(res?.peer_domain || extractHandleDomain(canonical));
              const isRemote = isRemoteHandle(canonical, this.state.homeDomain);
              const fid = res?.peer_user_id || res?.id || canonical;
              if (res && typeof res === "object" && Object.hasOwn(res, "activity")) {
                const uid = String(fid ?? "").trim().toLowerCase();
                if (uid) {
                  const normAct = normalizeActivity(res.activity);
                  if (normAct) {
                    nextActivities[uid] = normAct;
                  } else if (Object.hasOwn(nextActivities, uid)) {
                    delete nextActivities[uid];
                  }
                  sawActivity = true;
                }
              }
              return {
                id: fid,
                username: sanitizeRemoteDisplay(
                  res?.display_name || res?.username || canonical.split("@")[0],
                  64,
                ),
                handle: canonical,
                home_domain: domain,
                is_remote: isRemote,
                isRemote,
                status: res?.status || "accepted",
                presence: res?.presence || "offline",
                isBot: Boolean(res?.is_bot),
                intro_trust_tier: res?.intro_trust_tier ? String(res.intro_trust_tier) : "local",
                is_quarantined: Boolean(res?.is_quarantined),
                issuer_nexus_id: res?.issuer_nexus_id ? String(res.issuer_nexus_id) : null,
              };
            });
            if (sawActivity) {
              this.state.activitiesByUser = nextActivities;
            }
          }
        } catch {
          // Non-fatal if friends list is unavailable.
        }
      }
      try {
        const dms = await this.api.listDms();
        if (Array.isArray(dms)) {
          this.state.dms = dms
            .map((d) => normalizeDmThread(d, user?.id))
            .filter(Boolean);
          const nextRetention = toNullProtoMap(this.state.retentionTtlByChannel);
          const nextModes = toNullProtoMap(this.state.retentionModeByChannel);
          for (let i = 0; i < dms.length; i += 1) {
            const raw = dms[i];
            const normId = String(raw?.channel_id ?? raw?.id ?? "").trim().toLowerCase();
            if (!normId) continue;
            if (Object.hasOwn(raw, "disappearing_ttl_seconds")) {
              try {
                nextRetention[normId] = normalizeDisappearingTtl(raw.disappearing_ttl_seconds);
              } catch {
                nextRetention[normId] = null;
              }
            }
            if (typeof raw?.retention_mode === "string" && raw.retention_mode) {
              nextModes[normId] = raw.retention_mode;
            }
          }
          this.state.retentionTtlByChannel = nextRetention;
          this.state.retentionModeByChannel = nextModes;
        }
      } catch {
        // Non-fatal if DMs list is unavailable.
      }
      if (this.state.federationEnabled) {
        try {
          const peers = await this.api.listFederationPeers();
          if (Array.isArray(peers)) {
            this.state.federationPeers = peers.map(normalizeFederationPeer).filter(Boolean);
          }
        } catch {
          // Non-fatal if peer list is unavailable.
        }
      }
      this.ws.connect();
      await this.refreshHearthStatus();
      if (this._e2ee.ikSigPriv && this.state.activeChannelId) {
        await this._refreshChannelEnvelopesAndMessages(this.state.activeChannelId);
      }
    }
    this.render(RENDER_REGIONS.ALL);
  },

  async logout() {
    this._bumpSessionEpoch();
    const activeCall = this.state.activeDmCall;
    try {
      if (!this.state.demoMode && this.api.getAccessToken()) {
        if (activeCall?.dm_id && typeof this.api.endDmCall === "function") {
          await this.api.endDmCall(activeCall.dm_id, activeCall.call_id).catch(() => {});
        }
        await this.api.logout();
      }
    } catch {
      // Proceed with local wipe regardless of server reachability.
    }
    this._cancelAllP2pTransfers();
    this._clearDmCallState();
    this._stopToyTimerTick();
    this._shell?.virtualList?.resetAll();
    clearMarkdownCache();
    this.ws.disconnect();
    await this.livekit.leave();
    this.api.clearTokens();
    this._zeroE2eeState(this._e2ee);
    if (this._homeE2ee) {
      this._zeroE2eeState(this._homeE2ee);
      this._homeE2ee = null;
    }
    if (this.cache) {
      await this.cache.wipe();
      this.cache = null;
    }
    this.state.user = null;
    this.state.accessToken = null;
    this.state.mfaRequired = false;
    this._clearMfaState();
    this.state.authUsername = "";
    this.state.avatarDataUrl = null;
    this.state.avatarsByUserId = {};
    this.state.usersById = {};
    this.state.channels = [];
    this.state.activeChannelId = null;
    this.state.friends = [];
    this.state.dms = [];
    this.state.commandsByChannel = {};
    this.state.messagesByChannel = {};
    this.state.toysByChannel = {};
    this.state.toysOpen = false;
    this.state.activeToyTab = "dice_tray";
    this.state.diceDraft = { count: "2", sides: "6", modifier: "0" };
    this.state.turnDraft = { label: "", score: "10" };
    this.state.timerDraftSeconds = "300";
    this.state.groupDraftMemberIds = [];
    this.state.customRooms = [];
    this.state.jukeboxTracksByChannel = {};
    this.state.composerText = "";
    this.state.commandMatches = [];
    this.state.verifyFingerprint = "";
    this.state.verifyError = "";
    this.state.themeImportError = "";
    this.state.sidebarOpen = false;
    this.state.railOpen = false;
    this.state.aiAgentsEnabled = false;
    this.state.aiMemoryModalAgent = null;
    this.state.aiMemoryStatus = {};
    this.state.aiMemoryLoading = {};
    this.state.aiMemoryEvents = [];
    this.state.homeDomain = "";
    this.state.federationEnabled = false;
    this.state.merkleBatchV1Enabled = false;
    this.state.treekemV2Enabled = false;
    this.state.dmFederationPolicy = "peered_only";
    this.state.federationPeers = [];
    this.state.guestMode = false;
    this.state.guestPeer = null;
    this.state.guestEnteredChannelIds = [];
    this.state.guestMinEpochByChannel = {};
    this.state.channelMembersByChannel = {};
    this.state.friendHandleInput = "";
    this._homeSession = null;
    this.state.wsStatus = "closed";
    this.state.campsiteSource = "neighborhood";
    this.state.campsiteView = "map";
    this.state.campsiteRelayUrl = "";
    this.state.campsiteQuery = "";
    this.state.campsiteTag = "";
    this.state.campsiteTheme = "";
    this.state.campsiteMinOpenSeats = "";
    this.state.campsiteCards = [];
    this.state.campsiteEdges = [];
    this.state.campsiteSelectedDomain = "";
    this.state.campsiteLoading = false;
    this.state.campsiteError = "";
    this.state.campsiteTotal = 0;
    this._campsiteCanvas = null;
    this._lastCampsiteNodes = [];
    this.state.call = this.livekit.getState();
    this.state.incomingDmCall = null;
    this.state.activeDmCall = null;
    this.state.dmCallsByDmId = {};
    this.state.p2pTransfers = [];
    this.state.hearthStatus = createEmptyHearthState();
    this.state.sparkDraftNote = "";
    this.state.sparkDraftTtlMinutes = "20";
    this.state.sparkDraftChannelId = "";
    this.state.sparkBusy = false;
    this.state.notificationPrefs = sanitizeNotificationPrefs(DEFAULT_NOTIFICATION_PREFS);
    this.state.pushSubscriptions = [];
    this.state.pushStatus = "idle";
    this.state.pushError = "";
    this.state.unifiedPushDraftUrl = "";
    this.state.vapidPublicKey = "";
    this.state.pushBusy = false;
    this._revokeAllTraceObjectUrls();
    this._revokeAllPreviewObjectUrls();
    if (this.state.verifiedPeerIds instanceof Set) {
      this.state.verifiedPeerIds.clear();
    }
    this.state.lightbox = null;
    this.state.verifyPeerUserId = "";
    this.state.tracesByChannel = {};
    this.state.emberByChannel = {};
    this.state.tracesModalChannelId = "";
    this.state.tracesLoading = false;
    this.state.tracesBusy = false;
    this.state.tracesError = "";
    this.state.traceDraftTitle = "";
    this.state.traceDraftBody = "";
    this.state.traceDraftTtlHours = "168";
    this.state.traceDraftSurfaceId = "default";
    this.state.boothsByChannel = Object.create(null);
    this.state.occupantPosturesByChannel = Object.create(null);
    this.state.bardStateByChannel = Object.create(null);
    this.state.cowatchStateByChannel = Object.create(null);
    this.state.activitiesByUser = Object.create(null);
    this.state.bardListenMode = "room_aux";
    this.state.tablesByChannel = Object.create(null);
    this.state.portalsByChannel = Object.create(null);
    this.state.selectedPortalByChannel = Object.create(null);
    this.state.partiesByChannel = Object.create(null);
    this.state.partyWhisperStatusByChannel = Object.create(null);
    this.state.visitKeysByChannel = Object.create(null);
    this.state.retentionTtlByChannel = Object.create(null);
    this.state.retentionModeByChannel = Object.create(null);
    this._clearPendingDmAcks();
    this.state.rekeyInFlight = false;
    this.state.rekeyChannelId = null;
    this.state.replyToId = null;
    this.state.inboundReachability = "friends_only";
    this.state.quarantineUnpeeredRequests = true;
    this.state.contactCards = [];
    this.state.contactCardDraftLabel = "";
    this.state.contactCardDraftMaxUses = "10";
    this.state.contactCardLastUri = "";
    this.state.contactCardLastId = "";
    this.state.contactCardCopied = false;
    this.state.contactCardConfirmRevokeId = "";
    this.state.contactCardError = "";
    this.state.contactCardBusy = false;
    if (this._contactCardCopiedTimer) {
      clearTimeout(this._contactCardCopiedTimer);
      this._contactCardCopiedTimer = null;
    }
    this.state.communityRootError = "";
    this.state.communityIdCopied = false;
    this.state.pinMismatches = [];
    if (this._communityIdCopiedTimer) {
      clearTimeout(this._communityIdCopiedTimer);
      this._communityIdCopiedTimer = null;
    }
    this._resetTabletopRuntime();
    this._pendingWsPosture = null;
    this.state.view = "auth";
    this.state.modal = null;
    this.state.demoMode = false;
    this.state.notice = { kind: "success", text: "Signed out and wiped encrypted local cache." };
    this.render(RENDER_REGIONS.ALL);
  },

  async openVerifyModal(peerUserId = null) {
    this.state.verifyFingerprint = "";
    this.state.verifyError = "";

    const failClosed = (message) => {
      this.state.verifyFingerprint = "";
      this.state.verifyError = message;
      this.state.modal = "verify";
      this.state.notice = { kind: "warning", text: message };
      this.render(RENDER_REGIONS.BANNERS | RENDER_REGIONS.MODAL);
    };

    const selfId = this.state.user?.id ? String(this.state.user.id) : "";
    let targetPeerId = peerUserId ? String(peerUserId).trim() : "";
    if (!targetPeerId) {
      const activeDm = this.state.dms.find((d) => d.channelId === this.state.activeChannelId);
      if (activeDm && Array.isArray(activeDm.participants)) {
        const peer = activeDm.participants.find((p) => p?.id && String(p.id) !== selfId);
        if (peer?.id) targetPeerId = String(peer.id);
      }
    }
    if (!targetPeerId) {
      const members = this.state.channelMembersByChannel?.[this.state.activeChannelId];
      if (Array.isArray(members)) {
        const peer = members.find((m) => {
          const mid = m?.user_id ?? m?.id;
          return mid && String(mid) !== selfId;
        });
        if (peer) targetPeerId = String(peer.user_id ?? peer.id);
      }
    }

    this.state.verifyPeerUserId = targetPeerId;
    if (this.state.demoMode || !selfId || !targetPeerId || targetPeerId === selfId) {
      failClosed(
        "Safety fingerprint unavailable: select a peer DM or load real post-quantum identity keys first.",
      );
      return;
    }

    const extractActiveIkSigPubBytes = (keysList) => {
      if (!Array.isArray(keysList)) return null;
      const active = keysList.find(
        (k) => k && !k.revoked_at && typeof k.ik_sig_pub === "string" && k.ik_sig_pub.trim().length > 0,
      );
      if (!active) return null;
      try {
        const bytes = fromBase64(active.ik_sig_pub.trim());
        return bytes.byteLength === HYBRID_SIG_PUB_LEN ? bytes : null;
      } catch {
        return null;
      }
    };

    try {
      const [localKeys, peerKeys] = await Promise.all([
        this.api.listUserKeys(selfId),
        this.api.listUserKeys(targetPeerId),
      ]);
      const isValidActiveKey = (k) => {
        if (!k || k.revoked_at || typeof k.ik_sig_pub !== "string" || !k.ik_sig_pub.trim()) return false;
        try {
          return fromBase64(k.ik_sig_pub.trim()).byteLength === HYBRID_SIG_PUB_LEN;
        } catch {
          return false;
        }
      };
      const localActive = Array.isArray(localKeys) ? localKeys.filter(isValidActiveKey) : [];
      const peerActive = Array.isArray(peerKeys) ? peerKeys.filter(isValidActiveKey) : [];
      if (localActive.length === 0 || peerActive.length === 0) {
        failClosed(
          "Safety code unavailable: active identity key missing for you or your peer.",
        );
        return;
      }
      const computeDeviceCode = async (k) => {
        const rawFp = typeof k.fingerprint_sha384 === "string" && k.fingerprint_sha384.trim().length >= 96
          ? k.fingerprint_sha384.trim()
          : await sha384Hex(fromBase64(k.ik_sig_pub.trim()));
        return {
          deviceId: String(k.device_id ?? ""),
          code: formatFingerprint(rawFp, 4, 24),
        };
      };
      const localDevices = await Promise.all(localActive.map(computeDeviceCode));
      const peerDevices = await Promise.all(peerActive.map(computeDeviceCode));
      this.state.verifyFingerprint = peerDevices[0].code;
      this.state.verifyDevices = { peer: peerDevices, local: localDevices };
      this.state.verifyError = "";
      this.state.modal = "verify";
      this.render(RENDER_REGIONS.MODAL);
    } catch (err) {
      failClosed(
        `Safety code unavailable: failed to load peer identity keys (${err?.message || "network error"}).`,
      );
    }
  },

  _isPeerVerified(peerUserId) {
    if (!peerUserId || !(this.state.verifiedPeerIds instanceof Set)) return false;
    return this.state.verifiedPeerIds.has(String(peerUserId));
  },

  togglePeerVerified(peerUserId) {
    const pid = String(peerUserId || "").trim();
    if (!pid) return false;
    if (!(this.state.verifiedPeerIds instanceof Set)) {
      this.state.verifiedPeerIds = new Set();
    }
    let next = false;
    if (this.state.verifiedPeerIds.has(pid)) {
      this.state.verifiedPeerIds.delete(pid);
      next = false;
    } else {
      this.state.verifiedPeerIds.add(pid);
      next = true;
    }
    this.render(RENDER_REGIONS.HEADER | RENDER_REGIONS.RIGHT_RAIL | RENDER_REGIONS.MODAL);
    return next;
  },

  setThemePreset(presetId) {
    this.themeState.preset = presetId;
    applyThemeToDocument(presetId, this.themeState);
    saveThemeState(this.themeState);
    this.render(RENDER_REGIONS.MODAL);
  },

  setUiScale(scale) {
    const clamped = Math.min(MAX_UI_SCALE, Math.max(MIN_UI_SCALE, Number(scale) || 1.0));
    this.themeState.uiScale = clamped;
    applyThemeToDocument(this.themeState.preset, this.themeState);
    saveThemeState(this.themeState);
    this.render(RENDER_REGIONS.MODAL);
  },

  importCustomTheme(rawJson) {
    const res = parseCustomThemeJson(rawJson);
    if (!res.ok) {
      this.state.themeImportError = `Invalid theme JSON: ${res.error}`;
      this.render(RENDER_REGIONS.MODAL);
      return;
    }
    const id = `${CUSTOM_PREFIX}${res.slug}`;
    this.themeState.customThemes[id] = { id, slug: res.slug, name: res.name, tokens: res.tokens };
    this.themeState.preset = id;
    this.state.themeImportError = "";
    applyThemeToDocument(id, this.themeState);
    saveThemeState(this.themeState);
    this.render(RENDER_REGIONS.MODAL);
  },

  exportCurrentTheme() {
    const palette = getPalette(this.themeState.preset, this.themeState.customThemes);
    const label =
      this.themeState.customThemes[this.themeState.preset]?.name ||
      PRESET_LABELS[this.themeState.preset] ||
      this.themeState.preset;
    const json = exportThemeJson(label, palette);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${label.toLowerCase().replace(/\s+/g, "_")}.json`;
    a.click();
    const revokeTimer = setTimeout(() => this._revokeTransferUrl(url), 1000);
    if (typeof revokeTimer?.unref === "function") revokeTimer.unref();
  },

  async purgeExpiredMessagesFromCache(channelId, messageIds = []) {
    if (!this.cache) return { removedKeys: 0, updatedKeys: 0 };
    const rawChId = String(channelId ?? "").trim();
    const normChId = rawChId.toLowerCase();
    const ids = (Array.isArray(messageIds) ? messageIds : [])
      .map((id) => String(id ?? "").trim())
      .filter(Boolean);
    if (!normChId || ids.length === 0) return { removedKeys: 0, updatedKeys: 0 };
    const expiredSet = new Set(ids.map((id) => id.toLowerCase()));
    let removedKeys = 0;
    let updatedKeys = 0;
    const handledKeys = new Set();

    const safeDelete = async (key) => {
      if (handledKeys.has(key)) return;
      handledKeys.add(key);
      try {
        await this.cache.delete(key);
        removedKeys += 1;
      } catch {
        // Cache may already be wiped or entry absent.
      }
    };

    const scrubEntry = async (key) => {
      if (handledKeys.has(key)) return;
      handledKeys.add(key);
      try {
        const value = await this.cache.getJson(key);
        if (value === null || value === undefined) return;
        if (Array.isArray(value)) {
          const filtered = value.filter((item) => {
            if (!item || typeof item !== "object") return true;
            const itemId = String(item.id ?? item.message_id ?? "").trim().toLowerCase();
            return !itemId || !expiredSet.has(itemId);
          });
          if (filtered.length === 0) {
            await this.cache.delete(key);
            removedKeys += 1;
          } else if (filtered.length !== value.length) {
            await this.cache.setJson(key, filtered);
            updatedKeys += 1;
          }
          return;
        }
        if (typeof value === "object") {
          const entryMsgId = String(value.id ?? value.message_id ?? "").trim().toLowerCase();
          if (entryMsgId && expiredSet.has(entryMsgId)) {
            await this.cache.delete(key);
            removedKeys += 1;
            return;
          }
          if (key.endsWith(":latest") && !entryMsgId) {
            await this.cache.delete(key);
            removedKeys += 1;
            return;
          }
          if (Object.hasOwn(value, "entries") && Array.isArray(value.entries)) {
            const filteredEntries = value.entries.filter((item) => {
              if (!item || typeof item !== "object") return true;
              const itemId = String(item.id ?? item.message_id ?? "").trim().toLowerCase();
              return !itemId || !expiredSet.has(itemId);
            });
            if (filteredEntries.length !== value.entries.length) {
              await this.cache.setJson(key, { ...value, entries: filteredEntries });
              updatedKeys += 1;
            }
          }
        }
      } catch {
        // Ignore individual unreadable/wiped cache entries during shredding.
      }
    };

    const candidateChIds = rawChId === normChId ? [rawChId] : [rawChId, normChId];
    for (const cId of candidateChIds) {
      for (const mId of ids) {
        await safeDelete(`msg:${cId}:${mId}`);
        const normMId = mId.toLowerCase();
        if (normMId !== mId) {
          await safeDelete(`msg:${cId}:${normMId}`);
        }
      }
      await scrubEntry(`msg:${cId}:latest`);
      await scrubEntry(`messages:${cId}`);
      await scrubEntry(`search:${cId}`);
    }

    if (typeof this.cache.listKeys === "function") {
      try {
        const allKeys = await this.cache.listKeys();
        for (const key of allKeys) {
          const keyLower = key.toLowerCase();
          if (
            keyLower.startsWith(`msg:${normChId}:`) ||
            keyLower.startsWith(`messages:${normChId}`) ||
            keyLower.startsWith(`search:${normChId}`)
          ) {
            const suffix = keyLower.startsWith(`msg:${normChId}:`)
              ? keyLower.slice(`msg:${normChId}:`.length)
              : "";
            if (suffix && expiredSet.has(suffix)) {
              await safeDelete(key);
            } else {
              await scrubEntry(key);
            }
          }
        }
      } catch {
        // Cache may already be wiped.
      }
    }

    return { removedKeys, updatedKeys };
  },

  async rekeyActiveSession(channelId) {
    const chId = String(channelId ?? "").trim();
    if (!chId || this.state.guestMode) return null;
    if (this.state.rekeyInFlight) return null;
    if (this.state.demoMode) {
      this.setNotice("success", "Session re-key requested (demo mode).");
      return { ok: true, demo: true };
    }
    if (!this._e2ee?.deviceId || !this._e2ee?.ikSigPriv) {
      this.setNotice("warning", "Cannot re-key session: active post-quantum device identity unavailable.");
      return null;
    }
    const ch = this.state.channels.find((c) => c.id === chId) ?? null;
    const dm = this.state.dms.find((d) => d.channelId === chId) ?? null;
    const currentEpoch = Number(ch?.epoch ?? dm?.epoch ?? 1);
    const nextEpoch = Number.isFinite(currentEpoch) && currentEpoch >= 1 ? currentEpoch + 1 : 2;
    this.state.rekeyInFlight = true;
    this.state.rekeyChannelId = chId;
    this.render(RENDER_REGIONS.HEADER);
    let cek = null;
    try {
      cek = await generateAesKeyBytes();
      await this.api.createChannelEpoch(chId, {
        epoch: nextEpoch,
        sender_device_id: this._e2ee.deviceId,
        rotation_reason: "manual",
      });
      await this.wrapAndUploadCekForChannel(chId, nextEpoch, cek);
      this._setCek(chId, nextEpoch, cek);
      this.state.channels = this.state.channels.map((c) =>
        c.id === chId ? { ...c, epoch: nextEpoch } : c,
      );
      this.state.dms = this.state.dms.map((d) =>
        d.channelId === chId ? { ...d, epoch: nextEpoch } : d,
      );
      this.setNotice("success", `Session re-keyed to epoch ${nextEpoch}.`);
      return { ok: true, epoch: nextEpoch };
    } catch (err) {
      if (err?.status === 403) {
        this.setNotice("warning", "Only staff or DM participants can trigger a manual session re-key.");
      } else if (err?.status === 409) {
        this.setNotice("warning", "Session epoch already rotated — refresh to fetch the latest key.");
      } else {
        this.setNotice("danger", err?.message || "Failed to re-key session.");
      }
      return null;
    } finally {
      if (cek) zeroBytes(cek);
      this.state.rekeyInFlight = false;
      this.state.rekeyChannelId = null;
      this.render(RENDER_REGIONS.HEADER);
    }
  },
};
